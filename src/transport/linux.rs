//! Linux batch datagram syscalls: `recvmmsg` / `sendmmsg` in non-blocking mode.

use std::io;
use std::mem::{size_of, zeroed};
use std::net::SocketAddr;
use std::os::fd::{AsRawFd, RawFd};
use std::ptr;

use libc::{c_int, c_uint, mmsghdr, msghdr, pollfd, sockaddr_storage, socklen_t};

use super::{DatagramSocket, RecvBatch, SendBatch};

#[cfg(target_env = "musl")]
const MSG_DONTWAIT: c_uint = libc::MSG_DONTWAIT as c_uint;
#[cfg(not(target_env = "musl"))]
const MSG_DONTWAIT: c_int = libc::MSG_DONTWAIT;

pub struct Backend {
    _socket: DatagramSocket,
    fd: RawFd,
    recv_mmsgs: Vec<mmsghdr>,
    recv_names: Vec<sockaddr_storage>,
    send_mmsgs: Vec<mmsghdr>,
    send_names: Vec<sockaddr_storage>,
    _recv_iovs: Vec<libc::iovec>,
    send_iovs: Vec<libc::iovec>,
}

impl Backend {
    pub fn new(socket: DatagramSocket, rx: &mut RecvBatch, tx: &SendBatch) -> io::Result<Self> {
        let fd = socket.raw().as_raw_fd();
        let recv_n = rx.capacity();
        let send_n = tx.capacity();
        let mut recv_names: Vec<sockaddr_storage> = (0..recv_n).map(|_| unsafe { zeroed() }).collect();
        let mut recv_iovs: Vec<libc::iovec> = (0..recv_n)
            .map(|i| {
                let slot = rx.slot_mut(i);
                libc::iovec {
                    iov_base: slot.as_mut_ptr().cast(),
                    iov_len: slot.len(),
                }
            })
            .collect();
        let mut recv_hdrs: Vec<msghdr> = (0..recv_n).map(|_| unsafe { zeroed() }).collect();
        for i in 0..recv_n {
            recv_hdrs[i].msg_name = (&mut recv_names[i] as *mut sockaddr_storage).cast();
            recv_hdrs[i].msg_namelen = size_of::<sockaddr_storage>() as socklen_t;
            recv_hdrs[i].msg_iov = &mut recv_iovs[i];
            recv_hdrs[i].msg_iovlen = 1;
        }
        let mut recv_mmsgs: Vec<mmsghdr> = (0..recv_n)
            .map(|i| {
                let mut m = unsafe { zeroed::<mmsghdr>() };
                m.msg_hdr = recv_hdrs[i];
                m
            })
            .collect();
        let _ = &mut recv_mmsgs;

        let mut send_names: Vec<sockaddr_storage> = (0..send_n).map(|_| unsafe { zeroed() }).collect();
        let mut send_iovs: Vec<libc::iovec> = (0..send_n)
            .map(|_| libc::iovec {
                iov_base: ptr::null_mut(),
                iov_len: 0,
            })
            .collect();
        let mut send_hdrs: Vec<msghdr> = (0..send_n).map(|_| unsafe { zeroed() }).collect();
        let mut send_mmsgs: Vec<mmsghdr> = (0..send_n)
            .map(|i| {
                send_hdrs[i].msg_name = (&mut send_names[i] as *mut sockaddr_storage).cast();
                send_hdrs[i].msg_iov = &mut send_iovs[i];
                send_hdrs[i].msg_iovlen = 1;
                let mut m = unsafe { zeroed::<mmsghdr>() };
                m.msg_hdr = send_hdrs[i];
                m
            })
            .collect();
        let _ = &mut send_mmsgs;

        Ok(Self {
            _socket: socket,
            fd,
            recv_mmsgs,
            recv_names,
            send_mmsgs,
            send_names,
            _recv_iovs: recv_iovs,
            send_iovs,
        })
    }

    pub fn poll(&mut self, timeout: std::time::Duration) -> io::Result<()> {
        let mut pfd = pollfd {
            fd: self.fd,
            events: libc::POLLIN,
            revents: 0,
        };
        let ms = timeout.as_millis().min(i32::MAX as u128) as c_int;
        loop {
            let rc = unsafe { libc::poll(&mut pfd, 1, ms) };
            if rc >= 0 {
                return Ok(());
            }
            let err = io::Error::last_os_error();
            if err.kind() != io::ErrorKind::Interrupted {
                return Err(err);
            }
        }
    }

    pub fn recv_batch(&mut self, rx: &mut RecvBatch) -> io::Result<usize> {
        let count = self.recv_mmsgs.len().min(rx.capacity());
        for mmsg in self.recv_mmsgs.iter_mut().take(count) {
            mmsg.msg_len = 0;
            mmsg.msg_hdr.msg_namelen = size_of::<sockaddr_storage>() as socklen_t;
            mmsg.msg_hdr.msg_flags = 0;
            mmsg.msg_hdr.msg_controllen = 0;
        }
        let n = unsafe {
            libc::recvmmsg(
                self.fd,
                self.recv_mmsgs.as_mut_ptr(),
                count as c_uint,
                MSG_DONTWAIT,
                ptr::null_mut(),
            )
        };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        let n = n as usize;
        for i in 0..n {
            rx.set_len(i, self.recv_mmsgs[i].msg_len as usize);
            if let Some(addr) = decode_address(&self.recv_names[i]) {
                rx.set_address(i, addr);
            }
        }
        Ok(n)
    }

    pub fn is_dual_stack(&self) -> bool {
        self._socket.is_dual_stack()
    }

    pub fn send_batch(&mut self, tx: &mut SendBatch) -> io::Result<usize> {
        let count = tx.len();
        if count == 0 {
            return Ok(0);
        }
        for i in 0..count {
            let (payload, target) = tx.get(i);
            let encoded = socket2::SockAddr::from(target);
            let bytes =
                unsafe { std::slice::from_raw_parts(encoded.as_ptr().cast::<u8>(), encoded.len() as usize) };
            unsafe {
                ptr::copy_nonoverlapping(
                    bytes.as_ptr(),
                    (&mut self.send_names[i] as *mut sockaddr_storage).cast::<u8>(),
                    bytes.len(),
                );
            }
            self.send_iovs[i].iov_base = payload.as_ptr() as *mut libc::c_void;
            self.send_iovs[i].iov_len = payload.len();
            self.send_mmsgs[i].msg_hdr.msg_namelen = encoded.len();
            self.send_mmsgs[i].msg_hdr.msg_flags = 0;
            self.send_mmsgs[i].msg_hdr.msg_controllen = 0;
            self.send_mmsgs[i].msg_len = 0;
        }
        let n = unsafe {
            libc::sendmmsg(
                self.fd,
                self.send_mmsgs.as_mut_ptr(),
                count as c_uint,
                MSG_DONTWAIT,
            )
        };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::WouldBlock {
                return Ok(0);
            }
            return Err(err);
        }
        let sent = (n as usize).min(count);
        tx.consume(sent);
        Ok(sent)
    }
}

#[inline]
fn decode_address(storage: &sockaddr_storage) -> Option<SocketAddr> {
    if storage.ss_family == libc::AF_INET as u16 {
        // SAFETY: ss_family == AF_INET guarantees the storage holds sockaddr_in.
        let v4 = unsafe { &*(storage as *const sockaddr_storage as *const libc::sockaddr_in) };
        Some(SocketAddr::from((
            std::net::Ipv4Addr::from(u32::from_be(v4.sin_addr.s_addr)),
            u16::from_be(v4.sin_port),
        )))
    } else if storage.ss_family == libc::AF_INET6 as u16 {
        // SAFETY: ss_family == AF_INET6 guarantees the storage holds sockaddr_in6.
        let v6 = unsafe { &*(storage as *const sockaddr_storage as *const libc::sockaddr_in6) };
        Some(SocketAddr::from((
            std::net::Ipv6Addr::from(v6.sin6_addr.s6_addr),
            u16::from_be(v6.sin6_port),
        )))
    } else {
        None
    }
}
