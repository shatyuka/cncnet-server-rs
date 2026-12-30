//! macOS batch datagram syscalls: `recvmsg_x` / `sendmsg_x`.

use std::io;
use std::mem::{size_of, zeroed};
use std::net::SocketAddr;
use std::os::fd::{AsRawFd, RawFd};
use std::ptr;

use libc::{c_int, c_void, sockaddr_storage, socklen_t};

use super::{DatagramSocket, RecvBatch, SendBatch};

const MAX_ADDR: usize = size_of::<sockaddr_storage>();

#[repr(C)]
struct IoVec {
    iov_base: *mut c_void,
    iov_len: usize,
}

#[repr(C)]
struct MsgHdrX {
    msg_name: *mut c_void,
    msg_namelen: socklen_t,
    msg_iov: *mut IoVec,
    msg_iovlen: c_int,
    msg_control: *mut c_void,
    msg_controllen: u32,
    msg_flags: c_int,
    msg_datalen: usize,
}

unsafe extern "C" {
    fn recvmsg_x(s: c_int, msgp: *mut MsgHdrX, cnt: u32, flags: c_int) -> isize;
    fn sendmsg_x(s: c_int, msgp: *mut MsgHdrX, cnt: u32, flags: c_int) -> isize;
}

pub struct Backend {
    _socket: DatagramSocket,
    fd: RawFd,
    recv_hdrs: Vec<MsgHdrX>,
    recv_iovs: Vec<IoVec>,
    recv_names: Vec<sockaddr_storage>,
    send_hdrs: Vec<MsgHdrX>,
    send_iovs: Vec<IoVec>,
    send_names: Vec<sockaddr_storage>,
    send_budget: usize,
}

impl Backend {
    pub fn new(socket: DatagramSocket, rx: &mut RecvBatch, tx: &SendBatch) -> io::Result<Self> {
        let fd = socket.raw().as_raw_fd();
        let recv_capacity = rx.capacity();
        let send_capacity = tx.capacity();
        let mut recv_iovs = Vec::with_capacity(recv_capacity);
        for i in 0..recv_capacity {
            let len = rx.slot_mut(i).len();
            recv_iovs.push(IoVec {
                iov_base: rx.slot_mut(i).as_mut_ptr().cast(),
                iov_len: len,
            });
        }
        let mut recv_names = Vec::with_capacity(recv_capacity);
        recv_names.resize_with(recv_capacity, || unsafe { zeroed() });
        let mut recv_hdrs = Vec::with_capacity(recv_capacity);
        for i in 0..recv_capacity {
            recv_hdrs.push(MsgHdrX {
                msg_name: (&mut recv_names[i] as *mut sockaddr_storage).cast(),
                msg_namelen: MAX_ADDR as socklen_t,
                msg_iov: (&mut recv_iovs[i] as *mut IoVec).cast(),
                msg_iovlen: 1,
                msg_control: ptr::null_mut(),
                msg_controllen: 0,
                msg_flags: 0,
                msg_datalen: recv_iovs[i].iov_len,
            });
        }
        let mut send_iovs = Vec::with_capacity(send_capacity);
        for _ in 0..send_capacity {
            send_iovs.push(IoVec {
                iov_base: ptr::null_mut(),
                iov_len: 0,
            });
        }
        let mut send_names = Vec::with_capacity(send_capacity);
        send_names.resize_with(send_capacity, || unsafe { zeroed() });
        let mut send_hdrs = Vec::with_capacity(send_capacity);
        for i in 0..send_capacity {
            send_hdrs.push(MsgHdrX {
                msg_name: (&mut send_names[i] as *mut sockaddr_storage).cast(),
                msg_namelen: 0,
                msg_iov: (&mut send_iovs[i] as *mut IoVec).cast(),
                msg_iovlen: 1,
                msg_control: ptr::null_mut(),
                msg_controllen: 0,
                msg_flags: 0,
                msg_datalen: 0,
            });
        }
        let sndbuf = socket.raw().send_buffer_size().unwrap_or(786_432);
        let send_budget = (sndbuf / 4).max(64 * 1024);
        Ok(Self {
            _socket: socket,
            fd,
            recv_hdrs,
            recv_iovs,
            recv_names,
            send_hdrs,
            send_iovs,
            send_names,
            send_budget,
        })
    }

    pub fn poll(&mut self, timeout: std::time::Duration) -> io::Result<()> {
        let mut pfd = libc::pollfd {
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
        let count = self.recv_hdrs.len().min(rx.capacity());
        for i in 0..count {
            self.recv_hdrs[i].msg_namelen = MAX_ADDR as socklen_t;
            self.recv_hdrs[i].msg_flags = 0;
            self.recv_hdrs[i].msg_datalen = self.recv_iovs[i].iov_len;
        }
        let n = unsafe { recvmsg_x(self.fd, self.recv_hdrs.as_mut_ptr(), count as u32, 0) };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        let n = n as usize;
        for i in 0..n {
            rx.set_len(i, self.recv_hdrs[i].msg_datalen);
            rx.set_address(i, decode_address(&self.recv_names[i]));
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
        let budget = self.pending_budget();
        let mut submit = 0usize;
        let mut bytes = 0usize;
        while submit < count {
            let len = tx.get(submit).0.len();
            if submit > 0 && bytes + len > budget {
                break;
            }
            bytes += len;
            submit += 1;
        }
        for i in 0..submit {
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
            self.send_iovs[i].iov_base = payload.as_ptr() as *mut c_void;
            self.send_iovs[i].iov_len = payload.len();
            self.send_hdrs[i].msg_namelen = encoded.len();
            self.send_hdrs[i].msg_flags = 0;
            self.send_hdrs[i].msg_datalen = payload.len();
        }
        let n = unsafe { sendmsg_x(self.fd, self.send_hdrs.as_mut_ptr(), submit as u32, 0) };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::WouldBlock {
                Ok(0)
            } else {
                Err(err)
            }
        } else {
            let sent = n as usize;
            tx.consume(sent);
            Ok(sent)
        }
    }

    fn pending_budget(&self) -> usize {
        self.send_budget
    }
}

fn decode_address(storage: &sockaddr_storage) -> SocketAddr {
    let family = storage.ss_family;
    if family == libc::AF_INET as u8 {
        // SAFETY: ss_family == AF_INET guarantees the storage holds sockaddr_in.
        let v4 = unsafe { &*(storage as *const sockaddr_storage as *const libc::sockaddr_in) };
        let ip = std::net::Ipv4Addr::from(u32::from_be(v4.sin_addr.s_addr));
        let port = u16::from_be(v4.sin_port);
        return SocketAddr::from((ip, port));
    }
    if family == libc::AF_INET6 as u8 {
        // SAFETY: ss_family == AF_INET6 guarantees the storage holds sockaddr_in6.
        let v6 = unsafe { &*(storage as *const sockaddr_storage as *const libc::sockaddr_in6) };
        let ip = std::net::Ipv6Addr::from(v6.sin6_addr.s6_addr);
        let port = u16::from_be(v6.sin6_port);
        return SocketAddr::from((ip, port));
    }
    SocketAddr::from(([0u16, 0, 0, 0, 0, 0, 0, 0], 0))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::UdpSocket;

    #[test]
    fn loopback_batch_roundtrip_ipv4_and_ipv6() {
        let Ok(socket) = DatagramSocket::bind_dual_stack(0, None, None) else {
            eprintln!("skipping: IPv6 unavailable on this host");
            return;
        };
        let port = socket.local_addr().unwrap().port();
        let mut rx = RecvBatch::new(2048, 8);
        let tx = SendBatch::new(2048, 8);
        let mut io = Backend::new(socket, &mut rx, &tx).unwrap();
        let v4 = UdpSocket::bind("127.0.0.1:0").unwrap();
        v4.send_to(b"hello-v4", ("127.0.0.1", port)).unwrap();
        v4.set_read_timeout(Some(std::time::Duration::from_secs(1)))
            .unwrap();
        io.poll(std::time::Duration::from_millis(200)).unwrap();
        let n = io.recv_batch(&mut rx).unwrap();
        assert_eq!(n, 1);
        let addr = rx.address(0);
        assert_eq!(
            crate::protocol::Endpoint::from_socket_addr(addr).ip.to_string(),
            "127.0.0.1"
        );
        assert_eq!(&rx.slot(0)[..rx.slot_len(0)], b"hello-v4");

        let Ok(v6) = UdpSocket::bind("[::1]:0") else {
            eprintln!("skipping IPv6 loopback: IPv6 unavailable on this host");
            return;
        };
        v6.send_to(b"hello-v6", ("::1", port)).unwrap();
        io.poll(std::time::Duration::from_millis(200)).unwrap();
        let n = io.recv_batch(&mut rx).unwrap();
        assert_eq!(n, 1);
        assert_eq!(
            crate::protocol::Endpoint::from_socket_addr(rx.address(0))
                .ip
                .to_string(),
            "::1"
        );
    }

    #[test]
    fn datagrams_over_max_packet_size_keep_a_distinguishable_length() {
        let Ok(socket) = DatagramSocket::bind_dual_stack(0, None, None) else {
            eprintln!("skipping: IPv6 unavailable on this host");
            return;
        };
        let port = socket.local_addr().unwrap().port();
        let mut rx = RecvBatch::new(128, 4);
        let tx = SendBatch::new(128, 4);
        let mut io = Backend::new(socket, &mut rx, &tx).unwrap();
        let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
        let payload = [0x5a; 200];
        sender.send_to(&payload, ("127.0.0.1", port)).unwrap();
        io.poll(std::time::Duration::from_millis(200)).unwrap();
        assert_eq!(io.recv_batch(&mut rx).unwrap(), 1);
        assert_eq!(rx.slot_len(0), 129);
        assert!(rx.slot_len(0) > 128);
        let exact = [0x3c; 128];
        sender.send_to(&exact, ("127.0.0.1", port)).unwrap();
        io.poll(std::time::Duration::from_millis(200)).unwrap();
        assert_eq!(io.recv_batch(&mut rx).unwrap(), 1);
        assert_eq!(rx.slot_len(0), 128);
        assert_eq!(&rx.slot(0)[..rx.slot_len(0)], exact);
    }
}
