//! Windows datagram backend: non-blocking `recvfrom`/`sendto` plus `WSAPoll`.

use std::io;
use std::mem::MaybeUninit;
use std::os::windows::io::AsRawSocket;

use socket2::SockAddr;

use super::{DatagramSocket, RecvBatch, SendBatch};

pub struct Backend {
    socket: DatagramSocket,
}

impl Backend {
    pub fn new(socket: DatagramSocket, _rx: &mut RecvBatch, _tx: &SendBatch) -> io::Result<Self> {
        Ok(Self { socket })
    }

    pub fn poll(&mut self, timeout: std::time::Duration) -> io::Result<()> {
        let mut pfd = windows_sys::Win32::Networking::WinSock::WSAPOLLFD {
            fd: self.socket.raw().as_raw_socket() as usize,
            events: windows_sys::Win32::Networking::WinSock::POLLRDNORM,
            revents: 0,
        };
        let rc = unsafe {
            windows_sys::Win32::Networking::WinSock::WSAPoll(
                &mut pfd,
                1,
                timeout.as_millis().min(i32::MAX as u128) as i32,
            )
        };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    pub fn recv_batch(&mut self, rx: &mut RecvBatch) -> io::Result<usize> {
        let mut received = 0usize;
        while received < rx.capacity() {
            let slot = rx.slot_mut(received);
            let slot_len = slot.len();
            // SAFETY: MaybeUninit<u8> has the same layout as u8.
            let uninit: &mut [MaybeUninit<u8>] =
                unsafe { std::slice::from_raw_parts_mut(slot.as_mut_ptr().cast(), slot_len) };
            match self.socket.raw().recv_from(uninit) {
                Ok((len, addr)) => {
                    if let Some(addr) = addr.as_socket() {
                        rx.set_len(received, len);
                        rx.set_address(received, addr);
                        received += 1;
                    }
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => break,
                Err(err) if err.kind() == io::ErrorKind::ConnectionReset => continue,
                Err(err)
                    if err.raw_os_error()
                        == Some(windows_sys::Win32::Networking::WinSock::WSAEMSGSIZE as i32) =>
                {
                    // A truncated datagram was consumed; report an oversized placeholder
                    // so the caller drops it by length instead of retrying the read.
                    rx.set_len(received, slot_len);
                    rx.set_address(received, "0.0.0.0:0".parse().unwrap());
                    received += 1;
                }
                Err(err) => return Err(err),
            }
        }
        Ok(received)
    }

    pub fn is_dual_stack(&self) -> bool {
        self.socket.is_dual_stack()
    }

    pub fn send_batch(&mut self, tx: &mut SendBatch) -> io::Result<usize> {
        let mut sent = 0usize;
        for i in 0..tx.len() {
            let (payload, target) = tx.get(i);
            let addr = SockAddr::from(target);
            match self.socket.raw().send_to(payload, &addr) {
                Ok(n) if n == payload.len() => sent += 1,
                Ok(_) => {}
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => break,
                Err(err) => {
                    tracing::debug!(target: "cncnet_server::transport", error = %err, "send failed");
                    continue;
                }
            }
        }
        tx.consume(sent);
        Ok(sent)
    }
}
