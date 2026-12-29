//! Synchronous, batched datagram transport.

use std::io;
use std::net::{Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use socket2::{Domain, Protocol, Socket, Type};

#[cfg(target_os = "macos")]
mod darwin;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(windows)]
mod windows;

/// Maximum datagrams handled in one syscall and queued per flush.
pub const BATCH_SIZE: usize = 64;
/// Largest UDP payload an address family can produce.
pub const MAX_DATAGRAM: usize = 65536;

/// Counters for one processed receive batch.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct BatchStats {
    pub received: usize,
    pub forwarded: usize,
    pub replied: usize,
    pub sent: usize,
    pub dropped_forward: usize,
    pub dropped_reply: usize,
}

pub struct SendBatch {
    data: Box<[u8]>,
    slot_size: usize,
    capacity: usize,
    targets: Box<[SocketAddr]>,
    lengths: Box<[usize]>,
    count: usize,
    replies: Box<[u8]>,
}

impl SendBatch {
    pub fn new(max_packet_size: usize, capacity: usize) -> Self {
        let slot_size = max_packet_size.clamp(128, MAX_DATAGRAM);
        Self {
            data: vec![0u8; slot_size * capacity].into_boxed_slice(),
            slot_size,
            capacity,
            targets: vec![SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)); capacity].into_boxed_slice(),
            lengths: vec![0; capacity].into_boxed_slice(),
            count: 0,
            replies: vec![0; capacity].into_boxed_slice(),
        }
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.count
    }

    #[inline]
    pub fn is_full(&self) -> bool {
        self.count == self.capacity
    }

    #[inline]
    pub fn capacity(&self) -> usize {
        self.capacity
    }

    /// Copies a forwarded datagram into the next slot.
    #[inline]
    pub fn push(&mut self, payload: &[u8], target: SocketAddr) -> bool {
        self.push_classified(payload, target, false)
    }

    /// Copies a ping reply into the next slot.
    #[inline]
    pub fn push_reply(&mut self, payload: &[u8], target: SocketAddr) -> bool {
        self.push_classified(payload, target, true)
    }

    #[inline]
    fn push_classified(&mut self, payload: &[u8], target: SocketAddr, reply: bool) -> bool {
        let index = self.count;
        if index == self.capacity || payload.len() > self.slot_size {
            return false;
        }
        let offset = index * self.slot_size;
        self.data[offset..offset + payload.len()].copy_from_slice(payload);
        self.targets[index] = target;
        self.lengths[index] = payload.len();
        self.replies[index] = reply as u8;
        self.count = index + 1;
        true
    }

    pub(crate) fn get(&self, index: usize) -> (&[u8], SocketAddr) {
        let offset = index * self.slot_size;
        (
            &self.data[offset..offset + self.lengths[index]],
            self.targets[index],
        )
    }

    #[inline]
    pub(crate) fn clear(&mut self) {
        self.count = 0;
    }

    pub(crate) fn consume(&mut self, n: usize) {
        let n = n.min(self.count);
        if n == 0 {
            return;
        }
        if n == self.count {
            self.clear();
            return;
        }
        let remaining = self.count - n;
        let src = n * self.slot_size;
        self.data.copy_within(src..src + remaining * self.slot_size, 0);
        self.targets.copy_within(n..self.count, 0);
        self.lengths.copy_within(n..self.count, 0);
        self.replies.copy_within(n..self.count, 0);
        self.count = remaining;
    }

    #[inline]
    pub(crate) fn reply_count(&self) -> usize {
        self.replies[..self.count].iter().filter(|&&r| r != 0).count()
    }
}

pub struct RecvBatch {
    data: Box<[u8]>,
    slot_size: usize,
    addresses: Box<[SocketAddr]>,
    lengths: Box<[usize]>,
}

impl RecvBatch {
    pub fn new(max_packet_size: usize, capacity: usize) -> Self {
        let slot_size = max_packet_size.clamp(128, MAX_DATAGRAM);
        Self {
            data: vec![0u8; slot_size * capacity].into_boxed_slice(),
            slot_size,
            addresses: vec![SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)); capacity].into_boxed_slice(),
            lengths: vec![0; capacity].into_boxed_slice(),
        }
    }

    #[inline]
    pub fn slot_mut(&mut self, index: usize) -> &mut [u8] {
        let offset = index * self.slot_size;
        &mut self.data[offset..offset + self.slot_size]
    }

    #[inline]
    pub fn slot(&self, index: usize) -> &[u8] {
        let offset = index * self.slot_size;
        &self.data[offset..offset + self.slot_size]
    }

    #[inline]
    pub fn slot_len(&self, index: usize) -> usize {
        self.lengths[index]
    }

    #[inline]
    pub fn set_len(&mut self, index: usize, len: usize) {
        self.lengths[index] = len;
    }

    #[inline]
    pub fn address(&self, index: usize) -> SocketAddr {
        self.addresses[index]
    }

    #[inline]
    pub fn set_address(&mut self, index: usize, address: SocketAddr) {
        self.addresses[index] = address;
    }

    #[inline]
    pub fn capacity(&self) -> usize {
        self.addresses.len()
    }
}

#[derive(Clone, Default)]
pub struct StopFlag(Arc<AtomicBool>);

impl StopFlag {
    pub fn new() -> Self {
        Self::default()
    }

    #[inline]
    pub fn is_stopped(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }

    #[inline]
    pub fn stop(&self) {
        self.0.store(true, Ordering::Release);
    }
}

pub struct DatagramSocket {
    socket: Socket,
}

impl DatagramSocket {
    pub fn bind_dual_stack(
        port: u16,
        recv_buffer: Option<usize>,
        send_buffer: Option<usize>,
    ) -> io::Result<Self> {
        let socket = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP))?;
        socket.set_only_v6(false)?;
        if let Some(size) = recv_buffer {
            let _ = socket.set_recv_buffer_size(size);
        }
        if let Some(size) = send_buffer {
            let _ = socket.set_send_buffer_size(size);
        }
        socket.set_nonblocking(true)?;
        let addr: SocketAddr = SocketAddr::from((Ipv6Addr::UNSPECIFIED, port));
        socket.bind(&addr.into())?;
        Ok(Self { socket })
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket
            .local_addr()?
            .as_socket()
            .ok_or_else(|| io::Error::other("socket has no IP address"))
    }

    pub fn raw(&self) -> &Socket {
        &self.socket
    }
}

pub const IDLE_POLL: Duration = Duration::from_millis(20);

pub trait DatagramIo {
    fn poll(&mut self, timeout: Duration) -> io::Result<()>;
    fn recv_batch(&mut self, rx: &mut RecvBatch) -> io::Result<usize>;
    fn send_batch(&mut self, tx: &mut SendBatch) -> io::Result<usize>;
}

#[cfg(target_os = "macos")]
pub use darwin::Backend;
#[cfg(target_os = "linux")]
pub use linux::Backend;
#[cfg(windows)]
pub use windows::Backend;

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
impl DatagramIo for Backend {
    fn poll(&mut self, timeout: Duration) -> io::Result<()> {
        Backend::poll(self, timeout)
    }

    fn recv_batch(&mut self, rx: &mut RecvBatch) -> io::Result<usize> {
        Backend::recv_batch(self, rx)
    }

    fn send_batch(&mut self, tx: &mut SendBatch) -> io::Result<usize> {
        Backend::send_batch(self, tx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn send_batch_wraps_and_reports_full() {
        let mut batch = SendBatch::new(256, 2);
        let target: SocketAddr = "127.0.0.1:1000".parse().unwrap();
        assert!(batch.push(b"a", target));
        assert!(batch.push(b"bc", target));
        assert!(batch.is_full());
        assert!(!batch.push(b"def", target));
        assert_eq!(batch.get(0), (&b"a"[..], target));
        assert_eq!(batch.get(1), (&b"bc"[..], target));
        batch.clear();
        assert!(batch.is_empty());
        assert!(batch.push(b"reset", target));
    }

    #[test]
    fn send_batch_rejects_oversized_datagram() {
        let mut batch = SendBatch::new(128, 4);
        let target: SocketAddr = "127.0.0.1:1000".parse().unwrap();
        assert!(!batch.push(&[0u8; 129], target));
        assert!(!batch.is_full());
        assert!(batch.is_empty());
    }
}
