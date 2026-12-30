//! Synchronous, batched datagram transport.

use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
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
        // One byte beyond the accepted limit makes an oversized datagram
        // distinguishable by length even if the OS reports no truncation flag.
        let slot_size = max_packet_size.saturating_add(1).clamp(1, MAX_DATAGRAM);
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
    dual_stack: bool,
}

impl DatagramSocket {
    /// Binds a dual-stack UDP socket, falling back to IPv4-only when IPv6 is unavailable.
    pub fn bind(port: u16, recv_buffer: Option<usize>, send_buffer: Option<usize>) -> io::Result<Self> {
        let socket = match Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP)) {
            Ok(socket) => socket,
            Err(err) if should_fallback_to_ipv4(&err) => {
                tracing::warn!(
                    target: "cncnet_server::transport",
                    error = %err,
                    "IPv6 is unavailable; falling back to IPv4-only UDP bind"
                );
                return Self::bind_ipv4_only_logged(port, recv_buffer, send_buffer);
            }
            Err(err) => return Err(err),
        };
        // Some kernels report the IPv6 stack at socket creation but reject the
        // dual-stack toggle or the wildcard bind when IPv6 is disabled.
        if let Err(err) = socket.set_only_v6(false) {
            if should_fallback_to_ipv4(&err) {
                tracing::warn!(
                    target: "cncnet_server::transport",
                    error = %err,
                    "IPv6 dual-stack is unavailable; falling back to IPv4-only UDP bind"
                );
                return Self::bind_ipv4_only_logged(port, recv_buffer, send_buffer);
            }
            return Err(err);
        }
        match Self::configure(socket, true, port, recv_buffer, send_buffer) {
            Ok(socket) => Ok(socket),
            Err(err) if should_fallback_to_ipv4(&err) => {
                tracing::warn!(
                    target: "cncnet_server::transport",
                    error = %err,
                    "IPv6 dual-stack bind failed; falling back to IPv4-only UDP bind"
                );
                Self::bind_ipv4_only_logged(port, recv_buffer, send_buffer)
            }
            Err(err) => Err(err),
        }
    }

    fn bind_ipv4_only_logged(
        port: u16,
        recv_buffer: Option<usize>,
        send_buffer: Option<usize>,
    ) -> io::Result<Self> {
        Self::bind_ipv4_only(port, recv_buffer, send_buffer).map_err(|v4_err| {
            tracing::warn!(
                target: "cncnet_server::transport",
                error = %v4_err,
                "IPv4-only UDP bind failed after IPv6 fallback"
            );
            v4_err
        })
    }

    pub fn bind_dual_stack(
        port: u16,
        recv_buffer: Option<usize>,
        send_buffer: Option<usize>,
    ) -> io::Result<Self> {
        let socket = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP))?;
        socket.set_only_v6(false)?;
        Self::configure(socket, true, port, recv_buffer, send_buffer)
    }

    fn bind_ipv4_only(port: u16, recv_buffer: Option<usize>, send_buffer: Option<usize>) -> io::Result<Self> {
        let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
        Self::configure(socket, false, port, recv_buffer, send_buffer)
    }

    fn configure(
        socket: Socket,
        dual_stack: bool,
        port: u16,
        recv_buffer: Option<usize>,
        send_buffer: Option<usize>,
    ) -> io::Result<Self> {
        if let Some(size) = recv_buffer {
            let _ = socket.set_recv_buffer_size(size);
        }
        if let Some(size) = send_buffer {
            let _ = socket.set_send_buffer_size(size);
        }
        configure_udp_socket(&socket)?;
        socket.set_nonblocking(true)?;
        let addr: SocketAddr = if dual_stack {
            SocketAddr::from((Ipv6Addr::UNSPECIFIED, port))
        } else {
            SocketAddr::from((Ipv4Addr::UNSPECIFIED, port))
        };
        socket.bind(&addr.into())?;
        Ok(Self { socket, dual_stack })
    }

    pub fn is_dual_stack(&self) -> bool {
        self.dual_stack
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

fn configure_udp_socket(socket: &Socket) -> io::Result<()> {
    #[cfg(not(windows))]
    let _ = socket;
    #[cfg(windows)]
    {
        // Windows lets a dual-stack socket bind a port already owned by an
        // IPv4 socket unless exclusive address use is set. Match Unix so a
        // port collision fails startup instead of silently sharing the port.
        socket.set_exclusive_address(true)?;
    }
    Ok(())
}

pub const IDLE_POLL: Duration = Duration::from_millis(20);

/// Whether a failed IPv6 bind means the IPv6 stack is unavailable, in which
/// case an IPv4-only socket may still work. Address-in-use and permission
/// failures are real errors and must not be masked by a fallback.
pub(crate) fn should_fallback_to_ipv4(err: &io::Error) -> bool {
    if matches!(
        err.kind(),
        io::ErrorKind::AddrInUse | io::ErrorKind::PermissionDenied
    ) {
        return false;
    }
    if matches!(
        err.kind(),
        io::ErrorKind::AddrNotAvailable | io::ErrorKind::Unsupported
    ) {
        return true;
    }
    #[cfg(windows)]
    if let Some(code) = err.raw_os_error()
        && (code == windows_sys::Win32::Networking::WinSock::WSAEAFNOSUPPORT
            || code == windows_sys::Win32::Networking::WinSock::WSAEPROTONOSUPPORT
            || code == windows_sys::Win32::Networking::WinSock::WSAEPFNOSUPPORT
            || code == windows_sys::Win32::Networking::WinSock::WSAESOCKTNOSUPPORT)
    {
        return true;
    }
    #[cfg(unix)]
    if let Some(code) = err.raw_os_error()
        && (code == libc::EAFNOSUPPORT || code == libc::EPROTONOSUPPORT)
    {
        return true;
    }
    false
}

pub trait DatagramIo {
    fn poll(&mut self, timeout: Duration) -> io::Result<()>;
    fn recv_batch(&mut self, rx: &mut RecvBatch) -> io::Result<usize>;
    fn send_batch(&mut self, tx: &mut SendBatch) -> io::Result<usize>;
    /// Whether the socket accepts IPv4-mapped IPv6 destinations.
    fn is_dual_stack(&self) -> bool;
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

    fn is_dual_stack(&self) -> bool {
        Backend::is_dual_stack(self)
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

    #[test]
    fn only_ipv6_unavailable_errors_trigger_ipv4_fallback() {
        #[cfg(unix)]
        {
            assert!(should_fallback_to_ipv4(&io::Error::from_raw_os_error(
                libc::EAFNOSUPPORT
            )));
            assert!(should_fallback_to_ipv4(&io::Error::from_raw_os_error(
                libc::EPROTONOSUPPORT
            )));
        }
        assert!(should_fallback_to_ipv4(&io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            "no ipv6",
        )));
        assert!(!should_fallback_to_ipv4(&io::Error::new(
            io::ErrorKind::AddrInUse,
            "in use",
        )));
        assert!(!should_fallback_to_ipv4(&io::Error::new(
            io::ErrorKind::PermissionDenied,
            "denied",
        )));
        assert!(!should_fallback_to_ipv4(&io::Error::new(
            io::ErrorKind::InvalidInput,
            "bad",
        )));
    }

    #[test]
    fn ipv4_only_bind_reports_ipv4_family() {
        let socket = DatagramSocket::bind_ipv4_only(0, None, None).expect("bind ipv4");
        assert!(!socket.is_dual_stack());
        assert!(socket.local_addr().expect("addr").is_ipv4());
    }

    #[test]
    fn dual_stack_bind_reports_ipv6_family() {
        let Ok(socket) = DatagramSocket::bind_dual_stack(0, None, None) else {
            eprintln!("skipping: IPv6 unavailable on this host");
            return;
        };
        assert!(socket.is_dual_stack());
        assert!(socket.local_addr().expect("addr").is_ipv6());
    }

    #[cfg(windows)]
    #[test]
    fn dual_stack_bind_rejects_port_occupied_by_ipv4_socket() {
        let occupied = std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).expect("occupy ipv4 port");
        let port = occupied.local_addr().expect("addr").port();
        let Err(err) = DatagramSocket::bind(port, None, None) else {
            panic!("dual-stack bind must not share a port with an existing IPv4 socket");
        };
        assert_eq!(err.kind(), io::ErrorKind::AddrInUse);
    }

    #[test]
    fn second_dual_stack_bind_reports_port_in_use() {
        let Ok(first) = DatagramSocket::bind(0, None, None) else {
            eprintln!("skipping: IPv6 unavailable on this host");
            return;
        };
        let port = first.local_addr().expect("addr").port();
        let Err(err) = DatagramSocket::bind(port, None, None) else {
            panic!("second bind on the same port must fail");
        };
        assert_eq!(err.kind(), io::ErrorKind::AddrInUse);
    }

    #[test]
    fn addr_not_available_triggers_fallback() {
        assert!(should_fallback_to_ipv4(&io::Error::from_raw_os_error(
            if cfg!(windows) {
                10049
            } else {
                #[cfg(unix)]
                {
                    libc::EADDRNOTAVAIL
                }
                #[cfg(not(unix))]
                {
                    10049
                }
            },
        )));
    }

    #[cfg(windows)]
    #[test]
    fn windows_ipv6_unavailable_codes_trigger_fallback() {
        use windows_sys::Win32::Networking::WinSock::{
            WSAEACCES, WSAEADDRINUSE, WSAEAFNOSUPPORT, WSAEPFNOSUPPORT, WSAEPROTONOSUPPORT,
            WSAESOCKTNOSUPPORT,
        };
        for code in [
            WSAEAFNOSUPPORT,
            WSAEPROTONOSUPPORT,
            WSAEPFNOSUPPORT,
            WSAESOCKTNOSUPPORT,
        ] {
            assert!(should_fallback_to_ipv4(&io::Error::from_raw_os_error(code)));
        }
        for code in [WSAEADDRINUSE, WSAEACCES] {
            assert!(!should_fallback_to_ipv4(&io::Error::from_raw_os_error(code)));
        }
    }
}
