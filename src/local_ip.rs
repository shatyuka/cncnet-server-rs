//! Addresses assigned to the server host.

use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::Arc;

use crate::protocol::normalize_ip;

/// Snapshot of the host's addresses. `discover` always includes loopback;
/// `from_ips` and `default` only match the supplied set.
#[derive(Debug, Clone, Default)]
pub struct LocalIps {
    addrs: Arc<HashSet<IpAddr>>,
}

impl LocalIps {
    pub fn discover() -> Self {
        Self::from_ips(interface_ips().into_iter().chain([
            IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            IpAddr::V6(std::net::Ipv6Addr::LOCALHOST),
        ]))
    }

    pub fn from_ips(ips: impl IntoIterator<Item = IpAddr>) -> Self {
        let addrs = ips.into_iter().map(normalize_ip).collect();
        Self {
            addrs: Arc::new(addrs),
        }
    }

    #[inline]
    pub fn is_local(&self, ip: IpAddr) -> bool {
        let ip = normalize_ip(ip);
        if self.addrs.contains(&ip) {
            return true;
        }
        matches!(ip, IpAddr::V4(v4) if v4.is_loopback() && self.addrs.contains(&IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)))
    }

    pub fn is_empty(&self) -> bool {
        self.addrs.is_empty()
    }

    pub fn addresses(&self) -> impl Iterator<Item = IpAddr> + '_ {
        self.addrs.iter().copied()
    }
}

/// Disabled exemption set: `is_local` never matches.
pub fn disabled() -> LocalIps {
    LocalIps::default()
}

#[cfg(unix)]
fn interface_ips() -> Vec<IpAddr> {
    let Ok(interfaces) = nix::ifaddrs::getifaddrs() else {
        return Vec::new();
    };
    interfaces
        .filter_map(|iface| {
            let addr = iface.address?;
            if let Some(inet) = addr.as_sockaddr_in() {
                return Some(IpAddr::V4(inet.ip()));
            }
            addr.as_sockaddr_in6().map(|inet6| IpAddr::V6(inet6.ip()))
        })
        .collect()
}

#[cfg(windows)]
fn interface_ips() -> Vec<IpAddr> {
    use std::mem::size_of;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::ptr;

    use windows_sys::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, NO_ERROR};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GAA_FLAG_INCLUDE_ALL_INTERFACES, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER,
        GAA_FLAG_SKIP_MULTICAST, GetAdaptersAddresses, IP_ADAPTER_ADDRESSES_LH,
    };
    use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR_IN, SOCKADDR_IN6};

    let flags = GAA_FLAG_INCLUDE_ALL_INTERFACES
        | GAA_FLAG_SKIP_ANYCAST
        | GAA_FLAG_SKIP_MULTICAST
        | GAA_FLAG_SKIP_DNS_SERVER;
    let mut size: u32 = 16 * 1024;
    for _ in 0..4 {
        let mut buffer: Vec<u64> = vec![0; (size as usize).div_ceil(size_of::<u64>())];
        let rc = unsafe {
            GetAdaptersAddresses(
                AF_UNSPEC as u32,
                flags,
                ptr::null(),
                buffer.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>(),
                &mut size,
            )
        };
        if rc == ERROR_BUFFER_OVERFLOW {
            continue;
        }
        if rc != NO_ERROR {
            return Vec::new();
        }
        let mut ips = Vec::new();
        let mut adapter = buffer.as_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
        while !adapter.is_null() {
            let current = unsafe { &*adapter };
            let mut unicast = current.FirstUnicastAddress;
            while !unicast.is_null() {
                let addr = unsafe { &*unicast };
                let socket_addr = addr.Address;
                if !socket_addr.lpSockaddr.is_null() {
                    let family = unsafe { (*socket_addr.lpSockaddr).sa_family };
                    if family == AF_INET && socket_addr.iSockaddrLength >= size_of::<SOCKADDR_IN>() as i32 {
                        let inet = unsafe { &*socket_addr.lpSockaddr.cast::<SOCKADDR_IN>() };
                        let bytes = unsafe { inet.sin_addr.S_un.S_un_b };
                        ips.push(IpAddr::V4(Ipv4Addr::new(
                            bytes.s_b1, bytes.s_b2, bytes.s_b3, bytes.s_b4,
                        )));
                    } else if family == AF_INET6
                        && socket_addr.iSockaddrLength >= size_of::<SOCKADDR_IN6>() as i32
                    {
                        let inet = unsafe { &*socket_addr.lpSockaddr.cast::<SOCKADDR_IN6>() };
                        let octets = unsafe { inet.sin6_addr.u.Byte };
                        ips.push(IpAddr::V6(Ipv6Addr::from(octets)));
                    }
                }
                unicast = addr.Next;
            }
            adapter = current.Next;
        }
        return ips;
    }
    Vec::new()
}

#[cfg(not(any(unix, windows)))]
fn interface_ips() -> Vec<IpAddr> {
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_set_exempts_nothing_and_discover_includes_loopback() {
        let ips = LocalIps::default();
        assert!(!ips.is_local("127.0.0.1".parse().unwrap()));
        assert!(!ips.is_local("::1".parse().unwrap()));
        let discovered = LocalIps::discover();
        assert!(discovered.is_local("127.0.0.1".parse().unwrap()));
        assert!(discovered.is_local("127.1.2.3".parse().unwrap()));
        assert!(!ips.is_local("127.1.2.3".parse().unwrap()));
        assert!(discovered.is_local("::1".parse().unwrap()));
        assert!(discovered.is_local("::ffff:127.0.0.1".parse().unwrap()));
        assert!(!ips.is_local("203.0.113.1".parse().unwrap()));
        assert!(!ips.is_local("2001:db8::1".parse().unwrap()));
        let disabled = disabled();
        assert!(!disabled.is_local("127.0.0.1".parse().unwrap()));
        assert!(disabled.addresses().next().is_none());
    }

    #[test]
    fn interface_addresses_are_local_exactly() {
        let ips = LocalIps::from_ips([
            "192.0.2.10".parse().unwrap(),
            "2001:db8:1:2::1".parse().unwrap(),
            "::ffff:198.51.100.7".parse().unwrap(),
            "::ffff:127.0.0.1".parse().unwrap(),
        ]);
        assert!(ips.is_local("192.0.2.10".parse().unwrap()));
        assert!(ips.is_local("::ffff:192.0.2.10".parse().unwrap()));
        assert!(ips.is_local("198.51.100.7".parse().unwrap()));
        assert!(ips.is_local("2001:db8:1:2::1".parse().unwrap()));
        assert!(ips.is_local("127.0.0.1".parse().unwrap()));
        assert!(!ips.is_local("::1".parse().unwrap()));
        assert!(!ips.is_local("192.0.2.11".parse().unwrap()));
        assert!(!ips.is_local("2001:db8:1:2::2".parse().unwrap()));
    }
}
