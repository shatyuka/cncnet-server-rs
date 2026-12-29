//! Wire formats of the CnCNet tunnel protocols.

pub mod stun;
pub mod v2;
pub mod v3;

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Endpoint {
    pub ip: IpAddr,
    pub port: u16,
}

/// Maps IPv4-mapped IPv6 addresses to IPv4.
#[inline]
pub fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        other => other,
    }
}

impl Endpoint {
    #[inline]
    pub fn new(ip: IpAddr, port: u16) -> Self {
        Self { ip, port }
    }

    #[inline]
    pub fn from_socket_addr(addr: SocketAddr) -> Self {
        Self {
            ip: normalize_ip(addr.ip()),
            port: addr.port(),
        }
    }

    #[inline]
    pub fn is_usable(&self) -> bool {
        if self.port == 0 {
            return false;
        }
        match self.ip {
            IpAddr::V4(v4) => {
                !v4.is_loopback() && !v4.is_unspecified() && !v4.is_broadcast() && v4 != Ipv4Addr::BROADCAST
            }
            IpAddr::V6(v6) => !v6.is_loopback() && !v6.is_unspecified() && v6 != Ipv6Addr::UNSPECIFIED,
        }
    }
}
