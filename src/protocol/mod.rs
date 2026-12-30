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

/// Accounting key for per-source limits: IPv4 stays exact, IPv6 shares its /64.
#[inline]
pub fn accounting_key(ip: IpAddr) -> IpAddr {
    match normalize_ip(ip) {
        IpAddr::V6(v6) => {
            let segments = v6.segments();
            // Transition prefixes embed unrelated IPv4 peers in their low bits;
            // keep full addresses so NAT64 users do not share one quota. The
            // tradeoff is that rotating within 6to4/Teredo does not share a /64.
            let transition = (segments[0] == 0x0064 && segments[1] == 0xff9b)
                || segments[0] == 0x2002
                || (segments[0] == 0x2001 && segments[1] == 0x0000);
            if transition {
                return IpAddr::V6(v6);
            }
            IpAddr::V6(Ipv6Addr::new(
                segments[0],
                segments[1],
                segments[2],
                segments[3],
                0,
                0,
                0,
                0,
            ))
        }
        IpAddr::V4(v4) => IpAddr::V4(v4),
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accounting_key_keeps_ipv4_and_groups_ipv6_by_64() {
        let v4: IpAddr = "198.51.100.7".parse().unwrap();
        let mapped: IpAddr = "::ffff:198.51.100.7".parse().unwrap();
        assert_eq!(accounting_key(v4), v4);
        assert_eq!(accounting_key(mapped), v4);
        let first: IpAddr = "2001:db8:1:2:aaaa:bbbb:cccc:dddd".parse().unwrap();
        let second: IpAddr = "2001:db8:1:2:1111:2222:3333:4444".parse().unwrap();
        let other: IpAddr = "2001:db8:1:3::1".parse().unwrap();
        assert_eq!(accounting_key(first), "2001:db8:1:2::".parse::<IpAddr>().unwrap());
        assert_eq!(accounting_key(first), accounting_key(second));
        assert_ne!(accounting_key(first), accounting_key(other));
    }

    #[test]
    fn accounting_key_keeps_transition_prefixes_distinct() {
        let nat64_first: IpAddr = "64:ff9b::198.51.100.7".parse().unwrap();
        let nat64_second: IpAddr = "64:ff9b::203.0.113.20".parse().unwrap();
        assert_eq!(accounting_key(nat64_first), nat64_first);
        assert_ne!(accounting_key(nat64_first), accounting_key(nat64_second));
        let six_to_four: IpAddr = "2002:c633:6407::1".parse().unwrap();
        assert_eq!(accounting_key(six_to_four), six_to_four);
        let teredo: IpAddr = "2001:0:4136:e378::1".parse().unwrap();
        assert_eq!(accounting_key(teredo), teredo);
    }
}
