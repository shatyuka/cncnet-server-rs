//! STUN-like NAT traversal request/reply layout used by CnCNet clients.
//!
//! Request:  48 opaque bytes, the first two bytes are the big-endian magic.
//! Reply:    obfuscated peer address and port, clear magic, random padding.
//!
//! ```text
//! IPv4 reply (40 bytes): [ip4 ^ 0x20][port ^ 0x20][0x6696][32 random bytes]
//! IPv6 reply (40 bytes): [ip6 ^ 0x20][port ^ 0x20][0x6696][20 random bytes]
//! ```

pub const MAGIC: u16 = 26262;
pub const REQUEST_LEN: usize = 48;
pub const REPLY_LEN: usize = 40;
pub const XOR_MASK: u8 = 0x20;

#[inline]
pub fn is_request(buf: &[u8]) -> bool {
    buf.len() == REQUEST_LEN && u16::from_be_bytes([buf[0], buf[1]]) == MAGIC
}

/// Builds the 40-byte reply for `ip:port`, filling padding through `random`.
pub fn build_reply(
    ip: std::net::IpAddr,
    port: u16,
    reply: &mut [u8; REPLY_LEN],
    random: impl FnOnce(&mut [u8]),
) -> usize {
    let addr_len = match ip {
        std::net::IpAddr::V4(v4) => {
            reply[..4].copy_from_slice(&v4.octets());
            4
        }
        std::net::IpAddr::V6(v6) => {
            reply[..16].copy_from_slice(&v6.octets());
            16
        }
    };
    let ip_end = addr_len;
    let port_end = ip_end + 2;
    reply[ip_end..port_end].copy_from_slice(&port.to_be_bytes());
    reply[port_end..port_end + 2].copy_from_slice(&MAGIC.to_be_bytes());
    let random_start = port_end + 2;
    for byte in &mut reply[..port_end] {
        *byte ^= XOR_MASK;
    }
    random(&mut reply[random_start..REPLY_LEN]);
    REPLY_LEN
}
