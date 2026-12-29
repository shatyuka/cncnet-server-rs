//! CnCNet tunnel protocol V2 packet layout.
//!
//! ```text
//! relay: [sender: i16 BE][receiver: i16 BE][opaque payload...]
//! ```

use crate::config::V2_HEADER_LEN;

pub const MAX_LOBBY_CLIENTS: i32 = 8;
pub const MIN_LOBBY_CLIENTS: i32 = 2;
pub const CLIENT_ID_BOUND: u32 = 32767;
pub const MAX_V2_CLIENTS: usize = (CLIENT_ID_BOUND - 1) as usize;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    pub sender_id: u16,
    pub receiver_id: u16,
}

impl Header {
    #[inline]
    pub fn parse(buf: &[u8]) -> Option<Self> {
        if buf.len() < V2_HEADER_LEN {
            return None;
        }
        Some(Self {
            sender_id: u16::from_be_bytes([buf[0], buf[1]]),
            receiver_id: u16::from_be_bytes([buf[2], buf[3]]),
        })
    }
}
