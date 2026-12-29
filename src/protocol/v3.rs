//! CnCNet tunnel protocol V3 packet layout.
//!
//! ```text
//! relay:   [sender: u32 LE][receiver: u32 LE][opaque payload...]
//! command: [0: u32 LE][0xFFFFFFFF: u32 LE][opcode: u8][sha1: 20]
//! ```

use crate::config::{V3_COMMAND_LEN, V3_HEADER_LEN, V3_MAINTENANCE_OPCODE};

pub const COMMAND_RECEIVER_ID: u32 = u32::MAX;
pub const MAINTENANCE_OPCODE: u8 = V3_MAINTENANCE_OPCODE;
pub const COMMAND_DIGEST_OFFSET: usize = V3_HEADER_LEN + 1;
pub const COMMAND_DIGEST_LEN: usize = 20;

const _: () = assert!(COMMAND_DIGEST_OFFSET + COMMAND_DIGEST_LEN == V3_COMMAND_LEN);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    pub sender_id: u32,
    pub receiver_id: u32,
}

impl Header {
    #[inline]
    pub fn parse(buf: &[u8]) -> Option<Self> {
        if buf.len() < V3_HEADER_LEN {
            return None;
        }
        Some(Self {
            sender_id: u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]),
            receiver_id: u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Command {
    Maintenance,
}

impl Command {
    pub fn parse(opcode: u8) -> Option<Self> {
        match opcode {
            MAINTENANCE_OPCODE => Some(Self::Maintenance),
            _ => None,
        }
    }
}

pub struct CommandFrame<'a> {
    pub command: Option<Command>,
    pub digest: &'a [u8],
}

impl<'a> CommandFrame<'a> {
    #[inline]
    pub fn parse(buf: &'a [u8]) -> Option<Self> {
        if buf.len() < V3_COMMAND_LEN {
            return None;
        }
        let header = Header::parse(buf)?;
        if header.receiver_id != COMMAND_RECEIVER_ID {
            return None;
        }
        let command = Command::parse(buf[V3_HEADER_LEN]);
        let digest = &buf[COMMAND_DIGEST_OFFSET..COMMAND_DIGEST_OFFSET + COMMAND_DIGEST_LEN];
        Some(Self { command, digest })
    }
}

#[inline]
pub fn is_self_send(sender_id: u32, receiver_id: u32) -> bool {
    sender_id == receiver_id && sender_id != 0
}
