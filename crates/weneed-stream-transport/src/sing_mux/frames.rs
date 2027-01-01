// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Framing rules shared by the session driver and its logical streams.
use super::wire::{
    SMUX_CMD_FIN, SMUX_CMD_NOP, SMUX_CMD_PSH, SMUX_CMD_SYN, SMUX_CMD_UPD, SMUX_DEFAULT_WINDOW,
    SMUX_HEADER_LEN, SMUX_MAX_FRAME_SIZE, SMUX_VERSION_1, SMUX_VERSION_2, YAMUX_FLAG_ACK,
    YAMUX_FLAG_FIN, YAMUX_FLAG_RST, YAMUX_FLAG_SYN, YAMUX_HEADER_LEN, YAMUX_INITIAL_WINDOW,
    YAMUX_MAX_FRAME_SIZE, YAMUX_TYPE_DATA, YAMUX_TYPE_PING, YAMUX_TYPE_WINDOW_UPDATE,
    YAMUX_VERSION,
};
use bytes::{BufMut, Bytes, BytesMut};
use std::io;
use tokio::io::{AsyncRead, AsyncReadExt};

#[cfg(test)]
mod queued_payload_tests;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Framing {
    SmuxV1,
    SmuxV2,
    Yamux,
}

impl Framing {
    pub(super) const fn max_payload(self) -> usize {
        match self {
            Self::SmuxV1 | Self::SmuxV2 => SMUX_MAX_FRAME_SIZE,
            Self::Yamux => YAMUX_MAX_FRAME_SIZE,
        }
    }

    fn smux(self, cmd: u8, sid: u32, payload: &[u8]) -> Bytes {
        self.smux_buffer(cmd, sid, payload).into()
    }

    fn smux_buffer(self, cmd: u8, sid: u32, payload: &[u8]) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(SMUX_HEADER_LEN + payload.len());
        bytes.put_u8(if self == Self::SmuxV2 {
            SMUX_VERSION_2
        } else {
            SMUX_VERSION_1
        });
        bytes.put_u8(cmd);
        // A data payload is capped at 32 KiB. The only other body is an eight-byte UPD.
        bytes.put_u16_le(u16::try_from(payload.len()).unwrap_or(u16::MAX));
        bytes.put_u32_le(sid);
        bytes.extend_from_slice(payload);
        bytes
    }

    pub(super) fn open(self, sid: u32) -> Bytes {
        match self {
            Self::Yamux => yamux(YAMUX_TYPE_WINDOW_UPDATE, YAMUX_FLAG_SYN, sid, 0, &[]),
            _ => self.smux(SMUX_CMD_SYN, sid, &[]),
        }
    }

    pub(super) fn data(self, sid: u32, payload: &[u8]) -> Bytes {
        match self {
            Self::Yamux => yamux(
                YAMUX_TYPE_DATA,
                0,
                sid,
                u32::try_from(payload.len()).unwrap_or(u32::MAX),
                payload,
            ),
            _ => self.smux(SMUX_CMD_PSH, sid, payload),
        }
    }

    pub(super) fn reject(self, sid: u32) -> Bytes {
        match self {
            Self::Yamux => yamux(YAMUX_TYPE_DATA, YAMUX_FLAG_RST, sid, 0, &[]),
            Self::SmuxV1 | Self::SmuxV2 => self.finish(sid),
        }
    }

    pub(super) fn finish(self, sid: u32) -> Bytes {
        match self {
            Self::Yamux => yamux(YAMUX_TYPE_DATA, YAMUX_FLAG_FIN, sid, 0, &[]),
            _ => self.smux(SMUX_CMD_FIN, sid, &[]),
        }
    }

    pub(super) fn update(self, sid: u32, consumed: u32) -> Bytes {
        if self == Self::Yamux {
            yamux(YAMUX_TYPE_WINDOW_UPDATE, 0, sid, consumed, &[])
        } else {
            let mut payload = [0; 8];
            payload[..4].copy_from_slice(&consumed.to_le_bytes());
            payload[4..].copy_from_slice(&SMUX_DEFAULT_WINDOW.to_le_bytes());
            self.smux(SMUX_CMD_UPD, sid, &payload)
        }
    }
}

/// A complete Smux PSH whose bytes are still wholly owned by the queue.
pub(super) struct QueuedPsh {
    framing: Framing,
    bytes: Vec<u8>,
}

impl QueuedPsh {
    pub(super) fn new(framing: Framing, sid: u32, body: &[u8]) -> Self {
        Self {
            framing,
            bytes: framing.smux_buffer(SMUX_CMD_PSH, sid, body),
        }
    }

    pub(super) fn append<'a>(
        &mut self,
        framing: Framing,
        limit: usize,
        incoming: &'a [u8],
    ) -> &'a [u8] {
        if self.framing != framing || limit > SMUX_MAX_FRAME_SIZE {
            return incoming;
        }
        let current = self.bytes.len().saturating_sub(SMUX_HEADER_LEN);
        let remaining = limit.saturating_sub(current);
        let take = remaining.min(incoming.len());
        if take == 0 {
            return incoming;
        }
        let Ok(size) = u16::try_from(current + take) else {
            return incoming;
        };
        let Some(field) = self.bytes.get_mut(2..4) else {
            return incoming;
        };
        field.copy_from_slice(&size.to_le_bytes());
        let (prefix, tail) = incoming.split_at(take);
        let needed = self.bytes.len() + take;
        if self.bytes.capacity() < needed {
            // Grow proportionally for small writes, but never request more
            // than the complete frame. Other streams may own queued tails.
            let target = self
                .bytes
                .capacity()
                .saturating_mul(2)
                .clamp(needed, SMUX_HEADER_LEN + limit);
            self.bytes.reserve_exact(target - self.bytes.len());
        }
        self.bytes.extend_from_slice(prefix);
        tail
    }

    pub(super) fn encoded(&self) -> &[u8] {
        &self.bytes
    }
}

fn yamux(ty: u8, flags: u16, sid: u32, length: u32, data: &[u8]) -> Bytes {
    let mut bytes = BytesMut::with_capacity(YAMUX_HEADER_LEN + data.len());
    bytes.put_u8(YAMUX_VERSION);
    bytes.put_u8(ty);
    bytes.put_u16(flags);
    bytes.put_u32(sid);
    bytes.put_u32(length);
    bytes.extend_from_slice(data);
    bytes.freeze()
}

pub(super) fn acknowledge(sid: u32) -> Bytes {
    yamux(YAMUX_TYPE_WINDOW_UPDATE, YAMUX_FLAG_ACK, sid, 0, &[])
}

pub(super) fn pong(value: u32) -> Bytes {
    yamux(YAMUX_TYPE_PING, YAMUX_FLAG_ACK, 0, value, &[])
}

#[derive(Default)]
pub(super) struct Inbound {
    pub(super) sid: u32,
    // Retirement must distinguish FIN with an optional ACK from unknown flags.
    pub(super) yamux_flags: u16,
    pub(super) syn: bool,
    pub(super) fin: bool,
    pub(super) reset: bool,
    pub(super) data: BytesMut,
    pub(super) credit: Option<Credit>,
}

pub(super) enum Credit {
    Yamux(u32),
    Smux { consumed: u32, window: u32 },
}

pub(super) enum Incoming {
    Stream(Framing, Inbound),
    Ping(u32),
    Ignore,
    End,
}

/// Only EOF before the very first header byte is a clean carrier end.
/// Keep one read for a complete header, including on the hot data path.
async fn read_header(
    rd: &mut (impl AsyncRead + Unpin),
    header: &mut [u8],
) -> io::Result<bool> {
    let count = rd.read(header).await?;
    if count == 0 {
        return Ok(false);
    }
    if count < header.len() {
        rd.read_exact(&mut header[count..]).await?;
    }
    Ok(true)
}

async fn read_payload(rd: &mut (impl AsyncRead + Unpin), length: usize) -> io::Result<BytesMut> {
    let mut payload = BytesMut::zeroed(length);
    if length > 0 {
        rd.read_exact(&mut payload).await?;
    }
    Ok(payload)
}

pub(super) async fn read_smux(
    rd: &mut (impl AsyncRead + Unpin),
    raw_v1_only: bool,
) -> io::Result<Incoming> {
    let mut header = [0; SMUX_HEADER_LEN];
    if !read_header(rd, &mut header).await? {
        return Ok(Incoming::End);
    }
    let version = match header[0] {
        SMUX_VERSION_1 => Framing::SmuxV1,
        SMUX_VERSION_2 if !raw_v1_only => Framing::SmuxV2,
        _ => return Err(io::ErrorKind::InvalidData.into()),
    };
    let cmd = header[1];
    let length = usize::from(u16::from_le_bytes([header[2], header[3]]));
    let sid = u32::from_le_bytes([header[4], header[5], header[6], header[7]]);
    if length > SMUX_MAX_FRAME_SIZE {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut inbound = Inbound {
        sid,
        ..Inbound::default()
    };
    match cmd {
        SMUX_CMD_SYN if length == 0 => inbound.syn = true,
        SMUX_CMD_FIN if length == 0 => inbound.fin = true,
        SMUX_CMD_NOP if length == 0 => return Ok(Incoming::Ignore),
        SMUX_CMD_PSH => inbound.data = read_payload(rd, length).await?,
        SMUX_CMD_UPD if version == Framing::SmuxV2 && length == 8 => {
            inbound.credit = Some(Credit::Smux {
                consumed: rd.read_u32_le().await?,
                window: rd.read_u32_le().await?,
            });
        }
        _ => return Err(io::ErrorKind::InvalidData.into()),
    }
    Ok(Incoming::Stream(version, inbound))
}

pub(super) async fn read_yamux(rd: &mut (impl AsyncRead + Unpin)) -> io::Result<Incoming> {
    let mut header = [0; YAMUX_HEADER_LEN];
    if !read_header(rd, &mut header).await? {
        return Ok(Incoming::End);
    }
    if header[0] != YAMUX_VERSION {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let ty = header[1];
    let flags = u16::from_be_bytes([header[2], header[3]]);
    let sid = u32::from_be_bytes([header[4], header[5], header[6], header[7]]);
    let length = u32::from_be_bytes([header[8], header[9], header[10], header[11]]);
    let mut inbound = Inbound {
        sid,
        yamux_flags: flags,
        syn: flags & YAMUX_FLAG_SYN != 0,
        fin: flags & YAMUX_FLAG_FIN != 0,
        reset: flags & YAMUX_FLAG_RST != 0,
        ..Inbound::default()
    };
    match ty {
        YAMUX_TYPE_PING if inbound.syn && flags & YAMUX_FLAG_ACK == 0 => {
            return Ok(Incoming::Ping(length));
        }
        YAMUX_TYPE_PING => return Ok(Incoming::Ignore),
        YAMUX_TYPE_DATA if length <= YAMUX_INITIAL_WINDOW => {
            inbound.data = read_payload(rd, length as usize).await?;
        }
        YAMUX_TYPE_WINDOW_UPDATE => inbound.credit = Some(Credit::Yamux(length)),
        _ => return Err(io::ErrorKind::InvalidData.into()),
    }
    Ok(Incoming::Stream(Framing::Yamux, inbound))
}
