// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::io;

use tokio::io::ReadBuf;

use super::WsRole;
use super::handshake::{invalid, random};

pub(super) const MAX_DATA_FRAME: usize = 16 * 1024;
pub(super) const CONTROL_CAPACITY: usize = 8;
pub(super) const POLL_STEPS: usize = 64;

pub(super) fn prefix_len<'a>(parts: impl Iterator<Item = &'a [u8]>, limit: usize) -> usize {
    let mut count = 0;
    for part in parts {
        count += part.len().min(limit - count);
        if count == limit {
            break;
        }
    }
    count
}

pub(super) fn extend_prefix<'a>(
    output: &mut Vec<u8>,
    parts: impl Iterator<Item = &'a [u8]>,
    mut left: usize,
) -> io::Result<()> {
    for part in parts {
        let take = part.len().min(left);
        output.extend_from_slice(&part[..take]);
        left -= take;
        if left == 0 {
            break;
        }
    }
    if left != 0 {
        return Err(invalid("WS source shorter than its declared length"));
    }
    Ok(())
}

#[derive(Clone, Debug)]
pub(super) struct Control {
    pub(super) opcode: u8,
    pub(super) payload: Vec<u8>,
}

impl Control {
    pub(super) fn pong(payload: Vec<u8>) -> Self {
        Self {
            opcode: 10,
            payload,
        }
    }
    pub(super) fn close(payload: Vec<u8>) -> Self {
        Self { opcode: 8, payload }
    }
}

pub(super) struct EncodedFrame {
    pub(super) bytes: Vec<u8>,
    pub(super) position: usize,
    pub(super) opcode: u8,
}

impl EncodedFrame {
    pub(super) fn new(role: WsRole, opcode: u8, payload: &[u8]) -> io::Result<Self> {
        Self::from_parts(role, opcode, std::iter::once(payload), payload.len())
    }

    pub(super) fn binary<'a>(
        role: WsRole,
        parts: impl Iterator<Item = &'a [u8]>,
        length: usize,
    ) -> io::Result<Self> {
        Self::from_parts(role, 2, parts, length)
    }

    fn from_parts<'a>(
        role: WsRole,
        opcode: u8,
        parts: impl Iterator<Item = &'a [u8]>,
        length: usize,
    ) -> io::Result<Self> {
        let size = u16::try_from(length)
            .map_err(|_| invalid("WS encoder payload exceeds u16 frame length"))?;
        let mut bytes = Vec::with_capacity(length + 8);
        bytes.push(0x80 | opcode);
        let masked = role == WsRole::Client;
        let mask_bit = if masked { 0x80 } else { 0 };
        if let Ok(short_len) = u8::try_from(size)
            && short_len < 126
        {
            bytes.push(mask_bit | short_len);
        } else {
            bytes.push(mask_bit | 0x7e);
            bytes.extend_from_slice(&size.to_be_bytes());
        }
        let mut mask = [0_u8; 4];
        if masked {
            random(&mut mask)?;
            bytes.extend_from_slice(&mask);
        }
        let offset = bytes.len();
        extend_prefix(&mut bytes, parts, length)?;
        if masked {
            apply_mask(&mut bytes[offset..], mask);
        }
        Ok(Self {
            bytes,
            position: 0,
            opcode,
        })
    }
}

// The four mask octets repeat in wire order. Explicit conversion on both
// operands keeps the operation independent of host byte order.
fn apply_mask(data: &mut [u8], mask: [u8; 4]) {
    let (blocks, tail) = data.as_chunks_mut::<4>();
    let key = u32::from_le_bytes(mask);
    for block in blocks {
        *block = (u32::from_le_bytes(*block) ^ key).to_le_bytes();
    }
    for (byte, key) in tail.iter_mut().zip(mask) {
        *byte ^= key;
    }
}

#[derive(Clone, Copy, PartialEq)]
enum DataKind {
    Text,
    Binary,
}

pub(super) enum ReadEvent {
    NeedInput,
    NeedApplicationSpace,
    Progress,
    Data,
    Ping(Vec<u8>),
    Pong(Vec<u8>),
    Close(Vec<u8>),
}

pub(super) struct Parser {
    role: WsRole,
    header: [u8; 14],
    header_have: usize,
    header_need: usize,
    payload_active: bool,
    remaining: u64,
    mask_offset: usize,
    mask: [u8; 4],
    opcode: u8,
    fin: bool,
    message: Option<DataKind>,
    utf8: Utf8,
    control: Vec<u8>,
}

impl Parser {
    pub(super) fn new(role: WsRole) -> Self {
        Self {
            role,
            header: [0; 14],
            header_have: 0,
            header_need: 2,
            payload_active: false,
            remaining: 0,
            mask_offset: 0,
            mask: [0; 4],
            opcode: 0,
            fin: false,
            message: None,
            utf8: Utf8::default(),
            control: Vec::with_capacity(125),
        }
    }

    /// Called only after this poll has delivered data. Preserve the complete
    /// next business frame (including its header) for its original reader.
    pub(super) fn buffered_control(&self, input: &[u8]) -> bool {
        if self.payload_active {
            if self.opcode >= 8 {
                return true;
            }
            if self.remaining != 0 {
                return false;
            }
        } else if self.header_have != 0 {
            // A control header started during the same bounded parse.
            return true;
        }
        matches!(input.first(), Some(0x88..=0x8a))
    }

    /// Each call consumes bounded input or performs one state transition.
    pub(super) fn step(
        &mut self,
        input: &[u8],
        output: &mut ReadBuf<'_>,
    ) -> io::Result<(usize, ReadEvent)> {
        if !self.payload_active {
            if self.header_have < self.header_need {
                if input.is_empty() {
                    return Ok((0, ReadEvent::NeedInput));
                }
                let needed = self.header_need.saturating_sub(self.header_have);
                let count = input.len().min(needed);
                let (Some(dst), Some(src)) = (
                    self.header.get_mut(self.header_have..self.header_have + count),
                    input.get(..count),
                ) else {
                    return Err(invalid("WS frame header buffer out of bounds"));
                };
                dst.copy_from_slice(src);
                self.header_have += count;
                if self.header_have == 2 {
                    let length = self.header[1] & 127;
                    self.header_need =
                        2 + match length {
                            126 => 2,
                            127 => 8,
                            _ => 0,
                        } + if self.header[1] & 128 != 0 { 4 } else { 0 };
                }
                return Ok((count, ReadEvent::Progress));
            }
            self.begin_payload()?;
            return Ok((0, ReadEvent::Progress));
        }
        if self.remaining == 0 {
            return self.finish().map(|event| (0, event));
        }
        if self.opcode <= 2 && output.remaining() == 0 {
            return Ok((0, ReadEvent::NeedApplicationSpace));
        }
        if input.is_empty() {
            return Ok((0, ReadEvent::NeedInput));
        }
        let mut count = input
            .len()
            .min(usize::try_from(self.remaining).unwrap_or(usize::MAX));
        if self.opcode <= 2 {
            count = count.min(output.remaining());
        }
        let Some(chunk) = input.get(..count) else {
            return Err(invalid("WS frame payload slice out of bounds"));
        };
        if self.opcode <= 2 && self.message == Some(DataKind::Binary) {
            let consumed = u64::try_from(count)
                .map_err(|_| invalid("WS data size exceeds its frame length"))?;
            let start = output.filled().len();
            output.put_slice(chunk);
            if self.role == WsRole::Server {
                let mut mask = self.mask;
                mask.rotate_left(self.mask_offset);
                apply_mask(&mut output.filled_mut()[start..], mask);
                self.mask_offset = (self.mask_offset + (count & 3)) & 3;
            }
            self.remaining -= consumed;
            return Ok((count, ReadEvent::Data));
        }
        // Text validation can fail mid-fragment. Deliver its valid prefix
        // before the error. Control payloads stay private to the parser.
        for &byte in chunk {
            let value = byte ^ self.mask[self.mask_offset];
            if self.opcode <= 2 {
                if self.message == Some(DataKind::Text) {
                    self.utf8.byte(value)?;
                }
                output.put_slice(&[value]);
            } else {
                self.control.push(value);
            }
            self.mask_offset = (self.mask_offset + 1) & 3;
            self.remaining -= 1;
        }
        Ok((
            count,
            if self.opcode <= 2 {
                ReadEvent::Data
            } else {
                ReadEvent::Progress
            },
        ))
    }

    fn begin_payload(&mut self) -> io::Result<()> {
        let first = self.header[0];
        if first & 0x70 != 0 {
            return Err(invalid("WS RSV bits require an unsupported extension"));
        }
        self.fin = first & 0x80 != 0;
        self.opcode = first & 15;
        if ![0, 1, 2, 8, 9, 10].contains(&self.opcode) {
            return Err(invalid("invalid WS opcode"));
        }
        let masked = self.header[1] & 128 != 0;
        if masked != (self.role == WsRole::Server) {
            return Err(invalid("WS frame masking does not match peer role"));
        }
        let length = self.header[1] & 127;
        let (remaining, mask_start) = match length {
            126 => {
                let value = u64::from(u16::from_be_bytes([self.header[2], self.header[3]]));
                if value < 126 {
                    return Err(invalid("nonminimal WS 16-bit length"));
                }
                (value, 4)
            }
            127 => {
                let len_bytes: [u8; 8] = self
                    .header
                    .get(2..10)
                    .and_then(|slice| slice.try_into().ok())
                    .ok_or_else(|| invalid("WS 64-bit length header truncated"))?;
                let value = u64::from_be_bytes(len_bytes);
                if value <= 65_535 || value >> 63 != 0 {
                    return Err(invalid("invalid or nonminimal WS 64-bit length"));
                }
                (value, 10)
            }
            value => (u64::from(value), 2),
        };
        if self.opcode >= 8 && (!self.fin || remaining > 125) {
            return Err(invalid(
                "WS control frame must be final and at most 125 bytes",
            ));
        }
        match self.opcode {
            0 if self.message.is_none() => {
                return Err(invalid("WS continuation without a fragmented message"));
            }
            1 | 2 => {
                if self.message.is_some() {
                    return Err(invalid("new WS data frame during a fragmented message"));
                }
                self.message = Some(if self.opcode == 1 {
                    DataKind::Text
                } else {
                    DataKind::Binary
                });
                self.utf8 = Utf8::default();
            }
            _ => {}
        }
        self.mask = if masked {
            self.header
                .get(mask_start..mask_start + 4)
                .and_then(|slice| slice.try_into().ok())
                .ok_or_else(|| invalid("WS frame mask header truncated"))?
        } else {
            [0; 4]
        };
        self.remaining = remaining;
        self.mask_offset = 0;
        self.control.clear();
        self.payload_active = true;
        Ok(())
    }

    fn finish(&mut self) -> io::Result<ReadEvent> {
        if self.opcode <= 2 && self.fin {
            if self.message == Some(DataKind::Text) {
                self.utf8.finish()?;
            }
            self.message = None;
        }
        self.payload_active = false;
        self.header_have = 0;
        self.header_need = 2;
        match self.opcode {
            8 => {
                validate_close(&self.control)?;
                Ok(ReadEvent::Close(std::mem::take(&mut self.control)))
            }
            9 => Ok(ReadEvent::Ping(std::mem::take(&mut self.control))),
            10 => Ok(ReadEvent::Pong(std::mem::take(&mut self.control))),
            _ => Ok(ReadEvent::Progress),
        }
    }
}

fn validate_close(payload: &[u8]) -> io::Result<()> {
    if payload.len() == 1 {
        return Err(invalid("WS Close payload cannot have length one"));
    }
    if let Some((code_bytes, reason)) = payload.split_first_chunk::<2>() {
        let code = u16::from_be_bytes(*code_bytes);
        if !((1000..=1014).contains(&code) && ![1004, 1005, 1006].contains(&code)
            || (3000..=4999).contains(&code))
        {
            return Err(invalid("invalid WS Close status code"));
        }
        std::str::from_utf8(reason).map_err(|_| invalid("WS Close reason is not UTF-8"))?;
    }
    Ok(())
}

#[derive(Default)]
struct Utf8 {
    left: u8,
    low: u8,
    high: u8,
}

impl Utf8 {
    fn byte(&mut self, byte: u8) -> io::Result<()> {
        if self.left > 0 {
            if !(self.low..=self.high).contains(&byte) {
                return Err(invalid("invalid UTF-8 WS Text message"));
            }
            self.left -= 1;
            self.low = 0x80;
            self.high = 0xbf;
            return Ok(());
        }
        self.low = 0x80;
        self.high = 0xbf;
        match byte {
            0..=0x7f => {}
            0xc2..=0xdf => self.left = 1,
            0xe0 => {
                self.left = 2;
                self.low = 0xa0;
            }
            0xe1..=0xec | 0xee..=0xef => self.left = 2,
            0xed => {
                self.left = 2;
                self.high = 0x9f;
            }
            0xf0 => {
                self.left = 3;
                self.low = 0x90;
            }
            0xf1..=0xf3 => self.left = 3,
            0xf4 => {
                self.left = 3;
                self.high = 0x8f;
            }
            _ => return Err(invalid("invalid UTF-8 WS Text message")),
        }
        Ok(())
    }
    fn finish(&self) -> io::Result<()> {
        if self.left == 0 {
            Ok(())
        } else {
            Err(invalid("incomplete UTF-8 WS Text message"))
        }
    }
}
