// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Feature-independent RFC 6455 server WebSocket handshake and frame codec.
use std::io;

use aws_lc_rs::digest::{SHA1_FOR_LEGACY_USE_ONLY, digest};
use base64ct::{Base64, Encoding};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const MAX_WS_INBOUND_FRAME: usize = 64 * 1024;

pub(super) const OP_TEXT: u8 = 0x1;
pub(super) const OP_CLOSE: u8 = 0x8;
pub(super) const OP_PING: u8 = 0x9;
pub(super) const OP_PONG: u8 = 0xA;

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) enum WsClientFrame {
    Text(Vec<u8>),
    Binary(Vec<u8>),
    Ping(Vec<u8>),
    Pong(Vec<u8>),
    Close,
    Eof,
}

#[must_use]
pub(super) fn websocket_accept(key: &str) -> String {
    let mut input = Vec::with_capacity(key.len() + WS_GUID.len());
    input.extend_from_slice(key.as_bytes());
    input.extend_from_slice(WS_GUID.as_bytes());
    let sha1 = digest(&SHA1_FOR_LEGACY_USE_ONLY, &input);
    Base64::encode_string(sha1.as_ref())
}

pub(super) async fn send_upgrade_101<T: AsyncWrite + Unpin>(
    io: &mut T,
    sec_key: &str,
    extra_headers: &[(String, String)],
) -> io::Result<()> {
    let accept = websocket_accept(sec_key);
    let mut response = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n"
    );
    for (name, val) in extra_headers {
        response.push_str(name);
        response.push_str(": ");
        response.push_str(val);
        response.push_str("\r\n");
    }
    response.push_str("\r\n");
    io.write_all(response.as_bytes()).await?;
    io.flush().await
}

pub(super) async fn write_server_frame<T: AsyncWrite + Unpin>(
    io: &mut T,
    opcode: u8,
    payload: &[u8],
) -> io::Result<()> {
    let mut hdr = Vec::with_capacity(10);
    hdr.push(0x80 | (opcode & 0x0f));
    if let Ok(len8) = u8::try_from(payload.len())
        && len8 < 126
    {
        hdr.push(len8);
    } else if let Ok(len16) = u16::try_from(payload.len()) {
        hdr.push(126);
        hdr.extend_from_slice(&len16.to_be_bytes());
    } else {
        hdr.push(127);
        hdr.extend_from_slice(&u64::try_from(payload.len()).unwrap_or(u64::MAX).to_be_bytes());
    }
    io.write_all(&hdr).await?;
    if !payload.is_empty() {
        io.write_all(payload).await?;
    }
    io.flush().await
}

pub(super) async fn read_client_frame<T: AsyncRead + Unpin>(
    io: &mut T,
    prebuf: &mut Vec<u8>,
) -> io::Result<WsClientFrame> {
    let mut two = [0u8; 2];
    if !read_exact_prebuf(io, prebuf, &mut two).await? {
        return Ok(WsClientFrame::Eof);
    }
    let fin = (two[0] & 0x80) != 0;
    let opcode = two[0] & 0x0f;
    let masked = (two[1] & 0x80) != 0;
    if !masked {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "client WebSocket frames must be masked",
        ));
    }
    let len_code = two[1] & 0x7f;
    let payload_len = match len_code {
        126 => {
            let mut b = [0u8; 2];
            if !read_exact_prebuf(io, prebuf, &mut b).await? {
                return Ok(WsClientFrame::Eof);
            }
            usize::from(u16::from_be_bytes(b))
        }
        127 => {
            let mut b = [0u8; 8];
            if !read_exact_prebuf(io, prebuf, &mut b).await? {
                return Ok(WsClientFrame::Eof);
            }
            let len64 = u64::from_be_bytes(b);
            usize::try_from(len64).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "WebSocket frame exceeds usize")
            })?
        }
        n => usize::from(n),
    };
    if payload_len > MAX_WS_INBOUND_FRAME {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "client WebSocket frame exceeds size bound",
        ));
    }
    let mut mask = [0u8; 4];
    if !read_exact_prebuf(io, prebuf, &mut mask).await? {
        return Ok(WsClientFrame::Eof);
    }
    let mut payload = vec![0u8; payload_len];
    if payload_len > 0 && !read_exact_prebuf(io, prebuf, &mut payload).await? {
        return Ok(WsClientFrame::Eof);
    }
    for (b, m) in payload.iter_mut().zip(mask.iter().copied().cycle()) {
        *b ^= m;
    }
    if !fin && matches!(opcode, OP_PING | OP_PONG | OP_CLOSE) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "control frame must not be fragmented",
        ));
    }
    Ok(match opcode {
        OP_CLOSE => WsClientFrame::Close,
        OP_PING => WsClientFrame::Ping(payload),
        OP_PONG => WsClientFrame::Pong(payload),
        OP_TEXT => WsClientFrame::Text(payload),
        _ => WsClientFrame::Binary(payload),
    })
}

async fn read_exact_prebuf<T: AsyncRead + Unpin>(
    io: &mut T,
    prebuf: &mut Vec<u8>,
    dst: &mut [u8],
) -> io::Result<bool> {
    if dst.is_empty() {
        return Ok(true);
    }
    let from_pre = prebuf.len().min(dst.len());
    if from_pre > 0 {
        if let (Some(dst_head), Some(pre_head)) = (dst.get_mut(..from_pre), prebuf.get(..from_pre)) {
            dst_head.copy_from_slice(pre_head);
        }
        prebuf.drain(..from_pre);
    }
    if let Some(rem) = dst.get_mut(from_pre..)
        && !rem.is_empty()
    {
        match io.read_exact(rem).await {
            Ok(_) => Ok(true),
            Err(e) if from_pre == 0 && e.kind() == io::ErrorKind::UnexpectedEof => Ok(false),
            Err(e) => Err(e),
        }
    } else {
        Ok(true)
    }
}
