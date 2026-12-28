// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Feature-independent RFC 6455 server WebSocket handshake and frame codec.
use std::io;

use aws_lc_rs::digest::{SHA1_FOR_LEGACY_USE_ONLY, digest};
use base64ct::{Base64, Encoding};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const MAX_WS_INBOUND_FRAME: usize = 64 * 1024;

#[cfg(test)]
mod tests;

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
    // Event delivery can cancel this future at any await. Leave every wire
    // byte in the connection buffer until an entire frame can be consumed.
    if prebuf.is_empty() && (&mut *io).take(2).read_buf(prebuf).await? == 0 {
        return Ok(WsClientFrame::Eof);
    }
    let [first, second] = read_field(io, prebuf, 0).await?;
    let fin = (first & 0x80) != 0;
    let opcode = first & 0x0f;
    let masked = (second & 0x80) != 0;
    if !masked {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "client WebSocket frames must be masked",
        ));
    }
    let length_code = second & 0x7f;
    if opcode & 0x08 != 0 && (!fin || length_code > 125) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "WebSocket control frames must be final and at most 125 bytes",
        ));
    }
    let (mask_start, payload_len) = match length_code {
        126 => (
            4,
            usize::from(u16::from_be_bytes(read_field(io, prebuf, 2).await?)),
        ),
        127 => {
            let len64 = u64::from_be_bytes(read_field(io, prebuf, 2).await?);
            let len = usize::try_from(len64).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "WebSocket frame exceeds usize")
            })?;
            (10, len)
        }
        n => (2, usize::from(n)),
    };
    if (length_code == 126 && payload_len < 126)
        || (length_code == 127 && u16::try_from(payload_len).is_ok())
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "nonminimal WebSocket payload length",
        ));
    }
    if payload_len > MAX_WS_INBOUND_FRAME {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "client WebSocket frame exceeds size bound",
        ));
    }
    let mask: [u8; 4] = read_field(io, prebuf, mask_start).await?;
    let payload_start = mask_start + mask.len();
    let end = payload_start + payload_len;
    buffer_through(io, prebuf, end).await?;
    let mut payload = if payload_len > 125 {
        // Transfer the large allocation to this frame. An exact read leaves
        // an empty buffer, while an upgrade prefix can include later frames.
        let remaining = prebuf.split_off(end);
        let mut frame = std::mem::replace(prebuf, remaining);
        frame.drain(..payload_start);
        frame
    } else {
        // Keep the connection buffer across ordinary Ping/Pong exchanges.
        prebuf.drain(..end).skip(payload_start).collect()
    };
    for (byte, key) in payload.iter_mut().zip(mask.into_iter().cycle()) {
        *byte ^= key;
    }
    Ok(match opcode {
        OP_CLOSE => WsClientFrame::Close,
        OP_PING => WsClientFrame::Ping(payload),
        OP_PONG => WsClientFrame::Pong(payload),
        OP_TEXT => WsClientFrame::Text(payload),
        _ => WsClientFrame::Binary(payload),
    })
}

async fn read_field<T: AsyncRead + Unpin, const N: usize>(
    io: &mut T,
    prebuf: &mut Vec<u8>,
    offset: usize,
) -> io::Result<[u8; N]> {
    let end = offset + N;
    buffer_through(io, prebuf, end).await?;
    prebuf
        .get(offset..end)
        .and_then(|field| field.try_into().ok())
        .ok_or_else(|| io::ErrorKind::UnexpectedEof.into())
}

async fn buffer_through<T: AsyncRead + Unpin>(
    io: &mut T,
    prebuf: &mut Vec<u8>,
    end: usize,
) -> io::Result<()> {
    let missing = end.saturating_sub(prebuf.len());
    if missing == 0 {
        return Ok(());
    }
    let mut part = io.take(u64::try_from(missing).map_err(io::Error::other)?);
    prebuf
        .try_reserve_exact(missing)
        .map_err(io::Error::other)?;
    while prebuf.len() < end {
        if part.read_buf(prebuf).await? == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
    }
    Ok(())
}
