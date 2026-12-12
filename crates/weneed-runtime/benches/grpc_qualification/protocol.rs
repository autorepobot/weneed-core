// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::io;
use std::time::Duration;

use aws_lc_rs::digest::{Context, SHA256};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

use super::common::{self, BUFFER, Config, TARGET_DOMAIN};

pub const MAGIC: &[u8; 8] = b"GRPCQL01";
pub const END: &[u8; 8] = b"GRPCEND1";
pub const END_ACK: &[u8; 8] = b"GRPCEDOK";

#[derive(Clone, Copy)]
pub struct Request {
    pub session: u64,
    pub round: u64,
    pub bytes: usize,
    pub slow_ms: u64,
}

impl Request {
    pub fn header(self) -> io::Result<[u8; 36]> {
        let mut header = [0; 36];
        header[..8].copy_from_slice(MAGIC);
        header[8..16].copy_from_slice(&self.session.to_be_bytes());
        header[16..24].copy_from_slice(&self.round.to_be_bytes());
        let bytes = u32::try_from(self.bytes).map_err(io::Error::other)?;
        header[24..28].copy_from_slice(&bytes.to_be_bytes());
        header[28..32].copy_from_slice(&bytes.to_be_bytes());
        header[32..34].copy_from_slice(
            &u16::try_from(self.slow_ms)
                .map_err(io::Error::other)?
                .to_be_bytes(),
        );
        Ok(header)
    }
}

pub async fn request<R: AsyncRead + Unpin>(reader: &mut R) -> io::Result<Option<Request>> {
    let mut magic = [0; 8];
    reader.read_exact(&mut magic).await?;
    if &magic == END {
        return Ok(None);
    }
    if &magic != MAGIC {
        return Err(common::fail("invalid application header magic"));
    }
    let mut rest = [0; 28];
    reader.read_exact(&mut rest).await?;
    let session = u64::from_be_bytes(rest[..8].try_into().unwrap());
    let round = u64::from_be_bytes(rest[8..16].try_into().unwrap());
    let up = u32::from_be_bytes(rest[16..20].try_into().unwrap());
    let down = u32::from_be_bytes(rest[20..24].try_into().unwrap());
    let slow_ms = u64::from(u16::from_be_bytes(rest[24..26].try_into().unwrap()));
    if up == 0 || up > 256 * 1024 || up != down || slow_ms > 20 || rest[26..] != [0, 0] {
        return Err(common::fail("application round outside registered bounds"));
    }
    Ok(Some(Request {
        session,
        round,
        bytes: usize::try_from(up).unwrap(),
        slow_ms,
    }))
}

fn byte_at(offset: usize, request: Request, direction: u64) -> u8 {
    let value = (u64::try_from(offset).unwrap() * 31
        + request.session.wrapping_mul(17) % 251
        + request.round.wrapping_mul(13) % 251
        + direction * 73)
        % 251;
    u8::try_from(value).unwrap()
}

pub async fn send<W: AsyncWrite + Unpin>(
    writer: &mut W,
    request: Request,
    direction: u64,
) -> io::Result<[u8; 32]> {
    let mut digest = Context::new(&SHA256);
    let mut buffer = vec![0; BUFFER];
    let mut offset = 0;
    while offset < request.bytes {
        let limit = if request.slow_ms == 0 { BUFFER } else { 4096 };
        let count = (request.bytes - offset).min(limit);
        for (index, byte) in buffer[..count].iter_mut().enumerate() {
            *byte = byte_at(offset + index, request, direction);
        }
        writer.write_all(&buffer[..count]).await?;
        digest.update(&buffer[..count]);
        offset += count;
        if request.slow_ms != 0 {
            tokio::time::sleep(Duration::from_millis(request.slow_ms)).await;
        }
    }
    writer.flush().await?;
    Ok(digest.finish().as_ref().try_into().unwrap())
}

pub async fn receive<R: AsyncRead + Unpin>(
    reader: &mut R,
    request: Request,
    direction: u64,
) -> io::Result<[u8; 32]> {
    let mut digest = Context::new(&SHA256);
    let mut buffer = vec![0; BUFFER];
    let mut offset = 0;
    while offset < request.bytes {
        let limit = if request.slow_ms == 0 { BUFFER } else { 4096 };
        let count = (request.bytes - offset).min(limit);
        reader.read_exact(&mut buffer[..count]).await?;
        if buffer[..count]
            .iter()
            .enumerate()
            .any(|(index, byte)| *byte != byte_at(offset + index, request, direction))
        {
            return Err(common::fail("application bytes differed"));
        }
        digest.update(&buffer[..count]);
        offset += count;
        if request.slow_ms != 0 {
            tokio::time::sleep(Duration::from_millis(request.slow_ms)).await;
        }
    }
    Ok(digest.finish().as_ref().try_into().unwrap())
}

pub fn receipt(request: Request, up: &[u8; 32], down: &[u8; 32]) -> serde_json::Value {
    serde_json::json!({"session":request.session,"round":request.round,"up":request.bytes,"down":request.bytes,"up_sha256":hex(up),"down_sha256":hex(down),"slow_ms":request.slow_ms})
}

pub fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(output, "{byte:02x}").unwrap();
    }
    output
}

pub async fn socks(config: &Config) -> io::Result<TcpStream> {
    let mut socket = TcpStream::connect(config.socks).await?;
    socket.set_nodelay(true)?;
    socket.write_all(&[5, 1, 0]).await?;
    let mut method = [0; 2];
    socket.read_exact(&mut method).await?;
    if method != [5, 0] {
        return Err(common::fail("SOCKS method rejected"));
    }
    let mut request = vec![5, 1, 0, 3, u8::try_from(TARGET_DOMAIN.len()).unwrap()];
    request.extend_from_slice(TARGET_DOMAIN.as_bytes());
    request.extend_from_slice(&config.target.port().to_be_bytes());
    socket.write_all(&request).await?;
    let mut reply = [0; 4];
    socket.read_exact(&mut reply).await?;
    if reply[..3] != [5, 0, 0] {
        return Err(common::fail(format!(
            "SOCKS request rejected: {}",
            reply[1]
        )));
    }
    let tail = match reply[3] {
        1 => 6,
        4 => 18,
        3 => usize::from(socket.read_u8().await?) + 2,
        _ => return Err(common::fail("invalid SOCKS response type")),
    };
    socket.read_exact(&mut vec![0; tail]).await?;
    Ok(socket)
}
