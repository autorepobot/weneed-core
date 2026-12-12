// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::common;
use std::io;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
pub const LONG: u64 = 1 << 31;
pub const BYTES: usize = 4096;
pub fn logical(ordinal: usize, long: bool) -> io::Result<u64> {
    if ordinal > 1024 {
        return Err(io::Error::other("persistence session bound"));
    }
    Ok((1_u64 << 32)
        | u64::try_from(ordinal).map_err(io::Error::other)?
        | if long { LONG } else { 0 })
}
pub fn is_long(id: u64) -> bool {
    id & LONG != 0
}
fn bytes(id: u64, sequence: u64, download: bool) -> io::Result<Vec<u8>> {
    let mut bytes = vec![0; BYTES];
    common::fill(&mut bytes, 0, id, BYTES, BYTES, download)?;
    let seq = sequence.to_le_bytes();
    for (i, byte) in bytes.iter_mut().enumerate().skip(16) {
        *byte ^= seq[i % 8];
    }
    Ok(bytes)
}
pub async fn send<W: AsyncWrite + Unpin>(
    writer: &mut W,
    id: u64,
    sequence: u64,
    download: bool,
) -> io::Result<()> {
    writer.write_all(&bytes(id, sequence, download)?).await?;
    writer.flush().await
}
pub async fn receive<R: AsyncRead + Unpin>(
    reader: &mut R,
    id: u64,
    sequence: u64,
    download: bool,
    first: Option<[u8; 16]>,
) -> io::Result<()> {
    let mut data = vec![0; BYTES];
    let offset = if let Some(first) = first {
        data[..16].copy_from_slice(&first);
        16
    } else {
        0
    };
    reader.read_exact(&mut data[offset..]).await?;
    if data != bytes(id, sequence, download)? {
        return Err(io::Error::other("persistence frame identity/data mismatch"));
    }
    Ok(())
}
pub async fn header<R: AsyncRead + Unpin>(reader: &mut R) -> io::Result<Option<[u8; 16]>> {
    let mut data = [0; 16];
    let mut done = 0;
    while done < 16 {
        let n = reader.read(&mut data[done..]).await?;
        if n == 0 {
            return if done == 0 {
                Ok(None)
            } else {
                Err(io::ErrorKind::UnexpectedEof.into())
            };
        }
        done += n;
    }
    Ok(Some(data))
}
