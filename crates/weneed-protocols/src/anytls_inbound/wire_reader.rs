// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Read the next frame while retiring completed streams.

use std::io;
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::sync::mpsc;
use weneed_anytls_session::{FRAME_HEADER_LEN, FrameHeader};

pub(super) async fn receive<R: AsyncRead + Unpin>(
    reader: &mut R,
    done: &mut mpsc::UnboundedReceiver<u32>,
    mut retire: impl FnMut(u32),
) -> io::Result<Option<(FrameHeader, Vec<u8>)>> {
    let mut header = [0; FRAME_HEADER_LEN];
    // Stream retirement is not a frame boundary. Keep all header and
    // body progress owned by the same read across unrelated notifications.
    let next = read_next_frame(reader, &mut header);
    tokio::pin!(next);
    loop {
        tokio::select! {
            biased;
            Some(sid) = done.recv() => retire(sid),
            frame = &mut next => return frame,
        }
    }
}

async fn read_next_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
    hdr_buf: &mut [u8; FRAME_HEADER_LEN],
) -> io::Result<Option<(FrameHeader, Vec<u8>)>> {
    let read = reader.read(hdr_buf).await?;
    if read == 0 {
        return Ok(None);
    }
    if read < FRAME_HEADER_LEN {
        let suffix = hdr_buf.get_mut(read..).ok_or(io::ErrorKind::InvalidData)?;
        reader.read_exact(suffix).await?;
    }
    let header = FrameHeader::decode(hdr_buf)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err.to_string()))?;
    let mut data = vec![0u8; usize::from(header.data_len)];
    if !data.is_empty() {
        reader.read_exact(&mut data).await?;
    }
    Ok(Some((header, data)))
}
