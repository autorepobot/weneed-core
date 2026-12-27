// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Length-prefixed UDP frames on a `VLESS` stream. The progress fields are
//! owned by the association, so polling a reply can never lose a partial read.

use std::borrow::Cow;
use std::io;

use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};

use crate::framed_udp::Channel;

pub(super) struct Framing<R, W> {
    reader: R,
    writer: W,
    prefix: [u8; 2],
    length_read: usize,
    incoming: Vec<u8>,
    body_read: usize,
    outgoing: Vec<u8>,
}

impl<R, W> Framing<R, W> {
    pub(super) fn new(reader: R, writer: W) -> Self {
        Self {
            reader,
            writer,
            prefix: [0; 2],
            length_read: 0,
            incoming: Vec::new(),
            body_read: 0,
            outgoing: Vec::new(),
        }
    }
}

impl<R, W> Channel for Framing<R, W>
where
    R: AsyncRead + Unpin + Send,
    W: AsyncWrite + Unpin + Send,
{
    async fn shutdown(&mut self) -> io::Result<()> {
        self.writer.shutdown().await
    }

    async fn receive(&mut self, _ended: bool) -> io::Result<Option<Cow<'_, [u8]>>> {
        while self.length_read < self.prefix.len() {
            let rest = self
                .prefix
                .get_mut(self.length_read..)
                .ok_or(io::ErrorKind::InvalidData)?;
            let received = self.reader.read(rest).await?;
            if received == 0 {
                return if self.length_read == 0 {
                    Ok(None)
                } else {
                    Err(io::ErrorKind::UnexpectedEof.into())
                };
            }
            self.length_read += received;
        }
        let length = usize::from(u16::from_be_bytes(self.prefix));
        self.incoming.resize(length, 0);
        while self.body_read < length {
            let rest = self
                .incoming
                .get_mut(self.body_read..)
                .ok_or(io::ErrorKind::InvalidData)?;
            let received = self.reader.read(rest).await?;
            if received == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            self.body_read += received;
        }
        self.length_read = 0;
        self.body_read = 0;
        Ok(Some(Cow::Borrowed(&self.incoming)))
    }

    async fn reply(&mut self, payload: &[u8]) -> io::Result<crate::framed_udp::Delivery> {
        if payload.len() > usize::from(u16::MAX) {
            return Ok(crate::framed_udp::Delivery::Rejected);
        }
        self.outgoing.clear();
        weneed_vless_wire::encode_datagram(&mut self.outgoing, payload)
            .map_err(io::Error::other)?;
        self.writer.write_all(&self.outgoing).await?;
        self.writer.flush().await?;
        Ok(crate::framed_udp::Delivery::Sent)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::future::poll_fn;
    use std::task::Poll;

    #[tokio::test]
    async fn datagram_keeps_progress_across_a_reply() {
        let bytes = [0, 4, 0xba, 0xdc, 0x0f, 0xfe];
        for split in 1..bytes.len() {
            let (mut other, stream) = tokio::io::duplex(64);
            let (reader, writer) = tokio::io::split(stream);
            let mut channel = Framing::new(reader, writer);
            other.write_all(&bytes[..split]).await.expect("prefix");
            {
                let mut pending = std::pin::pin!(channel.receive(false));
                poll_fn(|cx| {
                    assert!(pending.as_mut().poll(cx).is_pending());
                    Poll::Ready(())
                })
                .await;
            }
            channel.reply(b"ack").await.expect("interleaved reply");
            let mut reply = [0; 5];
            other.read_exact(&mut reply).await.expect("complete reply");
            assert_eq!(&reply, b"\0\x03ack");
            other.write_all(&bytes[split..]).await.expect("suffix");
            other
                .write_all(&[0, 0, 0, 1, 42])
                .await
                .expect("empty and nonempty frames");
            other.shutdown().await.expect("end");
            let payload = channel
                .receive(false)
                .await
                .expect("resume frame")
                .expect("one frame");
            assert_eq!(payload.as_ref(), &bytes[2..], "interrupted at {split}");
            assert!(
                channel
                    .receive(false)
                    .await
                    .expect("empty")
                    .expect("empty frame")
                    .is_empty()
            );
            assert_eq!(
                channel
                    .receive(false)
                    .await
                    .expect("body")
                    .expect("last frame")
                    .as_ref(),
                &[42]
            );
            assert!(channel.receive(false).await.expect("clean EOF").is_none());
        }
    }

    #[tokio::test]
    async fn an_oversized_addressed_packet_leaves_the_next_length_prefix_intact() {
        use crate::framed_udp::Delivery;
        let mut channel = Framing::new(tokio::io::empty(), Vec::new());
        let oversized = vec![1; usize::from(u16::MAX) + 1];
        assert_eq!(channel.reply(&oversized).await.expect("local rejection"), Delivery::Rejected);
        assert_eq!(channel.reply(b"ok").await.expect("valid frame"), Delivery::Sent);
        assert_eq!(channel.writer, b"\0\x02ok");
    }

    #[tokio::test]
    async fn partial_length_and_truncated_body_are_errors() {
        for bytes in [&[0][..], &[0, 2, 1]] {
            let mut channel = Framing::new(bytes, tokio::io::sink());
            let error = channel.receive(false).await.expect_err("incomplete frame");
            assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
        }
    }
}
