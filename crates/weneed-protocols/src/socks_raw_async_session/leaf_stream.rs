// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Direct exchanges on a single prepared stream. No relay, routing or policy ownership.

use std::io;

use super::RawUploadReady;
use crate::native_socks_transport::{NativeSocksRead, NativeStreamingWrite};

/// One borrowed I/O operation on a prepared stream. Runtime-owned adapters use
/// the same checks and do not have to consume the stream to expose its halves.
pub enum StreamOperation<'a> {
    Read(&'a mut [u8]),
    Write(&'a [u8]),
    FinishUpload,
    CloseSession,
}

impl StreamOperation<'_> {
    /// Execute one operation without changing either half's ownership.
    ///
    /// # Errors
    /// Propagates the stream's error, including cancellation and closure.
    pub async fn execute<R: NativeSocksRead, W: NativeStreamingWrite>(
        self,
        reader: &mut R,
        writer: &mut W,
    ) -> io::Result<usize> {
        match self {
            Self::Read(bytes) => reader.read(bytes).await,
            Self::Write(bytes) => writer.write(bytes).await,
            Self::FinishUpload => {
                writer.finish_upload().await?;
                Ok(0)
            }
            Self::CloseSession => {
                writer.close_session().await?;
                Ok(0)
            }
        }
    }

    // Probes do not run the relay loop. Drive the same lazy WS maintenance
    // future while a read or write is pending, with no detached carrier task.
    async fn on_carrier<R: NativeSocksRead, W: NativeStreamingWrite>(
        self,
        reader: &mut R,
        writer: &mut W,
        #[cfg(feature = "transport-ws")] maintenance: Option<
            &mut crate::ws_transport::WsMaintenance<
                crate::ws_transport::WsClientIo<crate::vless_raw_io::RawIo>,
            >,
        >,
    ) -> io::Result<usize> {
        let transfer = self.execute(reader, writer);
        #[cfg(feature = "transport-ws")]
        if let Some(maintenance) = maintenance {
            return tokio::select! {
                biased;
                result = transfer => result,
                () = maintenance => Err(io::ErrorKind::ConnectionAborted.into()),
            };
        }
        transfer.await
    }
}

/// Byte I/O for non-relay clients such as health checks. Owns the complete
/// session, including any transport maintenance tasks, until the exchange ends.
pub struct LeafStream(Box<RawUploadReady>);

fn guarded() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "a routed session requires its relay owner",
    )
}

impl TryFrom<RawUploadReady> for LeafStream {
    type Error = io::Error;

    fn try_from(ready: RawUploadReady) -> io::Result<Self> {
        match ready {
            RawUploadReady::PolicyGuarded { .. }
            | RawUploadReady::GroupCancelled { .. }
            | RawUploadReady::WithOutbound { .. } => Err(guarded()),
            leaf => Ok(Self(Box::new(leaf))),
        }
    }
}

impl LeafStream {
    async fn transfer(&mut self, operation: StreamOperation<'_>) -> io::Result<usize> {
        match self.0.as_mut() {
            RawUploadReady::Vless(s) => {
                operation
                    .on_carrier(
                        &mut s.reader,
                        &mut s.writer,
                        #[cfg(feature = "transport-ws")]
                        s.maintenance.as_mut(),
                    )
                    .await
            }
            RawUploadReady::Shadowsocks(s) => {
                operation
                    .on_carrier(
                        &mut s.reader,
                        &mut s.writer,
                        #[cfg(feature = "transport-ws")]
                        s.maintenance.as_mut(),
                    )
                    .await
            }
            #[cfg(feature = "transport-anytls")]
            RawUploadReady::AnyTls(s) => operation.execute(&mut s.reader, &mut s.writer).await,
            #[cfg(feature = "transport-hysteria2")]
            RawUploadReady::Hysteria2(s) => operation.execute(&mut s.reader, &mut s.writer).await,
            #[cfg(feature = "transport-tuic")]
            RawUploadReady::Tuic(s) => operation.execute(&mut s.reader, &mut s.writer).await,
            RawUploadReady::External(s) => s.transfer(operation).await,
            RawUploadReady::Reverse(s) => operation.execute(&mut s.reader, &mut s.writer).await,
            RawUploadReady::DetourStream(s) => {
                operation.execute(&mut s.reader, &mut s.writer).await
            }
            RawUploadReady::GroupCancelled { .. }
            | RawUploadReady::WithOutbound { .. }
            | RawUploadReady::PolicyGuarded { .. } => Err(guarded()),
        }
    }

    /// # Errors
    /// Propagates read errors or an invalid byte count. Zero indicates EOF.
    pub async fn read_bytes(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let count = self.transfer(StreamOperation::Read(buffer)).await?;
        if count > buffer.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "proxy read exceeded buffer length",
            ));
        }
        Ok(count)
    }

    /// # Errors
    /// Propagates write errors. A zero or oversized write is a broken stream.
    pub async fn write_all_bytes(&mut self, mut bytes: &[u8]) -> io::Result<()> {
        while !bytes.is_empty() {
            let count = self.transfer(StreamOperation::Write(bytes)).await?;
            if count == 0 {
                return Err(io::Error::new(io::ErrorKind::WriteZero, "proxy write zero"));
            }
            bytes = bytes.get(count..).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "proxy write exceeded buffer length",
                )
            })?;
        }
        Ok(())
    }

    /// Half-closes the outbound write direction (flushing any buffered protocol
    /// terminal, TLS `close_notify`, or stream FIN) while preserving downlink reads.
    ///
    /// # Errors
    /// Propagates write-shutdown errors from the underlying carrier.
    pub async fn finish_write(&mut self) -> io::Result<()> {
        self.transfer(StreamOperation::FinishUpload).await.map(|_| ())
    }

    /// Retires the underlying carrier session after payload exchange completes.
    ///
    /// # Errors
    /// Propagates carrier retirement errors.
    pub async fn close_session(&mut self) -> io::Result<()> {
        self.transfer(StreamOperation::CloseSession).await.map(|_| ())
    }

    /// Gracefully finishes the write side and retires the carrier session.
    ///
    /// # Errors
    /// Returns the first error from finishing the upload or retiring the session.
    pub async fn close_gracefully(&mut self) -> io::Result<()> {
        let upload = self.finish_write().await;
        let close = self.close_session().await;
        upload.and(close)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::socks_raw_async_session::DetourStreamReady;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use weneed_reality_server_flight::CancellationToken;

    fn exchange() -> (RawUploadReady, tokio::io::DuplexStream) {
        let (client, peer) = tokio::io::duplex(3);
        (
            RawUploadReady::DetourStream(DetourStreamReady::new(client, CancellationToken::new())),
            peer,
        )
    }

    #[tokio::test]
    async fn partial_writes_preserve_every_byte_and_eof() {
        let (ready, mut peer) = exchange();
        let mut stream = LeafStream::try_from(ready).expect("standalone carrier");
        tokio::time::timeout(Duration::from_secs(15), async {
            let sender = stream.write_all_bytes(b"longer than the buffer");
            let receiver = async {
                let mut request = [0; 22];
                peer.read_exact(&mut request).await?;
                assert_eq!(&request, b"longer than the buffer");
                peer.write_all(b"OK").await?;
                peer.shutdown().await
            };
            tokio::try_join!(sender, receiver).expect("complete transfer");
            let mut bytes = [0; 2];
            let mut offset = 0;
            while offset < bytes.len() {
                let n = stream
                    .read_bytes(&mut bytes[offset..])
                    .await
                    .expect("response");
                assert_ne!(n, 0, "unexpected EOF in response");
                offset += n;
            }
            assert_eq!(&bytes, b"OK");
            assert_eq!(stream.read_bytes(&mut bytes).await.expect("EOF"), 0);
        })
        .await
        .expect("partial writes must make progress");
    }

    #[test]
    fn rejects_routed_streams_without_removing_policy_ownership() {
        let (ready, _peer) = exchange();
        let guarded = RawUploadReady::PolicyGuarded {
            inner: Box::new(ready),
            admitted: None,
            timeouts: None,
        };
        assert!(
            matches!(LeafStream::try_from(guarded), Err(e) if e.kind() == io::ErrorKind::InvalidInput)
        );
    }

    #[tokio::test]
    async fn graceful_close_propagates_write_eof_before_session_retirement() {
        let (ready, mut peer) = exchange();
        let mut stream = LeafStream::try_from(ready).expect("standalone carrier");
        tokio::time::timeout(Duration::from_secs(15), async {
            let client = async {
                stream.write_all_bytes(b"ping").await?;
                stream.finish_write().await?;
                let mut reply = Vec::new();
                let mut buf = [0u8; 8];
                loop {
                    let n = stream.read_bytes(&mut buf).await?;
                    if n == 0 {
                        break;
                    }
                    reply.extend_from_slice(&buf[..n]);
                }
                assert_eq!(reply, b"pong");
                stream.close_session().await
            };
            let server = async {
                let mut received = Vec::new();
                peer.read_to_end(&mut received).await?;
                assert_eq!(received, b"ping");
                peer.write_all(b"pong").await?;
                peer.shutdown().await
            };
            tokio::try_join!(client, server).expect("graceful half-close exchange");
        })
        .await
        .expect("graceful close must complete promptly");
    }
}
