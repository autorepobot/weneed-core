// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! The transport reader and writer must share a task waker. Their owner also
//! owns the lifetime of both futures, including a blocked read after write EOF.

use super::{ClientStreamReader, ClientStreamWriter, ServerStreamReader, ServerStreamWriter};
use crate::socks_raw_async_session::AsyncRawSocksSessionTermination as Termination;
use crate::{AsyncSocksSessionError, SocksRelayDirection, SocksRelayOperation, SocksSessionError};
use std::io;
use std::pin::Pin;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream};
use weneed_reality_server_flight::CancellationToken;
use weneed_stream_transport::sing_mux::{SingMuxClientSession, SingMuxProtocol};

#[path = "bridge/progress.rs"]
mod progress;
use progress::{BridgeStream, Progress};

type Transfer = Pin<Box<dyn Future<Output = io::Result<()>> + Send>>;

struct Driver {
    read: Transfer,
    write: Transfer,
    progress: Progress,
}

trait PayloadReader: Send + 'static {
    fn receive(&mut self, out: &mut [u8]) -> impl Future<Output = io::Result<usize>> + Send;
}

trait PayloadWriter: Send + 'static {
    fn send(&mut self, data: &[u8]) -> impl Future<Output = io::Result<()>> + Send;
    fn finish(&mut self) -> impl Future<Output = io::Result<()>> + Send;
}

impl<R: AsyncRead + Unpin + Send + 'static> PayloadReader for ClientStreamReader<R> {
    async fn receive(&mut self, out: &mut [u8]) -> io::Result<usize> {
        self.read_payload(out).await
    }
}

impl<R: AsyncRead + Unpin + Send + 'static> PayloadReader for ServerStreamReader<R> {
    async fn receive(&mut self, out: &mut [u8]) -> io::Result<usize> {
        self.read_payload(out).await
    }
}

impl<W: AsyncWrite + Unpin + Send + 'static> PayloadWriter for ClientStreamWriter<W> {
    async fn send(&mut self, data: &[u8]) -> io::Result<()> {
        self.write_payload(data).await
    }
    async fn finish(&mut self) -> io::Result<()> {
        self.shutdown().await
    }
}

impl<W: AsyncWrite + Unpin + Send + 'static> PayloadWriter for ServerStreamWriter<W> {
    async fn send(&mut self, data: &[u8]) -> io::Result<()> {
        self.write_payload(data).await
    }
    async fn finish(&mut self) -> io::Result<()> {
        self.shutdown().await
    }
}

fn pair(mut reader: impl PayloadReader, mut writer: impl PayloadWriter) -> (DuplexStream, Driver) {
    let (stream, bridge) = tokio::io::duplex(64 * 1024);
    let (mut input, mut output) = tokio::io::split(bridge);
    let progress = Progress::default();
    let incoming = progress.clone();
    let outgoing = progress.writer();
    let read = Box::pin(async move {
        let mut buffer = vec![0; 32 * 1024];
        loop {
            let count = reader
                .receive(&mut buffer)
                .await
                .map_err(|error| incoming.fail(error))?;
            if count == 0 {
                return output.shutdown().await;
            }
            let payload = buffer.get(..count).ok_or(io::ErrorKind::InvalidData)?;
            output.write_all(payload).await?;
        }
    });
    let write = Box::pin(async move {
        let result = async {
            let mut buffer = vec![0; 32 * 1024];
            loop {
                let count = input.read(&mut buffer).await?;
                if count == 0 {
                    return writer.finish().await;
                }
                writer.send(&buffer[..count]).await?;
                outgoing.sent(count);
            }
        }
        .await;
        outgoing.finish(result)
    });
    (
        stream,
        Driver {
            read,
            write,
            progress,
        },
    )
}

pub struct ClientMuxBridge {
    stream: DuplexStream,
    driver: Driver,
}

impl ClientMuxBridge {
    pub(crate) fn new<R, W>(reader: ClientStreamReader<R>, writer: ClientStreamWriter<W>) -> Self
    where
        R: AsyncRead + Unpin + Send + 'static,
        W: AsyncWrite + Unpin + Send + 'static,
    {
        let (stream, driver) = pair(reader, writer);
        Self { stream, driver }
    }

    /// Transfer the entire bridge to the session before exposing any substreams.
    ///
    /// # Errors
    /// Returns a transport or multiplexing handshake failure.
    pub async fn connect(
        self,
        protocol: SingMuxProtocol,
        padding: bool,
        cancel: CancellationToken,
    ) -> io::Result<SingMuxClientSession> {
        let Driver {
            read,
            write,
            progress,
        } = self.driver;
        let stream = BridgeStream::new(self.stream, progress.clone(), Some(cancel.clone()));
        let status = progress.clone();
        let driver = async move {
            if let Err(error) = tokio::try_join!(read, write) {
                // Signal the failure through the I/O view before revoking the
                // session. Cancelling first can mask a failed physical flush.
                status.record(error);
            }
            Ok(())
        };
        SingMuxClientSession::connect_with_driver(stream, protocol, padding, cancel, driver)
            .await
            .map_err(|error| progress.error().unwrap_or(error))
    }
}

pub(crate) struct ServerBridge(Driver);

pub(crate) fn server_bridge<R, W>(
    reader: ServerStreamReader<R>,
    writer: ServerStreamWriter<W>,
) -> (DuplexStream, ServerBridge)
where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    let (stream, driver) = pair(reader, writer);
    (stream, ServerBridge(driver))
}

fn read_error(kind: io::ErrorKind) -> AsyncSocksSessionError {
    SocksSessionError::RelayIo {
        direction: SocksRelayDirection::Uplink,
        operation: SocksRelayOperation::Read,
        kind,
    }
    .into()
}

fn write_error(kind: io::ErrorKind) -> AsyncSocksSessionError {
    SocksSessionError::RelayIo {
        direction: SocksRelayDirection::Downlink,
        operation: SocksRelayOperation::Write,
        kind,
    }
    .into()
}

impl ServerBridge {
    pub(crate) fn track_writes(&self, stream: DuplexStream) -> BridgeStream {
        BridgeStream::new(stream, self.0.progress.clone(), None)
    }

    pub(crate) async fn serve(
        self,
        application: impl Future<Output = Result<Termination, AsyncSocksSessionError>>,
        cancel: &CancellationToken,
        drain: Duration,
    ) -> Result<Termination, AsyncSocksSessionError> {
        let Driver {
            mut read,
            mut write,
            ..
        } = self.0;
        let mut read_done = false;
        let mut write_done = false;
        let mut application = Box::pin(application);
        let result = loop {
            tokio::select! {
                biased;
                () = cancel.cancelled() => return Ok(Termination::Cancelled),
                result = &mut application => break result?,
                result = &mut read, if !read_done => {
                    result.map_err(|e| read_error(e.kind()))?;
                    read_done = true;
                }
                result = &mut write, if !write_done => {
                    result.map_err(|e| write_error(e.kind()))?;
                    write_done = true;
                }
            }
        };
        drop(application);
        drop(read);
        // The application may have queued a final reply before returning. Deliver
        // that suffix, but never wait on the remote read half to release the socket.
        if !write_done && result != Termination::Cancelled {
            tokio::select! {
                biased;
                () = cancel.cancelled() => return Ok(Termination::Cancelled),
                done = tokio::time::timeout(drain, write) => {
                    done.map_err(|_| write_error(io::ErrorKind::TimedOut))?
                        .map_err(|e| write_error(e.kind()))?;
                }
            }
        }
        Ok(result)
    }
}
