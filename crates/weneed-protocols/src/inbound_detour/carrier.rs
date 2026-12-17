// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! One loopback pair and one joined driver per internally forwarded UDP association.

use super::DETOUR_UDP_CHANNEL_CAP;
use crate::native_socks_transport::NativeFuture;
use crate::udp_hooks::{
    ProtocolUdpReader, ProtocolUdpWriter, UdpConnection, UdpDispatchError, UdpOpen,
};
use std::future::Future;
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use weneed_reality_server_flight::CancellationToken;
use weneed_stream_transport::proxy_protocol::{DetourUdpPeerMeta, register_detour_udp_peer};

const DRAIN: Duration = Duration::from_secs(2);

pub(super) async fn open<F, Task>(
    source: Option<SocketAddr>,
    route_local: Option<SocketAddr>,
    cancel: &CancellationToken,
    launch: F,
) -> Result<UdpOpen, UdpDispatchError>
where
    F: FnOnce(std::net::UdpSocket, SocketAddr, CancellationToken) -> Result<Task, UdpDispatchError>,
    Task: Future<Output = io::Result<()>> + Send + 'static,
{
    if cancel.is_cancelled() {
        return Err(UdpDispatchError::Dispatch(
            crate::TcpDispatchError::Cancelled,
        ));
    }
    let listener = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
    listener.set_nonblocking(true)?;
    let local = listener.local_addr()?;
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let peer = socket.local_addr()?;
    socket.connect(local).await?;
    if cancel.is_cancelled() {
        return Err(UdpDispatchError::Dispatch(
            crate::TcpDispatchError::Cancelled,
        ));
    }
    let mapping = register_detour_udp_peer(
        local,
        peer,
        DetourUdpPeerMeta {
            source,
            route_local,
        },
    );
    let stop = CancellationToken::new();
    let driver = launch(listener, local, stop.clone())?;
    let (input, mut upload) = mpsc::channel(DETOUR_UDP_CHANNEL_CAP);
    let (download, output) = mpsc::channel(DETOUR_UDP_CHANNEL_CAP);
    let terminal = Arc::new(OnceLock::new());
    let reader = Reader {
        output,
        terminal: Arc::clone(&terminal),
    };
    let failure = Arc::clone(&terminal);
    let request = cancel.clone();
    let worker = stop.clone();
    let job = tokio::spawn(async move {
        let result = run(driver, &socket, &mut upload, &download, &request, &worker).await;
        if let Err(error) = &result {
            failure.get_or_init(|| error.kind());
        }
        worker.cancel();
        // Once the channel reports EOF the original address can no longer be looked up.
        drop(mapping);
        drop(download);
        result
    });
    let writer = Writer {
        input: Some(input),
        stop,
        job: Some(job),
        terminal,
    };
    Ok(UdpOpen {
        outbound_index: 0,
        connection: Some(UdpConnection::from_parts(
            Box::new(reader),
            Box::new(writer),
            None,
            #[cfg(feature = "transport-mkcp")]
            None,
        )),
        stream: None,
        udp_timeout_secs_override: None,
    })
}

async fn run(
    driver: impl Future<Output = io::Result<()>>,
    socket: &UdpSocket,
    upload: &mut mpsc::Receiver<Vec<u8>>,
    download: &mpsc::Sender<Vec<u8>>,
    parent: &CancellationToken,
    stop: &CancellationToken,
) -> io::Result<()> {
    tokio::pin!(driver);
    // Keep cancellation and driver completion observable even when forwarding is blocked.
    let result = tokio::select! {
        biased;
        outcome = &mut driver => return outcome,
        () = parent.cancelled() => Ok(()),
        () = stop.cancelled() => Ok(()),
        outcome = relay(socket, upload, download) => outcome,
    };
    stop.cancel();
    let retired = tokio::time::timeout(DRAIN, driver)
        .await
        .unwrap_or_else(|_| {
            Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "UDP carrier drain exceeded its deadline",
            ))
        });
    result.and(retired)
}

async fn relay(
    socket: &UdpSocket,
    upload: &mut mpsc::Receiver<Vec<u8>>,
    download: &mpsc::Sender<Vec<u8>>,
) -> io::Result<()> {
    let mut buffer = vec![0; 65_535];
    loop {
        tokio::select! {
            packet = upload.recv() => {
                let Some(packet) = packet else {return Ok(());};
                if socket.send(&packet).await? != packet.len() {
                    return Err(io::ErrorKind::WriteZero.into());
                }
            }
            received = socket.recv(&mut buffer) => {
                let bytes = buffer.get(..received?).ok_or(io::ErrorKind::InvalidData)?;
                if download.send(bytes.to_vec()).await.is_err() {return Ok(());}
            }
        }
    }
}

struct Reader {
    output: mpsc::Receiver<Vec<u8>>,
    terminal: Arc<OnceLock<io::ErrorKind>>,
}

impl ProtocolUdpReader for Reader {
    fn recv(&mut self) -> NativeFuture<'_, Result<Vec<u8>, UdpDispatchError>> {
        Box::pin(async {
            self.output.recv().await.ok_or_else(|| {
                UdpDispatchError::Io(
                    self.terminal
                        .get()
                        .copied()
                        .unwrap_or(io::ErrorKind::UnexpectedEof),
                )
            })
        })
    }
}

struct Writer {
    input: Option<mpsc::Sender<Vec<u8>>>,
    stop: CancellationToken,
    job: Option<JoinHandle<io::Result<()>>>,
    terminal: Arc<OnceLock<io::ErrorKind>>,
}

impl Writer {
    async fn retire(&mut self, immediate: bool) -> Result<(), UdpDispatchError> {
        drop(self.input.take());
        if immediate {
            self.stop.cancel();
        }
        let Some(job) = self.job.as_mut() else {
            return self
                .terminal
                .get()
                .map_or(Ok(()), |kind| Err(UdpDispatchError::Io(*kind)));
        };
        let outcome = if let Ok(joined) = tokio::time::timeout(DRAIN + DRAIN, &mut *job).await {
            joined.unwrap_or_else(|error| Err(io::Error::other(error)))
        } else {
            self.stop.cancel();
            job.abort();
            match job.await {
                Ok(result) => result,
                Err(error) if error.is_cancelled() => Err(io::ErrorKind::TimedOut.into()),
                Err(error) => Err(io::Error::other(error)),
            }
        };
        drop(self.job.take());
        if let Err(error) = &outcome {
            self.terminal.get_or_init(|| error.kind());
        }
        outcome.map_err(UdpDispatchError::from)
    }
}

impl Drop for Writer {
    fn drop(&mut self) {
        self.stop.cancel();
    }
}

impl ProtocolUdpWriter for Writer {
    fn send<'a>(&'a mut self, payload: &'a [u8]) -> NativeFuture<'a, Result<(), UdpDispatchError>> {
        Box::pin(async move {
            let closed = || {
                UdpDispatchError::Io(
                    self.terminal
                        .get()
                        .copied()
                        .unwrap_or(io::ErrorKind::BrokenPipe),
                )
            };
            let input = self.input.as_ref().ok_or_else(closed)?;
            tokio::select! {
                biased;
                () = self.stop.cancelled() => Err(closed()),
                result = input.send(payload.to_vec()) => result.map_err(|_| closed()),
            }
        })
    }

    fn close(&mut self) -> NativeFuture<'_, Result<(), UdpDispatchError>> {
        Box::pin(self.retire(true))
    }

    fn finish(&mut self) -> NativeFuture<'_, Result<(), UdpDispatchError>> {
        Box::pin(self.retire(false))
    }
}

#[cfg(test)]
mod tests;
