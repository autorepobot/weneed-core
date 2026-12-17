// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Async Vision relay over the inner VLESS Encryption halves (Vision×Encryption).
//! The Vision transforms are the shared
//! `VisionUplink`/`VisionDownlink`; the Direct requests they produce are
//! committed by the Encryption record codec halves, never by the transport
//! or an outer Reality TLS layer. The record codec owns the precise EOF
//! semantics inside the encrypted layer (clean record-boundary end vs.
//! truncated record), so no TLS boundary tracker is consulted here.

use std::io;

use weneed_reality_server_flight::CancellationToken;
use weneed_reality_server_runtime::AuthenticatedRelayTermination;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use weneed_stream_transport::encryption_direct::EncryptionDirectControl;
use crate::raw_server_async_observe::RawServerAsyncObserver;
use weneed_stream_transport::vision_transforms::{
    VisionDownlink, VisionUplink, vision_direction_transforms_with_options,
};
use crate::vless_encryption_server_async::{EncryptedServerReader, EncryptedServerWriter};

const RELAY_BYTES: usize = 16 * 1024;
const RELAY_POLL_OPERATIONS: usize = 16;
const RELAY_POLL_BYTES: usize = 64 * 1024;

/// Metadata only. Declared before the direction futures, so reverse local
/// drop order samples after their final IO/drop.
pub(crate) struct DirectOutcome {
    pub(crate) control: EncryptionDirectControl,
    pub(crate) observer: RawServerAsyncObserver,
}

impl Drop for DirectOutcome {
    fn drop(&mut self) {
        self.observer
            .record_encryption_direct(self.control.snapshot());
    }
}

/// Forces a cooperative Pending after bounded successful application work.
/// Counts are observed/committed first, and never converted to Pending by IO.
struct RelayYield {
    operations: usize,
    bytes: usize,
}

impl RelayYield {
    fn new() -> Self {
        Self {
            operations: 0,
            bytes: 0,
        }
    }

    async fn progress(&mut self, count: usize) {
        self.operations += 1;
        self.bytes += count;
        if self.operations >= RELAY_POLL_OPERATIONS || self.bytes >= RELAY_POLL_BYTES {
            self.operations = 0;
            self.bytes = 0;
            tokio::task::yield_now().await;
        }
    }
}

/// Relays one established Vision×Encryption session: every client read is
/// decrypted/classified/uplinked and every target read is framed/downlinked
/// until the Vision barriers end the inner AEAD in each direction
/// independently. The outer carrier (plain TCP or Reality TLS) keeps its
/// own read/write/flush/shutdown semantics throughout.
///
/// # Errors
/// Returns any Vision framing, record-encryption, or transport I/O error.
#[allow(
    clippy::too_many_arguments,
    reason = "One session retains the two original IO directions and metadata"
)]
pub async fn relay_encrypted_vision<R, W>(
    reader: &mut EncryptedServerReader<R>,
    writer: &mut EncryptedServerWriter<W>,
    target: crate::server_network::ServerTcpTarget<tokio::net::TcpStream>,
    encoded_uplink_prefix: Vec<u8>,
    user_id: [u8; 16],
    padding: weneed_vision_core::PaddingParameters,
    control: EncryptionDirectControl,
    cancellation: &CancellationToken,
    observer: &RawServerAsyncObserver,
) -> io::Result<AuthenticatedRelayTermination>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    relay_encrypted_vision_with_close(
        reader,
        writer,
        target,
        encoded_uplink_prefix,
        user_id,
        padding,
        control,
        cancellation,
        observer,
        #[cfg(feature = "transport-ws")]
        None,
    )
    .await
}

/// Shared Vision/Encryption transforms; WS ends both directions at Close.
///
/// # Errors
/// Returns any Vision framing, close-budget timeout, or transport I/O error.
#[allow(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "The same bounded directional owners and explicit carrier close policy"
)]
pub async fn relay_encrypted_vision_with_close<R, W>(
    reader: &mut EncryptedServerReader<R>,
    writer: &mut EncryptedServerWriter<W>,
    target: crate::server_network::ServerTcpTarget<tokio::net::TcpStream>,
    encoded_uplink_prefix: Vec<u8>,
    user_id: [u8; 16],
    padding: weneed_vision_core::PaddingParameters,
    control: EncryptionDirectControl,
    cancellation: &CancellationToken,
    observer: &RawServerAsyncObserver,
    #[cfg(feature = "transport-ws")] close_budget: Option<&crate::ws_transport::WsCloseBudget>,
) -> io::Result<AuthenticatedRelayTermination>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let _direct_outcome = DirectOutcome {
        control: control.clone(),
        observer: observer.clone(),
    };
    let (mut uplink, mut downlink) = vision_direction_transforms_with_options(
        user_id,
        weneed_vision_core::RawBypassCapability::BufferedCopy,
        padding,
        false,
    );
    let target = crate::raw_server_async_observe::ObservedAsyncIo::target(target, observer);
    let (mut target_reader, mut target_writer) = tokio::io::split(target);
    #[cfg(feature = "transport-ws")]
    if let Some(close_budget) = close_budget {
        let boundary = crate::raw_server_async_relay::WsReadBoundary::new(close_budget);
        let mut reader = boundary.client_reader(reader);
        let mut target_reader = boundary.target_reader(&mut target_reader);
        let upload = relay_uplink(
            &mut reader,
            &mut target_writer,
            &mut uplink,
            &control,
            encoded_uplink_prefix,
            observer,
        );
        tokio::pin!(upload);
        let mut upload_done;
        let deadline = {
            let download = relay_downlink(
                &mut target_reader,
                writer,
                &mut downlink,
                &control,
                observer,
                false,
            );
            tokio::pin!(download);
            let completed = tokio::select! {
                biased;
                () = cancellation.cancelled() => return Ok(AuthenticatedRelayTermination::Cancelled),
                () = boundary.first_eof() => None,
                result = &mut upload => { result?; Some(true) },
                result = &mut download => { result?; Some(false) },
                error = boundary.close_expired() => return Err(error),
            };
            let deadline = boundary.begin();
            upload_done = completed == Some(true);
            if completed != Some(false) {
                let drain = async {
                    if upload_done {
                        download.await
                    } else {
                        tokio::select! {
                            biased;
                            result = &mut download => result,
                            result = &mut upload => {
                                result?;
                                upload_done = true;
                                download.await
                            }
                        }
                    }
                };
                tokio::select! {
                    biased;
                    () = cancellation.cancelled() => return Ok(AuthenticatedRelayTermination::Cancelled),
                    result = tokio::time::timeout_at(deadline.into(), drain) => {
                        result.map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "WS Vision downlink drain budget expired"))??;
                    }
                }
            }
            deadline
        };
        let finish = async {
            if upload_done {
                writer.shutdown().await?;
            } else {
                tokio::try_join!(&mut upload, writer.shutdown())?;
            }
            Ok::<(), io::Error>(())
        };
        tokio::select! {
            biased;
            () = cancellation.cancelled() => return Ok(AuthenticatedRelayTermination::Cancelled),
            result = tokio::time::timeout_at(deadline.into(), finish) => {
                result.map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "WS Vision uplink drain and Close budget expired"))??;
            }
        }
        return Ok(AuthenticatedRelayTermination::EndOfStream);
    }
    let directions = async {
        tokio::try_join!(
            relay_uplink(
                reader,
                &mut target_writer,
                &mut uplink,
                &control,
                encoded_uplink_prefix,
                observer
            ),
            relay_downlink(
                &mut target_reader,
                writer,
                &mut downlink,
                &control,
                observer,
                true
            ),
        )?;
        Ok(AuthenticatedRelayTermination::EndOfStream)
    };
    tokio::pin!(directions);
    tokio::select! {
        biased;
        () = cancellation.cancelled() => Ok(AuthenticatedRelayTermination::Cancelled),
        result = &mut directions => result,
    }
}

/// Drives the encrypted Vision uplink direction from client reader to target writer.
///
/// # Errors
/// Returns any Vision transform, client read, target write/shutdown, or write-zero error.
pub async fn relay_uplink<R, TW>(
    reader: &mut R,
    writer: &mut TW,
    transform: &mut VisionUplink,
    control: &EncryptionDirectControl,
    encoded_prefix: Vec<u8>,
    observer: &RawServerAsyncObserver,
) -> io::Result<()>
where
    R: AsyncRead + Unpin,
    TW: AsyncWrite + Unpin,
{
    let mut quota = RelayYield::new();
    let mut buffer = vec![0_u8; RELAY_BYTES];
    let mut eof = false;
    if !encoded_prefix.is_empty() {
        transform.push(&encoded_prefix).map_err(io::Error::other)?;
        observer.application_bytes_read_add(transform.output().len() as u64);
    }
    loop {
        while !transform.output().is_empty() {
            let count = writer.write(transform.output()).await?;
            if count == 0 {
                return Err(io::ErrorKind::WriteZero.into());
            }
            transform.consume(count).map_err(io::Error::other)?;
            quota.progress(count).await;
        }
        if transform.take_direct_transition() {
            control.request_read();
        }
        if eof {
            writer.shutdown().await?;
            return Ok(());
        }
        debug_assert!(transform.can_accept_input());
        let count = reader.read(&mut buffer).await?;
        if count == 0 {
            // The record codec reports a clean record-boundary end in framed
            // mode and the transport FIN in direct mode; there is no
            // close_notify concept inside the encrypted layer.
            transform.finish().map_err(io::Error::other)?;
            eof = true;
        } else {
            let chunk = buffer.get(..count).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "read count exceeded relay buffer")
            })?;
            transform.push(chunk).map_err(io::Error::other)?;
        }
        observer.application_bytes_read_add(transform.output().len() as u64);
        quota.progress(count).await;
    }
}

/// Drives the encrypted Vision downlink direction from target reader to encrypted client writer.
///
/// # Errors
/// Returns any Vision transform, target read, encrypted write/flush/shutdown, or write-zero error.
pub async fn relay_downlink<TR, W>(
    reader: &mut TR,
    writer: &mut EncryptedServerWriter<W>,
    transform: &mut VisionDownlink,
    control: &EncryptionDirectControl,
    observer: &RawServerAsyncObserver,
    shutdown_on_eof: bool,
) -> io::Result<()>
where
    TR: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut quota = RelayYield::new();
    let mut buffer = vec![0_u8; RELAY_BYTES];
    loop {
        let count = reader.read(&mut buffer).await?;
        if count == 0 {
            if shutdown_on_eof {
                writer.shutdown().await?;
            }
            return Ok(());
        }
        debug_assert!(transform.is_idle());
        let chunk = buffer.get(..count).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "read count exceeded relay buffer")
        })?;
        transform.start(chunk).map_err(io::Error::other)?;
        while !transform.is_idle() {
            let count = match writer.write(transform.output()).await {
                Ok(0) => {
                    transform.fail_pending_frame();
                    return Err(io::ErrorKind::WriteZero.into());
                }
                Ok(count) => count,
                Err(error) => {
                    transform.fail_pending_frame();
                    return Err(error);
                }
            };
            let application_count = transform.accepted_content_len(count);
            observer.application_bytes_accepted_add(application_count as u64);
            transform.consume(count).map_err(io::Error::other)?;
            if transform.take_direct_transition() {
                control.request_write();
            }
            quota.progress(count).await;
        }
        // Commit the old carrier before waiting for another target read. A
        // blocked terminal flush leaves uplink running in this same task;
        // the write-side Direct transition commits only after this flush
        // completes through the old stack.
        writer.flush().await?;
        quota.progress(count).await;
    }
}
