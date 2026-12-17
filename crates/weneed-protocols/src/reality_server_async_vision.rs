// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Server-direction transforms reuse the original
//! classifier/writer. The authenticated TLS owner is split only inside this
//! one task; cancellation or the first error drops both direction futures.

use std::io;

use weneed_reality_server_flight::CancellationToken;
use weneed_reality_server_runtime::AuthenticatedRelayTermination;
use rustls::ServerConnection;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::raw_server_async_observe::{ObservedAsyncIo, RawServerAsyncObserver, TlsBoundaryObserver};
use crate::raw_server_async_session::RawAsyncServerEof;
use weneed_stream_transport::reality_async::RustlsAsyncStream;
use weneed_stream_transport::reality_direct::RealityDirectControl;
use crate::reality_server_async_handshake::AuthenticatedRealityServerProof;
use weneed_stream_transport::vision_transforms::{
    VisionDownlink, VisionUplink, vision_direction_transforms_with_options,
};
#[cfg(test)]
use weneed_stream_transport::vision_transforms::vision_direction_transforms;

const RELAY_BYTES: usize = 16 * 1024;
const RELAY_POLL_OPERATIONS: usize = 16;
const RELAY_POLL_BYTES: usize = 64 * 1024;

/// Metadata only. Declared before the split IO owners and their direction
/// futures, so reverse local drop order samples after their final IO/drop.
pub(crate) struct DirectOutcome {
    pub(crate) control: RealityDirectControl,
    pub(crate) observer: RawServerAsyncObserver,
}

impl Drop for DirectOutcome {
    fn drop(&mut self) {
        self.observer.record_reality_direct(self.control.snapshot());
    }
}

/// Forces a cooperative Pending after bounded successful application work.
/// Counts are observed/committed first, and never converted to Pending by IO.
struct RelayYield {
    operations: usize,
    bytes: usize,
}

impl RelayYield {
    fn new() -> Self { Self { operations: 0, bytes: 0 } }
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

/// Relays authenticated Vision traffic and preserves directional close semantics.
///
/// # Errors
/// Returns a stream, framing or delivery error if either direction fails.
#[allow(clippy::too_many_arguments, reason = "Authenticated owners and direction metadata remain within one session")]
pub async fn relay_reality_vision(
    mut client: RustlsAsyncStream<ServerConnection, ObservedAsyncIo>,
    proof: AuthenticatedRealityServerProof,
    boundary: TlsBoundaryObserver,
    target: crate::server_network::ServerTcpTarget<tokio::net::TcpStream>,
    encoded_uplink_prefix: Vec<u8>,
    user_id: [u8; 16],
    padding: weneed_vision_core::PaddingParameters,
    cancellation: &CancellationToken,
    observer: &RawServerAsyncObserver,
) -> io::Result<AuthenticatedRelayTermination> {
    let control = client.server_direct_control(proof)?;
    let _direct_outcome = DirectOutcome { control: control.clone(), observer: observer.clone() };
    let (mut uplink, mut downlink) = vision_direction_transforms_with_options(
        user_id,
        weneed_vision_core::RawBypassCapability::BufferedCopy,
        padding,
        false,
    );
    let target = ObservedAsyncIo::target(target, observer);
    let (mut client_reader, mut client_writer) = tokio::io::split(client);
    let (mut target_reader, mut target_writer) = tokio::io::split(target);
    relay_directions(
        &mut client_reader,
        &mut client_writer,
        &mut target_reader,
        &mut target_writer,
        &mut uplink,
        &mut downlink,
        Some(&control),
        Some(&boundary),
        encoded_uplink_prefix,
        cancellation,
        observer,
    )
    .await
}

/// Vision inside a logical HTTP stream keeps the HTTP parent in both paths.
///
/// # Errors
/// Returns any Vision framing or directional transport I/O error.
#[cfg(feature = "transport-xhttp")]
pub async fn relay_carried_vision<IO>(
    client: IO,
    target: crate::server_network::ServerTcpTarget<tokio::net::TcpStream>,
    encoded_uplink_prefix: Vec<u8>,
    user_id: [u8; 16],
    padding: weneed_vision_core::PaddingParameters,
    cancellation: &CancellationToken,
    observer: &RawServerAsyncObserver,
) -> io::Result<AuthenticatedRelayTermination>
where
    IO: AsyncRead + AsyncWrite + Unpin,
{
    let (mut uplink, mut downlink) = vision_direction_transforms_with_options(
        user_id,
        weneed_vision_core::RawBypassCapability::Unavailable,
        padding,
        false,
    );
    let target = ObservedAsyncIo::target(target, observer);
    let (mut client_reader, mut client_writer) = tokio::io::split(client);
    let (mut target_reader, mut target_writer) = tokio::io::split(target);
    Box::pin(relay_directions(
        &mut client_reader,
        &mut client_writer,
        &mut target_reader,
        &mut target_writer,
        &mut uplink,
        &mut downlink,
        None,
        None,
        encoded_uplink_prefix,
        cancellation,
        observer,
    ))
    .await
}

/// The production two-direction owner, also used by deterministic scheduling
/// controls. IO ownership, transforms, quotas and cancellation stay unchanged.
#[allow(clippy::too_many_arguments, reason = "One session retains the two original IO directions and metadata")]
async fn relay_directions<CR, CW, TR, TW>(
    client_reader: &mut CR,
    client_writer: &mut CW,
    target_reader: &mut TR,
    target_writer: &mut TW,
    uplink: &mut VisionUplink,
    downlink: &mut VisionDownlink,
    control: Option<&RealityDirectControl>,
    boundary: Option<&TlsBoundaryObserver>,
    encoded_uplink_prefix: Vec<u8>,
    cancellation: &CancellationToken,
    observer: &RawServerAsyncObserver,
) -> io::Result<AuthenticatedRelayTermination>
where
    CR: AsyncRead + Unpin,
    CW: AsyncWrite + Unpin,
    TR: AsyncRead + Unpin,
    TW: AsyncWrite + Unpin,
{
    let directions = async {
        tokio::try_join!(
            relay_uplink(client_reader, target_writer, uplink,
                control, boundary, encoded_uplink_prefix, observer),
            relay_downlink(target_reader, client_writer, downlink,
                control, observer),
        )?;
        Ok(AuthenticatedRelayTermination::EndOfStream)
    };
    with_cancellation(directions, cancellation).await
}

async fn with_cancellation<F>(directions: F, cancellation: &CancellationToken)
    -> io::Result<AuthenticatedRelayTermination>
where
    F: std::future::Future<Output = io::Result<AuthenticatedRelayTermination>>,
{
    tokio::pin!(directions);
    tokio::select! {
        biased;
        () = cancellation.cancelled() => Ok(AuthenticatedRelayTermination::Cancelled),
        result = &mut directions => result,
    }
}

async fn relay_uplink<CR, TW>(
    reader: &mut CR,
    writer: &mut TW,
    transform: &mut VisionUplink,
    control: Option<&RealityDirectControl>,
    boundary: Option<&TlsBoundaryObserver>,
    encoded_prefix: Vec<u8>,
    observer: &RawServerAsyncObserver,
) -> io::Result<()>
where
    CR: AsyncRead + Unpin,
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
            if count == 0 { return Err(io::ErrorKind::WriteZero.into()); }
            transform.consume(count).map_err(io::Error::other)?;
            quota.progress(count).await;
        }
        if transform.take_direct_transition() {
            control.ok_or_else(no_direct_carrier)?.request_read();
        }
        if eof {
            writer.shutdown().await?;
            return Ok(());
        }
        debug_assert!(transform.can_accept_input());
        let count = match reader.read(&mut buffer).await {
            Ok(count) => count,
            Err(error)
                if error.kind() == io::ErrorKind::UnexpectedEof && !transform.is_direct() =>
            {
                if let Some(boundary) = boundary {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        if boundary.is_at_record_boundary() {
                            RawAsyncServerEof::MissingCloseNotify
                        } else {
                            RawAsyncServerEof::TruncatedRecord
                        },
                    ));
                }
                return Err(error);
            }
            Err(error) => return Err(error),
        };
        if count == 0 {
            // Once the adapter actually reads raw, zero means TCP FIN. An
            // unconverted direction still carries authenticated TLS EOF.
            if control.is_some() && !transform.is_direct() {
                observer.close_notify_received();
            }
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

async fn relay_downlink<TR, CW>(
    reader: &mut TR,
    writer: &mut CW,
    transform: &mut VisionDownlink,
    control: Option<&RealityDirectControl>,
    observer: &RawServerAsyncObserver,
) -> io::Result<()>
where
    TR: AsyncRead + Unpin,
    CW: AsyncWrite + Unpin,
{
    let mut quota = RelayYield::new();
    let mut buffer = vec![0_u8; RELAY_BYTES];
    loop {
        let count = reader.read(&mut buffer).await?;
        if count == 0 {
            // Reality has no new close deadline. Adapter observations record
            // actual notify+FIN or Direct FIN at successful shutdown.
            writer.shutdown().await?;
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
                control.ok_or_else(no_direct_carrier)?.request_write();
            }
            quota.progress(count).await;
        }
        // Commit the old carrier before waiting for another target read. A
        // blocked terminal flush leaves uplink running in this same task.
        writer.flush().await?;
        quota.progress(count).await;
    }
}

fn no_direct_carrier() -> io::Error {
    io::Error::new(
        io::ErrorKind::Unsupported,
        "Vision Direct requires a dedicated carrier",
    )
}

#[cfg(test)]
#[path = "unit_tests/reality_server_async_vision_prefix_tests.rs"]
mod prefix_tests;
