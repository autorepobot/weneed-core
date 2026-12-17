// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! gRPC response completion around the existing Vision/Encryption directions.
//! Direct still ends only the permitted inner AEAD; the original Encryption
//! halves continue to carry every byte through Protobuf, gRPC and HTTP/2.

use std::io;
use std::time::{Duration, Instant};

use weneed_reality_server_flight::CancellationToken;
use weneed_reality_server_runtime::AuthenticatedRelayTermination;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};

use weneed_stream_transport::encryption_direct::EncryptionDirectControl;
use crate::grpc_transport::GrpcDeadlineHandle;
use crate::raw_server_async_observe::{ObservedAsyncIo, RawServerAsyncObserver};
use weneed_stream_transport::vision_transforms::vision_direction_transforms_with_options;
use crate::vless_encryption_server_async::{EncryptedServerReader, EncryptedServerWriter};
use crate::vless_encryption_server_async_vision::{relay_downlink, relay_uplink};

struct DirectOutcome {
    control: EncryptionDirectControl,
    observer: RawServerAsyncObserver,
}

impl Drop for DirectOutcome {
    fn drop(&mut self) {
        self.observer
            .record_encryption_direct(self.control.snapshot());
    }
}

/// Request `END_STREAM` may precede a delayed reverse response. Target EOF ends
/// the response only after the upload direction has drained bytes already
/// owned by the RPC, Encryption codec, Vision transform and target copier.
/// The read-stop is applied beneath those owners in `GrpcStream`, so partial
/// owned messages/records/frames retain their validation errors. It is not a
/// fabricated request `END_STREAM` and cannot bypass the outer carrier.
///
/// # Errors
/// Returns an error if relaying either direction, draining owned upload bytes,
/// computing the completion deadline, or flushing/shutting down the response fails.
#[allow(
    clippy::too_many_arguments,
    reason = "The one RPC task retains both original bounded directional owners"
)]
pub async fn relay_encrypted_vision_grpc<R, W>(
    reader: &mut EncryptedServerReader<R>,
    writer: &mut EncryptedServerWriter<W>,
    target: crate::server_network::ServerTcpTarget<tokio::net::TcpStream>,
    encoded_uplink_prefix: Vec<u8>,
    user_id: [u8; 16],
    padding: weneed_vision_core::PaddingParameters,
    control: EncryptionDirectControl,
    cancellation: &CancellationToken,
    observer: &RawServerAsyncObserver,
    completion_budget: Duration,
    read_stop: GrpcDeadlineHandle,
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
    let target = ObservedAsyncIo::target(target, observer);
    let (mut target_reader, mut target_writer) = tokio::io::split(target);
    let transfer = async {
        let deadline = {
            let upload = relay_uplink(
                reader,
                &mut target_writer,
                &mut uplink,
                &control,
                encoded_uplink_prefix,
                observer,
            );
            // Final gRPC status belongs to this coordinator, after both owned
            // direction tails have completed. The shared copier only flushes.
            let download = relay_downlink(
                &mut target_reader,
                writer,
                &mut downlink,
                &control,
                observer,
                false,
            );
            tokio::pin!(upload, download);
            tokio::select! {
                biased;
                result = &mut upload => {
                    result?;
                    download.await?;
                    completion_deadline(completion_budget)?
                }
                result = &mut download => {
                    result?;
                    let deadline = completion_deadline(completion_budget)?;
                    read_stop.stop_read_admission();
                    tokio::time::timeout_at(deadline.into(), upload).await
                        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut,
                            "gRPC Vision owned upload drain deadline"))??;
                    deadline
                }
            }
        };
        tokio::time::timeout_at(deadline.into(), async {
            // This flush commits any pending inner Direct transition through
            // the existing writer; shutdown finally publishes response status.
            writer.flush().await?;
            writer.shutdown().await
        })
        .await
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::TimedOut,
                "gRPC Vision response trailers deadline",
            )
        })??;
        Ok(AuthenticatedRelayTermination::EndOfStream)
    };
    tokio::select! {
        biased;
        result = transfer => result,
        () = cancellation.cancelled() => Ok(AuthenticatedRelayTermination::Cancelled),
    }
}

fn completion_deadline(budget: Duration) -> io::Result<Instant> {
    Instant::now()
        .checked_add(budget)
        .ok_or_else(|| io::Error::other("gRPC Vision completion deadline overflow"))
}
