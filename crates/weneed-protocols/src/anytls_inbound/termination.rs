// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Physical session completion and failure attribution. Only a fully
//! retired writer can return the transport for a last protocol alert.

use super::wire_writer::{WRITE_DRAIN, WriteFailure, run_anytls_writer};
use super::{AsyncRawSocksSessionTermination as End, AsyncSocksSessionObserver, ServerWireMsg};
use std::io;
use tokio::io::{AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;
use tokio::time::Instant;
use weneed_anytls_session::{Command, encode_frame};
use weneed_reality_server_flight::CancellationToken;

/// Secondary retirement events. They do not replace the session outcome.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WireRetirement {
    CancelledDrainExpired,
    CancelledPeerClosed,
    AlertUndelivered,
}

#[derive(Debug)]
pub(super) struct InputFailure {
    error: io::Error,
    alert: Option<&'static [u8]>,
}

impl From<io::Error> for InputFailure {
    fn from(error: io::Error) -> Self {
        Self { error, alert: None }
    }
}

impl InputFailure {
    pub(super) fn frame(error: io::Error) -> Self {
        let invalid = matches!(
            error.kind(),
            io::ErrorKind::InvalidData | io::ErrorKind::UnexpectedEof
        );
        Self {
            error,
            alert: invalid.then_some(b"invalid frame"),
        }
    }

    pub(super) fn settings(error: weneed_anytls_session::Error) -> Self {
        Self {
            error: io::Error::new(io::ErrorKind::InvalidData, error),
            alert: Some(b"invalid settings frame"),
        }
    }

    pub(super) fn missing_settings() -> Self {
        Self {
            error: io::Error::new(io::ErrorKind::InvalidData, "AnyTLS SYN before Settings"),
            alert: Some(b"client did not send its settings"),
        }
    }
}

async fn send_alert<W: AsyncWrite + Unpin>(
    mut wire: W,
    data: &'static [u8],
    deadline: Instant,
) -> io::Result<()> {
    if Instant::now() >= deadline {
        return Err(io::ErrorKind::TimedOut.into());
    }
    let bytes = encode_frame(Command::Alert, 0, data).map_err(io::Error::other)?;
    tokio::time::timeout_at(deadline, async {
        wire.write_all(&bytes).await?;
        wire.flush().await
    })
    .await
    .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))?
}

/// A writer failure is a downlink error. Input errors stay on the uplink,
/// even if there is no remaining time or capacity to notify the peer.
pub(super) async fn supervise<W: AsyncWrite + Unpin + Send + 'static>(
    cancel: &CancellationToken,
    input: impl Future<Output = Result<End, InputFailure>>,
    mut wire: W,
    frames: mpsc::Receiver<ServerWireMsg>,
    payload_limit: Option<usize>,
    observer: &dyn AsyncSocksSessionObserver,
) -> io::Result<io::Result<End>> {
    let mut tasks = tokio::task::JoinSet::new();
    let stop = cancel.clone();
    tasks.spawn(async move {
        run_anytls_writer(&mut wire, frames, stop, payload_limit).await?;
        Ok::<W, WriteFailure>(wire)
    });
    let (result, joined) = tokio::select! {
        biased;
        result = input => {
            let deadline = Instant::now() + WRITE_DRAIN;
            cancel.cancel();
            (Some((result, deadline)), tasks.join_next().await)
        }
        joined = tasks.join_next() => {
            cancel.cancel();
            (None, joined)
        }
    };
    let writer = joined
        .ok_or_else(|| io::Error::other("missing AnyTLS writer"))?
        .map_err(io::Error::other)?;
    let Some((input, deadline)) = result else {
        return Err(match writer {
            Ok(_) => io::Error::new(io::ErrorKind::BrokenPipe, "AnyTLS writer exited early"),
            Err(error) => error.into_io(),
        });
    };
    match (input, writer) {
        // Never infer cancellation from an error kind or the token alone.
        (_, Err(WriteFailure::Transport(error))) => Err(error),
        (Ok(End::Cancelled), Err(WriteFailure::DrainExpired)) => {
            observer.observe_anytls_retirement(WireRetirement::CancelledDrainExpired);
            Ok(Ok(End::Cancelled))
        }
        (Ok(End::Cancelled), Err(WriteFailure::PeerClosed(_))) => {
            observer.observe_anytls_retirement(WireRetirement::CancelledPeerClosed);
            Ok(Ok(End::Cancelled))
        }
        (Ok(_), Err(error)) => Err(error.into_io()),
        (Ok(end), Ok(_)) => Ok(Ok(end)),
        (Err(cause), output) => {
            if let Some(message) = cause.alert {
                // The task relinquishes the wire only at a frame boundary.
                // Never append an alert to a short write or drain queued PSHs.
                let delivered = match output {
                    Ok(wire) => send_alert(wire, message, deadline).await.is_ok(),
                    Err(_) => false,
                };
                if !delivered {
                    observer.observe_anytls_retirement(WireRetirement::AlertUndelivered);
                }
            }
            Ok(Err(cause.error))
        }
    }
}
