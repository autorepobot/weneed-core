// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Propagate short-lived application backpressure to the physical reader.
//! Each client connection serves a single borrower. Keep only the PSH
//! already decoded by that reader, preserving its position before FIN.
//! A stalled receiver cannot indefinitely block later control frames.

use super::{AnyTlsSessionInner, VlessRawFailure};
use std::time::Duration;
use tokio::sync::mpsc::error::TrySendError;

const INBOX_STALL: Duration = Duration::from_secs(5);

pub(super) async fn deliver(
    session: &AnyTlsSessionInner,
    sid: u32,
    payload: Vec<u8>,
) -> Result<(), VlessRawFailure> {
    if payload.is_empty() {
        return Ok(());
    }
    let Some(inbound) = session.inbound(sid) else {
        return Ok(());
    };
    let payload = match inbound.try_send(payload) {
        Ok(()) => return Ok(()),
        Err(TrySendError::Closed(_)) => return session.slow_stream(sid),
        Err(TrySendError::Full(payload)) => payload,
    };

    // Stream IDs are monotonic. A locally retired borrow must release the
    // reader even when its receiver is still alive with a full queue.
    let Some(control) = session.stream_control(sid) else {
        return Ok(());
    };
    tokio::select! {
        biased;
        () = session.closed.cancelled() => Ok(()),
        () = control.terminated() => Ok(()),
        result = tokio::time::timeout(INBOX_STALL, inbound.reserve()) => {
            match result {
                Ok(Ok(permit)) => {
                    if !control.is_closed() && !session.is_closed() {
                        permit.send(payload);
                    }
                    Ok(())
                }
                Ok(Err(_)) | Err(_) => session.slow_stream(sid),
            }
        }
    }
}
