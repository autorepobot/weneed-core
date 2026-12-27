// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Validation of the last HTTP/2 request frames after an application EOF.

use super::{CancellationToken, Duration, LegacySessionControl, XhttpH2LegacyError};

// Keep the stream reference until the peer's empty DATA/END_STREAM or
// trailers arrive. Otherwise dropping the final receive owner can race
// client FIN and queue a server-side NO_ERROR reset.
pub(super) async fn finish(
    body: &mut h2::RecvStream,
    control: &LegacySessionControl,
    process_stop: &CancellationToken,
    submitted: u64,
) -> Result<(), XhttpH2LegacyError> {
    let marker = control.upload_boundary();
    let Some(ended) = marker.protocol_end() else {
        // The final DATA can carry END_STREAM itself. Do not wait for an
        // unfinished, unframed upload after its download has disappeared.
        if body.is_end_stream() {
            marker.record_request_end(submitted);
        }
        return Ok(());
    };
    if process_stop.is_cancelled() || control.error_termination() {
        return Ok(());
    }
    let invalid = || XhttpH2LegacyError::Upload("unexpected data after protocol terminal".into());
    if marker.discarded(submitted) {
        return Err(invalid());
    }
    let finish = async {
        while let Some(data) = body.data().await {
            let bytes = data.map_err(XhttpH2LegacyError::H2)?;
            if !bytes.is_empty() {
                body.flow_control()
                    .release_capacity(bytes.len())
                    .map_err(XhttpH2LegacyError::H2)?;
                return Err(invalid());
            }
            tokio::task::consume_budget().await;
        }
        body.trailers().await.map_err(XhttpH2LegacyError::H2)?;
        marker.record_request_end(submitted);
        Ok(())
    };
    tokio::select! {
        biased;
        () = process_stop.cancelled() => Ok(()),
        () = tokio::time::sleep_until(ended + Duration::from_secs(1)) => {
            Err(XhttpH2LegacyError::Upload("request END_STREAM deadline elapsed".into()))
        }
        result = finish => result,
    }
}
