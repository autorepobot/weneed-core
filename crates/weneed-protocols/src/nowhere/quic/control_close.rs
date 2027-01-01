// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Finish only the receive half of an explicitly closed UDP control stream.
//! The caller already has its local FIN receipt. No route or flow permit
//! needs to remain installed while a peer decides whether to finish.
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt};
use weneed_reality_server_flight::CancellationToken;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ReadEnd {
    Fin,
    TransportError,
    UnexpectedData,
    ParentStopped,
    Deadline,
}

async fn observe(
    reader: &mut (impl AsyncRead + Unpin),
    parent: &CancellationToken,
    limit: Duration,
) -> ReadEnd {
    let mut byte = [0; 1];
    tokio::select! {
        biased;
        () = parent.cancelled() => ReadEnd::ParentStopped,
        result = tokio::time::timeout(limit, reader.read(&mut byte)) => match result {
            Ok(Ok(0)) => ReadEnd::Fin,
            Ok(Ok(_)) => ReadEnd::UnexpectedData,
            Ok(Err(_)) => ReadEnd::TransportError,
            Err(_) => ReadEnd::Deadline,
        }
    }
}

pub(super) async fn finish_read(
    mut reader: quinn::RecvStream,
    parent: &CancellationToken,
    limit: Duration,
) {
    match observe(&mut reader, parent, limit).await {
        ReadEnd::Fin | ReadEnd::TransportError => {}
        ReadEnd::ParentStopped | ReadEnd::UnexpectedData | ReadEnd::Deadline => {
            if reader.stop(0u32.into()).is_err() {
                // The stream was already closed. No further read is possible.
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn a_silent_peer_cannot_pin_an_explicitly_closed_control_stream() {
        let parent = CancellationToken::new();
        let (mut reader, peer) = tokio::io::duplex(1);
        let limit = Duration::from_secs(4);
        assert_eq!(
            observe(&mut reader, &parent, limit).await,
            ReadEnd::Deadline
        );
        let mut extra = b"unexpected".as_slice();
        assert_eq!(
            observe(&mut extra, &parent, limit).await,
            ReadEnd::UnexpectedData
        );
        drop(peer);
        assert_eq!(observe(&mut reader, &parent, limit).await, ReadEnd::Fin);
        parent.cancel();
        assert_eq!(
            observe(&mut reader, &parent, limit).await,
            ReadEnd::ParentStopped
        );
    }
}
