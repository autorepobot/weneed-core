// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! The connection slot covers stream-credit waits, the entire CONNECT
//! header and both relay halves. Only a pre-header failure can be retried.

use super::{
    ActiveOpGuard, Arc, CancellationToken, Instant, Phase, TuicOutboundEndpoint, VlessRawFailure,
};
use crate::quic_endpoint::opening::{Budget, PendingRequest};
use quinn::{RecvStream, SendStream};

impl TuicOutboundEndpoint {
    pub(super) async fn open_request(
        &self,
        header: &[u8],
        deadline: Instant,
        cancel: &CancellationToken,
        scope: Option<crate::ResolverScope>,
    ) -> Result<(SendStream, RecvStream, Arc<ActiveOpGuard>), VlessRawFailure> {
        let budget = Budget {
            deadline,
            caller: cancel,
            stopping: self.inner.pool.stop_signal(),
        };
        let mut retry = true;
        loop {
            let (session, reservation) =
                self.get_or_connect(false, deadline, cancel, scope).await?;
            match budget.wait(Phase::Connect, session.conn.open_bi()).await? {
                Ok((mut send, recv)) => {
                    let mut pending = PendingRequest::new(&mut send);
                    pending.write_header(&budget, header).await?;
                    pending.commit();
                    return Ok((send, recv, reservation));
                }
                Err(error) => {
                    session
                        .retired
                        .store(true, std::sync::atomic::Ordering::Release);
                    if !retry {
                        return Err(VlessRawFailure::io(Phase::Connect, &error.into()));
                    }
                    retry = false;
                }
            }
        }
    }
}
