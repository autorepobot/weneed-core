// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! TUIC v5 authentication owns the incoming uni streams until admission.
//! When the peer runs out of stream credit, bounded buffering allows
//! completed commands to release their slots. Connect streams and datagrams
//! stay in Quinn's bounded queues for their normal session loops.

use std::future::poll_fn;
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::AsyncReadExt;
use weneed_reality_server_flight::CancellationToken;

use super::accounts::{TuicAuthOutcome, TuicAuthenticatedUser, TuicInboundRuntime};
use super::uni::{BufferError, BufferStatus, Command, HeaderError, IncomingUni};

const MAX_PRE_AUTH_UNI_STREAMS: usize = 32;
const MAX_PRE_AUTH_TOTAL_BYTES: usize = 64 * 1024;
const UUID_LEN: usize = 16;
const TOKEN_LEN: usize = 32;

// Reserve the entire authentication frame and all possible prefixes.
// Give other concurrent streams space for a small packet before lending
// spare bytes to a large one. A single-stream endpoint needs the full
// remaining budget to return its first credit. Charge capacity, not length.
const BODY_BUDGET: usize = MAX_PRE_AUTH_TOTAL_BYTES
    - MAX_PRE_AUTH_UNI_STREAMS * IncomingUni::PREFIX_LEN
    - UUID_LEN
    - TOKEN_LEN;
const SMALL_COMMAND_RESERVE: usize = 1536;

pub(super) struct AuthenticatedPreAuth {
    pub(super) user: TuicAuthenticatedUser,
    pub(super) staged: Vec<IncomingUni>,
}

struct PendingCommands {
    streams: Vec<IncomingUni>,
    accepted: usize,
    uni_limit: usize,
}

impl PendingCommands {
    fn new(uni_limit: usize) -> Self {
        Self {
            streams: Vec::new(),
            accepted: 0,
            uni_limit: uni_limit.clamp(1, MAX_PRE_AUTH_UNI_STREAMS),
        }
    }

    async fn receive_auth(&mut self, conn: &quinn::Connection) -> Option<IncomingUni> {
        loop {
            let can_accept = self.accepted < MAX_PRE_AUTH_UNI_STREAMS;
            tokio::select! {
                biased;
                // Drain already offered streams first, up to a hard lifetime cap.
                // A reset stream does not free another pre-auth admission.
                stream = conn.accept_uni(), if can_accept => {
                    self.streams.push(IncomingUni::new(stream.ok()?));
                    self.accepted += 1;
                }
                result = poll_fn(|cx| self.poll_auth_index(cx)) => {
                    return Some(self.streams.remove(result?));
                }
            }
        }
    }

    fn poll_auth_index(&mut self, cx: &mut Context<'_>) -> Poll<Option<usize>> {
        let mut auth = None;
        let mut waiting = false;
        let mut index = 0;
        while let Some(stream) = self.streams.get_mut(index) {
            match stream.poll_command(cx) {
                Poll::Pending => waiting = true,
                Poll::Ready(Ok(Command::Authenticate)) => {
                    if auth.replace(index).is_some() {
                        return Poll::Ready(None);
                    }
                }
                Poll::Ready(Ok(Command::Packet | Command::Dissociate)) => {}
                Poll::Ready(Err(HeaderError::Invalid)) => return Poll::Ready(None),
                Poll::Ready(Err(HeaderError::Closed)) => {
                    self.streams.remove(index);
                    continue;
                }
            }
            index += 1;
        }
        if auth.is_some() || (!waiting && self.accepted == MAX_PRE_AUTH_UNI_STREAMS) {
            return Poll::Ready(auth);
        }
        // Prefer a ready Authenticate. Only drain bodies while we are
        // otherwise parked, and never dispatch before policy admission.
        if self.accepted < MAX_PRE_AUTH_UNI_STREAMS && self.buffer_commands(cx).is_err() {
            return Poll::Ready(None);
        }
        Poll::Pending
    }

    fn buffer_commands(&mut self, cx: &mut Context<'_>) -> Result<(), BufferError> {
        // A capacity-limited Quinn read can have bytes ready without a
        // registered waker. Revisit it here if a later stream ends or
        // releases padding. Each retry retires a stream or frees capacity.
        loop {
            let mut budget = BodyBudget::new();
            for stream in &self.streams {
                budget.charge(stream)?;
            }
            let mut limited = false;
            let mut retry = false;
            let mut index = 0;
            while let Some(stream) = self.streams.get_mut(index) {
                if stream.is_finished() {
                    index += 1;
                    continue;
                }
                // The current slot may reuse its own capacity. Only the other
                // live streams and still-admissible vacancies need protection.
                budget.remove_live(stream.retained_capacity());
                let limit = budget.limit(
                    stream.retained_capacity(),
                    self.uni_limit,
                    MAX_PRE_AUTH_UNI_STREAMS - self.accepted,
                );
                match stream.buffer_available(cx, limit) {
                    Ok(status) => {
                        budget.charge(stream)?;
                        match status {
                            BufferStatus::Waiting => {}
                            BufferStatus::Limited => limited = true,
                            BufferStatus::Finished => retry |= limited,
                        }
                        index += 1;
                    }
                    Err(BufferError::Closed) => {
                        self.streams.remove(index);
                        retry |= limited;
                    }
                    Err(BufferError::Capacity) => return Err(BufferError::Capacity),
                }
            }
            if limited {
                for stream in &mut self.streams {
                    retry |= stream.release_padding();
                }
            }
            if !retry {
                return Ok(());
            }
        }
    }
}

// Completed commands still own their bytes but no longer occupy live
// stream slots. Live buffers contribute only their unfunded small-command
// allowance, never a second reservation for bytes already allocated.
struct BodyBudget {
    free: usize,
    live: usize,
    shortfall: usize,
}

impl BodyBudget {
    fn new() -> Self {
        Self {
            free: BODY_BUDGET,
            live: 0,
            shortfall: 0,
        }
    }

    fn charge(&mut self, stream: &IncomingUni) -> Result<(), BufferError> {
        let held = stream.retained_capacity();
        self.free = self.free.checked_sub(held).ok_or(BufferError::Capacity)?;
        if !stream.is_finished() {
            self.live += 1;
            self.shortfall += SMALL_COMMAND_RESERVE.saturating_sub(held);
        }
        Ok(())
    }

    fn remove_live(&mut self, held: usize) {
        self.free += held;
        self.live -= 1;
        self.shortfall -= SMALL_COMMAND_RESERVE.saturating_sub(held);
    }

    fn limit(&self, held: usize, window: usize, admissions_left: usize) -> usize {
        let vacant = window.saturating_sub(self.live + 1).min(admissions_left);
        let protected = self.shortfall + vacant * SMALL_COMMAND_RESERVE;
        self.free
            .saturating_sub(protected)
            .max(held)
            .max(SMALL_COMMAND_RESERVE)
            .min(self.free)
    }
}

/// The only cancellable unit is the whole admission. No reader task can
/// outlive it, and every non-authentication prefix moves with its stream.
pub(super) async fn wait_for_authentication(
    conn: &quinn::Connection,
    zero_rtt_accepted: Option<quinn::ZeroRttAccepted>,
    runtime: &TuicInboundRuntime,
    auth_timeout: Duration,
    uni_limit: usize,
    stop: &CancellationToken,
) -> Option<AuthenticatedPreAuth> {
    let mut pending = PendingCommands::new(uni_limit);
    let credentials = async {
        let mut auth = pending.receive_auth(conn).await?.into_body();
        let mut uuid = [0; UUID_LEN];
        let mut token = [0; TOKEN_LEN];
        auth.read_exact(&mut uuid).await.ok()?;
        auth.read_exact(&mut token).await.ok()?;
        if let Some(handshake) = zero_rtt_accepted {
            // On the server this signals handshake completion. The returned
            // acceptance flag is only meaningful to the client.
            handshake.await;
        }
        Some((uuid, token))
    };
    let (uuid, token) = tokio::select! {
        biased;
        () = stop.cancelled() => return None,
        _ = conn.closed() => return None,
        () = tokio::time::sleep(auth_timeout) => return None,
        result = credentials => result?,
    };
    if stop.is_cancelled() || conn.close_reason().is_some() {
        return None;
    }
    let TuicAuthOutcome::Authenticated(user) = runtime.verify_connection_auth(conn, &uuid, &token)
    else {
        return None;
    };
    Some(AuthenticatedPreAuth {
        user,
        staged: pending.streams,
    })
}

#[cfg(test)]
#[path = "../unit_tests/pre_auth_stream_tests.rs"]
mod pre_auth_stream_tests;
