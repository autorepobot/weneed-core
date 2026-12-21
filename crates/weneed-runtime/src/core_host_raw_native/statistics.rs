// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Bounded, generation-wide session counts independent of diagnostic history.

use crate::vless_raw_state::{
    VlessRawEncryptionHandshake, VlessRawFailure, VlessRawFailureKind, VlessRawIoSnapshot,
    VlessRawPhase, VlessRawSecurity,
};
use crate::{GrpcRequestEnd, GrpcResponseCompletion};

/// Preserve exact totals without keeping an unbounded number of status codes.
const MAX_GROUPS: usize = 128;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SessionCounts<K> {
    groups: Vec<(K, usize)>,
    ungrouped: usize,
}

impl<K> Default for SessionCounts<K> {
    fn default() -> Self {
        Self {
            groups: Vec::new(),
            ungrouped: 0,
        }
    }
}

impl<K: Eq> SessionCounts<K> {
    fn record(&mut self, key: K) {
        if let Some((_, count)) = self
            .groups
            .iter_mut()
            .find(|(existing, _)| *existing == key)
        {
            *count = count.saturating_add(1);
        } else if self.groups.len() < MAX_GROUPS {
            self.groups.push((key, 1));
        } else {
            self.ungrouped = self.ungrouped.saturating_add(1);
        }
    }

    /// Distinct groups in order of first observation.
    #[must_use]
    pub fn groups(&self) -> &[(K, usize)] {
        &self.groups
    }

    /// Events with a new key after the group budget was reached.
    #[must_use]
    pub const fn ungrouped(&self) -> usize {
        self.ungrouped
    }
}

#[cfg(feature = "transport-ws")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WsRetirementGroup {
    pub outcome: crate::WsRetirementOutcome,
    pub operation: Option<crate::WsFailureOperation>,
    pub error_kind: Option<std::io::ErrorKind>,
    pub error_source: Option<crate::WsRetirementErrorSource>,
    pub raw_os_error: Option<i32>,
}

#[cfg(feature = "transport-ws")]
#[derive(Clone, Copy)]
struct WsSample {
    closed: bool,
    peer_close: bool,
    failure: Option<(crate::WsFailureOperation, std::io::ErrorKind)>,
    outcome: Option<WsRetirementGroup>,
}

#[cfg(feature = "transport-ws")]
impl WsSample {
    fn capture(snapshot: &crate::WsClosureSnapshot) -> Self {
        let error = snapshot.retirement_error.as_ref();
        Self {
            closed: snapshot.protocol_closed_at.is_some(),
            peer_close: snapshot.peer_close.is_some(),
            failure: snapshot
                .first_failure
                .as_ref()
                .map(|failure| (failure.operation, failure.error.kind)),
            outcome: snapshot.outcome.map(|outcome| WsRetirementGroup {
                outcome,
                operation: snapshot.retirement_operation,
                error_kind: error.map(|e| e.kind),
                error_source: error.map(|e| e.source),
                raw_os_error: error.and_then(|e| e.raw_os_error),
            }),
        }
    }
}

#[cfg(feature = "transport-ws")]
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct WsRetirementTotals {
    pub observed: usize,
    pub protocol_closed: usize,
    pub completed: usize,
    pub pending: usize,
    pub peer_close: usize,
    pub first_failures: SessionCounts<(crate::WsFailureOperation, std::io::ErrorKind)>,
    pub outcomes: SessionCounts<WsRetirementGroup>,
}

#[cfg(feature = "transport-ws")]
impl WsRetirementTotals {
    pub(super) fn observe(&mut self, snapshot: &crate::WsClosureSnapshot) {
        self.record(WsSample::capture(snapshot));
    }

    fn record(&mut self, sample: WsSample) {
        let WsSample {
            closed,
            peer_close,
            failure,
            outcome,
        } = sample;
        self.peer_close = self.peer_close.saturating_add(usize::from(peer_close));
        if let Some(cause) = failure {
            self.first_failures.record(cause);
        }
        self.observed = self.observed.saturating_add(1);
        self.protocol_closed = self.protocol_closed.saturating_add(usize::from(closed));
        if let Some(group) = outcome {
            self.completed = self.completed.saturating_add(1);
            self.outcomes.record(group);
        } else if closed {
            self.pending = self.pending.saturating_add(1);
        }
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct CoreSessionTotals {
    pub first_failures: SessionCounts<(VlessRawPhase, VlessRawFailureKind)>,
    pub grpc_status_ok: usize,
    pub grpc_legacy_missing_status: usize,
    pub grpc_local_end_submitted: usize,
    pub grpc_peer_stopped_after_response: usize,
    pub grpc_request_end_unobserved: usize,
    /// Authenticated session observations can refer to the same physical carrier.
    pub reality_authenticated: usize,
    pub reality_tls13: usize,
    pub reality_alpn_absent: usize,
    pub reality_alpn_h2: usize,
    pub reality_other_alpn: usize,
    pub encryption_one_rtt: usize,
    pub encryption_zero_rtt: usize,
    pub encryption_direct_reads: usize,
    pub encryption_direct_writes: usize,
    pub encryption_direct_read_bytes: u64,
    pub encryption_direct_write_accepted_bytes: u64,
    #[cfg(feature = "transport-anytls")]
    pub anytls_cancelled_drain_expired: usize,
    #[cfg(feature = "transport-anytls")]
    pub anytls_cancelled_peer_closed: usize,
    #[cfg(feature = "transport-anytls")]
    pub anytls_alert_undelivered: usize,
    #[cfg(feature = "transport-ws")]
    pub ws: WsRetirementTotals,
    #[cfg(feature = "transport-ws")]
    pub inbound_ws: WsRetirementTotals,
}

enum RequestEnd {
    Local,
    Peer,
    Unobserved,
}
enum Alpn {
    Absent,
    H2,
    Other,
}

/// Only copy the terminal classifications used by the counters. The per-session
/// facts lock is released before the observer acquires its accounting lock.
pub(super) struct SessionSample {
    pub first_failure: Option<VlessRawFailure>,
    grpc_response: Option<GrpcResponseCompletion>,
    grpc_end: Option<RequestEnd>,
    reality: Option<(bool, Alpn)>,
    encryption: Option<VlessRawEncryptionHandshake>,
    read_committed: bool,
    write_committed: bool,
    read_bytes: u64,
    write_bytes: u64,
    #[cfg(feature = "transport-ws")]
    ws: Option<WsSample>,
}

impl SessionSample {
    pub fn capture(io: &VlessRawIoSnapshot) -> Self {
        let grpc_end = match io.grpc_request_end {
            Some(GrpcRequestEnd::LocalEndSubmitted { .. }) => Some(RequestEnd::Local),
            Some(GrpcRequestEnd::PeerStoppedAfterCompleteResponse { .. }) => Some(RequestEnd::Peer),
            None => io.grpc_parent_generation.map(|_| RequestEnd::Unobserved),
        };
        let reality = (io.security == Some(VlessRawSecurity::Reality)
            && io.authenticated_at.is_some())
        .then(|| {
            let alpn = match io.negotiated_alpn_escaped.as_deref() {
                None => Alpn::Absent,
                Some("h2") => Alpn::H2,
                Some(_) => Alpn::Other,
            };
            (io.negotiated_tls_version == Some(0x0304), alpn)
        });
        #[cfg(feature = "transport-ws")]
        let ws = io.ws_closure.as_ref().map(WsSample::capture);
        Self {
            first_failure: io.first_failure,
            grpc_response: io.grpc_response_completion,
            grpc_end,
            reality,
            encryption: io.encryption_handshake_mode,
            read_committed: io.encryption_direct_read_committed,
            write_committed: io.encryption_direct_write_committed,
            read_bytes: io.encryption_direct_read_bytes,
            write_bytes: io.encryption_direct_write_accepted_bytes,
            #[cfg(feature = "transport-ws")]
            ws,
        }
    }
}

impl CoreSessionTotals {
    #[cfg(feature = "transport-anytls")]
    pub(super) fn record_anytls_retirement(&mut self, event: crate::anytls_inbound::WireRetirement) {
        use crate::anytls_inbound::WireRetirement;
        let counter = match event {
            WireRetirement::CancelledDrainExpired => &mut self.anytls_cancelled_drain_expired,
            WireRetirement::CancelledPeerClosed => &mut self.anytls_cancelled_peer_closed,
            WireRetirement::AlertUndelivered => &mut self.anytls_alert_undelivered,
        };
        *counter = counter.saturating_add(1);
    }

    pub(super) fn record(&mut self, sample: SessionSample) {
        fn add(value: &mut usize) {
            *value = value.saturating_add(1);
        }
        if let Some(failure) = sample.first_failure {
            self.first_failures.record((failure.phase, failure.kind));
        }
        match sample.grpc_response {
            Some(GrpcResponseCompletion::GrpcStatusOk) => add(&mut self.grpc_status_ok),
            Some(GrpcResponseCompletion::LegacyMissingStatus) => {
                add(&mut self.grpc_legacy_missing_status);
            }
            None => {}
        }
        match sample.grpc_end {
            Some(RequestEnd::Local) => add(&mut self.grpc_local_end_submitted),
            Some(RequestEnd::Peer) => add(&mut self.grpc_peer_stopped_after_response),
            Some(RequestEnd::Unobserved) => add(&mut self.grpc_request_end_unobserved),
            None => {}
        }
        if let Some((tls13, alpn)) = sample.reality {
            add(&mut self.reality_authenticated);
            if tls13 {
                add(&mut self.reality_tls13);
            }
            match alpn {
                Alpn::Absent => add(&mut self.reality_alpn_absent),
                Alpn::H2 => add(&mut self.reality_alpn_h2),
                Alpn::Other => add(&mut self.reality_other_alpn),
            }
        }
        match sample.encryption {
            Some(VlessRawEncryptionHandshake::OneRtt) => add(&mut self.encryption_one_rtt),
            Some(VlessRawEncryptionHandshake::ZeroRtt) => add(&mut self.encryption_zero_rtt),
            None => {}
        }
        if sample.read_committed {
            add(&mut self.encryption_direct_reads);
        }
        if sample.write_committed {
            add(&mut self.encryption_direct_writes);
        }
        self.encryption_direct_read_bytes = self
            .encryption_direct_read_bytes
            .saturating_add(sample.read_bytes);
        self.encryption_direct_write_accepted_bytes = self
            .encryption_direct_write_accepted_bytes
            .saturating_add(sample.write_bytes);
        #[cfg(feature = "transport-ws")]
        if let Some(observation) = sample.ws {
            self.ws.record(observation);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(feature = "transport-anytls")]
    #[test]
    fn anytls_retirement_observations_do_not_create_session_failures() {
        use crate::anytls_inbound::WireRetirement;
        let mut totals = CoreSessionTotals::default();
        for event in [
            WireRetirement::CancelledDrainExpired,
            WireRetirement::CancelledPeerClosed,
            WireRetirement::CancelledPeerClosed,
            WireRetirement::AlertUndelivered,
        ] {
            totals.record_anytls_retirement(event);
        }
        assert_eq!(totals.anytls_cancelled_drain_expired, 1);
        assert_eq!(totals.anytls_cancelled_peer_closed, 2);
        assert_eq!(totals.anytls_alert_undelivered, 1);
        assert_eq!(totals.first_failures.groups().len(), 0);
        assert_eq!(totals.first_failures.ungrouped(), 0);
    }

    #[test]
    fn excessive_group_cardinality_preserves_totals_and_known_keys() {
        let mut counts = SessionCounts::default();
        for key in 0..MAX_GROUPS + 5 {
            counts.record(key);
        }
        counts.record(0);
        assert_eq!(counts.groups().len(), MAX_GROUPS);
        assert_eq!(counts.groups()[0], (0, 2));
        assert_eq!(counts.ungrouped(), 5);
    }
    #[cfg(feature = "transport-ws")]
    #[test]
    fn retirement_counts_keep_shutdown_errors_and_pending_independent() {
        use crate::{
            WsClosureSnapshot, WsFailureOperation, WsRetirementError, WsRetirementErrorSource,
            WsRetirementOutcome,
        };
        let now = std::time::Instant::now();
        let failed = WsClosureSnapshot {
            protocol_closed_at: Some(now),
            retired_at: Some(now),
            outcome: Some(WsRetirementOutcome::IoError),
            retirement_operation: Some(WsFailureOperation::CarrierShutdown),
            retirement_error: Some(WsRetirementError {
                kind: std::io::ErrorKind::ConnectionReset,
                raw_os_error: Some(10054),
                source: WsRetirementErrorSource::Io,
                message: String::new(),
            }),
            ..WsClosureSnapshot::default()
        };
        let pending = WsClosureSnapshot {
            protocol_closed_at: Some(now),
            retirement_operation: Some(WsFailureOperation::CarrierShutdown),
            ..WsClosureSnapshot::default()
        };
        let unstarted = WsClosureSnapshot::default();
        let mut totals = CoreSessionTotals::default();
        for snapshot in [failed, pending, unstarted] {
            let io = VlessRawIoSnapshot {
                ws_closure: Some(snapshot),
                ..Default::default()
            };
            totals.record(SessionSample::capture(&io));
        }
        assert_eq!(totals.ws.observed, 3);
        assert_eq!(totals.ws.protocol_closed, 2);
        assert_eq!(totals.ws.completed, 1);
        assert_eq!(totals.ws.pending, 1);
        let groups = totals.ws.outcomes.groups();
        assert_eq!(groups.len(), 1);
        assert_eq!(
            groups[0].0.operation,
            Some(WsFailureOperation::CarrierShutdown)
        );
        assert_eq!(groups[0].0.raw_os_error, Some(10054));
        assert_eq!(groups[0].1, 1);
    }
}
