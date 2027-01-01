// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Per-generation accounting and the one consumable queue shared by all readers.
//! A reader keeps neither the session registry nor listener control handles alive.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Instant;

use super::statistics::{CoreSessionTotals, SessionSample};
use super::{
    AsyncRawSocksSessionReport, AsyncRawSocksSessionTermination, CoreNativeRawSocksObserver,
    CoreNativeRawSocksSessionRecord, CoreNativeRawSocksSnapshot, CoreSessionIngress,
};
use crate::native_socks_results::{CoreNativeSocksMemorySnapshot, SessionRecords};
use crate::vless_raw_state::RawSessionFacts;

pub(super) struct ObservationState {
    pub(super) snapshot: CoreNativeRawSocksSnapshot,
    pub(super) totals: CoreSessionTotals,
    records: SessionRecords<CoreNativeRawSocksSessionRecord>,
}

pub(crate) struct SessionHistory {
    limit: usize,
    state: Mutex<ObservationState>,
}

impl SessionHistory {
    pub(super) fn new(
        active_capacity: usize,
        handshake_capacity: usize,
        limit: usize,
    ) -> Arc<Self> {
        let snapshot = CoreNativeRawSocksSnapshot {
            active_capacity,
            handshake_capacity,
            ..Default::default()
        };
        let records = SessionRecords::new(CoreNativeSocksMemorySnapshot {
            record_bytes: std::mem::size_of::<CoreNativeRawSocksSessionRecord>(),
            report_bytes: std::mem::size_of::<AsyncRawSocksSessionReport>(),
            observer_bytes: std::mem::size_of::<CoreNativeRawSocksObserver>(),
            observation_state_bytes: std::mem::size_of::<ObservationState>(),
            ..Default::default()
        });
        Arc::new(Self {
            limit,
            state: Mutex::new(ObservationState {
                snapshot,
                totals: CoreSessionTotals::default(),
                records,
            }),
        })
    }

    pub(super) fn state(&self) -> MutexGuard<'_, ObservationState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(super) fn retains_details(&self) -> bool {
        self.limit != 0
    }

    #[cfg(feature = "tun-tcp")]
    pub(crate) fn listener_snapshot(&self) -> CoreNativeRawSocksSnapshot {
        self.state().snapshot
    }

    pub(crate) fn memory_snapshot(&self) -> CoreNativeSocksMemorySnapshot {
        self.state().records.snapshot(self.limit)
    }

    pub(crate) fn session_totals(&self) -> CoreSessionTotals {
        self.state().totals.clone()
    }

    pub(crate) fn take_session(&self) -> Option<CoreNativeRawSocksSessionRecord> {
        self.state()
            .records
            .pop(CoreNativeRawSocksSessionRecord::heap)
    }

    pub(crate) fn drain_sessions(&self) -> Vec<CoreNativeRawSocksSessionRecord> {
        self.state().records.take_batch()
    }

    pub(super) fn record(
        &self,
        ingress: CoreSessionIngress,
        id: usize,
        admitted_at: Instant,
        peer_addr: SocketAddr,
        mut report: AsyncRawSocksSessionReport,
        facts: Option<&RawSessionFacts>,
    ) {
        // Sample the registered stream before locking the generation's history.
        // A Portal has already classified its exchange. A dial failure, for
        // example, may explain a successfully delivered rejection. Preserve
        // that diagnostic without replacing the Portal's terminal outcome.
        let sample = if let Some(facts) = facts {
            if self.retains_details() {
                match ingress {
                    CoreSessionIngress::NativeStream => report.finalize_io(facts.snapshot()),
                    #[cfg(all(feature = "transport-nowhere", feature = "quic"))]
                    CoreSessionIngress::NowhereQuic => report.io = facts.snapshot(),
                }
                SessionSample::capture(&report.io)
            } else {
                let sample = facts.inspect_io(SessionSample::capture);
                if ingress == CoreSessionIngress::NativeStream {
                    report.apply_first_failure(sample.first_failure);
                }
                sample
            }
        } else {
            SessionSample::capture(&report.io)
        };
        let mut state = self.state();
        state.totals.record(sample);
        let s = &mut state.snapshot;
        #[cfg(all(feature = "transport-nowhere", feature = "quic"))]
        if ingress == CoreSessionIngress::NowhereQuic {
            s.nowhere_quic_active -= 1;
        }
        s.reports_completed = s.reports_completed.saturating_add(1);
        s.close_errors = s
            .close_errors
            .saturating_add(usize::from(report.close_error.is_some()));
        let counter = match report.result {
            Ok(AsyncRawSocksSessionTermination::Blocked) => &mut s.blocked,
            Ok(AsyncRawSocksSessionTermination::AddressRejected) => &mut s.address_rejected,
            Ok(AsyncRawSocksSessionTermination::DirectionsClosed) => &mut s.directions_closed,
            Ok(AsyncRawSocksSessionTermination::Cancelled) => &mut s.cancelled,
            Err(_) => &mut s.session_errors,
        };
        *counter = counter.saturating_add(1);
        if !self.retains_details() {
            return;
        }
        let result = state.records.try_push_with(self.limit, || {
            let record = CoreNativeRawSocksSessionRecord {
                id,
                ingress,
                admitted_at,
                peer_addr,
                report,
            };
            let heap = record.heap();
            (record, heap)
        });
        if result.is_err() {
            state.snapshot.records_dropped = state.snapshot.records_dropped.saturating_add(1);
        }
        drop(state);
        drop(result);
    }
}

#[cfg(all(feature = "transport-nowhere", feature = "quic"))]
impl weneed_protocols::nowhere::QuicFlowReports for CoreNativeRawSocksObserver {
    fn started(&self) -> bool {
        self.update(|snapshot| snapshot.nowhere_quic_active += 1);
        self.history.retains_details()
    }

    fn abandoned(&self) {
        self.update(|snapshot| snapshot.nowhere_quic_active -= 1);
    }

    fn completed(
        &self,
        id: usize,
        admitted_at: Instant,
        peer_addr: SocketAddr,
        report: AsyncRawSocksSessionReport,
    ) {
        let facts = self.registry.get(id);
        self.history.record(
            CoreSessionIngress::NowhereQuic,
            id,
            admitted_at,
            peer_addr,
            report,
            facts.as_deref(),
        );
    }
}
