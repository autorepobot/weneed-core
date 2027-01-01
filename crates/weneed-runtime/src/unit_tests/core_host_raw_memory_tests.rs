// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Common observation controls and bounded record-storage ownership checks.

use super::*;
use crate::native_socks_results::CoreNativeSocksMemorySnapshot;
use crate::socks_raw_async_session::{RawAcknowledgement, RawSessionFailure};
use crate::{
    AsyncSocksDirectionCounters, AsyncSocksSessionCounters, AsyncSocksSessionError,
    AsyncSocksSessionTimings, CoreVlessClientConfig, PlatformNetwork,
};
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::Barrier;
use std::thread;
use weneed_routing_core::Resolver;
use weneed_socks_wire::SocksReplyCode;

fn observer_for_capacity(active: usize, handshakes: usize) -> CoreNativeRawSocksObserver {
    CoreNativeRawSocksObserver {
        test_fault: None,
        admission: OnceLock::new(),
        history: SessionHistory::new(active, handshakes, active + handshakes),
        stop_at: OnceLock::new(),
        auth: OnceLock::new(),
        registry: Arc::default(),
        counters: Arc::default(),
        workers: Arc::default(),
        #[cfg(feature = "transport-grpc")]
        grpc: None,
        #[cfg(feature = "transport-mkcp")]
        mkcp: None,
        #[cfg(feature = "quic")]
        quic: None,
        #[cfg(feature = "quic")]
        transport_exit: transport_exit::TransportExit::default(),
    }
}

impl CoreNativeRawSocksObserver {
    fn memory_snapshot(&self) -> CoreNativeSocksMemorySnapshot {
        self.history.memory_snapshot()
    }

    fn take_session(&self) -> Option<CoreNativeRawSocksSessionRecord> {
        self.history.take_session()
    }

    fn drain_sessions(&self) -> Vec<CoreNativeRawSocksSessionRecord> {
        self.history.drain_sessions()
    }

    fn session_totals(&self) -> statistics::CoreSessionTotals {
        self.history.session_totals()
    }

    fn record(&self, value: CoreNativeRawSocksSessionRecord) {
        self.record_session(value.id, value.admitted_at, value.peer_addr, value.report);
    }
}

fn record(id: usize) -> CoreNativeRawSocksSessionRecord {
    let mut identity = String::with_capacity(256);
    write!(&mut identity, "memory-control-{id}").unwrap();
    let now = Instant::now();
    let direction = AsyncSocksDirectionCounters {
        pending_reads: 1,
        pending_writes: 2,
        first_write_failure: None,
        buffered_bytes_peak: 16_384,
        read_bytes: 11,
        committed_bytes: 12,
        reads: 13,
        writes: 14,
        partial_reads: 15,
        partial_writes: 16,
        first_committed: Some(now),
    };
    CoreNativeRawSocksSessionRecord {
        id,
        ingress: CoreSessionIngress::NativeStream,
        admitted_at: now,
        peer_addr: "127.0.0.1:12345".parse().unwrap(),
        report: AsyncRawSocksSessionReport {
            protocol_session_id: Some(identity),
            protocol_session_id_omitted: id == 4,
            result: match id % 5 {
                0 => Ok(AsyncRawSocksSessionTermination::Blocked),
                1 => Ok(AsyncRawSocksSessionTermination::AddressRejected),
                2 => Ok(AsyncRawSocksSessionTermination::Cancelled),
                3 => Ok(AsyncRawSocksSessionTermination::DirectionsClosed),
                _ => Err(RawSessionFailure::Frontend(
                    AsyncSocksSessionError::AuthenticationExecutor(
                        io::ErrorKind::ConnectionAborted,
                    ),
                )),
            },
            timings: AsyncSocksSessionTimings {
                method_reply: Some(Duration::ZERO),
                password_reply: None,
                handshake_finished: Some(Duration::from_micros(3)),
                upload_ready: Some(Duration::from_micros(4)),
                connect_reply: Some(Duration::from_micros(5)),
                first_upload_submitted: Some(Duration::from_micros(6)),
                first_upload: Some(Duration::from_micros(7)),
                first_download: Some(Duration::from_micros(9)),
                downlink_eof: Some(Duration::from_micros(10)),
                cancellation_observed: Some(Duration::from_micros(11)),
                relay_finished: Some(Duration::from_micros(12)),
                close_finished: Some(Duration::from_micros(13)),
                close_duration: Some(Duration::from_micros(14)),
                session_finished: Duration::from_micros(15),
            },
            counters: AsyncSocksSessionCounters {
                handshake_read_bytes: 21,
                handshake_write_bytes: 22,
                handshake_partial_reads: 23,
                handshake_partial_writes: 24,
                connect_reply_bytes: 25,
                connect_reply_partial_writes: 26,
                pipeline_bytes: 27,
                pipeline_committed: 28,
                uplink: direction,
                downlink: AsyncSocksDirectionCounters {
                    ..direction
                },
            },
            connect_reply: Some(SocksReplyCode::Succeeded),
            close_error: Some(io::ErrorKind::ConnectionReset),
            upload_eof: Some(Duration::from_micros(12)),
            upload_end: Some(crate::VlessRawUploadEnd::XhttpPacketUploadsDrained { at: now }),
            acknowledgement: RawAcknowledgement::NotApplicable,
            io: crate::vless_raw_state::VlessRawIoSnapshot {
                payload_write_accepted_bytes: 31,
                response_header_bytes: 2,
                ..Default::default()
            },
        },
    }
}

#[test]
fn writer_capture_preserves_submission_without_copying_disabled_session_details() {
    for limit in [0, 1] {
        let observer = observer_for_capacity(limit, 0);
        let registration = observer.session_admitted();
        let id = registration.id();
        let facts = observer.registry.get(id).unwrap();
        let admitted = Instant::now();
        let delay = Duration::from_millis(7);
        let submitted = admitted + delay;
        facts.update(|io| {
            io.first_payload_write_at = Some(submitted);
            io.negotiated_alpn_escaped = Some("h2".to_owned());
            io.matched_asn = Some("AS64512".to_owned());
        });
        let mut value = record(id);
        let report = &mut value.report;
        assert_eq!(
            report.capture_writer_facts(&facts, admitted),
            Some(submitted)
        );
        assert_eq!(report.timings.first_upload_submitted, Some(delay));
        if limit == 0 {
            assert!(report.io.negotiated_alpn_escaped.is_none());
            assert!(report.io.matched_asn.is_none());
        } else {
            assert_eq!(report.io, facts.snapshot());
        }
        assert_eq!(
            facts.inspect_io(|io| io.matched_asn.clone()).as_deref(),
            Some("AS64512")
        );
        observer.record(value);
        observer.handshake_released();
        drop(registration);
        observer.session_finished();
        assert_eq!(observer.snapshot().reports_completed, 1);
        assert_eq!(observer.drain_sessions().len(), limit);
    }
}

#[cfg(all(feature = "transport-nowhere", feature = "quic"))]
#[test]
fn portal_outcome_and_transport_diagnostics_remain_independent() {
    use crate::native_socks_transport::NativeFrontendReport;
    use crate::{VlessRawFailure, VlessRawFailureKind, VlessRawPhase};
    use weneed_protocols::nowhere::QuicFlowReports;

    for capacity in [0, 1, 16] {
        let observer = observer_for_capacity(capacity, 0);
        let outcomes = [
            Ok(AsyncRawSocksSessionTermination::DirectionsClosed),
            Ok(AsyncRawSocksSessionTermination::Blocked),
            Ok(AsyncRawSocksSessionTermination::Cancelled),
            Ok(AsyncRawSocksSessionTermination::DirectionsClosed),
            Err(AsyncSocksSessionError::Session(
                crate::SocksSessionError::RelayIo {
                    direction: crate::SocksRelayDirection::Uplink,
                    operation: crate::SocksRelayOperation::Read,
                    kind: io::ErrorKind::ConnectionReset,
                },
            )),
        ];
        for (index, outcome) in outcomes.into_iter().enumerate() {
            let details = observer.started();
            assert_eq!(details, capacity != 0);
            let registration = observer.registry.register_with_report_details(details);
            let id = registration.id();
            if index == 1 {
                // A failed outbound setup was converted to a Portal rejection.
                let cause = VlessRawFailure::new(
                    VlessRawPhase::Connect,
                    VlessRawFailureKind::Io(io::ErrorKind::ConnectionRefused),
                );
                let facts = observer.registry.get(id).expect("live setup");
                assert_eq!(facts.fail(cause), cause);
            }
            let mut report = AsyncRawSocksSessionReport::new_report();
            report.set_result(outcome);
            observer.completed(id, Instant::now(), ([127, 0, 0, 1], 10).into(), report);
            drop(registration);
            let current = observer.snapshot();
            assert_eq!(current.active_sessions(), 0);
            assert_eq!(current.reports_completed, index + 1);
            if index == 3 {
                assert_eq!(
                    (
                        current.directions_closed,
                        current.blocked,
                        current.cancelled,
                        current.session_errors
                    ),
                    (2, 1, 1, 0),
                    "capacity={capacity}"
                );
            }
        }
        let snapshot = observer.snapshot();
        assert_eq!(snapshot.session_errors, 1);
        assert_eq!(snapshot.records_dropped, if capacity == 1 { 4 } else { 0 });
        let details = observer.drain_sessions();
        assert_eq!(details.len(), capacity.min(outcomes.len()));
        for (entry, outcome) in details.iter().zip(outcomes) {
            assert_eq!(entry.ingress, CoreSessionIngress::NowhereQuic);
            assert_eq!(
                entry.report.result,
                outcome.map_err(RawSessionFailure::Frontend)
            );
        }
        if capacity == 16 {
            assert_eq!(
                details[1]
                    .report
                    .io
                    .first_failure
                    .expect("diagnostic")
                    .phase,
                VlessRawPhase::Connect,
            );
        }
        assert_eq!(observer.session_totals().first_failures.groups().len(), 1);
        assert_eq!(observer.snapshot().reports_completed, 5);
        assert_eq!(observer.started(), capacity != 0);
        observer.abandoned();
        assert_eq!(observer.snapshot(), snapshot);
    }
}

#[test]
fn disabled_and_overflowing_queues_keep_identical_terminal_facts() {
    use crate::{
        GrpcRequestEnd, GrpcResponseCompletion, VlessRawEncryptionHandshake, VlessRawFailure,
        VlessRawFailureKind, VlessRawPhase, VlessRawSecurity,
    };
    let mut reference = None;
    for limit in [0, 1, 4] {
        let observer = observer_for_capacity(limit, 0);
        for id in 1..=4 {
            let registration = observer.registry.register();
            assert_eq!(id, registration.id());
            let facts = observer.registry.get(id).unwrap();
            facts.update(|io| {
                io.grpc_parent_generation = Some(1);
                io.grpc_response_completion = Some(if id == 1 {
                    GrpcResponseCompletion::LegacyMissingStatus
                } else {
                    GrpcResponseCompletion::GrpcStatusOk
                });
                io.grpc_request_end =
                    (id == 2).then(|| GrpcRequestEnd::LocalEndSubmitted { at: Instant::now() });
                io.security = Some(VlessRawSecurity::Reality);
                io.authenticated_at = Some(Instant::now());
                io.negotiated_tls_version = Some(0x0304);
                io.negotiated_alpn_escaped = (id > 1).then(|| "h2".to_owned());
                io.encryption_handshake_mode = Some(VlessRawEncryptionHandshake::OneRtt);
                io.encryption_direct_read_committed = true;
                io.encryption_direct_read_bytes = 64;
                io.encryption_direct_write_accepted_bytes = u64::MAX;
                if id == 3 {
                    io.first_failure = Some(VlessRawFailure::new(
                        VlessRawPhase::ResponseHeader,
                        VlessRawFailureKind::HandshakeEof,
                    ));
                }
            });
            observer.record(record(id));
            drop(registration);
        }
        let snapshot = observer.snapshot();
        let memory = observer.memory_snapshot();
        assert_eq!(snapshot.reports_completed, 4);
        assert_eq!(snapshot.session_errors, 2);
        assert_eq!(snapshot.records_dropped, if limit == 1 { 3 } else { 0 });
        assert_eq!(memory.queue_len, limit);
        assert_eq!(memory.queue_limit, limit);
        if limit == 0 {
            assert_eq!(memory.queue_capacity_bytes, 0);
            assert_eq!(memory.queue_growth_events, 0);
            assert_eq!(memory.queue_string_capacity_bytes, 0);
            assert_eq!(observer.take_session(), None);
        }
        let totals = observer.session_totals();
        assert_eq!(
            totals.first_failures.groups(),
            &[(
                (
                    VlessRawPhase::ResponseHeader,
                    VlessRawFailureKind::HandshakeEof
                ),
                1
            )]
        );
        assert_eq!(totals.grpc_status_ok, 3);
        assert_eq!(totals.grpc_legacy_missing_status, 1);
        assert_eq!(totals.grpc_local_end_submitted, 1);
        assert_eq!(totals.grpc_request_end_unobserved, 3);
        assert_eq!(totals.reality_authenticated, 4);
        assert_eq!(totals.reality_tls13, 4);
        assert_eq!(totals.reality_alpn_absent, 1);
        assert_eq!(totals.reality_alpn_h2, 3);
        assert_eq!(totals.encryption_one_rtt, 4);
        assert_eq!(totals.encryption_direct_reads, 4);
        assert_eq!(totals.encryption_direct_read_bytes, 256);
        assert_eq!(totals.encryption_direct_write_accepted_bytes, u64::MAX);
        let drained = observer.drain_sessions();
        assert_eq!(drained.len(), limit);
        assert_eq!(observer.session_totals(), totals);
        assert_eq!(reference.get_or_insert_with(|| totals.clone()), &totals);
    }
}

#[test]
fn individual_reads_share_the_exact_fifo_budget_with_batch_consumers() {
    let observer = observer_for_capacity(2, 1);
    for id in 1..=4 {
        observer.record(record(id));
    }
    assert_eq!(observer.snapshot().records_dropped, 1);
    let head = observer.take_session().unwrap();
    assert_eq!(head.id, 1);
    let released = head.heap();
    let memory = observer.memory_snapshot();
    assert_eq!(memory.queue_len, 2);
    assert_eq!(memory.single_records_taken, 1);
    assert_eq!(
        memory.single_string_capacity_bytes_total,
        released.string_capacity
    );
    observer.record(record(5));
    assert_eq!(observer.memory_snapshot().queue_len, 3);
    let tail = observer.drain_sessions();
    assert_eq!(tail.iter().map(|r| r.id).collect::<Vec<_>>(), [2, 3, 5]);
    assert_eq!(observer.memory_snapshot().queue_capacity_bytes, 0);
    assert_eq!(observer.memory_snapshot().queue_string_capacity_bytes, 0);
    observer.record(record(6));
    assert_eq!(observer.take_session().unwrap().id, 6);
    assert_eq!(observer.take_session(), None);
    let snapshot = observer.snapshot();
    let memory = observer.memory_snapshot();
    assert_eq!(memory.queue_capacity, 0);
    assert_eq!(memory.single_reads, 3);
    assert_eq!(memory.single_records_taken, 2);
    assert_eq!(memory.drained_records, 3);
    assert_eq!(memory.queue_string_len_bytes, 0);
    assert_eq!(
        snapshot.reports_completed,
        snapshot.records_dropped + memory.drained_records + memory.single_records_taken
    );
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "non-power-of-two memory fixture checks every drained field and heap ownership transition"
)]
fn memory_non_power_of_two_limit_preserves_fields_and_drained_heap_ownership() {
    let observer = observer_for_capacity(3, 3);
    let initial = observer.memory_snapshot();
    let record_size = std::mem::size_of::<CoreNativeRawSocksSessionRecord>();
    assert_eq!(initial.record_bytes, record_size);
    assert_eq!(
        initial.report_bytes,
        std::mem::size_of::<AsyncRawSocksSessionReport>()
    );
    assert_eq!(
        initial.observer_bytes,
        std::mem::size_of::<CoreNativeRawSocksObserver>()
    );
    assert_eq!(
        initial.observation_state_bytes,
        std::mem::size_of::<ObservationState>()
    );
    assert_eq!(initial.queue_limit, 6);
    assert_eq!(initial.queue_len, 0);
    assert_eq!(initial.queue_capacity, 0);
    assert_eq!(
        initial.queue_capacity_bytes,
        initial.queue_initial_capacity_bytes
    );
    assert!(
        observer.drain_sessions().is_empty(),
        "expected empty session queue"
    );
    let mut expected = Vec::new();
    let mut string_len = 0;
    let mut string_capacity = 0;
    for id in [3, 1, 5, 2, 6, 4] {
        let value = record(id);
        let identity = value.report.protocol_session_id.as_ref().unwrap();
        string_len += identity.len();
        string_capacity += identity.capacity();
        expected.push(value.clone());
        observer.record(value);
    }
    observer.record(record(100));
    let full = observer.memory_snapshot();
    assert_eq!(full.queue_len, 6);
    assert_eq!(full.queue_len_peak, 6);
    assert_eq!(full.queue_string_len_bytes, string_len);
    assert_eq!(full.queue_string_capacity_bytes, string_capacity);
    assert!(full.queue_growth_events > 0);
    let outcomes = observer.snapshot();
    assert_eq!(outcomes.reports_completed, 7);
    assert_eq!(outcomes.records_dropped, 1);
    assert_eq!((outcomes.blocked, outcomes.address_rejected), (2, 2));
    assert_eq!(
        (
            outcomes.cancelled,
            outcomes.directions_closed,
            outcomes.session_errors
        ),
        (1, 1, 1)
    );
    assert_eq!(outcomes.close_errors, 7);
    let drained = observer.drain_sessions();
    assert_eq!(drained, expected);
    let empty = observer.memory_snapshot();
    assert_eq!(empty.queue_len, 0);
    assert_eq!(empty.queue_capacity_bytes, initial.queue_capacity_bytes);
    assert_eq!(empty.queue_string_capacity_bytes, 0);
    assert_eq!(empty.queue_string_len_bytes, 0);
    assert_eq!(empty.queue_string_capacity_bytes_peak, string_capacity);
    assert_eq!(empty.drained_string_capacity_bytes_total, string_capacity);
    assert_eq!(empty.drained_string_len_bytes_total, string_len);
    assert_eq!(empty.last_drain_capacity, drained.capacity());
    assert_eq!(
        empty.last_drain_capacity_bytes,
        drained.capacity() * empty.record_bytes
    );
    assert_eq!(empty.drain_record_move_bytes_total, 0);
    assert_eq!(
        (
            empty.drain_calls,
            empty.drain_nonempty_calls,
            empty.drained_records
        ),
        (2, 1, 6)
    );
    assert_eq!(empty.allocator_actual_move_bytes, None);
    assert_eq!(empty.consumer_retained_bytes, None);
    assert_eq!(empty.record_storage_transfer_events, 1);
    let retained_capacity: usize = drained
        .iter()
        .map(|value| {
            value
                .report
                .protocol_session_id
                .as_ref()
                .unwrap()
                .capacity()
        })
        .sum();
    assert_eq!(retained_capacity, string_capacity);
    observer.record(record(7));
    assert_eq!(drained, expected);
    assert_eq!(observer.drain_sessions()[0].id, 7);
    assert!(
        observer.drain_sessions().is_empty(),
        "expected empty session queue"
    );
    assert_eq!(observer.snapshot().records_dropped, 1);
}

/// The candidate starts empty through the real constructor, so growth needs no
/// test-only replacement of container storage or accounting.
fn growth_control_observer() -> CoreNativeRawSocksObserver {
    observer_for_capacity(5, 5)
}

#[test]
fn memory_growth_control_sees_capacity_changes_and_retained_high_water() {
    let observer = growth_control_observer();
    let mut expected_growths = 0;
    let mut expected_existing = 0;
    for id in 0..10 {
        let before = observer.memory_snapshot();
        observer.record(record(id));
        let after = observer.memory_snapshot();
        if after.queue_capacity > before.queue_capacity {
            expected_growths += 1;
            expected_existing += before.queue_len;
        }
        assert_eq!(after.queue_growth_events, expected_growths);
        assert_eq!(
            after.queue_growth_existing_records_upper_bound,
            expected_existing
        );
    }
    assert!(expected_growths > 0);
    assert!(expected_existing > 0);
    let peak = observer.memory_snapshot();
    observer.record(record(10));
    assert_eq!(observer.snapshot().records_dropped, 1);
    let retained_batch = observer.drain_sessions();
    assert_eq!(retained_batch.len(), 10);
    assert_eq!(retained_batch.capacity(), peak.queue_capacity);
    let low = observer.memory_snapshot();
    assert_eq!(low.queue_len, 0);
    assert_eq!(low.queue_capacity, 0);
    assert_eq!(low.queue_capacity_peak, peak.queue_capacity);
    assert_eq!(low.queue_len_peak, 10);
    for id in 20..30 {
        observer.record(record(id));
    }
    assert!(observer.memory_snapshot().queue_growth_events > expected_growths);
    assert_eq!(
        retained_batch
            .iter()
            .map(|value| value.id)
            .collect::<Vec<_>>(),
        (0..10).collect::<Vec<_>>()
    );
    let ids: Vec<_> = observer
        .drain_sessions()
        .iter()
        .map(|value| value.id)
        .collect();
    assert_eq!(ids, (20..30).collect::<Vec<_>>());
    drop(retained_batch);
    let released = observer.memory_snapshot();
    assert_eq!(released.queue_capacity, 0);
    assert_eq!(released.queue_string_capacity_bytes, 0);
    assert_eq!(released.record_storage_transfer_events, 2);
    assert_eq!(released.drain_record_move_bytes_total, 0);
}

#[test]
fn memory_bounded_growth_refills_small_odd_and_full_limits_after_storage_transfer() {
    for active in [1, 3, 5, 2048] {
        let limit = 2 * active;
        let observer = observer_for_capacity(active, active);
        assert_eq!(observer.memory_snapshot().queue_initial_capacity_bytes, 0);
        let mut growths = 0;
        let mut existing_records = 0;
        for round in 0..2 {
            let mut expected = Vec::new();
            for index in 0..limit {
                let before = observer.memory_snapshot();
                let value = record(round * limit + limit - index);
                expected.push(value.clone());
                observer.record(value);
                let after = observer.memory_snapshot();
                assert_eq!(after.queue_limit, limit);
                assert_eq!(after.queue_len, index + 1);
                assert!(after.queue_capacity >= after.queue_len);
                assert!(after.queue_capacity <= limit);
                if after.queue_capacity > before.queue_capacity {
                    growths += 1;
                    existing_records += before.queue_len;
                }
                assert_eq!(after.queue_growth_events, growths);
                assert_eq!(
                    after.queue_growth_existing_records_upper_bound,
                    existing_records
                );
            }
            observer.record(record(usize::MAX));
            let outcomes = observer.snapshot();
            assert_eq!(outcomes.records_dropped, round + 1);
            assert_eq!(outcomes.reports_completed, (round + 1) * (limit + 1));
            let drained = observer.drain_sessions();
            assert_eq!(drained, expected);
            let empty = observer.memory_snapshot();
            assert_eq!(empty.queue_len, 0);
            assert_eq!(empty.queue_capacity, 0);
            assert_eq!(empty.queue_capacity_bytes, 0);
            assert_eq!(empty.queue_string_capacity_bytes, 0);
            assert_eq!(empty.drained_records, (round + 1) * limit);
            assert_eq!(empty.record_storage_transfer_events, round + 1);
            assert_eq!(empty.drain_record_move_bytes_total, 0);
            assert!(drained.capacity() >= limit);
            assert!(
                observer.drain_sessions().is_empty(),
                "expected empty session queue"
            );
            assert_eq!(
                observer.memory_snapshot().record_storage_transfer_events,
                round + 1
            );
        }
    }
}

#[test]
fn memory_concurrent_record_and_two_drainers_deliver_each_record_once() {
    let observer = observer_for_capacity(32, 32);
    let barrier = Barrier::new(6);
    let batches: Vec<Vec<_>> = (0..4)
        .map(|producer| (0..16).map(|index| record(producer * 16 + index)).collect())
        .collect();
    let expected: BTreeMap<_, _> = batches
        .iter()
        .flatten()
        .map(|value| (value.id, value.clone()))
        .collect();
    let mut delivered = Vec::new();
    thread::scope(|scope| {
        for batch in batches {
            let observer = &observer;
            let barrier = &barrier;
            scope.spawn(move || {
                barrier.wait();
                for value in batch {
                    observer.record(value);
                }
            });
        }
        let mut drainers = Vec::new();
        for _ in 0..2 {
            let observer = &observer;
            let barrier = &barrier;
            drainers.push(scope.spawn(move || {
                barrier.wait();
                let mut results = Vec::new();
                for _ in 0..32 {
                    let batch = observer.drain_sessions();
                    let mut previous = [None; 4];
                    for value in &batch {
                        let last = &mut previous[value.id / 16];
                        assert!(last.is_none_or(|id| id < value.id));
                        *last = Some(value.id);
                    }
                    results.extend(batch);
                    thread::yield_now();
                }
                results
            }));
        }
        for drainer in drainers {
            delivered.extend(drainer.join().unwrap());
        }
    });
    delivered.extend(observer.drain_sessions());
    assert_eq!(delivered.len(), 64);
    let actual: BTreeMap<_, _> = delivered
        .into_iter()
        .map(|value| (value.id, value))
        .collect();
    assert_eq!(actual, expected);
    assert_eq!(observer.snapshot().records_dropped, 0);
    let memory = observer.memory_snapshot();
    assert_eq!(memory.drained_records, 64);
    assert_eq!(memory.drain_calls, 65);
    assert_eq!(memory.queue_string_capacity_bytes, 0);
}

#[test]
fn memory_whole_call_timing_control_does_not_claim_allocator_or_lock_timing() {
    let observer = growth_control_observer();
    let mut record_call_max = Duration::ZERO;
    let mut drain_call_max = Duration::ZERO;
    for wave in 0..3 {
        for id in 0..10 {
            let value = record(10 * wave + id);
            let started = Instant::now();
            observer.record(value);
            record_call_max = record_call_max.max(started.elapsed());
        }
        let started = Instant::now();
        let drained = observer.drain_sessions();
        drain_call_max = drain_call_max.max(started.elapsed());
        assert_eq!(drained.len(), 10);
    }
    let memory = observer.memory_snapshot();
    assert_eq!(memory.drained_records, 30);
    assert_eq!(memory.allocator_actual_move_bytes, None);
    eprintln!(
        "MEMORY_CALL_CONTROL record_calls=30 drain_calls=3 record_call_max_ns={} drain_call_max_ns={} direct_lock_hold_ns=unavailable allocator_latency_ns=unavailable snapshot_bytes={} memory={memory:?}",
        record_call_max.as_nanos(),
        drain_call_max.as_nanos(),
        std::mem::size_of::<CoreNativeSocksMemorySnapshot>(),
    );
}

/// Whole-call elapsed time includes waiting, scheduling and observer accounting.
/// It only bounds lock hold within these observed calls; no direct lock timing,
/// allocator latency, process memory or formal performance is measured here.
#[test]
#[ignore = "bounded A2048 record/drain whole-call diagnostic at seven sizes, three rounds each"]
#[allow(
    clippy::too_many_lines,
    reason = "Keep each measured call adjacent to its untimed complete ownership and field checks"
)]
fn memory_full_capacity_whole_call_diagnostic_preserves_records() {
    let mut measured_record_calls = 0;
    let mut measured_drain_calls = 0;
    for n in [0, 1, 10, 30, 100, 1000, 4096] {
        // A fresh observer per size, then three rounds on that same observer:
        // later rounds expose reuse or allocation after storage was handed off.
        let observer = observer_for_capacity(2048, 2048);
        for round in 1..=3 {
            let before = observer.memory_snapshot();
            assert_eq!(before.queue_limit, 4096);
            assert_eq!(before.queue_len, 0);
            let incoming: Vec<_> = (0..n)
                .map(|index| record((round - 1) * n + index + 1))
                .collect();
            let expected = incoming.clone();
            let string_len: usize = incoming
                .iter()
                .filter_map(|value| value.report.protocol_session_id.as_ref())
                .map(String::len)
                .sum();
            let string_capacity: usize = incoming
                .iter()
                .filter_map(|value| value.report.protocol_session_id.as_ref())
                .map(String::capacity)
                .sum();

            let mut record_call_max: Option<Duration> = None;
            let mut record_call_total: Option<Duration> = None;
            let mut record_call_count = 0;
            for value in incoming {
                let started = Instant::now();
                observer.record(value);
                let elapsed = started.elapsed();
                record_call_count += 1;
                record_call_max = Some(record_call_max.map_or(elapsed, |old| old.max(elapsed)));
                record_call_total = Some(record_call_total.map_or(elapsed, |old| old + elapsed));
            }
            measured_record_calls += record_call_count;
            let filled = observer.memory_snapshot();
            assert_eq!(record_call_count, n);
            assert_eq!(filled.queue_len, n);
            assert!(filled.queue_capacity >= n);
            assert_eq!(filled.queue_string_len_bytes, string_len);
            assert_eq!(filled.queue_string_capacity_bytes, string_capacity);
            assert_eq!(observer.snapshot().records_dropped, 0);

            let started = Instant::now();
            let drained = observer.drain_sessions();
            let drain_call_elapsed = started.elapsed();
            measured_drain_calls += 1;
            let after_drain = observer.memory_snapshot();
            let drain_vec_capacity = drained.capacity();
            let drain_vec_capacity_bytes = drain_vec_capacity * after_drain.record_bytes;
            assert_eq!(drained, expected);
            assert_eq!(after_drain.queue_len, 0);
            assert_eq!(after_drain.drained_records, n * round);
            assert_eq!(after_drain.drained_records - before.drained_records, n);
            assert_eq!(after_drain.drain_calls - before.drain_calls, 1);
            assert_eq!(after_drain.last_drain_len, n);
            assert_eq!(after_drain.last_drain_capacity, drain_vec_capacity);
            assert_eq!(
                after_drain.last_drain_capacity_bytes,
                drain_vec_capacity_bytes
            );
            let returned_string_capacity: usize = drained
                .iter()
                .filter_map(|value| value.report.protocol_session_id.as_ref())
                .map(String::capacity)
                .sum();
            assert_eq!(returned_string_capacity, string_capacity);
            assert_eq!(
                after_drain.drained_string_capacity_bytes_total
                    - before.drained_string_capacity_bytes_total,
                string_capacity
            );
            // Destruction and all validation remain outside both call timers.
            drop(drained);
            drop(expected);
            let released = observer.memory_snapshot();
            assert_eq!(released.queue_len, 0);
            assert_eq!(released.queue_string_len_bytes, 0);
            assert_eq!(released.queue_string_capacity_bytes, 0);
            let outcomes = observer.snapshot();
            assert_eq!(outcomes.reports_completed, n * round);
            assert_eq!(outcomes.records_dropped, 0);
            assert_eq!(record_call_max.is_none(), n == 0);
            assert_eq!(record_call_total.is_none(), n == 0);
            let record_call_max_ns = record_call_max.map_or_else(
                || "unavailable".to_owned(),
                |elapsed| elapsed.as_nanos().to_string(),
            );
            let record_call_total_ns = record_call_total.map_or_else(
                || "unavailable".to_owned(),
                |elapsed| elapsed.as_nanos().to_string(),
            );
            eprintln!(
                "MEMORY_CAPACITY_CALL_CONTROL n={n} round={round} repeats=3 active_capacity=2048 record_limit=4096 record_call_count={record_call_count} record_call_max_ns={record_call_max_ns} record_call_total_ns={record_call_total_ns} drain_call_count=1 drain_call_ns={} drain_vec_len={n} drain_vec_capacity={drain_vec_capacity} drain_vec_capacity_bytes={drain_vec_capacity_bytes} returned_string_capacity_bytes={returned_string_capacity} fields_preserved=true exact_once=true overflow=0 construction_and_validation_timed=false fixture_record_vectors_counted_as_product=false fixture_vectors_dropped_before_released_snapshot=true direct_lock_hold_ns=unavailable allocator_latency_ns=unavailable os_memory=unavailable timing_scope=whole_call_elapsed_hold_upper_bound_for_observed_calls_only use=formal_performance_prohibited before={before:?} filled={filled:?} after_drain={after_drain:?} released={released:?}",
                drain_call_elapsed.as_nanos(),
            );
        }
    }
    eprintln!(
        "MEMORY_CAPACITY_CALL_TOTAL scales=7 repeats=3 measured_record_calls={measured_record_calls} measured_drain_calls={measured_drain_calls} all_fields_preserved=true exact_once=true overflow=0 scope=bounded_test_only_whole_call_diagnostic"
    );
}

#[test]
#[ignore = "bounded real Core/SOCKS start, blocked session and post-shutdown record retention"]
fn memory_real_core_shutdown_retains_records_for_control_and_repeated_drain() -> io::Result<()> {
    verify_shutdown_history(Some(CoreHostPolicy::MAX_SESSION_RECORD_CAPACITY))
}

#[test]
fn native_socket_totals_survive_shutdown_with_and_without_detailed_history() -> io::Result<()> {
    verify_shutdown_history(None)?;
    verify_shutdown_history(Some(1))
}

#[allow(
    clippy::too_many_lines,
    reason = "One bounded Core owner spans pre-start, real SOCKS, shutdown and retained-control checks"
)]
fn verify_shutdown_history(capacity: Option<usize>) -> io::Result<()> {
    use crate::{
        AllowAllSocketPolicy, CoreInstanceBuilder, PlatformNetworkCoverage,
        PlatformNetworkPurpose, RealityClientDeadlinePolicy, SocksHandshakePolicy,
        SocksListenerPolicy, SocksSessionPolicy,
    };
    use rustls::RootCertStore;
    use rustls::client::WebPkiServerVerifier;
    use std::io::{Read, Write};
    use std::net::TcpStream;
    use weneed_config_adapter::parse_native_config_json;
    use weneed_routing_core::{DomainName, FirstAddress, ResolveError, ResolveQuery};
    struct NoResolver;
    impl Resolver for NoResolver {
        fn lookup(
            &self,
            _: &DomainName,
            _: ResolveQuery,
        ) -> Result<Vec<std::net::IpAddr>, ResolveError> {
            panic!("literal memory control must not resolve DNS")
        }
    }
    let reservation = crate::test_ports::reserve_v4_tcp()?;
    let address = reservation.local_addr()?;
    let json = format!(
        r#"{{
        "general":{{"schema":{{"major":1,"minor":0}},"lifecycle":{{"shutdownDrainSecs":0}}}},
        "inbound":[{{"tag":"memory-local","protocol":"socks","listen":{{"address":"127.0.0.1","port":{}}},"settings":{{"versions":["5"],"udpRelay":false}}}}],
        "outbound":[{{"tag":"h1","protocol":"vless","server":{{"address":"127.0.0.1","port":9}},"settings":{{"uuid":"00112233-4455-6677-8899-aabbccddeeff"}},"transport":{{"type":"xhttp","settings":{{"host":"example.com","path":"/xhttp/","mode":"packet-up","headers":{{"User-Agent":"curl"}}}}}}}}],
        "route":{{"rules":[{{"when":{{"dstIp":["127.0.0.2/32"]}},"action":{{"type":"reject"}}}}],"final":"h1"}}
    }}"#,
        address.port()
    );
    let config = parse_native_config_json(&json).map_err(io::Error::other)?;
    let budget = Duration::from_secs(3);
    let poll = Duration::from_millis(5);
    let handshake = SocksHandshakePolicy::new(budget, poll).unwrap();
    let session = SocksSessionPolicy::new(handshake, budget, poll).unwrap();
    let listener = SocksListenerPolicy::new(3, 3, poll, budget, session).unwrap();
    let policy = CoreHostPolicy::new(1, listener, poll, poll, Duration::from_secs(20)).unwrap();
    let policy = match capacity {
        Some(limit) => policy.with_session_record_capacity(limit).unwrap(),
        None => policy,
    };
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let roots = webpki_roots::TLS_SERVER_ROOTS
        .iter()
        .cloned()
        .collect::<RootCertStore>();
    let verifier =
        WebPkiServerVerifier::builder_with_provider(Arc::new(roots), Arc::clone(&provider))
            .build()
            .unwrap();
    let reality = RealityClientDeadlinePolicy::new(budget, budget, budget, poll).unwrap();
    let client = CoreVlessClientConfig::new(reality, [0, 0, 1], provider, verifier);
    let network = PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::none().with(PlatformNetworkPurpose::VlessRawTcp),
    );
    let prepared = CoreInstanceBuilder::new(config, NoResolver, FirstAddress, network, policy)
        .with_vless_client(client)
        .prepare()
        .map_err(io::Error::other)?;
    let control = prepared.control();
    assert_eq!(control.native_raw_socks_memory_snapshot(), None);
    drop(reservation);
    let core = prepared.start().map_err(io::Error::other)?;
    let initial = control
        .native_raw_socks_memory_snapshot()
        .expect("running native observer");
    assert_eq!(initial.queue_limit, capacity.unwrap_or_default());
    assert_eq!(initial.queue_len, 0);
    assert_eq!(initial.queue_capacity, 0);
    let mut socket = TcpStream::connect(address)?;
    socket.set_read_timeout(Some(budget))?;
    socket.set_write_timeout(Some(budget))?;
    socket.write_all(&[5, 1, 0])?;
    let mut method = [0; 2];
    socket.read_exact(&mut method)?;
    assert_eq!(method, [5, 0]);
    socket.write_all(&[5, 1, 0, 1, 127, 0, 0, 2, 0, 7])?;
    let mut reply = [0; 10];
    socket.read_exact(&mut reply)?;
    assert_eq!(&reply[..2], &[5, 2]);
    let report = core.shutdown().map_err(io::Error::other)?;
    let native = report.native_raw_socks().unwrap();
    assert!(native.resource_cleanup_clean);
    assert_eq!(
        (
            native.snapshot.active,
            native.snapshot.sockets,
            native.snapshot.frontend_tasks
        ),
        (0, 0, 0)
    );
    assert_eq!(native.snapshot.reports_completed, 1);
    assert_eq!(native.snapshot.blocked, 1);
    assert_eq!(native.snapshot.records_dropped, 0);
    let retained = control
        .native_raw_socks_memory_snapshot()
        .expect("retained control observer");
    control.request_shutdown();
    control.wait().map_err(io::Error::other)?;
    if capacity.is_none() {
        assert_eq!(retained.queue_len, 0);
        assert_eq!(retained.queue_capacity_bytes, 0);
        assert_eq!(retained.queue_growth_events, 0);
        assert_eq!(control.take_native_raw_socks_session(), None);
        assert!(
            control.drain_native_raw_socks_sessions().is_empty(),
            "disabled recording must not retain a blocked session"
        );
        return Ok(());
    }
    assert_eq!(retained.queue_len, 1);
    assert!(retained.queue_capacity >= retained.queue_len);
    assert!(retained.queue_capacity_bytes >= retained.record_bytes);
    let drained = control.drain_native_raw_socks_sessions();
    assert_eq!(drained.len(), 1);
    assert_eq!(
        drained[0].report.result,
        Ok(AsyncRawSocksSessionTermination::Blocked)
    );
    assert_eq!(drained[0].peer_addr, socket.local_addr()?);
    assert!(
        control.drain_native_raw_socks_sessions().is_empty(),
        "expected empty native socks session queue"
    );
    let empty = control.native_raw_socks_memory_snapshot().unwrap();
    assert_eq!(empty.queue_len, 0);
    assert_eq!(empty.queue_capacity, 0);
    assert_eq!(empty.record_storage_transfer_events, 1);
    assert_eq!(empty.drained_records, 1);
    assert_eq!(empty.consumer_retained_bytes, None);
    Ok(())
}
