// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Metadata-only public receipts. Times are process-local monotonic offsets.
use std::time::Instant;

use serde_json::{Value, json};
use weneed_runtime::{
    CoreNativeRawSocksSessionRecord, GrpcRequestEnd, RawServerAsyncSnapshot, VlessRawUploadEnd,
};

fn ns(origin: Instant, at: Option<Instant>) -> Option<String> {
    at.map(|at| at.saturating_duration_since(origin).as_nanos().to_string())
}

#[cfg(feature = "transport-xhttp")]
pub(super) fn xhttp_clients(report: &weneed_runtime::CoreRunReport) -> Value {
    let tasks = report.native_raw_socks().and_then(|raw| raw.xhttp_tcp_tasks);
    json!({
        "tcp_tasks": tasks.map(|tasks| json!({
            "started": tasks.started, "joined": tasks.joined, "failed": tasks.failed,
        }))
    })
}

#[cfg(feature = "transport-mkcp")]
pub(super) fn mkcp(snapshot: weneed_runtime::MkcpClientSnapshot) -> Value {
    json!({
        "started": snapshot.started, "joined": snapshot.joined, "outstanding": snapshot.outstanding(),
        "peer_terminated": snapshot.peer_terminated, "local_close_unconfirmed": snapshot.local_close_unconfirmed,
        "cancelled": snapshot.cancelled, "path_revoked": snapshot.path_revoked, "failed": snapshot.failed,
        "aborted": snapshot.aborted, "panicked": snapshot.panicked, "shutdown_timed_out": snapshot.shutdown_timed_out,
        "first_failure": snapshot.first_failure.map(|failure| json!({
            "kind": format!("{:?}", failure.kind), "raw_os_error": failure.raw_os_error
        })),
    })
}

#[cfg(feature = "quic")]
pub(super) fn quic(snapshot: weneed_runtime::QuicTransportSnapshot) -> Value {
    serde_json::json!({
        "connections":snapshot.connections,"connections_established":snapshot.connections_established,
        "active_connections":snapshot.active_connections(),
        "retiring_connections":snapshot.retiring_connections,
        "peak_retiring_per_pool":snapshot.peak_retiring_per_pool,
        "retirement_waits":snapshot.retirement_waits,
        "streams":snapshot.streams,"streams_opened":snapshot.streams_opened,
        "sockets_opened":snapshot.sockets_opened,"sockets_closed":snapshot.sockets_closed,
        "last_local_port":snapshot.last_local_port,"tasks_started":snapshot.tasks_started,
        "workers_started":snapshot.workers_started,"workers_joined":snapshot.workers_joined,
        "worker_budget_exceeded":snapshot.worker_budget_exceeded,
        "tasks_joined":snapshot.tasks_joined,"task_failures":snapshot.task_failures,"h3_driver_failures":snapshot.h3_driver_failures,
        "drain_timeouts":snapshot.drain_timeouts,"clean":snapshot.clean(),
        "endpoint_idle_timeouts":snapshot.endpoint_idle_timeouts,
        "driver_drain_timeouts":snapshot.driver_drain_timeouts,
        "supervisor_drain_timeouts":snapshot.supervisor_drain_timeouts,
        "path_revocations":snapshot.path_revocations,"forced_drains":snapshot.forced_drains,
        "pool_grace_expirations":snapshot.pool_grace_expirations
    })
}

pub(super) fn dns_quic(report: &weneed_runtime::CoreRunReport) -> Option<Value> {
    let q = report.configured_network()?.quic_drain()?;
    Some(json!({
        "active_connections":q.active_connections,
        "retiring_connections":q.retiring_connections,
        "peak_retiring_per_pool":q.peak_retiring_per_pool,
        "retirement_waits":q.retirement_waits,
        "endpoint_idle_timeouts":q.endpoint_idle_timeouts,
        "driver_drain_timeouts":q.driver_drain_timeouts,
        "supervisor_drain_timeouts":q.supervisor_drain_timeouts,
        "forced_drains":q.forced_drains,"task_failures":q.task_failures,
        "worker_budget_exceeded":q.worker_budget_exceeded,"clean":q.clean
    }))
}

fn request_end(end: Option<GrpcRequestEnd>, origin: Instant) -> Value {
    match end {
        Some(GrpcRequestEnd::LocalEndSubmitted { at }) => json!({
            "kind":"local_end_submitted", "local_end_stream_submitted":true,
            "at_ns":ns(origin,Some(at))
        }),
        Some(GrpcRequestEnd::PeerStoppedAfterCompleteResponse { at }) => json!({
            "kind":"peer_stopped_after_complete_response", "local_end_stream_submitted":false,
            "at_ns":ns(origin,Some(at)), "time_scope":"local validation of the peer terminal"
        }),
        None => Value::Null,
    }
}

fn upload_end(end: Option<VlessRawUploadEnd>, origin: Instant) -> Value {
    let (kind, at) = match end {
        Some(VlessRawUploadEnd::Http2UploadClosed { at }) => ("http2_upload_closed", at),
        Some(VlessRawUploadEnd::GrpcRequestEndStream { at }) => ("grpc_request_end_stream", at),
        Some(VlessRawUploadEnd::GrpcPeerStopped { at }) => ("grpc_peer_stopped", at),
        Some(VlessRawUploadEnd::XhttpRequestBodyFinished { at }) => ("xhttp_request_body_finished", at),
        Some(VlessRawUploadEnd::XhttpPacketUploadsDrained { at }) => ("xhttp_packet_uploads_drained", at),
        Some(VlessRawUploadEnd::TcpWriteShutdown { at }) => ("tcp_write_shutdown", at),
        Some(VlessRawUploadEnd::TlsCloseNotifyFlushed { at }) => ("tls_close_notify_flushed", at),
        Some(VlessRawUploadEnd::RequestTerminalFlushed { at }) => ("request_terminal_flushed", at),
        Some(VlessRawUploadEnd::WebSocketConnectionClosed { at }) => {
            ("websocket_connection_closed", at)
        }
        #[cfg(feature = "transport-mkcp")]
        Some(VlessRawUploadEnd::MkcpUploadClosed { at }) => ("mkcp_upload_closed", at),
        #[cfg(feature = "transport-anytls")]
        Some(VlessRawUploadEnd::AnyTlsStreamClosed { at }) => ("anytls_stream_closed", at),
        #[cfg(feature = "transport-hysteria2")]
        Some(VlessRawUploadEnd::Hysteria2StreamClosed { at }) => ("hysteria2_stream_closed", at),
        #[cfg(feature = "transport-tuic")]
        Some(VlessRawUploadEnd::TuicStreamClosed { at }) => ("tuic_stream_closed", at),
        None => return Value::Null,
    };
    json!({"kind":kind,"at_ns":ns(origin,Some(at))})
}

#[cfg(feature = "transport-ws")]
fn ws_error(error: &weneed_runtime::WsRetirementError) -> Value {
    json!({"kind":format!("{:?}",error.kind),"source":format!("{:?}",error.source),
        "raw_os_error":error.raw_os_error,"message":error.message})
}

#[cfg(feature = "transport-ws")]
fn ws_closure(snapshot: &weneed_runtime::WsClosureSnapshot, origin: Instant) -> Value {
    let tls = snapshot.tls.map(|tls| {
        json!({
            "local_close_notify_queued_at_ns":ns(origin,tls.local_close_notify_queued_at),
            "local_close_notify_written_at_ns":ns(origin,tls.local_close_notify_written_at),
            "local_close_notify_flushed_at_ns":ns(origin,tls.local_close_notify_flushed_at),
            "peer_close_notify_at_ns":ns(origin,tls.peer_close_notify_at),
            "local_shutdown_at_ns":ns(origin,tls.local_shutdown_at),
            "first_failure":tls.first_failure.map(|failure| json!({
                "at_ns":ns(origin,Some(failure.at)),"operation":format!("{:?}",failure.operation),
                "kind":format!("{:?}",failure.kind),"source":format!("{:?}",failure.source),
                "raw_os_error":failure.raw_os_error
            }))
        })
    });
    json!({
        "local_close":snapshot.local_close.map(|close|json!({
            "code":close.code,"queued_at_ns":ns(origin,Some(close.queued_at)),
            "written_at_ns":ns(origin,close.written_at),"flushed_at_ns":ns(origin,close.flushed_at)
        })),
        "peer_close":snapshot.peer_close.map(|close|json!({
            "code":close.code,"received_at_ns":ns(origin,Some(close.received_at))
        })),
        "tls":tls,
        "first_failure":snapshot.first_failure.as_ref().map(|failure|json!({
            "at_ns":ns(origin,Some(failure.at)),"operation":format!("{:?}",failure.operation),
            "error":ws_error(&failure.error)
        })),
        "local_shutdown_at_ns":ns(origin,snapshot.local_shutdown_at),
        "protocol_closed_at_ns":ns(origin,snapshot.protocol_closed_at),
        "protocol_close_boundary":snapshot.protocol_close_boundary.map(|boundary|format!("{boundary:?}")),
        "retirement":{
            "operation":snapshot.retirement_operation.map(|operation|format!("{operation:?}")),
            "retired_at_ns":ns(origin,snapshot.retired_at),"peer_eof_at_ns":ns(origin,snapshot.peer_eof_at),
            "outcome":snapshot.outcome.map(|outcome|format!("{outcome:?}")),
            "post_close_bytes":snapshot.post_close_bytes,
            "error":snapshot.retirement_error.as_ref().map(ws_error)
        },
        "observation_heap_bytes":snapshot.heap_bytes().1,
        "scope":"None means not observed; protocol closure and carrier retirement are independent"
    })
}

pub(super) fn taken(memory: &weneed_runtime::CoreNativeSocksMemorySnapshot) -> usize {
    memory
        .single_records_taken
        .saturating_add(memory.drained_records)
}

pub(super) fn session_outcomes(snapshot: Option<&weneed_runtime::CoreNativeRawSocksSnapshot>) -> Value {
    snapshot.map_or(Value::Null, |s| {
        json!({
            "directions_closed": s.directions_closed,
            "blocked": s.blocked,
            "address_rejected": s.address_rejected,
            "cancelled": s.cancelled,
            "errors": s.session_errors,
        })
    })
}

#[cfg(feature = "tun-tcp")]
pub(super) fn tun_sessions(snapshot: Option<weneed_runtime::TunSessionSnapshot>) -> Value {
    snapshot.map_or(Value::Null, |s| {
        json!({
            "active":s.active_sessions(),
            "reports_completed":s.reports_completed(),
            "tcp": {"active":s.tcp_active, "reports_completed":s.tcp_reports_completed},
            "udp": {"active":s.udp_active, "reports_completed":s.udp_reports_completed},
        })
    })
}

pub(super) fn session(record: &CoreNativeRawSocksSessionRecord, instance: u64) -> Value {
    let origin = record.admitted_at;
    let report = &record.report;
    let io = &report.io;
    let carrier_write_observed = io.carrier_write_observed;
    #[cfg(feature = "transport-ws")]
    let ws = io
        .ws_closure
        .as_ref()
        .map(|snapshot| ws_closure(snapshot, origin));
    #[cfg(not(feature = "transport-ws"))]
    let ws = Value::Null;
    let ingress = match record.ingress {
        weneed_runtime::CoreSessionIngress::NativeStream => "native_stream",
        #[cfg(all(feature = "transport-nowhere", feature = "quic"))]
        weneed_runtime::CoreSessionIngress::NowhereQuic => "nowhere_quic",
    };
    json!({
        "event":"GRPC_CORE_SESSION","id":record.id,"time_origin":"session_admission",
        "instanceGeneration":instance,"ingress":ingress,
        "time_unit":"nanoseconds as decimal strings; monotonic within this process",
        "result":format!("{:?}",report.result),
        "negotiated_alpn":io.negotiated_alpn_escaped,
        "matched_asn":io.matched_asn,
        "negotiated_tls_version":io.negotiated_tls_version,
        "business_first_failure":io.first_failure.map(|failure|json!({
            "api_phase":format!("{:?}",failure.phase),"kind":format!("{:?}",failure.kind),
            "raw_os_error":failure.raw_os_error,"at_ns":ns(origin,Some(failure.observed_at))
        })),
        "upload_end":upload_end(report.upload_end,origin),
        "local_write_shutdown_at_ns":ns(origin,io.write_shutdown_at),
        "transport_dropped_at_ns":ns(origin,io.transport_dropped_at),
        "tls_peer_close_notify_at_ns":ns(origin,io.tls_peer_close_notify_at),
        "data_ownership":{
            "frontend_pipeline_bytes":report.counters.pipeline_bytes,
            "frontend_pipeline_committed":report.counters.pipeline_committed,
            "uplink_read_bytes":report.counters.uplink.read_bytes,
            "uplink_committed_bytes":report.counters.uplink.committed_bytes,
            "downlink_read_bytes":report.counters.downlink.read_bytes,
            "downlink_committed_bytes":report.counters.downlink.committed_bytes,
            "carrier_write_observed":carrier_write_observed,
            "payload_write_accepted_bytes":carrier_write_observed.then_some(io.payload_write_accepted_bytes),
            "payload_write_uncertain_bytes":io.payload_write_uncertain_bytes.filter(|_| carrier_write_observed),
            "request_header_accepted_bytes":carrier_write_observed.then_some(io.request_header_accepted_bytes),
            "request_header_uncertain_bytes":io.request_header_uncertain_bytes.filter(|_| carrier_write_observed)
        },
        "grpc":{
            "parent_generation":io.grpc_parent_generation,
            "response_completion":io.grpc_response_completion.map(|completion|format!("{completion:?}")),
            "request_end":request_end(io.grpc_request_end,origin),
            "send":io.grpc_send.map(|send|json!({
                "stream_id":send.stream_id,"grpc_output_bytes":send.grpc_output_bytes,
                "h2_queued_data_bytes":send.h2_queued_data_bytes,
                "h2_codec_pending_data_bytes":send.h2_codec_pending_data_bytes,
                "h2_discarded_data_bytes":send.h2_discarded_data_bytes,
                "remote_reset":send.remote_reset.map(|reset|json!({
                    "source":"remote_rst_stream","code":reset.code,
                    "response_end_stream_received":reset.response_end_stream_received
                }))
            }))
        },
        "ws_closure":ws
    })
}

#[cfg(feature = "transport-ws")]
fn retirement_groups(groups: &[(weneed_runtime::WsRetirementGroup, usize)]) -> Vec<Value> {
    let groups = groups
        .iter()
        .map(|(key, count)| {
            let outcome = format!("{:?}", key.outcome);
            let operation = key
                .operation
                .map_or_else(|| "Unobserved".to_owned(), |op| format!("{op:?}"));
            let kind = key
                .error_kind
                .map_or_else(|| "None".to_owned(), |kind| format!("{kind:?}"));
            let source = key
                .error_source
                .map_or_else(|| "None".to_owned(), |source| format!("{source:?}"));
            ((outcome, operation, kind, source, key.raw_os_error), *count)
        })
        .collect::<std::collections::BTreeMap<_, _>>();
    groups.into_iter().map(|((outcome, operation, kind, source, os), count)| json!({
        "outcome":outcome,"operation":operation,"kind":kind,"source":source,"raw_os_error":os,"count":count
    })).collect()
}

#[cfg(feature = "transport-ws")]
fn ws_counts(ws: &weneed_runtime::WsRetirementTotals, role: &str) -> Value {
    let failures = ws.first_failures.groups().iter()
        .map(|((operation, kind), count)| (format!("{operation:?}/{kind:?}"), *count))
        .collect::<std::collections::BTreeMap<_, _>>();
    json!({
        "records_with_ws_snapshot":ws.observed, "protocol_closed":ws.protocol_closed,
        "peer_close":ws.peer_close, "first_failures":failures,
        "ungrouped_failures":ws.first_failures.ungrouped(),
        "retirement_completed":ws.completed, "retirement_pending":ws.pending,
        "retirement_not_started":ws.observed.saturating_sub(ws.completed).saturating_sub(ws.pending),
        "groups":retirement_groups(ws.outcomes.groups()),
        "ungrouped_retirements":ws.outcomes.ungrouped(),
        "scope":role
    })
}

pub(super) fn retirement_counts(totals: &weneed_runtime::CoreSessionTotals) -> Value {
    #[cfg(feature = "transport-ws")]
    {
        let mut output = ws_counts(&totals.ws, "outbound WS sessions in this generation");
        output["inbound"] = ws_counts(&totals.inbound_ws, "inbound WS sessions in this generation");
        output
    }
    #[cfg(not(feature = "transport-ws"))]
    {
        let _ = totals;
        Value::Null
    }
}

#[cfg(feature = "transport-ws")]
pub(super) fn server_ws(snapshot: &RawServerAsyncSnapshot, origin: Instant) -> Value {
    json!({
        "time_origin":"core_start","protocol_closes":snapshot.ws_protocol_closes,
        "protocol_close_failures":snapshot.ws_protocol_close_failures,
        "retirements_peer_eof":snapshot.ws_retirements_peer_eof,
        "retirement_errors":snapshot.ws_retirement_errors,
        "retirements_deadline":snapshot.ws_retirements_deadline,
        "retirements_cancelled":snapshot.ws_retirements_cancelled,
        "first_closure_failure":snapshot.first_ws_closure_failure.as_ref().map(|closure|ws_closure(closure,origin)),
        "first_retirement_failure":snapshot.first_ws_retirement_failure.as_ref().map(|closure|ws_closure(closure,origin)),
        "last_closure":snapshot.last_ws_closure.as_ref().map(|closure|ws_closure(closure,origin)),
        "observation_heap_bytes":snapshot.ws_closure_observation_heap_bytes,
        "scope":"bounded first protocol/retirement failure and latest closure, not a complete session history"
    })
}

#[cfg(not(feature = "transport-ws"))]
pub(super) fn server_ws(_: &RawServerAsyncSnapshot, _: Instant) -> Value {
    Value::Null
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unavailable_sources_are_distinct_from_empty_or_consumed_history() {
        assert_eq!(session_outcomes(None), Value::Null);
        let mut snapshot = weneed_runtime::CoreNativeRawSocksSnapshot::default();
        assert_eq!(session_outcomes(Some(&snapshot))["directions_closed"], 0);
        snapshot.directions_closed = 2;
        snapshot.blocked = 1;
        snapshot.cancelled = 1;
        snapshot.session_errors = 1;
        assert_eq!(
            session_outcomes(Some(&snapshot)),
            json!({
                "directions_closed":2,"blocked":1,"address_rejected":0,"cancelled":1,"errors":1,
            })
        );
        let memory = weneed_runtime::CoreNativeSocksMemorySnapshot {
            single_records_taken: 1,
            drained_records: 3,
            ..Default::default()
        };
        assert_eq!(taken(&memory), 4);
    }

    #[cfg(feature = "tun-tcp")]
    #[test]
    fn packet_flows_and_associations_remain_separate() {
        assert_eq!(tun_sessions(None), Value::Null);
        let state = weneed_runtime::TunSessionSnapshot {
            tcp_active: 1,
            tcp_reports_completed: 2,
            udp_active: 3,
            udp_reports_completed: 4,
        };
        assert_eq!(
            tun_sessions(Some(state)),
            json!({
                "active":4,"reports_completed":6,
                "tcp":{"active":1,"reports_completed":2},"udp":{"active":3,"reports_completed":4}
            })
        );
    }

    #[test]
    fn session_distinguishes_unavailable_carrier_writes_from_measured_zero() {
        use weneed_runtime::{
            AsyncRawSocksSessionReport, AsyncRawSocksSessionTermination, AsyncSocksSessionCounters,
            AsyncSocksSessionTimings, RawAcknowledgement, VlessRawIoSnapshot,
        };

        let mut record = CoreNativeRawSocksSessionRecord {
            id: 1,
            ingress: weneed_runtime::CoreSessionIngress::NativeStream,
            admitted_at: Instant::now(),
            peer_addr: ([127, 0, 0, 1], 1080).into(),
            report: AsyncRawSocksSessionReport {
                protocol_session_id: None,
                protocol_session_id_omitted: false,
                result: Ok(AsyncRawSocksSessionTermination::DirectionsClosed),
                timings: AsyncSocksSessionTimings::default(),
                counters: AsyncSocksSessionCounters::default(),
                connect_reply: None,
                close_error: None,
                upload_eof: None,
                upload_end: None,
                acknowledgement: RawAcknowledgement::NotApplicable,
                io: VlessRawIoSnapshot::default(),
            },
        };
        record.report.counters.uplink.committed_bytes = 317;
        let output = session(&record, 7);
        assert_eq!(output["instanceGeneration"], 7);
        assert!(output.get("configGen").is_none());
        assert_eq!(output["ingress"], "native_stream");
        let ownership = output["data_ownership"].as_object().unwrap();
        assert_eq!(ownership["uplink_committed_bytes"], 317);
        assert_eq!(ownership["carrier_write_observed"], false);
        for field in [
            "payload_write_accepted_bytes",
            "payload_write_uncertain_bytes",
            "request_header_accepted_bytes",
            "request_header_uncertain_bytes",
        ] {
            assert_eq!(ownership.get(field), Some(&Value::Null));
        }

        record.report.io.carrier_write_observed = true;
        record.report.io.request_header_accepted_bytes = 26;
        record.report.io.payload_write_uncertain_bytes = Some(7);
        let output = session(&record, 7);
        let ownership = output["data_ownership"].as_object().unwrap();
        assert_eq!(ownership["carrier_write_observed"], true);
        assert_eq!(ownership["payload_write_accepted_bytes"], 0);
        assert_eq!(ownership["request_header_accepted_bytes"], 26);
        assert_eq!(ownership["payload_write_uncertain_bytes"], 7);
        assert_eq!(ownership["request_header_uncertain_bytes"], Value::Null);
    }

    #[cfg(feature = "transport-ws")]
    #[test]
    fn retirement_receipt_keeps_operation_and_os_error() {
        use weneed_runtime::{WsFailureOperation, WsRetirementErrorSource, WsRetirementGroup, WsRetirementOutcome};
        let group = WsRetirementGroup {
            outcome: WsRetirementOutcome::IoError,
            operation: Some(WsFailureOperation::CarrierShutdown),
            error_kind: Some(std::io::ErrorKind::ConnectionReset),
            error_source: Some(WsRetirementErrorSource::Io),
            raw_os_error: Some(10054),
        };
        let groups = retirement_groups(&[(group, 1)]);
        assert_eq!(groups[0]["operation"], "CarrierShutdown");
        assert_eq!(groups[0]["raw_os_error"], 10054);
        assert_eq!(groups[0]["count"], 1);
    }

    #[test]
    fn peer_terminal_never_serializes_as_a_local_end_submission() {
        let origin = Instant::now();
        let peer = request_end(
            Some(GrpcRequestEnd::PeerStoppedAfterCompleteResponse { at: origin }),
            origin,
        );
        assert_eq!(peer["local_end_stream_submitted"], false);
        assert_eq!(peer["kind"], "peer_stopped_after_complete_response");
        assert_eq!(peer["at_ns"], "0");
        let local = request_end(
            Some(GrpcRequestEnd::LocalEndSubmitted { at: origin }),
            origin,
        );
        assert_eq!(local["local_end_stream_submitted"], true);
        assert!(request_end(None, origin).is_null());
    }
}
