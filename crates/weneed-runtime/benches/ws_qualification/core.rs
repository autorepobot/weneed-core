// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::io;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use weneed_routing_core::{DomainName, FirstAddress, ResolveError, ResolveQuery, Resolver};
use weneed_runtime::{
    AllowAllSocketPolicy, AsyncSocksDirectionCounters, ConfiguredCoreInstanceBuilder, CoreControl,
    CoreHostPolicy, CoreInstanceBuilder, PlatformNetwork, PlatformNetworkCoverage,
    PlatformNetworkPurpose, SocksHandshakePolicy, SocksListenerPolicy, SocksSessionPolicy,
    VlessRawUploadEnd, WsClosureSnapshot, WsRetirementOutcome,
};

use super::common::{self, CAPACITY, Config, Events};

struct NoBusinessDns;
impl Resolver for NoBusinessDns {
    fn lookup(&self, _: &DomainName, _: ResolveQuery) -> Result<Vec<IpAddr>, ResolveError> {
        Err(ResolveError::failed(
            "qualification must forward the business domain",
        ))
    }
}

fn policy() -> io::Result<CoreHostPolicy> {
    let poll = Duration::from_millis(10);
    let handshake =
        SocksHandshakePolicy::new(Duration::from_secs(10), poll).map_err(io::Error::other)?;
    let session = SocksSessionPolicy::new(handshake, Duration::from_secs(30), poll)
        .map_err(io::Error::other)?;
    let listener =
        SocksListenerPolicy::new(CAPACITY, CAPACITY, poll, Duration::from_secs(10), session)
            .map_err(io::Error::other)?;
    CoreHostPolicy::new(1, listener, poll, poll, Duration::from_secs(15))
        .and_then(|policy| {
            policy.with_session_record_capacity(CoreHostPolicy::MAX_SESSION_RECORD_CAPACITY)
        })
        .map_err(io::Error::other)
}

fn platform() -> PlatformNetwork {
    PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::none()
            .with(PlatformNetworkPurpose::VlessRawTcp)
            .with(PlatformNetworkPurpose::FreedomTcp)
            .with(PlatformNetworkPurpose::DnsTcp)
            .with(PlatformNetworkPurpose::DnsClassicUdp),
    )
}

fn snapshot(control: &CoreControl, server: bool, role_started: Instant) -> io::Result<Value> {
    if server {
        let s = control
            .native_vless_server_snapshot()
            .ok_or_else(|| common::fail("server observer absent"))?;
        let b = &s.encryption_buffers;
        Ok(json!({
            "listener_alive":s.listener_alive,"owner_alive":s.owner_alive,"runtime_alive":s.runtime_alive,"worker_threads":s.worker_threads,
            "active":s.active,"active_peak":s.active_peak,"handshakes":s.handshakes,"handshake_peak":s.handshake_peak,
            "active_capacity":s.active_capacity,"handshake_capacity":s.handshake_capacity,"reserved_active":s.reserved_active,"reserved_handshakes":s.reserved_handshakes,
            "tasks_started":s.tasks_started,"tasks_finished":s.tasks_finished,"tasks_joined":s.tasks_joined,"session_tasks":s.session_tasks,
            "raw_io":s.raw_io,"raw_io_peak":s.raw_io_peak,"raw_reads_pending":s.raw_reads_pending,"raw_writes_pending":s.raw_writes_pending,"raw_shutdowns_pending":s.raw_shutdowns_pending,
            "bridge_active":s.bridge_active,"bridge_queued":s.bridge_queued,"bridge_worker_alive":s.bridge_worker_alive,"bridge_inflight":s.bridge_inflight,
            "bridge_submitted":s.bridge_submitted,"bridge_finished":s.bridge_finished,"bridge_panics":s.bridge_panics,
            "task_panics":s.task_panics,"tasks_aborted":s.tasks_aborted,"owner_panics":s.owner_panics,"worker_panics":s.worker_panics,
            "handshake_failures":s.handshake_failures,"tls_handshake_failures":s.tls_handshake_failures,"dispatch_failures":s.dispatch_failures,"relay_failures":s.relay_failures,
            "accepted":s.accepted,"sessions_completed":s.sessions_completed,"application_bytes_read":s.application_bytes_read,"application_bytes_accepted":s.application_bytes_accepted,
            "encryption_connection_capacity":b.handshake_capacity+b.header_capacity+b.fill_capacity+b.facade_capacity+b.codec_capacity,
            "encryption_connection_capacity_peak_components":[b.handshake_capacity_peak,b.header_capacity_peak,b.fill_capacity_peak,b.facade_capacity_peak,b.codec_capacity_peak],
            "encryption_facade_bytes":b.facade_bytes,"ticket_cache_service_owned":b.ticket_cache_service_owned,
            "encryption_direct_read_committed":s.encryption_direct_read_committed,"encryption_direct_write_committed":s.encryption_direct_write_committed,
            "ws_protocol_closes":s.ws_protocol_closes,"ws_retirements_peer_eof":s.ws_retirements_peer_eof,
            "ws_retirement_errors":s.ws_retirement_errors,"ws_retirements_forced":s.ws_retirements_forced,
            "ws_retirements_deadline":s.ws_retirements_deadline,"ws_retirements_cancelled":s.ws_retirements_cancelled,
            "ws_retirements_post_close_data":s.ws_retirements_post_close_data,
            "first_ws_retirement_failure":s.first_ws_retirement_failure.as_ref().map(|closure|ws_closure_metadata(closure,role_started,"role start")),
        }))
    } else {
        let s = control
            .native_raw_socks_snapshot()
            .ok_or_else(|| common::fail("client observer absent"))?;
        let memory = control.native_raw_socks_memory_snapshot();
        Ok(json!({
            "listener_alive":s.listener_alive,"owner_alive":s.owner_alive,"worker_threads":s.worker_threads,
            "active":s.active,"active_peak":s.active_peak,"handshakes":s.handshakes,"handshake_peak":s.handshake_peak,
            "active_capacity":s.active_capacity,"handshake_capacity":s.handshake_capacity,"reserved_active":s.reserved_active,"reserved_handshakes":s.reserved_handshakes,
            "tasks_started":s.tasks_started,"tasks_finished":s.tasks_finished,"tasks_joined":s.tasks_joined,"session_tasks":s.frontend_tasks,
            "raw_io":s.raw_io,"raw_io_peak":s.raw_io_peak,"raw_reads_pending":s.raw_reads_pending,"raw_writes_pending":s.raw_writes_pending,"raw_shutdowns_pending":s.raw_shutdowns_pending,
            "registry_entries":s.registry_entries,"establishment_attempts":s.establishment_attempts,"reality_handshakes":s.reality_handshakes,"tls_handshakes":s.tls_handshakes,
            "request_buffer_bytes":s.request_buffer_bytes,"response_buffer_bytes":s.response_buffer_bytes,
            "request_buffer_bytes_peak":s.request_buffer_bytes_peak,"response_buffer_bytes_peak":s.response_buffer_bytes_peak,
            "task_panics":s.task_panics,"tasks_aborted":s.tasks_aborted,"owner_panics":s.owner_panics,
            "session_errors":s.session_errors,"close_errors":s.close_errors,"records_dropped":s.records_dropped,"accepted":s.accepted,
            "record_queue_capacity_bytes":memory.as_ref().map(|m|m.queue_capacity_bytes),"record_queue_len":memory.as_ref().map(|m|m.queue_len),
        }))
    }
}

fn zero(snapshot: &Value, terminal: bool) -> bool {
    let mut keys = vec![
        "active",
        "handshakes",
        "session_tasks",
        "raw_io",
        "raw_reads_pending",
        "raw_writes_pending",
        "raw_shutdowns_pending",
        "registry_entries",
        "establishment_attempts",
        "reality_handshakes",
        "tls_handshakes",
        "request_buffer_bytes",
        "response_buffer_bytes",
        "bridge_active",
        "bridge_queued",
        "bridge_inflight",
        "encryption_connection_capacity",
        "encryption_facade_bytes",
    ];
    if terminal {
        keys.extend([
            "worker_threads",
            "reserved_active",
            "reserved_handshakes",
            "bridge_worker_alive",
            "record_queue_len",
            "record_queue_capacity_bytes",
        ]);
    }
    keys.iter().all(|key| {
        snapshot
            .get(key)
            .and_then(Value::as_u64)
            .is_none_or(|value| value == 0)
    }) && snapshot["tasks_started"] == snapshot["tasks_finished"]
        && snapshot["tasks_started"] == snapshot["tasks_joined"]
        && (!terminal
            || (!snapshot["listener_alive"].as_bool().unwrap_or(true)
                && !snapshot["owner_alive"].as_bool().unwrap_or(true)))
}

fn since_admission(at: Option<Instant>, admitted_at: Instant) -> Option<u128> {
    at.map(|at| at.saturating_duration_since(admitted_at).as_micros())
}

fn ws_closure_metadata(closure: &WsClosureSnapshot, origin: Instant, time_basis: &str) -> Value {
    json!({
        "time_basis":time_basis,
        "protocol_closed_us":since_admission(closure.protocol_closed_at,origin),
        "local_shutdown_us":since_admission(closure.local_shutdown_at,origin),
        "retired_us":since_admission(closure.retired_at,origin),
        "peer_eof_us":since_admission(closure.peer_eof_at,origin),
        "outcome":closure.outcome.as_ref().map(|value|format!("{value:?}")),
        "post_close_bytes":closure.post_close_bytes,
        "retirement_error":closure.retirement_error.as_ref().map(|error|json!({
            "kind":format!("{:?}",error.kind),"raw_os_error":error.raw_os_error,
            "source":format!("{:?}",error.source),"message":error.message,
        })),
    })
}

#[derive(Default)]
struct ClientWsRetirements {
    records: usize,
    snapshots: usize,
    missing_snapshots: usize,
    protocol_closes: usize,
    retired: usize,
    peer_eof: usize,
    errors: usize,
    forced: usize,
    deadline: usize,
    cancelled: usize,
    post_close_data: usize,
    post_close_bytes: usize,
    incomplete: usize,
    error_metadata: usize,
    first_failure: Option<Value>,
}

impl ClientWsRetirements {
    fn observe(
        &mut self,
        record: &weneed_runtime::CoreNativeRawSocksSessionRecord,
        events: &Events,
        drain_phase: &str,
    ) {
        self.records += 1;
        let closure = record.report.io.ws_closure.as_ref();
        let valid = if let Some(closure) = closure {
            self.snapshots += 1;
            if closure.protocol_closed_at.is_some() {
                self.protocol_closes += 1;
                self.retired += usize::from(closure.retired_at.is_some());
                self.incomplete +=
                    usize::from(closure.retired_at.is_none() || closure.outcome.is_none());
                self.post_close_bytes += closure.post_close_bytes;
                self.error_metadata += usize::from(closure.retirement_error.is_some());
                match closure.outcome.as_ref() {
                    Some(WsRetirementOutcome::PeerEof) => {
                        self.peer_eof += usize::from(closure.peer_eof_at.is_some());
                    }
                    Some(WsRetirementOutcome::IoError) => self.errors += 1,
                    Some(WsRetirementOutcome::PostCloseData) => {
                        self.errors += 1;
                        self.post_close_data += 1;
                    }
                    Some(WsRetirementOutcome::Deadline) => {
                        self.forced += 1;
                        self.deadline += 1;
                    }
                    Some(WsRetirementOutcome::Cancelled) => {
                        self.forced += 1;
                        self.cancelled += 1;
                    }
                    None => {}
                }
            }
            closure.protocol_closed_at.is_some()
                && closure.retired_at.is_some()
                && closure.peer_eof_at.is_some()
                && matches!(closure.outcome.as_ref(), Some(WsRetirementOutcome::PeerEof))
                && closure.retirement_error.is_none()
                && closure.post_close_bytes == 0
        } else {
            self.missing_snapshots += 1;
            false
        };
        if !valid {
            let failure = json!({
                "record_id":record.id,"peer_addr":record.peer_addr,"drain_phase":drain_phase,
                "result":format!("{:?}",record.report.result),
                "close_error":record.report.close_error.map(|error|format!("{error:?}")),
                "missing_closure_snapshot":closure.is_none(),
                "ws_closure":closure.map(|closure|ws_closure_metadata(closure,record.admitted_at,"session admission")),
                "retirement_is_separate_from_session_result":true,
            });
            self.first_failure.get_or_insert_with(|| failure.clone());
            events.emit("WS_RETIREMENT_ERROR", failure);
        }
    }

    fn append_to(&self, snapshot: &mut Value) {
        let fields = json!({
            "ws_drained_records":self.records,"ws_closure_snapshots":self.snapshots,"ws_closure_missing_snapshots":self.missing_snapshots,
            "ws_protocol_closes":self.protocol_closes,"ws_retirements_completed":self.retired,"ws_retirements_peer_eof":self.peer_eof,
            "ws_retirement_errors":self.errors,"ws_retirements_forced":self.forced,"ws_retirements_deadline":self.deadline,
            "ws_retirements_cancelled":self.cancelled,"ws_retirements_post_close_data":self.post_close_data,
            "ws_post_close_bytes":self.post_close_bytes,"ws_retirements_incomplete":self.incomplete,"ws_retirement_error_metadata":self.error_metadata,
            "first_ws_retirement_failure":self.first_failure,
        });
        snapshot
            .as_object_mut()
            .expect("resource snapshot is an object")
            .extend(fields.as_object().unwrap().clone());
    }
}

fn direction_metadata(counters: &AsyncSocksDirectionCounters, admitted_at: Instant) -> Value {
    json!({
        "pending_reads":counters.pending_reads,"pending_writes":counters.pending_writes,
        "buffered_bytes_peak":counters.buffered_bytes_peak,"read_bytes":counters.read_bytes,
        "committed_bytes":counters.committed_bytes,"reads":counters.reads,"writes":counters.writes,
        "partial_reads":counters.partial_reads,"partial_writes":counters.partial_writes,
        "first_committed_us":since_admission(counters.first_committed,admitted_at),
        "first_write_failure":counters.first_write_failure.map(|failure|json!({
            "kind":format!("{:?}",failure.kind),"offered":failure.offered,
            "committed_before":failure.committed_before
        })),
    })
}

fn drain_client_records(
    control: &CoreControl,
    events: &Events,
    role_started: Instant,
    drain_phase: &str,
    retirements: &mut ClientWsRetirements,
) -> usize {
    let records = control.drain_native_raw_socks_sessions();
    let count = records.len();
    for record in &records {
        retirements.observe(record, events, drain_phase);
        let report = &record.report;
        if report.result.is_ok() && report.close_error.is_none() {
            continue;
        }
        let io = &report.io;
        let timings = &report.timings;
        let counters = &report.counters;
        let admitted_at = record.admitted_at;
        let upload_end = report.upload_end.map(|end| {
            let (kind, at) = match end {
                VlessRawUploadEnd::XhttpRequestBodyFinished { at } => ("XhttpRequestBodyFinished", at),
                VlessRawUploadEnd::XhttpPacketUploadsDrained { at } => ("XhttpPacketUploadsDrained", at),
                VlessRawUploadEnd::TcpWriteShutdown { at } => ("TcpWriteShutdown", at),
                VlessRawUploadEnd::Http2UploadClosed { at } => ("Http2UploadClosed", at),
                VlessRawUploadEnd::GrpcRequestEndStream { at } => ("GrpcRequestEndStream", at),
                VlessRawUploadEnd::GrpcPeerStopped { at } => ("GrpcPeerStopped", at),
                VlessRawUploadEnd::TlsCloseNotifyFlushed { at } => ("TlsCloseNotifyFlushed", at),
                VlessRawUploadEnd::RequestTerminalFlushed { at } => ("RequestTerminalFlushed", at),
                VlessRawUploadEnd::WebSocketConnectionClosed { at } => {
                    ("WebSocketConnectionClosed", at)
                }
                #[cfg(feature = "transport-mkcp")]
                VlessRawUploadEnd::MkcpUploadClosed { at } => ("MkcpUploadClosed", at),
                #[cfg(feature = "transport-anytls")]
                VlessRawUploadEnd::AnyTlsStreamClosed { at } => ("AnyTlsStreamClosed", at),
                #[cfg(feature = "transport-hysteria2")]
                VlessRawUploadEnd::Hysteria2StreamClosed { at } => ("Hysteria2StreamClosed", at),
                #[cfg(feature = "transport-tuic")]
                VlessRawUploadEnd::TuicStreamClosed { at } => ("TuicStreamClosed", at),
            };
            json!({"kind":kind,"at_us":since_admission(Some(at),admitted_at)})
        });
        // Emit only the original redacted report metadata. In particular,
        // accepted/uncertain byte counts are not payload or peer-ACK claims.
        events.emit("SESSION_ERROR",json!({
            "record_id":record.id,"peer_addr":record.peer_addr,"drain_phase":drain_phase,
            "admitted_role_us":record.admitted_at.saturating_duration_since(role_started).as_micros(),
            "time_basis":"all *_us milestones except admitted_role_us are elapsed from session admission",
            "result":format!("{:?}",report.result),"close_error":report.close_error.map(|error|format!("{error:?}")),
            "connect_reply":report.connect_reply.map(|reply|format!("{reply:?}")),
            "upload_eof_us":report.upload_eof.map(|value|value.as_micros()),"upload_end":upload_end,
            "first_failure":io.first_failure.map(|failure|json!({
                "phase":format!("{:?}",failure.phase),"kind":format!("{:?}",failure.kind),
                "raw_os_error":failure.raw_os_error,"at_us":since_admission(Some(failure.observed_at),admitted_at)
            })),
            "io":{
                "security":io.security.map(|value|format!("{value:?}")),"body_mode":io.body_mode.map(|value|format!("{value:?}")),
                "tcp_connected_us":since_admission(io.tcp_connected_at,admitted_at),
                "tcp_or_tls_ready_us":since_admission(io.tcp_or_tls_ready_at,admitted_at),
                "authenticated_us":since_admission(io.authenticated_at,admitted_at),
                "tls_handshake_started_us":since_admission(io.tls_handshake_started_at,admitted_at),
                "tls_handshake_completed_us":since_admission(io.tls_handshake_completed_at,admitted_at),
                "negotiated_tls_version":io.negotiated_tls_version,"negotiated_alpn":io.negotiated_alpn_escaped,
                "tls_peer_close_notify_us":since_admission(io.tls_peer_close_notify_at,admitted_at),
                "encryption_handshake_started_us":since_admission(io.encryption_handshake_started_at,admitted_at),
                "encryption_handshake_completed_us":since_admission(io.encryption_handshake_completed_at,admitted_at),
                "encryption_handshake_mode":io.encryption_handshake_mode.map(|value|format!("{value:?}")),
                "request_submitted_us":since_admission(io.request_submitted_at,admitted_at),
                "response_validated_us":since_admission(io.response_validated_at,admitted_at),
                "first_payload_write_us":since_admission(io.first_payload_write_at,admitted_at),
                "write_shutdown_us":since_admission(io.write_shutdown_at,admitted_at),
                "write_wait_abandoned_us":since_admission(io.write_wait_abandoned_at,admitted_at),
                "transport_dropped_us":since_admission(io.transport_dropped_at,admitted_at),
                "request_header_accepted_bytes":io.request_header_accepted_bytes,"request_header_uncertain_bytes":io.request_header_uncertain_bytes,
                "payload_write_accepted_bytes":io.payload_write_accepted_bytes,"payload_write_uncertain_bytes":io.payload_write_uncertain_bytes,
                "payload_read_bytes":io.payload_read_bytes,"response_header_bytes":io.response_header_bytes,
                "encryption_direct_read_committed":io.encryption_direct_read_committed,"encryption_direct_write_committed":io.encryption_direct_write_committed,
                "encryption_direct_read_bytes":io.encryption_direct_read_bytes,"encryption_direct_write_accepted_bytes":io.encryption_direct_write_accepted_bytes,
                "reality_direct_read_committed":io.reality_direct_read_committed,"reality_direct_write_committed":io.reality_direct_write_committed,
                "reality_direct_read_bytes":io.reality_direct_read_bytes,"reality_direct_write_accepted_bytes":io.reality_direct_write_accepted_bytes,
                "ws_closure":io.ws_closure.as_ref().map(|closure|ws_closure_metadata(closure,admitted_at,"session admission")),
            },
            "timings":{
                "method_reply_us":timings.method_reply.map(|value|value.as_micros()),"password_reply_us":timings.password_reply.map(|value|value.as_micros()),
                "handshake_finished_us":timings.handshake_finished.map(|value|value.as_micros()),"upload_ready_us":timings.upload_ready.map(|value|value.as_micros()),
                "connect_reply_us":timings.connect_reply.map(|value|value.as_micros()),"first_upload_submitted_us":timings.first_upload_submitted.map(|value|value.as_micros()),
                "first_upload_us":timings.first_upload.map(|value|value.as_micros()),
                "first_download_us":timings.first_download.map(|value|value.as_micros()),"downlink_eof_us":timings.downlink_eof.map(|value|value.as_micros()),
                "cancellation_observed_us":timings.cancellation_observed.map(|value|value.as_micros()),"relay_finished_us":timings.relay_finished.map(|value|value.as_micros()),
                "close_finished_us":timings.close_finished.map(|value|value.as_micros()),"close_duration_us":timings.close_duration.map(|value|value.as_micros()),
                "session_finished_us":timings.session_finished.as_micros(),
            },
            "counters":{
                "handshake_read_bytes":counters.handshake_read_bytes,"handshake_write_bytes":counters.handshake_write_bytes,
                "handshake_partial_reads":counters.handshake_partial_reads,"handshake_partial_writes":counters.handshake_partial_writes,
                "connect_reply_bytes":counters.connect_reply_bytes,"connect_reply_partial_writes":counters.connect_reply_partial_writes,
                "pipeline_bytes":counters.pipeline_bytes,"pipeline_committed":counters.pipeline_committed,
                "uplink":direction_metadata(&counters.uplink,admitted_at),"downlink":direction_metadata(&counters.downlink,admitted_at),
            },
        }));
    }
    count
}

pub fn run(config: &Config, events: &Events) -> io::Result<()> {
    let started = Instant::now();
    let server = config.role == "server";
    events.emit(
        "PRE_CORE",
        json!({"product_started":false,"fixture_threads":1}),
    );
    // A finite apparatus baseline window, with only this fixed main thread.
    std::thread::sleep(Duration::from_secs(1));
    let preparing = Instant::now();
    let value = super::profiles::core_config(config)?;
    common::write_new(
        &config
            .output
            .join(format!("{}-effective-config.json", config.role)),
        &value,
    )?;
    let plan = weneed_config_adapter::parse_native_config_json(&value.to_string())
        .map_err(io::Error::other)?;
    let prepared = if server {
        ConfiguredCoreInstanceBuilder::new(plan, FirstAddress, platform(), policy()?)
            .prepare()
            .map_err(io::Error::other)?
    } else {
        CoreInstanceBuilder::new(plan, NoBusinessDns, FirstAddress, platform(), policy()?)
            .prepare()
            .map_err(io::Error::other)?
    };
    events.emit(
        "PREPARED",
        json!({"prepare_us":preparing.elapsed().as_micros()}),
    );
    let core = prepared.start().map_err(io::Error::other)?;
    let control = core.control();
    let ready =
        json!({"listeners":core.listener_addrs(),"pid":std::process::id(),"core_generation":1});
    config.ready(&ready)?;
    events.emit("READY", ready);
    let mut drained = 0_usize;
    let mut ws_retirements = ClientWsRetirements::default();
    while !config.stopped(started) {
        if !server {
            drained +=
                drain_client_records(&control, events, started, "running", &mut ws_retirements);
        }
        let mut snapshot = snapshot(&control, server, started)?;
        if !server {
            ws_retirements.append_to(&mut snapshot);
        }
        events.emit("METRIC",json!({"idle":zero(&snapshot,false),"snapshot":snapshot,"drained_records":drained,"core_generation":1}));
        std::thread::sleep(Duration::from_millis(250));
    }
    let ttl_expired = !config.stop_file.exists();
    let stopping = Instant::now();
    let shutdown = core.shutdown();
    if !server {
        drained += drain_client_records(&control, events, started, "shutdown", &mut ws_retirements);
    }
    let report = shutdown.map_err(io::Error::other)?;
    let mut snapshot = snapshot(&control, server, started)?;
    if !server {
        ws_retirements.append_to(&mut snapshot);
    }
    let raw_clean = report
        .native_raw_socks()
        .is_none_or(|raw| raw.resource_cleanup_clean);
    let valid = zero(&snapshot, true)
        && report.cleanup_failures().is_empty()
        && !report.shutdown_bound_exceeded()
        && raw_clean
        && !ttl_expired;
    let final_value = json!({"valid":valid,"snapshot":snapshot,"drained_records":drained,"core_generation":1,"ttl_expired":ttl_expired,
        "shutdown_us":stopping.elapsed().as_micros(),"cleanup_failures":format!("{:?}",report.cleanup_failures()),"report":format!("{report:?}"),
        "platform":{"created":report.platform().sockets_created(),"policy_calls":report.platform().policy_calls(),"protected":report.platform().sockets_protected(),"connected":report.platform().connects_completed()},
        "configured_dns":report.configured_network().map(|dns|json!({"lookups_succeeded":dns.lookups_succeeded(),"lookups_failed":dns.lookups_failed()})),
    });
    common::write_new(
        &config.output.join(format!("{}.final.json", config.role)),
        &final_value,
    )?;
    events.emit("STOPPED", final_value);
    if valid {
        Ok(())
    } else {
        Err(common::fail("Core owner/TTL terminal qualification failed"))
    }
}
