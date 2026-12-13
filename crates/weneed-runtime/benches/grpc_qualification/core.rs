// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Production Core owners; RPC completion and physical parents are separate.
use std::io;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use super::common::{self, CAPACITY, Config, Events};
use serde_json::{Value, json};
use weneed_routing_core::{DomainName, FirstAddress, ResolveError, ResolveQuery, Resolver};
use weneed_runtime::{
    AllowAllSocketPolicy, AsyncRawSocksSessionTermination, ConfiguredCoreInstanceBuilder,
    CoreControl, CoreHostPolicy, CoreInstanceBuilder, GrpcClientSnapshot, GrpcCorePolicy,
    GrpcResponseCompletion, PlatformNetwork, PlatformNetworkCoverage, PlatformNetworkPurpose,
    SocksHandshakePolicy, SocksListenerPolicy, SocksSessionPolicy, VlessRawUploadEnd,
    VlessServerCoreReport,
};

const PARENT_CAPACITY: usize = 2;

struct NoBusinessDns;
impl Resolver for NoBusinessDns {
    fn lookup(&self, _: &DomainName, _: ResolveQuery) -> Result<Vec<IpAddr>, ResolveError> {
        Err(ResolveError::failed(
            "qualification forwards business names; configure explicit Core DNS",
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
    Ok(
        CoreHostPolicy::new(1, listener, poll, poll, Duration::from_secs(15))
            .and_then(|policy| {
                policy.with_session_record_capacity(CoreHostPolicy::MAX_SESSION_RECORD_CAPACITY)
            })
            .map_err(io::Error::other)?
            .with_grpc(GrpcCorePolicy {
                idle_retention: Duration::from_secs(3),
                max_connections: PARENT_CAPACITY,
                max_streams_per_connection: 64,
                ..GrpcCorePolicy::strict()
            }),
    )
}
fn platform() -> PlatformNetwork {
    PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::none()
            .with(PlatformNetworkPurpose::VlessRawTcp)
            .with(PlatformNetworkPurpose::RealityTcp)
            .with(PlatformNetworkPurpose::FreedomTcp)
            .with(PlatformNetworkPurpose::DnsTcp)
            .with(PlatformNetworkPurpose::DnsClassicUdp),
    )
}

fn pool(s: GrpcClientSnapshot) -> Value {
    json!({"physical_connections":s.physical_connections,"physical_connections_peak":s.physical_connections_peak,
        "h2_connections_created":s.h2_connections_created,"streams_opened":s.streams_opened,"active_streams":s.active_streams,"active_streams_peak":s.active_streams_peak,
        "pending_admission":s.pending_admission,"pending_stream_reservations":s.pending_stream_reservations,
        "parent_tasks_started":s.parent_tasks_started,"parent_tasks_finished":s.parent_tasks_finished,"parent_tasks_joined":s.parent_tasks_joined,"parent_task_panics":s.parent_task_panics,
        "buffered_wire_and_data_bytes":s.buffered_wire_and_data_bytes,"buffered_wire_and_data_bytes_peak":s.buffered_wire_and_data_bytes_peak,"connection_errors":s.connection_errors})
}

fn snapshot(control: &CoreControl, server: bool) -> io::Result<Value> {
    if server {
        let s = control
            .native_vless_server_snapshot()
            .ok_or_else(|| common::fail("server observer absent"))?;
        let b = &s.encryption_buffers;
        Ok(
            json!({"listener_alive":s.listener_alive,"owner_alive":s.owner_alive,"runtime_alive":s.runtime_alive,"worker_threads":s.worker_threads,
            "active":s.active,"active_peak":s.active_peak,"handshakes":s.handshakes,"raw_io":s.raw_io,"raw_io_peak":s.raw_io_peak,
            "reserved_active":s.reserved_active,"reserved_handshakes":s.reserved_handshakes,"session_tasks":s.session_tasks,
            "tasks_started":s.tasks_started,"tasks_finished":s.tasks_finished,"tasks_joined":s.tasks_joined,
            "raw_reads_pending":s.raw_reads_pending,"raw_writes_pending":s.raw_writes_pending,"raw_shutdowns_pending":s.raw_shutdowns_pending,
            "bridge_active":s.bridge_active,"bridge_queued":s.bridge_queued,"bridge_inflight":s.bridge_inflight,"bridge_worker_alive":s.bridge_worker_alive,"bridge_panics":s.bridge_panics,
            "task_panics":s.task_panics,"tasks_aborted":s.tasks_aborted,"owner_panics":s.owner_panics,"worker_panics":s.worker_panics,
            "handshake_failures":s.handshake_failures,"dispatch_failures":s.dispatch_failures,"relay_failures":s.relay_failures,"accepted":s.accepted,"sessions_completed":s.sessions_completed,
            "application_bytes_read":s.application_bytes_read,"application_bytes_accepted":s.application_bytes_accepted,
            "encryption_connection_capacity":b.handshake_capacity+b.header_capacity+b.fill_capacity+b.facade_capacity+b.codec_capacity,"encryption_facade_bytes":b.facade_bytes,"ticket_cache_service_owned":b.ticket_cache_service_owned,
            "encryption_direct_read_committed":s.encryption_direct_read_committed,"encryption_direct_write_committed":s.encryption_direct_write_committed,
            "grpc":Value::Null,"physical_parent_live_source":"OS TCP samples by original PID and server port"}),
        )
    } else {
        let s = control
            .native_raw_socks_snapshot()
            .ok_or_else(|| common::fail("client observer absent"))?;
        let memory = control.native_raw_socks_memory_snapshot();
        Ok(
            json!({"listener_alive":s.listener_alive,"owner_alive":s.owner_alive,"worker_threads":s.worker_threads,"active":s.active,"active_peak":s.active_peak,"handshakes":s.handshakes,
            "raw_io":s.raw_io,"raw_io_peak":s.raw_io_peak,"reserved_active":s.reserved_active,"reserved_handshakes":s.reserved_handshakes,"session_tasks":s.frontend_tasks,
            "tasks_started":s.tasks_started,"tasks_finished":s.tasks_finished,"tasks_joined":s.tasks_joined,"task_panics":s.task_panics,"tasks_aborted":s.tasks_aborted,"owner_panics":s.owner_panics,
            "registry_entries":s.registry_entries,"establishment_attempts":s.establishment_attempts,"reality_handshakes":s.reality_handshakes,"tls_handshakes":s.tls_handshakes,
            "request_buffer_bytes":s.request_buffer_bytes,"response_buffer_bytes":s.response_buffer_bytes,"raw_reads_pending":s.raw_reads_pending,"raw_writes_pending":s.raw_writes_pending,"raw_shutdowns_pending":s.raw_shutdowns_pending,
            "session_errors":s.session_errors,"close_errors":s.close_errors,"records_dropped":s.records_dropped,"accepted":s.accepted,
            "record_queue_len":memory.as_ref().map(|m|m.queue_len),"record_queue_capacity_bytes":memory.as_ref().map(|m|m.queue_capacity_bytes),"grpc":s.grpc.map(pool)}),
        )
    }
}

fn zero(s: &Value, server: bool, terminal: bool) -> bool {
    let mut fields = vec![
        "active",
        "handshakes",
        "raw_io",
        "session_tasks",
        "raw_reads_pending",
        "raw_writes_pending",
        "raw_shutdowns_pending",
    ];
    if server {
        fields.extend([
            "bridge_active",
            "bridge_queued",
            "bridge_inflight",
            "encryption_connection_capacity",
            "encryption_facade_bytes",
        ]);
    } else {
        fields.extend([
            "registry_entries",
            "establishment_attempts",
            "reality_handshakes",
            "tls_handshakes",
            "request_buffer_bytes",
            "response_buffer_bytes",
        ]);
    }
    if terminal {
        fields.extend(["worker_threads", "reserved_active", "reserved_handshakes"]);
        if server {
            fields.push("bridge_worker_alive");
        } else {
            fields.extend(["record_queue_len", "record_queue_capacity_bytes"]);
        }
    }
    let clean = fields
        .iter()
        .all(|field| s.get(field).and_then(Value::as_u64) == Some(0))
        && s["tasks_started"] == s["tasks_joined"]
        && s["tasks_started"] == s["tasks_finished"];
    let grpc_clean = if server && !terminal {
        true
    } else {
        let grpc = &s["grpc"];
        let mut keys = if server {
            vec!["queued_rpcs", "parent_handshakes_active"]
        } else {
            vec![
                "active_streams",
                "pending_admission",
                "pending_stream_reservations",
                "buffered_wire_and_data_bytes",
            ]
        };
        if terminal {
            keys.extend(["physical_connections", "parent_task_panics"]);
        }
        keys.iter()
            .all(|key| grpc.get(key).and_then(Value::as_u64) == Some(0))
            && (!terminal
                || grpc["parent_tasks_started"] == grpc["parent_tasks_joined"]
                    && grpc["parent_tasks_started"] == grpc["parent_tasks_finished"])
    };
    clean && grpc_clean && (!terminal || s["listener_alive"] == false && s["owner_alive"] == false)
}

fn rpc_zero(s: &Value, server: bool) -> bool {
    let mut fields = vec![
        "active",
        "handshakes",
        "session_tasks",
        "raw_writes_pending",
        "raw_shutdowns_pending",
    ];
    if server {
        fields.extend([
            "reserved_active",
            "reserved_handshakes",
            "bridge_active",
            "bridge_queued",
            "bridge_inflight",
            "encryption_connection_capacity",
            "encryption_facade_bytes",
        ]);
    } else {
        fields.extend([
            "raw_io",
            "raw_reads_pending",
            "registry_entries",
            "establishment_attempts",
            "reality_handshakes",
            "tls_handshakes",
            "request_buffer_bytes",
            "response_buffer_bytes",
        ]);
    }
    let core_clean = fields
        .iter()
        .all(|field| s.get(field).and_then(Value::as_u64) == Some(0))
        && s["tasks_started"] == s["tasks_finished"]
        && s["tasks_started"] == s["tasks_joined"];
    if server {
        // Raw server IO/read waits include the reusable physical H2 carriers.
        // They are measured and bounded here, then required to retire separately.
        let carriers = s["raw_io"].as_u64();
        let reads = s["raw_reads_pending"].as_u64();
        core_clean
            && carriers.zip(reads).is_some_and(|(carriers, reads)| {
                carriers <= u64::try_from(PARENT_CAPACITY).unwrap_or(0) && reads <= carriers
            })
    } else {
        core_clean
            && [
                "active_streams",
                "pending_admission",
                "pending_stream_reservations",
                "buffered_wire_and_data_bytes",
            ]
            .iter()
            .all(|field| s["grpc"].get(field).and_then(Value::as_u64) == Some(0))
    }
}

fn parent_transport_idle(s: &Value, server: bool) -> bool {
    if !rpc_zero(s, server) {
        return false;
    }
    if server {
        s["raw_io"] == 0 && s["raw_reads_pending"] == 0
    } else {
        let grpc = &s["grpc"];
        let ordered = grpc["parent_tasks_joined"]
            .as_u64()
            .zip(grpc["parent_tasks_finished"].as_u64())
            .zip(grpc["parent_tasks_started"].as_u64())
            .is_some_and(|((joined, finished), started)| joined <= finished && finished == started);
        grpc["physical_connections"] == 0 && ordered
    }
}

fn append_idle_observations(s: &mut Value, server: bool, terminal: bool) {
    s["idle"] = json!(zero(s, server, terminal));
    s["rpc_idle"] = json!(rpc_zero(s, server));
    s["parent_transport_idle"] = json!(parent_transport_idle(s, server));
    s["grpc_parent_capacity"] = json!(PARENT_CAPACITY);
    s["parent_task_handles_pending_join"] = json!(
        s["grpc"]["parent_tasks_finished"]
            .as_u64()
            .zip(s["grpc"]["parent_tasks_joined"].as_u64())
            .and_then(|(finished, joined)| finished.checked_sub(joined))
    );
    s["raw_io_scope"] = json!(
        "server raw IO/read waits include physical H2 carriers; RPC idle, parent transport retirement and task join are separate"
    );
    s["parent_retirement_scope"] = json!(if server {
        "live raw carrier/read counters plus original-process OS TCP; exact parent task join is checked in the terminal report"
    } else {
        "physical connections zero and parent tasks actually finished; completed handles may await next parent() or explicit shutdown reaping"
    });
}

#[derive(Default)]
struct Records {
    sessions: usize,
    ends: usize,
    status: usize,
    errors: usize,
}
impl Records {
    fn drain(&mut self, control: &CoreControl, events: &Events) {
        for record in control.drain_native_raw_socks_sessions() {
            self.sessions += 1;
            let r = &record.report;
            let io = &r.io;
            let end = matches!(
                r.upload_end,
                Some(VlessRawUploadEnd::GrpcRequestEndStream { .. })
            );
            let status = io.grpc_response_completion == Some(GrpcResponseCompletion::GrpcStatusOk);
            self.ends += usize::from(end);
            self.status += usize::from(status);
            let valid = r.result == Ok(AsyncRawSocksSessionTermination::DirectionsClosed)
                && r.close_error.is_none()
                && io.first_failure.is_none()
                && end
                && status
                && io.grpc_parent_generation.is_some()
                && !io.encryption_direct_read_committed
                && !io.encryption_direct_write_committed;
            self.errors += usize::from(!valid);
            events.emit(if valid{"RPC_COMPLETE"}else{"SESSION_ERROR"},json!({"record_id":record.id,"valid":valid,"request_end_stream":end,"response_status_ok":status,"parent_generation":io.grpc_parent_generation,
                "security":io.security.map(|v|format!("{v:?}")),"body":io.body_mode.map(|v|format!("{v:?}")),"negotiated_tls_version":io.negotiated_tls_version,"negotiated_alpn":io.negotiated_alpn_escaped,
                "encryption_handshake_mode":io.encryption_handshake_mode.map(|mode|format!("{mode:?}")),
                "upload_bytes":r.counters.uplink.committed_bytes,"download_bytes":r.counters.downlink.committed_bytes,"first_failure":io.first_failure.map(|e|format!("{e:?}")),"result":format!("{:?}",r.result),"record_io_observations":"parent timestamps are inherited, no per-RPC new handshake claim"}));
        }
    }
    fn append(&self, s: &mut Value) {
        s["grpc_drained_records"] = json!(self.sessions);
        s["grpc_request_ends"] = json!(self.ends);
        s["grpc_status_ok"] = json!(self.status);
        s["grpc_record_errors"] = json!(self.errors);
    }
}

pub fn run(config: &Config, events: &Events) -> io::Result<()> {
    let started = Instant::now();
    let server = config.role == "server";
    events.emit(
        "PRE_CORE",
        json!({"product_started":false,"fixture_threads":1}),
    );
    std::thread::sleep(Duration::from_secs(1));
    let value = super::profiles::core_config(config)?;
    common::write_new(
        &config
            .output
            .join(format!("{}-effective-config.json", config.role)),
        &value,
    )?;
    let plan = weneed_config_adapter::parse_native_config_json(&value.to_string())
        .map_err(io::Error::other)?;
    let dependencies = super::profiles::client_dependencies(config)?;
    let prepared = if server {
        ConfiguredCoreInstanceBuilder::new(plan, FirstAddress, platform(), policy()?)
            .with_vless_client(dependencies)
            .prepare()
    } else {
        CoreInstanceBuilder::new(plan, NoBusinessDns, FirstAddress, platform(), policy()?)
            .with_vless_client(dependencies)
            .prepare()
    }
    .map_err(io::Error::other)?;
    let core = prepared.start().map_err(io::Error::other)?;
    let control = core.control();
    let ready =
        json!({"listeners":core.listener_addrs(),"pid":std::process::id(),"core_generation":1});
    config.ready(&ready)?;
    events.emit("READY", ready);
    let mut records = Records::default();
    while !config.stopped(started) {
        if !server {
            records.drain(&control, events);
        }
        let mut s = snapshot(&control, server)?;
        append_idle_observations(&mut s, server, false);
        records.append(&mut s);
        events.emit("METRIC", s);
        std::thread::sleep(Duration::from_millis(250));
    }
    let report = core.shutdown().map_err(io::Error::other)?;
    if !server {
        records.drain(&control, events);
    }
    let mut s = snapshot(&control, server)?;
    if server {
        let Some(VlessServerCoreReport::Grpc(grpc)) = report.native_vless_server() else {
            return Err(common::fail("actual gRPC server report absent"));
        };
        s["grpc"] = json!({"physical_connections":grpc.parents_active,"physical_connections_peak":grpc.parents_peak,"parents_accepted":grpc.parents_accepted,"parent_handshakes_active":grpc.parent_handshakes_active,
            "parent_tasks_started":grpc.parent_tasks_started,"parent_tasks_finished":grpc.parent_tasks_finished,"parent_tasks_joined":grpc.parent_tasks_joined,"parent_task_panics":grpc.parent_task_panics,
            "requests_received":grpc.requests_received,"requests_rejected":grpc.requests_rejected,"request_end_streams_received":grpc.request_end_streams_received,"queued_rpcs":grpc.queued_rpcs,
            "request_read_admissions_stopped":grpc.request_read_admissions_stopped,"response_trailers_queued":grpc.response_trailers_queued,
            "active_streams":s["session_tasks"],
            "first_rpc_identities":grpc.first_rpc_identities.iter().map(|(parent,stream)|json!({"parent":parent,"h2_stream_id":stream})).collect::<Vec<_>>()});
        // Server message-buffer ownership is included in actual RPC tasks and
        // raw/encryption capacities; no invented live server buffer counter.
        s["server_grpc_buffer_observation_scope"] = json!(
            "RPC tasks and raw/encryption owner capacities; client has exact gRPC byte counter"
        );
    }
    records.append(&mut s);
    append_idle_observations(&mut s, server, true);
    let valid = config.stop_file.exists()
        && zero(&s, server, true)
        && report.cleanup_failures().is_empty()
        && !report.shutdown_bound_exceeded()
        && records.errors == 0;
    let final_value = json!({"valid":valid,"snapshot":s,"cleanup_failures":report.cleanup_failures().len(),"shutdown_bound_exceeded":report.shutdown_bound_exceeded(),"ttl_expired":!config.stop_file.exists(),"non_tls_vision_negative_control":config.profile=="grpc-tls-vision-multi"});
    common::write_new(
        &config.output.join(format!("{}.final.json", config.role)),
        &final_value,
    )?;
    events.emit("STOPPED", final_value);
    if valid {
        Ok(())
    } else {
        Err(common::fail(
            "gRPC Core resource/stop/RPC qualification failed",
        ))
    }
}
