// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Separately sampled process roles for the registered Vision x
//! Encryption resource qualification, adapted from the qualified Reality
//! Vision resource fixture. Control remains responsive while bounded
//! generator workers continuously exercise the original Core pair. Roles:
//! server/client/(clientv for mixed)/target/observation/generator.
use super::fixture::{self, CoreOwner, IO, err, save};
use super::inner::{AppSocket, TlsConfigs, WireTotals};
use super::runtime_api::*;
use serde_json::{Value, json};
use std::fs;
use std::io::{BufRead, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

#[cfg(feature = "experimental-vision-observation")]
#[path = "../cross_host_app/vision_observation.rs"]
mod vision_observation;

fn enable_vision_observation(config: &Value, owner: &CoreOwner, role: &str) -> Result<(), String> {
    let requested = match config.get("vision_observe") {
        None | Some(Value::Bool(false)) => false,
        Some(Value::Bool(true)) => true,
        Some(_) => return Err("vision_observe must be a boolean".into()),
    };
    if !requested {
        return Ok(());
    }
    if role == "server" {
        return Err("Vision observation is a Native client downlink experiment".into());
    }
    #[cfg(feature = "experimental-vision-observation")]
    {
        if !owner.control.enable_native_raw_vision_observation() {
            return Err("Vision observation must be enabled before the first Native raw session".into());
        }
        Ok(())
    }
    #[cfg(not(feature = "experimental-vision-observation"))]
    {
        let _ = owner;
        Err("vision_observe requires experimental-vision-observation".into())
    }
}

fn vision_observation_snapshot(owner: &CoreOwner) -> Value {
    #[cfg(feature = "experimental-vision-observation")]
    {
        owner
            .control
            .native_raw_vision_observation_snapshot()
            .map_or(Value::Null, vision_observation::snapshot_value)
    }
    #[cfg(not(feature = "experimental-vision-observation"))]
    {
        let _ = owner;
        Value::Null
    }
}

const FRAME: usize = 16 * 1024;
const PAYLOAD: u8 = 0x5a;
const PEER_ABORT: u8 = 0xa5;
const DOWNLOAD_END: u8 = 0xc3;
const MAX_CONNECTIONS: usize = 1000;
const POLL: Duration = Duration::from_millis(100);

/// Registered Vision x Encryption profiles: outer combination x account flow mix.
fn is_vision(profile: &str) -> bool {
    matches!(profile, "P-EV" | "R-EV")
}
fn is_mixed(profile: &str) -> bool {
    matches!(profile, "P-Mix" | "R-Mix")
}
/// Second registered account (Vision user of a mixed inbound).
const UUID2: &str = "00000000-0000-0000-0000-000000000002";
const VISION_FLOW: &str = "xtls-rprx-vision";
fn base64url(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut output = String::new();
    for chunk in input.chunks(3) {
        let first = chunk[0];
        let second = chunk.get(1).copied().unwrap_or(0);
        let third = chunk.get(2).copied().unwrap_or(0);
        output.push(char::from(TABLE[usize::from(first >> 2)]));
        output.push(char::from(TABLE[usize::from((first & 3) << 4 | second >> 4)]));
        if chunk.len() > 1 {
            output.push(char::from(TABLE[usize::from((second & 15) << 2 | third >> 6)]));
        }
        if chunk.len() > 2 {
            output.push(char::from(TABLE[usize::from(third & 63)]));
        }
    }
    output
}
/// Creates the fresh local TLS material and writes the frozen public
/// Encryption/Reality identity the runner consumes (no secrets beyond the
/// registered test-only fixture keys).
pub(super) fn generate_material(directory: &Path) -> Result<(), String> {
    super::inner::generate_material(directory)?;
    let secret = [0x5A_u8; 32];
    let public = weneed_vless_encryption::x25519_public_key(&secret).map_err(err)?;
    let reality_private: [u8; 32] = [
        0x10, 0x32, 0x54, 0x76, 0x98, 0xba, 0xdc, 0xfe, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab,
        0xcd, 0xef, 0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10, 0x0f, 0x1e, 0x2d, 0x3c,
        0x4b, 0x5a, 0x69, 0x78,
    ];
    let reality_public = weneed_vless_encryption::x25519_public_key(&reality_private).map_err(err)?;
    let reality_public = base64url(&reality_public);
    if reality_public != "7Xnyxrue9cBDZzQyNOFUhMVVRVTbOXgNUKamvGuC-jY" {
        return Err("registered Reality fixture public key changed".to_owned());
    }
    save(
        &directory.join("encryption-identity.json"),
        &json!({
            "test_only": true,
            "uuid_none": fixture::UUID,
            "uuid_vision": UUID2,
            "flow_vision": VISION_FLOW,
            "enc_secret_base64url": base64url(&secret),
            "enc_public_base64url": base64url(&public),
            "server_decryption": format!("mlkem768x25519plus.random.60s.100-35-35.{}", base64url(&secret)),
            "client_encryption_1rtt": format!("mlkem768x25519plus.random.1rtt.100-35-35.{}", base64url(&public)),
            "client_encryption_0rtt": format!("mlkem768x25519plus.random.0rtt.100-35-35.{}", base64url(&public)),
            "reality_private_key": "EDJUdpi63P4BI0VniavN7_7cuph2VDIQDx4tPEtaaXg",
            "reality_public_key": reality_public,
            "reality_short_id": "1020304050607080",
            "reality_server_name": "localhost"
        }),
    )
}

fn field<'a>(value: &'a Value, key: &str) -> Result<&'a str, String> {
    value[key]
        .as_str()
        .ok_or_else(|| format!("missing string {key}"))
}
fn number(value: &Value, key: &str) -> Result<usize, String> {
    value[key]
        .as_u64()
        .and_then(|value| usize::try_from(value).ok())
        .ok_or_else(|| format!("invalid integer {key}"))
}
fn address(value: &Value, key: &str) -> Result<SocketAddr, String> {
    let address: SocketAddr = field(value, key)?.parse().map_err(err)?;
    if !address.is_ipv4() || !address.ip().is_loopback() {
        return Err("role addresses must be IPv4 loopback".to_owned());
    }
    Ok(address)
}
fn event(role: &str, name: &str, sequence: usize, mut data: Value) -> Result<(), String> {
    data["sequence"] = json!(sequence);
    data["pid"] = json!(std::process::id());
    let line =
        serde_json::to_string(&json!({"event":name,"role":role,"data":data})).map_err(err)?;
    let mut output = std::io::stdout().lock();
    writeln!(output, "{line}").map_err(err)?;
    output.flush().map_err(err)
}
fn commands(
    mut handle: impl FnMut(&str, usize, &Value) -> Result<bool, String>,
) -> Result<(), String> {
    let mut input = std::io::stdin().lock();
    let mut previous = 0;
    loop {
        let mut line = Vec::new();
        let read = Read::by_ref(&mut input)
            .take(16 * 1024 + 1)
            .read_until(b'\n', &mut line)
            .map_err(err)?;
        if read == 0 {
            return Err("control stdin closed before EXIT".to_owned());
        }
        if line.len() > 16 * 1024 {
            return Err("control command exceeds bound".to_owned());
        }
        let value: Value = serde_json::from_slice(&line).map_err(err)?;
        let sequence = number(&value, "sequence")?;
        if sequence <= previous {
            return Err("command sequences must increase per role".to_owned());
        }
        previous = sequence;
        if handle(field(&value, "command")?, sequence, &value)? {
            return Ok(());
        }
    }
}

#[derive(Default)]
struct Metrics {
    opened: AtomicUsize,
    active: AtomicUsize,
    peak: AtomicUsize,
    exchanges: AtomicUsize,
    read_bytes: AtomicUsize,
    written_bytes: AtomicUsize,
    completed: AtomicUsize,
    expected_faults: AtomicUsize,
    download_ends: AtomicUsize,
    failed: AtomicUsize,
    workers_joined: AtomicUsize,
    observation_flights: AtomicUsize,
    wire: Arc<WireTotals>,
    /// Mixed inbounds count the Vision class on a separate wire so the offline
    /// audit can prove inner Direct phase bounds against Vision-class bytes only.
    wire2: Arc<WireTotals>,
    phases: Mutex<Vec<Value>>,
}
impl Metrics {
    fn opened(&self) -> Result<(), String> {
        if self.opened.fetch_add(1, Ordering::SeqCst) >= MAX_CONNECTIONS {
            return Err("new connection budget exceeds1000".to_owned());
        }
        let active = self.active.fetch_add(1, Ordering::SeqCst) + 1;
        self.peak.fetch_max(active, Ordering::SeqCst);
        Ok(())
    }
    fn snapshot(&self) -> Value {
        let get = |value: &AtomicUsize| value.load(Ordering::SeqCst);
        json!({"opened":get(&self.opened),"active":get(&self.active),"active_peak":get(&self.peak),"exchanges":get(&self.exchanges),"read_bytes":get(&self.read_bytes),"written_bytes":get(&self.written_bytes),"completed":get(&self.completed),"expected_faults":get(&self.expected_faults),"download_ends":get(&self.download_ends),"failed":get(&self.failed),"workers_joined":get(&self.workers_joined),"frame_bytes":FRAME,"observation_flights":get(&self.observation_flights),"wire":self.wire.snapshot(),"wire2":self.wire2.snapshot()})
    }
}

#[derive(Default)]
struct RecordTotals {
    drained: usize,
    tls13: usize,
    completed: usize,
    cancelled: usize,
    failed: usize,
    up: u64,
    down: u64,
    direct_read_committed: usize,
    direct_write_committed: usize,
    direct_read_bytes: u64,
    direct_write_accepted_bytes: u64,
    direct_sessions: Vec<Value>,
    non_success: Vec<Value>,
    zero_rtt: usize,
    one_rtt: usize,
    body_encrypted: usize,
    body_vision_encrypted: usize,
    overflow: bool,
}
impl RecordTotals {
    fn drain(&mut self, owner: &CoreOwner) {
        for record in owner.control.drain_native_raw_socks_sessions() {
            self.drained += 1;
            self.tls13 += usize::from(record.report.io.negotiated_tls_version == Some(0x0304));
            self.up += record.report.io.payload_write_accepted_bytes;
            self.down += record.report.io.payload_read_bytes;
            self.direct_read_committed +=
                usize::from(record.report.io.reality_direct_read_committed);
            self.direct_write_committed +=
                usize::from(record.report.io.reality_direct_write_committed);
            self.direct_read_bytes += record.report.io.reality_direct_read_bytes;
            self.direct_write_accepted_bytes +=
                record.report.io.reality_direct_write_accepted_bytes;
            self.zero_rtt += usize::from(
                record.report.io.encryption_handshake_mode
                    == Some(VlessRawEncryptionHandshake::ZeroRtt),
            );
            self.one_rtt += usize::from(
                record.report.io.encryption_handshake_mode
                    == Some(VlessRawEncryptionHandshake::OneRtt),
            );
            self.body_encrypted +=
                usize::from(record.report.io.body_mode == Some(VlessRawBodyMode::Encrypted));
            self.body_vision_encrypted += usize::from(
                record.report.io.body_mode == Some(VlessRawBodyMode::VisionEncrypted),
            );
            if self.direct_sessions.len() < MAX_CONNECTIONS {
                self.direct_sessions.push(json!({"id":record.id,"peer_addr":record.peer_addr,"read_committed":record.report.io.reality_direct_read_committed,"write_committed":record.report.io.reality_direct_write_committed,"raw_read":record.report.io.reality_direct_read_bytes,"raw_write":record.report.io.reality_direct_write_accepted_bytes,"body_mode":format!("{:?}",record.report.io.body_mode),"encryption_handshake_mode":format!("{:?}",record.report.io.encryption_handshake_mode)}));
            } else {
                self.overflow = true;
            }
            match record.report.result {
                Ok(AsyncRawSocksSessionTermination::DirectionsClosed) => self.completed += 1,
                Ok(AsyncRawSocksSessionTermination::Cancelled) => self.cancelled += 1,
                _ => self.failed += 1,
            }
            if record.report.result != Ok(AsyncRawSocksSessionTermination::DirectionsClosed) {
                if self.non_success.len() < 32 {
                    self.non_success.push(non_success_record(&record));
                } else {
                    self.overflow = true;
                }
            }
        }
    }
    fn check_bound(&self) -> Result<(), String> {
        if self.overflow {
            Err("non-success session evidence exceeded32 rows; qualification invalid".to_owned())
        } else {
            Ok(())
        }
    }
    fn value(&self) -> Value {
        json!({"drained":self.drained,"tls13":self.tls13,"completed":self.completed,"cancelled":self.cancelled,"failed":self.failed,"up_bytes":self.up,"down_bytes":self.down,"non_success":self.non_success,"overflow":self.overflow,"non_success_limit":32,"direct_read_committed":self.direct_read_committed,"direct_write_committed":self.direct_write_committed,"direct_read_bytes":self.direct_read_bytes,"direct_write_accepted_bytes":self.direct_write_accepted_bytes,"zero_rtt":self.zero_rtt,"one_rtt":self.one_rtt,"body_encrypted":self.body_encrypted,"body_vision_encrypted":self.body_vision_encrypted})
    }
}
fn non_success_record(record: &CoreNativeRawSocksSessionRecord) -> Value {
    let (class, phase, kind, raw_os_error) = match record.report.result {
        Err(RawSessionFailure::Transport(failure)) => (
            "transport",
            Some(format!("{:?}", failure.phase)),
            Some(format!("{:?}", failure.kind)),
            failure.raw_os_error,
        ),
        Err(RawSessionFailure::Frontend(failure)) => {
            ("frontend", None, Some(format!("{failure:?}")), None)
        }
        Ok(AsyncRawSocksSessionTermination::Cancelled) => ("cancelled", None, None, None),
        Ok(AsyncRawSocksSessionTermination::Blocked) => ("blocked", None, None, None),
        Ok(AsyncRawSocksSessionTermination::AddressRejected) => {
            ("address_rejected", None, None, None)
        }
        Ok(AsyncRawSocksSessionTermination::DirectionsClosed) => {
            ("directions_closed", None, None, None)
        }
    };
    let io = &record.report.io;
    let first_failure = io.first_failure.map(|failure| json!({
        "phase":format!("{:?}",failure.phase),"kind":format!("{:?}",failure.kind),"raw_os_error":failure.raw_os_error
    }));
    json!({
        "id":record.id,"peer_addr":record.peer_addr,"class":class,"phase":phase,"kind":kind,"raw_os_error":raw_os_error,
        "first_failure":first_failure,"close_error":record.report.close_error.map(|error|format!("{error:?}")),
        "tls_version":io.negotiated_tls_version,"tls_authenticated":io.authenticated_at.is_some(),
        "tls_handshake_completed":io.tls_handshake_completed_at.is_some(),
        "request_submitted":io.request_submitted_at.is_some(),"response_validated":io.response_validated_at.is_some(),
        "request_after_authentication":matches!((io.authenticated_at,io.request_submitted_at),(Some(auth),Some(request)) if request>=auth),
        "request_header_accepted_bytes":io.request_header_accepted_bytes,"request_header_uncertain_bytes":io.request_header_uncertain_bytes,
        "response_header_bytes":io.response_header_bytes,"payload_write_accepted_bytes":io.payload_write_accepted_bytes,
        "payload_write_uncertain_bytes":io.payload_write_uncertain_bytes,"payload_read_bytes":io.payload_read_bytes,
        "tls_peer_close_notify":io.tls_peer_close_notify_at.is_some(),"write_shutdown":io.write_shutdown_at.is_some()
    })
}
fn reality_snapshot(r: &weneed_runtime::RealityServerAsyncSnapshot) -> Value {
    let b = &r.buffers;
    json!({
        "authenticated_started":r.authenticated_started,
        "authenticated_completed":r.authenticated_completed,
        "authenticated_failed":r.authenticated_failed,
        "authenticated_cancelled":r.authenticated_cancelled,
        "fallback_started":r.fallback_started,"fallback_completed":r.fallback_completed,
        "fallback_failed":r.fallback_failed,"fallback_cancelled":r.fallback_cancelled,
        "fallback_uplink_accepted_bytes":r.fallback_uplink_accepted_bytes,
        "fallback_downlink_accepted_bytes":r.fallback_downlink_accepted_bytes,
        "direct_read_committed":r.direct_read_committed,
        "direct_write_committed":r.direct_write_committed,
        "direct_raw_read_bytes":r.direct_raw_read_bytes,
        "direct_raw_write_accepted_bytes":r.direct_raw_write_accepted_bytes,
        "first_authenticated_failure":r.first_authenticated_failure,
        "first_fallback_failure":r.first_fallback_failure,
        "cpu":r.cpu.as_ref().map(|c|json!({
            "queued":c.queued,"queue_peak":c.queue_peak,"active":c.active,"active_peak":c.active_peak,
            "inflight":c.inflight,"inflight_peak":c.inflight_peak,
            "submitted":c.submitted,"finished":c.finished,"skipped":c.skipped,
            "dropped_replies":c.dropped_replies,"panics":c.panics,"worker_alive":c.worker_alive,
        })),
        "buffers":{
            "client_wire_bytes":b.client_wire_bytes,"client_wire_peak":b.client_wire_peak,
            "client_wire_capacity":b.client_wire_capacity,"client_wire_capacity_peak":b.client_wire_capacity_peak,
            "target_replay_bytes":b.target_replay_bytes,"target_replay_peak":b.target_replay_peak,
            "preview_wire_peak":b.preview_wire_peak,"preview_capacity_peak":b.preview_capacity_peak,
            "observed_target_bytes_peak":b.observed_target_bytes_peak,
            "observed_target_records_peak":b.observed_target_records_peak,
            "shaped_encrypted_bytes_peak":b.shaped_encrypted_bytes_peak,
            "shaped_tls_output_bound_peak":b.shaped_tls_output_bound_peak,
            "rustls_capacity_unobserved":b.rustls_capacity_unobserved,
        }
    })
}

fn encryption_buffer_snapshot(b: &EncryptionServerBufferSnapshot) -> Value {
    json!({
        "handshake_capacity":b.handshake_capacity,"handshake_capacity_peak":b.handshake_capacity_peak,
        "header_capacity":b.header_capacity,"header_capacity_peak":b.header_capacity_peak,
        "fill_capacity":b.fill_capacity,"fill_capacity_peak":b.fill_capacity_peak,
        "facade_bytes":b.facade_bytes,"facade_bytes_peak":b.facade_bytes_peak,
        "facade_capacity":b.facade_capacity,"facade_capacity_peak":b.facade_capacity_peak,
        "codec_capacity":b.codec_capacity,"codec_capacity_peak":b.codec_capacity_peak,
        "ticket_cache_service_owned":b.ticket_cache_service_owned,
    })
}

fn core_snapshot(owner: &CoreOwner, records: &mut RecordTotals, role: &str) -> Value {
    records.drain(owner);
    let raw=owner.control.native_raw_socks_snapshot().map(|s|json!({"accepted":s.accepted,"active":s.active,"active_peak":s.active_peak,"active_capacity":s.active_capacity,"handshake_capacity":s.handshake_capacity,"handshakes":s.handshakes,"tls_handshakes":s.tls_handshakes,"tls_handshakes_peak":s.tls_handshakes_peak,"raw_io":s.raw_io,"raw_io_peak":s.raw_io_peak,"tasks_started":s.tasks_started,"tasks_finished":s.tasks_finished,"tasks_joined":s.tasks_joined,"frontend_tasks":s.frontend_tasks,"worker_threads":s.worker_threads,"records_dropped":s.records_dropped,"registry_entries":s.registry_entries,"raw_reads_pending":s.raw_reads_pending,"raw_writes_pending":s.raw_writes_pending,"raw_shutdowns_pending":s.raw_shutdowns_pending,"raw_reads_pending_peak":s.raw_reads_pending_peak,"raw_writes_pending_peak":s.raw_writes_pending_peak,"raw_shutdowns_pending_peak":s.raw_shutdowns_pending_peak,"task_panics":s.task_panics,"tasks_aborted":s.tasks_aborted,"owner_panics":s.owner_panics,"session_errors":s.session_errors,"close_errors":s.close_errors}));
    let server = if role == "server" {
        owner.control.native_vless_server_snapshot().map(|s|json!({"active":s.active,"active_peak":s.active_peak,"active_capacity":s.active_capacity,"handshake_capacity":s.handshake_capacity,"handshakes":s.handshakes,"handshake_peak":s.handshake_peak,"accepted":s.accepted,"tasks_started":s.tasks_started,"tasks_finished":s.tasks_finished,"tasks_joined":s.tasks_joined,"frontend_tasks":s.session_tasks,"worker_threads":s.worker_threads,"raw_io":s.raw_io,"raw_io_peak":s.raw_io_peak,"raw_reads_pending":s.raw_reads_pending,"raw_writes_pending":s.raw_writes_pending,"raw_shutdowns_pending":s.raw_shutdowns_pending,"raw_reads_pending_peak":s.raw_reads_pending_peak,"raw_writes_pending_peak":s.raw_writes_pending_peak,"raw_shutdowns_pending_peak":s.raw_shutdowns_pending_peak,"reserved_active":s.reserved_active,"reserved_handshakes":s.reserved_handshakes,"target_reads_pending":s.target_reads_pending,"target_reads_pending_peak":s.target_reads_pending_peak,"target_writes_pending":s.target_writes_pending,"target_writes_pending_peak":s.target_writes_pending_peak,"task_panics":s.task_panics,"tasks_aborted":s.tasks_aborted,"owner_panics":s.owner_panics,"accept_failures":s.accept_failures,"handshake_failures":s.handshake_failures,"handshakes_cancelled":s.handshakes_cancelled,"dispatch_failures":s.dispatch_failures,"sessions_started":s.sessions_started,"sessions_completed":s.sessions_completed,"sessions_cancelled":s.sessions_cancelled,"sessions_blocked":s.sessions_blocked,"relay_failures":s.relay_failures,"worker_panics":s.worker_panics,"tls13_handshakes":s.tls13_handshakes,"tls_handshakes_completed":s.tls_handshakes_completed,"close_notify_received":s.close_notify_received,"close_notify_sent":s.close_notify_sent,"read_poll_waits":s.read_poll_waits,"write_poll_waits":s.write_poll_waits,"bridge_queued":s.bridge_queued,"bridge_active":s.bridge_active,"bridge_queue_peak":s.bridge_queue_peak,"bridge_worker_alive":s.bridge_worker_alive,"bridge_active_peak":s.bridge_active_peak,"bridge_submitted":s.bridge_submitted,"bridge_finished":s.bridge_finished,"bridge_skipped":s.bridge_skipped,"bridge_dropped_replies":s.bridge_dropped_replies,"bridge_panics":s.bridge_panics,"bridge_inflight_capacity":s.bridge_inflight_capacity,"bridge_inflight":s.bridge_inflight,"bridge_inflight_peak":s.bridge_inflight_peak,"reality":s.reality.as_ref().map(reality_snapshot),"vless_responses_flushed":s.vless_responses_flushed,"first_handshake_failure":s.first_handshake_failure,"first_dispatch_failure":s.first_dispatch_failure,"first_relay_failure":s.first_relay_failure,"encryption_direct_read_committed":s.encryption_direct_read_committed,"encryption_direct_write_committed":s.encryption_direct_write_committed,"encryption_direct_raw_read_bytes":s.encryption_direct_raw_read_bytes,"encryption_direct_raw_write_accepted_bytes":s.encryption_direct_raw_write_accepted_bytes,"encryption_buffers":encryption_buffer_snapshot(&s.encryption_buffers)}))
    } else {
        None
    };
    let snapshot = if role == "server" {
        server.clone().unwrap_or(Value::Null)
    } else {
        raw.unwrap_or(Value::Null)
    };
    let available = role == "server" && server.is_some();
    json!({"snapshot":snapshot,"records":records.value(),"lifecycle":format!("{:?}",owner.control.status()),"live_server_counters_available":available,"vision_observation":vision_observation_snapshot(owner)})
}
fn core_role(config: &Value, role: &str, output: &Path) -> Result<(), String> {
    let mut owner = CoreOwner::start(
        &config["core_config"],
        role == "server",
        Path::new(field(config, "material")?),
    )?;
    enable_vision_observation(config, &owner, role)?;
    let mut records = RecordTotals::default();
    event(
        role,
        "READY",
        0,
        json!({"address":owner.address,"capacity":2048,"frame_bytes":FRAME,"vision_observation":vision_observation_snapshot(&owner)}),
    )?;
    commands(|command, sequence, value| {
        match command {
            "SNAPSHOT" => {
                event(
                    role,
                    "SNAPSHOT",
                    sequence,
                    core_snapshot(&owner, &mut records, role),
                )?;
                records.check_bound()?;
            }
            "CANCEL" if role != "server" => {
                let id = number(value, "id")?;
                let delivered = owner.control.cancel_native_raw_session(id);
                event(
                    role,
                    "CANCELLED",
                    sequence,
                    json!({"id":id,"delivered":delivered}),
                )?;
            }
            "EXIT" => {
                let report = owner.shutdown()?;
                records.drain(&owner);
                let tls = match report.native_vless_server() {
                    Some(VlessServerCoreReport::Tls(tls)) => Some(
                        json!({"tls13_handshakes":tls.tls13_handshakes(),"tls_handshake_failures":tls.tls_handshake_failures(),"vless_responses_flushed":tls.vless_responses_flushed(),"close_notify_received":tls.close_notify_received(),"close_notify_sent":tls.close_notify_sent(),"application_bytes_read":tls.application_bytes_read(),"application_bytes_accepted":tls.application_bytes_accepted(),"sessions_completed":tls.service().sessions_completed(),"sessions_cancelled":tls.service().sessions_cancelled(),"relay_failures":tls.service().relay_failures(),"worker_panics":tls.service().worker_panics(),"peak_active_connections":tls.service().peak_active_connections(),"peak_pending_handshakes":tls.service().peak_pending_handshakes()}),
                    ),
                    _ => None,
                };
                let plain = match report.native_vless_server() {
                    Some(VlessServerCoreReport::Plain(p)) => Some(
                        json!({"accepted":p.accepted_connections(),"handshake_failures":p.handshake_failures(),"handshakes_cancelled":p.handshakes_cancelled(),"dispatch_failures":p.dispatch_failures(),"sessions_started":p.sessions_started(),"sessions_completed":p.sessions_completed(),"sessions_blocked":p.sessions_blocked(),"sessions_cancelled":p.sessions_cancelled(),"relay_failures":p.relay_failures(),"worker_panics":p.worker_panics(),"active_peak":p.peak_active_connections(),"handshake_peak":p.peak_pending_handshakes(),"execution":format!("{:?}",p.execution()),"first_handshake_failure":p.first_handshake_failure(),"first_dispatch_failure":p.first_dispatch_failure(),"first_relay_failure":p.first_relay_failure()}),
                    ),
                    _ => None,
                };
                let reality = match report.native_vless_server() {
                    Some(VlessServerCoreReport::Reality(r)) => Some(
                        json!({"accepted":r.accepted_connections(),"handshake_failures":r.handshake_failures(),"handshakes_cancelled":r.handshakes_cancelled(),"authenticated_started":r.authenticated_started(),"authenticated_completed":r.authenticated_completed(),"authenticated_failed":r.authenticated_failed(),"authenticated_cancelled":r.authenticated_cancelled(),"fallback_started":r.fallback_started(),"fallback_completed":r.fallback_completed(),"fallback_failed":r.fallback_failed(),"fallback_cancelled":r.fallback_cancelled(),"worker_panics":r.worker_panics(),"active_peak":r.peak_active_connections(),"handshake_peak":r.peak_concurrent_handshakes()}),
                    ),
                    _ => None,
                };
                let mut data = json!({"cleanup_clean":report.cleanup_failures().is_empty(),"listener_rebound":true,"records":records.value(),"direct_sessions":records.direct_sessions,"tls":tls,"plain":plain,"reality":reality,"snapshot":core_snapshot(&owner,&mut records,role)["snapshot"],"report":format!("{report:?}")});
                data["vision_observation"] = vision_observation_snapshot(&owner);
                save(&output.join("final.json"), &data)?;
                data.as_object_mut().unwrap().remove("direct_sessions");
                records.check_bound()?;
                event(role, "STOPPED", sequence, data)?;
                return Ok(true);
            }
            _ => return Err(format!("unsupported {role} command {command}")),
        }
        Ok(false)
    })
}

struct TargetOwner {
    address: SocketAddr,
    stop: Arc<AtomicBool>,
    metrics: Arc<Metrics>,
    task: Option<JoinHandle<Result<(), String>>>,
}
impl TargetOwner {
    fn start(
        address: SocketAddr,
        capacity: usize,
        tls: Option<Arc<rustls::ServerConfig>>,
        observation: bool,
    ) -> Result<Self, String> {
        let listener = TcpListener::bind(address).map_err(err)?;
        listener.set_nonblocking(true).map_err(err)?;
        let address = listener.local_addr().map_err(err)?;
        let stop = Arc::new(AtomicBool::new(false));
        let metrics = Arc::new(Metrics::default());
        let (owned_stop, owned_metrics) = (Arc::clone(&stop), Arc::clone(&metrics));
        let task = thread::Builder::new()
            .name("rv-resource-target-owner".into())
            .spawn(move || {
                let result = target_accept(
                    listener,
                    capacity,
                    &owned_stop,
                    &owned_metrics,
                    tls,
                    observation,
                );
                if let Err(error) = &result {
                    let _ = event("target", "ERROR", 0, json!({"detail":error}));
                }
                result
            })
            .map_err(err)?;
        Ok(Self {
            address,
            stop,
            metrics,
            task: Some(task),
        })
    }
    fn shutdown(&mut self) -> Result<(), String> {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(task) = self.task.take() {
            task.join().map_err(|_| "target owner panic".to_owned())??;
        }
        drop(TcpListener::bind(self.address).map_err(err)?);
        Ok(())
    }
}
impl Drop for TargetOwner {
    fn drop(&mut self) {
        let _ = self.shutdown();
    }
}
// This dedicated fixture owner retains the configuration until its workers join.
#[allow(clippy::needless_pass_by_value, reason = "helper takes ownership of TcpListener so it is deterministically closed at function exit")]
fn target_accept(
    listener: TcpListener,
    capacity: usize,
    stop: &Arc<AtomicBool>,
    metrics: &Arc<Metrics>,
    tls: Option<Arc<rustls::ServerConfig>>,
    observation: bool,
) -> Result<(), String> {
    let mut workers: Vec<JoinHandle<Result<(), String>>> = Vec::new();
    let mut failure = None;
    while !stop.load(Ordering::SeqCst) {
        let mut index = 0;
        while index < workers.len() {
            if workers[index].is_finished() {
                let worker = workers.swap_remove(index);
                match worker.join() {
                    Ok(Ok(())) => {}
                    Ok(Err(error)) => {
                        failure.get_or_insert(error);
                        stop.store(true, Ordering::SeqCst);
                    }
                    Err(_) => {
                        failure.get_or_insert("target worker panic".to_owned());
                        stop.store(true, Ordering::SeqCst);
                    }
                }
                metrics.workers_joined.fetch_add(1, Ordering::SeqCst);
            } else {
                index += 1;
            }
        }
        match listener.accept() {
            Ok((socket, _)) => {
                if metrics.active.load(Ordering::SeqCst) >= capacity {
                    failure = Some("target active capacity exceeded".to_owned());
                    stop.store(true, Ordering::SeqCst);
                    break;
                }
                if let Err(error) = metrics.opened() {
                    failure = Some(error);
                    stop.store(true, Ordering::SeqCst);
                    break;
                }
                let (worker_stop, worker_metrics) = (Arc::clone(stop), Arc::clone(metrics));
                let worker_tls = tls.clone();
                let worker = thread::Builder::new()
                    .name("rv-resource-target".into())
                    .spawn(move || {
                        let mut socket = if let Some(tls) = worker_tls {
                            AppSocket::server(socket, tls, Arc::clone(&worker_metrics.wire))?
                        } else {
                            AppSocket::plain(socket, Arc::clone(&worker_metrics.wire))?
                        };
                        let mut result = target_session(&mut socket, &worker_stop, &worker_metrics);
                        if observation && result.is_err() && socket.observation_flight_abandoned() {
                            worker_metrics
                                .observation_flights
                                .fetch_add(1, Ordering::SeqCst);
                            result = Ok(());
                        }
                        worker_metrics.active.fetch_sub(1, Ordering::SeqCst);
                        if result.is_err() {
                            worker_metrics.failed.fetch_add(1, Ordering::SeqCst);
                        }
                        result
                    });
                match worker {
                    Ok(worker) => workers.push(worker),
                    Err(error) => {
                        metrics.active.fetch_sub(1, Ordering::SeqCst);
                        failure = Some(err(error));
                        stop.store(true, Ordering::SeqCst);
                    }
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(5));
            }
            Err(error) => {
                failure = Some(err(error));
                stop.store(true, Ordering::SeqCst);
            }
        }
    }
    for worker in workers {
        match worker.join() {
            Ok(Ok(())) => {}
            Ok(Err(error)) => {
                failure.get_or_insert(error);
            }
            Err(_) => {
                failure.get_or_insert("target worker panic".to_owned());
            }
        }
        metrics.workers_joined.fetch_add(1, Ordering::SeqCst);
    }
    drop(listener);
    failure.map_or(Ok(()), Err)
}
fn read_frame(
    socket: &mut AppSocket,
    buffer: &mut [u8],
    stop: &AtomicBool,
) -> Result<Option<usize>, String> {
    let mut filled = 0;
    while filled < buffer.len() {
        if stop.load(Ordering::SeqCst) {
            return Ok(None);
        }
        match socket.read(&mut buffer[filled..]) {
            Ok(0) if filled == 0 => return Ok(Some(0)),
            Ok(0) => return Err("truncated application frame".to_owned()),
            Ok(n) => filled += n,
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) => {}
            Err(error) => return Err(err(error)),
        }
    }
    Ok(Some(filled))
}
fn target_session(
    socket: &mut AppSocket,
    stop: &AtomicBool,
    metrics: &Metrics,
) -> Result<(), String> {
    socket.set_read_timeout(Some(POLL)).map_err(err)?;
    let mut buffer = vec![0; FRAME];
    loop {
        match read_frame(socket, &mut buffer, stop)? {
            None => return Ok(()),
            Some(0) => {
                socket.shutdown(Shutdown::Write).map_err(err)?;
                socket.raw_eof()?;
                metrics.completed.fetch_add(1, Ordering::SeqCst);
                return Ok(());
            }
            Some(n) => {
                metrics.read_bytes.fetch_add(n, Ordering::SeqCst);
            }
        }
        if buffer.iter().all(|byte| *byte == PEER_ABORT) {
            metrics.expected_faults.fetch_add(1, Ordering::SeqCst);
            socket.shutdown(Shutdown::Both).map_err(err)?;
            return Ok(());
        }
        let download_end = buffer.iter().all(|byte| *byte == DOWNLOAD_END);
        if !download_end && !buffer.iter().all(|byte| *byte == PAYLOAD) {
            return Err("target frame bytes differ".to_owned());
        }
        socket.write_all(&buffer).map_err(err)?;
        metrics.written_bytes.fetch_add(FRAME, Ordering::SeqCst);
        metrics.exchanges.fetch_add(1, Ordering::SeqCst);
        if download_end {
            socket.shutdown(Shutdown::Write).map_err(err)?;
            metrics.download_ends.fetch_add(1, Ordering::SeqCst);
            if read_frame(socket, &mut buffer, stop)? != Some(FRAME)
                || !buffer.iter().all(|byte| *byte == PAYLOAD)
            {
                return Err("late reverse frame after target EOF differs".to_owned());
            }
            metrics.read_bytes.fetch_add(FRAME, Ordering::SeqCst);
            if read_frame(socket, &mut buffer, stop)? != Some(0) {
                return Err("late upload did not end cleanly".to_owned());
            }
            socket.raw_eof()?;
            metrics.completed.fetch_add(1, Ordering::SeqCst);
            return Ok(());
        }
    }
}
fn target_role(config: &Value, output: &Path) -> Result<(), String> {
    let role = field(config, "role")?;
    let observation = role == "observation";
    let profile = field(config, "profile")?;
    let mixed = !observation && is_mixed(profile);
    let tls = if observation || (!mixed && is_vision(profile)) {
        Some(TlsConfigs::load(Path::new(field(config, "material")?), observation)?.server)
    } else {
        None
    };
    let per_class = if mixed {
        let total = number(config, "concurrency")?;
        if total % 2 != 0 {
            return Err("mixed target requires an even total concurrency".to_owned());
        }
        total / 2
    } else {
        number(config, "concurrency")?
    };
    let mut target = TargetOwner::start(
        address(config, if observation { "observation" } else { "target" })?,
        per_class + 8,
        tls,
        observation,
    )?;
    let mut target2 = if mixed {
        Some(TargetOwner::start(
            address(config, "target2")?,
            per_class + 8,
            Some(TlsConfigs::load(Path::new(field(config, "material")?), false)?.server),
            false,
        )?)
    } else {
        None
    };
    event(
        role,
        "READY",
        0,
        json!({"address":target.address,"address2":target2.as_ref().map(|t|t.address),"capacity":per_class+8}),
    )?;
    commands(|command, sequence, _| {
        match command {
            "SNAPSHOT" => event(
                role,
                "SNAPSHOT",
                sequence,
                json!({"snapshot":target.metrics.snapshot(),"snapshot2":target2.as_ref().map(|t|t.metrics.snapshot())}),
            )?,
            "EXIT" => {
                target.shutdown()?;
                if let Some(second) = &mut target2 {
                    second.shutdown()?;
                }
                let mut data = json!({"snapshot":target.metrics.snapshot(),"snapshot2":target2.as_ref().map(|t|t.metrics.snapshot()),"listener_rebound":true,"all_workers_joined":true,"wire_traces":target.metrics.wire.traces(),"wire_traces2":target2.as_ref().map(|t|t.metrics.wire.traces())});
                save(&output.join("final.json"), &data)?;
                data.as_object_mut().unwrap().remove("wire_traces");
                data.as_object_mut().unwrap().remove("wire_traces2");
                event(role, "STOPPED", sequence, data)?;
                return Ok(true);
            }
            _ => return Err(format!("unsupported target command {command}")),
        }
        Ok(false)
    })
}

struct RunEnd {
    sockets: Vec<AppSocket>,
    failure: Option<String>,
}
struct Generator {
    socks: SocketAddr,
    target: SocketAddr,
    socks2: Option<SocketAddr>,
    target2: Option<SocketAddr>,
    capacity: usize,
    tls: Option<Arc<rustls::ClientConfig>>,
    mixed: bool,
    held: Vec<AppSocket>,
    run: Option<JoinHandle<RunEnd>>,
    stop: Arc<AtomicBool>,
    metrics: Arc<Metrics>,
}
impl Generator {
    fn connect(&self, vision: bool) -> Result<AppSocket, String> {
        let (socks, target) = if vision && self.mixed {
            (
                self.socks2.ok_or("mixed generator missing second SOCKS")?,
                self.target2.ok_or("mixed generator missing second target")?,
            )
        } else {
            (self.socks, self.target)
        };
        let socket = fixture::socks(socks, target, false, &[])?;
        let socket = if vision {
            let tls = self
                .tls
                .as_ref()
                .ok_or("Vision class requires the inner TLS client config")?;
            AppSocket::client(
                socket,
                Arc::clone(tls),
                Arc::clone(if vision && self.mixed {
                    &self.metrics.wire2
                } else {
                    &self.metrics.wire
                }),
            )?
        } else {
            AppSocket::plain(socket, Arc::clone(&self.metrics.wire))?
        };
        self.metrics.opened()?;
        Ok(socket)
    }
    fn open(&mut self, count: usize) -> Result<(), String> {
        if self.run.is_some() || !self.held.is_empty() || count == 0 || count > self.capacity {
            return Err("invalid OPEN count/state".to_owned());
        }
        if self.mixed && !count.is_multiple_of(2) {
            return Err("mixed OPEN requires an even total count".to_owned());
        }
        let per_class = if self.mixed { count / 2 } else { count };
        for vision in [false, true] {
            let wanted = if self.mixed {
                per_class
            } else if vision {
                0
            } else {
                count
            };
            for _ in 0..wanted {
                let vision_class = self.mixed && vision;
                let mut socket = self.connect(vision_class || (!self.mixed && self.tls.is_some()))?;
                if let Err(error) = exchange(&mut socket, PAYLOAD, &self.metrics) {
                    self.metrics.active.fetch_sub(1, Ordering::SeqCst);
                    return Err(error);
                }
                self.held.push(socket);
            }
        }
        Ok(())
    }
    fn collect(&mut self) -> Result<(), String> {
        if let Some(run) = self.run.take() {
            let result = run.join().map_err(|_| "generator owner panic".to_owned())?;
            self.held = result.sockets;
            if let Some(error) = result.failure {
                return Err(error);
            }
        }
        Ok(())
    }
    fn start_run(
        &mut self,
        milliseconds: usize,
        sequence: usize,
        frames: Option<usize>,
    ) -> Result<(), String> {
        if self.run.as_ref().is_some_and(JoinHandle::is_finished) {
            self.collect()?;
        }
        if self.run.is_some() || self.held.is_empty() || milliseconds == 0 || milliseconds > 660_000
        {
            return Err("invalid RUN duration/state".to_owned());
        }
        self.stop.store(false, Ordering::SeqCst);
        let sockets = std::mem::take(&mut self.held);
        let count = sockets.len();
        let stop = Arc::clone(&self.stop);
        let metrics = Arc::clone(&self.metrics);
        self.run = Some(
            thread::Builder::new()
                .name("rv-resource-generator-owner".into())
                .spawn(move || {
                    generator_run(sockets, milliseconds, sequence, frames, &stop, &metrics)
                })
                .map_err(|error| {
                    self.metrics.active.fetch_sub(count, Ordering::SeqCst);
                    err(error)
                })?,
        );
        Ok(())
    }
    fn drain(&mut self) -> Result<(), String> {
        self.stop.store(true, Ordering::SeqCst);
        let collect = self.collect();
        let mut failure = collect.err();
        let deadline = Instant::now() + IO;
        for mut socket in self.held.drain(..) {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                let _ = socket.shutdown(Shutdown::Both);
                self.metrics.active.fetch_sub(1, Ordering::SeqCst);
                self.metrics.failed.fetch_add(1, Ordering::SeqCst);
                failure.get_or_insert("generator aggregate drain deadline".to_owned());
                continue;
            }
            let _ = socket.set_read_timeout(Some(remaining));
            let _ = socket.set_write_timeout(Some(remaining));
            if let Err(error) = finish(socket, &self.metrics) {
                failure.get_or_insert(error);
            }
        }
        failure.map_or(Ok(()), Err)
    }
    fn churn(&self, download: bool) -> Result<Value, String> {
        let mut socket = self.connect(self.tls.is_some())?;
        let result = (|| {
            let peer_addr = socket.local_addr().map_err(err)?;
            let core_addr = socket.peer_addr().map_err(err)?;
            exchange(
                &mut socket,
                if download { DOWNLOAD_END } else { PAYLOAD },
                &self.metrics,
            )?;
            if download {
                let mut probe = [0; 1];
                if socket.read(&mut probe).map_err(err)? != 0 {
                    return Err("expected target download EOF".to_owned());
                }
                thread::sleep(Duration::from_millis(1200));
                socket.write_all(&vec![PAYLOAD; FRAME]).map_err(err)?;
                self.metrics
                    .written_bytes
                    .fetch_add(FRAME, Ordering::SeqCst);
                self.metrics.download_ends.fetch_add(1, Ordering::SeqCst);
            }
            Ok(
                json!({"peer_addr":peer_addr,"core_addr":core_addr,"echo_exact":true,"orderly_end":true,"download_end":download,"up_bytes":if download {2*FRAME} else {FRAME},"down_bytes":FRAME}),
            )
        })();
        let closed = finish(socket, &self.metrics);
        result.and_then(|evidence| closed.map(|()| evidence))
    }
    fn fault(&self) -> Result<Value, String> {
        let mut socket = self.connect(self.tls.is_some())?;
        let result = (|| {
            let peer_addr = socket.local_addr().map_err(err)?;
            let core_addr = socket.peer_addr().map_err(err)?;
            socket.write_all(&vec![PEER_ABORT; FRAME]).map_err(err)?;
            self.metrics
                .written_bytes
                .fetch_add(FRAME, Ordering::SeqCst);
            let mut probe = [0; 1];
            let outcome = match socket.read(&mut probe) {
                Ok(0) => json!({"kind":"Eof","raw_os_error":null}),
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::ConnectionReset
                            | std::io::ErrorKind::ConnectionAborted
                            | std::io::ErrorKind::UnexpectedEof
                    ) =>
                {
                    json!({"kind":format!("{:?}",error.kind()),"raw_os_error":error.raw_os_error()})
                }
                Err(error) => return Err(err(error)),
                _ => return Err("test peer abort returned application bytes".to_owned()),
            };
            Ok(
                json!({"fault_peer_addr":peer_addr,"fault_core_addr":core_addr,"abort_outcome":outcome,"abort_frame_bytes":FRAME}),
            )
        })();
        drop(socket);
        self.metrics.active.fetch_sub(1, Ordering::SeqCst);
        let mut evidence = result?;
        self.metrics.expected_faults.fetch_add(1, Ordering::SeqCst);
        evidence["recovery"] = self.churn(false)?;
        if evidence["fault_peer_addr"] == evidence["recovery"]["peer_addr"] {
            return Err("fault and recovery must have distinct connection identities".to_owned());
        }
        Ok(evidence)
    }
}
impl Drop for Generator {
    fn drop(&mut self) {
        let _ = self.drain();
    }
}
fn exchange(socket: &mut AppSocket, byte: u8, metrics: &Metrics) -> Result<(), String> {
    let mut frame = vec![byte; FRAME];
    socket.write_all(&frame).map_err(err)?;
    metrics.written_bytes.fetch_add(FRAME, Ordering::SeqCst);
    frame.fill(0);
    socket.read_exact(&mut frame).map_err(err)?;
    metrics.read_bytes.fetch_add(FRAME, Ordering::SeqCst);
    if !frame.iter().all(|value| *value == byte) {
        return Err("generator echo bytes differ".to_owned());
    }
    metrics.exchanges.fetch_add(1, Ordering::SeqCst);
    Ok(())
}
fn finish(mut socket: AppSocket, metrics: &Metrics) -> Result<(), String> {
    let result = (|| {
        socket.shutdown(Shutdown::Write).map_err(err)?;
        let mut probe = [0; 1];
        if socket.read(&mut probe).map_err(err)? != 0 {
            return Err("unexpected trailing echoed bytes".to_owned());
        }
        socket.raw_eof()?;
        Ok(())
    })();
    metrics.active.fetch_sub(1, Ordering::SeqCst);
    if result.is_ok() {
        metrics.completed.fetch_add(1, Ordering::SeqCst);
    } else {
        metrics.failed.fetch_add(1, Ordering::SeqCst);
    }
    result
}
fn generator_run(
    sockets: Vec<AppSocket>,
    milliseconds: usize,
    sequence: usize,
    frames: Option<usize>,
    stop: &Arc<AtomicBool>,
    metrics: &Arc<Metrics>,
) -> RunEnd {
    let started = Instant::now();
    let deadline = started + Duration::from_millis(milliseconds as u64);
    let mut workers = Vec::new();
    let mut failure = None;
    for mut socket in sockets {
        let worker_stop = Arc::clone(stop);
        let worker_metrics = Arc::clone(metrics);
        let worker = thread::Builder::new()
            .name("rv-resource-generator".into())
            .spawn(move || {
                let mut failed = None;
                let before=socket.wire_counts();
                let mut rounds=0;
                while !worker_stop.load(Ordering::SeqCst) {
                    if let Err(error) = exchange(&mut socket, PAYLOAD, &worker_metrics) {
                        worker_metrics.failed.fetch_add(1, Ordering::SeqCst);
                        worker_stop.store(true, Ordering::SeqCst);
                        failed = Some(error);
                        break;
                    }
                    rounds+=1;
                    if frames.is_some_and(|limit|rounds>=limit) || Instant::now() >= deadline {
                        break;
                    }
                    if frames.is_none(){thread::sleep(POLL);}
                }
                let receipt=json!({"sequence":sequence,"before":before,"after":socket.wire_counts(),"rounds":rounds});
                (socket, failed, receipt)
            });
        match worker {
            Ok(worker) => workers.push(worker),
            Err(error) => {
                metrics.active.fetch_sub(1, Ordering::SeqCst);
                metrics.failed.fetch_add(1, Ordering::SeqCst);
                stop.store(true, Ordering::SeqCst);
                failure.get_or_insert(err(error));
            }
        }
    }
    let mut sockets = Vec::new();
    for worker in workers {
        if let Ok((socket, failed, receipt)) = worker.join() {
            sockets.push(socket);
            let mut phases = metrics.phases.lock().unwrap();
            if phases.len() >= 4096 {
                failure.get_or_insert("phase receipt capacity exceeded".to_owned());
            } else {
                phases.push(receipt);
            }
            if let Some(error) = failed {
                failure.get_or_insert(error);
            }
        } else {
            metrics.active.fetch_sub(1, Ordering::SeqCst);
            stop.store(true, Ordering::SeqCst);
            failure.get_or_insert("generator worker panic".to_owned());
        }
        metrics.workers_joined.fetch_add(1, Ordering::SeqCst);
    }
    let data = json!({"snapshot":metrics.snapshot(),"elapsed_ms":started.elapsed().as_millis(),"requested_ms":milliseconds,"error":failure});
    let _ = event("generator", "RUN_COMPLETE", sequence, data);
    if let Some(error) = &failure {
        let _ = event("generator", "ERROR", sequence, json!({"detail":error}));
    }
    RunEnd { sockets, failure }
}
#[allow(clippy::too_many_lines, reason = "Registered bounded role command loop; splitting hurts auditability")]
fn generator_role(config: &Value, output: &Path) -> Result<(), String> {
    let profile = field(config, "profile")?;
    let mixed = is_mixed(profile);
    let mut generator = Generator {
        socks: address(config, "socks")?,
        target: address(config, "target")?,
        socks2: if mixed {
            Some(address(config, "socks2")?)
        } else {
            None
        },
        target2: if mixed {
            Some(address(config, "target2")?)
        } else {
            None
        },
        capacity: number(config, "concurrency")?,
        tls: if mixed || is_vision(profile) {
            Some(TlsConfigs::load(Path::new(field(config, "material")?), false)?.client)
        } else {
            None
        },
        mixed,
        held: Vec::new(),
        run: None,
        stop: Arc::new(AtomicBool::new(false)),
        metrics: Arc::new(Metrics::default()),
    };
    event(
        "generator",
        "READY",
        0,
        json!({"capacity":generator.capacity,"frame_bytes":FRAME,"profile":profile}),
    )?;
    commands(|command, sequence, value| {
        match command {
            "OPEN" => {
                let count = number(value, "count")?;
                generator.open(count)?;
                event(
                    "generator",
                    "READY_C",
                    sequence,
                    json!({"actual":generator.held.len(),"snapshot":generator.metrics.snapshot()}),
                )?;
            }
            "RUN" => {
                generator.start_run(number(value, "duration_ms")?, sequence, None)?;
                event(
                    "generator",
                    "RUNNING",
                    sequence,
                    json!({"snapshot":generator.metrics.snapshot()}),
                )?;
            }
            "BULK" => {
                let frames = number(value, "frames")?;
                if frames != 64 {
                    return Err("registered BULK requires exactly 64 frames".into());
                }
                if generator.mixed {
                    return Err("registered BULK does not cover mixed inbounds".into());
                }
                generator.start_run(600_000, sequence, Some(frames))?;
                event(
                    "generator",
                    "RUNNING",
                    sequence,
                    json!({"snapshot":generator.metrics.snapshot(),"frames":frames}),
                )?;
            }
            "SNAPSHOT" => event(
                "generator",
                "SNAPSHOT",
                sequence,
                json!({"snapshot":generator.metrics.snapshot(),"run_active":generator.run.as_ref().is_some_and(|run|!run.is_finished())}),
            )?,
            "CHURN" => {
                let evidence = generator.churn(value["direction"].as_str() == Some("download"))?;
                event(
                    "generator",
                    "CHURN_COMPLETE",
                    sequence,
                    json!({"snapshot":generator.metrics.snapshot(),"direction":value["direction"],"connection":evidence}),
                )?;
            }
            "FAULT" => {
                let mut evidence = generator.fault()?;
                evidence["snapshot"] = generator.metrics.snapshot();
                evidence["test_peer_abort"] = json!(true);
                evidence["recovery_exact"] = json!(true);
                event("generator", "FAULT_COMPLETE", sequence, evidence)?;
            }
            "DRAIN" => {
                generator.drain()?;
                event(
                    "generator",
                    "DRAINED",
                    sequence,
                    json!({"snapshot":generator.metrics.snapshot(),"all_workers_joined":true}),
                )?;
            }
            "EXIT" => {
                generator.drain()?;
                let wire_traces =
                    [generator.metrics.wire.traces(), generator.metrics.wire2.traces()].concat();
                let mut data = json!({"snapshot":generator.metrics.snapshot(),"all_workers_joined":true,"wire_traces":wire_traces,"phase_receipts":*generator.metrics.phases.lock().unwrap()});
                save(&output.join("final.json"), &data)?;
                data.as_object_mut().unwrap().remove("wire_traces");
                data.as_object_mut().unwrap().remove("phase_receipts");
                event("generator", "STOPPED", sequence, data)?;
                return Ok(true);
            }
            _ => return Err(format!("unsupported generator command {command}")),
        }
        Ok(false)
    })
}

pub(super) fn run() -> Result<(), String> {
    let path =
        PathBuf::from(std::env::var_os("WENEED_E2_ROLE_CONFIG").ok_or("role config path required")?);
    let mut bytes = Vec::new();
    fs::File::open(path)
        .map_err(err)?
        .take(2 * 1024 * 1024 + 1)
        .read_to_end(&mut bytes)
        .map_err(err)?;
    if bytes.len() > 2 * 1024 * 1024 {
        return Err("role config exceeds2MiB".to_owned());
    }
    let config: Value = serde_json::from_slice(&bytes).map_err(err)?;
    let role = field(&config, "role")?;
    let capacity = number(&config, "concurrency")?;
    if !(1..=256).contains(&capacity) {
        return Err("concurrency must be1..256".to_owned());
    }
    let output = PathBuf::from(field(&config, "output")?);
    fs::create_dir_all(&output).map_err(err)?;
    let result = match role {
        "client" | "clientv" | "server" => core_role(&config, role, &output),
        "target" | "observation" => target_role(&config, &output),
        "generator" => generator_role(&config, &output),
        _ => Err("unknown role".to_owned()),
    };
    if let Err(error) = &result {
        let _ = event(role, "ERROR", 0, json!({"detail":error}));
    }
    result
}
