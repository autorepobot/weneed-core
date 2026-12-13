// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::common::{self, CAPACITY, Config, EventSink, UUID};
use weneed_reality_server_flight::CancellationToken;
use serde_json::{Value, json};
use std::io;
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};
use weneed_config_adapter::parse_native_config_json;
use weneed_routing_core::{DomainName, FirstAddress, ResolveError, ResolveQuery, Resolver};
use weneed_runtime::{PreparedCorePlan,SocksSessionPolicy,SocksHandshakePolicy,SocksListenerPolicy,CoreHostPolicy,PlatformNetworkPurpose,PlatformNetwork,AllowAllSocketPolicy,PlatformNetworkCoverage,CoreInstanceBuilder,RealityClientDeadlinePolicy,CoreVlessClientConfig,CoreControl,CoreNativeRawSocksSessionRecord,AsyncRawSocksSessionTermination,CoreInstance};

struct NoDns;
impl Resolver for NoDns {
    fn lookup(
        &self,
        _: &DomainName,
        _: ResolveQuery,
    ) -> Result<Vec<std::net::IpAddr>, ResolveError> {
        Err(ResolveError::failed(
            "raw qualification target must not use local DNS",
        ))
    }
}
fn client_config(config: &Config) -> Value {
    let mut settings = json!({"uuid": UUID});
    match config.body.as_str() {
        "vision" => {
            settings["flow"] = json!("vision");
        }
        "encryption" => {
            let encryption = config.encryption.as_deref().expect("validated");
            if encryption != "none" {
                settings["encryption"] = json!(encryption);
            }
        }
        _ => {}
    }
    let mut outbound = json!({
        "tag": "raw",
        "protocol": "vless",
        "server": {
            "address": config.peer.ip().to_string(),
            "port": config.peer.port()
        },
        "transport": { "type": "tcp" },
        "settings": settings
    });
    if config.security == "reality" {
        outbound["security"] = json!({
            "type": "reality",
            "settings": {
                "fingerprint": "chrome",
                "serverName": "www.microsoft.com",
                "publicKey": "7Xnyxrue9cBDZzQyNOFUhMVVRVTbOXgNUKamvGuC-jY",
                "shortId": "1020304050607080"
            }
        });
    }
    json!({
        "general": {
            "schema": { "major": 1, "minor": 0 },
            "lifecycle": { "shutdownDrainSecs": 0 }
        },
        "inbound": [{
            "tag": "local",
            "protocol": "socks",
            "listen": {
                "address": config.socks.ip().to_string(),
                "port": config.socks.port()
            },
            "settings": { "versions": ["5"], "udpRelay": false }
        }],
        "outbound": [outbound],
        "route": { "final": "raw" }
    })
}

fn prepare(config: &Config) -> io::Result<PreparedCorePlan> {
    let value = client_config(config);
    common::write_json(&config.output.join("client-effective-config.json"), &value)?;
    let plan = parse_native_config_json(&value.to_string()).map_err(io::Error::other)?;
    let poll = Duration::from_millis(20);
    let session = SocksSessionPolicy::new(
        SocksHandshakePolicy::new(Duration::from_secs(10), poll).map_err(io::Error::other)?,
        Duration::from_secs(30),
        poll,
    )
    .map_err(io::Error::other)?;
    let listener =
        SocksListenerPolicy::new(CAPACITY, CAPACITY, poll, Duration::from_secs(8), session)
            .map_err(io::Error::other)?;
    let policy = CoreHostPolicy::new(1, listener, poll, poll, Duration::from_secs(15))
        .and_then(|policy| {
            policy.with_session_record_capacity(CoreHostPolicy::MAX_SESSION_RECORD_CAPACITY)
        })
        .map_err(io::Error::other)?;
    let purpose = if config.security == "plain" {
        PlatformNetworkPurpose::VlessRawTcp
    } else {
        PlatformNetworkPurpose::RealityTcp
    };
    let platform = PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::none().with(purpose),
    );
    let mut builder = CoreInstanceBuilder::new(plan, NoDns, FirstAddress, platform, policy);
    if config.security == "reality" {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let roots = webpki_roots::TLS_SERVER_ROOTS
            .iter()
            .cloned()
            .collect::<rustls::RootCertStore>();
        let verifier = rustls::client::WebPkiServerVerifier::builder_with_provider(
            Arc::new(roots),
            Arc::clone(&provider),
        )
        .build()
        .map_err(io::Error::other)?;
        let reality = RealityClientDeadlinePolicy::new(
            Duration::from_secs(30),
            Duration::from_secs(10),
            Duration::from_secs(20),
            poll,
        )
        .map_err(io::Error::other)?;
        builder = builder.with_vless_client(CoreVlessClientConfig::new(
            reality,
            [26, 6, 27],
            provider,
            verifier,
        ));
    }
    builder.prepare().map_err(io::Error::other)
}
pub fn snapshot(control: &CoreControl) -> Value {
    let Some(s) = control.native_raw_socks_snapshot() else {
        return Value::Null;
    };
    let memory = control.native_raw_socks_memory_snapshot();
    json!({"listener_alive":s.listener_alive,"owner_alive":s.owner_alive,"worker_threads":s.worker_threads,"active_capacity":s.active_capacity,"handshake_capacity":s.handshake_capacity,"accepted":s.accepted,"active":s.active,"active_peak":s.active_peak,"handshakes":s.handshakes,"handshake_peak":s.handshake_peak,"reserved_active":s.reserved_active,"reserved_handshakes":s.reserved_handshakes,"active_permits_peak":s.active_permits_peak,"handshake_permits_peak":s.handshake_permits_peak,"sockets":s.sockets,"tasks_started":s.tasks_started,"tasks_finished":s.tasks_finished,"tasks_joined":s.tasks_joined,"frontend_tasks":s.frontend_tasks,"frontend_peak":s.frontend_task_peak,"session_future_bytes":s.session_future_bytes,"session_future_bytes_peak":s.session_future_bytes_peak,"registry_entries":s.registry_entries,"establishment_attempts":s.establishment_attempts,"establishment_peak":s.establishment_peak,"raw_io":s.raw_io,"raw_io_peak":s.raw_io_peak,"reality_handshakes":s.reality_handshakes,"reality_handshakes_peak":s.reality_handshakes_peak,"raw_reads_pending":s.raw_reads_pending,"raw_reads_pending_peak":s.raw_reads_pending_peak,"raw_writes_pending":s.raw_writes_pending,"raw_writes_pending_peak":s.raw_writes_pending_peak,"raw_shutdowns_pending":s.raw_shutdowns_pending,"raw_shutdowns_pending_peak":s.raw_shutdowns_pending_peak,"request_buffer_bytes":s.request_buffer_bytes,"request_buffer_bytes_peak":s.request_buffer_bytes_peak,"response_buffer_bytes":s.response_buffer_bytes,"response_buffer_bytes_peak":s.response_buffer_bytes_peak,"reports_completed":s.reports_completed,"records_dropped":s.records_dropped,"directions_closed":s.directions_closed,"cancelled":s.cancelled,"session_errors":s.session_errors,"close_errors":s.close_errors,"task_panics":s.task_panics,"tasks_aborted":s.tasks_aborted,"owner_panics":s.owner_panics,"auth_workers":s.auth.worker_alive,"auth_queue":s.auth.queued,"auth_active":s.auth.active,"memory":memory.map(|m|json!({"record_bytes":m.record_bytes,"queue_limit":m.queue_limit,"queue_len":m.queue_len,"queue_capacity":m.queue_capacity,"queue_capacity_bytes":m.queue_capacity_bytes,"queue_capacity_peak":m.queue_capacity_peak,"queue_len_peak":m.queue_len_peak,"queue_string_bytes":m.queue_string_capacity_bytes,"drained_records":m.drained_records,"drain_calls":m.drain_calls,"record_storage_transfers":m.record_storage_transfer_events}))})
}
fn instant(at: Option<Instant>, start: Instant) -> Option<u128> {
    at.map(|t| t.saturating_duration_since(start).as_micros())
}
fn record(r: &CoreNativeRawSocksSessionRecord) -> Value {
    let t = &r.report.timings;
    let io = &r.report.io;
    json!({"core_id":r.id,"socks_peer":r.peer_addr.to_string(),"termination":format!("{:?}",r.report.result),"directions_closed":r.report.result==Ok(AsyncRawSocksSessionTermination::DirectionsClosed),"cancelled":r.report.result==Ok(AsyncRawSocksSessionTermination::Cancelled),"wire_session_id":null,"acknowledgement":"NotApplicable","tcp_connected_us":instant(io.tcp_connected_at,r.admitted_at),"authenticated_us":instant(io.authenticated_at,r.admitted_at),"request_submitted_us":instant(io.request_submitted_at,r.admitted_at),"socks_success_us":t.connect_reply.map(|v|v.as_micros()),"response_validated_us":instant(io.response_validated_at,r.admitted_at),"first_upload_us":t.first_upload.map(|v|v.as_micros()),"first_download_us":t.first_download.map(|v|v.as_micros()),"upload_eof_us":r.report.upload_eof.map(|v|v.as_micros()),"downlink_eof_us":t.downlink_eof.map(|v|v.as_micros()),"write_shutdown_us":instant(io.write_shutdown_at,r.admitted_at),"transport_dropped_us":instant(io.transport_dropped_at,r.admitted_at),"session_finished_us":t.session_finished.as_micros(),"up_local_accepted":io.payload_write_accepted_bytes,"up_unknown_upper":io.payload_write_uncertain_bytes,"down_read":io.payload_read_bytes,"header_accepted":io.request_header_accepted_bytes,"header_unknown_upper":io.request_header_uncertain_bytes,"first_failure":io.first_failure.map(|f|json!({"phase":format!("{:?}",f.phase),"kind":format!("{:?}",f.kind),"os_error":f.raw_os_error,"at_us":instant(Some(f.observed_at),r.admitted_at)})),"alpn":io.negotiated_alpn_escaped})
}
fn drain(
    config: &Config,
    control: &CoreControl,
    sequence: usize,
    events: &EventSink,
    require_idle: bool,
) -> io::Result<()> {
    let s = control
        .native_raw_socks_snapshot()
        .ok_or_else(|| io::Error::other("no raw observer"))?;
    if require_idle && (s.active != 0 || s.tasks_joined != s.tasks_started) {
        return Err(io::Error::other("DRAIN requires original frontend joins"));
    }
    let rows = control.drain_native_raw_socks_sessions();
    let values = rows.iter().map(record).collect::<Vec<_>>();
    let count = rows.len();
    drop(rows);
    common::write_json(
        &config
            .output
            .join(format!("client-sessions-{sequence}.json")),
        &json!({"sequence":sequence,"rows":values}),
    )?;
    drop(values);
    events.emit(
        "DRAINED",
        json!({"sequence":sequence,"rows":count,"snapshot":snapshot(control)}),
    );
    Ok(())
}
fn stop(config: &Config, core: &mut Option<CoreInstance>, events: &EventSink) -> io::Result<()> {
    if let Some(owner) = core.take() {
        let control = owner.control();
        let report = owner.shutdown().map_err(io::Error::other)?;
        let remaining = control.drain_native_raw_socks_sessions();
        common::write_json(
            &config.output.join("client-terminal-sessions.json"),
            &json!({"rows":remaining.iter().map(record).collect::<Vec<_>>()}),
        )?;
        drop(remaining);
        let raw = report
            .native_raw_socks()
            .ok_or_else(|| io::Error::other("raw report absent"))?;
        let value = json!({"resource_cleanup_clean":raw.resource_cleanup_clean,"product_clean":raw.clean,"cleanup_failures":format!("{:?}",report.cleanup_failures()),"shutdown_us":report.shutdown_duration().as_micros(),"shutdown_bound_exceeded":report.shutdown_bound_exceeded(),"snapshot":snapshot(&control),"report":format!("{report:?}")});
        common::write_json(&config.output.join("client-final.json"), &value)?;
        events.emit("STOPPED", value);
        if !raw.resource_cleanup_clean || !report.cleanup_failures().is_empty() {
            return Err(io::Error::other("raw Core resource cleanup failed"));
        }
    }
    Ok(())
}
pub fn run(
    config: &Config,
    events: &EventSink,
    commands: &mpsc::Receiver<Value>,
    abort: &CancellationToken,
) -> io::Result<()> {
    let mut prepared = None;
    let mut core = None;
    let mut phase = "pre_core".to_owned();
    events.emit(
        "BASELINE_READY",
        json!({"product_started":false,"fixture_owner_threads":1}),
    );
    let result = (|| -> io::Result<()> {
        loop {
            if abort.is_cancelled() {
                break;
            }
            let command = match commands.recv_timeout(Duration::from_millis(100)) {
                Ok(value) => value,
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    if let Some(core) = &core {
                        let core: &CoreInstance = core;
                        events.emit(
                            "METRIC",
                            json!({"phase":phase,"snapshot":snapshot(&core.control())}),
                        );
                    }
                    continue;
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            };
            match common::text(&command, "command")? {
                "PREPARE" => {
                    if prepared.is_some() || core.is_some() {
                        return Err(io::Error::other("Core already prepared"));
                    }
                    prepared = Some(prepare(config)?);
                    events.emit("CORE_PREPARED", json!({"product_started":false}));
                }
                "START" => {
                    let plan = prepared
                        .take()
                        .ok_or_else(|| io::Error::other("Core not prepared"))?;
                    let owner = plan.start().map_err(io::Error::other)?;
                    events.emit("READY",json!({"socks":owner.listener_addrs()[0].to_string(),"snapshot":snapshot(&owner.control())}));
                    core = Some(owner);
                }
                "PHASE" => {
                    common::text(&command,"phase")?.clone_into(&mut phase);
                    events.emit("PHASE", json!({"phase":phase}));
                }
                "SNAPSHOT" => {
                    let owner = core
                        .as_ref()
                        .ok_or_else(|| io::Error::other("Core absent"))?;
                    events.emit("SNAPSHOT",json!({"sequence":common::integer(&command,"sequence")?,"snapshot":snapshot(&owner.control())}));
                }
                "DRAIN" | "TAKE" => drain(
                    config,
                    &core
                        .as_ref()
                        .ok_or_else(|| io::Error::other("Core absent"))?
                        .control(),
                    common::integer(&command, "sequence")?,
                    events,
                    common::text(&command, "command")? == "DRAIN",
                )?,
                "CANCEL" => {
                    let id = common::integer(&command, "id")?;
                    let requested = core
                        .as_ref()
                        .ok_or_else(|| io::Error::other("Core absent"))?
                        .control()
                        .cancel_native_raw_session(id);
                    events.emit("CANCEL_REQUESTED", json!({"id":id,"requested":requested}));
                }
                "STOP" => stop(config, &mut core, events)?,
                "EXIT" | "ABORT" => break,
                _ => return Err(io::Error::other("unknown client command")),
            }
        }
        Ok(())
    })();
    let cleanup = stop(config, &mut core, events);
    result.and(cleanup)
}
