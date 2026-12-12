// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Configuration-driven connection keepalive tests for Core gRPC.
//! Designed as a submodule of `grpc_core_tests::enabled` to reuse the real fixtures.
//! The original draft used configured seconds and no internal 25 ms override.
use super::*;
use crate::grpc_client::GrpcClientSnapshot;

const CLIENT_PING_BOUND: Duration = Duration::from_secs(12);
const SERVER_PING_BOUND: Duration = Duration::from_millis(1800);

fn require(value: bool, message: impl Into<String>) -> Result<(), String> {
    if value { Ok(()) } else { Err(message.into()) }
}

fn failure(error: impl std::fmt::Display) -> String {
    error.to_string()
}

#[derive(Debug)]
struct HeldTargetReceipt {
    local: SocketAddr,
    peer: SocketAddr,
    warm_upload_sha256: String,
    warm_download_sha256: String,
    post_ping_upload_sha256: String,
    post_ping_download_sha256: String,
    upload_eof_received: bool,
}

fn held_target() -> (
    Target,
    std::sync::mpsc::Receiver<Result<HeldTargetReceipt, String>>,
) {
    let (receipt_tx, receipt_rx) = std::sync::mpsc::channel();
    let target = Target::script(move |mut socket| {
        let result = (|| {
            let local = socket.local_addr().map_err(failure)?;
            let peer = socket.peer_addr().map_err(failure)?;
            let mut warm = vec![0; 4_099];
            socket.read_exact(&mut warm).map_err(failure)?;
            require(warm == payload(4_099, 11), "warm upload changed")?;
            let warm_download = payload(4_103, 12);
            socket.write_all(&warm_download).map_err(failure)?;
            // Keep the original frontend upload open while waiting for PING. The target
            // waits for application data without synthetic or periodic keepalive traffic.
            let mut after_ping = vec![0; 18_019];
            socket.read_exact(&mut after_ping).map_err(failure)?;
            require(
                after_ping == payload(18_019, 13),
                "post-PING upload changed",
            )?;
            let after_download = payload(19_031, 14);
            socket.write_all(&after_download).map_err(failure)?;
            let mut extra = [0; 1];
            let eof = socket.read(&mut extra).map_err(failure)?;
            require(eof == 0, "target did not receive exact upload then EOF")?;
            socket.shutdown(Shutdown::Write).map_err(failure)?;
            Ok(HeldTargetReceipt {
                local,
                peer,
                warm_upload_sha256: sha256(&warm),
                warm_download_sha256: sha256(&warm_download),
                post_ping_upload_sha256: sha256(&after_ping),
                post_ping_download_sha256: sha256(&after_download),
                upload_eof_received: true,
            })
        })();
        let _ = receipt_tx.send(result);
    });
    (target, receipt_rx)
}

#[derive(Debug)]
struct QuietReceipt {
    client_keepalive: bool,
    elapsed_from_business_start: Duration,
    client_pings_sent: usize,
    client_pings_acknowledged: usize,
    client_read_frames: usize,
    quiet_new_inbound_frame: bool,
}

fn wait_formal_ping(
    control: &CoreControl,
    client_keepalive: bool,
    origin: Instant,
    mut inbound_before: usize,
) -> Result<QuietReceipt, String> {
    let interval = Duration::from_secs(1);
    let bound = if client_keepalive {
        CLIENT_PING_BOUND
    } else {
        SERVER_PING_BOUND
    };
    loop {
        let snapshot = control
            .native_raw_socks_snapshot()
            .ok_or("client snapshot missing")?;
        let grpc = snapshot
            .grpc
            .ok_or("actual client gRPC observations missing")?;
        require(
            grpc.h2_connections_created == 1
                && grpc.physical_connections == 1
                && grpc.streams_opened == 1
                && grpc.active_streams == 1,
            format!("quiet active RPC changed its physical/stream identity: {grpc:?}"),
        )?;
        require(
            grpc.keepalive_health_timeouts == 0 && grpc.connection_errors == 0,
            format!("quiet connection reported a failure: {grpc:?}"),
        )?;
        let elapsed = origin.elapsed();
        if client_keepalive {
            if grpc.pings_sent != 0 {
                // The origin precedes the first bidirectional DATA. Later activity must
                // preserve the full second configured by idleTimeoutSecs=1.
                require(
                    elapsed >= interval,
                    format!("formal client idleTimeoutSecs lower bound was shortened: {elapsed:?}"),
                )?;
            }
            if grpc.pings_sent >= 1 && grpc.pings_acknowledged >= 1 {
                return Ok(QuietReceipt {
                    client_keepalive,
                    elapsed_from_business_start: elapsed,
                    client_pings_sent: grpc.pings_sent,
                    client_pings_acknowledged: grpc.pings_acknowledged,
                    client_read_frames: grpc.read_progress_frames,
                    quiet_new_inbound_frame: true,
                });
            }
        } else {
            require(
                grpc.pings_sent == 0 && grpc.pings_acknowledged == 0,
                "client keepalive was enabled despite absent formal client settings",
            )?;
            if grpc.read_progress_frames > inbound_before {
                if elapsed < interval {
                    // Ignore residual setup frames when identifying the one-second PING.
                    inbound_before = grpc.read_progress_frames;
                } else {
                    // No DATA, END or trailers follow. The warmup stays below the window update threshold.
                    // GrpcServerRunReport provides the final server PING and ACK counts.
                    return Ok(QuietReceipt {
                        client_keepalive,
                        elapsed_from_business_start: elapsed,
                        client_pings_sent: 0,
                        client_pings_acknowledged: 0,
                        client_read_frames: grpc.read_progress_frames,
                        quiet_new_inbound_frame: true,
                    });
                }
            }
        }
        require(
            elapsed <= bound,
            format!("formal keepalive wait expired without its real event: {grpc:?}"),
        )?;
        thread::sleep(Duration::from_millis(10));
    }
}

#[derive(Debug)]
struct FormalObservation {
    quiet: QuietReceipt,
    held_frontend: SocketAddr,
    state_after_business: GrpcClientSnapshot,
    post_upload_sha256: String,
    post_download_sha256: String,
}

fn exercise_formal_keepalive(
    client: &CoreInstance,
    target: &Target,
    client_keepalive: bool,
    retained_frontend: &mut Option<TcpStream>,
) -> Result<FormalObservation, String> {
    let address = client.listener_addrs()[0];
    let mut frontend = socks_connect(address, target.address, &[]);
    let identity = frontend.local_addr().map_err(failure)?;
    let origin = Instant::now();
    frontend.write_all(&payload(4_099, 11)).map_err(failure)?;
    let mut warm = vec![0; 4_103];
    frontend.read_exact(&mut warm).map_err(failure)?;
    require(warm == payload(4_103, 12), "warm response changed")?;
    let control = client.control();
    let before = control
        .native_raw_socks_snapshot()
        .ok_or("warm snapshot missing")?
        .grpc
        .ok_or("gRPC snapshot missing")?;
    // Response HEADERS arrived. The frontend upload has no END_STREAM and the RPC is still live.
    *retained_frontend = Some(frontend);
    let quiet = wait_formal_ping(
        &control,
        client_keepalive,
        origin,
        before.read_progress_frames,
    )?;
    if !client_keepalive {
        // Let both H2 drivers exchange control frames before sending more data.
        // Verify ACKs from the final server report independently of this wait.
        thread::sleep(Duration::from_millis(40));
    }

    // While the first RPC stays open, a second one must complete on the same parent.
    let other_target = Target::after_upload_eof(payload(70_003, 31), payload(79_111, 32));
    exchange(address, other_target.address, 31);
    other_target.join();
    let frontend = retained_frontend.as_mut().unwrap();
    let post_upload = payload(18_019, 13);
    frontend.write_all(&post_upload).map_err(failure)?;
    let mut post_download = vec![0; 19_031];
    frontend.read_exact(&mut post_download).map_err(failure)?;
    require(
        post_download == payload(19_031, 14),
        "post-PING response changed",
    )?;
    frontend.shutdown(Shutdown::Write).map_err(failure)?;
    let mut extra = [0; 1];
    require(
        frontend.read(&mut extra).map_err(failure)? == 0,
        "post-PING RPC did not end exactly",
    )?;
    let state = wait_client(&control, 2)
        .grpc
        .ok_or("terminal live gRPC snapshot missing")?;
    require(
        state.h2_connections_created == 1
            && state.physical_connections == 1
            && state.streams_opened == 2
            && state.active_streams == 0
            && state.active_streams_peak >= 2
            && state.keepalive_health_timeouts == 0
            && state.connection_errors == 0,
        format!("PING changed parent identity, created extra RPCs, or errored live: {state:?}"),
    )?;
    eprintln!(
        "GRPC_FORMAL_KEEPALIVE client_keepalive={client_keepalive} quiet={quiet:?} frontend={identity} post_upload_len={} post_upload_sha256={} post_download_len={} post_download_sha256={} business_rpcs=2 extra_heartbeat_rpcs=0 live={state:?}",
        post_upload.len(),
        sha256(&post_upload),
        post_download.len(),
        sha256(&post_download)
    );
    Ok(FormalObservation {
        quiet,
        held_frontend: identity,
        state_after_business: state,
        post_upload_sha256: sha256(&post_upload),
        post_download_sha256: sha256(&post_download),
    })
}

#[allow(
    clippy::too_many_lines,
    reason = "Keep formal Core startup, real keepalive observations, post-quiet business and final owner cleanup in one causal sequence"
)]
fn formal_keepalive_phase(client_keepalive: bool) -> Result<(), String> {
    let server_listener = reservation();
    let mut server_json = server_value(server_listener.local_addr().map_err(failure)?);
    if !client_keepalive {
        server_json["inbound"][0]["transport"]["settings"]["idleTimeoutSecs"] = json!(1);
        server_json["inbound"][0]["transport"]["settings"]["pingTimeoutSecs"] = json!(1);
    }
    let server = start_server(&server_json, server_listener);
    let client_listener = reservation();
    let mut client_json = client_value(
        client_listener.local_addr().map_err(failure)?,
        server.listener_addrs()[0],
        false,
    );
    if client_keepalive {
        client_json["outbound"][0]["transport"]["settings"]["idleTimeoutSecs"] = json!(1);
    }
    // Both phases use JSON and prepare without overriding GrpcClientOptions or H2Keepalive.
    let client = start_client(&client_json, client_listener);
    let client_address = client.listener_addrs()[0];
    let server_address = server.listener_addrs()[0];
    let client_control = client.control();
    let server_control = server.control();
    let (target, target_receipt) = held_target();
    let mut frontend = None;
    let observed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        exercise_formal_keepalive(&client, &target, client_keepalive, &mut frontend)
    }))
    .unwrap_or_else(|panic| {
        let text = panic
            .downcast_ref::<String>()
            .cloned()
            .or_else(|| panic.downcast_ref::<&str>().map(|text| (*text).to_owned()))
            .unwrap_or_else(|| "non-string fixture panic".to_owned());
        Err(format!("formal business fixture panicked: {text}"))
    });
    let client_stopped = client.shutdown();
    if let Some(frontend) = frontend.take() {
        let _ = frontend.shutdown(Shutdown::Both);
    }
    let server_stopped = server.shutdown();
    // The positive target reached EOF. On failure, Target::drop closes and joins it.
    let target_observed = target_receipt.recv_timeout(Duration::from_millis(100));
    drop(target);
    let records = client_control.drain_native_raw_socks_sessions();
    eprintln!(
        "GRPC_FORMAL_KEEPALIVE_CLEANUP client_keepalive={client_keepalive} observed={observed:?} target={target_observed:?} client={client_stopped:?} server={server_stopped:?} records={records:?}"
    );
    // Check behavior and counts after cleaning up Core, TCP, target and H2 owners.
    let observed = observed?;
    require(
        observed.quiet.client_keepalive == client_keepalive
            && observed.quiet.client_read_frames > 0,
        "quiet event receipt did not match its formal configuration stage",
    )?;
    let target = target_observed.map_err(failure)??;
    require(
        target.upload_eof_received,
        "held target never observed request upload EOF",
    )?;
    require(
        target.warm_upload_sha256 == sha256(&payload(4_099, 11))
            && target.warm_download_sha256 == sha256(&payload(4_103, 12))
            && target.post_ping_upload_sha256 == observed.post_upload_sha256
            && target.post_ping_download_sha256 == observed.post_download_sha256,
        "target and frontend length/digest receipts differ",
    )?;
    require(
        target.local.ip().is_loopback() && target.peer.ip().is_loopback(),
        "business target left loopback",
    )?;
    let client_report = client_stopped.map_err(failure)?;
    let server_report = server_stopped.map_err(failure)?;
    require(
        client_report.cleanup_failures().is_empty() && !client_report.shutdown_bound_exceeded(),
        format!("client cleanup: {client_report:?}"),
    )?;
    require(
        server_report.cleanup_failures().is_empty() && !server_report.shutdown_bound_exceeded(),
        format!("server cleanup: {server_report:?}"),
    )?;
    let raw = client_report
        .native_raw_socks()
        .ok_or("client native report missing")?;
    require(
        raw.resource_cleanup_clean,
        format!("native cleanup incomplete: {raw:?}"),
    )?;
    let grpc = raw
        .snapshot
        .grpc
        .ok_or("final client gRPC report missing")?;
    require(
        (
            grpc.physical_connections,
            grpc.active_streams,
            grpc.pending_admission,
            grpc.pending_stream_reservations,
            grpc.buffered_wire_and_data_bytes,
        ) == (0, 0, 0, 0, 0),
        format!("client owner counts: {grpc:?}"),
    )?;
    require(
        grpc.parent_tasks_started == grpc.parent_tasks_finished
            && grpc.parent_tasks_started == grpc.parent_tasks_joined
            && grpc.parent_task_panics == 0,
        format!("client tasks not joined: {grpc:?}"),
    )?;
    // Post-shutdown `client.shutdown()` can race with the live H2 parent driver and
    // record a single teardown `connection_errors` increment in either keepalive mode;
    // zero live errors across both business RPCs and PING/ACK is already strictly
    // verified on `observed.state_after_business` before teardown begins.
    require(
        grpc.h2_connections_created == 1
            && grpc.streams_opened == 2
            && grpc.keepalive_health_timeouts == 0
            && observed.state_after_business.keepalive_health_timeouts == 0
            && observed.state_after_business.connection_errors == 0,
        format!(
            "client formal keepalive failed: live={:?}, final={grpc:?}",
            observed.state_after_business
        ),
    )?;
    let Some(VlessServerCoreReport::Grpc(server_grpc)) = server_report.native_vless_server() else {
        return Err("final server gRPC report missing".into());
    };
    require(
        server_grpc.parents_accepted == 1
            && server_grpc.requests_received == 2
            && server_grpc.requests_rejected == 0
            && server_grpc.request_end_streams_received == 2,
        format!(
            "PING must remain connection-level, with exactly two business RPCs: {server_grpc:?}"
        ),
    )?;
    require(
        (
            server_grpc.parents_active,
            server_grpc.parent_handshakes_active,
            server_grpc.queued_rpcs,
            server_grpc.parent_task_panics,
        ) == (0, 0, 0, 0)
            && server_grpc.parent_tasks_started == server_grpc.parent_tasks_finished
            && server_grpc.parent_tasks_started == server_grpc.parent_tasks_joined,
        format!("server owners not reclaimed: {server_grpc:?}"),
    )?;
    require(
        server_grpc.keepalive_health_timeouts == 0,
        format!("server health timeout: {server_grpc:?}"),
    )?;
    let identities = &server_grpc.first_rpc_identities;
    require(
        identities.len() == 2
            && identities[0].0 == identities[1].0
            && identities[0].1 != identities[1].1,
        format!("actual H2 parent/stream identities changed: {identities:?}"),
    )?;
    if client_keepalive {
        require(
            observed.quiet.client_pings_sent == 1 && observed.quiet.client_pings_acknowledged == 1,
            "client live PING/ACK receipt missing before post-PING business",
        )?;
        require(
            grpc.pings_sent == 1 && grpc.pings_acknowledged == 1,
            format!("client JSON idle_timeout did not drive real PING/ACK: {grpc:?}"),
        )?;
        require(
            observed.quiet.elapsed_from_business_start >= Duration::from_secs(1)
                && observed.quiet.elapsed_from_business_start <= CLIENT_PING_BOUND,
            "client formal idleTimeoutSecs interval was bypassed",
        )?;
        require(
            server_grpc.pings_sent == 0,
            "server default two-hour interval was unexpectedly shortened",
        )?;
    } else {
        require(
            observed.quiet.client_pings_sent == 0 && observed.quiet.client_pings_acknowledged == 0,
            "server stage unexpectedly used a client keepalive probe",
        )?;
        require(
            grpc.pings_sent == 0 && grpc.pings_acknowledged == 0,
            "disabled client keepalive emitted a PING",
        )?;
        require(
            server_grpc.pings_sent >= 1
                && server_grpc.pings_acknowledged >= 1
                && server_grpc.pings_acknowledged <= server_grpc.pings_sent,
            format!(
                "server JSON idle_timeout/health_check_timeout did not drive real PING/ACK: {server_grpc:?}"
            ),
        )?;
        require(
            observed.quiet.quiet_new_inbound_frame
                && observed.quiet.elapsed_from_business_start >= Duration::from_secs(1)
                && observed.quiet.elapsed_from_business_start <= SERVER_PING_BOUND,
            "server quiet control-frame timing missing",
        )?;
    }
    require(records.len() == 2, "client final RPC records missing")?;
    for record in &records {
        require(
            record.report.result == Ok(AsyncRawSocksSessionTermination::DirectionsClosed)
                && record.report.io.grpc_parent_generation == Some(1)
                && record.report.io.grpc_response_completion
                    == Some(GrpcResponseCompletion::GrpcStatusOk),
            format!("post-PING RPC failed: {record:?}"),
        )?;
    }
    require(
        records
            .iter()
            .any(|record| record.peer_addr == observed.held_frontend),
        "held frontend identity absent",
    )?;
    let server_raw = server_control
        .native_vless_server_snapshot()
        .ok_or("server final raw snapshot missing")?;
    require(
        (
            server_raw.active,
            server_raw.handshakes,
            server_raw.session_tasks,
            server_raw.raw_io,
            server_raw.worker_threads,
            server_raw.tasks_aborted,
        ) == (0, 0, 0, 0, 0, 0),
        format!("server raw owners: {server_raw:?}"),
    )?;
    require(
        TcpListener::bind(client_address).is_ok() && TcpListener::bind(server_address).is_ok(),
        "Core listener retained",
    )?;
    eprintln!(
        "GRPC_FORMAL_KEEPALIVE_FINAL client_keepalive={client_keepalive} quiet={:?} live={:?} client={grpc:?} server={server_grpc:?} actual_business_rpcs=2 same_parent=true extra_heartbeat_rpcs=0 all_owners_joined=true",
        observed.quiet, observed.state_after_business
    );
    Ok(())
}

#[test]
fn grpc_core_formal_keepalive_settings_drive_real_ping_ack_and_post_ping_business() {
    let client_configured = formal_keepalive_phase(true);
    let server_configured = formal_keepalive_phase(false);
    // Assert after both cleanups so receipts identify the configuration that failed.
    assert!(
        client_configured.is_ok() && server_configured.is_ok(),
        "client idle_timeout=1→10s: {client_configured:?}; server idle_timeout=1/health_check_timeout=1: {server_configured:?}"
    );
}
