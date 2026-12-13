// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Fixed Go pair coordinator. Reuses every original process/identity helper.
use super::*;

fn prepare_at(json: &str, native: bool) -> Result<runtime_api::PreparedCorePlan, String> {
    let platform = PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::none().with(PlatformNetworkPurpose::RealityTcp),
    );
    let builder = CoreInstanceBuilder::new(
        parse_native_config_json(json).map_err(display_error)?,
        NeverResolver,
        FirstAddress,
        platform,
        core_policy(),
    )
    .with_vless_client(client_security());
    let builder = if native {
        builder.with_socks_execution_mode(runtime_api::CoreSocksExecutionMode::NativeVlessRawExperimental)
    } else {
        builder
    };
    builder
    .prepare()
    .map_err(display_error)
}

fn validate_default_selection(
    report: &CoreRunReport,
    mode: &str,
    _peer: Peer,
) -> Result<String, String> {
    if mode != "packet-up" {
        validate_core_report(report)?;
    }
    if !report.is_clean()
        || report.socks_execution_mode()
            != runtime_api::CoreSocksExecutionMode::NativeVlessRawExperimental
        || report.dispatcher().established() != 1
        || report.platform().failures() != 0
        || report.platform().connects_completed() == 0
    {
        return Err(format!("Native default fallback Core failed: {report:?}"));
    }
    let raw = report
        .native_raw_socks()
        .ok_or_else(|| format!("Native default fallback report missing: {report:?}"))?;
    let counts = &raw.snapshot;
    if !raw.resource_cleanup_clean
        || raw.shutdown_bound_exceeded
        || counts.accepted != 1
        || counts.directions_closed != 1
        || counts.session_errors != 0
        || counts.cancelled != 0
        || counts.blocked != 0
        || counts.task_panics != 0
        || counts.active != 0
        || counts.raw_io != 0
        || counts.worker_threads != 0
    {
        return Err(format!(
            "Native default fallback session/endpoint owners failed: {report:?}"
        ));
    }
    Ok(
        r#"{"core_clean":true,"original_session_completed":true,"parent_workers_remaining":0,"packet_ack_capability":null,"packet_exact_ack_counter":"not_exposed_by_native_raw_socks_report"}"#
            .to_owned(),
    )
}

fn exchange_peer(
    socks: SocketAddr,
    target: SocketAddr,
    events: &Path,
    started: Instant,
    mode: &str,
) -> Result<SocketAddr, String> {
    let mut peer = None;
    exchange_mode_inner(
        socks,
        target,
        events,
        started,
        mode == "packet-up",
        Some(&mut peer),
    )?;
    peer.ok_or_else(|| "generator actual SOCKS peer missing".to_owned())
}

struct FallbackEvidence {
    repeat: usize,
    binary: PathBuf,
    actual_hash: String,
    label: &'static str,
    case: String,
    dir: PathBuf,
    native_dir: PathBuf,
    default_dir: PathBuf,
    started: Instant,
    events: PathBuf,
}

fn prepare_fallback_evidence(peer: Peer, mode: &str) -> Result<FallbackEvidence, String> {
    if !matches!(mode, "packet-up" | "stream-one" | "stream-up") {
        return Err("unregistered Go fallback mode".to_owned());
    }
    let repeat = std::env::var("WENEED_H2_GO_FALLBACK_REPEAT")
        .map_err(display_error)?
        .parse::<usize>()
        .map_err(display_error)?;
    if !(1..=3).contains(&repeat) {
        return Err("fallback repeat must be 1..3".to_owned());
    }
    let (binary, actual_hash) = registered_peer(peer)?;
    let (label, _) = peer.identity();
    let root = PathBuf::from(
        std::env::var_os("WENEED_H2_GO_FALLBACK_DIR")
            .ok_or_else(|| "WENEED_H2_GO_FALLBACK_DIR is required".to_owned())?,
    );
    fs::create_dir_all(&root).map_err(display_error)?;
    let case = format!(
        "fallback-{mode}-{label}-r{repeat}-{}-{}",
        std::process::id(),
        unix_millis()
    );
    let dir = root.join(&case);
    fs::create_dir(&dir).map_err(display_error)?;
    let native_dir = dir.join("native");
    let default_dir = dir.join("sync");
    fs::create_dir(&native_dir).map_err(display_error)?;
    fs::create_dir(&default_dir).map_err(display_error)?;
    let started = Instant::now();
    let events = dir.join("core-generator-events.tsv");
    fs::write(dir.join("peer-identity.txt"), format!("peer={label}\nsha256={actual_hash}\npath={}\nmode={mode}\nrepeat={repeat}\norder=explicit_tokio_then_default_tokio\n", binary.display())).map_err(display_error)?;
    Ok(FallbackEvidence {
        repeat, binary, actual_hash, label, case, dir, native_dir, default_dir, started, events,
    })
}

fn fallback_client_json(
    mode: &str,
    socks_address: SocketAddr,
    server_address: SocketAddr,
) -> Result<String, String> {
    let mut json = client_json(mode, socks_address, server_address);
    if mode == "packet-up" {
        let marker = r#""packetUp":{"maxEachPostBytes":4096}"#;
        if json.matches(marker).count() != 1 {
            return Err("one fallback packet config expected".to_owned());
        }
        json = json.replace(
            marker,
            r#""packetUp":{"maxEachPostBytes":4096},"xmux":{"maxRequests":1000000}"#,
        );
    }
    Ok(json)
}

fn start_fallback_go_peer(
    binary: &Path,
    mode: &str,
    dir: &Path,
    observation_address: SocketAddr,
) -> Result<(SocketAddr, PathBuf, ManagedXray, ManagedXray), String> {
    let reservation = weneed_protocols::test_ports::reserve_v4_tcp().map_err(display_error)?;
    let server_address = reservation.local_addr().map_err(display_error)?;
    let config_path = dir.join("server.json");
    fs::write(
        &config_path,
        server_json(mode, server_address, observation_address),
    )
    .map_err(display_error)?;
    let mut preflight = ManagedXray::spawn(
        binary,
        &config_path,
        dir.join("preflight.log"),
        dir.join("preflight-process.txt"),
        true,
    )?;
    if !preflight.wait_for_exit(PROCESS_EXIT_TIMEOUT)?.success() {
        return Err(format!("Go preflight failed: {}", dir.display()));
    }
    drop(reservation);
    let mut server = ManagedXray::spawn(
        binary,
        &config_path,
        dir.join("server.log"),
        dir.join("server-process.txt"),
        false,
    )?;
    wait_for_server_ready(server_address, &mut server)?;
    Ok((server_address, config_path, preflight, server))
}

struct NativeFallbackValidation<'a> {
    exchange: &'a Result<SocketAddr, String>,
    settled: &'a Result<(), String>,
    report: &'a Result<Arc<CoreRunReport>, String>,
    target: &'a Result<io::Result<()>, String>,
    control: &'a runtime_api::CoreControl,
    mode: &'a str,
    directory: &'a Path,
}

impl NativeFallbackValidation<'_> {
    fn validate(&self) -> Result<String, String> {
        self.exchange.as_ref().map_err(Clone::clone)?;
        self.settled.as_ref().map_err(Clone::clone)?;
        let report = self.report.as_ref().map_err(Clone::clone)?;
        self.target
            .as_ref()
            .map_err(Clone::clone)?
            .as_ref()
            .map_err(display_error)?;
        validate_native_core_report(
            report,
            self.control,
            self.mode,
            self.directory,
            Some(*self.exchange.as_ref().map_err(Clone::clone)?),
        )
    }
}

struct DefaultSelectionContext<'a> {
    server: &'a mut ManagedXray,
    socks_address: SocketAddr,
    target_address: SocketAddr,
    events: &'a Path,
    started: Instant,
    json: &'a str,
    default_dir: &'a Path,
    server_pid: u32,
    mode: &'a str,
    peer: Peer,
}

fn run_default_selection(context: DefaultSelectionContext<'_>) -> Result<String, String> {
    let DefaultSelectionContext {
        server, socks_address, target_address, events, started, json, default_dir, server_pid, mode, peer,
    } = context;
    if server.try_status()?.is_some() {
        return Err("same held Go server exited before default selection".to_owned());
    }
    assert_rebind(socks_address, "Native SOCKS")?;
    assert_rebind(target_address, "Native target")?;
    event(
        events,
        started,
        "native_all_owners_finished_before_default_rebind",
    )?;
    let socks_hold = TcpListener::bind(socks_address).map_err(display_error)?;
    let target_listener = TcpListener::bind(target_address).map_err(display_error)?;
    let target = TargetFixture::spawn_bound(
        target_listener,
        b"process-uplink",
        b"xhttp-ready",
        b"process-downlink",
        default_dir.join("target-events.tsv"),
        started,
    )?;
    let plan = prepare_at(json, false)?;
    drop(socks_hold);
    let default_core = plan.start().map_err(display_error)?;
    event(
        events,
        started,
        "default_same_config_same_port_started",
    )?;
    let exchange = exchange_peer(socks_address, target_address, events, started, mode);
    let settled = match &exchange {
        Ok(_) => wait_native_completion(&default_core.control(), Instant::now() + IO_TIMEOUT),
        Err(_) => Err("no default completion qualification after failed exchange".to_owned()),
    };
    let control = default_core.control();
    let report = default_core.shutdown().map_err(display_error);
    event(
        events,
        started,
        "default_original_core_shutdown_and_supervisor_join_returned",
    )?;
    let target_result = target.join();
    fs::write(default_dir.join("outcome.txt"), format!("exchange={exchange:?}\ncompletion={settled:?}\ncore={report:?}\ntarget={target_result:?}\nshared_go_server_pid={server_pid}\nshared_go_server_join=pending\n")).map_err(display_error)?;
    let actual_peer = exchange?;
    settled?;
    target_result?.map_err(display_error)?;
    let report = report?;
    validate_default_selection(report.as_ref(), mode, peer)?;
    validate_native_core_report(&report, &control, mode, default_dir, Some(actual_peer))
}

pub(crate) fn run(peer: Peer, mode: &str) -> Result<(), String> {
    let FallbackEvidence {
        repeat, binary, actual_hash, label, case, dir, native_dir, default_dir, started, events,
    } = prepare_fallback_evidence(peer, mode)?;
    let observation = ObservationTarget::spawn()?;
    let observation_address = observation.address;
    let (server_address, _config_path, _preflight, mut server) =
        start_fallback_go_peer(&binary, mode, &dir, observation_address)?;
    let server_pid = server.pid();
    let socks_hold = weneed_protocols::test_ports::reserve_v4_tcp().map_err(display_error)?;
    let socks_address = socks_hold.local_addr().map_err(display_error)?;
    let json = fallback_client_json(mode, socks_address, server_address)?;
    fs::write(dir.join("client-common.json"), &json).map_err(display_error)?;
    let config_hash = hex_encode(digest(&SHA256, json.as_bytes()).as_ref());
    let native_target = spawn_process_target(&native_dir, started)?;
    let target_address = native_target.address();
    let plan = prepare_at(&json, true)?;
    drop(socks_hold);
    let native = plan.start().map_err(display_error)?;
    let native_control = native.control();
    event(&events, started, "native_core_started")?;
    let native_exchange = exchange_peer(socks_address, target_address, &events, started, mode);
    let native_settled = if native_exchange.is_ok() {
        wait_native_completion(&native_control, Instant::now() + IO_TIMEOUT)
    } else {
        Err("no Native completion qualification after failed exchange".to_owned())
    };
    let native_report = native.shutdown().map_err(display_error);
    event(
        &events,
        started,
        "native_original_core_shutdown_and_supervisor_join_returned",
    )?;
    let native_target_result = native_target.join();
    let native_validation = NativeFallbackValidation {
        exchange: &native_exchange,
        settled: &native_settled,
        report: &native_report,
        target: &native_target_result,
        control: &native_control,
        mode,
        directory: &native_dir,
    }.validate();
    fs::write(native_dir.join("outcome.txt"), format!("exchange={native_exchange:?}\nsettled={native_settled:?}\ncore={native_report:?}\ntarget={native_target_result:?}\nvalidation={native_validation:?}\nshared_go_server_pid={server_pid}\nshared_go_server_join=pending\n")).map_err(display_error)?;
    let default_validation = if native_validation.is_ok() {
        run_default_selection(
            DefaultSelectionContext {
                server: &mut server, socks_address, target_address, events: &events, started,
                json: &json, default_dir: &default_dir, server_pid, mode, peer,
            },
        )
    } else {
        Err("Default selection skipped after Native qualification failure".to_owned())
    };
    // The original one held Go server is stopped/reaped only after both Core
    // owners return. Preserve its controlled-kill status, never label it natural.
    let server_result = server.terminate();
    event(&events, started, "pair_owned_go_stop_and_reap_returned")?;
    let observation_result = observation.shutdown();
    fs::write(dir.join("outcome.txt"), format!("native={native_validation:?}\nsync={default_validation:?}\nserver={server_result:?}\nobservation={observation_result:?}\nsame_config_sha256={config_hash}\n")).map_err(display_error)?;
    let native_fields = native_validation?;
    let default_fields = default_validation?;
    server_result?;
    validate_observation(observation_result?)?;
    assert_case_listeners_rebound(server_address, socks_address, target_address, observation_address)?;
    if registered_peer(peer)?.1 != actual_hash {
        return Err("fixed Go image changed during pair".to_owned());
    }
    fs::write(dir.join("result.json"), format!(r#"{{"schema":2,"status":"pass","scope":"fixed-go-native-to-default-rebind","mode":"{mode}","peer":"{label}","repeat":{repeat},"peer_sha256":"{actual_hash}","same_core_config_sha256":"{config_hash}","same_socks_port":true,"same_target_port":true,"shared_go_server_pid":{server_pid},"go_process_reaped":true,"go_exit_is_controlled_stop":true,"core_sessions":2,"uplink_bytes_each":14,"downlink_bytes_each":27,"all_listeners_rebound":true,"native":{native_fields},"sync":{default_fields},"recovery_fresh_fencing_qualified":false}}"#)).map_err(display_error)?;
    println!(
        "H2_GO_FALLBACK|case={case}|mode={mode}|peer={label}|repeat={repeat}|status=pass|evidence={}",
        dir.display()
    );
    Ok(())
}
