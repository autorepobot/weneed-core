// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Check one native H2 exchange or two consecutive generations on identical ports.

use super::*;

fn prepare_client(json: &str) -> Result<runtime_api::PreparedCorePlan, String> {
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
    builder.prepare().map_err(display_error)
}

fn start_peer(
    binary: &Path,
    mode: &str,
    dir: &Path,
    observation_address: SocketAddr,
) -> Result<(SocketAddr, ManagedXray), String> {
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
    Ok((server_address, server))
}

struct ClientCase<'a> {
    mode: &'a str,
    json: &'a str,
    started: Instant,
    events: &'a Path,
    server_pid: u32,
}

impl ClientCase<'_> {
    fn run_generation(
        &self,
        directory: &Path,
        socks: TcpListener,
        target: TcpListener,
    ) -> Result<serde_json::Value, String> {
        fs::create_dir(directory).map_err(display_error)?;
        let socks_address = socks.local_addr().map_err(display_error)?;
        let target = TargetFixture::spawn_bound(
            target,
            b"process-uplink",
            b"xhttp-ready",
            b"process-downlink",
            directory.join("target-events.tsv"),
            self.started,
        )?;
        let prepared = prepare_client(self.json)?;
        drop(socks);
        let core = prepared.start().map_err(display_error)?;
        let control = core.control();
        event(self.events, self.started, "native_core_started")?;
        let result = exchange(
            socks_address,
            target.address(),
            self.events,
            self.started,
            self.mode == "packet-up",
        );
        let settled = result
            .as_ref()
            .map_err(Clone::clone)
            .and_then(|_| wait_native_completion(&control, Instant::now() + IO_TIMEOUT));
        let report = core.shutdown().map_err(display_error);
        let joined = target.join();
        event(
            self.events,
            self.started,
            "core_shutdown_and_target_join_returned",
        )?;
        fs::write(
            directory.join("outcome.txt"),
            format!("exchange={result:?}\ncompletion={settled:?}\ncore={report:?}\ntarget={joined:?}\nserver_pid={}\n", self.server_pid),
        ).map_err(display_error)?;
        let peer = result?;
        settled?;
        joined?.map_err(display_error)?;
        validate_native_core_report(report?.as_ref(), &control, self.mode, directory, peer)
    }
}

pub(crate) fn run(peer: Peer, mode: &str) -> Result<(), String> {
    run_case(peer, mode, None)
}

pub(crate) fn restart(peer: Peer, mode: &str) -> Result<(), String> {
    let repeat = std::env::var("WENEED_H2_GO_RESTART_REPEAT")
        .map_err(display_error)?
        .parse::<usize>()
        .map_err(display_error)?;
    if !(1..=3).contains(&repeat) {
        return Err("restart repeat must be 1..3".to_owned());
    }
    run_case(peer, mode, Some(repeat))
}

fn run_case(peer: Peer, mode: &str, repeat: Option<usize>) -> Result<(), String> {
    if !matches!(mode, "packet-up" | "stream-one" | "stream-up") {
        return Err("unsupported H2 test mode".to_owned());
    }
    let (binary, actual_hash) = registered_peer(peer)?;
    let (label, _) = peer.identity();
    let (env_name, prefix) = match repeat {
        Some(index) => ("WENEED_H2_GO_RESTART_DIR", format!("restart-{index}")),
        None => ("WENEED_H2_GO_NATIVE_DIR", "native".to_owned()),
    };
    let root =
        PathBuf::from(std::env::var_os(env_name).ok_or_else(|| format!("{env_name} is required"))?);
    fs::create_dir_all(&root).map_err(display_error)?;
    let case = format!(
        "{prefix}-{mode}-{label}-{}-{}",
        std::process::id(),
        unix_millis()
    );
    let dir = root.join(&case);
    fs::create_dir(&dir).map_err(display_error)?;
    let started = Instant::now();
    let events = dir.join("core-generator-events.tsv");
    fs::write(
        dir.join("peer-identity.txt"),
        format!(
            "peer={label}\nsha256={actual_hash}\npath={}\nmode={mode}\nrepeat={repeat:?}\n",
            binary.display()
        ),
    )
    .map_err(display_error)?;
    let observation = ObservationTarget::spawn()?;
    let observation_address = observation.address;
    let (server_address, mut server) = start_peer(&binary, mode, &dir, observation_address)?;
    let socks = weneed_protocols::test_ports::reserve_v4_tcp().map_err(display_error)?;
    let socks_address = socks.local_addr().map_err(display_error)?;
    let target = weneed_protocols::test_ports::reserve_v4_tcp().map_err(display_error)?;
    let target_address = target.local_addr().map_err(display_error)?;
    let mut json = client_json(mode, socks_address, server_address);
    if repeat.is_some() && mode == "packet-up" {
        let mut config: serde_json::Value = serde_json::from_str(&json).map_err(display_error)?;
        config["outbound"][0]["transport"]["settings"]["xmux"] =
            serde_json::json!({"maxRequests": 1_000_000});
        json = config.to_string();
    }
    fs::write(dir.join("client.json"), &json).map_err(display_error)?;
    let config_hash = hex_encode(digest(&SHA256, json.as_bytes()).as_ref());
    let client = ClientCase {
        mode,
        json: &json,
        events: &events,
        started,
        server_pid: server.pid(),
    };
    let generations = (|| -> Result<Vec<serde_json::Value>, String> {
        let initial = client.run_generation(&dir.join("initial"), socks, target)?;
        let mut records = vec![initial];
        if repeat.is_some() {
            if server.try_status()?.is_some() || server.pid() != client.server_pid {
                return Err("held Go peer changed before restart".to_owned());
            }
            assert_rebind(socks_address, "SOCKS")?;
            assert_rebind(target_address, "target")?;
            event(&events, started, "initial_owners_released_before_rebind")?;
            records.push(client.run_generation(
                &dir.join("restart"),
                TcpListener::bind(socks_address).map_err(display_error)?,
                TcpListener::bind(target_address).map_err(display_error)?,
            )?);
        }
        Ok(records)
    })();
    // Always reap the held Go peer and join the observation helper before
    // reporting an exchange error. The server exit is a controlled stop.
    let stopped = server.terminate();
    let observed = observation.shutdown();
    fs::write(dir.join("outcome.txt"), format!("generations={generations:?}\nserver={stopped:?}\nobservation={observed:?}\nconfig_sha256={config_hash}\n")).map_err(display_error)?;
    let sessions = generations?;
    stopped?;
    validate_observation(observed?)?;
    assert_case_listeners_rebound(
        server_address,
        socks_address,
        target_address,
        observation_address,
    )?;
    if registered_peer(peer)?.1 != actual_hash {
        return Err("fixed Go peer image changed during case".to_owned());
    }
    let receipt = serde_json::json!({
        "schema": 3, "status": "pass", "mode": mode, "peer": label, "repeat": repeat,
        "peer_sha256": actual_hash, "config_sha256": config_hash, "server_pid": client.server_pid,
        "socks_address": socks_address, "target_address": target_address,
        "go_process_reaped": true, "go_exit_is_controlled_stop": true,
        "all_listeners_rebound": true, "core_sessions": sessions.len(), "sessions": sessions,
    });
    fs::write(dir.join("result.json"), receipt.to_string()).map_err(display_error)?;
    println!(
        "H2_NATIVE_GO|case={case}|mode={mode}|peer={label}|status=pass|evidence={}",
        dir.display()
    );
    Ok(())
}
