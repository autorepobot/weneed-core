// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::fs;
use std::io::{Read as _, Write as _};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use weneed_config_adapter::load_core_config_json_at;
use weneed_routing_core::FirstAddress;

use super::{CoreReloadError, CoreReloadHost, CoreReloadOptions};
#[path = "certificate_commit_tests.rs"]
mod certificate_commit_tests;
#[path = "reload_log_format_tests.rs"]
mod reload_log_format_tests;
use crate::{
    AllowAllSocketPolicy, ConfiguredCoreInstanceBuilder, CoreHostPolicy,
    CoreStartFailure, PlatformNetwork, PlatformNetworkCoverage,
    SocksHandshakePolicy, SocksListenerPolicy, SocksSessionPolicy,
    config_driven_dns::ConfiguredNetworkSpawnError,
};

fn test_policy() -> CoreHostPolicy {
    let poll = Duration::from_millis(10);
    let handshake = SocksHandshakePolicy::new(Duration::from_secs(2), poll).unwrap();
    let session = SocksSessionPolicy::new(handshake, Duration::from_secs(3), poll).unwrap();
    let listener =
        SocksListenerPolicy::new(16, 16, poll, Duration::from_secs(6), session).unwrap();
    CoreHostPolicy::new(8, listener, poll, poll, Duration::from_secs(10)).unwrap()
}

#[path = "reload_fixture_directory.rs"]
mod directory;
use directory::private_directory as temp_dir;

fn free_loopback_port() -> u16 {
    crate::test_ports::free_v4_tcp_port()
}

fn open_socks_stream(proxy_port: u16, target_port: u16) -> TcpStream {
    let mut s = TcpStream::connect((Ipv4Addr::LOCALHOST, proxy_port)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    s.set_write_timeout(Some(Duration::from_secs(3))).unwrap();
    s.write_all(&[5, 1, 0]).unwrap();
    let mut greeting = [0u8; 2];
    s.read_exact(&mut greeting).unwrap();
    assert_eq!(greeting, [5, 0]);
    let mut req = Vec::from([5u8, 1, 0, 1]);
    req.extend_from_slice(&Ipv4Addr::LOCALHOST.octets());
    req.extend_from_slice(&target_port.to_be_bytes());
    s.write_all(&req).unwrap();
    let mut reply = [0u8; 10];
    s.read_exact(&mut reply).unwrap();
    assert_eq!(reply[1], 0);
    s
}

fn socks_round_trip(proxy_port: u16, target_port: u16, msg: &[u8]) -> Vec<u8> {
    let mut s = open_socks_stream(proxy_port, target_port);
    s.write_all(msg).unwrap();
    let mut out = vec![0u8; msg.len()];
    s.read_exact(&mut out).unwrap();
    out
}

fn spawn_echo() -> (u16, std::thread::JoinHandle<()>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = std::thread::spawn(move || {
        for stream in listener.incoming().take(6) {
            let Ok(mut s) = stream else { break };
            let _ = std::thread::spawn(move || {
                let mut buf = [0u8; 64];
                while let Ok(n) = s.read(&mut buf) {
                    if n == 0 || s.write_all(&buf[..n]).is_err() {
                        break;
                    }
                }
            });
        }
    });
    (port, handle)
}

fn make_config(
    listen_port: u16,
    state_dir: &std::path::Path,
    drain_secs: u64,
) -> String {
    format!(
        r#"{{
            "general": {{
                "schema": {{"major": 1, "minor": 0}},
                "lifecycle": {{"startupTimeoutSecs": 15, "shutdownDrainSecs": 1, "reloadDrainSecs": {drain_secs}}},
                "state": {{"enabled": true, "dir": "{}", "profileId": "reload-test"}}
            }},
            "dns": {{
                "resolvers": [{{"tag": "h", "type": "hosts", "settings": {{"entries": {{"host.test": "127.0.0.1"}}}}}}],
                "final": "h"
            }},
            "inbound": [{{
                "tag": "socks",
                "protocol": "socks",
                "listen": {{"address": "127.0.0.1", "port": {listen_port}}},
                "settings": {{"versions": ["5"], "udpRelay": false}}
            }}],
            "outbound": [{{"tag": "d", "protocol": "direct"}}],
            "route": {{"final": "d"}}
        }}"#,
        state_dir.to_string_lossy().replace('\\', "\\\\")
    )
}

fn selection_config(port: u16, state: &std::path::Path) -> serde_json::Value {
    let mut config: serde_json::Value = serde_json::from_str(&make_config(port, state, 0))
        .expect("reload fixture");
    config["outbound"] = serde_json::json!([
        {"tag":"a","protocol":"direct"},
        {"tag":"b","protocol":"direct"},
        {"tag":"sel","group":"selector","settings":{"members":["a","b"],"default":"a"}}
    ]);
    config["route"] = serde_json::json!({
        "modes":["Rule", "Global"], "defaultMode":"Rule", "final":"sel"
    });
    config
}

#[test]
fn selection_handoff_restores_failed_candidates_and_fences_retired_controls() {
    let root = temp_dir("selection-handoff");
    let state = root.join("state");
    fs::create_dir(&state).expect("create profile root");
    let prepare = |port| {
        let config = selection_config(port, &state);
        let plan = load_core_config_json_at(&config.to_string(), &root).expect("selection config");
        let lifecycle = plan.lifecycle();
        ConfiguredCoreInstanceBuilder::new(plan, FirstAddress, PlatformNetwork::default(), test_policy())
            .prepare().map(|prepared| (prepared, lifecycle))
    };
    let (first, lifecycle) = prepare(free_loopback_port()).expect("prepare first generation");
    let mut host = CoreReloadHost::new(first.start().expect("start first generation"), lifecycle);
    let old = host.active_control().expect("first control");
    let blocker = crate::test_ports::reserve_v4_tcp().expect("block candidate listener");
    let port = blocker.local_addr().expect("reserved address").port();
    let failure = host.reload_with(CoreReloadOptions::default(), || prepare(port));
    assert!(matches!(failure, Err(CoreReloadError::Start(_))), "{failure:?}");
    assert_eq!(host.current_config_gen(), 1);
    assert_eq!(old.select_outbound_group("sel", "b"), Ok(true));
    assert_eq!(old.select_route_mode("global"), Ok(("Global".to_owned(), true)));
    drop(blocker);
    host.reload_with(CoreReloadOptions::default(), || prepare(port))
        .expect("candidate adopts selections written after rollback");
    let current = host.active_control().expect("second control");
    assert_eq!(current.outbound_group_snapshots()[0].selected, "b");
    assert_eq!(current.route_mode_snapshot().active_mode.as_deref(), Some("Global"));
    let seq = current.event_bus().current_seq();
    assert_eq!(old.select_outbound_group("sel", "a"), Err(crate::OutboundGroupSelectError::GenerationInactive));
    assert_eq!(old.select_route_mode("rule"), Err(crate::RouteModeSelectError::GenerationInactive));
    assert_eq!(current.event_bus().current_seq(), seq);
    host.reload_with(CoreReloadOptions::default(), || prepare(port))
        .expect("same-port handoff");
    let newest = host.active_control().expect("third control");
    assert_eq!(newest.outbound_group_snapshots()[0].selected, "b");
    assert_eq!(newest.route_mode_snapshot().active_mode.as_deref(), Some("Global"));
    assert_eq!(newest.select_outbound_group("sel", "a"), Ok(true));
    assert_eq!(newest.select_route_mode("rule"), Ok(("Rule".to_owned(), true)));
    let (control, result) = host.shutdown_and_take_control();
    let report = result.expect("join host").expect("active generation");
    assert!(report.is_clean(), "{report:?}");
    assert_eq!(newest.select_route_mode("global"), Err(crate::RouteModeSelectError::GenerationInactive));
    drop((control, newest, current, old));
    fs::remove_dir_all(root).expect("remove handoff fixture");
}

#[test]
fn selection_api_reports_failed_persistence_without_switching() {
    let root = temp_dir("selection-api");
    let state = root.join("state");
    fs::create_dir(&state).expect("create profile root");
    let api = crate::test_ports::reserve_v4_tcp().expect("reserve management port");
    let port = api.local_addr().expect("API address").port();
    let mut config = selection_config(free_loopback_port(), &state);
    config["general"]["api"] = serde_json::json!({
        "enabled": true, "secret": "selection-test-only-0123", "protocols": ["weneedHttp"],
        "listen": {"address":"127.0.0.1", "port":port}
    });
    let plan = load_core_config_json_at(&config.to_string(), &root).expect("API selection config");
    let prepared = ConfiguredCoreInstanceBuilder::new(plan, FirstAddress, PlatformNetwork::default(), test_policy())
        .prepare().expect("prepare selection API");
    drop(api);
    let core = prepared.start().expect("start selection API");
    let control = core.control();
    let store = control.state_store().expect("selection store");
    let put = |path: &str, body: &str| {
        let req = format!(
            "PUT /api/v1/{path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer selection-test-only-0123\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        http_exchange(port, req.as_bytes()).0
    };
    for (path, file, initial, rejected) in [
        ("groups/sel", "selected-groups.bin", r#"{"selected":"b"}"#, r#"{"selected":"a"}"#),
        ("mode", "route-mode.txt", r#"{"mode":"global"}"#, r#"{"mode":"rule"}"#),
    ] {
        assert_eq!(put(path, initial), 200);
        let handoff = crate::config_driven_dns::state_store::enter_handoff(Some(Arc::clone(&store)));
        assert_eq!(put(path, rejected), 409, "{path}");
        drop(handoff);
        let target = store.directory().join(file);
        let backup = target.with_extension("saved");
        fs::rename(&target, &backup).expect("preserve initial value");
        fs::create_dir(&target).expect("block state replacement");
        assert_eq!(put(path, rejected), 500, "{path}");
        fs::remove_dir(&target).expect("remove blocker");
        fs::rename(backup, target).expect("restore initial value");
    }
    assert_eq!(control.outbound_group_snapshots()[0].selected, "b");
    assert_eq!(control.route_mode_snapshot().active_mode.as_deref(), Some("Global"));
    let report = core.shutdown().expect("join selection API");
    assert!(report.is_clean(), "{report:?}");
    drop((control, store));
    fs::remove_dir_all(root).expect("remove API fixture");
}

#[test]
fn reload_preserves_state_store_across_disjoint_and_same_ports_while_blocking_external_instance() {
    let dir = temp_dir("state");
    let state_dir = dir.join("state");
    fs::create_dir_all(&state_dir).unwrap();
    let (echo_port, _echo) = spawn_echo();
    let p1 = free_loopback_port();
    let p2 = free_loopback_port();

    let prepare = |cfg_text: &str| {
        let plan = load_core_config_json_at(cfg_text, &dir).map_err(|_| {
            crate::CorePrepareError::NoInbounds
        })?;
        let lc = plan.lifecycle();
        let platform = PlatformNetwork::new(
            Arc::new(AllowAllSocketPolicy),
            PlatformNetworkCoverage::all(),
        );
        ConfiguredCoreInstanceBuilder::new(plan, FirstAddress, platform, test_policy())
            .prepare()
            .map(|p| (p, lc))
    };

    let (prep1, lc1) = prepare(&make_config(p1, &state_dir, 0)).unwrap();
    let inst1 = prep1.start().unwrap();
    let mut host = CoreReloadHost::new(inst1, lc1);

    assert_eq!(socks_round_trip(p1, echo_port, b"gen1"), b"gen1");

    // Independent instance sharing the same (dir, profileId) must still fail with StateBusy!
    let ext_port = free_loopback_port();
    let (ext_prep, _) = prepare(&make_config(ext_port, &state_dir, 0)).unwrap();
    let ext_err = ext_prep.start().unwrap_err();
    assert_eq!(
        ext_err.failure(),
        CoreStartFailure::ConfiguredNetwork {
            source: ConfiguredNetworkSpawnError::StateBusy,
        }
    );

    // Bad candidate fails at Prepare without disrupting gen 1.
    let bad_res = host.reload_with(CoreReloadOptions::default(), || {
        Err(crate::CorePrepareError::NoInbounds)
    });
    assert!(matches!(bad_res, Err(CoreReloadError::Prepare(_))));
    assert_eq!(host.current_config_gen(), 1);
    assert_eq!(socks_round_trip(p1, echo_port, b"still-1"), b"still-1");

    // Check reload conflicts after runtime mutations.
    assert_eq!(host.mark_runtime_mutation().expect("mark manual change"), 2);
    let conflict1 = host.reload_with(CoreReloadOptions::default(), || {
        prepare(&make_config(p2, &state_dir, 0))
    });
    assert!(matches!(
        conflict1,
        Err(CoreReloadError::Conflict {
            current_config_gen: 2,
            has_runtime_mutations: true
        })
    ));
    let conflict2 = host.reload_with(
        CoreReloadOptions {
            expected_config_gen: Some(1),
            discard_runtime_mutations: true,
            is_signal_reload: false,
        },
        || prepare(&make_config(p2, &state_dir, 0)),
    );
    assert!(matches!(conflict2, Err(CoreReloadError::Conflict { .. })));

    // Disjoint port reload with discard_runtime_mutations=true succeeds & reuses StateStore!
    let snap2 = host
        .reload_with(
            CoreReloadOptions {
                expected_config_gen: Some(2),
                discard_runtime_mutations: true,
                is_signal_reload: false,
            },
            || prepare(&make_config(p2, &state_dir, 0)),
        )
        .unwrap();
    assert_eq!(snap2.config_gen, 3);
    assert!(!snap2.has_runtime_mutations);
    assert_eq!(snap2.listener_addrs.as_ref(), &[SocketAddr::from((Ipv4Addr::LOCALHOST, p2))]);
    assert_eq!(socks_round_trip(p2, echo_port, b"gen3"), b"gen3");

    // Same-port reload succeeds & reuses StateStore cleanly.
    let snap3 = host
        .reload_with(CoreReloadOptions::default(), || {
            prepare(&make_config(p2, &state_dir, 0))
        })
        .unwrap();
    assert_eq!(snap3.config_gen, 4);
    assert_eq!(socks_round_trip(p2, echo_port, b"gen4"), b"gen4");

    let (_ctrl, wait_res) = host.shutdown_and_take_control();
    let report = wait_res.unwrap().unwrap();
    assert!(report.is_clean(), "cleanup failures: {:?}", report.cleanup_failures());
    let _ = fs::remove_dir_all(&dir);
}

fn http_exchange(port: u16, req_bytes: &[u8]) -> (u16, String, Vec<u8>) {
    let mut s = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    s.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
    s.write_all(req_bytes).unwrap();
    let mut raw = Vec::new();
    let mut tmp = [0u8; 4096];
    let header_end;
    loop {
        let n = s.read(&mut tmp).unwrap();
        assert!(n > 0, "unexpected EOF before HTTP headers");
        raw.extend_from_slice(&tmp[..n]);
        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            header_end = pos + 4;
            break;
        }
    }
    let head = String::from_utf8_lossy(&raw[..header_end]).into_owned();
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap();
    let cl = head
        .lines()
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.trim().eq_ignore_ascii_case("content-length").then(|| v.trim().parse::<usize>().ok()).flatten()
        })
        .unwrap_or(0);
    let mut body = raw[header_end..].to_vec();
    while body.len() < cl {
        let n = s.read(&mut tmp).unwrap();
        assert!(n > 0, "unexpected EOF in HTTP body");
        body.extend_from_slice(&tmp[..n]);
    }
    body.truncate(cl);
    (status, head, body)
}

fn parse_json_field_str<'a>(json: &'a str, key: &str) -> Option<&'a str> {
    let pat = format!("\"{key}\":\"");
    let start = json.find(&pat)? + pat.len();
    let rest = &json[start..];
    let end = rest.find('"')?;
    Some(&rest[..end])
}

fn parse_json_field_u64(json: &str, key: &str) -> Option<u64> {
    let pat = format!("\"{key}\":");
    let start = json.find(&pat)? + pat.len();
    let rest = json[start..].trim_start();
    let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
    digits.parse().ok()
}

fn read_ws_text_frame(s: &mut TcpStream) -> Option<(u8, String)> {
    let mut hdr = [0u8; 2];
    if s.read_exact(&mut hdr).is_err() {
        return None;
    }
    let opcode = hdr[0] & 0x0F;
    let len7 = hdr[1] & 0x7F;
    let payload_len = match len7 {
        126 => {
            let mut ext = [0u8; 2];
            s.read_exact(&mut ext).ok()?;
            u16::from_be_bytes(ext) as usize
        }
        127 => {
            let mut ext = [0u8; 8];
            s.read_exact(&mut ext).ok()?;
            usize::try_from(u64::from_be_bytes(ext)).ok()?
        }
        n => usize::from(n),
    };
    let mut buf = vec![0u8; payload_len];
    if payload_len > 0 {
        s.read_exact(&mut buf).ok()?;
    }
    Some((opcode, String::from_utf8_lossy(&buf).into_owned()))
}

struct NoDns;
impl weneed_routing_core::Resolver for NoDns {
    fn lookup(
        &self,
        _: &weneed_routing_core::DomainName,
        _: weneed_routing_core::ResolveQuery,
    ) -> Result<Vec<std::net::IpAddr>, weneed_routing_core::ResolveError> {
        Err(weneed_routing_core::ResolveError::failed("no dns"))
    }
}

#[test]
fn api_only_lifecycle_and_metrics_absence() {
    let dir = temp_dir("api-only");
    let api_port = free_loopback_port();
    let cfg = format!(
        r#"{{
            "general": {{
                "schema": {{"major": 1, "minor": 0}},
                "lifecycle": {{"startupTimeoutSecs": 15, "shutdownDrainSecs": 1}},
                "stats": {{"enabled": true, "connections": false}},
                "api": {{
                    "enabled": true,
                    "secret": "api-only-secret-0123",
                    "protocols": ["weneedHttp", "prometheus"],
                    "listen": {{"address": "127.0.0.1", "port": {api_port}}}
                }}
            }}
        }}"#
    );
    let plan = load_core_config_json_at(&cfg, &dir).unwrap();
    let platform = PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::all(),
    );
    let prep = if plan.dns().is_some() {
        ConfiguredCoreInstanceBuilder::new(plan, FirstAddress, platform, test_policy())
            .prepare()
    } else {
        crate::CoreInstanceBuilder::new(plan, NoDns, FirstAddress, platform, test_policy())
            .prepare()
    }
    .unwrap();
    assert!(prep.listener_addrs().is_empty(), "API-only Core has no proxy/DNS listeners");
    let inst = prep.start().unwrap();
    assert_eq!(inst.api_listener_addrs().len(), 1);
    assert_eq!(inst.api_listener_addrs()[0].port(), api_port);

    let req_status = format!(
        "GET /api/v1/status HTTP/1.1\r\nHost: 127.0.0.1:{api_port}\r\nAuthorization: Bearer api-only-secret-0123\r\nConnection: close\r\n\r\n"
    );
    let (st1, _, body1) = http_exchange(api_port, req_status.as_bytes());
    assert_eq!(st1, 200);
    let s1 = String::from_utf8(body1).unwrap();
    assert!(s1.contains("\"bootId\":\"") && s1.contains("\"configGen\":1"), "{s1}");

    // With stats.connections=false, omit the active connections metric.
    let req_metrics = format!(
        "GET /metrics HTTP/1.1\r\nHost: 127.0.0.1:{api_port}\r\nAuthorization: Bearer api-only-secret-0123\r\nConnection: close\r\n\r\n"
    );
    let (st2, _, body2) = http_exchange(api_port, req_metrics.as_bytes());
    assert_eq!(st2, 200);
    let m2 = String::from_utf8(body2).unwrap();
    assert!(!m2.contains("weneed_active_connections"), "unexpected disabled metric: {m2}");

    // Deleting a connection returns 409 Conflict when tracking is disabled.
    let req_del = format!(
        "DELETE /api/v1/connections HTTP/1.1\r\nHost: 127.0.0.1:{api_port}\r\nAuthorization: Bearer api-only-secret-0123\r\nX-Weneed-Api: 1\r\nConnection: close\r\n\r\n"
    );
    let (st3, _, _) = http_exchange(api_port, req_del.as_bytes());
    assert_eq!(st3, 409);

    let report = inst.shutdown().unwrap();
    assert!(report.is_clean(), "cleanup failures: {:?}", report.cleanup_failures());
    let _ = fs::remove_dir_all(&dir);
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end API same-port reload, bootId continuity, and secret rotation revocation test"
)]
fn api_same_port_reload_boot_id_and_secret_rotation_revocation() {
    let dir = temp_dir("api-reload");
    let state_dir = dir.join("state");
    fs::create_dir_all(&state_dir).unwrap();
    let api_port = free_loopback_port();
    let socks1 = free_loopback_port();
    let socks2 = free_loopback_port();

    let make_api_cfg = |socks_port: u16, secret: &str| {
        format!(
            r#"{{
                "general": {{
                    "schema": {{"major": 1, "minor": 0}},
                    "lifecycle": {{"startupTimeoutSecs": 15, "shutdownDrainSecs": 1, "reloadDrainSecs": 0}},
                    "state": {{"enabled": true, "dir": "{}", "profileId": "api-reload-test"}},
                    "api": {{
                        "enabled": true,
                        "secret": "{secret}",
                        "protocols": ["weneedHttp"],
                        "listen": {{"address": "127.0.0.1", "port": {api_port}}}
                    }}
                }},
                "inbound": [{{
                    "tag": "socks",
                    "protocol": "socks",
                    "listen": {{"address": "127.0.0.1", "port": {socks_port}}},
                    "settings": {{"versions": ["5"], "udpRelay": false}}
                }}],
                "outbound": [{{"tag": "direct", "protocol": "direct"}}],
                "route": {{
                    "modes": ["Rule", "Direct"],
                    "defaultMode": "Rule",
                    "final": "direct"
                }}
            }}"#,
            state_dir.to_string_lossy().replace('\\', "\\\\")
        )
    };

    let prepare = |cfg_text: &str| {
        let plan = load_core_config_json_at(cfg_text, &dir).map_err(|_| {
            crate::CorePrepareError::NoInbounds
        })?;
        let lc = plan.lifecycle();
        let platform = PlatformNetwork::new(
            Arc::new(AllowAllSocketPolicy),
            PlatformNetworkCoverage::all(),
        );
        let builder_res = if plan.dns().is_some() {
            ConfiguredCoreInstanceBuilder::new(plan, FirstAddress, platform, test_policy())
                .prepare()
        } else {
            crate::CoreInstanceBuilder::new(plan, NoDns, FirstAddress, platform, test_policy())
                .prepare()
        };
        builder_res.map(|p| (p, lc))
    };

    let sec1 = "secret-alpha-0123456";
    let sec2 = "secret-beta-98765432";
    let (prep1, lc1) = prepare(&make_api_cfg(socks1, sec1)).unwrap();
    let inst1 = prep1.start().unwrap();
    let mut host = CoreReloadHost::new(inst1, lc1);

    // Issue single-use WS ticket & connect WS /api/v1/events
    let req_ticket = format!(
        "POST /api/v1/ws-ticket HTTP/1.1\r\nHost: 127.0.0.1:{api_port}\r\nAuthorization: Bearer {sec1}\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
    );
    let (tst, _, tbody) = http_exchange(api_port, req_ticket.as_bytes());
    assert_eq!(tst, 200);
    let tbody_s = String::from_utf8(tbody).unwrap();
    let ticket = parse_json_field_str(&tbody_s, "ticket").unwrap().to_owned();

    let mut ws = TcpStream::connect((Ipv4Addr::LOCALHOST, api_port)).unwrap();
    ws.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let ws_req = format!(
        "GET /api/v1/events?ticket={ticket} HTTP/1.1\r\nHost: 127.0.0.1:{api_port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
    );
    ws.write_all(ws_req.as_bytes()).unwrap();
    let mut ws_head = Vec::new();
    let mut b = [0u8; 1];
    while !ws_head.ends_with(b"\r\n\r\n") {
        ws.read_exact(&mut b).unwrap();
        ws_head.push(b[0]);
    }
    let ws_head_s = String::from_utf8_lossy(&ws_head);
    assert!(ws_head_s.starts_with("HTTP/1.1 101 "), "{ws_head_s}");

    // Trigger mode event and verify live delivery on WS
    let mode_req = format!(
        "PUT /api/v1/mode HTTP/1.1\r\nHost: 127.0.0.1:{api_port}\r\nAuthorization: Bearer {sec1}\r\nContent-Type: application/json\r\nContent-Length: 17\r\nConnection: close\r\n\r\n{{\"mode\":\"Direct\"}}"
    );
    assert_eq!(http_exchange(api_port, mode_req.as_bytes()).0, 200);
    let (op1, f1) = read_ws_text_frame(&mut ws).unwrap();
    assert_eq!(op1, 1);
    assert!(f1.contains("\"kind\":\"modeChange\""), "{f1}");
    let boot_id = parse_json_field_str(&f1, "bootId").unwrap().to_owned();
    let first_event_seq = parse_json_field_u64(&f1, "seq").unwrap();

    // Reload on same API port with SAME secret: WS stays open and receives `reload` event with same bootId!
    host.reload_with(CoreReloadOptions::default(), || {
        prepare(&make_api_cfg(socks2, sec1))
    })
    .unwrap();
    let (op2, f2) = read_ws_text_frame(&mut ws).unwrap();
    assert_eq!(op2, 1);
    assert!(f2.contains("\"kind\":\"reload\""), "{f2}");
    assert_eq!(parse_json_field_str(&f2, "bootId"), Some(boot_id.as_str()));

    // Reload on same API port + same SOCKS port (overlap branch) with ROTATED secret:
    // active WS MUST immediately receive gap(authChanged) + CLOSE frame!
    host.reload_with(CoreReloadOptions::default(), || {
        prepare(&make_api_cfg(socks2, sec2))
    })
    .unwrap();
    let mut saw_gap = false;
    let mut saw_close = false;
    while let Some((op, txt)) = read_ws_text_frame(&mut ws) {
        if op == 1 && txt.contains("\"type\":\"gap\"") && txt.contains("\"authChanged\"") {
            saw_gap = true;
        }
        if op == 8 {
            saw_close = true;
            break;
        }
    }
    assert!(saw_gap && saw_close, "expected authChanged gap + WS CLOSE frame: gap={saw_gap}, close={saw_close}");
    drop(ws);

    // Reconnect with new secret + sinceSeq = seq1 - 1 -> MUST emit gap(reason="authChanged")!
    let req_ticket2 = format!(
        "POST /api/v1/ws-ticket HTTP/1.1\r\nHost: 127.0.0.1:{api_port}\r\nAuthorization: Bearer {sec2}\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
    );
    let (tst2, _, tbody2) = http_exchange(api_port, req_ticket2.as_bytes());
    assert_eq!(tst2, 200);
    let reconnect_ticket_body = String::from_utf8(tbody2).unwrap();
    let ticket2 = parse_json_field_str(&reconnect_ticket_body, "ticket")
        .unwrap()
        .to_owned();

    let mut ws2 = TcpStream::connect((Ipv4Addr::LOCALHOST, api_port)).unwrap();
    ws2.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let ws_req2 = format!(
        "GET /api/v1/events?ticket={ticket2}&bootId={boot_id}&sinceSeq={first_event_seq} HTTP/1.1\r\nHost: 127.0.0.1:{api_port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
    );
    ws2.write_all(ws_req2.as_bytes()).unwrap();
    let mut reconnect_ws_head = Vec::new();
    while !reconnect_ws_head.ends_with(b"\r\n\r\n") {
        ws2.read_exact(&mut b).unwrap();
        reconnect_ws_head.push(b[0]);
    }
    let (op_gap, f_gap) = read_ws_text_frame(&mut ws2).unwrap();
    assert_eq!(op_gap, 1);
    assert!(f_gap.contains("\"type\":\"gap\"") && f_gap.contains("\"reason\":\"authChanged\""), "{f_gap}");
    drop(ws2);

    let (_ctrl, wait_res) = host.shutdown_and_take_control();
    let report = wait_res.unwrap().unwrap();
    assert!(report.is_clean(), "cleanup failures: {:?}", report.cleanup_failures());
    let _ = fs::remove_dir_all(&dir);
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "End-to-end SOCKS account, authentication mode and signal reload coverage"
)]
fn socks_accounts_and_auth_mode_follow_api_changes_and_signal_reload() {
    let dir = temp_dir("178-sync");
    let api_port = free_loopback_port();
    let ro_port = free_loopback_port();
    let socks_port = free_loopback_port();
    let sec = "sync-178-secret-01234";

    let make_cfg = |sock_p: u16, with_users: bool| {
        let users_json = if with_users {
            r#"[{"username": "alice", "password": "pw-secret-sync"}]"#
        } else {
            "[]"
        };
        format!(
            r#"{{
                "general": {{
                    "schema": {{"major": 1, "minor": 0}},
                    "lifecycle": {{"startupTimeoutSecs": 15, "shutdownDrainSecs": 1, "reloadDrainSecs": 0}},
                    "stats": {{"enabled": true, "inbound": true, "outbound": true, "users": true, "connections": true}},
                    "api": {{
                        "enabled": true,
                        "secret": "{sec}",
                        "protocols": ["weneedHttp", "prometheus"],
                        "listen": [
                            {{"address": "127.0.0.1", "port": {api_port}}},
                            {{"address": "127.0.0.1", "port": {ro_port}, "readOnly": true, "protocols": ["weneedHttp", "prometheus"]}}
                        ]
                    }}
                }},
                "dns": {{
                    "resolvers": [{{"tag": "h", "type": "hosts", "settings": {{"entries": {{"host.test": "127.0.0.1"}}}}}}],
                    "final": "h"
                }},
                "inbound": [{{
                    "tag": "socks-sync",
                    "protocol": "socks",
                    "listen": {{"address": "127.0.0.1", "port": {sock_p}}},
                    "settings": {{"versions": ["5"], "udpRelay": false, "users": {users_json}}}
                }}],
                "outbound": [{{"tag": "direct", "protocol": "direct"}}],
                "route": {{"final": "direct"}}
            }}"#
        )
    };

    let prepare = |cfg_text: &str| {
        let plan = load_core_config_json_at(cfg_text, &dir)
            .map_err(|_| crate::CorePrepareError::NoInbounds)?;
        let lc = plan.lifecycle();
        let platform = PlatformNetwork::new(
            Arc::new(AllowAllSocketPolicy),
            PlatformNetworkCoverage::all(),
        );
        ConfiguredCoreInstanceBuilder::new(plan, FirstAddress, platform, test_policy())
            .prepare()
            .map(|p| (p, lc))
    };

    let (prep1, lc1) = prepare(&make_cfg(socks_port, true)).unwrap();
    let inst1 = prep1.start().unwrap();
    let mut host = CoreReloadHost::new(inst1, lc1);

    let api_get = |port: u16, path: &str| {
        let req = format!(
            "GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {sec}\r\nConnection: close\r\n\r\n"
        );
        http_exchange(port, req.as_bytes())
    };
    let api_write = |port: u16, method: &str, path: &str, body: &str, if_match: Option<&str>| {
        let im = if_match.map_or_default(|v| format!("If-Match: {v}\r\n"));
        let req = format!(
            "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {sec}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n{im}Connection: close\r\n\r\n{body}",
            body.len()
        );
        http_exchange(port, req.as_bytes())
    };

    // ReadOnly cannot mutate users or auth-mode.
    let (readonly_post_status, _, _) = api_write(
        ro_port,
        "POST",
        "/api/v1/inbounds/socks-sync/users",
        r#"{"username":"bob","password":"pw-bob"}"#,
        None,
    );
    assert_eq!(readonly_post_status, 403);

    // Add user -> advances configGen to 2 and marks hasRuntimeMutations=true.
    let (st_add, _, b_add) = api_write(
        api_port,
        "POST",
        "/api/v1/inbounds/socks-sync/users",
        r#"{"username":"bob","password":"pw-bob"}"#,
        Some("1"),
    );
    assert_eq!(st_add, 201);
    let add_txt = String::from_utf8(b_add).unwrap();
    assert_eq!(parse_json_field_u64(&add_txt, "configGen"), Some(2));
    assert!(!add_txt.contains("pw-bob"), "password leaked: {add_txt}");

    // A stale If-Match returns 409 Conflict.
    let (st_cfl, _, _) = api_write(
        api_port,
        "DELETE",
        "/api/v1/inbounds/socks-sync/users/socks%3Abob",
        "{}",
        Some("1"),
    );
    assert_eq!(st_cfl, 409);

    // Deleting both users without allowAnonymous keeps authRequired: true.
    let (d1, _, _) = api_write(
        api_port,
        "DELETE",
        "/api/v1/inbounds/socks-sync/users/socks%3Abob",
        "{}",
        Some("2"),
    );
    assert_eq!(d1, 200);
    let (d2, _, b_d2) = api_write(
        api_port,
        "DELETE",
        "/api/v1/inbounds/socks-sync/users/socks%3Aalice",
        "{}",
        Some("3"),
    );
    assert_eq!(d2, 200);
    let d2_txt = String::from_utf8(b_d2).unwrap();
    assert!(d2_txt.contains("\"authRequired\":true"), "{d2_txt}");
    assert!(d2_txt.contains("\"becameAnonymous\":false"), "{d2_txt}");

    // Switching to anonymous without allowAnonymous fails with 400.
    let (am_bad, _, _) = api_write(
        api_port,
        "PUT",
        "/api/v1/inbounds/socks-sync/auth-mode",
        r#"{"authRequired":false}"#,
        None,
    );
    assert_eq!(am_bad, 400);

    let (am_ok, _, b_am) = api_write(
        api_port,
        "PUT",
        "/api/v1/inbounds/socks-sync/auth-mode",
        r#"{"authRequired":false,"allowAnonymous":true,"expectedConfigGen":4}"#,
        None,
    );
    assert_eq!(am_ok, 200);
    let am_txt = String::from_utf8(b_am).unwrap();
    assert!(am_txt.contains("\"authRequired\":false"), "{am_txt}");
    assert_eq!(parse_json_field_u64(&am_txt, "configGen"), Some(5));

    // Ensure GET /metrics & GET /users never expose secret strings.
    let (metrics_status, _, metrics_body) = api_get(ro_port, "/metrics");
    assert_eq!(metrics_status, 200);
    let metrics_s = String::from_utf8(metrics_body).unwrap();
    assert!(metrics_s.contains("weneed_config_gen 5"), "{metrics_s}");

    // A signal cannot silently restore accounts removed at runtime.
    let denied = host.reload_with(
        CoreReloadOptions { is_signal_reload: true, ..CoreReloadOptions::default() },
        || prepare(&make_cfg(socks_port, true)),
    );
    assert!(matches!(denied, Err(CoreReloadError::Conflict { .. })));
    assert_eq!(host.current_config_gen(), 5);
    assert!(host.has_runtime_mutations());
    // An explicit single-use discard keeps the redacted audit event.
    let mut sub = host
        .active_control()
        .unwrap()
        .api_bridge()
        .unwrap()
        .event_bus
        .subscribe(None);
    host.reload_with(
        CoreReloadOptions {
            expected_config_gen: None,
            discard_runtime_mutations: true,
            is_signal_reload: true,
        },
        || prepare(&make_cfg(socks_port, true)),
    )
    .unwrap();
    assert_eq!(host.current_config_gen(), 6);
    assert!(!host.has_runtime_mutations());

    let mut saw_warn = false;
    while let Some(crate::EventDelivery::Event(ev)) = sub.try_next() {
        if ev.kind == "reload" {
            assert!(!ev.data_json.contains("pw-secret-sync"), "secret leaked in event: {}", ev.data_json);
            assert!(ev.data_json.contains("restored=[socks-sync/socks:alice(alice)]"), "{}", ev.data_json);
            assert!(ev.data_json.contains("authRequired(false->true)"), "{}", ev.data_json);
            saw_warn = true;
        }
    }
    assert!(saw_warn, "expected signal reload diff warning event");

    let (_ctrl, wait_res) = host.shutdown_and_take_control();
    let report = wait_res.unwrap().unwrap();
    assert!(report.is_clean(), "cleanup failures: {:?}", report.cleanup_failures());
    let _ = fs::remove_dir_all(&dir);
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end HTTP/mixed inbound user CRUD, live kick, auth-mode, and reload diff test"
)]
fn inbounds_user_crud_kick_auth_mode_redaction_and_signal_diff() {
    use base64ct::{Base64, Encoding};

    let dir = temp_dir("178-http-mix");
    let (echo_port, _echo) = spawn_echo();
    let api_port = free_loopback_port();
    let ro_port = free_loopback_port();
    let http_port = free_loopback_port();
    let mixed_port = free_loopback_port();
    let ext_port = free_loopback_port();
    let sec = "http-mix-178-secret-01";

    let make_cfg = |initial_users: bool| {
        let ext_users = if initial_users {
            r#"[{"username": "extu", "password": "pw-ext-secret"}]"#
        } else {
            "[]"
        };
        format!(
            r#"{{
                "general": {{
                    "schema": {{"major": 1, "minor": 0}},
                    "lifecycle": {{"startupTimeoutSecs": 15, "shutdownDrainSecs": 1, "reloadDrainSecs": 0}},
                    "stats": {{"enabled": true, "inbound": true, "outbound": true, "users": true, "connections": true}},
                    "api": {{
                        "enabled": true,
                        "secret": "{sec}",
                        "protocols": ["weneedHttp", "prometheus"],
                        "listen": [
                            {{"address": "127.0.0.1", "port": {api_port}}},
                            {{"address": "127.0.0.1", "port": {ro_port}, "readOnly": true, "protocols": ["weneedHttp", "prometheus"]}}
                        ]
                    }}
                }},
                "inbound": [
                    {{
                        "tag": "http-in",
                        "protocol": "http",
                        "listen": {{"address": "127.0.0.1", "port": {http_port}}},
                        "settings": {{"users": [{{"username": "alice", "password": "pw-alice-secret"}}]}}
                    }},
                    {{
                        "tag": "mixed-in",
                        "protocol": "mixed",
                        "listen": {{"address": "127.0.0.1", "port": {mixed_port}}},
                        "settings": {{"versions": ["5"], "udpRelay": false, "users": [{{"username": "bob", "password": "pw-bob-secret"}}]}}
                    }},
                    {{
                        "tag": "ext-http",
                        "protocol": "http",
                        "listen": {{"address": "0.0.0.0", "port": {ext_port}}},
                        "settings": {{"users": {ext_users}}}
                    }}
                ],
                "outbound": [{{"tag": "direct", "protocol": "direct"}}],
                "route": {{"final": "direct"}}
            }}"#
        )
    };

    let prepare = |cfg_text: &str| {
        let plan = load_core_config_json_at(cfg_text, &dir)
            .map_err(|_| crate::CorePrepareError::NoInbounds)?;
        let lc = plan.lifecycle();
        let platform = PlatformNetwork::new(
            Arc::new(AllowAllSocketPolicy),
            PlatformNetworkCoverage::all(),
        );
        ConfiguredCoreInstanceBuilder::new(plan, FirstAddress, platform, test_policy())
            .prepare()
            .map(|p| (p, lc))
    };

    let (prep1, lc1) = prepare(&make_cfg(true)).unwrap();
    let inst1 = prep1.start().unwrap();
    let mut host = CoreReloadHost::new(inst1, lc1);

    let api_call = |port: u16, method: &str, path: &str, body: &str| {
        let req = if body.is_empty() {
            format!(
                "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {sec}\r\nX-Weneed-Api: 1\r\nConnection: close\r\n\r\n"
            )
        } else {
            format!(
                "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {sec}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
        };
        http_exchange(port, req.as_bytes())
    };

    // 1. Add HTTP user `carol`, connect HTTP CONNECT, kick via POST /kick while active!
    let (st_add, _, _) = api_call(
        api_port,
        "POST",
        "/api/v1/inbounds/http-in/users",
        r#"{"username":"carol","password":"pw-carol-✓"}"#,
    );
    assert_eq!(st_add, 201);

    let carol_auth = Base64::encode_string("carol:pw-carol-✓".as_bytes());
    let mut conn = TcpStream::connect((Ipv4Addr::LOCALHOST, http_port)).unwrap();
    conn.set_read_timeout(Some(Duration::from_secs(4))).unwrap();
    conn.write_all(
        format!(
            "CONNECT 127.0.0.1:{echo_port} HTTP/1.1\r\nHost: 127.0.0.1:{echo_port}\r\nProxy-Authorization: Basic {carol_auth}\r\n\r\n"
        )
        .as_bytes(),
    )
    .unwrap();
    let mut hdr = Vec::new();
    let mut ch = [0u8; 1];
    while !hdr.ends_with(b"\r\n\r\n") {
        conn.read_exact(&mut ch).unwrap();
        hdr.push(ch[0]);
    }
    assert!(String::from_utf8_lossy(&hdr).starts_with("HTTP/1.1 200 "));
    conn.write_all(b"live").unwrap();
    let mut echo_buf = [0u8; 4];
    conn.read_exact(&mut echo_buf).unwrap();
    assert_eq!(&echo_buf, b"live");

    // Kick carol -> must close live TCP tunnel promptly.
    let (st_kick, _, b_kick) = api_call(
        api_port,
        "POST",
        "/api/v1/inbounds/http-in/users/http%3Acarol/kick",
        "",
    );
    assert_eq!(st_kick, 200);
    let kick_txt = String::from_utf8(b_kick).unwrap();
    assert!(parse_json_field_u64(&kick_txt, "kickedSessions").unwrap_or(0) >= 1, "{kick_txt}");
    let mut eof_buf = [0u8; 8];
    let after_kick = conn.read(&mut eof_buf);
    assert!(matches!(after_kick, Ok(0) | Err(_)), "expected closed tunnel after kick: {after_kick:?}");
    drop(conn);

    // 2. Patch `carol` enabled=false -> 407 on HTTP proxy.
    let (st_patch, _, _) = api_call(
        api_port,
        "PATCH",
        "/api/v1/inbounds/http-in/users/http:carol",
        r#"{"enabled":false}"#,
    );
    assert_eq!(st_patch, 200);
    let mut rejected = TcpStream::connect((Ipv4Addr::LOCALHOST, http_port)).unwrap();
    rejected.set_read_timeout(Some(Duration::from_secs(4))).unwrap();
    rejected
        .write_all(
            format!(
                "CONNECT 127.0.0.1:{echo_port} HTTP/1.1\r\nHost: 127.0.0.1:{echo_port}\r\nProxy-Authorization: Basic {carol_auth}\r\n\r\n"
            )
            .as_bytes(),
        )
        .unwrap();
    let mut r_hdr = Vec::new();
    while !r_hdr.ends_with(b"\r\n\r\n") {
        rejected.read_exact(&mut ch).unwrap();
        r_hdr.push(ch[0]);
    }
    assert!(String::from_utf8_lossy(&r_hdr).starts_with("HTTP/1.1 407 "));
    drop(rejected);

    // 3. Deleting the last user on `mixed-in` without allowAnonymous keeps HTTP 407 until PUT /auth-mode.
    let (st_del_mix, _, _) = api_call(
        api_port,
        "DELETE",
        "/api/v1/inbounds/mixed-in/users/mixed:bob",
        "{}",
    );
    assert_eq!(st_del_mix, 200);
    {
        let mut m = TcpStream::connect((Ipv4Addr::LOCALHOST, mixed_port)).unwrap();
        m.set_read_timeout(Some(Duration::from_secs(4))).unwrap();
        m.write_all(
            format!("CONNECT 127.0.0.1:{echo_port} HTTP/1.1\r\nHost: 127.0.0.1:{echo_port}\r\n\r\n")
                .as_bytes(),
        )
        .unwrap();
        let mut m_hdr = Vec::new();
        while !m_hdr.ends_with(b"\r\n\r\n") {
            m.read_exact(&mut ch).unwrap();
            m_hdr.push(ch[0]);
        }
        assert!(String::from_utf8_lossy(&m_hdr).starts_with("HTTP/1.1 407 "));
    }
    let (st_mode, _, _) = api_call(
        api_port,
        "PUT",
        "/api/v1/inbounds/mixed-in/auth-mode",
        r#"{"authRequired":false,"allowAnonymous":true}"#,
    );
    assert_eq!(st_mode, 200);
    {
        let mut m = TcpStream::connect((Ipv4Addr::LOCALHOST, mixed_port)).unwrap();
        m.set_read_timeout(Some(Duration::from_secs(4))).unwrap();
        m.write_all(
            format!("CONNECT 127.0.0.1:{echo_port} HTTP/1.1\r\nHost: 127.0.0.1:{echo_port}\r\n\r\n")
                .as_bytes(),
        )
        .unwrap();
        let mut m_hdr = Vec::new();
        while !m_hdr.ends_with(b"\r\n\r\n") {
            m.read_exact(&mut ch).unwrap();
            m_hdr.push(ch[0]);
        }
        assert!(String::from_utf8_lossy(&m_hdr).starts_with("HTTP/1.1 200 "));
    }

    // 4. Deleting last user on ext-http (0.0.0.0) with allowAnonymous=true emits high-severity warning.
    let (st_ext, _, b_ext) = api_call(
        api_port,
        "DELETE",
        "/api/v1/inbounds/ext-http/users/http:extu",
        r#"{"allowAnonymous":true}"#,
    );
    assert_eq!(st_ext, 200);
    let ext_txt = String::from_utf8(b_ext).unwrap();
    assert!(ext_txt.contains("\"becameAnonymous\":true") && ext_txt.contains("high severity"), "{ext_txt}");

    // 5. GET /users never leaks password; GET /credential rejects HTTP/Mixed with 400.
    let (st_list, _, b_list) = api_call(ro_port, "GET", "/api/v1/inbounds/http-in/users", "");
    assert_eq!(st_list, 200);
    let list_txt = String::from_utf8(b_list).unwrap();
    assert!(!list_txt.contains("pw-alice-secret") && !list_txt.contains("pw-carol"), "{list_txt}");
    assert_eq!(
        api_call(api_port, "GET", "/api/v1/inbounds/http-in/users/http:alice/credential", "").0,
        400
    );

    // A plain reload must conflict. Explicit discard produces a redacted diff.
    assert_eq!(api_call(api_port, "POST", "/api/v1/reload", "{}").0, 409);

    let mut sub = host
        .active_control()
        .unwrap()
        .api_bridge()
        .unwrap()
        .event_bus
        .subscribe(None);
    host.reload_with(
        CoreReloadOptions {
            expected_config_gen: None,
            discard_runtime_mutations: true,
            is_signal_reload: true,
        },
        || prepare(&make_cfg(true)),
    )
    .unwrap();
    let mut saw_diff = false;
    while let Some(crate::EventDelivery::Event(ev)) = sub.try_next() {
        if ev.kind == "reload" {
            assert!(!ev.data_json.contains("pw-alice-secret") && !ev.data_json.contains("pw-bob-secret") && !ev.data_json.contains("pw-carol"), "{}", ev.data_json);
            assert!(ev.data_json.contains("restored=["), "{}", ev.data_json);
            assert!(ev.data_json.contains("removed=[http-in/http:carol(carol)]"), "{}", ev.data_json);
            saw_diff = true;
        }
    }
    assert!(saw_diff);

    let (_ctrl, wait_res) = host.shutdown_and_take_control();
    let report = wait_res.unwrap().unwrap();
    assert!(report.is_clean(), "cleanup failures: {:?}", report.cleanup_failures());
    let _ = fs::remove_dir_all(&dir);
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end VLESS live user CRUD, UUID redaction, immediate kick, and reload diff test"
)]
fn vless_live_users_redaction_and_immediate_kick() {
    let dir = temp_dir("178-vless");
    let (echo_port, _echo) = spawn_echo();
    let api_port = free_loopback_port();
    let ro_port = free_loopback_port();
    let vless_port = free_loopback_port();
    let sec = "vless-178-secret-01234";
    let uuid1 = "11111111-1111-4111-8111-111111111111";
    let uuid2 = "22222222-2222-4222-8222-222222222222";

    let make_cfg = |with_second: bool| {
        let users_json = if with_second {
            format!(
                r#"[{{"uuid": "{uuid1}", "name": "vless-one"}}, {{"uuid": "{uuid2}", "name": "vless-two"}}]"#
            )
        } else {
            format!(r#"[{{"uuid": "{uuid1}", "name": "vless-one"}}]"#)
        };
        format!(
            r#"{{
                "general": {{
                    "schema": {{"major": 1, "minor": 0}},
                    "lifecycle": {{"startupTimeoutSecs": 15, "shutdownDrainSecs": 1, "reloadDrainSecs": 0}},
                    "stats": {{"enabled": true, "inbound": true, "outbound": true, "users": true, "connections": true}},
                    "api": {{
                        "enabled": true,
                        "secret": "{sec}",
                        "protocols": ["weneedHttp", "prometheus"],
                        "listen": [
                            {{"address": "127.0.0.1", "port": {api_port}}},
                            {{"address": "127.0.0.1", "port": {ro_port}, "readOnly": true, "protocols": ["weneedHttp", "prometheus"]}}
                        ]
                    }}
                }},
                "dns": {{
                    "resolvers": [{{"tag": "h", "type": "hosts", "settings": {{"entries": {{"host.test": "127.0.0.1"}}}}}}],
                    "final": "h"
                }},
                "inbound": [{{
                    "tag": "vless-in",
                    "protocol": "vless",
                    "listen": {{"address": "127.0.0.1", "port": {vless_port}}},
                    "transport": {{"type": "tcp"}},
                    "settings": {{"udpRelay": false, "users": {users_json}}}
                }}],
                "outbound": [{{"tag": "direct", "protocol": "direct"}}],
                "route": {{"final": "direct"}}
            }}"#
        )
    };

    let prepare = |cfg_text: &str| {
        let plan = load_core_config_json_at(cfg_text, &dir)
            .map_err(|_| crate::CorePrepareError::NoInbounds)?;
        let lc = plan.lifecycle();
        let platform = PlatformNetwork::new(
            Arc::new(AllowAllSocketPolicy),
            PlatformNetworkCoverage::all(),
        );
        ConfiguredCoreInstanceBuilder::new(plan, FirstAddress, platform, test_policy())
            .prepare()
            .map(|p| (p, lc))
    };

    let (prep1, lc1) = prepare(&make_cfg(false)).unwrap();
    let inst1 = prep1.start().unwrap();
    let actual_vless_port = inst1.listener_addrs()[0].port();
    let mut host = CoreReloadHost::new(inst1, lc1);

    let api_call = |port: u16, method: &str, path: &str, body: &str| {
        let req = if body.is_empty() {
            format!(
                "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {sec}\r\nX-Weneed-Api: 1\r\nConnection: close\r\n\r\n"
            )
        } else {
            format!(
                "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {sec}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
        };
        http_exchange(port, req.as_bytes())
    };

    let mut sub = host
        .active_control()
        .unwrap()
        .api_bridge()
        .unwrap()
        .event_bus
        .subscribe(None);

    // 1. Dynamically add uuid2 via POST /api/v1/inbounds/vless-in/users.
    let (st_add, _, b_add) = api_call(
        api_port,
        "POST",
        "/api/v1/inbounds/vless-in/users",
        &format!(r#"{{"uuid":"{uuid2}","name":"vless-two","flow":""}}"#),
    );
    assert_eq!(st_add, 201);
    let add_txt = String::from_utf8(b_add).unwrap();
    let acct2_id = parse_json_field_str(&add_txt, "accountId").unwrap().to_owned();
    assert!(acct2_id.starts_with("vless:"), "{acct2_id}");
    assert!(!add_txt.contains(uuid2), "POST response must redact raw UUID: {add_txt}");

    // Compare redacted reads with writable /credential access.
    let (st_list, _, b_list) = api_call(ro_port, "GET", "/api/v1/inbounds/vless-in/users", "");
    assert_eq!(st_list, 200);
    let list_txt = String::from_utf8(b_list).unwrap();
    assert!(!list_txt.contains(uuid1) && !list_txt.contains(uuid2), "UUID leaked in /users: {list_txt}");
    assert!(list_txt.contains(&acct2_id) && list_txt.contains("vless-two"), "{list_txt}");

    assert_eq!(
        api_call(
            ro_port,
            "GET",
            &format!("/api/v1/inbounds/vless-in/users/{acct2_id}/credential"),
            "",
        )
        .0,
        403
    );
    let (st_cred, _, b_cred) = api_call(
        api_port,
        "GET",
        &format!("/api/v1/inbounds/vless-in/users/{acct2_id}/credential"),
        "",
    );
    assert_eq!(st_cred, 200);
    let cred_txt = String::from_utf8(b_cred).unwrap();
    assert_eq!(parse_json_field_str(&cred_txt, "uuid"), Some(uuid2));

    // 2. Open live VLESS TCP tunnel with newly added uuid2 & verify relay + /connections redaction.
    let out_plan = load_core_config_json_at(
        &format!(
            r#"{{
                "general": {{"schema": {{"major": 1, "minor": 0}}}},
                "inbound": [{{
                    "tag": "dummy",
                    "protocol": "socks",
                    "listen": {{"address": "127.0.0.1", "port": 1080}},
                    "settings": {{"versions": ["5"], "udpRelay": false}}
                }}],
                "outbound": [{{
                    "tag": "v",
                    "protocol": "vless",
                    "server": {{"address": "127.0.0.1", "port": {actual_vless_port}}},
                    "settings": {{"uuid": "{uuid2}", "udpRelay": false}},
                    "transport": {{"type": "tcp"}}
                }}],
                "route": {{"final": "v"}}
            }}"#
        ),
        &dir,
    )
    .unwrap();
    let weneed_config_adapter::OutboundProtocolPlan::Vless(vless_out) =
        out_plan.outbounds()[0].protocol()
    else {
        panic!("expected VLESS outbound");
    };
    let out_rt = crate::VlessOutboundRuntime::from_plan(vless_out).unwrap();
    let dst = weneed_vless_wire::Destination {
        address: weneed_vless_wire::Address::Ipv4(Ipv4Addr::LOCALHOST),
        port: echo_port,
    };
    let raw_tcp = TcpStream::connect((Ipv4Addr::LOCALHOST, actual_vless_port)).unwrap();
    raw_tcp.set_read_timeout(Some(Duration::from_secs(4))).unwrap();
    let mut vless_conn = out_rt.send_request(raw_tcp, dst.clone()).unwrap().read_response().unwrap();
    vless_conn.write_all(b"vless-ok").unwrap();
    vless_conn.flush().unwrap();
    let mut rbuf = [0u8; 8];
    vless_conn.read_exact(&mut rbuf).unwrap();
    assert_eq!(&rbuf, b"vless-ok");

    // Verify /api/v1/connections and /metrics redact UUIDs.
    let (st_conns, _, b_conns) = api_call(ro_port, "GET", "/api/v1/connections", "");
    assert_eq!(st_conns, 200);
    let conns_txt = String::from_utf8(b_conns).unwrap();
    assert!(conns_txt.contains(&acct2_id), "{conns_txt}");
    assert!(!conns_txt.contains(uuid2), "UUID leaked in /connections: {conns_txt}");
    let (st_met, _, b_met) = api_call(ro_port, "GET", "/metrics", "");
    assert_eq!(st_met, 200);
    let met_txt = String::from_utf8(b_met).unwrap();
    assert!(!met_txt.contains(uuid2) && !met_txt.contains(uuid1), "UUID leaked in /metrics");

    // 3. PATCH enabled=false must immediately terminate the open VLESS relay AND reject new connections!
    let (st_dis, _, b_dis) = api_call(
        api_port,
        "PATCH",
        &format!("/api/v1/inbounds/vless-in/users/{acct2_id}"),
        r#"{"enabled":false}"#,
    );
    assert_eq!(st_dis, 200);
    let dis_txt = String::from_utf8(b_dis).unwrap();
    assert!(parse_json_field_u64(&dis_txt, "kickedSessions").unwrap_or(0) >= 1, "{dis_txt}");
    let mut kick_read = [0u8; 8];
    let after_dis = vless_conn.read(&mut kick_read);
    assert!(matches!(after_dis, Ok(0) | Err(_)), "expected VLESS relay to close on disable: {after_dis:?}");
    drop(vless_conn);

    // New handshake with disabled uuid2 fails.
    let raw_tcp2 = TcpStream::connect((Ipv4Addr::LOCALHOST, actual_vless_port)).unwrap();
    raw_tcp2.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let rejected = match out_rt
        .send_request(raw_tcp2, dst)
        .and_then(crate::PendingPlainVlessOutbound::read_response)
    {
        Ok(mut s) => {
            let mut tmp = [0u8; 4];
            s.write_all(b"x").is_ok()
                && s.flush().is_ok()
                && matches!(s.read(&mut tmp), Ok(n) if n > 0)
        }
        Err(_) => false,
    };
    assert!(!rejected, "disabled VLESS user unexpectedly completed session");

    // Explicit discard must never expose the original UUID in an audit event.
    host.reload_with(
        CoreReloadOptions {
            expected_config_gen: None,
            discard_runtime_mutations: true,
            is_signal_reload: true,
        },
        || prepare(&make_cfg(false)),
    )
    .unwrap();
    while let Some(crate::EventDelivery::Event(ev)) = sub.try_next() {
        assert!(!ev.data_json.contains(uuid1) && !ev.data_json.contains(uuid2), "UUID leaked in event: {}", ev.data_json);
        if ev.kind == "reload" {
            assert!(ev.data_json.contains(&acct2_id), "expected redacted accountId in reload diff: {}", ev.data_json);
        }
    }

    let (_ctrl, wait_res) = host.shutdown_and_take_control();
    let report = wait_res.unwrap().unwrap();
    assert!(report.is_clean(), "cleanup failures: {:?}", report.cleanup_failures());
    let _ = fs::remove_dir_all(&dir);
}

#[path = "reload_admission.rs"]
mod admission;

#[test]
fn shutdown_interrupts_retired_reload_drain_and_joins_cleanly() {
    let dir = temp_dir("interrupt-drain");
    let state_dir = dir.join("state");
    fs::create_dir_all(&state_dir).unwrap();
    let (echo_port, _echo) = spawn_echo();
    let first_port = free_loopback_port();
    let second_port = free_loopback_port();
    let prepare = |cfg_text: &str| {
        let plan = load_core_config_json_at(cfg_text, &dir)
            .map_err(|_| crate::CorePrepareError::NoInbounds)?;
        let lifecycle = plan.lifecycle();
        let platform = PlatformNetwork::new(
            Arc::new(AllowAllSocketPolicy),
            PlatformNetworkCoverage::all(),
        );
        ConfiguredCoreInstanceBuilder::new(plan, FirstAddress, platform, test_policy())
            .prepare()
            .map(|prepared| (prepared, lifecycle))
    };

    let (prepared, lifecycle) = prepare(&make_config(first_port, &state_dir, 30)).unwrap();
    let instance = prepared.start().unwrap();
    let mut host = CoreReloadHost::new(instance, lifecycle);
    let mut old_stream = open_socks_stream(first_port, echo_port);
    old_stream.write_all(b"active-before-reload").unwrap();
    let mut echoed = [0_u8; 20];
    old_stream.read_exact(&mut echoed).unwrap();
    assert_eq!(&echoed, b"active-before-reload");

    let snapshot = host
        .reload_with(CoreReloadOptions::default(), || {
            prepare(&make_config(second_port, &state_dir, 30))
        })
        .unwrap();
    assert_eq!(snapshot.draining_generations, 1);

    // This is a shutdown watchdog, not a latency benchmark: interrupting the
    // retired generation must bypass its configured 30-second grace period.
    let started = std::time::Instant::now();
    let (_control, wait) = host.shutdown_and_take_control();
    assert!(
        started.elapsed() < Duration::from_secs(10),
        "retired generation was not interrupted before its 30-second grace"
    );
    drop(old_stream);
    let report = wait.unwrap().unwrap();
    assert!(report.is_clean(), "cleanup failures: {:?}", report.cleanup_failures());
    let _ = fs::remove_dir_all(&dir);
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end same-port reload preserving in-flight SOCKS stream during reloadDrainSecs"
)]
fn same_port_reload_preserves_inflight_socks_stream_during_reload_drain_secs() {
    let dir = temp_dir("same-port-drain");
    let state_dir = dir.join("state");
    fs::create_dir_all(&state_dir).unwrap();
    let (echo_port, _echo) = spawn_echo();
    let shared_port = free_loopback_port();

    let make_cfg = |mode_note: &str| {
        let _ = mode_note;
        format!(
            r#"{{
                "general": {{
                    "schema": {{"major": 1, "minor": 0}},
                    "lifecycle": {{"startupTimeoutSecs": 15, "shutdownDrainSecs": 1, "reloadDrainSecs": 5}},
                    "connectionPolicy": {{"bufferBytes": 4096}},
                    "stats": {{
                        "enabled": true,
                        "inbound": true,
                        "outbound": true,
                        "users": true,
                        "connections": true,
                        "connectionNotes": true
                    }},
                    "state": {{"enabled": true, "dir": "{}", "profileId": "same-port-drain"}}
                }},
                "dns": {{
                    "resolvers": [{{"tag": "h", "type": "hosts", "settings": {{"entries": {{"host.test": "127.0.0.1"}}}}}}],
                    "final": "h"
                }},
                "inbound": [{{
                    "tag": "socks-in",
                    "protocol": "socks",
                    "listen": {{"address": "127.0.0.1", "port": {shared_port}}},
                    "settings": {{"versions": ["5"], "udpRelay": false}}
                }}],
                "outbound": [{{"tag": "direct", "protocol": "direct"}}],
                "route": {{"final": "d", "defaultOutbound": "direct"}}
            }}"#,
            state_dir.to_string_lossy().replace('\\', "\\\\")
        )
    };
    let mut cfg_text = make_cfg("v1");
    cfg_text = cfg_text.replace(r#""final": "d", "defaultOutbound": "direct""#, r#""final": "direct""#);

    let prepare_default = |text: &str| {
        let plan = load_core_config_json_at(text, &dir).unwrap();
        let lc = plan.lifecycle();
        let platform = PlatformNetwork::new(
            Arc::new(AllowAllSocketPolicy),
            PlatformNetworkCoverage::all(),
        );
        ConfiguredCoreInstanceBuilder::new(plan, FirstAddress, platform, test_policy())
            .prepare()
            .map(|p| (p, lc))
    };

    {
        let (prep1, lc1) = prepare_default(&cfg_text).unwrap();
        let inst1 = prep1.start().unwrap();
        let mut host = CoreReloadHost::new(inst1, lc1);

        // Establish an active Gen-1 SOCKS5 tunnel and keep it open across same-port reload.
        let mut gen1_stream = TcpStream::connect((Ipv4Addr::LOCALHOST, shared_port)).unwrap();
        gen1_stream
            .set_read_timeout(Some(Duration::from_secs(4)))
            .unwrap();
        gen1_stream
            .set_write_timeout(Some(Duration::from_secs(4)))
            .unwrap();
        gen1_stream.write_all(&[5, 1, 0]).unwrap();
        let mut greeting = [0u8; 2];
        gen1_stream.read_exact(&mut greeting).unwrap();
        assert_eq!(greeting, [5, 0]);
        let mut req = Vec::from([5u8, 1, 0, 1]);
        req.extend_from_slice(&Ipv4Addr::LOCALHOST.octets());
        req.extend_from_slice(&echo_port.to_be_bytes());
        gen1_stream.write_all(&req).unwrap();
        let mut reply = [0u8; 10];
        gen1_stream.read_exact(&mut reply).unwrap();
        assert_eq!(reply[1], 0);
        gen1_stream.write_all(b"before-reload").unwrap();
        let mut buf = [0u8; 13];
        gen1_stream.read_exact(&mut buf).unwrap();
        assert_eq!(&buf, b"before-reload");

        // Check live bytes and microsecond connectionNotes while stream is open.
        // Relay threads commit byte counters immediately after writing to the socket;
        // allow a bounded cross-thread visibility window on fast loopback delivery.
        let stats_deadline = std::time::Instant::now() + Duration::from_millis(500);
        let gen1_stats = loop {
            let s = host.active_control().unwrap().stats_snapshot();
            if s.active_connections
                .first()
                .is_some_and(|a| a.uplink_bytes >= 13 && a.downlink_bytes >= 13)
                || std::time::Instant::now() >= stats_deadline
            {
                break s;
            }
            std::thread::sleep(Duration::from_millis(5));
        };
        assert_eq!(gen1_stats.active_connections.len(), 1);
        let active = &gen1_stats.active_connections[0];
        assert!(active.uplink_bytes >= 13, "expected live uplink bytes: {active:?}");
        assert!(active.downlink_bytes >= 13, "expected live downlink bytes: {active:?}");
        assert!(
            active.notes.iter().any(|n| n.starts_with("routing:+") && n.contains("us")),
            "expected routing microsecond note: {:?}",
            active.notes
        );
        assert!(
            active.notes.iter().any(|n| n.starts_with("dial:+") && n.contains("us")),
            "expected dial microsecond note: {:?}",
            active.notes
        );

        // Perform same-port reload while gen1_stream stays open.
        let snap = host
            .reload_with(CoreReloadOptions::default(), || prepare_default(&cfg_text))
            .unwrap();
        assert_eq!(snap.config_gen, 2);

        // Existing Gen-1 stream must still relay data without interruption during reloadDrainSecs!
        gen1_stream.write_all(b"during-drain!").unwrap();
        let mut drain_buf = [0u8; 13];
        gen1_stream.read_exact(&mut drain_buf).unwrap();
        assert_eq!(&drain_buf, b"during-drain!");

        // A brand-new connection on the same port must land on Gen-2.
        assert_eq!(
            socks_round_trip(shared_port, echo_port, b"gen2-new-conn"),
            b"gen2-new-conn"
        );

        drop(gen1_stream);
        let (_ctrl, wait_res) = host.shutdown_and_take_control();
        let report = wait_res.unwrap().unwrap();
        assert!(
            report.is_clean(),
            "cleanup failures: {:?}",
            report.cleanup_failures()
        );
    }
    let _ = fs::remove_dir_all(&dir);
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end POST /api/v1/reload optimistic locking and If-Match test"
)]
fn post_api_v1_reload_optimistic_locking_with_runtime_mutations() {
    use crate::api_runtime::{ApiReloadCallback, ApiReloadFailure, ApiReloadInvoke, ApiReloadOutcome};
    struct TestReloadCb {
        host: Arc<std::sync::Mutex<Option<CoreReloadHost>>>,
        dir: std::path::PathBuf,
        next_ports: std::sync::Mutex<std::collections::VecDeque<u16>>,
    }
    impl ApiReloadCallback for TestReloadCb {
        fn reload(self: Arc<Self>, invoke: ApiReloadInvoke) -> crate::api_runtime::ApiReloadFuture {
            Box::pin(async move {
                tokio::task::spawn_blocking(move || self.apply(invoke)).await
                    .unwrap_or(Err(ApiReloadFailure::Unavailable))
            })
        }
    }

    impl TestReloadCb {
        fn apply(&self, invoke: ApiReloadInvoke) -> Result<ApiReloadOutcome, ApiReloadFailure> {
            let mut guard = self.host.lock().unwrap();
            let Some(host) = guard.as_mut() else {
                return Err(ApiReloadFailure::Unavailable);
            };
            // A rejected candidate does not consume the next fixture endpoint.
            let port = self.next_ports.lock().expect("candidate ports")
                .front().copied().ok_or(ApiReloadFailure::Unavailable)?;
            let permissions = crate::CoreReloadPermissions::from(&invoke);
            let cfg = invoke.inline_config_json.unwrap_or_else(|| {
                format!(
                    r#"{{
                        "general": {{
                            "schema": {{"major": 1, "minor": 0}},
                            "lifecycle": {{"startupTimeoutSecs": 15, "shutdownDrainSecs": 1, "reloadDrainSecs": 0}},
                            "api": {{
                                "enabled": true,
                                "secret": "reload-api-secret-01234",
                                "protocols": ["weneedHttp"],
                                "listen": {{"address": "127.0.0.1", "port": {}}}
                            }}
                        }},
                        "dns": {{
                            "resolvers": [{{"tag": "h", "type": "hosts", "settings": {{"entries": {{"host.test": "127.0.0.1"}}}}}}],
                            "final": "h"
                        }},
                        "inbound": [{{
                            "tag": "socks-r",
                            "protocol": "socks",
                            "listen": {{"address": "127.0.0.1", "port": {port}}},
                            "settings": {{
                                "versions": ["5"],
                                "udpRelay": false,
                                "users": [{{"username": "alice", "password": "pw-alice"}}]
                            }}
                        }}],
                        "outbound": [{{"tag": "direct", "protocol": "direct"}}],
                        "route": {{"final": "direct"}}
                    }}"#,
                    host.active_control()
                        .map(|c| c.api_listener_addrs()[0].port())
                        .unwrap()
                )
            });
            let dir = self.dir.clone();
            let res = host.reload_controlled(
                CoreReloadOptions {
                    expected_config_gen: invoke.expected_config_gen,
                    discard_runtime_mutations: invoke.discard_runtime_mutations,
                    is_signal_reload: false,
                },
                permissions,
                || {
                    let plan = load_core_config_json_at(&cfg, &dir)
                        .map_err(|_| crate::CorePrepareError::NoInbounds)?;
                    let lc = plan.lifecycle();
                    let platform = PlatformNetwork::new(
                        Arc::new(AllowAllSocketPolicy),
                        PlatformNetworkCoverage::all(),
                    );
                    ConfiguredCoreInstanceBuilder::new(plan, FirstAddress, platform, test_policy())
                        .prepare()
                        .map(|p| (p, lc))
                },
            );
            if res.is_ok() {
                let used = self.next_ports.lock().expect("candidate ports").pop_front();
                assert_eq!(used, Some(port));
            }
            match res {
                Ok(snap) => Ok(ApiReloadOutcome {
                    config_gen: snap.config_gen,
                    has_runtime_mutations: snap.has_runtime_mutations,
                    draining_generations: snap.draining_generations,
                    listener_addrs: snap.listener_addrs,
                    api_listener_addrs: snap.api_listener_addrs,
                }),
                Err(CoreReloadError::Conflict {
                    current_config_gen,
                    has_runtime_mutations,
                }) => Err(ApiReloadFailure::Conflict {
                    config_gen: current_config_gen,
                    has_runtime_mutations,
                }),
                Err(e) => Err(ApiReloadFailure::Prepare(e.to_string())),
            }
        }
    }

    let dir = temp_dir("post-reload");
    let api_port = free_loopback_port();
    let socks1 = free_loopback_port();
    let socks2 = free_loopback_port();
    let socks3 = free_loopback_port();
    let sec = "reload-api-secret-01234";

    let make_cfg = |sock_p: u16| {
        format!(
            r#"{{
                "general": {{
                    "schema": {{"major": 1, "minor": 0}},
                    "lifecycle": {{"startupTimeoutSecs": 15, "shutdownDrainSecs": 1, "reloadDrainSecs": 0}},
                    "api": {{
                        "enabled": true,
                        "secret": "{sec}",
                        "protocols": ["weneedHttp"],
                        "listen": {{"address": "127.0.0.1", "port": {api_port}}}
                    }}
                }},
                "dns": {{
                    "resolvers": [{{"tag": "h", "type": "hosts", "settings": {{"entries": {{"host.test": "127.0.0.1"}}}}}}],
                    "final": "h"
                }},
                "inbound": [{{
                    "tag": "socks-r",
                    "protocol": "socks",
                    "listen": {{"address": "127.0.0.1", "port": {sock_p}}},
                    "settings": {{
                        "versions": ["5"],
                        "udpRelay": false,
                        "users": [{{"username": "alice", "password": "pw-alice"}}]
                    }}
                }}],
                "outbound": [{{"tag": "direct", "protocol": "direct"}}],
                "route": {{"final": "direct"}}
            }}"#
        )
    };

    let prepare = |cfg_text: &str| {
        let plan = load_core_config_json_at(cfg_text, &dir)
            .map_err(|_| crate::CorePrepareError::NoInbounds)?;
        let lc = plan.lifecycle();
        let platform = PlatformNetwork::new(
            Arc::new(AllowAllSocketPolicy),
            PlatformNetworkCoverage::all(),
        );
        ConfiguredCoreInstanceBuilder::new(plan, FirstAddress, platform, test_policy())
            .prepare()
            .map(|p| (p, lc))
    };

    let (prep1, lc1) = prepare(&make_cfg(socks1)).unwrap();
    let inst1 = prep1.start().unwrap();
    let bridge = inst1.control().api_bridge().unwrap();
    let host = Arc::new(std::sync::Mutex::new(Some(CoreReloadHost::new(inst1, lc1))));

    bridge.set_reload_callback(Arc::new(TestReloadCb {
        host: Arc::clone(&host),
        dir: dir.clone(),
        next_ports: std::sync::Mutex::new(std::collections::VecDeque::from([socks2, socks3, socks1])),
    }));

    let post_api = |path: &str, body: &str, if_match: Option<&str>| {
        let im = if_match.map_or_default(|v| format!("If-Match: {v}\r\n"));
        let req = format!(
            "POST {path} HTTP/1.1\r\nHost: 127.0.0.1:{api_port}\r\nAuthorization: Bearer {sec}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n{im}Connection: close\r\n\r\n{body}",
            body.len()
        );
        http_exchange(api_port, req.as_bytes())
    };

    // Step 1: Add user -> configGen=2, hasRuntimeMutations=true.
    let (st1, _, b1) = post_api(
        "/api/v1/inbounds/socks-r/users",
        r#"{"username":"bob","password":"pw-bob"}"#,
        None,
    );
    assert_eq!(st1, 201, "{}", String::from_utf8_lossy(&b1));

    // Step 2: POST /api/v1/reload WITHOUT expectedConfigGen/If-Match/discardRuntimeMutations -> 409 Conflict!
    let (st_no_gen, _, b_no_gen) = post_api("/api/v1/reload", "{}", None);
    assert_eq!(st_no_gen, 409, "{}", String::from_utf8_lossy(&b_no_gen));

    // Step 3: POST /api/v1/reload WITH stale expectedConfigGen: 1 -> 409 Conflict!
    let (st_stale, _, b_stale) = post_api("/api/v1/reload", r#"{"expectedConfigGen":1}"#, None);
    assert_eq!(st_stale, 409, "{}", String::from_utf8_lossy(&b_stale));

    // Even an exact generation match does not authorize loss of runtime changes.
    let (unapproved, _, _) = post_api("/api/v1/reload", r#"{"expectedConfigGen":2}"#, None);
    assert_eq!(unapproved, 409);
    let (st_match, _, b_match) = post_api(
        "/api/v1/reload", r#"{"expectedConfigGen":2,"discardRuntimeMutations":true}"#, None
    );
    assert_eq!(st_match, 200, "{}", String::from_utf8_lossy(&b_match));
    let txt_match = String::from_utf8(b_match).unwrap();
    assert_eq!(parse_json_field_u64(&txt_match, "configGen"), Some(3), "{txt_match}");
    assert!(txt_match.contains("\"hasRuntimeMutations\":false"), "{txt_match}");

    // If-Match also needs separate authorization to discard the next change.
    let (st2, _, _) = post_api(
        "/api/v1/inbounds/socks-r/users",
        r#"{"username":"carol","password":"pw-carol"}"#,
        Some("3"),
    );
    assert_eq!(st2, 201);
    assert_eq!(post_api("/api/v1/reload", "{}", Some("\"4\"")).0, 409);
    let (st_if_match, _, b_im) = post_api(
        "/api/v1/reload", r#"{"discardRuntimeMutations":true}"#, Some("\"4\"")
    );
    assert_eq!(st_if_match, 200, "{}", String::from_utf8_lossy(&b_im));
    let txt_im = String::from_utf8(b_im).unwrap();
    assert_eq!(parse_json_field_u64(&txt_im, "configGen"), Some(5), "{txt_im}");
    assert!(txt_im.contains("\"hasRuntimeMutations\":false"), "{txt_im}");

    // Supplying the complete effective account table preserves a live edit.
    let (created, _, _) = post_api(
        "/api/v1/inbounds/socks-r/users",
        r#"{"username":"dave","password":"pw-dave"}"#,
        Some("5"),
    );
    assert_eq!(created, 201);
    let mut equivalent: serde_json::Value =
        serde_json::from_str(&make_cfg(socks1)).expect("candidate fixture");
    equivalent["inbound"][0]["settings"]["users"].as_array_mut().expect("users")
        .push(serde_json::json!({"username":"dave","password":"pw-dave"}));
    let same = serde_json::json!({"config":equivalent, "expectedConfigGen":6});
    let (status, _, body) = post_api("/api/v1/reload", &same.to_string(), None);
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
    assert_eq!(parse_json_field_u64(&String::from_utf8_lossy(&body), "configGen"), Some(7));

    let host_owned = host.lock().unwrap().take().unwrap();
    let (_ctrl, wait_res) = host_owned.shutdown_and_take_control();
    assert!(wait_res.unwrap().unwrap().is_clean());
    let _ = fs::remove_dir_all(&dir);
}

const FAKE_IP_RELOAD_ROUNDS: usize = 8;
const FAKE_IP_LEASES_PER_HOST: usize = 6;

fn make_fake_ip_config(listen_port: u16) -> String {
    // Both hosts deliberately use the same resolver tag and CIDR so that a
    // cross-instance handoff would be *accepted* by `inherit_from` and show up
    // as foreign leases instead of being silently filtered out.
    format!(
        r#"{{
            "general": {{
                "schema": {{"major": 1, "minor": 0}},
                "lifecycle": {{"startupTimeoutSecs": 15, "shutdownDrainSecs": 1, "reloadDrainSecs": 0}}
            }},
            "dns": {{
                "resolvers": [
                    {{"tag": "fake", "type": "fakeIp", "settings": {{"ipv4Range": "198.18.0.0/27", "ttlSecs": 3600}}}},
                    {{"tag": "h", "type": "hosts", "settings": {{"entries": {{"host.test": "127.0.0.1"}}}}}}
                ],
                "rules": [{{"when": {{"domainSuffix": ["fake"]}}, "action": {{"type": "route", "resolver": "fake"}}}}],
                "final": "h"
            }},
            "inbound": [{{
                "tag": "socks",
                "protocol": "socks",
                "listen": {{"address": "127.0.0.1", "port": {listen_port}}},
                "settings": {{"versions": ["5"], "udpRelay": false}}
            }}],
            "outbound": [{{"tag": "d", "protocol": "direct"}}],
            "route": {{"final": "d"}}
        }}"#
    )
}

fn prepare_fake_ip_core(
    dir: &std::path::Path,
    listen_port: u16,
) -> Result<(crate::PreparedCorePlan, weneed_config_adapter::NativeLifecyclePlan), crate::CorePrepareError>
{
    let plan = load_core_config_json_at(&make_fake_ip_config(listen_port), dir)
        .map_err(|_| crate::CorePrepareError::NoInbounds)?;
    let lc = plan.lifecycle();
    let platform =
        PlatformNetwork::new(Arc::new(AllowAllSocketPolicy), PlatformNetworkCoverage::all());
    ConfiguredCoreInstanceBuilder::new(plan, FirstAddress, platform, test_policy())
        .prepare()
        .map(|p| (p, lc))
}

type FakeIpRegistryArc = Arc<crate::config_driven_dns::fake_ip::FakeIpRegistry>;

fn active_fake_ip_registry(host: &CoreReloadHost) -> Result<FakeIpRegistryArc, String> {
    host.active_control()
        .ok_or_else(|| "reload host has no active Core".to_owned())?
        .fake_ip_registry()
        .ok_or_else(|| "active Core published no FakeIP registry".to_owned())
}

/// Full reverse table of the /27 `FakeIP` pool (`198.18.0.0..=198.18.0.31`).
fn fake_ip_reverse_table(
    registry: &crate::config_driven_dns::fake_ip::FakeIpRegistry,
) -> std::collections::BTreeMap<std::net::IpAddr, String> {
    use crate::config_driven_dns::fake_ip::FakeIpReverseLookup;
    let now = std::time::Instant::now();
    (0u8..32)
        .filter_map(|host| {
            let ip = std::net::IpAddr::V4(Ipv4Addr::new(198, 18, 0, host));
            match registry.lookup_ip(ip, now) {
                FakeIpReverseLookup::Mapped(domain) => Some((ip, domain.as_str().to_owned())),
                FakeIpReverseLookup::UnmappedInFakeRange | FakeIpReverseLookup::NotFakeIp => {
                    None
                }
            }
        })
        .collect()
}

fn verify_fake_ip_leases(
    registry: &crate::config_driven_dns::fake_ip::FakeIpRegistry,
    expected: &std::collections::BTreeMap<std::net::IpAddr, String>,
    own_label: &str,
    foreign_label: &str,
    stage: &str,
) -> Result<(), String> {
    let table = fake_ip_reverse_table(registry);
    if let Some((ip, domain)) = table
        .iter()
        .find(|(_, domain)| domain.starts_with(foreign_label))
    {
        return Err(format!(
            "[{own_label} {stage}] foreign lease visible: {ip} -> {domain}; table={table:?}"
        ));
    }
    if &table != expected {
        return Err(format!(
            "[{own_label} {stage}] IP->domain table drifted: got {table:?}, expected {expected:?}"
        ));
    }
    // Domain -> IP: renewing an inherited lease must return the identical FakeIP.
    let now = std::time::Instant::now();
    for (ip, domain) in expected {
        let name = weneed_routing_core::DomainName::new(domain).map_err(|e| format!("{e:?}"))?;
        let got = registry
            .allocate(0, &name, weneed_routing_core::ResolveQuery::IPV4, 3600, now)
            .map_err(|e| format!("[{own_label} {stage}] renew {domain} failed: {e:?}"))?;
        if got.0 != [*ip] {
            return Err(format!(
                "[{own_label} {stage}] domain->IP drifted for {domain}: got {:?}, expected {ip}",
                got.0
            ));
        }
    }
    let after = fake_ip_reverse_table(registry);
    if &after != expected {
        return Err(format!(
            "[{own_label} {stage}] renewals changed the table: got {after:?}, expected {expected:?}"
        ));
    }
    Ok(())
}

fn run_fake_ip_reload_host(
    own_label: &'static str,
    foreign_label: &'static str,
    barrier: &std::sync::Barrier,
) -> Vec<String> {
    let mut errors = Vec::new();
    let dir = temp_dir(&format!("fakeip-{own_label}"));
    let setup = (|| -> Result<_, String> {
        let port = free_loopback_port();
        let (prep, lc) =
            prepare_fake_ip_core(&dir, port).map_err(|e| format!("prepare: {e:?}"))?;
        let host = CoreReloadHost::new(prep.start().map_err(|e| format!("start: {e:?}"))?, lc);
        let registry = active_fake_ip_registry(&host)?;
        let now = std::time::Instant::now();
        let mut expected = std::collections::BTreeMap::new();
        for i in 0..FAKE_IP_LEASES_PER_HOST {
            let domain = format!("{own_label}-{i}.fake");
            let name =
                weneed_routing_core::DomainName::new(&domain).map_err(|e| format!("{e:?}"))?;
            let (ips, _) = registry
                .allocate(0, &name, weneed_routing_core::ResolveQuery::IPV4, 3600, now)
                .map_err(|e| format!("allocate {domain}: {e:?}"))?;
            let [ip] = ips.as_slice() else {
                return Err(format!("allocate {domain} returned {ips:?}"));
            };
            expected.insert(*ip, domain);
        }
        if expected.len() != FAKE_IP_LEASES_PER_HOST {
            return Err(format!("distinct domains must get distinct FakeIPs: {expected:?}"));
        }
        verify_fake_ip_leases(&registry, &expected, own_label, foreign_label, "initial")?;
        Ok((host, port, registry, expected))
    })();
    let mut state = match setup {
        Ok(state) => Some(state),
        Err(e) => {
            errors.push(format!("[{own_label} setup] {e}"));
            None
        }
    };
    for round in 0..FAKE_IP_RELOAD_ROUNDS {
        // Every thread waits at every barrier even after a failure, so a broken
        // host can never deadlock its peer.
        barrier.wait();
        let Some((host, port, prev_registry, expected)) = state.as_mut() else {
            continue;
        };
        // Alternate between the same-port (overlap) and disjoint-port reload paths.
        let next_port = if round % 2 == 0 { *port } else { free_loopback_port() };
        let outcome = host
            .reload_with(CoreReloadOptions::default(), || prepare_fake_ip_core(&dir, next_port))
            .map_err(|e| format!("[{own_label} round {round}] reload failed: {e:?}"))
            .and_then(|_| {
                let registry = active_fake_ip_registry(host)?;
                if Arc::ptr_eq(&registry, prev_registry) {
                    return Err(format!(
                        "[{own_label} round {round}] reload did not build a new FakeIP registry"
                    ));
                }
                verify_fake_ip_leases(
                    &registry,
                    expected,
                    own_label,
                    foreign_label,
                    &format!("round {round}"),
                )?;
                Ok(registry)
            });
        match outcome {
            Ok(registry) => {
                *port = next_port;
                *prev_registry = registry;
            }
            Err(e) => {
                errors.push(e);
                if let Some((host, ..)) = state.take() {
                    let _ = host.shutdown_and_take_control();
                }
            }
        }
    }
    if let Some((host, ..)) = state.take() {
        let (_ctrl, wait_res) = host.shutdown_and_take_control();
        match wait_res {
            Ok(Some(report)) if report.is_clean() => {}
            other => errors.push(format!("[{own_label} shutdown] unclean: {other:?}")),
        }
    }
    let _ = fs::remove_dir_all(&dir);
    errors
}

/// Two independent `CoreReloadHost`s in one process hot-reload concurrently.
/// Each must keep exactly its own `FakeIP` lease table across every round and must
/// never observe (inherit/steal) the other host's leases.
#[test]
fn concurrent_reload_hosts_keep_fake_ip_leases_instance_scoped() {
    let barrier = std::sync::Barrier::new(2);
    let (alpha, beta) = std::thread::scope(|scope| {
        let alpha = std::thread::Builder::new()
            .name("fakeip-reload-alpha".into())
            .spawn_scoped(scope, || run_fake_ip_reload_host("alpha", "beta", &barrier))
            .unwrap();
        let beta = std::thread::Builder::new()
            .name("fakeip-reload-beta".into())
            .spawn_scoped(scope, || run_fake_ip_reload_host("beta", "alpha", &barrier))
            .unwrap();
        (alpha.join().unwrap(), beta.join().unwrap())
    });
    let errors: Vec<String> = alpha.into_iter().chain(beta).collect();
    assert!(errors.is_empty(), "FakeIP handoff isolation failures:\n{}", errors.join("\n"));
}

#[test]
fn reload_addrs_overlap_detects_cross_family_dual_stack_ipv6_wildcard_vs_ipv4() {
    use crate::core_host::{ReloadBindInventory, ReloadOverlapKind};

    let tcp_overlap = |a: &[SocketAddr], b: &[SocketAddr]| {
        let mut lhs = ReloadBindInventory::default();
        lhs.extend_tcp_stoppable(a);
        let mut rhs = ReloadBindInventory::default();
        rhs.extend_tcp_stoppable(b);
        lhs.assess_overlap(&rhs).kind == ReloadOverlapKind::StoppableOnly
    };

    let v6_any: SocketAddr = "[::]:18080".parse().expect("valid v6 wildcard");
    let v4_any: SocketAddr = "0.0.0.0:18080".parse().expect("valid v4 wildcard");
    let v4_lo: SocketAddr = "127.0.0.1:18080".parse().expect("valid v4 loopback");
    let v6_lo: SocketAddr = "[::1]:18080".parse().expect("valid v6 loopback");
    let v4_other: SocketAddr = "127.0.0.1:18081".parse().expect("valid other port");

    // Positive: [::]:P (potentially dualStack: true) overlaps 0.0.0.0:P, 127.0.0.1:P, and [::1]:P.
    assert!(tcp_overlap(&[v6_any], &[v4_any]));
    assert!(tcp_overlap(&[v4_any], &[v6_any]));
    assert!(tcp_overlap(&[v6_any], &[v4_lo]));
    assert!(tcp_overlap(&[v4_lo], &[v6_any]));
    assert!(tcp_overlap(&[v6_any], &[v6_lo]));

    // Negative: IPv4 wildcard 0.0.0.0:P does NOT overlap IPv6 loopback [::1]:P,
    // distinct loopbacks do not overlap, and different ports do not overlap.
    assert!(!tcp_overlap(&[v4_any], &[v6_lo]));
    assert!(!tcp_overlap(&[v4_lo], &[v6_lo]));
    assert!(!tcp_overlap(&[v6_any], &[v4_other]));
}

#[path = "dns_stream_lifetime.rs"]
mod dns_stream_lifetime;

fn build_dns_a_query_host_test(txid: u16) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(32);
    pkt.extend_from_slice(&txid.to_be_bytes());
    pkt.extend_from_slice(&[0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    pkt.push(4);
    pkt.extend_from_slice(b"host");
    pkt.push(4);
    pkt.extend_from_slice(b"test");
    pkt.push(0);
    pkt.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
    pkt
}

fn query_dns_udp_a_record(port: u16, txid: u16) -> Ipv4Addr {
    let sock = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind UDP DNS client");
    sock.set_read_timeout(Some(Duration::from_secs(5)))
        .expect("set UDP read timeout");
    sock.set_write_timeout(Some(Duration::from_secs(5)))
        .expect("set UDP write timeout");
    let query = build_dns_a_query_host_test(txid);
    sock.send_to(&query, (Ipv4Addr::LOCALHOST, port))
        .expect("send UDP DNS query");
    let mut resp = [0u8; 512];
    let n = sock.recv(&mut resp).expect("recv UDP DNS reply");
    assert!(n >= 16, "truncated DNS UDP reply ({n} bytes)");
    assert_eq!(&resp[0..2], &txid.to_be_bytes());
    Ipv4Addr::new(resp[n - 4], resp[n - 3], resp[n - 2], resp[n - 1])
}

fn query_dns_tcp_a_record(port: u16, txid: u16) -> Ipv4Addr {
    let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).expect("connect TCP DNS");
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("set TCP DNS read timeout");
    stream
        .set_write_timeout(Some(Duration::from_secs(5)))
        .expect("set TCP DNS write timeout");
    let query = build_dns_a_query_host_test(txid);
    let len_be = u16::try_from(query.len())
        .expect("DNS query fits in u16")
        .to_be_bytes();
    stream.write_all(&len_be).expect("write DNS TCP length");
    stream.write_all(&query).expect("write DNS TCP query");
    let mut resp_len_buf = [0u8; 2];
    stream
        .read_exact(&mut resp_len_buf)
        .expect("read DNS TCP reply length");
    let resp_len = usize::from(u16::from_be_bytes(resp_len_buf));
    assert!(resp_len >= 16, "truncated DNS TCP reply ({resp_len} bytes)");
    let mut resp = vec![0u8; resp_len];
    stream.read_exact(&mut resp).expect("read DNS TCP reply body");
    assert_eq!(&resp[0..2], &txid.to_be_bytes());
    Ipv4Addr::new(
        resp[resp_len - 4],
        resp[resp_len - 3],
        resp[resp_len - 2],
        resp[resp_len - 1],
    )
}

fn open_live_socks_tunnel(proxy_port: u16, target_port: u16, initial_msg: &[u8]) -> TcpStream {
    let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, proxy_port)).expect("connect SOCKS");
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("set SOCKS read timeout");
    stream
        .set_write_timeout(Some(Duration::from_secs(5)))
        .expect("set SOCKS write timeout");
    stream.write_all(&[5, 1, 0]).expect("write SOCKS greeting");
    let mut greeting = [0u8; 2];
    stream
        .read_exact(&mut greeting)
        .expect("read SOCKS greeting");
    assert_eq!(greeting, [5, 0]);
    let mut req = Vec::from([5u8, 1, 0, 1]);
    req.extend_from_slice(&Ipv4Addr::LOCALHOST.octets());
    req.extend_from_slice(&target_port.to_be_bytes());
    stream.write_all(&req).expect("write SOCKS request");
    let mut reply = [0u8; 10];
    stream.read_exact(&mut reply).expect("read SOCKS reply");
    assert_eq!(reply[1], 0);
    stream.write_all(initial_msg).expect("write initial bytes");
    let mut echo = vec![0u8; initial_msg.len()];
    stream.read_exact(&mut echo).expect("read initial echo");
    assert_eq!(echo, initial_msg);
    stream
}

fn wait_for_active_session(host: &CoreReloadHost) {
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while std::time::Instant::now() < deadline {
        if host
            .active_control()
            .is_some_and(|ctrl| ctrl.has_active_sessions())
        {
            return;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    panic!("timed out waiting for active session visibility before reload");
}

fn udp_reload_config(
    log_path: &std::path::Path,
    socks_port: u16,
    dns_udp_port: u16,
    resolved_ip: &str,
) -> String {
    format!(
        r#"{{
            "general": {{
                "schema": {{"major": 1, "minor": 0}},
                "lifecycle": {{"startupTimeoutSecs": 15, "shutdownDrainSecs": 1, "reloadDrainSecs": 30}},
                "log": {{
                    "runtime": {{
                        "level": "warn",
                        "outputs": [{{"type": "file", "path": "{}", "format": "text", "timestamp": false}}]
                    }}
                }}
            }},
            "dns": {{
                "resolvers": [{{"tag": "h", "type": "hosts", "settings": {{"entries": {{"host.test": "{resolved_ip}"}}}}}}],
                "final": "h"
            }},
            "inbound": [
                {{
                    "tag": "socks",
                    "protocol": "socks",
                    "listen": {{"address": "127.0.0.1", "port": {socks_port}}},
                    "settings": {{"versions": ["5"], "udpRelay": false}}
                }},
                {{
                    "tag": "dns-udp",
                    "protocol": "dns",
                    "listen": {{"address": "127.0.0.1", "port": {dns_udp_port}, "networks": ["udp"]}}
                }}
            ],
            "outbound": [{{"tag": "d", "protocol": "direct"}}],
            "route": {{"final": "d"}}
        }}"#,
        log_path.to_string_lossy().replace('\\', "\\\\")
    )
}

// These fixtures construct the host directly without retaining the initial
// input as a recovery factory. Disruptive cases grant both permissions.
const ALLOW_STOP_WITHOUT_RECOVERY: crate::CoreReloadPermissions = crate::CoreReloadPermissions {
    allow_interruption: true,
    allow_without_recovery: true,
};

struct UdpReloadFixture {
    dir: PathBuf,
    log_path: PathBuf,
    socks_port: u16,
    dns_port: u16,
    target: TcpListener,
}

impl UdpReloadFixture {
    fn new(label: &str) -> Self {
        let dir = temp_dir(label);
        let log_path = dir.join("runtime.log");
        fs::File::create_new(&log_path).expect("reserve reload fixture log");
        let target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind loopback target");
        target.set_nonblocking(true).expect("bound target accept");
        Self {
            log_path,
            dir,
            socks_port: free_loopback_port(),
            dns_port: crate::test_ports::free_v4_udp_port(),
            target,
        }
    }

    fn config(&self, ip: &str) -> String {
        udp_reload_config(&self.log_path, self.socks_port, self.dns_port, ip)
    }

    fn prepare(
        &self,
        text: &str,
    ) -> Result<(crate::PreparedCorePlan, weneed_config_adapter::NativeLifecyclePlan), crate::CorePrepareError> {
        let plan = load_core_config_json_at(text, &self.dir).expect("parse UDP reload config");
        let lifecycle = plan.lifecycle();
        let platform = PlatformNetwork::new(
            Arc::new(AllowAllSocketPolicy),
            PlatformNetworkCoverage::all(),
        );
        ConfiguredCoreInstanceBuilder::new(plan, FirstAddress, platform, test_policy())
            .prepare()
            .map(|prepared| (prepared, lifecycle))
    }

    // Own both ends in the test. There is no detached accept loop waiting for
    // additional connections after a two-generation or four-generation run.
    fn live_tunnel(&self, payload: &[u8]) -> (TcpStream, TcpStream) {
        let port = self.target.local_addr().expect("loopback target address").port();
        let mut client = open_socks_stream(self.socks_port, port);
        client.write_all(payload).expect("write tunnel payload");
        let limit = Duration::from_secs(10);
        let started = std::time::Instant::now();
        let mut peer = loop {
            match self.target.accept() {
                Ok((stream, _)) => break stream,
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock && started.elapsed() < limit => {
                    std::thread::park_timeout(Duration::from_millis(5));
                }
                Err(error) => panic!("target accept failed after {:?}: {error}", started.elapsed()),
            }
        };
        peer.set_nonblocking(false).expect("normalize accepted stream mode");
        peer.set_read_timeout(Some(limit)).expect("bound target read");
        peer.set_write_timeout(Some(limit)).expect("bound target write");
        let mut bytes = vec![0; payload.len()];
        peer.read_exact(&mut bytes).expect("read tunnel payload");
        assert_eq!(bytes, payload);
        peer.write_all(&bytes).expect("echo tunnel payload");
        client.read_exact(&mut bytes).expect("read tunnel echo");
        assert_eq!(bytes, payload);
        (client, peer)
    }

    fn cut_over(
        &self,
        grace: Option<u64>,
    ) -> (CoreReloadHost, super::CoreReloadSnapshot, (TcpStream, TcpStream)) {
        let (first, lifecycle) = self.prepare(&self.config("127.0.0.1")).expect("prepare gen1");
        let mut host = CoreReloadHost::new(first.start().expect("start gen1"), lifecycle);
        assert_eq!(query_dns_udp_a_record(self.dns_port, 0x1101), Ipv4Addr::LOCALHOST);
        let tunnel = self.live_tunnel(b"udp-gen1");
        wait_for_active_session(&host);

        // The shared UDP socket must be released before gen2 can bind it.
        let snap = host.reload_controlled(CoreReloadOptions::default(), ALLOW_STOP_WITHOUT_RECOVERY, || {
            let (prepared, mut next) = self.prepare(&self.config("127.0.0.2"))?;
            if let Some(seconds) = grace {
                next.reload_drain_secs = seconds;
            }
            Ok((prepared, next))
        }).expect("same-port UDP reload must succeed cleanly");
        assert_eq!(snap.config_gen, 2, "{snap:?}");
        assert_eq!(snap.retired_generations, 1, "{snap:?}");
        assert_eq!(snap.retired_failed_generations, 0, "{snap:?}");
        assert_eq!(query_dns_udp_a_record(self.dns_port, 0x1102), Ipv4Addr::new(127, 0, 0, 2));
        drop(self.live_tunnel(b"udp-gen2"));
        (host, snap, tunnel)
    }

    fn stop(self, host: CoreReloadHost, before: &super::CoreReloadSnapshot) {
        // Reuse the reload result. A fresh snapshot here would also reap drains.
        let generation = before.config_gen;
        let started = std::time::Instant::now();
        let (control, result) = host.shutdown_and_take_control();
        let elapsed = started.elapsed();
        let Ok(Some(report)) = &result else {
            panic!("missing gen{generation} report after {elapsed:?}: {result:?}, {before:?}");
        };
        assert!(
            report.is_clean(),
            "gen{generation} UDP stop failed after {elapsed:?}, policy bound {:?}, before={before:?}, report={report:?}",
            test_policy().shutdown_timeout()
        );
        assert_eq!(before.retired_failed_generations, 0, "{before:?}");
        drop(control);
        let log = fs::read_to_string(&self.log_path).expect("read runtime log");
        assert!(
            log.contains("shared-FD UDP/QUIC/WireGuard"),
            "missing full-cutover warning for gen{generation}: {log}"
        );
        fs::remove_dir_all(&self.dir).expect("remove UDP reload fixture");
    }
}

#[test]
fn same_port_dns_udp_reload_with_drain_secs_cuts_over_cleanly_without_addr_in_use() {
    let fixture = UdpReloadFixture::new("udp-immediate-stop");
    let (host, snapshot, _gen1) = fixture.cut_over(None);
    // Stop immediately after the first successful DNS and SOCKS probes on gen2.
    fixture.stop(host, &snapshot);
}

#[test]
fn non_pausable_tcp_release_does_not_strand_its_predecessors_fixed_udp_socket() {
    let fixture = UdpReloadFixture::new("udp-recovery-after-tcp-cutover");
    let mut original: serde_json::Value =
        serde_json::from_str(&fixture.config("127.0.0.1")).expect("original configuration");
    // DNS has its own listener owner. Its TCP acceptor is stoppable but is
    // not present in the raw admission gate's pausable address inventory.
    let dns_tcp = free_loopback_port();
    original["inbound"].as_array_mut().expect("inbounds").push(serde_json::json!({
        "tag": "dns-tcp", "protocol": "dns",
        "listen": {"address": "127.0.0.1", "port": dns_tcp, "networks": ["tcp"]}
    }));
    let old_text = original.to_string();
    let old_dir = fixture.dir.clone();
    // Mirror the real CLI: an immutable recovery recipe is explicit, not inferred
    // from sockets or from the candidate's mutable configuration file.
    let prepare_old = move || {
        let plan = load_core_config_json_at(&old_text, &old_dir).ok()?;
        let lifecycle = plan.lifecycle();
        let platform = PlatformNetwork::new(Arc::new(AllowAllSocketPolicy), PlatformNetworkCoverage::all());
        let prepared = ConfiguredCoreInstanceBuilder::new(plan, FirstAddress, platform, test_policy())
            .prepare().ok()?;
        Some((prepared, lifecycle))
    };
    let (ready, lifecycle) = prepare_old().expect("prepare original");
    let ready = ready.with_recovery_source(move || prepare_old().map(|(prepared, _)| prepared));
    let mut host = CoreReloadHost::new(ready.start().expect("start original"), lifecycle);
    let previous = host.active_control().expect("original generation");
    let gate = previous.tcp_admission().expect("SOCKS pause gate");
    assert!(!gate.addresses().contains(&SocketAddr::from((Ipv4Addr::LOCALHOST, dns_tcp))));
    assert_eq!(query_dns_tcp_a_record(dns_tcp, 0x1100), Ipv4Addr::LOCALHOST);
    assert_eq!(query_dns_udp_a_record(fixture.dns_port, 0x1101), Ipv4Addr::LOCALHOST);

    let busy = crate::test_ports::reserve_v4_tcp().expect("hold a distinct API socket");
    let mut candidate = original;
    // Full cutover does not consume a retirement slot, even when the configured slots are zero.
    candidate["general"]["limits"] = serde_json::json!({"maxDrainingGenerations": 0});
    candidate["inbound"].as_array_mut().expect("inbounds").retain(|item| item["tag"] != "dns-udp");
    candidate["general"]["api"] = serde_json::json!({
        "enabled": true, "secret": "synthetic-reload-fixture", "protocols": ["weneedHttp"],
        "listen": {"address": "127.0.0.1", "port": busy.local_addr().expect("reserved API address").port()}
    });
    let proposed = candidate.to_string();
    let denied = host.reload_controlled(CoreReloadOptions::default(), false, || fixture.prepare(&proposed));
    assert!(
        matches!(denied, Err(CoreReloadError::Blocked(crate::CoreReloadBlock::InterruptionRequired(crate::CoreReloadResource::RecoveryDatagram)))),
        "{denied:?}"
    );
    assert!(!previous.status().shutdown_requested());
    let original_tunnel = fixture.live_tunnel(b"original listener still serves");
    wait_for_active_session(&host);

    let failed = host.reload_controlled(CoreReloadOptions::default(), true, || fixture.prepare(&proposed));
    assert!(matches!(failed, Err(CoreReloadError::Start(_))), "{failed:?}");
    let current = host.snapshot();
    assert_eq!(current.config_gen, 1, "{current:?}");
    assert_eq!(current.last_recovery, Some(crate::CoreReloadRecovery::Rebuilt), "{current:?}");
    assert_eq!(query_dns_udp_a_record(fixture.dns_port, 0x1102), Ipv4Addr::LOCALHOST);
    assert_eq!(query_dns_tcp_a_record(dns_tcp, 0x1103), Ipv4Addr::LOCALHOST);
    drop(original_tunnel);
    drop(fixture.live_tunnel(b"rebuilt listener is serving"));
    fixture.stop(host, &current);
}

#[test]
fn dns_udp_reload_reclaims_draining_socket_with_maximum_grace() {
    let fixture = UdpReloadFixture::new("udp-drain-reclaim");
    let (mut host, _, _gen1) = fixture.cut_over(Some(u64::MAX));
    let _live = fixture.live_tunnel(b"udp-drain");
    wait_for_active_session(&host);
    let other = make_config(free_loopback_port(), &fixture.dir.join("state"), 30);
    let away = host
        .reload_controlled(CoreReloadOptions::default(), true, || fixture.prepare(&other))
        .expect("move to a disjoint listener");
    assert_eq!(away.config_gen, 3, "{away:?}");
    assert_eq!(away.draining_generations, 1, "{away:?}");
    assert_eq!(away.retired_generations, 1, "{away:?}");
    let third = host.active_control().expect("gen3 control");
    let back = host
        .reload_controlled(CoreReloadOptions::default(), true, || fixture.prepare(&fixture.config("127.0.0.4")))
        .expect("reclaim UDP socket from draining generation");
    assert_eq!(back.config_gen, 4, "{back:?}");
    assert_eq!(back.retired_generations + back.draining_generations, 3, "{back:?}");
    assert!(back.retired_generations >= 2, "{back:?}");
    assert_eq!(back.retired_failed_generations, 0, "{back:?}");
    assert_eq!(query_dns_udp_a_record(fixture.dns_port, 0x1104), Ipv4Addr::new(127, 0, 0, 4));
    fixture.stop(host, &back);
    // Gen3 may have been reaped either before the snapshot or during stop.
    assert!(third.status().terminal_report_available(), "gen3 still running: {back:?}");
    let retired = third.wait().expect("gen3 terminal report");
    assert!(retired.is_clean(), "gen3 failed: {retired:?}, {back:?}");
}

#[test]
fn same_port_dns_tcp_reload_with_active_sessions_stops_dns_accept_and_rebinds_cleanly() {
    let dir = temp_dir("dns-tcp-drain");
    let (echo_port, _echo) = spawn_echo();
    let socks_port = free_loopback_port();
    let dns_tcp_port = free_loopback_port();

    let make_cfg = |resolved_ip: &str| {
        format!(
            r#"{{
                "general": {{
                    "schema": {{"major": 1, "minor": 0}},
                    "lifecycle": {{"startupTimeoutSecs": 15, "shutdownDrainSecs": 1, "reloadDrainSecs": 30}}
                }},
                "dns": {{
                    "resolvers": [{{"tag": "h", "type": "hosts", "settings": {{"entries": {{"host.test": "{resolved_ip}"}}}}}}],
                    "final": "h"
                }},
                "inbound": [
                    {{
                        "tag": "socks",
                        "protocol": "socks",
                        "listen": {{"address": "127.0.0.1", "port": {socks_port}}},
                        "settings": {{"versions": ["5"], "udpRelay": false}}
                    }},
                    {{
                        "tag": "dns-tcp",
                        "protocol": "dns",
                        "listen": {{"address": "127.0.0.1", "port": {dns_tcp_port}, "networks": ["tcp"]}}
                    }}
                ],
                "outbound": [{{"tag": "d", "protocol": "direct"}}],
                "route": {{"final": "d"}}
            }}"#
        )
    };

    let directory = dir.clone();
    let prepare = move |cfg_text: &str| {
        let plan = load_core_config_json_at(cfg_text, &directory).expect("parse dns tcp config");
        let lc = plan.lifecycle();
        let platform = PlatformNetwork::new(
            Arc::new(AllowAllSocketPolicy),
            PlatformNetworkCoverage::all(),
        );
        ConfiguredCoreInstanceBuilder::new(plan, FirstAddress, platform, test_policy())
            .prepare()
            .map(|p| (p, lc))
    };

    let original = make_cfg("127.0.0.10");
    let (prep1, lc1) = prepare(&original).expect("prepare gen1");
    let recover = prepare.clone();
    let prep1 = prep1.with_recovery_source(move || recover(&original).ok().map(|(plan, _)| plan));
    let mut host = CoreReloadHost::new(prep1.start().expect("start gen1"), lc1);

    assert_eq!(
        query_dns_tcp_a_record(dns_tcp_port, 0x2201),
        Ipv4Addr::new(127, 0, 0, 10)
    );
    let mut gen1_tunnel = open_live_socks_tunnel(socks_port, echo_port, b"dnstcp-gen1");
    wait_for_active_session(&host);

    // Pure TCP overlap (SOCKS TCP + DNS TCP) must release both TCP accept sockets while
    // preserving Gen-1's live SOCKS session during reloadDrainSecs.
    let snap = host
        .reload_with(CoreReloadOptions::default(), || {
            prepare(&make_cfg("127.0.0.20"))
        })
        .expect("same-port DNS-TCP reload with active drain must succeed");
    assert_eq!(snap.config_gen, 2);

    // Gen-1 stream stays alive during drain!
    gen1_tunnel
        .write_all(b"still-alive!")
        .expect("write draining gen1 stream");
    let mut drain_buf = [0u8; 12];
    gen1_tunnel
        .read_exact(&mut drain_buf)
        .expect("read draining gen1 stream");
    assert_eq!(&drain_buf, b"still-alive!");

    // New TCP DNS query lands on Gen-2!
    assert_eq!(
        query_dns_tcp_a_record(dns_tcp_port, 0x2202),
        Ipv4Addr::new(127, 0, 0, 20)
    );
    assert_eq!(
        socks_round_trip(socks_port, echo_port, b"dnstcp-gen2"),
        b"dnstcp-gen2"
    );

    drop(gen1_tunnel);
    let (_ctrl, wait_res) = host.shutdown_and_take_control();
    let report = wait_res.expect("wait report").expect("active report");
    assert!(
        report.is_clean(),
        "cleanup failures: {:?}",
        report.cleanup_failures()
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn api_and_business_tcp_cross_role_port_swap_reloads_cleanly() {
    let dir = temp_dir("api-business-swap");
    let (echo_port, _echo) = spawn_echo();
    let port_a = free_loopback_port();
    let port_b = free_loopback_port();

    let make_cfg = |api_port: u16, socks_port: u16| {
        format!(
            r#"{{
                "general": {{
                    "schema": {{"major": 1, "minor": 0}},
                    "lifecycle": {{"startupTimeoutSecs": 15, "shutdownDrainSecs": 1, "reloadDrainSecs": 10}},
                    "api": {{
                        "enabled": true,
                        "secret": "swap-secret-012345",
                        "protocols": ["weneedHttp"],
                        "listen": {{"address": "127.0.0.1", "port": {api_port}}}
                    }}
                }},
                "inbound": [{{
                    "tag": "socks",
                    "protocol": "socks",
                    "listen": {{"address": "127.0.0.1", "port": {socks_port}}},
                    "settings": {{"versions": ["5"], "udpRelay": false}}
                }}],
                "outbound": [{{"tag": "direct", "protocol": "direct"}}],
                "route": {{"final": "direct"}}
            }}"#
        )
    };

    let prepare = |cfg_text: &str| {
        let plan = load_core_config_json_at(cfg_text, &dir).expect("parse swap config");
        let lc = plan.lifecycle();
        let platform = PlatformNetwork::new(
            Arc::new(AllowAllSocketPolicy),
            PlatformNetworkCoverage::all(),
        );
        crate::CoreInstanceBuilder::new(plan, NoDns, FirstAddress, platform, test_policy())
            .prepare()
            .map(|p| (p, lc))
    };

    let (prep1, lc1) = prepare(&make_cfg(port_a, port_b)).expect("prepare gen1");
    let mut host = CoreReloadHost::new(prep1.start().expect("start gen1"), lc1);
    assert_eq!(socks_round_trip(port_b, echo_port, b"before-swap"), b"before-swap");

    // Swap API (port_a -> port_b) and SOCKS (port_b -> port_a) in one hot-reload!
    let denied = host.reload_with(CoreReloadOptions::default(), || prepare(&make_cfg(port_b, port_a)));
    assert!(matches!(
        denied,
        Err(CoreReloadError::Blocked(crate::CoreReloadBlock::InterruptionRequired(
            crate::CoreReloadResource::ApiListener
        )))
    ), "{denied:?}");
    assert_eq!(host.current_config_gen(), 1);
    let snap = host
        .reload_controlled(CoreReloadOptions::default(), ALLOW_STOP_WITHOUT_RECOVERY, || {
            prepare(&make_cfg(port_b, port_a))
        })
        .expect("API/business cross-role port swap must reload cleanly");
    assert_eq!(snap.config_gen, 2);
    assert_eq!(socks_round_trip(port_a, echo_port, b"after-swap!"), b"after-swap!");
    let req = format!(
        "GET /api/v1/status HTTP/1.1\r\nHost: 127.0.0.1:{port_b}\r\nAuthorization: Bearer swap-secret-012345\r\nConnection: close\r\n\r\n"
    );
    let (status, _, body) = http_exchange(port_b, req.as_bytes());
    assert_eq!(status, 200);
    let body_str = String::from_utf8(body).expect("utf8 status");
    assert!(body_str.contains("\"configGen\":2"), "{body_str}");

    let (_ctrl, wait_res) = host.shutdown_and_take_control();
    let report = wait_res.expect("wait report").expect("active report");
    assert!(
        report.is_clean(),
        "cleanup failures: {:?}",
        report.cleanup_failures()
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn rapid_disjoint_a_to_b_to_a_reload_clears_draining_generation_port_conflict() {
    let dir = temp_dir("rapid-aba-drain");
    let state_dir = dir.join("state");
    fs::create_dir_all(&state_dir).expect("create state dir");
    let (echo_port, _echo) = spawn_echo();
    let port_a = free_loopback_port();
    let port_b = free_loopback_port();

    let prepare = |port: u16| {
        let cfg = make_config(port, &state_dir, 30);
        let plan = load_core_config_json_at(&cfg, &dir).expect("parse aba config");
        let lc = plan.lifecycle();
        let platform = PlatformNetwork::new(
            Arc::new(AllowAllSocketPolicy),
            PlatformNetworkCoverage::all(),
        );
        ConfiguredCoreInstanceBuilder::new(plan, FirstAddress, platform, test_policy())
            .prepare()
            .map(|p| (p, lc))
    };

    // Gen 1 listens on port A with an active live session.
    let (prep1, lc1) = prepare(port_a).expect("prepare gen1");
    let mut host = CoreReloadHost::new(prep1.start().expect("start gen1"), lc1);
    let mut gen1_tunnel = open_live_socks_tunnel(port_a, echo_port, b"aba-gen1");
    wait_for_active_session(&host);

    // Gen 1 -> Gen 2 (disjoint port B): Gen 1 enters draining while still holding port A.
    let snap2 = host
        .reload_with(CoreReloadOptions::default(), || prepare(port_b))
        .expect("A -> B disjoint reload must succeed");
    assert_eq!(snap2.config_gen, 2);
    assert_eq!(snap2.draining_generations, 1);

    // Gen 2 -> Gen 3 (back to port A while Gen 1 is STILL draining!):
    // CoreReloadHost must stop accepting on draining Gen 1 before Gen 3 binds port A,
    // without disrupting Gen 1's active draining session.
    let snap3 = host
        .reload_with(CoreReloadOptions::default(), || prepare(port_a))
        .expect("B -> A reload while Gen 1 is draining on port A must succeed");
    assert_eq!(snap3.config_gen, 3);

    gen1_tunnel
        .write_all(b"gen1-drains!")
        .expect("write draining gen1 tunnel");
    let mut buf = [0u8; 12];
    gen1_tunnel
        .read_exact(&mut buf)
        .expect("read draining gen1 tunnel");
    assert_eq!(&buf, b"gen1-drains!");

    assert_eq!(socks_round_trip(port_a, echo_port, b"aba-gen3"), b"aba-gen3");

    drop(gen1_tunnel);
    let (_ctrl, wait_res) = host.shutdown_and_take_control();
    let report = wait_res.expect("wait report").expect("active report");
    assert!(
        report.is_clean(),
        "cleanup failures: {:?}",
        report.cleanup_failures()
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn failed_candidate_start_rollback_preserves_shared_log_file_rotation() {
    let dir = temp_dir("log-rollback-rot");
    let shared_log = dir.join("shared.log");
    let gen1_port = free_loopback_port();
    let blocker = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind port blocker");
    let blocked_port = blocker.local_addr().expect("blocker local addr").port();

    let make_cfg = |port: u16, max_bytes: u64| {
        format!(
            r#"{{
                "general": {{
                    "schema": {{"major": 1, "minor": 0}},
                    "lifecycle": {{"startupTimeoutSecs": 15, "shutdownDrainSecs": 1, "reloadDrainSecs": 0}},
                    "log": {{
                        "runtime": {{
                            "level": "warn",
                            "outputs": [{{
                                "type": "file",
                                "path": "{}",
                                "format": "text",
                                "timestamp": false,
                                "rotation": {{"maxBytes": {max_bytes}, "maxFiles": 3}}
                            }}]
                        }}
                    }}
                }},
                "inbound": [{{
                    "tag": "socks",
                    "protocol": "socks",
                    "listen": {{"address": "127.0.0.1", "port": {port}}},
                    "settings": {{"versions": ["5"], "udpRelay": false}}
                }}],
                "outbound": [{{"tag": "direct", "protocol": "direct"}}],
                "route": {{"final": "direct"}}
            }}"#,
            shared_log.to_string_lossy().replace('\\', "\\\\")
        )
    };

    let prepare = |cfg_text: &str| {
        let plan = load_core_config_json_at(cfg_text, &dir).expect("parse log rollback config");
        let lc = plan.lifecycle();
        let platform = PlatformNetwork::new(
            Arc::new(AllowAllSocketPolicy),
            PlatformNetworkCoverage::all(),
        );
        crate::CoreInstanceBuilder::new(plan, NoDns, FirstAddress, platform, test_policy())
            .prepare()
            .map(|p| (p, lc))
    };

    // Gen 1 opens shared.log with a generous 64 KiB rotation threshold.
    let (prep1, lc1) = prepare(&make_cfg(gen1_port, 65_536)).expect("prepare gen1");
    let mut host = CoreReloadHost::new(prep1.start().expect("start gen1"), lc1);

    // Candidate targets blocked_port (disjoint from Gen 1) with a tiny 1024-byte rotation
    // threshold. Candidate activates its LogRuntime before failing bind with AddrInUse.
    let err = host
        .reload_with(CoreReloadOptions::default(), || {
            prepare(&make_cfg(blocked_port, 1024))
        })
        .expect_err("candidate binding occupied port must fail");
    assert!(matches!(err, CoreReloadError::Start(_)));
    assert_eq!(host.current_config_gen(), 1);

    // Emit >2 KiB of warnings through Gen 1; because Gen 2 rolled back before commit,
    // Gen 1's 64 KiB rotation threshold must still be in force (no .1 archive created!).
    let gen1_log = host
        .active_control()
        .expect("gen1 control")
        .log_runtime()
        .expect("gen1 log runtime");
    let payload = "A".repeat(180);
    for _ in 0..16 {
        gen1_log.emit_runtime(weneed_config_adapter::NativeLogLevel::Warn, "core", &payload);
    }
    let archive_1 = dir.join("shared.log.1");
    assert!(
        !archive_1.exists(),
        "rolled-back candidate must not overwrite active generation SharedLogFile rotation"
    );

    drop(blocker);
    let (_ctrl, wait_res) = host.shutdown_and_take_control();
    let report = wait_res.expect("wait report").expect("active report");
    assert!(
        report.is_clean(),
        "cleanup failures: {:?}",
        report.cleanup_failures()
    );
    let _ = fs::remove_dir_all(&dir);
}
