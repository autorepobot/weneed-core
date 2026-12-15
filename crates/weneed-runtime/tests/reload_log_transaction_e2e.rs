// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Dedicated process-isolated integration test verifying that `prepare()` and
//! rolled-back candidate `start()` calls never clobber the process-wide
//! `ACTIVE_LOG_RUNTIME` handle used by global runtime warnings.

use std::fs;
use std::net::{Ipv4Addr, TcpListener};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use weneed_config_adapter::load_core_config_json_at;
use weneed_routing_core::{DomainName, FirstAddress, ResolveError, ResolveQuery, Resolver};
use weneed_runtime::log_runtime::emit_global_runtime_warn;
use weneed_runtime::{
    AllowAllSocketPolicy, CoreHostPolicy, CoreInstanceBuilder, CoreReloadError, CoreReloadHost,
    CoreReloadOptions, PlatformNetwork, PlatformNetworkCoverage, SocksHandshakePolicy,
    SocksListenerPolicy, SocksSessionPolicy,
};

struct NoDns;
impl Resolver for NoDns {
    fn lookup(
        &self,
        _: &DomainName,
        _: ResolveQuery,
    ) -> Result<Vec<std::net::IpAddr>, ResolveError> {
        Err(ResolveError::failed("no dns"))
    }
}

fn test_policy() -> CoreHostPolicy {
    let poll = Duration::from_millis(10);
    let handshake = SocksHandshakePolicy::new(Duration::from_secs(2), poll).expect("handshake");
    let session = SocksSessionPolicy::new(handshake, Duration::from_secs(3), poll).expect("session");
    let listener =
        SocksListenerPolicy::new(16, 16, poll, Duration::from_secs(6), session).expect("listener");
    CoreHostPolicy::new(8, listener, poll, poll, Duration::from_secs(10)).expect("host policy")
}

fn free_tcp_port() -> u16 {
    TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .expect("bind ephemeral port")
        .local_addr()
        .expect("local addr")
        .port()
}

fn make_log_cfg(port: u16, log_path: &Path) -> String {
    format!(
        r#"{{
            "general": {{
                "schema": {{"major": 1, "minor": 0}},
                "lifecycle": {{"startupTimeoutSecs": 15, "shutdownDrainSecs": 1, "reloadDrainSecs": 0}},
                "log": {{
                    "runtime": {{
                        "level": "warn",
                        "outputs": [{{"type": "file", "path": "{}", "format": "text", "timestamp": false}}]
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
        log_path.to_string_lossy().replace('\\', "\\\\")
    )
}

#[test]
fn failed_prepare_and_start_never_hijack_active_global_log_runtime() {
    let uniq = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "weneed-reload-log-tx-{}-{uniq}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");

    let gen1_log = dir.join("gen1.log");
    let prep_only_log = dir.join("prep_only.log");
    let failed_start_log = dir.join("failed_start.log");
    let gen2_log = dir.join("gen2.log");

    let gen1_port = free_tcp_port();
    let prep_only_port = free_tcp_port();
    let blocker = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind blocker");
    let blocked_port = blocker.local_addr().expect("blocker addr").port();
    let gen2_port = free_tcp_port();

    let prepare = |port: u16, path: &Path| {
        let cfg = make_log_cfg(port, path);
        let plan = load_core_config_json_at(&cfg, &dir).expect("parse config");
        let lc = plan.lifecycle();
        let platform = PlatformNetwork::new(
            Arc::new(AllowAllSocketPolicy),
            PlatformNetworkCoverage::all(),
        );
        CoreInstanceBuilder::new(plan, NoDns, FirstAddress, platform, test_policy())
            .prepare()
            .map(|p| (p, lc))
    };

    // 1. Start Gen 1 -> ACTIVE_LOG_RUNTIME points to gen1.log.
    let (prep1, lc1) = prepare(gen1_port, &gen1_log).expect("prepare gen1");
    let mut host = CoreReloadHost::new(prep1.start().expect("start gen1"), lc1);
    emit_global_runtime_warn("core", "marker-initial-gen1");

    // 2. Preparing (and dropping) an unstarted candidate must NOT create its file or
    //    overwrite ACTIVE_LOG_RUNTIME.
    let (unstarted_prep, _) = prepare(prep_only_port, &prep_only_log).expect("prepare candidate");
    emit_global_runtime_warn("core", "marker-during-prepared-candidate");
    drop(unstarted_prep);
    assert!(
        !prep_only_log.exists(),
        "prepare() alone must not create candidate log files"
    );
    emit_global_runtime_warn("core", "marker-after-dropped-prepared-candidate");

    // 3. Reloading to a candidate that activates its LogRuntime and then fails start()
    //    must roll back without overwriting ACTIVE_LOG_RUNTIME.
    let start_err = host
        .reload_with(CoreReloadOptions::default(), || {
            prepare(blocked_port, &failed_start_log)
        })
        .expect_err("candidate on blocked port must fail start");
    assert!(matches!(start_err, CoreReloadError::Start(_)));
    emit_global_runtime_warn("core", "marker-after-failed-start-rollback");

    // 4. Reloading to a healthy Gen 2 commits ACTIVE_LOG_RUNTIME to gen2.log.
    let snap2 = host
        .reload_with(CoreReloadOptions::default(), || prepare(gen2_port, &gen2_log))
        .expect("healthy gen2 reload must succeed");
    assert_eq!(snap2.config_gen, 2);
    emit_global_runtime_warn("core", "marker-after-gen2-commit");

    drop(blocker);
    let (_ctrl, wait_res) = host.shutdown_and_take_control();
    let report = wait_res.expect("wait report").expect("active report");
    assert!(
        report.is_clean(),
        "cleanup failures: {:?}",
        report.cleanup_failures()
    );

    let gen1_text = fs::read_to_string(&gen1_log).expect("read gen1 log");
    for marker in [
        "marker-initial-gen1",
        "marker-during-prepared-candidate",
        "marker-after-dropped-prepared-candidate",
        "marker-after-failed-start-rollback",
    ] {
        assert!(
            gen1_text.contains(marker),
            "expected {marker} in gen1.log, got:\n{gen1_text}"
        );
    }
    assert!(
        !gen1_text.contains("marker-after-gen2-commit"),
        "post-commit warning must not stay on gen1.log"
    );

    let gen2_text = fs::read_to_string(&gen2_log).expect("read gen2 log");
    assert!(
        gen2_text.contains("marker-after-gen2-commit"),
        "expected post-commit warning in gen2.log, got:\n{gen2_text}"
    );
    let _ = fs::remove_dir_all(&dir);
}
