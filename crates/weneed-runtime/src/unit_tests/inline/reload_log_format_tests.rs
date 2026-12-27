// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Exercise format cutover through the real reload coordinator and its retained log handles.
use super::{
    AllowAllSocketPolicy, CoreReloadError, CoreReloadHost, CoreReloadOptions, FirstAddress, NoDns,
    PlatformNetwork, PlatformNetworkCoverage, load_core_config_json_at, temp_dir, test_policy,
};
use std::{fs, sync::Arc};
use weneed_config_adapter::NativeLogLevel;

#[test]
fn log_format_changes_only_on_successful_reload_including_retained_writers() {
    let dir = temp_dir("log-format-handoff");
    let path = dir.join("shared.log");
    let prepare = |port, format: &str| {
        let input = serde_json::json!({
            "general":{"schema":{"major":1,"minor":0},
                "lifecycle":{"startupTimeoutSecs":15,"shutdownDrainSecs":1,"reloadDrainSecs":0},
                "log":{"runtime":{"level":"warn","outputs":[
                    {"type":"file","format":format,"timestamp":false,"path":"shared.log"}
                ]}}},
            "inbound":[{"tag":"socks","protocol":"socks","listen":{"address":"127.0.0.1","port":port},
                "settings":{"versions":["5"],"udpRelay":false}}],
            "outbound":[{"tag":"direct","protocol":"direct"}],"route":{"final":"direct"}
        });
        let plan = load_core_config_json_at(&input.to_string(), &dir).expect("parse shared log");
        let lifecycle = plan.lifecycle();
        let platform = PlatformNetwork::new(
            Arc::new(AllowAllSocketPolicy),
            PlatformNetworkCoverage::all(),
        );
        crate::CoreInstanceBuilder::new(plan, NoDns, FirstAddress, platform, test_policy())
            .prepare()
            .map(|prepared| (prepared, lifecycle))
    };
    let initial = crate::test_ports::reserve_v4_tcp().expect("initial port");
    let (prepared, lifecycle) =
        prepare(initial.local_addr().expect("port").port(), "text").expect("prepare initial core");
    drop(initial);
    let mut host = CoreReloadHost::new(prepared.start().expect("initial core"), lifecycle);
    let active = |host: &CoreReloadHost| {
        host.active_control()
            .expect("active core")
            .log_runtime()
            .expect("active writer")
    };
    let text = active(&host);
    let warn = NativeLogLevel::Warn;
    text.emit_runtime(warn, "core", "before-handoff");
    // A started candidate must remain invisible to old writers until state
    // promotion succeeds. Exercise the same rollback point as a failed promotion.
    let port = crate::test_ports::reserve_v4_tcp().expect("pre-promotion port");
    let (candidate, _) =
        prepare(port.local_addr().expect("port").port(), "json").expect("prepare staged logger");
    drop(port);
    let staged = candidate
        .start_for_reload()
        .expect("start without publishing");
    text.emit_runtime(warn, "core", "before-promotion");
    let discarded = staged.instance.shutdown().expect("discard staged core");
    assert!(discarded.is_clean(), "{discarded:?}");
    text.emit_runtime(warn, "core", "after-discard");
    let blocker = crate::test_ports::reserve_v4_tcp().expect("block candidate bind");
    let occupied_port = blocker.local_addr().expect("blocked port").port();
    let failed = host
        .reload_with(CoreReloadOptions::default(), || prepare(occupied_port, "json"))
        .expect_err("binding an occupied port must roll back");
    assert!(matches!(failed, CoreReloadError::Start(_)), "{failed:?}");
    assert_eq!(host.current_config_gen(), 1);
    text.emit_runtime(warn, "core", "after-rollback");
    let reload = |host: &mut CoreReloadHost, format: &str| {
        let held = crate::test_ports::reserve_v4_tcp().expect("reserve candidate");
        let port = held.local_addr().expect("candidate address").port();
        host.reload_with(CoreReloadOptions::default(), || {
            let candidate = prepare(port, format);
            drop(held);
            candidate
        })
        .expect("commit log format");
    };
    reload(&mut host, "json");
    let json = active(&host);
    text.emit_runtime(warn, "core", "old-after-json");
    json.emit_runtime(warn, "core", "new-after-json");
    let failed = host
        .reload_with(CoreReloadOptions::default(), || prepare(occupied_port, "text"))
        .expect_err("failed inverse handoff");
    assert!(matches!(failed, CoreReloadError::Start(_)), "{failed:?}");
    text.emit_runtime(warn, "core", "old-after-failed-text");
    json.emit_runtime(warn, "core", "new-after-failed-text");
    reload(&mut host, "text");
    json.emit_runtime(warn, "core", "json-after-text");
    active(&host).emit_runtime(warn, "core", "final-text");
    let (_control, result) = host.shutdown_and_take_control();
    let report = result.expect("join core").expect("active core report");
    assert!(report.is_clean(), "{:?}", report.cleanup_failures());
    let data = fs::read_to_string(&path).expect("read shared log");
    for marker in [
        "before-handoff",
        "before-promotion",
        "after-discard",
        "after-rollback",
        "json-after-text",
        "final-text",
    ] {
        assert_eq!(
            data.lines()
                .filter(|s| s.ends_with(&format!(" [core] {marker}")))
                .count(),
            1,
            "{marker}: {data}"
        );
    }
    for marker in [
        "old-after-json",
        "new-after-json",
        "old-after-failed-text",
        "new-after-failed-text",
    ] {
        let matching: Vec<_> = data.lines().filter(|s| s.contains(marker)).collect();
        assert_eq!(matching.len(), 1, "{marker}: {data}");
        let record: serde_json::Value = serde_json::from_str(matching[0])
            .unwrap_or_else(|err| panic!("invalid shared JSON for {marker}: {err}, {data}"));
        assert_eq!(record["msg"], marker);
    }
    drop((json, text, blocker));
    fs::remove_dir_all(dir).expect("remove reload fixture");
}
