// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Local snapshots must follow the configured name and keep the last valid rules on error.

use super::{
    Arc, CancellationToken, CoreConfigPlan, Duration, Ipv4Addr, LiveRuleSet, Path,
    PreparedRuleSets, RuleSetManager, TempDirGuard, Truth, eval_live, free_loopback_port, fs, json,
    parse_plan, socks_inbound, test_platform,
};
use crate::{EventBus, EventDelivery, EventSubscription};
use std::io::Write as _;

const FIRST: &[u8] = b"198.51.100.0/24\n";
const NEXT: &[u8] = b"198.51.101.0/24\n";

fn plan(path: &Path) -> CoreConfigPlan {
    parse_plan(&json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "ruleSets": [{"tag": "loc", "type": "local", "settings": {
            "path": path.to_string_lossy(), "format": "textIp",
            "maxSizeBytes": 128, "autoReload": true
        }}],
        "inbound": [socks_inbound("socks", free_loopback_port(), None)],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {
            "final": "direct",
            "rules": [{"when": {"ruleSet": ["loc"]}, "action": {"type": "route", "outbound": "direct"}}]
        }
    }))
}

#[test]
fn configured_digest_matches_runtime_hash_at_padding_boundaries() {
    let dir = TempDirGuard::new("rule-hash");
    let path = dir.path().join("ips");
    for length in [55, 56, 63, 64, 65, 119, 120, 127, 128] {
        let mut bytes = FIRST.to_vec();
        bytes.resize(length, b'\n');
        replace(&path, &bytes, None);
        let config = plan(&path);
        let local = &config.rule_sets().expect("local rule sets").local_reloads[0];
        assert_eq!(
            local.initial_sha256,
            super::sha256_bytes(&bytes),
            "size {length}"
        );
    }
}

fn replace(path: &Path, data: &[u8], modified: Option<std::time::SystemTime>) {
    let candidate = path.with_extension("pending");
    let mut file = fs::File::create_new(&candidate).expect("create sibling rule file");
    file.write_all(data).expect("stage rule bytes");
    if let Some(time) = modified {
        file.set_modified(time).expect("set matching timestamp");
    }
    drop(file);
    fs::rename(candidate, path).expect("publish a complete rule file");
}

fn start(plan: &CoreConfigPlan) -> (RuleSetManager, Arc<LiveRuleSet>, EventSubscription) {
    let mut prepared = PreparedRuleSets::from_config(plan, &test_platform(), None, None)
        .expect("prepare rule set")
        .expect("local worker");
    let bus = Arc::new(EventBus::new());
    let events = bus.subscribe(None);
    prepared.attach_event_bus(bus);
    let (mgr, _) = RuleSetManager::start(prepared, None, CancellationToken::new())
        .expect("start local reload");
    let live = Arc::clone(&plan.rule_sets().expect("rule sets").local_reloads[0].live);
    (mgr, live, events)
}

fn check_active(live: &Arc<LiveRuleSet>, first: bool) {
    for (suffix, matches) in [(100, first), (101, !first)] {
        let truth = eval_live(live, Ipv4Addr::new(198, 51, suffix, 5));
        assert_eq!(truth, if matches { Truth::True } else { Truth::False });
    }
}

async fn next(events: &mut EventSubscription, expected: &str) {
    let msg = tokio::time::timeout(Duration::from_secs(40), events.next())
        .await
        .expect("bounded local update notification");
    let EventDelivery::Event(record) = msg else {
        panic!("expected {expected}, received {msg:?}");
    };
    assert_eq!(record.kind, expected, "{}", record.data_json);
    if expected == "ruleSetReloadFailed" {
        assert!(record.data_json.contains("\"retainedPrevious\":true"));
    }
}

#[test]
fn local_change_between_parse_and_worker_start_is_applied_before_ready() {
    let dir = TempDirGuard::new("startup");
    let path = dir.path().join("ips");
    replace(&path, FIRST, None);
    let plan = plan(&path);
    let time = path
        .metadata()
        .expect("initial file")
        .modified()
        .expect("mtime");
    replace(&path, NEXT, Some(time));
    let (mgr, live, _) = start(&plan);
    check_active(&live, false);
    assert_eq!(
        mgr.finish().expect("join local rule worker").local_reloads,
        1
    );
}

#[tokio::test]
async fn local_auto_reload_updates_and_preserves_on_invalid_or_oversized() {
    let dir = TempDirGuard::new("local");
    let path = dir.path().join("local-ips.txt");
    replace(&path, FIRST, None);
    let (mgr, live, mut events) = start(&plan(&path));
    check_active(&live, true);
    for invalid in [&b"invalid-cidr\n"[..], &[b'X'; 129]] {
        replace(&path, invalid, None);
        next(&mut events, "ruleSetReloadFailed").await;
        check_active(&live, true);
    }
    fs::remove_file(&path).expect("remove current test snapshot");
    next(&mut events, "ruleSetReloadFailed").await;
    check_active(&live, true);
    replace(&path, NEXT, None);
    next(&mut events, "ruleSetReloadCommitted").await;
    check_active(&live, false);
    let snapshot = mgr.finish().expect("join local rule worker");
    assert_eq!(snapshot.local_reloads, 1);
    assert_eq!(snapshot.reload_failures, 3);
}

#[tokio::test]
async fn replacement_preserving_size_and_modification_time_is_not_missed() {
    let dir = TempDirGuard::new("replacement");
    let path = dir.path().join("ips");
    replace(&path, FIRST, None);
    let time = path
        .metadata()
        .expect("initial file")
        .modified()
        .expect("mtime");
    let (mgr, live, mut events) = start(&plan(&path));
    replace(&path, NEXT, Some(time));
    next(&mut events, "ruleSetReloadCommitted").await;
    check_active(&live, false);
    assert_eq!(
        mgr.finish().expect("join local rule worker").local_reloads,
        1
    );
}

// On Windows, directory junctions provide an actual redirected parent even
// when the CI account has no SeCreateSymbolicLinkPrivilege.
#[cfg(windows)]
fn link(target: &Path, alias: &Path) -> std::io::Result<()> {
    use std::os::windows::process::CommandExt as _;
    use std::process::Command;

    if let Err(error) = std::os::windows::fs::symlink_dir(target, alias) {
        if error.raw_os_error() != Some(1314) {
            return Err(error);
        }
        let shell = std::env::var_os("SystemRoot")
            .map(std::path::PathBuf::from)
            .ok_or_else(|| std::io::Error::other("missing Windows system root"))?
            .join(r"System32\WindowsPowerShell\v1.0\powershell.exe");
        let output = Command::new(shell)
            .creation_flags(0x0800_0000) // CREATE_NO_WINDOW
            .args(["-NoProfile", "-NonInteractive", "-Command",
                "New-Item -ItemType Junction -Path $env:TEST_ALIAS -Target $env:TEST_TARGET -ErrorAction Stop | Out-Null"])
            .env("TEST_TARGET", target)
            .env("TEST_ALIAS", alias)
            .output()?;
        if !output.status.success() {
            return Err(std::io::Error::other(
                String::from_utf8_lossy(&output.stderr).into_owned(),
            ));
        }
    }
    Ok(())
}

#[cfg(any(unix, windows))]
#[tokio::test]
async fn switching_the_configured_directory_link_uses_the_new_target() {
    #[cfg(unix)]
    use std::os::unix::fs::symlink as link;

    let dir = TempDirGuard::new("link");
    let first = dir.path().join("first");
    let second = dir.path().join("second");
    let active = dir.path().join("active");
    fs::create_dir(&first).expect("first directory");
    fs::create_dir(&second).expect("next directory");
    replace(&first.join("ips"), FIRST, None);
    replace(&second.join("ips"), NEXT, None);
    link(&first, &active).expect("create initial directory link");
    let (mgr, live, mut events) = start(&plan(&active.join("ips")));
    let pending = dir.path().join("pending");
    link(&second, &pending).expect("create next directory link");
    #[cfg(windows)]
    {
        fs::remove_dir(&active).expect("unlink current directory alias");
        next(&mut events, "ruleSetReloadFailed").await;
        check_active(&live, true);
    }
    fs::rename(pending, active).expect("replace directory alias");
    next(&mut events, "ruleSetReloadCommitted").await;
    check_active(&live, false);
    assert_eq!(
        mgr.finish().expect("join local rule worker").local_reloads,
        1
    );
}

#[tokio::test]
async fn shared_mmdb_publishes_both_selectors_and_keeps_old_readers_valid() {
    let directory = TempDirGuard::new("mmdb");
    let file = directory.path().join("networks.mmdb");
    let ip = Ipv4Addr::new(198, 51, 100, 17);
    let original = crate::mmdb_fixture::ipv4_asn(ip, 64512, "Example");
    let revised = crate::mmdb_fixture::ipv4_asn(ip, 64513, "Example");
    assert_eq!(original.len(), revised.len());
    replace(&file, &original, None);
    let stamp = fs::metadata(&file)
        .expect("metadata")
        .modified()
        .expect("timestamp");
    let source = |tag: &str, selection: &str| {
        json!({
            "tag":tag,"type":"local","settings":{
                "path":file,"format":"mmdb","select":selection,"autoReload":true
            }
        })
    };
    let plan = parse_plan(&json!({
        "general":{"schema":{"major":1,"minor":0}},
        "ruleSets":[source("old","AS64512"),source("new","AS64513")],
        "inbound":[socks_inbound("s",free_loopback_port(),None)],
        "outbound":[{"tag":"exit","protocol":"direct"}],
        "route":{"final":"exit","rules":[
            {"when":{"ruleSet":["old","new"]},"action":{"type":"route","outbound":"exit"}}
        ]}
    }));
    let (manager, first, mut events) = start(&plan);
    let second = &plan.rule_sets().expect("sources").local_reloads[1].live;
    assert_eq!(eval_live(&first, ip), Truth::True);
    assert_eq!(eval_live(second, ip), Truth::False);
    let previous = first.snapshot_condition().expect("loaded original");
    replace(&file, b"incomplete", None);
    for _ in 0..2 {
        next(&mut events, "ruleSetReloadFailed").await;
    }
    assert_eq!((first.version(), second.version()), (1, 1));
    assert_eq!(eval_live(&first, ip), Truth::True);
    replace(&file, &revised, Some(stamp));
    for _ in 0..2 {
        next(&mut events, "ruleSetReloadCommitted").await;
    }
    assert_eq!((first.version(), second.version()), (2, 2));
    assert_eq!(eval_live(&first, ip), Truth::False);
    assert_eq!(eval_live(second, ip), Truth::True);
    let old = previous.evaluate(&super::MatchTarget::flow(&super::target_ip(ip)));
    assert_eq!(old, Truth::True);
    let report = manager.finish().expect("join MMDB worker");
    assert_eq!((report.reload_failures, report.local_reloads), (2, 2));
}
