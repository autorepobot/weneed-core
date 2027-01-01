// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Real desktop backends over in-memory command runners only.
use super::*;

#[path = "macos_rollback.rs"]
mod macos_rollback;

#[path = "desktop_inverse_tests.rs"]
mod desktop_inverse;

fn plan(protocol: &str, port: u16) -> NativeSystemProxyPlan {
    plan_for(TunHostPlatform::Linux, protocol, port)
}

pub(super) fn plan_for(platform: TunHostPlatform, protocol: &str, port: u16) -> NativeSystemProxyPlan {
    let mut config = serde_json::json!({
        "general": {
            "schema": { "major": 1, "minor": 0 },
            "systemProxy": {"enabled": true, "inbound": "local", "bypass": ["localhost"]}
        },
        "inbound": [{
            "tag": "local", "protocol": protocol,
            "listen": { "address": "127.0.0.1", "port": port }
        }],
        "outbound": [{"tag":"direct", "protocol":"direct"}],
        "route": {"final":"direct"}
    });
    if protocol == "socks" {
        config["inbound"][0]["settings"] = serde_json::json!({"versions":["5"], "udpRelay":false});
    }
    parse_native_config_json_for_platform(&config.to_string(), None, platform)
        .expect("test proxy configuration")
        .system_proxy()
        .expect("system proxy")
        .clone()
}

struct Services {
    names: String,
    system: Arc<MockMacOsRunner>,
}

impl CommandRunner for Services {
    fn store_identity(&self) -> crate::system_proxy::ProxyStore<'_> {
        self.system.store_identity()
    }

    fn env_var(&self, _name: &str) -> Option<String> {
        None
    }
    fn run(&self, name: &str, args: &[&str]) -> io::Result<CmdOutput> {
        if args == ["-listallnetworkservices"] {
            return Ok(CmdOutput {
                success: true,
                stdout: self.names.clone(),
                ..Default::default()
            });
        }
        self.system.run(name, args)
    }
}

fn apple(host: &Arc<MockMacOsRunner>, order: &str) -> Arc<dyn DesktopKvBackend> {
    let runner = Services {
        names: order.into(),
        system: Arc::clone(host),
    };
    Arc::new(
        MacOsNetworkSetupBackend::discover(Arc::new(runner))
            .expect("simulated network services")
            .expect("active services"),
    )
}

fn take_over(
    old: &mut SystemProxyGuard,
    backend: Arc<dyn DesktopKvBackend>,
    next: &NativeSystemProxyPlan,
) -> SystemProxyGuard {
    let slot = old.handoff_handle().expect("predecessor slot");
    let mut scope = enter_system_proxy_handoff(Some(&slot));
    let new = SystemProxyGuard::apply_with_kv_backend(next, backend, None).expect("candidate");
    scope.mark_adopted(new.handoff_handle().as_ref());
    old.restore();
    drop(scope);
    new
}

struct ConcurrentEdit(Arc<MockLinuxRunner>);

impl CommandRunner for ConcurrentEdit {
    fn store_identity(&self) -> crate::system_proxy::ProxyStore<'_> {
        self.0.store_identity()
    }

    fn env_var(&self, key: &str) -> Option<String> {
        self.0.env_var(key)
    }

    fn run(&self, program: &str, args: &[&str]) -> io::Result<CmdOutput> {
        if program == "kwriteconfig6" && args.windows(2).any(|v| v == ["--key", "httpsProxy"]) {
            self.0
                .kde
                .lock()
                .expect("desktop fixture")
                .insert("httpProxy".into(), "external".into());
            return Err(io::Error::other("final setting failed"));
        }
        self.0.run(program, args)
    }
}

#[test]
fn a_concurrent_edit_survives_an_interrupted_desktop_transaction() {
    let runner = Arc::new(MockLinuxRunner::kde());
    let backend = LinuxDesktopProxyBackend::discover(Arc::new(ConcurrentEdit(Arc::clone(&runner))))
        .expect("KDE backend");
    let result =
        SystemProxyGuard::apply_with_kv_backend(&plan("http", 18080), Arc::new(backend), None);
    assert!(result.is_err());
    let state = runner.kde.lock().expect("read after rollback").clone();
    assert_eq!(state.get("httpProxy").map(String::as_str), Some("external"));
    assert_eq!(state.get("ProxyType").map(String::as_str), Some("0"));
    assert!(!state.contains_key("httpsProxy"));
}

#[test]
fn switching_desktop_protocols_releases_removed_keys_and_preserves_external_changes() {
    let runner = Arc::new(MockLinuxRunner::kde());
    let backend: Arc<dyn DesktopKvBackend> =
        Arc::new(LinuxDesktopProxyBackend::discover(runner.clone()).expect("KDE backend"));
    let mut active =
        SystemProxyGuard::apply_with_kv_backend(&plan("http", 18080), backend.clone(), None)
            .expect("HTTP");
    runner
        .kde
        .lock()
        .expect("state")
        .insert("httpsProxy".into(), "external".into());
    let mut next = take_over(&mut active, backend, &plan("socks", 10808));
    let state = runner.kde.lock().expect("state").clone();
    next.restore();
    {
        assert!(
            !state.contains_key("httpProxy"),
            "removed HTTP entry is still managed"
        );
        assert_eq!(
            state.get("httpsProxy").map(String::as_str),
            Some("external")
        );
        assert!(state.contains_key("socksProxy"));
    }
    let state = runner.kde.lock().expect("state");
    assert!(!state.contains_key("socksProxy"));
    assert_eq!(
        state.get("httpsProxy").map(String::as_str),
        Some("external")
    );
}

#[test]
fn service_order_cannot_move_one_network_baseline_to_another() {
    let runner = Arc::new(MockMacOsRunner::new());
    let initial = {
        let mut bypass = runner.bypass.lock().expect("bypass");
        bypass.insert("Lab: wired".into(), vec!["lab.example".into()]);
        bypass.clone()
    };
    let mut active = SystemProxyGuard::apply_with_kv_backend(
        &plan("http", 18080),
        apple(&runner, "Wi-Fi\nLab: wired\n"),
        None,
    )
    .expect("HTTP");
    let mut next = take_over(
        &mut active,
        apple(&runner, "Lab: wired\nWi-Fi\n"),
        &plan("http", 18081),
    );
    next.restore();
    assert_eq!(*runner.bypass.lock().expect("restored bypass"), initial);
}

#[test]
fn a_failed_state_change_does_not_leave_a_partially_written_address() {
    for (protocol, command, key) in [
        ("http", "-setwebproxystate", "Wi-Fi:web"),
        ("http", "-setsecurewebproxystate", "Wi-Fi:secureweb"),
        ("socks", "-setsocksfirewallproxystate", "Wi-Fi:socks"),
    ] {
        let runner = Arc::new(MockMacOsRunner::new());
        let original = (true, String::from("original.example"), 9123);
        runner
            .state
            .lock()
            .expect("initial service")
            .insert(key.into(), original.clone());
        *runner.fail_on.lock().expect("injection") = Some(command);
        let failure = SystemProxyGuard::apply_with_kv_backend(
            &plan(protocol, 18080),
            apple(&runner, "Wi-Fi\n"),
            None,
        );
        let error = failure.err().expect("state command must fail");
        assert!(error.to_string().contains(command), "{error}");
        assert_eq!(
            runner.state.lock().expect("service").get(key),
            Some(&original)
        );
        assert_eq!(
            runner
                .bypass
                .lock()
                .expect("bypass")
                .get("Wi-Fi")
                .expect("service"),
            &["*.company.lan"]
        );
    }
}

#[test]
fn removing_a_service_cannot_apply_its_previous_settings_to_a_replacement() {
    let runner = Arc::new(MockMacOsRunner::new());
    runner
        .bypass
        .lock()
        .expect("new bypass")
        .insert("Wired".into(), vec!["new.example".into()]);
    let mut old = SystemProxyGuard::apply_with_kv_backend(
        &plan("http", 18180),
        apple(&runner, "Wi-Fi\n"),
        None,
    )
    .expect("original service");
    runner.cmds.lock().expect("commands").clear();
    let mut new = take_over(&mut old, apple(&runner, "Wired\n"), &plan("socks", 18181));
    new.restore();
    assert_eq!(
        runner
            .bypass
            .lock()
            .expect("restored")
            .get("Wired")
            .expect("new entry"),
        &["new.example"]
    );
    assert!(
        runner
            .cmds
            .lock()
            .expect("new commands")
            .iter()
            .all(|s| !s.contains("Wi-Fi"))
    );
}

#[test]
fn a_committed_switch_does_not_reacquire_an_externally_edited_key() {
    let runner = Arc::new(MockLinuxRunner::kde());
    let backend: Arc<dyn DesktopKvBackend> =
        Arc::new(LinuxDesktopProxyBackend::discover(runner.clone()).expect("KDE backend"));
    let mut old =
        SystemProxyGuard::apply_with_kv_backend(&plan("http", 18080), backend.clone(), None)
            .expect("HTTP");
    runner
        .kde
        .lock()
        .expect("KDE")
        .insert("httpProxy".into(), "external".into());
    let mut socks = take_over(&mut old, backend.clone(), &plan("socks", 10808));
    let mut new = take_over(&mut socks, backend, &plan("http", 18081));
    new.restore();
    assert_eq!(
        runner
            .kde
            .lock()
            .expect("restored")
            .get("httpProxy")
            .map(String::as_str),
        Some("external")
    );
}

#[test]
fn dropping_an_uncommitted_protocol_switch_restores_the_running_mapping() {
    let runner = Arc::new(MockLinuxRunner::kde());
    let backend: Arc<dyn DesktopKvBackend> =
        Arc::new(LinuxDesktopProxyBackend::discover(runner.clone()).expect("KDE backend"));
    let mut active =
        SystemProxyGuard::apply_with_kv_backend(&plan("http", 18080), backend.clone(), None)
            .expect("HTTP");
    let slot = active.handoff_handle().expect("active");
    let before = runner.kde.lock().expect("KDE values").clone();
    let scope = enter_system_proxy_handoff(Some(&slot));
    let next = SystemProxyGuard::apply_with_kv_backend(&plan("socks", 10808), backend, None)
        .expect("SOCKS");
    drop(next);
    drop(scope);
    let rolled_back = runner.kde.lock().expect("KDE values").clone();
    active.restore();
    assert_eq!(rolled_back, before);
}

#[test]
fn candidate_rollback_restores_external_values_captured_before_takeover() {
    let runner = Arc::new(MockLinuxRunner::kde());
    let backend: Arc<dyn DesktopKvBackend> =
        Arc::new(LinuxDesktopProxyBackend::discover(runner.clone()).expect("KDE backend"));
    let mut active =
        SystemProxyGuard::apply_with_kv_backend(&plan("http", 18080), backend.clone(), None)
            .expect("HTTP");
    let slot = active.handoff_handle().expect("active");
    runner
        .kde
        .lock()
        .expect("KDE values")
        .insert("httpProxy".into(), "external".into());
    let before = runner.kde.lock().expect("KDE values").clone();
    let scope = enter_system_proxy_handoff(Some(&slot));
    let next = SystemProxyGuard::apply_with_kv_backend(&plan("http", 18081), backend, None)
        .expect("candidate");
    drop(next);
    drop(scope);
    let rolled_back = runner.kde.lock().expect("KDE values").clone();
    active.restore();
    assert_eq!(rolled_back, before);
    assert_eq!(
        runner
            .kde
            .lock()
            .expect("restored")
            .get("httpProxy")
            .map(String::as_str),
        Some("external")
    );
}
