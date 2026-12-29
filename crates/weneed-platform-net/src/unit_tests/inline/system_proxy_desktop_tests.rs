// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use std::collections::HashMap;
use weneed_config_adapter::{TunHostPlatform, parse_native_config_json_for_platform};

struct MockMacOsRunner {
    services_out: String,
    fail_on: Mutex<Option<&'static str>>,
    edit_after_web_off: Mutex<Option<(bool, String, u16)>>,
    state: Mutex<HashMap<String, (bool, String, u16)>>,
    bypass: Mutex<HashMap<String, Vec<String>>>,
    cmds: Mutex<Vec<String>>,
}

impl MockMacOsRunner {
    fn new() -> Self {
        let mut st = HashMap::new();
        st.insert("Wi-Fi:web".into(), (false, String::new(), 0));
        st.insert("Wi-Fi:secureweb".into(), (false, String::new(), 0));
        st.insert("Wi-Fi:socks".into(), (false, String::new(), 0));
        let mut bp = HashMap::new();
        bp.insert("Wi-Fi".into(), vec!["*.company.lan".to_owned()]);
        Self {
            services_out: "An asterisk (*) denotes that a network service is disabled.\nWi-Fi\n*Bluetooth PAN\n".into(),
            fail_on: Mutex::new(None),
            edit_after_web_off: Mutex::new(None),
            state: Mutex::new(st),
            bypass: Mutex::new(bp),
            cmds: Mutex::new(Vec::new()),
        }
    }
}

impl CommandRunner for MockMacOsRunner {
    fn env_var(&self, _name: &str) -> Option<String> {
        None
    }

    fn run(&self, program: &str, args: &[&str]) -> io::Result<CmdOutput> {
        assert_eq!(program, "networksetup");
        self.cmds.lock().unwrap().push(args.join(" "));
        let web_off_edit = if matches!(args, ["-setwebproxystate", _, "off"]) {
            self.edit_after_web_off.lock().unwrap().take()
        } else {
            None
        };
        if let Some(flag) = *self.fail_on.lock().unwrap()
            && args.first().copied() == Some(flag)
        {
            if let (["-setwebproxystate", svc, "off"], Some(edit)) = (args, web_off_edit) {
                self.state.lock().unwrap().insert(format!("{svc}:web"), edit);
            }
            return Ok(CmdOutput {
                success: false,
                stdout: String::new(),
                stderr: format!("injected failure on {flag}"),
            });
        }
        match args {
            ["-listallnetworkservices"] => Ok(CmdOutput {
                success: true,
                stdout: self.services_out.clone(),
                stderr: String::new(),
            }),
            ["-getwebproxy" | "-getsecurewebproxy" | "-getsocksfirewallproxy", svc] => {
                let kind = match args[0] {
                    "-getwebproxy" => "web",
                    "-getsecurewebproxy" => "secureweb",
                    _ => "socks",
                };
                let map = self.state.lock().unwrap();
                let (en, srv, port) = map
                    .get(&format!("{svc}:{kind}"))
                    .cloned()
                    .unwrap_or_default();
                let yes_no = if en { "Yes" } else { "No" };
                Ok(CmdOutput {
                    success: true,
                    stdout: format!("Enabled: {yes_no}\nServer: {srv}\nPort: {port}\n"),
                    stderr: String::new(),
                })
            }
            ["-getproxybypassdomains", svc] => {
                let list = self.bypass.lock().unwrap().get(*svc).cloned().unwrap_or_default();
                let stdout = if list.is_empty() {
                    format!("There aren't any bypass domains set on {svc}.\n")
                } else {
                    format!("{}\n", list.join("\n"))
                };
                Ok(CmdOutput {
                    success: true,
                    stdout,
                    stderr: String::new(),
                })
            }
            [
                "-setwebproxy" | "-setsecurewebproxy" | "-setsocksfirewallproxy",
                svc,
                srv,
                port,
            ] => {
                let kind = match args[0] {
                    "-setwebproxy" => "web",
                    "-setsecurewebproxy" => "secureweb",
                    _ => "socks",
                };
                let mut map = self.state.lock().unwrap();
                let entry = map.entry(format!("{svc}:{kind}")).or_default();
                // networksetup's endpoint setters turn on the proxy.
                entry.0 = true;
                entry.1 = (*srv).to_owned();
                entry.2 = port.parse::<u16>().unwrap_or(0);
                Ok(CmdOutput { success: true, ..Default::default() })
            }
            [
                "-setwebproxystate" | "-setsecurewebproxystate" | "-setsocksfirewallproxystate",
                svc,
                st,
            ] => {
                let kind = match args[0] {
                    "-setwebproxystate" => "web",
                    "-setsecurewebproxystate" => "secureweb",
                    _ => "socks",
                };
                let mut map = self.state.lock().unwrap();
                let entry = map.entry(format!("{svc}:{kind}")).or_default();
                entry.0 = *st == "on";
                if let Some(edit) = web_off_edit {
                    *entry = edit;
                }
                Ok(CmdOutput { success: true, ..Default::default() })
            }
            ["-setproxybypassdomains", svc, rest @ ..] => {
                let vals = if rest == ["Empty"] {
                    Vec::new()
                } else {
                    rest.iter().map(|s| (*s).to_owned()).collect()
                };
                self.bypass.lock().unwrap().insert((*svc).to_owned(), vals);
                Ok(CmdOutput { success: true, ..Default::default() })
            }
            _ => Ok(CmdOutput { success: false, stderr: "unknown".into(), ..Default::default() }),
        }
    }
}

#[test]
fn macos_networksetup_apply_bypass_default_partial_rollback_and_external_preserve() {
    let runner = Arc::new(MockMacOsRunner::new());
    let cfg = r#"{
        "general": {"schema": {"major": 1, "minor": 0}, "systemProxy": {"enabled": true, "inbound": "h"}},
        "inbound": [{"tag": "h", "protocol": "http", "listen": {"address": "127.0.0.1", "port": 18080}}],
        "outbound": [{"tag": "d", "protocol": "direct"}],
        "route": {"final": "d"}
    }"#;
    let plan = parse_native_config_json_for_platform(cfg, None, TunHostPlatform::MacOs).unwrap();
    let sp = plan.system_proxy().unwrap();

    // 1. Partial failure triggers clean reverse rollback to Wi-Fi baseline bypass.
    *runner.fail_on.lock().unwrap() = Some("-setsecurewebproxy");
    let backend_fail = Arc::new(MacOsNetworkSetupBackend::discover(runner.clone()).unwrap().unwrap());
    assert!(SystemProxyGuard::apply_with_kv_backend(sp, backend_fail, None).is_err());
    assert_eq!(
        runner.bypass.lock().unwrap().get("Wi-Fi").unwrap(),
        &vec!["*.company.lan".to_owned()]
    );

    // 2. Successful apply writes web + secureweb + default LAN bypass domains.
    *runner.fail_on.lock().unwrap() = None;
    let backend = Arc::new(MacOsNetworkSetupBackend::discover(runner.clone()).unwrap().unwrap());
    let mut guard = SystemProxyGuard::apply_with_kv_backend(sp, backend, None).unwrap();
    {
        let st = runner.state.lock().unwrap();
        assert_eq!(st.get("Wi-Fi:web").unwrap(), &(true, "127.0.0.1".into(), 18080));
        assert_eq!(st.get("Wi-Fi:secureweb").unwrap(), &(true, "127.0.0.1".into(), 18080));
        let bp = runner.bypass.lock().unwrap();
        assert!(bp.get("Wi-Fi").unwrap().contains(&"192.168.0.0/16".to_owned()));
    }

    // 3. External edit on web proxy is preserved on restore; untouched secureweb & bypass restore.
    runner
        .state
        .lock()
        .unwrap()
        .insert("Wi-Fi:web".into(), (true, "external.mac".into(), 9000));
    guard.restore();
    {
        let st = runner.state.lock().unwrap();
        assert_eq!(st.get("Wi-Fi:web").unwrap(), &(true, "external.mac".into(), 9000));
        assert!(!st.get("Wi-Fi:secureweb").unwrap().0);
        assert_eq!(
            runner.bypass.lock().unwrap().get("Wi-Fi").unwrap(),
            &vec!["*.company.lan".to_owned()]
        );
    }
}

struct MockLinuxRunner {
    env: HashMap<String, String>,
    gsettings: Mutex<HashMap<(String, String), String>>,
    kde: Mutex<HashMap<String, String>>,
    dbus_calls: Mutex<usize>,
    gnome_present: bool,
    kde_present: bool,
}

impl MockLinuxRunner {
    fn gnome() -> Self {
        let mut env = HashMap::new();
        env.insert("XDG_CURRENT_DESKTOP".into(), "ubuntu:GNOME".into());
        env.insert("DBUS_SESSION_BUS_ADDRESS".into(), "unix:path=/run/user/1000/bus".into());
        let mut gs = HashMap::new();
        gs.insert(("org.gnome.system.proxy".into(), "mode".into()), "'none'".into());
        gs.insert(("org.gnome.system.proxy".into(), "ignore-hosts".into()), "['localhost']".into());
        gs.insert(("org.gnome.system.proxy.http".into(), "host".into()), "''".into());
        gs.insert(("org.gnome.system.proxy.http".into(), "port".into()), "0".into());
        gs.insert(("org.gnome.system.proxy.http".into(), "enabled".into()), "false".into());
        gs.insert(("org.gnome.system.proxy.https".into(), "host".into()), "''".into());
        gs.insert(("org.gnome.system.proxy.https".into(), "port".into()), "0".into());
        gs.insert(("org.gnome.system.proxy.socks".into(), "host".into()), "''".into());
        gs.insert(("org.gnome.system.proxy.socks".into(), "port".into()), "0".into());
        Self {
            env,
            gsettings: Mutex::new(gs),
            kde: Mutex::new(HashMap::new()),
            dbus_calls: Mutex::new(0),
            gnome_present: true,
            kde_present: false,
        }
    }

    fn kde() -> Self {
        let mut env = HashMap::new();
        env.insert("XDG_CURRENT_DESKTOP".into(), "KDE".into());
        env.insert("KDE_FULL_SESSION".into(), "true".into());
        let mut kde = HashMap::new();
        kde.insert("ProxyType".into(), "0".into());
        Self {
            env,
            gsettings: Mutex::new(HashMap::new()),
            kde: Mutex::new(kde),
            dbus_calls: Mutex::new(0),
            gnome_present: false,
            kde_present: true,
        }
    }
}

impl CommandRunner for MockLinuxRunner {
    fn env_var(&self, name: &str) -> Option<String> {
        self.env.get(name).cloned()
    }

    fn run(&self, program: &str, args: &[&str]) -> io::Result<CmdOutput> {
        match program {
            "gsettings" if self.gnome_present => match args {
                ["get", schema, key] => {
                    let map = self.gsettings.lock().unwrap();
                    if let Some(v) = map.get(&((*schema).to_owned(), (*key).to_owned())) {
                        let v = if *key == "host" && v.is_empty() { "''" } else { v.as_str() };
                        Ok(CmdOutput { success: true, stdout: format!("{v}\n"), stderr: String::new() })
                    } else {
                        Ok(CmdOutput { success: false, stdout: String::new(), stderr: "no schema".into() })
                    }
                }
                ["set", schema, key, val] => {
                    self.gsettings
                        .lock()
                        .unwrap()
                        .insert(((*schema).to_owned(), (*key).to_owned()), (*val).to_owned());
                    Ok(CmdOutput { success: true, ..Default::default() })
                }
                ["reset", schema, key] => {
                    self.gsettings
                        .lock()
                        .unwrap()
                        .remove(&((*schema).to_owned(), (*key).to_owned()));
                    Ok(CmdOutput { success: true, ..Default::default() })
                }
                _ => Ok(CmdOutput { success: false, ..Default::default() }),
            },
            "kreadconfig6" if self.kde_present => {
                if let Some(idx) = args.iter().position(|a| *a == "--key")
                    && let Some(key) = args.get(idx + 1)
                {
                    let default = args.iter().position(|arg| *arg == "--default")
                        .and_then(|index| args.get(index + 1)).copied().unwrap_or_default();
                    let v = self.kde.lock().unwrap().get(*key).cloned().unwrap_or_else(|| default.to_owned());
                    return Ok(CmdOutput { success: true, stdout: format!("{v}\n"), stderr: String::new() });
                }
                Ok(CmdOutput { success: false, ..Default::default() })
            }
            "kwriteconfig6" if self.kde_present => {
                if args == ["--help"] {
                    return Ok(CmdOutput { success: true, ..Default::default() });
                }
                if let Some(idx) = args.iter().position(|a| *a == "--key")
                    && let Some(key) = args.get(idx + 1)
                {
                    if args.last().copied() == Some("--delete") {
                        self.kde.lock().unwrap().remove(*key);
                    } else if let Some(val) = args.last() {
                        self.kde.lock().unwrap().insert((*key).to_owned(), (*val).to_owned());
                    }
                    return Ok(CmdOutput { success: true, ..Default::default() });
                }
                Ok(CmdOutput { success: false, ..Default::default() })
            }
            "dbus-send" => {
                *self.dbus_calls.lock().unwrap() += 1;
                Ok(CmdOutput { success: true, ..Default::default() })
            }
            _ => Err(io::Error::new(io::ErrorKind::NotFound, program)),
        }
    }
}

#[test]
fn linux_gnome_and_kde_backends_apply_bypass_empty_and_restore() {
    gnome_and_kde_backends_apply_bypass_empty_and_restore(TunHostPlatform::Linux);
}

#[test]
fn freebsd_gnome_and_kde_backends_apply_bypass_empty_and_restore() {
    gnome_and_kde_backends_apply_bypass_empty_and_restore(TunHostPlatform::FreeBsd);
}

fn gnome_and_kde_backends_apply_bypass_empty_and_restore(platform: TunHostPlatform) {
    let socks_cfg = r#"{
        "general": {"schema": {"major": 1, "minor": 0}, "systemProxy": {"enabled": true, "inbound": "s", "bypass": []}},
        "inbound": [{"tag": "s", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": 10808}, "settings": {"versions": ["5"], "udpRelay": false}}],
        "outbound": [{"tag": "d", "protocol": "direct"}],
        "route": {"final": "d"}
    }"#;
    let plan_socks = parse_native_config_json_for_platform(socks_cfg, None, platform).unwrap();
    let sp_socks = plan_socks.system_proxy().unwrap();

    // GNOME SOCKS + explicit empty bypass []
    let gnome_runner = Arc::new(MockLinuxRunner::gnome());
    let mut g_guard =
        SystemProxyGuard::apply_gnome_kde_with_runner(sp_socks, gnome_runner.clone(), None).unwrap();
    assert!(g_guard.handoff_handle().is_some());
    {
        let map = gnome_runner.gsettings.lock().unwrap();
        assert_eq!(map.get(&("org.gnome.system.proxy".into(), "mode".into())).unwrap(), "manual");
        assert_eq!(map.get(&("org.gnome.system.proxy".into(), "ignore-hosts".into())).unwrap(), "[]");
        assert_eq!(map.get(&("org.gnome.system.proxy.socks".into(), "port".into())).unwrap(), "10808");
        assert_eq!(map.get(&("org.gnome.system.proxy.socks".into(), "host".into())).unwrap(), "127.0.0.1");
    }
    g_guard.restore();
    {
        let map = gnome_runner.gsettings.lock().unwrap();
        assert_eq!(map.get(&("org.gnome.system.proxy".into(), "mode".into())).unwrap(), "none");
        assert_eq!(map.get(&("org.gnome.system.proxy".into(), "ignore-hosts".into())).unwrap(), "['localhost']");
        assert_eq!(map.get(&("org.gnome.system.proxy.socks".into(), "port".into())).unwrap(), "0");
        assert_eq!(map.get(&("org.gnome.system.proxy.socks".into(), "host".into())).unwrap(), "");
    }

    // KDE HTTP + omitted bypass (LAN defaults) + D-Bus reload + restore
    let http_cfg = r#"{
        "general": {"schema": {"major": 1, "minor": 0}, "systemProxy": {"enabled": true, "inbound": "h"}},
        "inbound": [{"tag": "h", "protocol": "http", "listen": {"address": "::1", "port": 18088}}],
        "outbound": [{"tag": "d", "protocol": "direct"}],
        "route": {"final": "d"}
    }"#;
    let plan_http = parse_native_config_json_for_platform(http_cfg, None, platform).unwrap();
    let sp_http = plan_http.system_proxy().unwrap();
    let kde_runner = Arc::new(MockLinuxRunner::kde());
    let mut k_guard =
        SystemProxyGuard::apply_gnome_kde_with_runner(sp_http, kde_runner.clone(), None).unwrap();
    assert!(k_guard.handoff_handle().is_some());
    {
        let kmap = kde_runner.kde.lock().unwrap();
        assert_eq!(kmap.get("ProxyType").unwrap(), "1");
        assert_eq!(kmap.get("httpProxy").unwrap(), "http://[::1]:18088");
        assert_eq!(kmap.get("httpsProxy").unwrap(), "http://[::1]:18088");
        assert!(kmap.get("NoProxyFor").unwrap().contains("192.168.0.0/16"));
    }
    assert_eq!(*kde_runner.dbus_calls.lock().unwrap(), 1);
    k_guard.restore();
    {
        let kmap = kde_runner.kde.lock().unwrap();
        assert_eq!(kmap.get("ProxyType").unwrap(), "0");
        assert!(!kmap.contains_key("httpProxy"));
        assert!(!kmap.contains_key("httpsProxy"));
        assert!(!kmap.contains_key("NoProxyFor"));
    }
    assert_eq!(*kde_runner.dbus_calls.lock().unwrap(), 2);
}

#[test]
fn desktop_candidate_drop_during_handoff_reverts_to_active_predecessor_and_keeps_baseline() {
    let gnome_http_plan = |port: u16| {
        let cfg = serde_json::json!({
            "general": {
                "schema": { "major": 1, "minor": 0 },
                "systemProxy": { "enabled": true, "inbound": "h", "bypass": ["localhost"] }
            },
            "inbound": [{
                "tag": "h",
                "protocol": "http",
                "listen": { "address": "127.0.0.1", "port": port }
            }],
            "outbound": [{ "tag": "d", "protocol": "direct" }],
            "route": { "final": "d" }
        });
        parse_native_config_json_for_platform(&cfg.to_string(), None, TunHostPlatform::Linux)
            .expect("valid Linux systemProxy config")
            .system_proxy()
            .expect("systemProxy plan")
            .clone()
    };

    let runner = Arc::new(MockLinuxRunner::gnome());
    let backend: Arc<dyn DesktopKvBackend> =
        Arc::new(LinuxDesktopProxyBackend::discover(runner.clone()).expect("GNOME backend"));

    let mut active = SystemProxyGuard::apply_with_kv_backend(
        &gnome_http_plan(18080),
        Arc::clone(&backend),
        None,
    )
    .expect("active GNOME apply");
    let active_state = runner.gsettings.lock().expect("gsettings lock").clone();
    let active_handle = active.handoff_handle().expect("active handle");

    let handoff = enter_system_proxy_handoff(Some(&active_handle));
    let candidate = SystemProxyGuard::apply_with_kv_backend(
        &gnome_http_plan(28080),
        Arc::clone(&backend),
        None,
    )
    .expect("candidate GNOME apply");
    assert_eq!(
        runner
            .gsettings
            .lock()
            .expect("gsettings lock")
            .get(&("org.gnome.system.proxy.http".into(), "port".into()))
            .map(String::as_str),
        Some("28080")
    );

    // Dropping the uncommitted candidate while the handoff frame is still active must revert
    // only candidate writes back to the active predecessor without resetting pre-Core baseline.
    drop(candidate);
    drop(handoff);
    assert_eq!(
        *runner.gsettings.lock().expect("gsettings lock"),
        active_state,
        "desktop candidate rollback must hand proxy settings back to active predecessor"
    );

    active.restore();
    let final_map = runner.gsettings.lock().expect("gsettings lock");
    assert_eq!(
        final_map.get(&("org.gnome.system.proxy".into(), "mode".into())).map(String::as_str),
        Some("none"),
        "active predecessor must retain pre-Core desktop baseline restore ownership"
    );
    assert_eq!(
        final_map.get(&("org.gnome.system.proxy.http".into(), "port".into())).map(String::as_str),
        Some("0")
    );
    assert_eq!(
        final_map.get(&("org.gnome.system.proxy".into(), "ignore-hosts".into())).map(String::as_str),
        Some("['localhost']")
    );
}

fn desktop_handoff_plan(platform: TunHostPlatform, protocol: &str, port: u16) -> NativeSystemProxyPlan {
    let mut inbound = serde_json::json!({
        "tag": "p", "protocol": protocol, "listen": {"address": "127.0.0.1", "port": port}
    });
    if protocol == "socks" {
        inbound["settings"] = serde_json::json!({"versions": ["5"], "udpRelay": false});
    }
    let cfg = serde_json::json!({
        "general": {"schema": {"major": 1, "minor": 0}, "systemProxy": {"enabled": true, "inbound": "p", "bypass": []}},
        "inbound": [inbound],
        "outbound": [{"tag": "d", "protocol": "direct"}],
        "route": {"final": "d"}
    });
    parse_native_config_json_for_platform(&cfg.to_string(), None, platform)
        .unwrap().system_proxy().unwrap().clone()
}

fn assert_desktop_snapshot(backend: &dyn DesktopKvBackend, expected: &BTreeMap<String, Option<String>>) {
    let actual = backend.read_entries(expected).unwrap();
    for (key, value) in expected {
        // networksetup can disable a proxy but cannot clear its dormant endpoint.
        assert!(&actual[key] == value || (backend.backend_tag() == "macos-networksetup"
            && value.as_deref() == Some("0\n\n0") && actual[key].as_deref().is_some_and(|v| v.starts_with("0\n"))),
            "{key}: expected {value:?}, got {:?}", actual[key]);
    }
}

fn check_http_socks_handoff(
    platform: TunHostPlatform,
    backend: &Arc<dyn DesktopKvBackend>,
    next_backend: &Arc<dyn DesktopKvBackend>,
) {
    let http = desktop_handoff_plan(platform, "http", 18080);
    let socks = desktop_handoff_plan(platform, "socks", 10808);
    let mut keys = backend.target_entries(&http);
    keys.extend(backend.target_entries(&socks));
    let mut baseline = backend.read_entries(&keys).unwrap();
    let mut active = SystemProxyGuard::apply_with_kv_backend(&http, Arc::clone(backend), None).unwrap();

    for (plan, backend) in [(&socks, next_backend), (&http, backend)] {
        let active_state = backend.read_entries(&keys).unwrap();
        let handle = active.handoff_handle().unwrap();
        let mut handoff = enter_system_proxy_handoff(Some(&handle));
        let mut expected = baseline.clone();
        expected.extend(backend.target_entries(plan));

        let candidate = SystemProxyGuard::apply_with_kv_backend(plan, Arc::clone(backend), None).unwrap();
        assert_desktop_snapshot(backend.as_ref(), &expected);
        drop(candidate);
        assert_desktop_snapshot(backend.as_ref(), &active_state);

        let candidate = SystemProxyGuard::apply_with_kv_backend(plan, Arc::clone(backend), None).unwrap();
        handoff.mark_adopted(candidate.handoff_handle().as_ref());
        handoff.mark_old_stopped();
        drop(active);
        drop(handoff);
        assert_desktop_snapshot(backend.as_ref(), &expected);
        active = candidate;

        if matches!(plan.target_kind(), NativeSystemProxyTargetKind::Socks) {
            // A released property may be edited before HTTP is reclaimed.
            let http_keys = backend.target_entries(&http);
            let edited = backend.target_entries(&desktop_handoff_plan(platform, "http", 28080));
            let (key, value) = edited.iter().find(|(key, value)| http_keys.get(*key) != Some(*value)).unwrap();
            backend.write_entry(key, value.as_deref()).unwrap();
            baseline.insert(key.clone(), value.clone());
        }
    }

    active.restore();
    assert_desktop_snapshot(backend.as_ref(), &baseline);
}

#[test]
fn macos_http_socks_handoff_restores_released_keys() {
    let mut runner = MockMacOsRunner::new();
    runner.services_out.push_str("Ethernet\n");
    runner.state.lock().unwrap().insert("Ethernet:web".into(), (false, "original.example".into(), 8080));
    let runner = Arc::new(runner);
    let first = MacOsNetworkSetupBackend::discover(runner.clone()).unwrap().unwrap();
    let mut next = MacOsNetworkSetupBackend::discover(runner).unwrap().unwrap();
    next.services.reverse();
    let first: Arc<dyn DesktopKvBackend> = Arc::new(first);
    let next: Arc<dyn DesktopKvBackend> = Arc::new(next);
    check_http_socks_handoff(TunHostPlatform::MacOs, &first, &next);
}

#[test]
fn linux_freebsd_http_socks_handoff_restores_released_keys() {
    for platform in [TunHostPlatform::Linux, TunHostPlatform::FreeBsd] {
        for runner in [MockLinuxRunner::gnome(), MockLinuxRunner::kde()] {
            let backend: Arc<dyn DesktopKvBackend> =
                Arc::new(LinuxDesktopProxyBackend::discover(Arc::new(runner)).unwrap());
            check_http_socks_handoff(platform, &backend, &backend);
        }
    }
}

#[test]
fn macos_handoff_preserves_external_edits_and_compensates_failed_disable() {
    for (fail_off, external_enabled) in [(false, Some(false)), (false, Some(true)), (true, None), (true, Some(false))] {
        let runner = Arc::new(MockMacOsRunner::new());
        if fail_off {
            runner.state.lock().unwrap().insert("Wi-Fi:web".into(), (false, "original.example".into(), 8080));
        }
        let backend: Arc<dyn DesktopKvBackend> = Arc::new(
            MacOsNetworkSetupBackend::discover(runner.clone()).unwrap().unwrap()
        );
        let plan = |kind, port| desktop_handoff_plan(TunHostPlatform::MacOs, kind, port);
        let active = SystemProxyGuard::apply_with_kv_backend(&plan("http", 18080), Arc::clone(&backend), None).unwrap();
        let mut expected = runner.state.lock().unwrap().clone();
        *runner.fail_on.lock().unwrap() = fail_off.then_some("-setwebproxystate");
        let external = external_enabled.map(|enabled| (enabled, "external.example".to_owned(), 9000));
        *runner.edit_after_web_off.lock().unwrap() = external.clone();
        if let Some(external) = external {
            expected.insert("Wi-Fi:web".into(), external);
        }
        {
            let _handoff = enter_system_proxy_handoff(active.handoff_handle().as_ref());
            assert!(SystemProxyGuard::apply_with_kv_backend(&plan("socks", 10808), backend, None).is_err());
            assert_eq!(*runner.state.lock().unwrap(), expected);
            if fail_off {
                assert!(runner.cmds.lock().unwrap().iter().any(|cmd| cmd == "-setwebproxy Wi-Fi original.example 8080"));
            }
        }
        *runner.fail_on.lock().unwrap() = None;
    }
}

#[test]
fn macos_failed_local_compensation_is_reported() {
    let runner = Arc::new(MockMacOsRunner::new());
    runner.state.lock().unwrap().insert("Wi-Fi:web".into(), (false, "original.example".into(), 8080));
    *runner.fail_on.lock().unwrap() = Some("-setwebproxystate");
    let backend = MacOsNetworkSetupBackend::discover(runner).unwrap().unwrap();
    let error = backend.write_entry("svc:Wi-Fi:web", Some("0\nother.example\n9000")).unwrap_err();
    assert!(error.to_string().contains("local compensation failed"));
}
