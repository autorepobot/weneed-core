// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Ownership checks run against command substitutes only.
use super::ownership::plan_for;
use super::*;
use std::collections::BTreeMap;

#[test]
fn kde_restores_missing_empty_and_untrimmed_values_separately() {
    for platform in [TunHostPlatform::FreeBsd, TunHostPlatform::Linux] {
        for value in [
            None,
            Some(""),
            Some(" local "),
            Some("__weneed_missing_proxy_value__"),
            Some("--delete"),
        ] {
            let runner = Arc::new(MockLinuxRunner::kde());
            if let Some(text) = value {
                runner
                    .kde
                    .lock()
                    .expect("fixtures")
                    .insert("httpProxy".into(), text.into());
            }
            let original = runner.kde.lock().expect("baseline").clone();
            let backend = LinuxDesktopProxyBackend::discover(runner.clone()).expect("KDE");
            let mut guard = SystemProxyGuard::apply_with_kv_backend(
                &plan_for(platform, "http", 19080),
                Arc::new(backend),
                None,
            )
            .expect("apply");
            guard.restore();
            assert_eq!(*runner.kde.lock().expect("restored snapshot"), original);
        }
    }
}

#[test]
fn gnome_undo_preserves_quoted_bypass_entries_with_commas_and_escapes() {
    let runner = Arc::new(MockLinuxRunner::gnome());
    let key = (
        "org.gnome.system.proxy".to_owned(),
        "ignore-hosts".to_owned(),
    );
    let original = r#"['a,b', "a'b", 'c\\d']"#;
    runner
        .gsettings
        .lock()
        .expect("initial values")
        .insert(key.clone(), original.into());
    let backend = LinuxDesktopProxyBackend::discover(runner.clone()).expect("GNOME");
    let mut guard = SystemProxyGuard::apply_with_kv_backend(
        &plan_for(TunHostPlatform::FreeBsd, "http", 19082),
        Arc::new(backend),
        None,
    )
    .expect("apply proxy");
    guard.restore();
    assert_eq!(
        runner
            .gsettings
            .lock()
            .expect("read settings")
            .get(&key)
            .map(String::as_str),
        Some(original)
    );
}

#[test]
fn configured_gnome_bypass_preserves_each_item() {
    let document = serde_json::json!({
        "general":{"schema":{"major":1,"minor":0},
            "systemProxy":{"enabled":true,"inbound":"local","bypass":["a,b","a'b","c\\d","e'f\"g"]}},
        "inbound":[{"tag":"local","protocol":"http","listen":{"address":"127.0.0.1","port":19102}}],
        "outbound":[{"tag":"direct","protocol":"direct"}],
        "route":{"final":"direct"}
    });
    let config =
        parse_native_config_json_for_platform(&document.to_string(), None, TunHostPlatform::Linux)
            .expect("proxy with escaped bypass values");
    let runner = Arc::new(MockLinuxRunner::gnome());
    let backend = LinuxDesktopProxyBackend::discover(runner).expect("GNOME");
    let target = backend.target_entries(config.system_proxy().expect("proxy"));
    assert_eq!(
        target["org.gnome.system.proxy:ignore-hosts"].as_deref(),
        Some(r#"['a,b', "a'b", 'c\\d', "e'f\"g"]"#),
    );
}

#[test]
fn command_line_tools_are_not_an_active_desktop_session() {
    for mut machine in [MockLinuxRunner::gnome(), MockLinuxRunner::kde()] {
        machine.env.clear();
        let guard = SystemProxyGuard::apply_gnome_kde_with_runner(
            &plan_for(TunHostPlatform::FreeBsd, "http", 19103),
            Arc::new(machine),
            None,
        )
        .expect("no active session");
        assert!(guard.handoff_handle().is_none());
    }
}

#[test]
fn gnome_read_error_must_not_be_treated_as_permission_to_erase() {
    let runner = Arc::new(MockLinuxRunner::gnome());
    runner
        .gsettings
        .lock()
        .expect("fixtures")
        .remove(&("org.gnome.system.proxy.https".into(), "host".into()));
    let before = runner.gsettings.lock().expect("original").clone();
    let backend = LinuxDesktopProxyBackend::discover(runner.clone()).expect("GNOME");
    let result = SystemProxyGuard::apply_with_kv_backend(
        &plan_for(TunHostPlatform::FreeBsd, "http", 19081),
        Arc::new(backend),
        None,
    );
    assert!(result.is_err(), "unreadable controlled key was accepted");
    assert_eq!(*runner.gsettings.lock().expect("unchanged"), before);
}

type Values = BTreeMap<String, Option<String>>;

#[derive(PartialEq, Eq)]
enum Interference {
    Omitted,
    DuringWrite,
    NextEntry,
    VerificationFailed,
}

struct ControlledDesktop {
    edit: Interference,
    values: Mutex<Values>,
    read_error: std::sync::atomic::AtomicBool,
}

impl DesktopKvBackend for ControlledDesktop {
    fn backend_tag(&self) -> &'static str {
        "desktop-test"
    }
    fn target_entries(&self, _: &NativeSystemProxyPlan) -> Values {
        Values::from([
            ("a".into(), Some("new".into())),
            ("b".into(), Some("new".into())),
        ])
    }
    fn read_entries(&self, keys: &Values) -> io::Result<Values> {
        if self
            .read_error
            .swap(false, std::sync::atomic::Ordering::AcqRel)
        {
            return Err(io::Error::other("one readback failed"));
        }
        let state = self.values.lock().expect("read fixture");
        Ok(keys
            .keys()
            .filter(|key| !(self.edit == Interference::Omitted && key.as_str() == "b"))
            .map(|key| (key.clone(), state.get(key).cloned().flatten()))
            .collect())
    }
    fn write_entry(&self, key: &str, value: Option<&str>) -> io::Result<()> {
        let mut state = self.values.lock().expect("write fixture");
        state.insert(key.to_owned(), value.map(str::to_owned));
        if key == "a" && value == Some("new") {
            match self.edit {
                Interference::Omitted => {}
                Interference::DuringWrite => {
                    state.insert("a".into(), Some("outside".into()));
                }
                Interference::NextEntry => {
                    state.insert("b".into(), Some("outside".into()));
                }
                Interference::VerificationFailed => self
                    .read_error
                    .store(true, std::sync::atomic::Ordering::Release),
            }
        }
        Ok(())
    }
}

fn check_foreign_edit(edit: Interference, a: &str, b: &str) {
    let desktop = Arc::new(ControlledDesktop {
        edit,
        values: Mutex::new(Values::from([
            ("a".into(), Some("original".into())),
            ("b".into(), Some("original".into())),
        ])),
        read_error: std::sync::atomic::AtomicBool::new(false),
    });
    let result = SystemProxyGuard::apply_with_kv_backend(
        &plan_for(TunHostPlatform::Linux, "http", 19082),
        desktop.clone(),
        None,
    );
    assert!(
        result.is_err(),
        "operation reported success without a confirmed snapshot"
    );
    let values = desktop.values.lock().expect("read after failure");
    assert_eq!(values["a"].as_deref(), Some(a));
    assert_eq!(values["b"].as_deref(), Some(b));
}

#[test]
fn an_omitted_target_is_never_an_observed_empty_key() {
    check_foreign_edit(Interference::Omitted, "original", "original");
}

#[test]
fn a_foreign_change_during_write_prevents_adoption() {
    check_foreign_edit(Interference::DuringWrite, "outside", "original");
}

#[test]
fn an_edit_to_the_next_entry_survives_and_the_previous_write_is_undone() {
    check_foreign_edit(Interference::NextEntry, "original", "outside");
}

#[test]
fn a_failed_verification_restores_only_a_still_owned_value() {
    check_foreign_edit(Interference::VerificationFailed, "original", "original");
}

#[test]
fn unix_desktop_dispatch_hands_off_http_and_socks_without_losing_the_original() {
    for platform in [TunHostPlatform::Linux, TunHostPlatform::FreeBsd] {
        for system in [MockLinuxRunner::gnome(), MockLinuxRunner::kde()] {
            let runner = Arc::new(system);
            let observer = LinuxDesktopProxyBackend::discover(runner.clone()).expect("observe");
            let http = plan_for(platform, "http", 19100);
            let socks = plan_for(platform, "socks", 19101);
            let mut keys = observer.target_entries(&http);
            keys.extend(observer.target_entries(&socks));
            let baseline = observer.read_entries(&keys).expect("read initial");
            let apply = |plan: &NativeSystemProxyPlan| {
                SystemProxyGuard::apply_gnome_kde_with_runner(plan, runner.clone(), None)
                    .expect("apply to the simulated desktop")
            };
            let mut active = apply(&http);
            for plan in [&socks, &http] {
                let handle = active.handoff_handle().expect("active desktop");
                let mut scope = enter_system_proxy_handoff(Some(&handle));
                let before = observer.read_entries(&keys).expect("read predecessor");
                let mut expected = baseline.clone();
                expected.extend(observer.target_entries(plan));
                let candidate = apply(plan);
                assert_eq!(observer.read_entries(&keys).expect("read staged"), expected);
                drop(candidate);
                assert_eq!(
                    observer.read_entries(&keys).expect("read after abort"),
                    before
                );
                let candidate = apply(plan);
                scope.mark_adopted(candidate.handoff_handle().as_ref());
                scope.mark_old_stopped();
                drop(active);
                drop(scope);
                assert_eq!(
                    observer.read_entries(&keys).expect("read after commit"),
                    expected
                );
                active = candidate;
            }
            active.restore();
            assert_eq!(observer.read_entries(&keys).expect("read final"), baseline);
        }
    }
}

#[test]
fn unix_desktop_dispatch_on_a_headless_host_keeps_the_guard_inactive() {
    let mut machine = MockLinuxRunner::gnome();
    machine.gnome_present = false;
    machine.env.clear();
    let guard = SystemProxyGuard::apply_gnome_kde_with_runner(
        &plan_for(TunHostPlatform::FreeBsd, "http", 19102),
        Arc::new(machine),
        None,
    )
    .expect("headless host");
    assert!(guard.handoff_handle().is_none());
}
