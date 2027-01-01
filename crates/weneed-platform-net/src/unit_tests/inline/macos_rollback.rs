// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! One process controls the networksetup fixture. All external edits are explicit.
use super::*;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

fn expect_endpoint(host: &MockMacOsRunner, key: &str, enabled: bool, name: &str, port: u16) {
    // An assertion must not poison the fixture while the owner is unwinding.
    let observed = host.state.lock().expect("desktop state").get(key).cloned();
    assert_eq!(observed, Some((enabled, name.to_owned(), port)), "{key}");
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Switch {
    Fail,
    Discard,
    Commit,
    Edited,
}

fn switch(old: &str, new: &str, outcome: Switch) {
    let host = Arc::new(MockMacOsRunner::new());
    let backend = apple(&host, "Wi-Fi\n");
    let old_keys: &[&str] = match old {
        "http" => &["Wi-Fi:web", "Wi-Fi:secureweb"],
        _ => &["Wi-Fi:socks"],
    };
    let mut predecessor =
        SystemProxyGuard::apply_with_kv_backend(&plan(old, 18080), backend.clone(), None)
            .expect("running owner");
    let handle = predecessor.handoff_handle().expect("owner");
    let mut handoff = enter_system_proxy_handoff(Some(&handle));
    if outcome == Switch::Fail {
        *host.fail_on.lock().expect("command failure") = Some(if new == "http" {
            "-setwebproxy"
        } else {
            "-setsocksfirewallproxy"
        });
    }
    let attempt = SystemProxyGuard::apply_with_kv_backend(&plan(new, 18081), backend, None);
    match outcome {
        Switch::Fail => assert!(attempt.is_err()),
        Switch::Commit => {
            let mut candidate = attempt.expect("next owner");
            handoff.mark_adopted(candidate.handoff_handle().as_ref());
            predecessor.restore();
            drop(handoff);
            for key in old_keys {
                expect_endpoint(&host, key, false, "127.0.0.1", 18080);
            }
            let key = if new == "http" {
                "Wi-Fi:web"
            } else {
                "Wi-Fi:socks"
            };
            expect_endpoint(&host, key, true, "127.0.0.1", 18081);
            candidate.restore();
            expect_endpoint(&host, key, false, "127.0.0.1", 18081);
            return;
        }
        Switch::Discard | Switch::Edited => {
            let next = attempt.expect("uncommitted candidate");
            if outcome == Switch::Edited {
                host.state.lock().expect("settings").insert(
                    old_keys[0].to_owned(),
                    (false, "edited.example".into(), 1234),
                );
            }
            drop(next);
        }
    }
    drop(handoff);
    for key in old_keys {
        if outcome == Switch::Edited && *key == old_keys[0] {
            expect_endpoint(&host, key, false, "edited.example", 1234);
        } else {
            expect_endpoint(&host, key, true, "127.0.0.1", 18080);
        }
    }
    predecessor.restore();
    if outcome == Switch::Edited {
        expect_endpoint(&host, old_keys[0], false, "edited.example", 1234);
    }
}

#[test]
fn failed_and_discarded_switches_restore_both_directions_from_empty_defaults() {
    for variant in [
        Switch::Fail,
        Switch::Discard,
        Switch::Commit,
        Switch::Edited,
    ] {
        switch("http", "socks", variant);
        switch("socks", "http", variant);
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Intervention {
    LoseService,
    EditAtRestore,
    DisableDuringFailure,
    IncompleteResponse,
    AuthenticatedEndpoint,
    FailedAddressAfterWrite,
    FailedDisableAfterWrite,
    ReplacementDuringRelease,
}

struct Scripted {
    host: Arc<MockMacOsRunner>,
    case: Intervention,
    trigger: AtomicBool,
    reads: AtomicUsize,
}

impl Scripted {
    fn new(case: Intervention) -> Arc<Self> {
        let mut system = MockMacOsRunner::new();
        if case == Intervention::LoseService {
            system.services_out = "Wi-Fi\nWired\n".into();
        }
        system
            .state
            .lock()
            .expect("seed")
            .insert("Wi-Fi:web".into(), (true, "original.example".into(), 9000));
        Arc::new(Self {
            host: Arc::new(system),
            case,
            trigger: AtomicBool::new(false),
            reads: AtomicUsize::new(0),
        })
    }

    fn install(self: &Arc<Self>) -> io::Result<SystemProxyGuard> {
        let backend = MacOsNetworkSetupBackend::discover(self.clone())?.expect("network services");
        SystemProxyGuard::apply_with_kv_backend(&plan("http", 18080), Arc::new(backend), None)
    }
}

impl CommandRunner for Scripted {
    fn store_identity(&self) -> crate::system_proxy::ProxyStore<'_> {
        self.host.store_identity()
    }

    fn env_var(&self, _: &str) -> Option<String> {
        None
    }

    fn run(&self, name: &str, args: &[&str]) -> io::Result<CmdOutput> {
        match (self.case, args) {
            (Intervention::FailedDisableAfterWrite, ["-setwebproxystate", "Wi-Fi", "off"])
                if !self.trigger.swap(true, Ordering::AcqRel) =>
            {
                self.host.run(name, args)?;
                return Err(io::Error::other("disable applied before error"));
            }
            (Intervention::IncompleteResponse, ["-getwebproxy", "Wi-Fi"]) => {
                return Ok(CmdOutput {
                    success: true,
                    stdout: "Enabled: Yes\nServer: original.example\n".into(),
                    ..Default::default()
                });
            }
            (Intervention::AuthenticatedEndpoint, ["-getwebproxy", "Wi-Fi"]) => {
                let mut response = self.host.run(name, args)?;
                response.stdout.push_str("Authenticated Proxy Enabled: 1\n");
                return Ok(response);
            }
            (
                Intervention::ReplacementDuringRelease,
                ["-setwebproxy", "Wi-Fi", "original.example", "9000"],
            ) => {
                self.host.run(name, args)?;
                self.host
                    .state
                    .lock()
                    .expect("manual edit")
                    .insert("Wi-Fi:web".into(), (true, "manual.example".into(), 9050));
                self.trigger.store(true, Ordering::Release);
                return Err(io::Error::other("address replaced by an external writer"));
            }
            (Intervention::FailedAddressAfterWrite, ["-setwebproxy", "Wi-Fi", ..])
                if !self.trigger.swap(true, Ordering::AcqRel) =>
            {
                self.host.run(name, args)?;
                return Err(io::Error::other(
                    "reported failure after applying the address",
                ));
            }
            (Intervention::LoseService, ["-setsecurewebproxy", "Wired", ..]) => {
                self.trigger.store(true, Ordering::Release);
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    "second service removed",
                ));
            }
            (Intervention::LoseService, [_, "Wired", ..])
                if self.trigger.load(Ordering::Acquire) =>
            {
                assert!(
                    args[0].starts_with("-get"),
                    "must not write an unreadable service"
                );
                return Err(io::Error::other("unavailable"));
            }
            (Intervention::EditAtRestore, ["-getwebproxy", "Wi-Fi"])
                if self.trigger.load(Ordering::Acquire)
                    && self.reads.fetch_add(1, Ordering::Relaxed) == 1 =>
            {
                self.host
                    .state
                    .lock()
                    .expect("edit")
                    .insert("Wi-Fi:web".into(), (true, "external.example".into(), 9200));
            }
            (Intervention::DisableDuringFailure, ["-setwebproxystate", "Wi-Fi", "on"])
                if !self.trigger.swap(true, Ordering::AcqRel) =>
            {
                self.host
                    .state
                    .lock()
                    .expect("edit")
                    .get_mut("Wi-Fi:web")
                    .expect("web")
                    .0 = false;
                return Err(io::Error::other("toggle command failed"));
            }
            _ => {}
        }
        self.host.run(name, args)
    }
}

#[test]
fn disappearing_service_cannot_block_recovery_of_other_services() {
    let run = Scripted::new(Intervention::LoseService);
    let error = run.install().err().expect("disconnected service");
    assert_eq!(error.kind(), io::ErrorKind::NotFound);
    assert!(run.trigger.load(Ordering::Acquire));
    expect_endpoint(&run.host, "Wi-Fi:web", true, "original.example", 9000);
    assert_eq!(
        run.host
            .bypass
            .lock()
            .expect("bypass")
            .get("Wi-Fi")
            .expect("service"),
        &["*.company.lan"]
    );
}

#[test]
fn restore_honors_an_external_edit_already_visible_to_the_writer() {
    let run = Scripted::new(Intervention::EditAtRestore);
    let mut owner = run.install().expect("takeover");
    run.trigger.store(true, Ordering::Release);
    owner.restore();
    assert!(run.reads.load(Ordering::Relaxed) >= 2);
    expect_endpoint(&run.host, "Wi-Fi:web", true, "external.example", 9200);
}

#[test]
fn failed_state_update_cannot_reenable_a_proxy_disabled_by_someone_else() {
    let run = Scripted::new(Intervention::DisableDuringFailure);
    assert!(run.install().is_err());
    assert!(run.trigger.load(Ordering::Acquire));
    expect_endpoint(&run.host, "Wi-Fi:web", false, "127.0.0.1", 18080);
}

#[test]
fn an_incomplete_response_must_not_authorize_a_write() {
    let run = Scripted::new(Intervention::IncompleteResponse);
    assert!(run.install().is_err());
    expect_endpoint(&run.host, "Wi-Fi:web", true, "original.example", 9000);
    assert!(
        run.host
            .cmds
            .lock()
            .expect("command log")
            .iter()
            .all(|line| !line.starts_with("-set"))
    );
}

#[test]
fn an_authenticated_endpoint_must_not_be_redirected() {
    let run = Scripted::new(Intervention::AuthenticatedEndpoint);
    assert!(run.install().is_err());
    expect_endpoint(&run.host, "Wi-Fi:web", true, "original.example", 9000);
}

#[test]
fn a_failed_address_command_can_have_already_changed_the_service() {
    let run = Scripted::new(Intervention::FailedAddressAfterWrite);
    assert!(run.install().is_err());
    assert!(run.trigger.load(Ordering::Acquire));
    expect_endpoint(&run.host, "Wi-Fi:web", true, "original.example", 9000);
}

#[test]
fn a_late_address_error_cannot_leave_an_originally_disabled_endpoint_enabled() {
    let run = Scripted::new(Intervention::FailedAddressAfterWrite);
    run.host
        .state
        .lock()
        .expect("disable endpoint before install")
        .insert("Wi-Fi:web".into(), (false, "original.example".into(), 9000));
    // Arm the one-shot setter failure only after the normal install.
    run.trigger.store(true, Ordering::Release);
    let mut owner = run.install().expect("simulated install");
    run.trigger.store(false, Ordering::Release);
    run.host.cmds.lock().expect("clear log").clear();
    owner.restore();
    assert!(run.trigger.load(Ordering::Acquire));
    expect_endpoint(&run.host, "Wi-Fi:web", false, "original.example", 9000);
    let commands = run.host.cmds.lock().expect("release history").clone();
    assert!(
        !commands.iter().any(|s| s == "-setwebproxystate Wi-Fi on"),
        "{commands:?}"
    );
}

#[test]
fn a_late_address_error_does_not_disable_an_external_replacement() {
    let run = Scripted::new(Intervention::ReplacementDuringRelease);
    run.host
        .state
        .lock()
        .expect("dormant address before install")
        .insert("Wi-Fi:web".into(), (false, "original.example".into(), 9000));
    let mut owner = run.install().expect("simulated install");
    run.host.cmds.lock().expect("clear log").clear();
    owner.restore();
    assert!(run.trigger.load(Ordering::Acquire));
    expect_endpoint(&run.host, "Wi-Fi:web", true, "manual.example", 9050);
    let commands = run.host.cmds.lock().expect("release log").clone();
    assert!(
        !commands.iter().any(|s| s == "-setwebproxystate Wi-Fi off"),
        "{commands:?}"
    );
}

#[test]
fn a_completed_disable_followed_by_an_error_does_not_reenable_the_retiring_endpoint() {
    let run = Scripted::new(Intervention::FailedDisableAfterWrite);
    run.host
        .state
        .lock()
        .expect("empty endpoint")
        .insert("Wi-Fi:web".into(), (false, String::new(), 0));
    let mut guard = run.install().expect("simulated install");
    run.host.cmds.lock().expect("clear log").clear();
    guard.restore();
    let commands = run.host.cmds.lock().expect("release commands").clone();
    assert!(run.trigger.load(Ordering::Acquire));
    assert!(
        !commands.iter().any(|s| s == "-setwebproxystate Wi-Fi on"),
        "{commands:?}"
    );
    expect_endpoint(&run.host, "Wi-Fi:web", false, "127.0.0.1", 18080);
}

#[test]
fn discarding_a_candidate_does_not_reenable_an_already_disabled_service() {
    let run = Scripted::new(Intervention::FailedDisableAfterWrite);
    run.host
        .state
        .lock()
        .expect("empty endpoint")
        .insert("Wi-Fi:web".into(), (false, String::new(), 0));
    let mut previous = SystemProxyGuard::apply_with_kv_backend(
        &plan("socks", 18081),
        apple(&run.host, "Wi-Fi\n"),
        None,
    )
    .expect("live SOCKS service");
    let scope = enter_system_proxy_handoff(previous.handoff_handle().as_ref());
    let mut candidate = run.install().expect("provisional HTTP service");
    run.host.cmds.lock().expect("clear log").clear();
    candidate.restore();
    assert!(run.trigger.load(Ordering::Acquire));
    expect_endpoint(&run.host, "Wi-Fi:web", false, "127.0.0.1", 18080);
    expect_endpoint(&run.host, "Wi-Fi:socks", true, "127.0.0.1", 18081);
    previous.restore();
    drop(scope);
    expect_endpoint(&run.host, "Wi-Fi:socks", false, "127.0.0.1", 18081);
    let commands = run.host.cmds.lock().expect("undo history").clone();
    assert!(
        !commands.iter().any(|s| s == "-setwebproxystate Wi-Fi on"),
        "{commands:?}"
    );
}

#[test]
fn failure_during_stop_does_not_reactivate_an_already_removed_protocol() {
    struct Stop(Arc<MockMacOsRunner>, Mutex<Option<SystemProxyGuard>>);

    impl CommandRunner for Stop {
        fn store_identity(&self) -> crate::system_proxy::ProxyStore<'_> {
            self.0.store_identity()
        }
        fn env_var(&self, _: &str) -> Option<String> {
            None
        }
        fn run(&self, name: &str, args: &[&str]) -> io::Result<CmdOutput> {
            if matches!(args, ["-setwebproxy", "Wi-Fi", ..]) {
                let mut old = self.1.lock().expect("owner").take().expect("first command");
                std::thread::spawn(move || old.restore())
                    .join()
                    .expect("supervisor stop");
                return Err(io::Error::other("stop during candidate installation"));
            }
            self.0.run(name, args)
        }
    }

    let host = Arc::new(MockMacOsRunner::new());
    let old = SystemProxyGuard::apply_with_kv_backend(
        &plan("socks", 18080),
        apple(&host, "Wi-Fi\n"),
        None,
    )
    .expect("active SOCKS proxy");
    let scope = enter_system_proxy_handoff(old.handoff_handle().as_ref());
    let runner = Arc::new(Stop(host.clone(), Mutex::new(Some(old))));
    let backend = MacOsNetworkSetupBackend::discover(runner)
        .expect("discovery")
        .expect("service");
    host.cmds.lock().expect("history").clear();
    let error =
        SystemProxyGuard::apply_with_kv_backend(&plan("http", 18081), Arc::new(backend), None)
            .err()
            .expect("failed installation");
    assert!(
        error
            .to_string()
            .contains("stop during candidate installation")
    );
    drop(scope);
    expect_endpoint(&host, "Wi-Fi:socks", false, "127.0.0.1", 18080);
    let commands = host.cmds.lock().expect("history").clone();
    assert!(
        commands
            .iter()
            .any(|s| s == "-setsocksfirewallproxystate Wi-Fi off")
    );
    assert!(
        !commands
            .iter()
            .any(|s| s == "-setsocksfirewallproxystate Wi-Fi on"),
        "{commands:?}"
    );
}

#[test]
fn equal_desktop_tags_do_not_merge_distinct_settings_stores() {
    for commit in [true, false] {
        let old_host = Arc::new(MockMacOsRunner::new());
        let new_host = Arc::new(MockMacOsRunner::new());
        let mut old = SystemProxyGuard::apply_with_kv_backend(
            &plan("http", 18080),
            apple(&old_host, "Wi-Fi\n"),
            None,
        )
        .expect("old desktop");
        let mut scope = enter_system_proxy_handoff(old.handoff_handle().as_ref());
        let mut new = SystemProxyGuard::apply_with_kv_backend(
            &plan("http", 18081),
            apple(&new_host, "Wi-Fi\n"),
            None,
        )
        .expect("different desktop");
        if commit {
            scope.mark_adopted(new.handoff_handle().as_ref());
        }
        old.restore();
        scope.mark_old_stopped();
        new.restore();
        drop(scope);
        expect_endpoint(&old_host, "Wi-Fi:web", false, "127.0.0.1", 18080);
        expect_endpoint(&new_host, "Wi-Fi:web", false, "127.0.0.1", 18081);
    }
}
