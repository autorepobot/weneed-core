// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use crate::LogRuntime;
use std::io;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use weneed_config_adapter::NativeSystemProxyPlan;
use weneed_config_adapter::{
    TunHostPlatform, load_core_config_json_at, parse_native_config_json_for_platform,
};

fn fixture_id() -> u128 {
    let mut bytes = [0; 16];
    aws_lc_rs::rand::fill(&mut bytes).expect("independent temporary proxy fixture");
    u128::from_be_bytes(bytes)
}

struct MockWinInetBackend {
    state: Mutex<WinInetProxyState>,
    fail_write_attr: Mutex<Option<ProxyAttr>>,
    edit_server_on_failure: AtomicBool,
    fail_refresh: AtomicBool,
    refresh_calls: AtomicUsize,
}

impl MockWinInetBackend {
    fn new(initial: WinInetProxyState) -> Self {
        Self {
            state: Mutex::new(initial),
            fail_write_attr: Mutex::new(None),
            edit_server_on_failure: AtomicBool::new(false),
            fail_refresh: AtomicBool::new(false),
            refresh_calls: AtomicUsize::new(0),
        }
    }
}

impl SystemProxyBackend for MockWinInetBackend {
    fn read_state(&self) -> io::Result<WinInetProxyState> {
        Ok(self.state.lock().expect("read registry fixture").clone())
    }

    fn write_attr(&self, attr: ProxyAttr, value: Option<ProxyValue<'_>>) -> io::Result<()> {
        if *self
            .fail_write_attr
            .lock()
            .expect("injected write condition")
            == Some(attr)
        {
            if self.edit_server_on_failure.load(Ordering::Acquire) {
                self.state.lock().expect("registry fixture").proxy_server =
                    Some("external:8080".into());
            }
            return Err(io::Error::other(format!(
                "injected write failure on {attr:?}"
            )));
        }
        let mut st = self.state.lock().expect("write registry fixture");
        match (attr, value) {
            (ProxyAttr::ProxyEnable, Some(ProxyValue::Dword(v))) => st.proxy_enable = Some(v),
            (ProxyAttr::ProxyEnable, None) => st.proxy_enable = None,
            (ProxyAttr::ProxyServer, Some(ProxyValue::String(s))) => {
                st.proxy_server = Some(s.to_owned());
            }
            (ProxyAttr::ProxyServer, None) => st.proxy_server = None,
            (ProxyAttr::ProxyOverride, Some(ProxyValue::String(s))) => {
                st.proxy_override = Some(s.to_owned());
            }
            (ProxyAttr::ProxyOverride, None) => st.proxy_override = None,
            _ => {}
        }
        Ok(())
    }

    fn finish_mutation(&self) -> io::Result<()> {
        self.refresh_calls.fetch_add(1, Ordering::AcqRel);
        if self.fail_refresh.load(Ordering::Acquire) {
            return Err(io::Error::other(
                "simulated WinINet InternetSetOptionW failure",
            ));
        }
        Ok(())
    }
}

fn sample_system_proxy_plan() -> NativeSystemProxyPlan {
    system_proxy_plan_on_port(18080)
}

fn system_proxy_plan_on_port(port: u16) -> NativeSystemProxyPlan {
    let cfg = serde_json::json!({
        "general": {
            "schema": { "major": 1, "minor": 0 },
            "systemProxy": {
                "enabled": true,
                "inbound": "http-in",
                "bypass": ["localhost", "127.*"]
            }
        },
        "inbound": [{
            "tag": "http-in",
            "protocol": "http",
            "listen": { "address": "127.0.0.1", "port": port }
        }],
        "outbound": [{ "tag": "direct", "protocol": "direct" }],
        "route": { "final": "direct" }
    });
    let core =
        parse_native_config_json_for_platform(&cfg.to_string(), None, TunHostPlatform::Windows)
            .expect("valid systemProxy config");
    core.system_proxy().expect("systemProxy plan").clone()
}

fn pre_core_state() -> WinInetProxyState {
    WinInetProxyState {
        proxy_enable: Some(0),
        proxy_server: None,
        proxy_override: None,
    }
}

#[test]
fn committed_candidate_preserves_an_intervening_edit_after_stop() {
    let original = pre_core_state();
    let mocked = Arc::new(MockWinInetBackend::new(original.clone()));
    let backend: Arc<dyn SystemProxyBackend> = mocked.clone();
    let mut old = SystemProxyGuard::apply_with_backend(
        &system_proxy_plan_on_port(18081),
        backend.clone(),
        None,
    )
    .expect("old");
    let mut edited = original;
    edited.proxy_override = Some("local.network".into());
    mocked
        .state
        .lock()
        .expect("override")
        .proxy_override
        .clone_from(&edited.proxy_override);
    let handle = old.handoff_handle().expect("old slot");
    let mut scope = enter_system_proxy_handoff(Some(&handle));
    let mut current =
        SystemProxyGuard::apply_with_backend(&system_proxy_plan_on_port(18082), backend, None)
            .expect("replacement");
    scope.mark_adopted(current.handoff_handle().as_ref());
    old.restore();
    drop(scope);
    current.restore();
    assert_eq!(mocked.read_state().expect("state after shutdown"), edited);
}

#[test]
fn a_concurrent_edit_survives_an_interrupted_registry_transaction() {
    let backend = Arc::new(MockWinInetBackend::new(WinInetProxyState::default()));
    *backend.fail_write_attr.lock().expect("fail the last write") = Some(ProxyAttr::ProxyEnable);
    backend
        .edit_server_on_failure
        .store(true, Ordering::Release);
    let result =
        SystemProxyGuard::apply_with_backend(&sample_system_proxy_plan(), backend.clone(), None);
    assert!(result.is_err());
    let state = backend.read_state().expect("read after rollback");
    assert_eq!(state.proxy_server.as_deref(), Some("external:8080"));
    assert!(state.proxy_override.is_none());
    assert!(state.proxy_enable.is_none());
    assert_eq!(backend.refresh_calls.load(Ordering::Acquire), 1);
}

#[test]
fn failed_candidate_write_reverts_to_a_fresh_snapshot() {
    let mocked = Arc::new(MockWinInetBackend::new(pre_core_state()));
    let backend: Arc<dyn SystemProxyBackend> = mocked.clone();
    let mut old = SystemProxyGuard::apply_with_backend(
        &system_proxy_plan_on_port(18081),
        backend.clone(),
        None,
    )
    .expect("old");
    mocked.state.lock().expect("external port").proxy_server = Some("modified.example:8211".into());
    let edited = mocked.read_state().expect("external state");
    let handle = old.handoff_handle().expect("old slot");
    let scope = enter_system_proxy_handoff(Some(&handle));
    *mocked.fail_write_attr.lock().expect("injection") = Some(ProxyAttr::ProxyEnable);
    let result =
        SystemProxyGuard::apply_with_backend(&system_proxy_plan_on_port(18082), backend, None);
    *mocked.fail_write_attr.lock().expect("reset") = None;
    drop(scope);
    let observed = mocked.read_state().expect("after failure");
    old.restore();
    assert!(result.is_err());
    assert_eq!(observed, edited);
}

#[test]
fn uncommitted_wininet_writes_restore_the_actual_previous_values() {
    let mocked = Arc::new(MockWinInetBackend::new(pre_core_state()));
    let backend: Arc<dyn SystemProxyBackend> = mocked.clone();
    let mut active = SystemProxyGuard::apply_with_backend(
        &system_proxy_plan_on_port(18081),
        backend.clone(),
        None,
    )
    .expect("establish predecessor");
    let handle = active.handoff_handle().expect("active slot");
    let scope = enter_system_proxy_handoff(Some(&handle));
    let edited = "external.example:8123";
    mocked.state.lock().expect("state").proxy_server = Some(edited.into());
    let before = mocked.read_state().expect("edited state");
    let candidate =
        SystemProxyGuard::apply_with_backend(&system_proxy_plan_on_port(18082), backend, None)
            .expect("uncommitted candidate");
    drop(candidate);
    drop(scope);
    assert_eq!(mocked.read_state().expect("after rollback"), before);
    active.restore();
    assert_eq!(
        mocked
            .read_state()
            .expect("after stop")
            .proxy_server
            .as_deref(),
        Some(edited)
    );
}

#[test]
fn candidate_rollback_before_commit_hands_proxy_back_to_active_predecessor() {
    let mock = Arc::new(MockWinInetBackend::new(pre_core_state()));
    let backend = Arc::clone(&mock) as Arc<dyn SystemProxyBackend>;
    let mut active = SystemProxyGuard::apply_with_backend(
        &system_proxy_plan_on_port(18080),
        Arc::clone(&backend),
        None,
    )
    .expect("active generation applies");
    let active_state = mock.read_state().expect("read active state");
    let active_handle = active.handoff_handle().expect("active slot");

    let handoff = enter_system_proxy_handoff(Some(&active_handle));
    let mut candidate = SystemProxyGuard::apply_with_backend(
        &system_proxy_plan_on_port(28080),
        Arc::clone(&backend),
        None,
    )
    .expect("candidate applies");
    assert_eq!(
        mock.read_state()
            .expect("read candidate state")
            .proxy_server
            .as_deref(),
        Some("127.0.0.1:28080")
    );
    // A later candidate startup step fails while the active generation keeps serving.
    candidate.restore();
    drop(handoff);
    assert_eq!(
        mock.read_state()
            .expect("read state after candidate rollback"),
        active_state,
        "candidate rollback must hand the OS proxy back to the active generation"
    );

    // The active generation still owns the pre-Core baseline restore.
    active.restore();
    assert_eq!(
        mock.read_state().expect("read final state"),
        pre_core_state()
    );
}

#[test]
fn committed_candidate_owns_restore_and_predecessor_shutdown_is_a_no_op() {
    let mock = Arc::new(MockWinInetBackend::new(pre_core_state()));
    let backend = Arc::clone(&mock) as Arc<dyn SystemProxyBackend>;
    let mut retiring = SystemProxyGuard::apply_with_backend(
        &system_proxy_plan_on_port(18080),
        Arc::clone(&backend),
        None,
    )
    .expect("active generation applies");
    let retiring_handle = retiring.handoff_handle().expect("active slot");

    let mut handoff = enter_system_proxy_handoff(Some(&retiring_handle));
    let mut candidate = SystemProxyGuard::apply_with_backend(
        &system_proxy_plan_on_port(28080),
        Arc::clone(&backend),
        None,
    )
    .expect("candidate applies");
    handoff.mark_adopted(candidate.handoff_handle().as_ref());
    handoff.mark_old_stopped();
    drop(handoff);
    let candidate_state = mock.read_state().expect("read committed state");
    assert_eq!(
        candidate_state.proxy_server.as_deref(),
        Some("127.0.0.1:28080")
    );

    retiring.restore();
    assert_eq!(
        mock.read_state()
            .expect("read state after predecessor shutdown"),
        candidate_state,
        "a retired predecessor must not clobber the committed candidate"
    );
    candidate.restore();
    assert_eq!(
        mock.read_state().expect("read final state"),
        pre_core_state()
    );
}

#[test]
fn dropped_candidate_during_handoff_and_post_restore_failure_never_leak_stale_proxy() {
    let mock = Arc::new(MockWinInetBackend::new(pre_core_state()));
    let backend = Arc::clone(&mock) as Arc<dyn SystemProxyBackend>;

    // 1. Fresh candidate (predecessor had no systemProxy) dropped while handoff is active
    // must still restore the pre-Core baseline instead of leaking candidate writes.
    let handoff_none = enter_system_proxy_handoff(None);
    let candidate_only = SystemProxyGuard::apply_with_backend(
        &system_proxy_plan_on_port(28081),
        Arc::clone(&backend),
        None,
    )
    .expect("fresh candidate applies");
    assert_eq!(
        mock.read_state()
            .expect("read candidate state")
            .proxy_server
            .as_deref(),
        Some("127.0.0.1:28081")
    );
    drop(candidate_only);
    drop(handoff_none);
    assert_eq!(
        mock.read_state().expect("read restored baseline"),
        pre_core_state(),
        "dropping an uncommitted candidate inside handoff(None) must restore baseline"
    );

    // 2. If the predecessor has already been restored before candidate apply fails mid-write,
    // rollback must restore the live pre-Core baseline rather than the dead predecessor port.
    let mut active = SystemProxyGuard::apply_with_backend(
        &system_proxy_plan_on_port(18082),
        Arc::clone(&backend),
        None,
    )
    .expect("active generation applies");
    let active_handle = active.handoff_handle().expect("active slot");
    let handoff = enter_system_proxy_handoff(Some(&active_handle));
    active.restore();
    assert_eq!(
        mock.read_state().expect("predecessor restored"),
        pre_core_state()
    );

    *mock.fail_write_attr.lock().expect("fail_write_attr lock") = Some(ProxyAttr::ProxyEnable);
    assert!(
        SystemProxyGuard::apply_with_backend(
            &system_proxy_plan_on_port(28082),
            Arc::clone(&backend),
            None,
        )
        .is_err()
    );
    *mock.fail_write_attr.lock().expect("fail_write_attr lock") = None;
    drop(handoff);
    assert_eq!(
        mock.read_state()
            .expect("read state after mid-apply failure"),
        pre_core_state(),
        "mid-apply rollback after predecessor restore must not write dead predecessor state"
    );
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "covers apply, rollback, external preservation, and WinINet refresh error degradation"
)]
fn wininet_backend_triggers_refresh_on_apply_rollback_restore_and_degrades_on_error() {
    let plan = sample_system_proxy_plan();

    // 1. Positive: apply triggers 1 refresh, restore triggers 1 refresh.
    let mock = Arc::new(MockWinInetBackend::new(WinInetProxyState {
        proxy_enable: Some(0),
        proxy_server: None,
        proxy_override: None,
    }));
    let mut guard = SystemProxyGuard::apply_with_backend(
        &plan,
        Arc::clone(&mock) as Arc<dyn SystemProxyBackend>,
        None,
    )
    .expect("apply succeeds");
    assert_eq!(mock.refresh_calls.load(Ordering::Acquire), 1);
    assert_eq!(
        mock.read_state().expect("enabled proxy").proxy_enable,
        Some(1)
    );
    assert_eq!(
        mock.read_state()
            .expect("active proxy address")
            .proxy_server
            .as_deref(),
        Some("127.0.0.1:18080")
    );

    guard.restore();
    assert_eq!(mock.refresh_calls.load(Ordering::Acquire), 2);
    assert_eq!(
        mock.read_state()
            .expect("restored enable flag")
            .proxy_enable,
        Some(0)
    );
    assert_eq!(
        mock.read_state().expect("restored address").proxy_server,
        None
    );

    // 2. Negative (no-op restore): if all attributes were modified externally, restore preserves them and skips refresh.
    let mock_ext = Arc::new(MockWinInetBackend::new(WinInetProxyState::default()));
    let mut guard_ext = SystemProxyGuard::apply_with_backend(
        &plan,
        Arc::clone(&mock_ext) as Arc<dyn SystemProxyBackend>,
        None,
    )
    .expect("apply succeeds");
    assert_eq!(mock_ext.refresh_calls.load(Ordering::Acquire), 1);
    {
        let mut st = mock_ext.state.lock().expect("external proxy edit");
        st.proxy_enable = Some(0);
        st.proxy_server = Some("10.0.0.1:3128".to_owned());
        st.proxy_override = Some("*.corp.local".to_owned());
    }
    guard_ext.restore();
    assert_eq!(
        mock_ext.refresh_calls.load(Ordering::Acquire),
        1,
        "restore with zero mutated attributes must not issue spurious refresh"
    );

    // 3. Partial write failure rollback still invokes refresh once to broadcast rolled-back state.
    let mock_rb = Arc::new(MockWinInetBackend::new(WinInetProxyState {
        proxy_enable: Some(0),
        proxy_server: Some("192.168.1.1:8080".to_owned()),
        proxy_override: None,
    }));
    *mock_rb
        .fail_write_attr
        .lock()
        .expect("schedule write failure") = Some(ProxyAttr::ProxyEnable);
    let Err(err) = SystemProxyGuard::apply_with_backend(
        &plan,
        Arc::clone(&mock_rb) as Arc<dyn SystemProxyBackend>,
        None,
    ) else {
        panic!("apply must fail when ProxyEnable write fails");
    };
    assert!(err.to_string().contains("ProxyEnable"));
    assert_eq!(
        mock_rb.refresh_calls.load(Ordering::Acquire),
        1,
        "rollback after partial write must notify WinINet"
    );
    assert_eq!(
        mock_rb
            .read_state()
            .expect("rolled back address")
            .proxy_server
            .as_deref(),
        Some("192.168.1.1:8080")
    );

    // 4. Error degradation: refresh failure emits WARN logs on apply & restore without failing or rolling back writes.
    let temp_root =
        std::env::temp_dir().join(format!("weneed-proxy-refresh-{:032x}", fixture_id()));
    std::fs::create_dir(&temp_root).expect("reserve isolated proxy log directory");
    let log_cfg = serde_json::json!({
        "general": {
            "schema": { "major": 1, "minor": 0 },
            "log": {
                "runtime": {
                    "level": "warn",
                    "outputs": [{ "type": "file", "path": "sysproxy.log", "format": "text" }]
                }
            }
        },
        "inbound": [{
            "tag": "s",
            "protocol": "socks",
            "listen": { "address": "127.0.0.1", "port": 10922 }
        }],
        "outbound": [{ "tag": "d", "protocol": "direct" }],
        "route": { "final": "d" }
    });
    let core_log =
        load_core_config_json_at(&log_cfg.to_string(), &temp_root).expect("proxy log plan");
    let log_rt = Arc::new(LogRuntime::new_prepared(core_log.log()));
    log_rt.activate().expect("activate proxy warning sink");

    let mock_err = Arc::new(MockWinInetBackend::new(WinInetProxyState::default()));
    mock_err.fail_refresh.store(true, Ordering::Release);
    let mut guard_err = SystemProxyGuard::apply_with_backend(
        &plan,
        Arc::clone(&mock_err) as Arc<dyn SystemProxyBackend>,
        Some(Arc::clone(&log_rt)),
    )
    .expect("WinINet refresh error must degrade gracefully instead of failing apply");
    assert_eq!(
        mock_err
            .read_state()
            .expect("after refresh failure")
            .proxy_enable,
        Some(1)
    );
    assert_eq!(mock_err.refresh_calls.load(Ordering::Acquire), 1);

    guard_err.restore();
    assert_eq!(
        mock_err
            .read_state()
            .expect("restore after refresh failure")
            .proxy_enable,
        None
    );
    assert_eq!(mock_err.refresh_calls.load(Ordering::Acquire), 2);
    drop((guard_err, log_rt));

    let log_text = std::fs::read_to_string(temp_root.join("sysproxy.log"))
        .expect("sysproxy warning log should be written");
    let lines: Vec<&str> = log_text.lines().filter(|l| !l.trim().is_empty()).collect();
    assert_eq!(
        lines.len(),
        2,
        "expected apply + restore WARN lines: {lines:?}"
    );
    assert!(lines[0].contains("WARN") && lines[0].contains("after apply"));
    assert!(lines[1].contains("WARN") && lines[1].contains("after restore"));
    std::fs::remove_file(temp_root.join("sysproxy.log")).expect("release fixture log");
    std::fs::remove_dir(temp_root).expect("empty proxy fixture directory");
}

#[cfg(windows)]
#[test]
fn windows_registry_proxy_backend_live_wininet_refresh_succeeds() {
    let plan = sample_system_proxy_plan();
    let key = format!(
        r"HKCU\Software\WeneedTest\ProxyRefresh-{:032x}",
        fixture_id()
    );
    let backend = Arc::new(WindowsRegistryProxyBackend::for_key(&key).expect("valid HKCU key"));

    // Direct live refresh call succeeds without touching real Internet Settings keys.
    backend
        .finish_mutation()
        .expect("live WindowsRegistryProxyBackend::finish_mutation must succeed");

    let mut guard = SystemProxyGuard::apply_with_backend(
        &plan,
        Arc::clone(&backend) as Arc<dyn SystemProxyBackend>,
        None,
    )
    .expect("live apply on isolated HKCU test key succeeds");
    let applied = backend.read_state().expect("read applied state");
    assert_eq!(applied.proxy_enable, Some(1));
    assert_eq!(applied.proxy_server.as_deref(), Some("127.0.0.1:18080"));
    assert_eq!(applied.proxy_override.as_deref(), Some("localhost;127.*"));

    guard.restore();
    let restored = backend.read_state().expect("read restored state");
    assert_eq!(restored.proxy_enable, None);
    assert_eq!(restored.proxy_server, None);
    assert_eq!(restored.proxy_override, None);

    // Use the same disposable key. A populated OS variable detects an
    // accidental expansion as well as a conversion to plain REG_SZ.
    let raw = "%SystemRoot%;*.example";
    backend
        .write_expandable(ProxyAttr::ProxyOverride, raw)
        .expect("seed expandable bypass on the isolated key");
    let original = backend
        .read_state_with_types()
        .expect("original text and type");
    assert_eq!(original.0.proxy_override.as_deref(), Some(raw));
    assert!(original.1.bypass_expandable);
    let mut typed_guard = SystemProxyGuard::apply_with_backend(&plan, backend.clone(), None)
        .expect("install over expandable bypass on the isolated key");
    let (active, types) = backend.read_state_with_types().expect("managed plain text");
    assert_eq!(active.proxy_override.as_deref(), Some("localhost;127.*"));
    assert!(!types.bypass_expandable);
    typed_guard.restore();
    assert_eq!(
        backend.read_state_with_types().expect("restored raw type"),
        original
    );

    backend
        .delete_test_key()
        .expect("cleanup isolated HKCU test key");
}

#[path = "system_proxy_handoff_tests.rs"]
mod transfer;

#[path = "system_proxy_rollback_tests.rs"]
mod rollback_diagnostics;

#[path = "system_proxy_release_tests.rs"]
mod release;

#[path = "system_proxy_registry_types.rs"]
mod registry_types;

#[path = "system_proxy_inverse_tests.rs"]
mod inverse;
