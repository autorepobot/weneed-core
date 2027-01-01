// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Deterministic failures and joined stop callbacks, with no live platform calls.

use super::{
    Arc, Mutex, ProxyAttr, ProxyValue, RegistryTextKinds, SystemProxyBackend, SystemProxyGuard,
    WinInetProxyState, enter_system_proxy_handoff, io, system_proxy_plan_on_port,
};

const OLD: &str = "127.0.0.1:18080";
const FAILED: &str = "127.0.0.1:18081";
const USER: &str = "%USERPROXY%:3128";
const EDITED: &str = "manual.example:9200";

type Snapshot = (WinInetProxyState, RegistryTextKinds);

fn original() -> Snapshot {
    (
        WinInetProxyState {
            proxy_enable: Some(1),
            proxy_server: Some(USER.into()),
            proxy_override: Some("*.prior".into()),
        },
        RegistryTextKinds {
            server_expandable: true,
            bypass_expandable: false,
        },
    )
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Barrier {
    RejectEnable,
    InverseRead,
    AfterOldWrite,
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum InverseFault {
    #[default]
    None,
    Reject,
    ReportAfterWrite,
    UncertainRelease,
}

#[derive(Default)]
struct Data {
    snapshot: Snapshot,
    unreadable: bool,
    probe_failures: usize,
    failed_probes: usize,
    reject_enable: bool,
    inverse: InverseFault,
    history: Vec<Snapshot>,
    writes: Vec<ProxyAttr>,
    alarm: Option<(Barrier, SystemProxyGuard, bool)>,
    after_stop: Option<(usize, usize)>,
}

struct Store(Mutex<Data>);

impl Store {
    fn new(snapshot: Snapshot) -> Arc<Self> {
        Arc::new(Self(Mutex::new(Data {
            snapshot,
            ..Data::default()
        })))
    }

    fn state(&self) -> std::sync::MutexGuard<'_, Data> {
        self.0.lock().expect("simulated user store")
    }

    fn install(self: &Arc<Self>, port: u16) -> io::Result<SystemProxyGuard> {
        SystemProxyGuard::apply_with_backend(&system_proxy_plan_on_port(port), self.clone(), None)
    }

    fn stop_at(&self, event: Barrier, owner: SystemProxyGuard, edit: bool) {
        self.state().alarm = Some((event, owner, edit));
    }

    fn edit(&self) {
        let mut state = self.state();
        state.snapshot.0.proxy_server = Some(EDITED.into());
        state.snapshot.1.server_expandable = false;
    }

    fn signal(&self, event: Barrier) {
        let pending = {
            let mut state = self.state();
            if state.alarm.as_ref().is_some_and(|(at, _, _)| *at == event) {
                state.alarm.take()
            } else {
                None
            }
        };
        if let Some((_, mut old, edit)) = pending {
            std::thread::spawn(move || old.restore())
                .join()
                .expect("supervisor stop");
            if edit {
                self.edit();
            }
            let mut state = self.state();
            state.after_stop = Some((state.writes.len(), state.history.len()));
        }
    }

    fn observed(&self, attr: Option<ProxyAttr>) -> io::Result<Snapshot> {
        self.signal(Barrier::InverseRead);
        let mut state = self.state();
        if state.after_stop.is_some()
            && attr == Some(ProxyAttr::ProxyServer)
            && state.probe_failures > 0
        {
            state.probe_failures -= 1;
            state.failed_probes += 1;
            return Err(io::Error::other("server inverse probe unavailable"));
        }
        if state.unreadable && attr.is_none_or(|field| field == ProxyAttr::ProxyOverride) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unsupported external bypass",
            ));
        }
        Ok(state.snapshot.clone())
    }

    fn set_server(&self, value: Option<&str>, expandable: bool) -> io::Result<()> {
        let mut state = self.state();
        if state.inverse == InverseFault::UncertainRelease && value == Some(USER) {
            state.after_stop = Some((state.writes.len(), state.history.len()));
            state.probe_failures = 1;
            state.inverse = InverseFault::None;
            return Err(io::Error::other(
                "terminal setter and observation unavailable",
            ));
        }
        if state.inverse == InverseFault::Reject
            && state.snapshot.0.proxy_server.as_deref() == Some(FAILED)
        {
            return Err(io::Error::other("server undo denied"));
        }
        state.snapshot.0.proxy_server = value.map(str::to_owned);
        state.snapshot.1.server_expandable = expandable;
        state.writes.push(ProxyAttr::ProxyServer);
        drop(state);
        if value == Some(OLD) {
            self.signal(Barrier::AfterOldWrite);
            if self.state().inverse == InverseFault::ReportAfterWrite {
                return Err(io::Error::other(
                    "old address written before reporting failure",
                ));
            }
        }
        Ok(())
    }

    fn reject_install_and_inverse(&self) {
        let mut state = self.state();
        state.reject_enable = true;
        state.inverse = InverseFault::Reject;
    }

    fn clear_failures(&self) {
        let mut state = self.state();
        state.reject_enable = false;
        state.inverse = InverseFault::None;
    }

    fn assert_terminal(&self, edited: bool) {
        let mut expected = original();
        if edited {
            expected.0.proxy_server = Some(EDITED.into());
            expected.1.server_expandable = false;
        }
        let actual = self.state().snapshot.clone();
        assert_eq!(actual, expected);
    }

    fn assert_retired(&self, check_writes: bool) {
        let data = self.state();
        let (start, refresh) = data.after_stop.expect("supervisor joined");
        let snapshots = data.history[refresh..].to_vec();
        let writes = data.writes[start..].to_vec();
        drop(data);
        assert_ne!(snapshots, []);
        assert!(
            snapshots
                .iter()
                .all(|s| s.0.proxy_server.as_deref() != Some(OLD)),
            "{snapshots:?}"
        );
        if check_writes {
            assert_eq!(
                writes
                    .iter()
                    .filter(|&&attr| attr == ProxyAttr::ProxyServer)
                    .count(),
                1,
                "no intermediate server restoration after the joined stop"
            );
        }
    }
}

impl SystemProxyBackend for Store {
    fn read_state(&self) -> io::Result<WinInetProxyState> {
        self.observed(None).map(|pair| pair.0)
    }
    fn read_state_with_types(&self) -> io::Result<Snapshot> {
        self.observed(None)
    }
    fn read_for_restore(&self, field: ProxyAttr) -> io::Result<Snapshot> {
        self.observed(Some(field))
    }
    fn write_expandable(&self, attr: ProxyAttr, raw: &str) -> io::Result<()> {
        assert_eq!(attr, ProxyAttr::ProxyServer);
        self.set_server(Some(raw), true)
    }
    fn write_attr(&self, attr: ProxyAttr, value: Option<ProxyValue<'_>>) -> io::Result<()> {
        if attr == ProxyAttr::ProxyEnable && self.state().reject_enable {
            self.signal(Barrier::RejectEnable);
            return Err(io::Error::other("candidate enable denied"));
        }
        let mut state = self.state();
        match (attr, value) {
            (ProxyAttr::ProxyEnable, Some(ProxyValue::Dword(v))) => {
                state.snapshot.0.proxy_enable = Some(v);
            }
            (ProxyAttr::ProxyOverride, Some(ProxyValue::String(v))) => {
                state.snapshot.0.proxy_override = Some(v.into());
            }
            (ProxyAttr::ProxyOverride, None) => state.snapshot.0.proxy_override = None,
            (ProxyAttr::ProxyServer, Some(ProxyValue::String(v))) => {
                drop(state);
                return self.set_server(Some(v), false);
            }
            (ProxyAttr::ProxyServer, None) => {
                drop(state);
                return self.set_server(None, false);
            }
            _ => return Err(io::ErrorKind::InvalidData.into()),
        }
        state.writes.push(attr);
        Ok(())
    }
    fn finish_mutation(&self) -> io::Result<()> {
        let mut state = self.state();
        let snapshot = state.snapshot.clone();
        state.history.push(snapshot);
        Ok(())
    }
}

#[test]
fn a_malformed_initial_bypass_prevents_every_write() {
    let store = Store::new(original());
    store.state().unreadable = true;
    let failure = store.install(18080).err().expect("strict baseline");
    assert_eq!(failure.kind(), io::ErrorKind::InvalidData);
    let state = store.state();
    assert_eq!(state.writes, []);
    assert_eq!(state.history, []);
}

#[test]
fn an_unreadable_bypass_cannot_strand_the_enabled_retiring_endpoint() {
    let initial = WinInetProxyState {
        proxy_enable: Some(0),
        ..WinInetProxyState::default()
    };
    let store = Store::new((initial, RegistryTextKinds::default()));
    let mut old = store.install(18080).expect("active proxy");
    let scope = enter_system_proxy_handoff(old.handoff_handle().as_ref());
    {
        let mut state = store.state();
        state.snapshot.0.proxy_override = Some("external binary marker".into());
        state.unreadable = true;
        state.history.clear();
        state.writes.clear();
    }
    old.restore();
    let after = store.state().snapshot.0.clone();
    assert_eq!(after.proxy_enable, Some(0));
    assert_eq!(after.proxy_server, None);
    assert_eq!(
        after.proxy_override.as_deref(),
        Some("external binary marker")
    );
    assert_eq!(
        store.state().writes,
        [ProxyAttr::ProxyEnable, ProxyAttr::ProxyServer]
    );
    assert_eq!(store.state().history.len(), 1);
    let error = store
        .install(18081)
        .err()
        .expect("failed field still visible")
        .to_string();
    drop(scope);
    assert!(
        error.contains("ProxyOverride") && error.contains("unsupported external bypass"),
        "{error}"
    );
    assert!(
        !error.contains("ProxyEnable:") && !error.contains("ProxyServer:"),
        "{error}"
    );
    assert_eq!(store.state().history.len(), 1);
}

fn attempt_failed_candidate(store: &Arc<Store>) {
    store.reject_install_and_inverse();
    let failure = store
        .install(18081)
        .err()
        .expect("failed apply")
        .to_string();
    assert!(
        failure.contains("candidate enable denied") && failure.contains("server undo denied"),
        "{failure}"
    );
    assert_eq!(
        store.state().snapshot.0.proxy_server.as_deref(),
        Some(FAILED)
    );
    store.clear_failures();
}

#[test]
fn failed_install_and_undo_retains_the_typed_baseline_for_old_shutdown() {
    let store = Store::new(original());
    let mut old = store.install(18080).expect("old owner");
    let scope = enter_system_proxy_handoff(old.handoff_handle().as_ref());
    attempt_failed_candidate(&store);
    old.restore();
    drop(scope);
    store.assert_terminal(false);
}

#[test]
fn failed_install_and_undo_cannot_become_a_third_generations_baseline() {
    let store = Store::new(original());
    let mut old = store.install(18080).expect("old owner");
    let mut scope = enter_system_proxy_handoff(old.handoff_handle().as_ref());
    attempt_failed_candidate(&store);
    let mut next = store.install(18082).expect("recovered successor");
    scope.mark_adopted(next.handoff_handle().as_ref());
    old.restore();
    drop(scope);
    next.restore();
    store.assert_terminal(false);
}

#[test]
fn a_manual_edit_after_failed_install_and_undo_survives() {
    let store = Store::new(original());
    let mut old = store.install(18080).expect("old owner");
    let scope = enter_system_proxy_handoff(old.handoff_handle().as_ref());
    attempt_failed_candidate(&store);
    store.edit();
    old.restore();
    drop(scope);
    store.assert_terminal(true);
}

#[test]
fn a_stop_during_a_failed_install_and_undo_retries_only_terminal_values() {
    let store = Store::new(original());
    let old = store.install(18080).expect("old owner");
    let scope = enter_system_proxy_handoff(old.handoff_handle().as_ref());
    store.stop_at(Barrier::RejectEnable, old, false);
    attempt_failed_candidate(&store);
    // The supervisor has already returned. No second stop signal is required.
    drop(scope);
    store.assert_terminal(false);
    store.assert_retired(false);
}

fn stop_at_inverse(event: Barrier, edited: bool) {
    let store = Store::new(original());
    let old = store.install(18080).expect("old owner");
    let scope = enter_system_proxy_handoff(old.handoff_handle().as_ref());
    let mut next = store.install(18081).expect("pending");
    store.stop_at(event, old, edited);
    next.restore();
    store.assert_terminal(edited);
    drop(scope);
    store.assert_retired(event == Barrier::InverseRead && !edited);
}

#[test]
fn a_joined_stop_inside_the_first_inverse_read_prevents_a_retired_refresh() {
    stop_at_inverse(Barrier::InverseRead, false);
}

#[test]
fn an_edited_endpoint_survives_a_joined_stop_inside_the_inverse_read() {
    stop_at_inverse(Barrier::InverseRead, true);
}

#[test]
fn a_stop_after_an_inverse_write_is_observed_before_the_refresh() {
    stop_at_inverse(Barrier::AfterOldWrite, false);
}

#[test]
fn a_late_undo_error_cannot_publish_a_predecessor_stopped_before_refresh() {
    let store = Store::new(original());
    let old = store.install(18080).expect("old owner");
    let scope = enter_system_proxy_handoff(old.handoff_handle().as_ref());
    store.state().snapshot.0.proxy_override = Some("manual bypass".into());
    let mut next = store.install(18081).expect("candidate");
    store.state().inverse = InverseFault::ReportAfterWrite;
    store.stop_at(Barrier::AfterOldWrite, old, false);
    next.restore();
    drop(scope);
    let mut expected = original();
    expected.0.proxy_override = Some("manual bypass".into());
    let actual = store.state().snapshot.clone();
    assert_eq!(actual, expected);
    store.assert_retired(false);
}

#[test]
fn an_unreadable_bypass_does_not_block_the_immediate_server_inverse() {
    let store = Store::new(original());
    let mut old = store.install(18080).expect("active owner");
    let scope = enter_system_proxy_handoff(old.handoff_handle().as_ref());
    let mut next = store.install(18081).expect("pending");
    store.state().unreadable = true;
    store.state().snapshot.0.proxy_override = Some("external binary marker".into());
    next.restore();
    let reverted = store.state().snapshot.clone();
    assert_eq!(reverted.0.proxy_server.as_deref(), Some(OLD));
    old.restore();
    drop(scope);
    let mut expected = original();
    expected.0.proxy_override = Some("external binary marker".into());
    let actual = store.state().snapshot.clone();
    assert_eq!(actual, expected);
}

#[test]
fn a_joined_stop_is_observed_when_retrying_earlier_incomplete_undo() {
    let store = Store::new(original());
    let old = store.install(18080).expect("old owner");
    let mut scope = enter_system_proxy_handoff(old.handoff_handle().as_ref());
    let mut abandoned = store.install(18081).expect("provisional candidate");
    store.state().inverse = InverseFault::Reject;
    abandoned.restore();
    store.clear_failures();
    store.stop_at(Barrier::InverseRead, old, false);
    let mut next = store.install(18082).expect("retry previous receipt");
    scope.mark_adopted(next.handoff_handle().as_ref());
    drop(scope);
    next.restore();
    store.assert_terminal(false);
    store.assert_retired(false);
}

#[derive(Clone, Copy)]
enum Retry {
    FrameDrop,
    StoppedCandidate,
    NewClaim,
}

fn terminal_retry(retry: Retry) {
    let initial = WinInetProxyState {
        proxy_enable: Some(0),
        ..WinInetProxyState::default()
    };
    let store = Store::new((initial, RegistryTextKinds::default()));
    let mut old = store.install(18080).expect("active proxy");
    let scope = enter_system_proxy_handoff(old.handoff_handle().as_ref());
    let mut candidate = matches!(retry, Retry::StoppedCandidate)
        .then(|| store.install(18081).expect("provisional proxy"));
    {
        let mut state = store.state();
        state.unreadable = true;
        state.snapshot.0.proxy_override = Some("unreadable bypass".into());
        state.writes.clear();
        state.history.clear();
    }
    old.restore();
    if let Some(guard) = &mut candidate {
        guard.restore();
    }
    let (released, writes, count) = {
        let state = store.state();
        (
            state.snapshot.0.clone(),
            state.writes.clone(),
            state.history.len(),
        )
    };
    assert_eq!(released.proxy_enable, Some(0));
    assert_eq!(released.proxy_server, None);
    assert_eq!(writes, [ProxyAttr::ProxyEnable, ProxyAttr::ProxyServer]);
    assert_eq!(count, 1);
    {
        let mut state = store.state();
        // The user deliberately chooses a different endpoint and enables it.
        state.snapshot.0.proxy_server = Some(EDITED.into());
        state.snapshot.0.proxy_enable = Some(1);
        state.writes.clear();
        state.history.clear();
    }
    if matches!(retry, Retry::NewClaim) {
        store.state().unreadable = false;
        let mut next = store.install(18082).expect("recovered bypass");
        next.restore();
    }
    drop(scope);
    let state = store.state();
    assert_eq!(state.snapshot.0.proxy_server.as_deref(), Some(EDITED));
    assert_eq!(
        state.snapshot.0.proxy_enable,
        Some(1),
        "retry reclaimed a released enable bit"
    );
    if !matches!(retry, Retry::NewClaim) {
        assert_eq!(state.writes, []);
        assert_eq!(state.history, []);
    }
}

#[test]
fn a_terminal_retry_does_not_disable_a_new_manual_proxy() {
    terminal_retry(Retry::FrameDrop);
}

#[test]
fn a_stopped_discard_transfers_only_outstanding_terminal_obligations() {
    terminal_retry(Retry::StoppedCandidate);
}

#[test]
fn a_recovered_bypass_cannot_reclaim_the_users_enable_bit_on_the_next_claim() {
    terminal_retry(Retry::NewClaim);
}

fn uncertain_address(failures: usize, edited: bool) {
    let mut initial = original();
    if failures > 1 {
        initial.0.proxy_enable = Some(0);
    }
    let store = Store::new(initial.clone());
    let old = store.install(18080).expect("active");
    let scope = enter_system_proxy_handoff(old.handoff_handle().as_ref());
    store.state().snapshot.0.proxy_override = Some("manual bypass".into());
    let mut candidate = store.install(18081).expect("candidate");
    {
        let mut state = store.state();
        state.inverse = InverseFault::ReportAfterWrite;
        state.probe_failures = failures;
    }
    store.stop_at(Barrier::AfterOldWrite, old, edited);
    candidate.restore();
    let (failed, remaining, history) = {
        let mut state = store.state();
        let start = state.after_stop.map(|(_, index)| index);
        let remaining = std::mem::take(&mut state.probe_failures);
        (
            state.failed_probes,
            remaining,
            start.map(|index| state.history[index..].to_vec()),
        )
    };
    let history = history.expect("joined stop");
    assert!(failed > 0);
    assert!(
        history
            .iter()
            .all(|s| s.0.proxy_server.as_deref() != Some(OLD)),
        "unresolved former owner was published: {history:?}"
    );
    if failures > 1 {
        assert!(remaining > 0);
        assert_eq!(history, [], "no refresh while the endpoint is unknown");
    }
    drop(scope);
    let mut expected = initial;
    expected.0.proxy_override = Some("manual bypass".into());
    if edited {
        expected.0.proxy_server = Some(EDITED.into());
        expected.1.server_expandable = false;
    }
    let actual = store.state().snapshot.clone();
    assert_eq!(actual, expected);
    store.assert_retired(false);
}

#[test]
fn terminal_setter_and_probe_errors_also_hold_other_fields_until_confirmation() {
    let mut initial = original();
    initial.0.proxy_enable = Some(0);
    let store = Store::new(initial.clone());
    let mut old = store.install(18080).expect("active proxy");
    let scope = enter_system_proxy_handoff(old.handoff_handle().as_ref());
    store.state().inverse = InverseFault::UncertainRelease;
    old.restore();
    let intermediate = store.state().snapshot.clone();
    drop(scope);
    assert_eq!(intermediate.0.proxy_enable, Some(0));
    assert_eq!(intermediate.0.proxy_override, initial.0.proxy_override);
    let actual = store.state().snapshot.clone();
    assert_eq!(actual, initial);
    store.assert_retired(false);
}

#[test]
fn one_failed_probe_after_a_retiring_write_cannot_publish_the_old_port() {
    uncertain_address(1, false);
}

#[test]
fn an_unresolved_server_blocks_refresh_until_a_later_terminal_retry() {
    uncertain_address(32, false);
}

#[test]
fn recovering_an_unknown_inverse_preserves_an_independent_edit() {
    uncertain_address(1, true);
}
