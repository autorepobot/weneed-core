// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! The mock's refresh log captures transient publication as well as final state.
use super::{
    Arc, MockWinInetBackend, Mutex, Ordering, ProxyAttr, ProxyValue, SystemProxyBackend,
    SystemProxyGuard, WinInetProxyState, enter_system_proxy_handoff, pre_core_state,
    system_proxy_plan_on_port,
};
use std::io;

struct Observed {
    data: Arc<MockWinInetBackend>,
    published: Arc<Mutex<Vec<WinInetProxyState>>>,
}

impl Observed {
    fn new(initial: WinInetProxyState) -> Arc<Self> {
        Arc::new(Self {
            data: Arc::new(MockWinInetBackend::new(initial)),
            published: Arc::default(),
        })
    }

    fn wrapper(self: &Arc<Self>) -> Arc<Self> {
        Arc::new(Self {
            data: Arc::clone(&self.data),
            published: Arc::clone(&self.published),
        })
    }

    fn install(self: &Arc<Self>, port: u16) -> io::Result<SystemProxyGuard> {
        SystemProxyGuard::apply_with_backend(&system_proxy_plan_on_port(port), self.clone(), None)
    }

    fn snapshot(&self) -> WinInetProxyState {
        self.read_state().expect("simulated state")
    }

    fn fail(&self, attr: Option<ProxyAttr>) {
        *self.data.fail_write_attr.lock().expect("failure injection") = attr;
    }
}

impl SystemProxyBackend for Observed {
    fn store_identity(&self) -> crate::system_proxy::ProxyStore<'_> {
        self.data.store_identity()
    }

    fn read_state(&self) -> io::Result<WinInetProxyState> {
        self.data.read_state()
    }
    fn write_attr(&self, attr: ProxyAttr, value: Option<ProxyValue<'_>>) -> io::Result<()> {
        self.data.write_attr(attr, value)
    }
    fn finish_mutation(&self) -> io::Result<()> {
        self.published
            .lock()
            .expect("refresh log")
            .push(self.snapshot());
        self.data.finish_mutation()
    }
}

fn user() -> WinInetProxyState {
    WinInetProxyState {
        proxy_enable: Some(1),
        proxy_server: Some("prior.example:3128".into()),
        proxy_override: Some("example".into()),
    }
}

fn release_before_candidate(edit: bool, failed: bool) {
    let store = Observed::new(user());
    let mut first = store.install(18080).expect("active");
    let handle = first.handoff_handle().expect("active handle");
    let mut scope = enter_system_proxy_handoff(Some(&handle));
    if failed {
        store.fail(Some(ProxyAttr::ProxyServer));
    }
    first.restore();
    store.fail(None);
    let mut original = user();
    if failed {
        assert_eq!(
            store.snapshot().proxy_server.as_deref(),
            Some("127.0.0.1:18080")
        );
    } else {
        assert_eq!(store.snapshot(), original);
    }
    if edit {
        store
            .write_attr(
                ProxyAttr::ProxyServer,
                Some(ProxyValue::String("manual:8181")),
            )
            .expect("external update");
        original.proxy_server = Some("manual:8181".into());
    }
    let mut next = store
        .wrapper()
        .install(18081)
        .expect("successor after transient failure");
    scope.mark_adopted(next.handoff_handle().as_ref());
    scope.mark_old_stopped();
    drop(scope);
    next.restore();
    assert_eq!(store.snapshot(), original);
}

#[test]
fn a_failed_predecessor_release_cannot_publish_the_dead_port_on_later_shutdown() {
    release_before_candidate(false, true);
}

#[test]
fn an_external_edit_after_an_incomplete_release_survives() {
    release_before_candidate(true, true);
}

#[test]
fn a_completed_release_remains_a_fresh_observation() {
    release_before_candidate(false, false);
}

#[test]
fn a_notification_failure_does_not_retain_successfully_released_values() {
    let store = Observed::new(user());
    let mut old = store.install(18080).expect("active");
    let mut scope = enter_system_proxy_handoff(old.handoff_handle().as_ref());
    store.data.fail_refresh.store(true, Ordering::Release);
    old.restore();
    assert_eq!(store.snapshot(), user());
    let count = store.published.lock().expect("notifications").len();
    store.data.fail_refresh.store(false, Ordering::Release);
    let mut next = store.wrapper().install(18081).expect("fresh release");
    assert_eq!(
        store.published.lock().expect("notifications").len(),
        count + 1
    );
    scope.mark_adopted(next.handoff_handle().as_ref());
    drop(scope);
    next.restore();
    assert_eq!(store.snapshot(), user());
}

fn separate_stores(commit: bool) {
    let x = Observed::new(pre_core_state());
    let y = Observed::new(pre_core_state());
    let mut old = x.install(18080).expect("old store");
    let mut scope = enter_system_proxy_handoff(old.handoff_handle().as_ref());
    let mut candidate = y.install(18081).expect("different store");
    if commit {
        scope.mark_adopted(candidate.handoff_handle().as_ref());
    }
    old.restore();
    scope.mark_old_stopped();
    candidate.restore();
    drop(scope);
    assert_eq!(x.snapshot(), pre_core_state(), "old store leaked");
    assert_eq!(y.snapshot(), pre_core_state(), "new store leaked");
}

#[test]
fn an_independent_store_cannot_consume_predecessor_cleanup_on_discard() {
    separate_stores(false);
}

#[test]
fn an_independent_store_cannot_consume_predecessor_cleanup_on_commit() {
    separate_stores(true);
}

#[test]
fn two_wrappers_over_one_store_inherit_the_same_original_values() {
    for commit in [false, true] {
        let store = Observed::new(user());
        let mut old = store.install(18080).expect("active");
        let prior = store.snapshot();
        let mut scope = enter_system_proxy_handoff(old.handoff_handle().as_ref());
        let mut candidate = store.wrapper().install(18081).expect("same store");
        if commit {
            scope.mark_adopted(candidate.handoff_handle().as_ref());
            old.restore();
        }
        candidate.restore();
        if !commit {
            assert_eq!(store.snapshot(), prior);
        }
        drop(scope);
        old.restore();
        assert_eq!(store.snapshot(), user());
    }
}

fn retired_during_transfer(drop_old: bool, stop_first: bool) {
    let store = Observed::new(user());
    let old = store.install(18080).expect("active");
    let mut scope = enter_system_proxy_handoff(old.handoff_handle().as_ref());
    if stop_first {
        scope.mark_old_stopped();
    }
    let mut candidate = store.wrapper().install(18081).expect("candidate");
    if drop_old {
        drop(old);
    }
    if !stop_first {
        scope.mark_old_stopped();
    }
    let checkpoint = store.published.lock().expect("log").len();
    candidate.restore();
    let before_scope_drop = store.snapshot();
    drop(scope);
    let log = store.published.lock().expect("log");
    assert_eq!(
        before_scope_drop,
        user(),
        "stopped predecessor was resurrected"
    );
    assert_eq!(
        &log[checkpoint..],
        &[user()],
        "retirement published an old endpoint"
    );
    assert_eq!(store.snapshot(), user());
}

#[test]
fn same_thread_predecessor_drop_cannot_reactivate_the_retired_port() {
    retired_during_transfer(true, false);
}

#[test]
fn a_stop_signal_before_the_reservation_is_visible_on_discard() {
    retired_during_transfer(false, true);
}

#[test]
fn a_stop_signal_after_the_reservation_is_visible_on_discard() {
    retired_during_transfer(false, false);
}

fn failed_install(stop_inside: bool) {
    struct RejectEnable(Arc<Observed>, Mutex<Option<SystemProxyGuard>>);

    impl SystemProxyBackend for RejectEnable {
        fn store_identity(&self) -> crate::system_proxy::ProxyStore<'_> {
            self.0.store_identity()
        }

        fn read_state(&self) -> io::Result<WinInetProxyState> {
            self.0.read_state()
        }

        fn write_attr(&self, attr: ProxyAttr, value: Option<ProxyValue<'_>>) -> io::Result<()> {
            if attr == ProxyAttr::ProxyEnable {
                let old = self.1.lock().expect("predecessor").take();
                if let Some(mut old) = old {
                    std::thread::spawn(move || old.restore())
                        .join()
                        .expect("synchronous stop");
                }
                return Err(io::Error::other("failed candidate enable"));
            }
            self.0.write_attr(attr, value)
        }

        fn finish_mutation(&self) -> io::Result<()> {
            self.0.finish_mutation()
        }
    }

    let store = Observed::new(user());
    let old = store.install(18080).expect("active");
    let mut scope = enter_system_proxy_handoff(old.handoff_handle().as_ref());
    if !stop_inside {
        scope.mark_old_stopped();
    }
    let checkpoint = store.published.lock().expect("log").len();
    let error = SystemProxyGuard::apply_with_backend(
        &system_proxy_plan_on_port(18081),
        Arc::new(RejectEnable(
            store.clone(),
            Mutex::new(stop_inside.then_some(old)),
        )),
        None,
    )
    .err()
    .expect("candidate install fails");
    assert!(error.to_string().contains("failed candidate enable"));
    drop(scope);
    let log = store.published.lock().expect("log").clone();
    assert_eq!(store.snapshot(), user());
    assert_ne!(log[checkpoint..], []);
    assert!(
        log[checkpoint..]
            .iter()
            .all(|published| published == &user()),
        "{log:?}"
    );
}

#[test]
fn failed_install_after_stop_cannot_publish_a_retired_port_even_temporarily() {
    failed_install(false);
}

#[test]
fn failed_install_during_a_concurrent_stop_uses_the_user_baseline() {
    failed_install(true);
}

#[test]
fn a_persistent_release_error_cannot_become_a_successor_baseline() {
    let store = Observed::new(user());
    let mut old = store.install(18080).expect("active");
    let mut scope = enter_system_proxy_handoff(old.handoff_handle().as_ref());
    store.fail(Some(ProxyAttr::ProxyServer));
    old.restore();
    let incomplete = store.snapshot();
    assert!(store.wrapper().install(18081).is_err());
    assert_eq!(store.snapshot(), incomplete);
    store.fail(None);
    let mut next = store.wrapper().install(18082).expect("retry can recover");
    scope.mark_adopted(next.handoff_handle().as_ref());
    scope.mark_old_stopped();
    drop(scope);
    next.restore();
    assert_eq!(store.snapshot(), user());
}

#[test]
fn dropping_a_predecessor_without_an_extra_signal_is_a_stop() {
    let store = Observed::new(user());
    let old = store.install(18080).expect("active");
    let scope = enter_system_proxy_handoff(old.handoff_handle().as_ref());
    let mut candidate = store.wrapper().install(18081).expect("candidate");
    drop(old);
    let checkpoint = store.published.lock().expect("log").len();
    candidate.restore();
    assert_eq!(store.snapshot(), user());
    drop(scope);
    assert_eq!(
        &store.published.lock().expect("log")[checkpoint..],
        &[user()]
    );
}

fn failed_discard(old_stopped: bool, edited: bool) {
    let store = Observed::new(user());
    let mut old = store.install(18080).expect("active");
    let mut scope = enter_system_proxy_handoff(old.handoff_handle().as_ref());
    let mut candidate = store.wrapper().install(18081).expect("candidate");
    if old_stopped {
        scope.mark_old_stopped();
    }
    store.fail(Some(ProxyAttr::ProxyServer));
    candidate.restore();
    assert_eq!(
        store.snapshot().proxy_server.as_deref(),
        Some("127.0.0.1:18081")
    );
    store.fail(None);
    let mut expected = user();
    if edited {
        store
            .write_attr(
                ProxyAttr::ProxyServer,
                Some(ProxyValue::String("manual:8181")),
            )
            .expect("external edit");
        expected.proxy_server = Some("manual:8181".into());
    }
    let checkpoint = store.published.lock().expect("log").len();
    old.restore();
    drop(scope);
    assert_eq!(store.snapshot(), expected);
    assert!(
        store.published.lock().expect("log")[checkpoint..]
            .iter()
            .all(|change| change.proxy_server.as_deref() != Some("127.0.0.1:18080"))
    );
}

#[test]
fn old_shutdown_still_owns_unfinished_candidate_undo() {
    failed_discard(false, false);
}

#[test]
fn stopped_predecessor_retains_unfinished_terminal_candidate_cleanup() {
    failed_discard(true, false);
}

#[test]
fn unfinished_candidate_cleanup_preserves_later_manual_changes() {
    for stopped in [true, false] {
        failed_discard(stopped, true);
    }
}

#[test]
fn a_successor_never_inherits_an_abandoned_candidate_as_its_baseline() {
    let store = Observed::new(user());
    let mut old = store.install(18080).expect("active");
    let mut scope = enter_system_proxy_handoff(old.handoff_handle().as_ref());
    let mut candidate = store.wrapper().install(18081).expect("provisional owner");
    store.fail(Some(ProxyAttr::ProxyServer));
    candidate.restore();
    store.fail(None);
    let mut next = store
        .wrapper()
        .install(18082)
        .expect("retry live predecessor");
    scope.mark_adopted(next.handoff_handle().as_ref());
    old.restore();
    drop(scope);
    next.restore();
    assert_eq!(store.snapshot(), user());
}
