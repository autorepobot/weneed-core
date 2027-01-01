// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Handoff races use only a process-local mock, with explicit thread joins.

use super::{
    Arc, MockWinInetBackend, SystemProxyBackend, SystemProxyGuard, enter_system_proxy_handoff,
    pre_core_state, system_proxy_plan_on_port,
};

fn install(backend: &Arc<MockWinInetBackend>, port: u16) -> SystemProxyGuard {
    SystemProxyGuard::apply_with_backend(&system_proxy_plan_on_port(port), backend.clone(), None)
        .expect("install simulated proxy")
}

#[test]
fn predecessor_shutdown_on_another_thread_cannot_disable_the_pending_successor() {
    for port in [18080, 18081] {
        let backend = Arc::new(MockWinInetBackend::new(pre_core_state()));
        let mut old = install(&backend, 18080);
        let handle = old.handoff_handle().expect("old owner");
        let mut scope = enter_system_proxy_handoff(Some(&handle));
        let mut next = install(&backend, port);
        let active = backend.read_state().expect("pending values");
        std::thread::spawn(move || old.restore())
            .join()
            .expect("old supervisor exit");
        let during = backend.read_state().expect("before commit");
        scope.mark_adopted(next.handoff_handle().as_ref());
        scope.mark_old_stopped();
        drop(scope);
        assert_eq!(during, active, "the pending writes still own all groups");
        assert_eq!(backend.read_state().expect("committed"), active);
        next.restore();
        assert_eq!(backend.read_state().expect("final"), pre_core_state());
    }
}

#[test]
fn one_pending_successor_excludes_a_second_takeover_of_the_same_owner() {
    let backend = Arc::new(MockWinInetBackend::new(pre_core_state()));
    let mut old = install(&backend, 18080);
    let handle = old.handoff_handle().expect("old owner");
    let scope = enter_system_proxy_handoff(Some(&handle));
    let mut next = install(&backend, 18081);
    let active = backend.read_state().expect("pending values");
    let duplicate = std::thread::scope(|threads| {
        threads
            .spawn(|| {
                let _other = enter_system_proxy_handoff(Some(&handle));
                SystemProxyGuard::apply_with_backend(
                    &system_proxy_plan_on_port(18082),
                    backend.clone(),
                    None,
                )
                .err()
                .map(|error| error.kind())
            })
            .join()
            .expect("concurrent application")
    });
    assert_eq!(duplicate, Some(std::io::ErrorKind::WouldBlock));
    assert_eq!(backend.read_state().expect("still pending"), active);
    next.restore();
    drop(scope);
    old.restore();
    assert_eq!(backend.read_state().expect("final"), pre_core_state());
}

#[test]
fn a_different_handoff_frame_cannot_commit_another_owners_candidate() {
    let backend = Arc::new(MockWinInetBackend::new(pre_core_state()));
    let mut old = install(&backend, 18080);
    let active = backend.read_state().expect("old active");
    let handle = old.handoff_handle().expect("old owner");
    let scope = enter_system_proxy_handoff(Some(&handle));
    let next = install(&backend, 18081);
    let mut unrelated = enter_system_proxy_handoff(None);
    unrelated.mark_adopted(next.handoff_handle().as_ref());
    drop(unrelated);
    drop(next);
    drop(scope);
    assert_eq!(backend.read_state().expect("old active again"), active);
    old.restore();
    assert_eq!(backend.read_state().expect("final"), pre_core_state());
}
