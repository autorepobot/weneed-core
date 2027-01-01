// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::{
    Arc, MockWinInetBackend, Mutex, Ordering, ProxyAttr, ProxyValue, SystemProxyBackend,
    SystemProxyGuard, WinInetProxyState, enter_system_proxy_handoff, pre_core_state,
    sample_system_proxy_plan, system_proxy_plan_on_port,
};
use std::io;

struct Faults {
    data: Arc<MockWinInetBackend>,
    previous: Mutex<Option<SystemProxyGuard>>,
    deny_delete: bool,
    edit_during_undo: bool,
}

impl Faults {
    fn new() -> Self {
        Self {
            data: Arc::new(MockWinInetBackend::new(pre_core_state())),
            previous: Mutex::new(None),
            deny_delete: false,
            edit_during_undo: false,
        }
    }
}

impl SystemProxyBackend for Faults {
    fn store_identity(&self) -> crate::system_proxy::ProxyStore<'_> {
        self.data.store_identity()
    }

    fn read_state(&self) -> io::Result<WinInetProxyState> {
        let previous = self.previous.lock().expect("test owner").take();
        if let Some(mut old) = previous {
            std::thread::spawn(move || old.restore())
                .join()
                .expect("old stop inside the first observation");
        }
        self.data.read_state()
    }

    fn write_attr(&self, attr: ProxyAttr, value: Option<ProxyValue<'_>>) -> io::Result<()> {
        if attr == ProxyAttr::ProxyOverride && value.is_none() {
            if self.deny_delete {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "delete denied",
                ));
            }
            if self.edit_during_undo {
                self.data.write_attr(
                    ProxyAttr::ProxyServer,
                    Some(ProxyValue::String("manual:8888")),
                )?;
            }
        }
        self.data.write_attr(attr, value)
    }

    fn finish_mutation(&self) -> io::Result<()> {
        self.data.finish_mutation()
    }
}

fn partial_failure(backend: &Arc<Faults>) -> io::Error {
    *backend
        .data
        .fail_write_attr
        .lock()
        .expect("inject enable failure") = Some(ProxyAttr::ProxyEnable);
    let failure =
        SystemProxyGuard::apply_with_backend(&sample_system_proxy_plan(), backend.clone(), None)
            .err()
            .expect("injected enable failure");
    assert_eq!(backend.data.refresh_calls.load(Ordering::Acquire), 1);
    failure
}

#[test]
fn partial_apply_reports_rollback_delete_failure_and_continues_restoring() {
    let backend = Arc::new(Faults {
        deny_delete: true,
        ..Faults::new()
    });
    let failure = partial_failure(&backend);
    let message = failure.to_string();
    assert!(
        [
            "ProxyEnable",
            "rollback failed",
            "ProxyOverride",
            "delete denied"
        ]
        .iter()
        .all(|name| message.contains(name)),
        "{message}"
    );
    let expected = WinInetProxyState {
        proxy_override: Some("localhost;127.*".into()),
        ..pre_core_state()
    };
    assert_eq!(
        backend.read_state().expect("read back after rollback"),
        expected
    );
}

#[test]
fn an_edit_between_undo_operations_releases_only_the_changed_attribute() {
    let backend = Arc::new(Faults {
        edit_during_undo: true,
        ..Faults::new()
    });
    let failure = partial_failure(&backend);
    assert!(failure.to_string().contains("ProxyEnable"));
    assert_eq!(
        backend.read_state().expect("after undo"),
        WinInetProxyState {
            proxy_server: Some("manual:8888".into()),
            ..pre_core_state()
        }
    );
}

#[test]
fn stopping_during_the_first_candidate_read_keeps_the_original_baseline() {
    let backend = Arc::new(Faults::new());
    let initial = SystemProxyGuard::apply_with_backend(
        &sample_system_proxy_plan(),
        backend.data.clone(),
        None,
    )
    .expect("initial owner");
    let handle = initial.handoff_handle().expect("handoff");
    *backend.previous.lock().expect("park owner") = Some(initial);
    let scope = enter_system_proxy_handoff(Some(&handle));
    let mut next = SystemProxyGuard::apply_with_backend(
        &system_proxy_plan_on_port(18181),
        backend.clone(),
        None,
    )
    .expect("candidate after stop");
    assert_eq!(
        backend.read_state().expect("candidate value").proxy_enable,
        Some(1)
    );
    next.restore();
    drop(scope);
    assert_eq!(
        backend.read_state().expect("one terminal restore"),
        pre_core_state()
    );
}
