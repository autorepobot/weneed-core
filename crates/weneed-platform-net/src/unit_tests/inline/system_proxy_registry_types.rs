// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Model the storage type and exact unexpanded text without accessing HKCU.

use super::{
    Arc, AtomicBool, Mutex, Ordering, ProxyAttr, ProxyValue, RegistryTextKinds, SystemProxyBackend,
    SystemProxyGuard, WinInetProxyState, enter_system_proxy_handoff, io, system_proxy_plan_on_port,
};

type Snapshot = (WinInetProxyState, RegistryTextKinds);

struct Store {
    state: Mutex<Snapshot>,
    reject_enable: AtomicBool,
}

impl Store {
    fn new(server: bool, bypass: bool) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new((
                WinInetProxyState {
                    proxy_enable: Some(1),
                    proxy_server: Some("%ORIGINAL_PROXY%:8080".into()),
                    proxy_override: Some(" %RAW%;*.example;\u{4e57} ".into()),
                },
                RegistryTextKinds {
                    server_expandable: server,
                    bypass_expandable: bypass,
                },
            )),
            reject_enable: AtomicBool::new(false),
        })
    }

    fn snapshot(&self) -> Snapshot {
        self.state
            .lock()
            .expect("simulated registry values")
            .clone()
    }

    fn install(self: &Arc<Self>, port: u16) -> io::Result<SystemProxyGuard> {
        SystemProxyGuard::apply_with_backend(&system_proxy_plan_on_port(port), self.clone(), None)
    }

    fn set_text(&self, attr: ProxyAttr, value: &str, expandable: bool) -> io::Result<()> {
        let mut current = self.state.lock().expect("typed update");
        match attr {
            ProxyAttr::ProxyServer => {
                current.0.proxy_server = Some(value.into());
                current.1.server_expandable = expandable;
            }
            ProxyAttr::ProxyOverride => {
                current.0.proxy_override = Some(value.into());
                current.1.bypass_expandable = expandable;
            }
            ProxyAttr::ProxyEnable => return Err(io::ErrorKind::InvalidInput.into()),
        }
        Ok(())
    }
}

impl SystemProxyBackend for Store {
    fn read_state(&self) -> io::Result<WinInetProxyState> {
        Ok(self.snapshot().0)
    }

    fn read_state_with_types(&self) -> io::Result<Snapshot> {
        Ok(self.snapshot())
    }

    fn write_attr(&self, attr: ProxyAttr, value: Option<ProxyValue<'_>>) -> io::Result<()> {
        match (attr, value) {
            (ProxyAttr::ProxyEnable, Some(ProxyValue::Dword(v))) => {
                if self.reject_enable.load(Ordering::Acquire) {
                    return Err(io::Error::other("candidate enable refused"));
                }
                self.state.lock().expect("enable").0.proxy_enable = Some(v);
                Ok(())
            }
            (_, Some(ProxyValue::String(raw))) => self.set_text(attr, raw, false),
            _ => Err(io::ErrorKind::InvalidInput.into()),
        }
    }

    fn write_expandable(&self, attr: ProxyAttr, raw: &str) -> io::Result<()> {
        self.set_text(attr, raw, true)
    }
}

#[test]
fn release_and_committed_reload_preserve_each_raw_string_type() {
    for server in [false, true] {
        for bypass in [false, true] {
            let store = Store::new(server, bypass);
            let user = store.snapshot();
            let mut old = store.install(18080).expect("install");
            assert_eq!(store.snapshot().1, RegistryTextKinds::default());
            let mut scope = enter_system_proxy_handoff(old.handoff_handle().as_ref());
            let mut next = store.install(18081).expect("successor");
            scope.mark_adopted(next.handoff_handle().as_ref());
            scope.mark_old_stopped();
            old.restore();
            drop(scope);
            next.restore();
            assert_eq!(store.snapshot(), user);
        }
    }
}

#[test]
fn failed_install_restores_unexpanded_text_with_the_original_type() {
    let store = Store::new(true, true);
    let user = store.snapshot();
    store.reject_enable.store(true, Ordering::Release);
    assert!(store.install(18080).is_err());
    assert_eq!(store.snapshot(), user);
}

#[test]
fn changing_only_the_type_releases_ownership_on_stop_and_on_reload() {
    for commit in [None, Some(false), Some(true)] {
        let store = Store::new(false, false);
        let mut expected = store.snapshot();
        let mut active = store.install(18080).expect("active owner");
        let mut edited = store.snapshot();
        // The displayed values remain identical. The replacement type is new.
        store.state.lock().expect("edit").1.server_expandable = true;
        edited.1.server_expandable = true;
        expected.0.proxy_server.clone_from(&edited.0.proxy_server);
        expected.1.server_expandable = true;
        if let Some(adopt) = commit {
            let mut scope = enter_system_proxy_handoff(active.handoff_handle().as_ref());
            let mut next = store.install(18081).expect("candidate");
            if adopt {
                scope.mark_adopted(next.handoff_handle().as_ref());
                active.restore();
            }
            next.restore();
            if !adopt {
                assert_eq!(
                    store.snapshot(),
                    edited,
                    "undo must restore the actual observation"
                );
            }
            drop(scope);
        }
        active.restore();
        assert_eq!(store.snapshot(), expected);
    }
}

#[test]
fn an_external_type_change_during_provisional_ownership_survives_both_stops() {
    let store = Store::new(false, false);
    let mut expected = store.snapshot();
    let mut active = store.install(18080).expect("active owner");
    let scope = enter_system_proxy_handoff(active.handoff_handle().as_ref());
    let mut provisional = store.install(18081).expect("candidate");
    store.state.lock().expect("edit").1.bypass_expandable = true;
    expected.0.proxy_override = store.snapshot().0.proxy_override;
    expected.1.bypass_expandable = true;
    provisional.restore();
    drop(scope);
    active.restore();
    assert_eq!(store.snapshot(), expected);
}
