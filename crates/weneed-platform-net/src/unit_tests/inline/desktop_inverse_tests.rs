// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Joined stops and write receipts on the injected desktop key/value path.

use super::{
    Arc, DesktopKvBackend, Mutex, NativeSystemProxyPlan, SystemProxyGuard,
    enter_system_proxy_handoff, io, plan,
};
use std::collections::BTreeMap;

type Values = BTreeMap<String, Option<String>>;
const OLD: &str = "18080";
const FAILED: &str = "18081";
const USER: &str = "user";

fn entries(value: &str) -> Values {
    ["endpoint", "mode", "selector"]
        .map(|k| (k.into(), Some(value.into())))
        .into()
}

struct State {
    values: Values,
    reject: bool,
    blocked: Option<&'static str>,
    retiring: Option<SystemProxyGuard>,
    published: Vec<Values>,
}

struct Desktop(Mutex<State>);

impl Desktop {
    fn new() -> Arc<Self> {
        Arc::new(Self(Mutex::new(State {
            values: entries(USER),
            reject: false,
            blocked: None,
            retiring: None,
            published: Vec::new(),
        })))
    }
    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.0.lock().expect("simulated desktop")
    }

    fn install(self: &Arc<Self>, port: u16) -> io::Result<SystemProxyGuard> {
        SystemProxyGuard::apply_with_kv_backend(&plan("http", port), self.clone(), None)
    }
}

impl DesktopKvBackend for Desktop {
    fn backend_tag(&self) -> &'static str {
        "typed-fixture"
    }
    fn target_entries(&self, plan: &NativeSystemProxyPlan) -> Values {
        entries(&plan.endpoint().port().to_string())
    }
    fn read_entries(&self, keys: &Values) -> io::Result<Values> {
        let mut state = self.state();
        let stop = state.retiring.take();
        drop(state);
        if let Some(mut owner) = stop {
            std::thread::spawn(move || owner.restore())
                .join()
                .expect("joined old owner");
        }
        let state = self.state();
        if state.blocked.is_some_and(|key| keys.contains_key(key)) {
            return Err(io::Error::other("desktop key unavailable"));
        }
        Ok(keys
            .keys()
            .map(|key| (key.clone(), state.values[key].clone()))
            .collect())
    }
    fn write_entry(&self, key: &str, value: Option<&str>) -> io::Result<()> {
        let mut state = self.state();
        if state.reject
            && matches!(
                (key, value),
                ("selector", Some(FAILED)) | ("endpoint", Some(OLD))
            )
        {
            return Err(io::Error::other("selective desktop failure"));
        }
        state.values.insert(key.into(), value.map(str::to_owned));
        Ok(())
    }
    fn finish_mutation(&self) {
        let mut state = self.state();
        let values = state.values.clone();
        state.published.push(values);
    }
}

#[test]
fn only_confirmed_unfinished_fields_follow_the_predecessor() {
    for promote in [false, true] {
        let store = Desktop::new();
        let mut old = store.install(18080).expect("active");
        let mut scope = enter_system_proxy_handoff(old.handoff_handle().as_ref());
        store.state().reject = true;
        let error = store
            .install(18081)
            .err()
            .expect("interrupted and failed undo")
            .to_string();
        assert!(
            error.contains("selective desktop failure") && error.contains("endpoint"),
            "{error}"
        );
        let mut expected = entries(USER);
        {
            let mut state = store.state();
            state.reject = false;
            assert_eq!(state.values["endpoint"].as_deref(), Some(FAILED));
            for field in ["mode", "selector"] {
                // One was successfully undone, the other was never installed.
                assert_eq!(state.values[field].as_deref(), Some(OLD));
                state.values.insert(field.into(), Some(FAILED.into()));
                expected.insert(field.into(), Some(FAILED.into()));
            }
        }
        if promote {
            let mut next = store.install(18082).expect("third generation");
            scope.mark_adopted(next.handoff_handle().as_ref());
            old.restore();
            next.restore();
        }
        old.restore();
        drop(scope);
        let actual = store.state().values.clone();
        assert_eq!(actual, expected);
    }
}

#[test]
fn desktop_inverse_cannot_publish_an_owner_stopped_inside_a_read() {
    let store = Desktop::new();
    let old = store.install(18080).expect("active");
    let scope = enter_system_proxy_handoff(old.handoff_handle().as_ref());
    let mut next = store.install(18081).expect("provisional");
    {
        let mut state = store.state();
        state.retiring = Some(old);
        state.published.clear();
    }
    next.restore();
    drop(scope);
    let state = store.state();
    assert!(state.retiring.is_none());
    assert_eq!(state.values, entries(USER));
    assert_ne!(state.published, []);
    assert!(
        state
            .published
            .iter()
            .all(|values| values == &entries(USER)),
        "{:?}",
        state.published
    );
}

#[test]
fn retrying_an_unreadable_desktop_key_does_not_reclaim_a_released_mode() {
    for candidate in [false, true] {
        let store = Desktop::new();
        let mut old = store.install(18080).expect("active");
        let scope = enter_system_proxy_handoff(old.handoff_handle().as_ref());
        let mut pending = candidate.then(|| store.install(18081).expect("candidate"));
        store.state().blocked = Some("selector");
        old.restore();
        if let Some(next) = &mut pending {
            next.restore();
        }
        let chosen = if candidate { FAILED } else { OLD };
        let first = store.state().values.clone();
        assert_eq!(first["endpoint"].as_deref(), Some(USER));
        assert_eq!(first["mode"].as_deref(), Some(USER));
        {
            let mut state = store.state();
            state
                .values
                .insert("endpoint".into(), Some("manual".into()));
            state.values.insert("mode".into(), Some(chosen.into()));
            state.published.clear();
            state.blocked = None;
        }
        drop(scope);
        let state = store.state();
        assert_eq!(state.values["selector"].as_deref(), Some(USER));
        assert_eq!(state.values["endpoint"].as_deref(), Some("manual"));
        assert_eq!(state.values["mode"].as_deref(), Some(chosen));
        assert_eq!(state.published.len(), 1);
    }
}
