// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::fs::File;
use std::io::Read;
use std::path::Path;
use std::sync::{Arc, Mutex};

use weneed_config_adapter::{CoreConfigPlan, NativeStatePlan};
use weneed_routing_core::RouteModeState;

use crate::config_driven_dns::state_store::{StateStore, write_atomic_file};

const ROUTE_MODE_FILE: &str = "route-mode.txt";
const MAX_MODE_FILE_BYTES: usize = 1024;

pub use weneed_api::api_hooks::{RouteModeSelectError, RouteModeSnapshot};

pub struct RouteModeController {
    state: Option<Arc<RouteModeState>>,
    store_mode: bool,
    state_store: Mutex<Option<Arc<StateStore>>>,
    event_bus: Mutex<Option<Arc<crate::EventBus>>>,
}

impl RouteModeController {
    #[must_use]
    pub fn from_config(config: &CoreConfigPlan) -> Self {
        Self {
            state: config.route_modes().cloned(),
            store_mode: config.state().is_some_and(NativeStatePlan::store_mode),
            state_store: Mutex::new(None),
            event_bus: Mutex::new(None),
        }
    }

    pub(crate) fn set_event_bus(&self, bus: Arc<crate::EventBus>) {
        *self
            .event_bus
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(bus);
    }

    #[cfg(all(feature = "tun-tcp", any(windows, unix)))]
    pub(crate) fn attached_store(&self) -> Option<Arc<StateStore>> {
        self.state_store.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone()
    }

    pub(crate) fn attach_state_store(&self, store: Arc<StateStore>) {
        let mut attached = self.state_store.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if self.store_mode
            && let Some(mode_state) = &self.state
            && let Some(saved) = load_saved_mode(store.directory())
        {
            // Prefer the exact declared name, including any significant whitespace.
            // Also accept a manually edited text file with a trailing line ending.
            let name = if mode_state.find_index(&saved).is_some() {
                saved.as_str()
            } else {
                saved.trim()
            };
            // A removed mode deliberately leaves the configured default active.
            let _restored = mode_state.select_by_name(name);
        }
        *attached = Some(store);
    }

    /// Select a declared mode (ASCII case-insensitive), returning `(canonical_name, changed)`.
    ///
    /// # Errors
    /// Returns [`RouteModeSelectError`] if `route.modes` is absent, `candidate` is not declared,
    /// or `general.state.storeMode` persistence fails.
    pub fn select(&self, candidate: &str) -> Result<(String, bool), RouteModeSelectError> {
        let Some(mode_state) = &self.state else {
            return Err(RouteModeSelectError::NotConfigured);
        };
        let Some(index) = mode_state.find_index(candidate) else {
            return Err(RouteModeSelectError::UnknownMode);
        };
        let Some(canonical) = mode_state.modes().get(index).map(ToString::to_string) else {
            return Err(RouteModeSelectError::UnknownMode);
        };
        // Serialize restoration, persistence and event order without blocking mode readers.
        let attached = self.state_store.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let _permit = attached.as_deref().map(StateStore::begin_selection).transpose()
            .map_err(|_| RouteModeSelectError::GenerationInactive)?;
        if self.store_mode && let Some(store) = attached.as_ref() {
            if canonical.len() > MAX_MODE_FILE_BYTES {
                return Err(RouteModeSelectError::PersistenceFailed);
            }
            write_atomic_file(
                &store.directory().join(ROUTE_MODE_FILE),
                canonical.as_bytes(),
                true,
            )
            .map_err(|_| RouteModeSelectError::PersistenceFailed)?;
        }
        // The declaration list is immutable, so the canonical name remains valid.
        let (_, changed) = mode_state.select_by_name(&canonical)
            .ok_or(RouteModeSelectError::UnknownMode)?;
        let bus = self
            .event_bus
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        if let Some(bus) = bus {
            bus.publish_mode_change(&canonical, changed);
        }
        Ok((canonical, changed))
    }

    #[must_use]
    pub fn snapshot(&self) -> RouteModeSnapshot {
        match &self.state {
            None => RouteModeSnapshot {
                configured: false,
                modes: Vec::new(),
                default_mode: None,
                active_mode: None,
                store_mode: self.store_mode,
            },
            Some(mode_state) => RouteModeSnapshot {
                configured: true,
                modes: mode_state.modes().iter().map(ToString::to_string).collect(),
                default_mode: Some(mode_state.default_mode().to_owned()),
                active_mode: Some(mode_state.active_mode().to_owned()),
                store_mode: self.store_mode,
            },
        }
    }
}

fn load_saved_mode(dir: &Path) -> Option<String> {
    let mut file = File::open(dir.join(ROUTE_MODE_FILE)).ok()?;
    let mut bytes = Vec::new();
    file.by_ref()
        .take((MAX_MODE_FILE_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .ok()?;
    if bytes.len() > MAX_MODE_FILE_BYTES {
        return None;
    }
    let text = String::from_utf8(bytes).ok()?;
    (!text.is_empty()).then_some(text)
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    use serde_json::json;
    use weneed_config_adapter::load_core_config_json_at;

    use super::*;

    #[test]
    fn route_mode_controller_select_persist_and_fallback_on_removed_mode() {
        let uniq = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let temp_root = std::env::temp_dir().join(format!("weneed-route-mode-{uniq}"));
        let state_dir = temp_root.join("state");
        fs::create_dir_all(&temp_root).unwrap();

        let make_cfg = |modes: &[&str], default_mode: &str| {
            json!({
                "general": {
                    "schema": {"major": 1, "minor": 0},
                    "state": {
                        "enabled": true,
                        "dir": state_dir.to_string_lossy(),
                        "profileId": "mode-test",
                        "storeMode": true
                    }
                },
                "inbound": [{
                    "tag": "socks-in",
                    "protocol": "socks",
                    "listen": {"address": "127.0.0.1", "port": 10919},
                    "settings": {"versions": ["5"], "udpRelay": false}
                }],
                "outbound": [{"tag": "direct", "protocol": "direct"}],
                "route": {
                    "modes": modes,
                    "defaultMode": default_mode,
                    "final": "direct"
                }
            })
        };

        let cfg1 = load_core_config_json_at(&make_cfg(&["Rule", "Global", "Direct"], "rule").to_string(), &temp_root).unwrap();
        let store = crate::config_driven_dns::state_store::open_or_reuse(cfg1.state().unwrap()).unwrap();
        let ctrl1 = RouteModeController::from_config(&cfg1);
        ctrl1.attach_state_store(Arc::clone(&store));
        assert_eq!(ctrl1.snapshot().active_mode.as_deref(), Some("Rule"));

        assert_eq!(ctrl1.select("global"), Ok(("Global".to_owned(), true)));
        assert_eq!(ctrl1.select("GLOBAL"), Ok(("Global".to_owned(), false)));
        assert_eq!(ctrl1.select("missing"), Err(RouteModeSelectError::UnknownMode));

        let bus = Arc::new(crate::EventBus::new());
        ctrl1.set_event_bus(Arc::clone(&bus));
        let seq = bus.current_seq();
        let file = store.directory().join(ROUTE_MODE_FILE);
        let saved = store.directory().join("saved-mode");
        fs::rename(&file, &saved).expect("preserve committed route mode");
        fs::create_dir(&file).expect("block mode file replacement");
        assert_eq!(ctrl1.select("rule"), Err(RouteModeSelectError::PersistenceFailed));
        assert_eq!(ctrl1.snapshot().active_mode.as_deref(), Some("Global"));
        assert_eq!(bus.current_seq(), seq);
        fs::remove_dir(&file).expect("unblock mode file replacement");
        fs::rename(saved, &file).expect("restore mode file");
        assert_concurrent_modes(&ctrl1, &store, &bus);
        ctrl1.select("global").expect("restore canonical mode");

        // Fresh generation with same modes restores persisted "Global".
        let cfg2 = load_core_config_json_at(&make_cfg(&["Rule", "Global", "Direct"], "rule").to_string(), &temp_root).unwrap();
        let ctrl2 = RouteModeController::from_config(&cfg2);
        ctrl2.attach_state_store(Arc::clone(&store));
        assert_eq!(ctrl2.snapshot().active_mode.as_deref(), Some("Global"));

        let oversized = "x".repeat(MAX_MODE_FILE_BYTES + 1);
        let names = make_cfg(&["Rule", "Global", " Global ", &oversized], "Rule").to_string();
        let config = load_core_config_json_at(&names, &temp_root).expect("exact mode config");
        let exact = RouteModeController::from_config(&config);
        exact.attach_state_store(Arc::clone(&store));
        assert_eq!(exact.select(" global "), Ok((" Global ".to_owned(), true)));
        assert_eq!(exact.select(&oversized), Err(RouteModeSelectError::PersistenceFailed));
        assert_eq!(exact.snapshot().active_mode.as_deref(), Some(" Global "));
        let next = load_core_config_json_at(&names, &temp_root).expect("fresh mode state");
        let restored = RouteModeController::from_config(&next);
        restored.attach_state_store(Arc::clone(&store));
        assert_eq!(restored.snapshot().active_mode.as_deref(), Some(" Global "));
        restored.select("Global").expect("restore original selection");
        drop((exact, restored));

        // Reloaded config dropping "Global" falls back to defaultMode ("Direct").
        let cfg3 = load_core_config_json_at(&make_cfg(&["Rule", "Direct"], "Direct").to_string(), &temp_root).unwrap();
        let ctrl3 = RouteModeController::from_config(&cfg3);
        ctrl3.attach_state_store(Arc::clone(&store));
        assert_eq!(ctrl3.snapshot().active_mode.as_deref(), Some("Direct"));

        drop((ctrl1, ctrl2, ctrl3, store));
        fs::remove_dir_all(&temp_root).expect("remove route mode fixture");
    }

    fn assert_concurrent_modes(ctrl: &RouteModeController, store: &StateStore, bus: &Arc<crate::EventBus>) {
        let mut events = bus.subscribe(None);
        let start = std::sync::Barrier::new(3);
        std::thread::scope(|scope| {
            for mode in ["rule", "GLOBAL", "direct"] {
                let start = &start;
                scope.spawn(move || {
                    start.wait();
                    ctrl.select(mode).expect("concurrent mode selection");
                });
            }
        });
        let mut previous = "Global".to_owned();
        for _ in 0..3 {
            let Some(crate::EventDelivery::Event(record)) = events.try_next() else {
                panic!("missing route mode event");
            };
            let data: serde_json::Value = serde_json::from_str(&record.data_json).expect("mode event");
            let mode = data["mode"].as_str().expect("canonical mode");
            assert_eq!(data["changed"], previous != mode);
            previous = mode.to_owned();
        }
        assert_eq!(ctrl.snapshot().active_mode, Some(previous.clone()));
        assert_eq!(load_saved_mode(store.directory()), Some(previous));
    }
}
