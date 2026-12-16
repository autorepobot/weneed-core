// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Process-wide host override and registered generations. The route matcher
//! reads only its own immutable snapshot and never acquires these locks.

use std::sync::{Arc, LazyLock, Mutex, PoisonError, Weak};
use tokio::sync::watch;
use weneed_routing_core::{CompiledTimeZone, LocalTimeZone, TimeZoneDatabase};

static HOST: LazyLock<Arc<HostTimeZones>> = LazyLock::new(Arc::default);

// A fresh allocation per accepted update distinguishes A -> B -> A as well
// as repeated notifications for the same ID, without a wrapping counter.
type Generation = Arc<Option<Box<str>>>;

/// Supply the device's IANA identifier to all live routing generations.
/// A valid override is published before return. Clearing wakes each owner
/// to re-probe the operating system, retaining its last good data on failure.
///
/// # Errors
/// Invalid names and unavailable zones leave the current setting untouched.
pub fn set_host_time_zone(name: Option<&str>) -> Result<(), String> {
    HOST.set(name)
}

pub(super) fn current() -> Option<Box<str>> {
    HOST.setting.borrow().as_ref().clone()
}

/// Notification source shared by the prepared and running configurations.
pub struct HostTimeZones {
    slots: Mutex<Vec<Weak<LocalTimeZone>>>,
    setting: watch::Sender<Generation>,
}

/// Whether the owner needs to perform a new platform lookup.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum TimeZoneUpdate {
    Published,
    Probe,
}

impl Default for HostTimeZones {
    fn default() -> Self {
        Self {
            slots: Mutex::default(),
            setting: watch::Sender::new(Arc::new(None)),
        }
    }
}

impl HostTimeZones {
    /// # Errors
    /// Reject unresolvable names before locking or notifying any subscriber.
    pub fn set(&self, name: Option<&str>) -> Result<(), String> {
        let compiled = name
            .map(|name| TimeZoneDatabase::default().named(name))
            .transpose()?;
        if compiled.as_ref().is_some_and(|zone| {
            zone.offset_secs_at_ms(crate::ntp_clock::system_now_unix_ms())
                .is_none()
        }) {
            return Err("host timezone does not cover the current instant".into());
        }
        let generation = Arc::new(name.map(Box::from));
        // Lock order: registrations -> setting -> per-route slot. Never hold
        // these locks over a zone lookup, file read, or await.
        let slots = self.slots.lock().unwrap_or_else(PoisonError::into_inner);
        self.setting.send_modify(|current| {
            *current = generation;
            if let Some(zone) = compiled {
                for slot in slots.iter().filter_map(Weak::upgrade) {
                    slot.publish(Arc::clone(&zone));
                }
            }
        });
        Ok(())
    }

    #[must_use]
    pub fn subscribe(self: &Arc<Self>, slot: Arc<LocalTimeZone>) -> TimeZoneSubscription {
        let mut slots = self.slots.lock().unwrap_or_else(PoisonError::into_inner);
        slots.push(Arc::downgrade(&slot));
        TimeZoneSubscription {
            source: Arc::clone(self),
            updates: self.setting.subscribe(),
            slot,
        }
    }
}

/// A generation registers before its first sample and unregisters on drop.
pub struct TimeZoneSubscription {
    source: Arc<HostTimeZones>,
    updates: watch::Receiver<Generation>,
    slot: Arc<LocalTimeZone>,
}

impl TimeZoneSubscription {
    #[must_use]
    pub fn new(slot: Arc<LocalTimeZone>) -> Self {
        HOST.subscribe(slot)
    }

    #[must_use]
    pub fn slot(&self) -> &Arc<LocalTimeZone> {
        &self.slot
    }

    /// Wait for a host change. A set has already published the compiled
    /// snapshot. A clear requires a new OS sample on the owning thread.
    ///
    /// # Errors
    /// Returns the channel error if the notification source is closed.
    pub async fn changed(&mut self) -> Result<TimeZoneUpdate, watch::error::RecvError> {
        self.updates.changed().await?;
        Ok(if self.updates.borrow_and_update().is_some() {
            TimeZoneUpdate::Published
        } else {
            TimeZoneUpdate::Probe
        })
    }

    /// Run a probe without locks. A superseded result (including an error)
    /// is discarded without marking the pending change as seen.
    #[must_use]
    pub fn refresh(
        &mut self,
        probe: impl FnOnce() -> Result<CompiledTimeZone, String>,
    ) -> Option<Result<(), String>> {
        let sampled = Arc::clone(&self.updates.borrow_and_update());
        let outcome = probe();
        // Keep the read guard through publication: a concurrent host setter
        // either wins first or publishes after us. A check alone would race.
        let current = self.updates.borrow();
        if !Arc::ptr_eq(&current, &sampled) {
            return None;
        }
        Some(outcome.map(|zone| self.slot.publish(Arc::new(zone))))
    }
}

impl Drop for TimeZoneSubscription {
    fn drop(&mut self) {
        let slot = Arc::downgrade(&self.slot);
        let mut slots = self
            .source
            .slots
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(index) = slots.iter().position(|item| item.ptr_eq(&slot)) {
            slots.swap_remove(index);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_updates_only_affect_subsequent_decisions() {
        use weneed_routing_core::{RouteTime, TimeWindowRule};
        let source = Arc::new(HostTimeZones::default());
        let subscriber = source.subscribe(Arc::default());
        let window = TimeWindowRule::parse(None, "09:00", "10:00", None).expect("local");
        let read = || RouteTime::new(1_704_072_600_000, subscriber.slot().snapshot().as_deref());
        source.set(Some("Asia/Shanghai")).expect("publish east");
        let first = read();
        source.set(Some("Etc/UTC")).expect("publish UTC");
        assert_eq!(window.matches_at(first), Some(true));
        assert_eq!(window.matches_at(read()), Some(false));
    }

    #[test]
    fn broadcasts_validated_data_and_never_mutates_retired_slots() {
        let source = Arc::new(HostTimeZones::default());
        let first = Arc::new(LocalTimeZone::default());
        let second = Arc::new(LocalTimeZone::default());
        let mut old = source.subscribe(first.clone());
        let active = source.subscribe(second.clone());
        source.set(Some("Asia/Shanghai")).expect("set east");
        let east = first.snapshot().expect("published to prepared generation");
        assert_eq!(east.offset_secs_at(1_800_000_000), Some(28_800));
        assert!(Arc::ptr_eq(
            &east,
            &second.snapshot().expect("published to other generation")
        ));
        assert!(old.updates.has_changed().expect("watch open"));
        drop(old.updates.borrow_and_update());
        assert!(source.set(Some("Mars/Olympus")).is_err());
        assert!(
            !old.updates
                .has_changed()
                .expect("invalid input did not notify")
        );
        assert!(Arc::ptr_eq(&east, &first.snapshot().expect("untouched")));
        drop(old);
        source.set(Some("Etc/UTC")).expect("replace");
        assert!(Arc::ptr_eq(&east, &first.snapshot().expect("retired")));
        assert_eq!(second.snapshot().expect("live").offset_secs_at(0), Some(0));
        drop(active);
        assert_eq!(source.slots.lock().expect("slots").len(), 0);
    }

    #[test]
    fn an_inflight_probe_cannot_replace_a_newer_host_setting_even_after_aba() {
        let source = Arc::new(HostTimeZones::default());
        let slot = Arc::new(LocalTimeZone::default());
        let mut reader = source.subscribe(slot.clone());
        source.set(Some("Etc/UTC")).expect("initial override");
        let result = reader.refresh(|| {
            source.set(Some("Asia/Shanghai")).expect("interim setting");
            source
                .set(Some("Etc/UTC"))
                .expect("new revision of same ID");
            CompiledTimeZone::from_posix("CST-8")
        });
        assert_eq!(result, None);
        assert_eq!(
            slot.snapshot().expect("latest setting").offset_secs_at(0),
            Some(0)
        );
        assert!(
            reader
                .updates
                .has_changed()
                .expect("new notification remains pending")
        );
        let stale_error = reader.refresh(|| {
            source.set(None).expect("clear");
            Err("late failure".into())
        });
        assert_eq!(stale_error, None);
        assert!(reader.updates.has_changed().expect("clear is visible"));
    }
}
