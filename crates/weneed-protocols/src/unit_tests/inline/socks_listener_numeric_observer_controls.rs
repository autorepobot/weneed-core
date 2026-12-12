// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
#[test]
fn weak_numeric_observer_does_not_retain_storage_after_original_owners_drop() {
    let counters = Arc::new(ListenerCounters::default());
    let resources = Arc::new(ListenerResources::new(1, 1));
    let observer = SocksListenerNumericObserver {
        counters: Arc::downgrade(&counters),
        resources: Arc::downgrade(&resources),
    };
    assert!(observer.snapshot().is_some());
    assert_eq!(Arc::strong_count(&counters), 1);
    assert_eq!(Arc::strong_count(&resources), 1);
    drop((counters, resources));
    assert!(observer.snapshot().is_none());
}
#[test]
fn completion_and_zero_active_do_not_fabricate_worker_join() {
    let counters = ListenerCounters::default();
    let resources = ListenerResources::new(1, 1);
    counters.workers_started.store(1, Ordering::Release);
    counters.completed.store(1, Ordering::Release);
    let report = counters.snapshot(&resources);
    assert_eq!(report.completed(), 1);
    assert_eq!(report.active(), 0);
    assert_eq!(report.workers_started(), 1);
    assert_eq!(report.workers_joined(), 0);
}
