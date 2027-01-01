// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Park an old backend destructor after the view is changed and before notification.
//! The owning server can retire while a callback from the old view is delayed.
use super::{
    AUTH, BOUND, CancellationToken, enter_api_handoff, prepare, start_prepared_on_free_port,
    test_state,
};
use crate::api_runtime::{
    ApiControlBridge, ApiRuleSetControl, ApiRuleSetEntry, RuleSetRefreshFuture, RuleSetStatus,
};
use std::sync::{Arc, Mutex, mpsc};

struct DelayedRelease {
    entered: mpsc::Sender<()>,
    release: Mutex<mpsc::Receiver<()>>,
}

impl ApiRuleSetControl for DelayedRelease {
    fn snapshot(&self) -> RuleSetStatus {
        panic!("capability disclosure must not execute the rule set controller")
    }
    fn refresh(&self) -> RuleSetRefreshFuture {
        panic!("capability queries may not refresh resources")
    }
}

impl Drop for DelayedRelease {
    fn drop(&mut self) {
        self.entered.send(()).expect("backend released");
        self.release
            .get_mut()
            .expect("release gate")
            .recv_timeout(BOUND)
            .expect("resume drop");
    }
}

#[test]
fn a_retired_backend_cannot_announce_a_delayed_change_in_the_new_epoch() {
    check_transfer(false);
}

#[test]
fn unchanged_permissions_preserve_a_pending_backend_refresh_on_transfer() {
    check_transfer(true);
}

fn check_transfer(next_read_only: bool) {
    let template = test_state(true, Some(AUTH), &[]);
    let bus = Arc::clone(&template.bridge.event_bus);
    let (entered, detached) = mpsc::channel();
    let (resume, release) = mpsc::channel();
    let mut initial = template.bridge.handles();
    initial.rule_sets = Box::new([ApiRuleSetEntry {
        tag: "private-fixture".into(),
        source: "local",
        auto_reload: false,
        control: Some(Arc::new(DelayedRelease {
            entered,
            release: Mutex::new(release),
        })),
    }]);
    let old = ApiControlBridge::new(Arc::clone(&bus), initial);
    let (addr, owner) = start_prepared_on_free_port(|address| prepare(address, &old, true));
    let next = ApiControlBridge::new(Arc::clone(&bus), template.bridge.handles());
    let update = Arc::clone(&old);
    let handles = template.bridge.handles();
    let pending = std::thread::spawn(move || update.update_handles(handles));
    detached
        .recv_timeout(BOUND)
        .expect("old view replaced without holding a guard");
    let first = bus.current_seq();
    let transfer = enter_api_handoff(Some(&owner.handoff_handle()));
    let replacement = prepare(addr, &next, next_read_only)
        .start(CancellationToken::new())
        .expect("staged");
    drop(transfer.commit());
    let published = bus.current_seq();
    resume.send(()).expect("release old update");
    pending.join().expect("update thread");
    let final_seq = bus.current_seq();
    assert!(owner.shutdown());
    assert!(replacement.shutdown());
    assert_eq!(published, first + 1, "transfer lost a pending refresh");
    assert_eq!(final_seq, published, "old callback notified the new epoch");
}
