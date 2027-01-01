// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Observe the lock needed for a host handoff in an ordinary Future waker.
//! Do not acquire it recursively if it would block.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, TryLockError};
use std::task::{Context, Poll, Wake, Waker};

use crate::live_reload::LiveReloadRegistry;
use weneed_config_adapter::NativeTrustPlan;
use weneed_platform_net::{EventBus, EventDelivery};

struct Observe {
    owner: Arc<LiveReloadRegistry>,
    blocked: AtomicUsize,
    available: AtomicUsize,
    retire: bool,
}

impl Wake for Observe {
    fn wake(self: Arc<Self>) {
        let access = self.owner.issuance.access.try_write();
        match access {
            Ok(guard) => {
                drop(guard);
                self.available.fetch_add(1, Ordering::Relaxed);
                if self.retire {
                    self.owner.retire_certificate_publication();
                }
            }
            Err(TryLockError::WouldBlock) => {
                self.blocked.fetch_add(1, Ordering::Relaxed);
            }
            Err(TryLockError::Poisoned(_)) => unreachable!("the fixture never poisons access"),
        }
    }
}

fn wake_state(use_registry: bool, retire: bool) -> (usize, usize) {
    let registry = LiveReloadRegistry::new(&NativeTrustPlan::default()).expect("local registry");
    let bus = Arc::new(EventBus::new());
    registry.set_event_bus(Arc::clone(&bus));
    registry.activate_certificate_publication();
    let mut subscriber = bus.subscribe(None);
    let observation = Arc::new(Observe {
        owner: Arc::clone(&registry),
        blocked: AtomicUsize::new(0),
        available: AtomicUsize::new(0),
        retire,
    });
    let waker = Waker::from(Arc::clone(&observation));
    let mut context = Context::from_waker(&waker);
    let mut read = std::pin::pin!(subscriber.next());
    assert!(read.as_mut().poll(&mut context).is_pending());
    assert!(registry.issuance.access.try_write().is_ok());
    if use_registry {
        registry.notify_server_cert_rotated("local");
    } else {
        assert_eq!(bus.publish_certificate_reload("local", 2), 1);
    }
    assert!(registry.issuance.access.try_write().is_ok());
    assert!(matches!(read.as_mut().poll(&mut context),
        Poll::Ready(EventDelivery::Event(record)) if record.kind == "certificateReload" && record.seq == 1));
    let blocked = observation.blocked.load(Ordering::Relaxed);
    let available = observation.available.load(Ordering::Relaxed);
    println!("WAKE registry={use_registry} available={available} blocked={blocked}");
    assert_eq!(blocked + available, 1);
    assert_eq!(registry.issuance.permission().is_none(), retire);
    registry.retire_certificate_publication();
    registry.notify_server_cert_rotated("retired");
    assert_eq!(bus.current_seq(), 1);
    (available, blocked)
}

#[test]
fn direct_notification_calls_no_subscriber_under_the_owner_lock() {
    assert_eq!(wake_state(false, false), (1, 0));
}

#[test]
fn committed_rotation_notifies_after_releasing_the_owner_lock() {
    assert_eq!(wake_state(true, false), (1, 0));
}

#[test]
fn a_synchronous_subscription_can_retire_the_owner_before_publication_returns() {
    assert_eq!(wake_state(true, true), (1, 0));
}

#[test]
fn authority_updates_keep_activation_excluded_even_when_publication_is_disabled() {
    let registry = LiveReloadRegistry::new(&NativeTrustPlan::default()).expect("local registry");
    for step in ["staged", "published", "retired"] {
        match step {
            "published" => registry.activate_certificate_publication(),
            "retired" => registry.retire_certificate_publication(),
            _ => {}
        }
        let (access, published) = registry.issuance.publication_state();
        assert_eq!(published, step == "published");
        assert!(matches!(
            registry.issuance.access.try_write(),
            Err(TryLockError::WouldBlock)
        ));
        drop(access);
        assert!(registry.issuance.access.try_write().is_ok());
    }
}
