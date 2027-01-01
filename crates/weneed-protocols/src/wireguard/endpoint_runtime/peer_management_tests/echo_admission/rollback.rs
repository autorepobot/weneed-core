// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! A real budget waiter observes the peer lock during a policy rejection.
use super::super::{AdmissionFailure, FlowKind, WireguardEndpointRuntime};
use super::{Arc, BOUND, CancellationToken, Fixture};
use crate::connection_policy::PolicyRejectReason;
use std::sync::Weak;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Wake, Waker};
use std::time::Instant;

struct LockObserver {
    runtime: Weak<WireguardEndpointRuntime>,
    notified: AtomicBool,
    unlocked: AtomicBool,
}

impl Wake for LockObserver {
    fn wake(self: Arc<Self>) {
        let runtime = self.runtime.upgrade().expect("live endpoint");
        self.unlocked
            .store(runtime.peers.try_lock().is_ok(), Ordering::Release);
        self.notified.store(true, Ordering::Release);
    }
}

#[tokio::test]
async fn transport_rollback_wakes_waiters_after_unlocking_the_peer_table() {
    let fixture = Fixture::with_limits(true, 1, 1);
    let occupied = fixture
        .admit(CancellationToken::new())
        .expect("policy limit");
    let runtime = Arc::clone(&fixture.endpoint);
    let id = fixture.device.peer_id;
    let udp = Arc::clone(runtime.udp_sessions.as_ref().expect("one slot"));
    let observer = Arc::new(LockObserver {
        runtime: Arc::downgrade(&runtime),
        notified: AtomicBool::new(false),
        unlocked: AtomicBool::new(false),
    });
    std::thread::scope(|scope| {
        // Pause after the ordinary permit is reserved but before policy lookup.
        let table = runtime.peers.lock().expect("peer barrier");
        let worker = scope.spawn(|| {
            runtime
                .admit_inbound_peer(
                    id,
                    [10, 99, 0, 2].into(),
                    CancellationToken::new(),
                    FlowKind::Udp,
                )
                .err()
        });
        let start = Instant::now();
        while udp.occupied() == 0 {
            assert!(
                start.elapsed() < BOUND && !worker.is_finished(),
                "reservation missing"
            );
            std::thread::yield_now();
        }
        let waker = Waker::from(Arc::clone(&observer));
        let mut waiter = std::pin::pin!(udp.wait_reserve());
        assert!(
            waiter
                .as_mut()
                .poll(&mut Context::from_waker(&waker))
                .is_pending()
        );
        drop(table);
        assert_eq!(
            worker.join().expect("admission result"),
            Some(AdmissionFailure::Policy(
                PolicyRejectReason::MaxUserConnectionsExceeded
            ))
        );
        assert!(observer.notified.load(Ordering::Acquire), "missing wake");
        assert!(
            observer.unlocked.load(Ordering::Acquire),
            "wake under peer guard"
        );
        assert_eq!(udp.occupied(), 0);
    });
    drop((occupied, runtime));
    fixture.shutdown().await;
}
