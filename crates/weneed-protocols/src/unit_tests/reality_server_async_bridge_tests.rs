// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;

#[test]
fn reality_bridge_cancelled_caller_keeps_actual_inflight_slot() {
    let runtime = test_runtime();
    let mut bridge = RawServerEstablishBridge::start_with_inflight_limit(1).unwrap();
    let handle = bridge.handle();
    let state = bridge.state();
    runtime.block_on(async {
        let (release, released) = std::sync::mpsc::channel::<()>();
        let (started, running) = tokio::sync::oneshot::channel();
        let cancel = CancellationToken::new();
        let first_handle = handle.clone();
        let first_cancel = cancel.clone();
        let first = tokio::spawn(async move {
            first_handle
                .establish(
                    Box::new(move || {
                        let _ = started.send(());
                        // Dropping the sender on a failed assertion also releases
                        // this actual worker, so teardown never strands a thread.
                        let _ = released.recv();
                        Ok(EstablishTarget::Blocked)
                    }),
                    None,
                    &first_cancel,
                )
                .await
        });
        tokio::time::timeout(Duration::from_secs(2), running)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(state.inflight_snapshot(), (1, 1, 1));
        assert_eq!(state.snapshot_values().2, 1);
        cancel.cancel();
        assert!(matches!(
            first.await.unwrap(),
            Err(RawAsyncEstablishError::Cancelled)
        ));
        assert_eq!(state.inflight_snapshot().1, 1);
        assert_eq!(state.snapshot_values().5, 0);

        let executed = Arc::new(AtomicUsize::new(0));
        let attempted = Arc::clone(&executed);
        let result = handle
            .establish(
                Box::new(move || {
                    attempted.fetch_add(1, Ordering::SeqCst);
                    Ok(EstablishTarget::Blocked)
                }),
                Some(Instant::now() + Duration::from_millis(50)),
                &CancellationToken::new(),
            )
            .await;
        assert!(matches!(result, Err(RawAsyncEstablishError::Deadline)));
        assert_eq!(executed.load(Ordering::SeqCst), 0);
        assert_eq!(state.snapshot_values().4, 1, "no second job was admitted");
        release.send(()).unwrap();
        assert!(
            poll_until_async(Duration::from_secs(2), || {
                state.snapshot_values().5 == 1 && state.inflight_snapshot().1 == 0
            })
            .await
        );
        assert_eq!(
            state.snapshot_values().7,
            1,
            "late result was actually discarded"
        );
        assert!(matches!(
            handle
                .establish(
                    Box::new(|| Ok(EstablishTarget::Blocked)),
                    None,
                    &CancellationToken::new()
                )
                .await,
            Ok(EstablishTarget::Blocked)
        ));
    });
    assert!(!bridge.shutdown().join_panicked);
    let snapshot = state.snapshot_values();
    assert_eq!(
        (snapshot.0, snapshot.2, snapshot.4, snapshot.5, snapshot.9),
        (0, 0, 2, 2, 0)
    );
    assert_eq!(state.inflight_snapshot(), (1, 0, 1));
}
