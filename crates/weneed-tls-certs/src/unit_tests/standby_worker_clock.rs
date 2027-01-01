// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause
use super::*;
use crate::cert_manager::generation::Fault;

#[path = "acme_dispatch_tests.rs"]
mod acme_dispatch;

fn private_clock(live: &LiveReloadRegistry, target: u64) {
    let clock = live.ntp_clock();
    let host = clock.now_unix_ms() - clock.offset_ms();
    let desired = i64::try_from(target).expect("synthetic second") * 1000;
    clock.apply_sample(desired - host, host, 0);
}

async fn same_cycle_lease(reinspect: bool) -> bool {
    let ca = LocalCa::new().await;
    let live = registry();
    let initial = 1_893_456_000;
    let adjusted = initial + 3600;
    let sampled = initial + 5 * 86_400;
    private_clock(&live, initial);
    let provider = due(&ca, &live);
    let slot = Arc::clone(&provider.slot);
    let plan = provider.plan.clone();
    let fp = fingerprint_acme(&plan);
    let store = Store::acme(&plan, &fp).for_registry(&live);
    let issuance = store.acquire(initial, &ca.stop).expect("initial receipt");
    let (prior, path) = store.active_marker();
    assert_eq!(issuance.snapshot.epoch, Some(prior));
    let mut next = renewal_identity("mock.example.test");
    next.meta.domains_fingerprint.clone_from(&fp);
    let renew = if reinspect {
        initial + 86_400
    } else {
        sampled + 86_400
    };
    next.meta.ari_selected_renew_unix = Some(renew);
    next.meta.ari_next_check_unix = Some(sampled + 2 * 86_400);
    let reached = Store::interrupt_confirmation();
    let output = issuance.commit(&next.cert, &next.key, &next.meta, initial, &ca.stop);
    reached();
    assert_eq!(output.err(), Some(Fault::Unconfirmed));
    drop(issuance);
    let (pending, _) = store.active_marker();
    assert_ne!(pending, prior);
    assert!(path.is_file());
    private_clock(&live, sampled);
    let changing = Arc::clone(&live);
    Store::before_confirmation(move || private_clock(&changing, adjusted));
    let service = ca.serve_until_publication(&slot, |_| {
        panic!("a local recovery must not need a network order")
    });
    let worker = Box::pin(start(&ca, &live, provider, ca.stop.clone()));
    tokio::time::timeout(Duration::from_secs(45), async {
        tokio::join!(biased; service, worker)
    })
    .await
    .expect("the worker must adopt the pending selection");
    assert!((adjusted..renew).contains(&live.ntp_clock().now_unix_secs()));
    assert_eq!(store.active_marker().0, pending);
    assert!(
        slot.current()
            .is_some_and(|c| c.cert == next.certified.cert)
    );
    assert_eq!(
        slot.metadata().and_then(|m| m.ari_selected_renew_unix),
        Some(renew)
    );
    let retained = store.has_standby(prior);
    let material = path.try_exists().expect("previous material");
    println!(
        "standby worker=true due_at_cycle_entry={reinspect} due_at_activation=false selected=true retained={retained} material={material}"
    );
    material && retained
}

#[tokio::test]
async fn recovery_and_issuance_in_one_worker_cycle_keep_the_confirmed_standby() {
    let early = Box::pin(same_cycle_lease(false)).await;
    let due = Box::pin(same_cycle_lease(true)).await;
    assert!(early, "worker that does not need a second lease");
    assert!(due, "lease after recovery consumed the new standby window");
}
