// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause
use super::*;
use crate::cert_manager::{
    fixtures::short_identity, generation::Fault, store::fingerprint_cf,
    workers::cloudflare_origin_ca_renew_at,
};
use crate::live_reload::LiveReloadRegistry;

#[path = "origin_dispatch_tests.rs"]
mod origin_dispatch;

fn private_clock(live: &LiveReloadRegistry, target: u64) {
    let clock = live.ntp_clock();
    let host = clock.now_unix_ms() - clock.offset_ms();
    let desired = i64::try_from(target).expect("private second") * 1000;
    clock.apply_sample(desired - host, host, 0);
}

fn in_memory_http(
    live: &Arc<LiveReloadRegistry>,
) -> (Arc<InMemoryOrigin>, CertHttpClient, DuplexStream) {
    let (client, peer) = tokio::io::duplex(32_768);
    let transport = Arc::new(InMemoryOrigin {
        endpoint: Mutex::new(Some(client)),
        calls: AtomicUsize::new(0),
    });
    let http = CertHttpClient {
        platform: weneed_platform_net::PlatformNetwork::default(),
        live_reload: Some(Arc::clone(live)),
        transport: Some(transport.clone()),
        detour_index: None,
        domain_resolver: None,
        user_agent: "synthetic-origin-clock".into(),
        trust: CertHttpTrust::Default,
    };
    (transport, http, peer)
}

fn origin_plan(dir: &TestDirectory) -> NativeCloudflareOriginCaPlan {
    NativeCloudflareOriginCaPlan {
        domains: vec![DomainPatternPlan::Exact("shared.example.test".into())].into_boxed_slice(),
        auth: CloudflareAuthPlan::ApiToken(RedactedSecret::new("synthetic".into())),
        key_type: CertKeyType::P256,
        validity_days: 7,
        data_dir: dir.0.clone(),
        detour: None,
        detour_index: None,
        domain_resolver: None,
        detour_solely_self_dependent: false,
    }
}

async fn recovered_origin(
    due_at_start: bool,
    due_at_activation: bool,
    change_after_lease: bool,
) -> usize {
    let dir = TestDirectory::new("origin-clock-worker");
    let live = registry();
    let stop = CancellationToken::new();
    let plan = origin_plan(&dir);
    let mut next = short_identity();
    next.meta.provider_kind = "cloudflareOriginCa".to_owned();
    next.meta.domains_fingerprint = fingerprint_cf(&plan);
    let renew = cloudflare_origin_ca_renew_at(next.meta.issued_at_unix, next.meta.expires_at_unix);
    let initial = next.meta.issued_at_unix + 3600;
    let entered = if due_at_start {
        renew + 3600
    } else {
        renew - 3600
    };
    let effective = if due_at_activation {
        renew + 7200
    } else {
        renew - 7200
    };
    assert!(effective > initial && effective + 60 < next.meta.expires_at_unix);
    private_clock(&live, initial);
    let provider = prepare_cf_provider("origin", &plan, &live.ntp_clock()).expect("prepare");
    let slot = Arc::clone(&provider.slot);
    let store = Store::cloudflare(&plan, &next.meta.domains_fingerprint).for_registry(&live);
    let lease = store.acquire(initial, &stop).expect("initial lease");
    let check = Store::interrupt_confirmation();
    let saved = lease.commit(&next.cert, &next.key, &next.meta, initial, &stop);
    check();
    assert_eq!(saved.err(), Some(Fault::Unconfirmed));
    drop(lease);
    let pending = store.active_marker().0;
    private_clock(&live, entered);
    let changed = Arc::clone(&live);
    Store::before_confirmation(move || private_clock(&changed, effective));
    let lease_seen = CancellationToken::new();
    if change_after_lease {
        let moved = Arc::clone(&live);
        let barrier = lease_seen.clone();
        Store::on_acquired(move || {
            private_clock(&moved, renew - 7200);
            barrier.cancel();
        });
    }
    let (transport, http, mut peer) = in_memory_http(&live);
    let mut worker = Box::pin(run_cloudflare_origin_ca_worker(
        provider,
        http,
        live.clone(),
        None,
        stop.clone(),
    ));
    let publication = slot.notify_update.notified();
    tokio::pin!(publication);
    assert!(!publication.as_mut().enable());
    tokio::select! {
        biased;
        ()=&mut worker=>panic!("worker terminated before the first publication"),
        ()=&mut publication=>{}
    }
    assert_eq!(store.active_marker().0, pending);
    assert!(
        slot.current()
            .is_some_and(|x| x.cert == next.certified.cert)
    );
    assert_eq!(lease_seen.is_cancelled(), change_after_lease);
    assert_eq!(
        live.ntp_clock().now_unix_secs() >= renew,
        due_at_activation && !change_after_lease
    );
    let calls = transport.calls.load(Ordering::SeqCst);
    if calls != 0 {
        tokio::select! {
            ()=&mut worker=>panic!("worker abandoned the origin request"),
            data=read_request(&mut peer)=>assert!(!data.is_empty()),
        }
    }
    stop.cancel();
    drop(peer);
    worker.await;
    assert_eq!(transport.calls.load(Ordering::SeqCst), calls);
    println!(
        "origin worker=true due_at_entry={due_at_start} due_at_activation={due_at_activation} selected=true complete_requests={calls} change_after_lease={change_after_lease}"
    );
    calls
}

#[tokio::test]
async fn an_origin_worker_rechecks_the_renewal_time_after_recovery() {
    tokio::time::timeout(Duration::from_secs(45), async {
        let early = Box::pin(recovered_origin(false, false, false)).await;
        let due = Box::pin(recovered_origin(true, true, false)).await;
        let corrected = Box::pin(recovered_origin(true, false, false)).await;
        let advanced = Box::pin(recovered_origin(false, true, false)).await;
        assert_eq!((early, due), (0, 1));
        assert_eq!(
            (corrected, advanced),
            (0, 1),
            "the activation clock controls both directions"
        );
    })
    .await
    .expect("bounded in-memory worker controls");
}

#[tokio::test]
async fn the_origin_lease_rechecks_the_clock_before_dialling() {
    let actual = tokio::time::timeout(
        Duration::from_secs(45),
        Box::pin(recovered_origin(true, true, true)),
    )
    .await
    .expect("bounded lease control");
    assert_eq!(
        actual, 0,
        "a clock correction under the lease must precede dialing"
    );
}
