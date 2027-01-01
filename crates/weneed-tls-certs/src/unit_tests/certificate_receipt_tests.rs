// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Independent synthetic receipt controls. No real service or trust store is used.

use super::*;
use crate::cert_manager::generation::Store;
use crate::live_reload::LiveReloadRegistry;
use std::fs::{File, OpenOptions, TryLockError};

#[path = "standby_worker_clock.rs"]
mod standby_worker_clock;

fn lock_file(ca: &LocalCa, file: &str) -> File {
    let root = ca
        .dir
        .0
        .join(weneed_config_adapter::ISSUED_CERTIFICATE_DIRECTORY);
    OpenOptions::new()
        .read(true)
        .write(true)
        .open(root.join(file))
        .expect("test lease")
}

fn free(file: &File) -> bool {
    match file.try_lock() {
        Ok(()) => true,
        Err(TryLockError::WouldBlock) => false,
        Err(TryLockError::Error(error)) => panic!("local lock check failed: {error}"),
    }
}

fn start(
    ca: &LocalCa,
    live: &Arc<LiveReloadRegistry>,
    provider: PreparedAcmeMeta,
    stop: CancellationToken,
) -> impl Future<Output = ()> + use<> {
    run_acme_provider_worker(
        provider,
        LocalCa::local_http(live),
        LocalCa::local_http(live),
        Arc::clone(&ca.registry),
        Arc::clone(live),
        None,
        stop,
    )
}

fn due(ca: &LocalCa, live: &LiveReloadRegistry) -> PreparedAcmeMeta {
    let mut a = renewal_identity("mock.example.test");
    a.meta.domains_fingerprint = fingerprint_acme(&ca.plan());
    a.meta.ari_selected_renew_unix = Some(1);
    legacy_files(&ca.dir.0, &a, &a.meta);
    automatic_worker(ca, live)
}

fn usual(req: &Request) -> Reply {
    match req.path.as_str() {
        "/dir" => directory(),
        "/nonce" => Reply::json(204, &json!({})),
        "/account" => Reply::json(201, &json!({"status":"valid"})),
        "/new" => Reply::order("ready"),
        _ => panic!("unexpected local service route"),
    }
}

fn offset_from_expiry(live: &LiveReloadRegistry, seconds: i64) {
    let clock = live.ntp_clock();
    let now = clock.now_unix_ms() - clock.offset_ms();
    let expires = rcgen::date_time_ymd(2030, 1, 2).unix_timestamp();
    clock.apply_sample((expires + seconds) * 1000 - now, now, 0);
}

async fn one_download(
    ca: &LocalCa,
    short: bool,
    events: &mut Vec<String>,
) -> (TcpStream, Reply, usize) {
    let mut signed = None;
    for index in 1..=8 {
        let (mut socket, peer) = ca.listener.accept().await.expect("local request");
        assert!(peer.ip().is_loopback());
        let req = Request::read(&mut socket).await;
        events.push(req.path.clone());
        let reply = match req.path.as_str() {
            "/finalize" => {
                signed = Some(issue_for_review(&req.payload, short));
                Reply::issued()
            }
            "/certificate" => return (socket, signed.expect("one finalized result"), index),
            _ => usual(&req),
        };
        reply.send(&mut socket, &ca.origin, &req.path, index).await;
    }
    panic!("no certificate response");
}

#[derive(Clone, Copy, Debug)]
enum TimeChange {
    Stable,
    BeforeCommit,
    BeforeSelection,
}

async fn clock_case(mode: TimeChange) -> (bool, bool, bool) {
    let ca = LocalCa::new().await;
    let live = registry();
    let provider = due(&ca, &live);
    let slot = Arc::clone(&provider.slot);
    let before = slot.current().expect("resident prior");
    let original = slot.metadata().expect("prior validity");
    let worker = Box::pin(start(&ca, &live, provider, ca.stop.clone()));
    let server = async {
        let (mut socket, reply, index) = one_download(&ca, true, &mut Vec::new()).await;
        let lease = lock_file(&ca, "issuance.lock");
        assert!(!free(&lease), "the order is still open");
        offset_from_expiry(
            &live,
            if matches!(mode, TimeChange::BeforeCommit) {
                120
            } else {
                -180
            },
        );
        if matches!(mode, TimeChange::BeforeSelection) {
            let observer = Arc::clone(&live);
            Store::on_verified(move || offset_from_expiry(&observer, 120));
        }
        reply
            .send(&mut socket, &ca.origin, "/certificate", index)
            .await;
        wait_for_state("publication or completed issuance", || {
            slot.current().is_some_and(|leaf| leaf.cert != before.cert) || free(&lease)
        })
        .await;
        ca.stop.cancel();
    };
    tokio::join!(biased;server,worker);
    let wall = live.ntp_clock().now_unix_secs();
    let resident = slot.metadata().expect("resident metadata");
    let changed = slot.current().is_some_and(|leaf| leaf.cert != before.cert);
    let disk = automatic_worker(&ca, &live).slot.current();
    let old_on_disk = disk.as_ref().is_some_and(|leaf| leaf.cert == before.cert);
    let valid = wall < resident.expires_at_unix && wall >= resident.issued_at_unix;
    assert!(original.issued_at_unix <= wall && wall < original.expires_at_unix);
    let plan = ca.plan();
    let fingerprint = fingerprint_acme(&plan);
    let store = Store::acme(&plan, &fingerprint);
    let exact = store.inspect(wall).expect("direct storage inspection");
    assert_eq!(exact.is_some(), disk.is_some());
    let initial_time = u64::try_from(rcgen::date_time_ymd(2030, 1, 2).unix_timestamp() - 180)
        .expect("synthetic verification time");
    let selected = store
        .inspect(initial_time)
        .expect("inspect same bytes at verification")
        .expect("the file is usable at verification time");
    assert!(
        slot.current()
            .is_some_and(|active| active.cert == selected.key.cert)
    );
    assert_eq!(selected.meta.expires_at_unix, resident.expires_at_unix);
    println!(
        "selection case={mode:?} prior_still_valid=true matches_disk=true usable_at_verification=true usable_now={}",
        exact.is_some()
    );
    println!(
        "clock={mode:?} memory_changed={changed} resident_valid={valid} old_on_disk={old_on_disk} readable={}",
        disk.is_some()
    );
    (changed, valid, old_on_disk)
}

#[tokio::test]
async fn a_receipt_expiring_after_verification_must_not_replace_a_valid_generation() {
    tokio::time::timeout(Duration::from_secs(60), async {
        assert_eq!(clock_case(TimeChange::Stable).await, (true, true, false));
        assert_eq!(
            clock_case(TimeChange::BeforeCommit).await,
            (false, true, true)
        );
        assert_eq!(
            clock_case(TimeChange::BeforeSelection).await,
            (false, true, true)
        );
    })
    .await
    .expect("bounded clock controls");
}

async fn reader_case(hold: bool) -> (usize, usize, usize) {
    let ca = LocalCa::new().await;
    let live = registry();
    let provider = automatic_worker(&ca, &live);
    let slot = Arc::clone(&provider.slot);
    let worker = Box::pin(start(&ca, &live, provider, ca.stop.clone()));
    let mut events = Vec::new();
    let server = async {
        let (mut socket, reply, index) = one_download(&ca, false, &mut events).await;
        let lease = lock_file(&ca, "issuance.lock");
        assert!(!free(&lease));
        let reader = lock_file(&ca, "storage.lock");
        let waiting = hold.then(Store::observe_contention);
        if hold {
            reader
                .try_lock_shared()
                .expect("normal shared reader during network response");
        }
        reply
            .send(&mut socket, &ca.origin, "/certificate", index)
            .await;
        if let Some(signal) = waiting {
            signal.cancelled().await;
            assert!(!free(&lease), "local recovery must retain issuance");
            assert!(
                slot.current().is_none(),
                "a shared reader excludes publication"
            );
        } else {
            wait_for_state("first publication or issuance release", || {
                slot.current().is_some() || free(&lease)
            })
            .await;
        }
        drop(reader);
        drop(lease);
        if slot.current().is_some() {
            ca.stop.cancel();
            return;
        }
        let mut next = None;
        ca.serve_until_publication(&slot, |req| {
            events.push(req.path.clone());
            match req.path.as_str() {
                "/finalize" => {
                    next = Some(issue_from_request(&req.payload));
                    Reply::issued()
                }
                "/certificate" => next.take().expect("second finalized result"),
                _ => usual(req),
            }
        })
        .await;
    };
    tokio::time::timeout(Duration::from_secs(60), async {
        tokio::join!(biased;server,worker)
    })
    .await
    .expect("bounded storage wait");
    let reloaded = automatic_worker(&ca, &live);
    let resident = slot.current().expect("activated result");
    assert!(
        reloaded
            .slot
            .current()
            .is_some_and(|leaf| leaf.cert == resident.cert)
    );
    let count = |name: &str| events.iter().filter(|path| path.as_str() == name).count();
    let counts = (count("/new"), count("/finalize"), count("/certificate"));
    println!(
        "normal_reader held={hold} orders={} finalized={} downloads={} published=true",
        counts.0, counts.1, counts.2
    );
    counts
}

#[tokio::test]
async fn a_shared_reader_during_download_must_not_force_a_second_ca_order() {
    assert_eq!(Box::pin(reader_case(false)).await, (1, 1, 1));
    assert_eq!(Box::pin(reader_case(true)).await, (1, 1, 1));
}

fn transfer_and_check(
    old: &LiveReloadRegistry,
    successor: &PreparedAcmeMeta,
    pending: &LiveReloadRegistry,
    reader: File,
    id: &str,
    busy: bool,
) {
    use crate::cert_manager::generation::Fault;
    use crate::live_reload::ReplacementScope;
    let plan = &successor.plan;
    let fp = fingerprint_acme(plan);
    let scope = ReplacementScope::new(&plan.data_dir, &fp);
    old.handoff_certificate_publication(pending);
    assert!(old.issuance.permission().is_none());
    assert!(pending.issuance.permission().is_none());
    drop(reader);
    let now = old.ntp_clock().now_unix_secs();
    let expires = successor
        .slot
        .metadata()
        .expect("warm receipt")
        .expires_at_unix;
    for owner in [old, pending] {
        let denied = Store::acme(plan, &fp)
            .for_registry(owner)
            .remember_replaced(id, expires, now, &CancellationToken::new());
        assert!(
            matches!(denied, Err(Fault::Cancelled)),
            "inactive owner wrote a receipt"
        );
    }
    let initial = Store::acme(plan, &fp)
        .inspect(now)
        .expect("pre-promotion inspection")
        .expect("verified leaf");
    assert_eq!(
        initial.meta.ari_last_replaced_cert_id.as_deref() == Some(id),
        !busy
    );
    pending.activate_certificate_publication();
    let in_memory = pending.issuance.pending(&scope);
    assert_eq!(
        in_memory.is_some_and(|fact| fact.id == id && fact.expires == expires),
        busy
    );
}

fn verify_persisted_receipt(ca: &LocalCa, live: &LiveReloadRegistry, id: &str) {
    let recovered = automatic_worker(ca, live);
    assert!(
        recovered
            .slot
            .metadata()
            .is_some_and(|meta| meta.ari_last_replaced_cert_id.as_deref() == Some(id))
    );
    let scope = crate::live_reload::ReplacementScope::new(
        &recovered.plan.data_dir,
        &fingerprint_acme(&recovered.plan),
    );
    assert!(
        live.issuance.pending(&scope).is_none(),
        "settled entry must be removed"
    );
}

async fn conflict_handoff(hold_reader: bool) -> bool {
    let ca = LocalCa::new().await;
    let old = registry();
    let provider = due(&ca, &old);
    let slot = Arc::clone(&provider.slot);
    let id = slot
        .metadata()
        .expect("metadata")
        .ari_cert_id
        .expect("renewal id");
    let stop = CancellationToken::new();
    let first = Box::pin(start(&ca, &old, provider, stop.clone()));
    let publication = async {
        for index in 1..=8 {
            let (mut socket, peer) = ca.listener.accept().await.expect("first request");
            assert!(peer.ip().is_loopback());
            let req = Request::read(&mut socket).await;
            if req.path != "/new" {
                usual(&req)
                    .send(&mut socket, &ca.origin, &req.path, index)
                    .await;
                continue;
            }
            let payload: Value = serde_json::from_slice(&req.payload).expect("order");
            assert_eq!(payload["replaces"].as_str(), Some(id.as_str()));
            let reader = lock_file(&ca, "storage.lock");
            if hold_reader {
                reader.try_lock_shared().expect("shared preflight reader");
            }
            Reply::problem(409, "alreadyReplaced")
                .send(&mut socket, &ca.origin, &req.path, index)
                .await;
            wait_for_state("known replacement", || {
                slot.metadata()
                    .is_some_and(|m| m.ari_last_replaced_cert_id.as_ref() == Some(&id))
            })
            .await;
            let pending = crate::cert_manager::fixtures::pending_registry();
            let successor = automatic_worker(&ca, &pending);
            assert!(successor.slot.current().is_some());
            transfer_and_check(&old, &successor, &pending, reader, &id, hold_reader);
            stop.cancel();
            return (successor, pending);
        }
        panic!("missing first order");
    };
    let ((successor, pending), ()) = tokio::join!(biased;publication,first);
    assert!(old.issuance.permission().is_none());
    let known = successor
        .slot
        .metadata()
        .is_some_and(|m| m.ari_last_replaced_cert_id.as_ref() == Some(&id));
    let worker = Box::pin(start(&ca, &pending, successor, ca.stop.clone()));
    let next = async {
        for index in 1..=8 {
            let (mut socket, peer) = ca.listener.accept().await.expect("next request");
            assert!(peer.ip().is_loopback());
            let req = Request::read(&mut socket).await;
            if req.path == "/new" {
                let body: Value = serde_json::from_slice(&req.payload).expect("replacement order");
                let repeated = body.get("replaces").and_then(Value::as_str) == Some(id.as_str());
                verify_persisted_receipt(&ca, &pending, &id);
                assert!(
                    body.get("replaces").is_none(),
                    "only the ordinary order is eligible"
                );
                println!(
                    "handoff busy={hold_reader} old_observed=true warm_durable={known} inherited={hold_reader} persisted=true repeated={repeated}"
                );
                ca.stop.cancel();
                return repeated;
            }
            usual(&req)
                .send(&mut socket, &ca.origin, &req.path, index)
                .await;
        }
        panic!("missing successor order");
    };
    let (repeated, ()) = tokio::join!(biased;next,worker);
    repeated
}

#[tokio::test]
async fn retirement_during_a_busy_replacement_receipt_must_not_reuse_the_identifier() {
    tokio::time::timeout(Duration::from_secs(60), async {
        assert!(!Box::pin(conflict_handoff(false)).await);
        assert!(!Box::pin(conflict_handoff(true)).await);
    })
    .await
    .expect("bounded handoff");
}

#[tokio::test]
async fn replacement_handoff_preserves_a_peers_already_committed_schedule() {
    use crate::cert_manager::generation::Fault;
    use crate::live_reload::{Replaced, ReplacementScope};

    let ca = LocalCa::new().await;
    let original = registry();
    let first = due(&ca, &original);
    let fp = fingerprint_acme(&first.plan);
    let store = Store::acme(&first.plan, &fp);
    let now = original.ntp_clock().now_unix_secs();
    let prior = store
        .reconcile(now, &ca.stop)
        .expect("initial migration")
        .active
        .expect("valid prior");
    let known = Replaced {
        id: prior.meta.ari_cert_id.clone().expect("prior receipt"),
        expires: prior.meta.expires_at_unix,
    };
    let scope = ReplacementScope::new(&first.plan.data_dir, &fp);
    let successor = crate::cert_manager::fixtures::pending_registry();
    let candidate = automatic_worker(&ca, &successor);
    let slot = Arc::clone(&candidate.slot);
    assert!(slot.current().is_some_and(|c| c.cert == prior.key.cert));

    let reader = lock_file(&ca, "storage.lock");
    reader.try_lock_shared().expect("hold first attempt");
    assert!(original.issuance.observe(&scope, &known));
    assert!(matches!(
        Store::acme(&first.plan, &fp)
            .for_registry(&original)
            .remember_replaced(&known.id, known.expires, now, &ca.stop),
        Err(Fault::Busy)
    ));
    original.handoff_certificate_publication(&successor);
    drop(reader);

    let mut peer = renewal_identity("mock.example.test");
    peer.meta.domains_fingerprint.clone_from(&fp);
    peer.meta.ari_next_check_unix = Some(now + 1800);
    peer.meta.ari_selected_renew_unix = Some(now + 3600);
    store
        .publish_peer(&peer.cert, &peer.key, &peer.meta)
        .expect("independent valid selection");
    successor.activate_certificate_publication();
    let service = ca.serve_until_publication(&slot, |_| {
        panic!("local recovery must not create another CA request")
    });
    let worker = Box::pin(start(&ca, &successor, candidate, ca.stop.clone()));
    tokio::time::timeout(Duration::from_secs(45), async {
        tokio::join!(biased;service,worker)
    })
    .await
    .expect("adopt already committed new generation");
    assert!(successor.issuance.pending(&scope).is_none());
    assert!(
        slot.current()
            .is_some_and(|c| c.cert == peer.certified.cert)
    );
    assert!(slot.metadata().is_some_and(|m| m == peer.meta));
    let warm = automatic_worker(&ca, &successor);
    assert!(warm.slot.metadata().is_some_and(|m| m == peer.meta));
    assert!(
        first
            .plan
            .data_dir
            .join(weneed_config_adapter::ISSUED_CERTIFICATE_DIRECTORY)
            .join("replaced")
            .is_file()
    );
}
