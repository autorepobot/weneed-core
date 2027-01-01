// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use crate::cert_manager::acme::run_acme_provider_worker;
use crate::cert_manager::fixtures::{legacy_files, registry, renewal_identity};
use crate::cert_manager::store::fingerprint_acme;

#[path = "certificate_receipt_tests.rs"]
mod receipt_tests;

impl LocalCa {
    fn local_http(live: &Arc<crate::live_reload::LiveReloadRegistry>) -> CertHttpClient {
        CertHttpClient {
            platform: weneed_platform_net::PlatformNetwork::default(),
            live_reload: Some(Arc::clone(live)),
            transport: None,
            detour_index: None,
            domain_resolver: None,
            user_agent: "synthetic-renewal".into(),
            trust: CertHttpTrust::Default,
        }
    }

    async fn serve_until_publication(
        &self,
        slot: &DynamicCertSlot,
        mut respond: impl FnMut(&Request) -> Reply,
    ) {
        let published = slot.notify_update.notified();
        tokio::pin!(published);
        assert!(
            !published.as_mut().enable(),
            "unexpected pre-existing certificate notification"
        );
        let mut count = 0;
        loop {
            let (mut client, peer) = tokio::select! {
                biased;
                ()=&mut published=>break,
                accepted=self.listener.accept()=>accepted.expect("accept loopback order"),
            };
            assert!(peer.ip().is_loopback());
            let request = Request::read(&mut client).await;
            count += 1;
            assert!(count <= 16, "unexpected renewal loop");
            respond(&request)
                .send(&mut client, &self.origin, &request.path, count)
                .await;
        }
        self.stop.cancel();
    }
}

fn directory() -> Reply {
    Reply::json(
        200,
        &json!({
            "newNonce":"@origin@/nonce", "newAccount":"@origin@/account",
            "newOrder":"@origin@/new","renewalInfo":"@origin@/ari"
        }),
    )
}

#[tokio::test]
async fn replacement_conflict_never_adopts_a_mixed_legacy_pair() {
    let ca = LocalCa::new().await;
    let live = registry();
    let plan = ca.plan();
    let fingerprint = fingerprint_acme(&plan);
    let mut old = renewal_identity("mock.example.test");
    old.meta.domains_fingerprint.clone_from(&fingerprint);
    old.meta.ari_selected_renew_unix = Some(1);
    let old_id = old.meta.ari_cert_id.clone().expect("old certificate id");
    let displaced = renewal_identity("mock.example.test");
    let mut unrelated = renewal_identity("mock.example.test");
    unrelated.meta.domains_fingerprint = fingerprint;
    unrelated.meta.ari_next_check_unix = Some(unrelated.meta.expires_at_unix);
    legacy_files(&ca.dir.0, &displaced, &unrelated.meta);
    let slot = Arc::new(DynamicCertSlot::new("fixture".into(), false));
    slot.set_certified_key(old.certified, old.meta, &live);
    let prepared = PreparedAcmeMeta {
        tag: "fixture".into(),
        plan,
        slot: Arc::clone(&slot),
        trust: CertHttpTrust::Default,
        initial_account_key: None,
    };
    let mut orders = Vec::new();
    let mut issuance = None;
    let mut downloads = 0;
    let serve = ca.serve_until_publication(&slot, |req| match req.path.as_str() {
        "/dir" => directory(),
        "/nonce" => Reply::json(200, &json!({})),
        "/account" => Reply::json(201, &json!({"status":"valid"})),
        "/new" => {
            let payload: Value = serde_json::from_slice(&req.payload).expect("order payload");
            orders.push(payload.get("replaces").cloned());
            if orders.len() == 1 {
                Reply::problem(409, "alreadyReplaced")
            } else {
                Reply::order("ready")
            }
        }
        "/finalize" => {
            issuance = Some(issue_from_request(&req.payload));
            Reply::issued()
        }
        "/certificate" => {
            downloads += 1;
            issuance.take().expect("one finalized order")
        }
        _ => panic!("unexpected endpoint"),
    });
    let worker = run_acme_provider_worker(
        prepared,
        LocalCa::local_http(&live),
        LocalCa::local_http(&live),
        Arc::clone(&ca.registry),
        Arc::clone(&live),
        None,
        ca.stop.clone(),
    );
    let worker = Box::pin(worker);
    tokio::time::timeout(Duration::from_secs(50), async {
        tokio::join!(biased; serve, worker)
    })
    .await
    .expect("bounded conflict recovery");
    assert_eq!(
        orders,
        [Some(json!(old_id)), None],
        "mixed data is not proof of a new generation"
    );
    assert_eq!(downloads, 1);
    let current = slot.current().expect("final identity");
    assert_ne!(current.cert, displaced.certified.cert);
}

fn automatic_worker(
    ca: &LocalCa,
    live: &crate::live_reload::LiveReloadRegistry,
) -> PreparedAcmeMeta {
    let prepared = crate::cert_manager::prepare_acme_provider(
        "shared",
        &ca.plan(),
        &live.ntp_clock(),
        &mut Vec::new(),
    )
    .expect("prepare a verified warm generation");
    prepared.register_replacements(live);
    prepared
}

async fn wait_for_state(description: &str, mut ready: impl FnMut() -> bool) {
    let mut tick = tokio::time::interval(Duration::from_millis(20));
    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            if ready() {
                break;
            }
            tick.tick().await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("did not reach {description}"));
}

async fn respond_while_busy(
    ca: &LocalCa,
    slot: &DynamicCertSlot,
    old_id: &str,
    stop: &CancellationToken,
) {
    let plan = ca.plan();
    let fingerprint = fingerprint_acme(&plan);
    let store = crate::cert_manager::generation::Store::acme(&plan, &fingerprint);
    for index in 1..=8 {
        let (mut socket, peer) = ca.listener.accept().await.expect("request before restart");
        assert!(peer.ip().is_loopback());
        let req = Request::read(&mut socket).await;
        if req.path == "/new" {
            let payload: Value = serde_json::from_slice(&req.payload).expect("first order");
            assert_eq!(payload["replaces"], old_id);
            let path = plan
                .data_dir
                .join(weneed_config_adapter::ISSUED_CERTIFICATE_DIRECTORY)
                .join("storage.lock");
            let pin = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(path)
                .expect("storage lock");
            pin.try_lock()
                .expect("the worker must not hold storage during the request");
            Reply::problem(409, "alreadyReplaced")
                .send(&mut socket, &ca.origin, &req.path, index)
                .await;
            wait_for_state("in-memory replacement", || {
                slot.metadata()
                    .is_some_and(|m| m.ari_last_replaced_cert_id.as_deref() == Some(old_id))
            })
            .await;
            assert!(matches!(
                store.inspect(crate::cert_crypto::now_unix_secs()),
                Err(crate::cert_manager::generation::Fault::Busy)
            ));
            drop(pin);
            wait_for_state("durable replacement", || {
                match store.inspect(crate::cert_crypto::now_unix_secs()) {
                    Ok(Some(active)) => {
                        active.meta.ari_last_replaced_cert_id.as_deref() == Some(old_id)
                    }
                    Err(crate::cert_manager::generation::Fault::Busy) => false,
                    _ => panic!("lost the original receipt while recording replacement"),
                }
            })
            .await;
            stop.cancel();
            return;
        }
        let reply = match req.path.as_str() {
            "/dir" => directory(),
            "/nonce" => Reply::json(200, &json!({})),
            "/account" => Reply::json(201, &json!({"status":"valid"})),
            _ => panic!("unexpected request before conflict"),
        };
        reply.send(&mut socket, &ca.origin, &req.path, index).await;
    }
    panic!("too many requests before conflict");
}

#[tokio::test]
async fn busy_conflict_is_remembered_before_an_ordinary_order_after_restart() {
    let ca = LocalCa::new().await;
    let mut prior = renewal_identity("mock.example.test");
    prior.meta.domains_fingerprint = fingerprint_acme(&ca.plan());
    prior.meta.ari_selected_renew_unix = Some(1);
    let id = prior.meta.ari_cert_id.as_deref().expect("existing id");
    legacy_files(&ca.dir.0, &prior, &prior.meta);
    let live = registry();
    let initial = automatic_worker(&ca, &live);
    let first_slot = Arc::clone(&initial.slot);
    let cancel = CancellationToken::new();
    let first = run_acme_provider_worker(
        initial,
        LocalCa::local_http(&live),
        LocalCa::local_http(&live),
        Arc::clone(&ca.registry),
        Arc::clone(&live),
        None,
        cancel.clone(),
    );
    let first = Box::pin(first);
    tokio::time::timeout(Duration::from_secs(60), async {
        tokio::join!(biased; respond_while_busy(&ca, &first_slot, id, &cancel), first)
    })
    .await
    .expect("bounded first worker");
    assert_eq!(
        first_slot.current().expect("resident certificate").cert,
        prior.certified.cert
    );
    let next_live = registry();
    let next = automatic_worker(&ca, &next_live);
    let current = Arc::clone(&next.slot);
    assert_eq!(
        current
            .metadata()
            .expect("restart metadata")
            .ari_last_replaced_cert_id
            .as_deref(),
        Some(id)
    );
    let mut orders = 0;
    let mut issued = None;
    let serve = ca.serve_until_publication(&current, |req| match req.path.as_str() {
        "/dir" => directory(),
        "/nonce" => Reply::json(200, &json!({})),
        "/new" => {
            orders += 1;
            let body: Value = serde_json::from_slice(&req.payload).expect("ordinary order");
            assert!(
                body.get("replaces").is_none(),
                "repeated a known replacement after restart"
            );
            Reply::order("ready")
        }
        "/finalize" => {
            issued = Some(issue_from_request(&req.payload));
            Reply::issued()
        }
        "/certificate" => issued.take().expect("download exactly once"),
        _ => panic!("unexpected second registration or ARI query"),
    });
    let worker = run_acme_provider_worker(
        next,
        LocalCa::local_http(&next_live),
        LocalCa::local_http(&next_live),
        Arc::clone(&ca.registry),
        next_live,
        None,
        ca.stop.clone(),
    );
    let worker = Box::pin(worker);
    tokio::time::timeout(Duration::from_secs(45), async {
        tokio::join!(biased; serve, worker)
    })
    .await
    .expect("bounded replacement after restart");
    assert_eq!(orders, 1);
    assert_ne!(
        current.current().expect("new generation").cert,
        prior.certified.cert
    );
}

#[tokio::test]
async fn two_cold_workers_share_one_order_and_both_receive_the_committed_generation() {
    let ca = LocalCa::new().await;
    assert_single_order(&ca).await;
}

#[tokio::test]
async fn two_workers_receive_the_renewal_when_an_older_slot_cannot_be_retired() {
    use crate::cert_manager::generation::Store;
    use std::fs;

    let ca = LocalCa::new().await;
    let plan = ca.plan();
    let fingerprint = fingerprint_acme(&plan);
    let store = Store::acme(&plan, &fingerprint);
    let publish = || {
        let mut leaf = renewal_identity("mock.example.test");
        leaf.meta.domains_fingerprint.clone_from(&fingerprint);
        leaf.meta.ari_selected_renew_unix = Some(1);
        store
            .publish_peer(&leaf.cert, &leaf.key, &leaf.meta)
            .expect("seed renewal history");
    };
    publish();
    let directory = ca
        .dir
        .0
        .join(weneed_config_adapter::ISSUED_CERTIFICATE_DIRECTORY);
    let blocked = fs::read_dir(&directory)
        .expect("private directory")
        .map(|item| item.expect("managed object").path())
        .find(|p| p.extension().is_some_and(|suffix| suffix == "key"))
        .expect("first key");
    publish();
    let saved = ca.dir.0.join("preserved");
    fs::rename(&blocked, &saved).expect("retain the oldest key");
    fs::create_dir(&blocked).expect("protect the retirement target");
    assert_single_order(&ca).await;
    assert!(blocked.is_dir());
    let reloaded = automatic_worker(&ca, &registry());
    let current = reloaded.slot.current().expect("adopt after restart");
    fs::remove_dir(&blocked).expect("remove fixture blocker");
    fs::rename(&saved, &blocked).expect("restore owned key");
    let recovered = store
        .reconcile(
            crate::cert_crypto::now_unix_secs(),
            &CancellationToken::new(),
        )
        .expect("retry retirement")
        .active
        .expect("new leaf");
    assert_eq!(current.cert, recovered.key.cert);
    assert!(!blocked.try_exists().expect("old key retired"));
}

async fn assert_single_order(ca: &LocalCa) {
    let leader_live = registry();
    let follower_live = registry();
    let leader = automatic_worker(ca, &leader_live);
    let follower = automatic_worker(ca, &follower_live);
    let first_slot = Arc::clone(&leader.slot);
    let waiting_slot = Arc::clone(&follower.slot);
    let original = first_slot.current();
    let owner = Box::pin(run_acme_provider_worker(
        leader,
        LocalCa::local_http(&leader_live),
        LocalCa::local_http(&leader_live),
        Arc::clone(&ca.registry),
        leader_live,
        None,
        ca.stop.clone(),
    ));
    let mut waiting = Box::pin(run_acme_provider_worker(
        follower,
        LocalCa::local_http(&follower_live),
        LocalCa::local_http(&follower_live),
        Arc::clone(&ca.registry),
        follower_live,
        None,
        ca.stop.clone(),
    ));
    let mut paths = Vec::new();
    let server = async {
        let adopted = waiting_slot.notify_update.notified();
        tokio::pin!(adopted);
        assert!(!adopted.as_mut().enable());
        let mut competing = false;
        let mut signed = None;
        loop {
            let (mut stream, peer) = tokio::select! {
                biased;
                ()=&mut adopted=>break,
                ()=&mut waiting, if competing=>panic!("follower stopped before adoption"),
                incoming=ca.listener.accept()=>incoming.expect("local request"),
            };
            assert!(peer.ip().is_loopback());
            let req = Request::read(&mut stream).await;
            paths.push(req.path.clone());
            assert!(paths.len() <= 7, "duplicate request: {paths:?}");
            let response = match req.path.as_str() {
                "/dir" => directory(),
                "/nonce" => Reply::json(200, &json!({})),
                "/account" => Reply::json(201, &json!({"status":"valid"})),
                "/new" => {
                    assert!(!competing);
                    // Poll the second owner while the first CA response is
                    // held. It must yield without starting another order.
                    tokio::select! {
                        biased;
                        ()=&mut waiting=>panic!("follower exited"),
                        ()=std::future::ready(())=>{}
                    }
                    assert_eq!(
                        waiting_slot.current().as_ref().map(|ck| &ck.cert),
                        original.as_ref().map(|ck| &ck.cert)
                    );
                    competing = true;
                    Reply::order("ready")
                }
                "/finalize" => {
                    signed = Some(issue_from_request(&req.payload));
                    Reply::issued()
                }
                "/certificate" => signed.take().expect("one certificate"),
                _ => panic!("unknown endpoint"),
            };
            response
                .send(&mut stream, &ca.origin, &req.path, paths.len())
                .await;
        }
        ca.stop.cancel();
        waiting.await;
    };
    tokio::time::timeout(Duration::from_secs(60), async {
        tokio::join!(biased; server,owner)
    })
    .await
    .expect("both workers completed");
    assert_eq!(
        paths,
        [
            "/dir",
            "/nonce",
            "/account",
            "/nonce",
            "/new",
            "/finalize",
            "/certificate"
        ]
    );
    let issued = first_slot.current().expect("initial issuance");
    let adopted = waiting_slot.current().expect("shared issuance");
    assert_eq!(issued.cert, adopted.cert);
    assert_eq!(first_slot.metadata(), waiting_slot.metadata());
    if let Some(prior) = original {
        assert_ne!(issued.cert, prior.cert);
    }
}

#[tokio::test]
async fn inactive_provider_cannot_create_an_account_key() {
    let ca = LocalCa::new().await;
    let live = crate::cert_manager::fixtures::pending_registry();
    let http = LocalCa::local_http(&live);
    let prepared = PreparedAcmeMeta {
        tag: "candidate".into(),
        plan: ca.plan(),
        slot: Arc::new(DynamicCertSlot::new("candidate".into(), false)),
        trust: CertHttpTrust::Default,
        initial_account_key: None,
    };
    let directory = AcmeDirectoryWire {
        new_nonce: format!("{}/nonce", ca.origin),
        new_account: format!("{}/account", ca.origin),
        new_order: format!("{}/new", ca.origin),
        renewal_info: None,
        meta: None,
    };
    for retired in [false, true] {
        if retired {
            live.activate_certificate_publication();
            live.retire_certificate_publication();
        }
        let result = tokio::time::timeout(
            Duration::from_secs(15),
            crate::cert_manager::acme::ensure_acme_account(
                &prepared, &http, &http, &directory, None, &ca.stop,
            ),
        )
        .await
        .expect("an inactive account must never wait for a network request");
        assert!(matches!(result,Err(error) if error.contains("inactive")));
        assert!(
            !ca.dir
                .0
                .join("account.key")
                .try_exists()
                .expect("account key state")
        );
        assert!(
            !ca.dir
                .0
                .join("account.json")
                .try_exists()
                .expect("account record state")
        );
    }
}

#[tokio::test]
async fn an_uncertain_selection_is_confirmed_locally_without_a_second_order() {
    use crate::cert_manager::generation::Store;

    let ca = LocalCa::new().await;
    let live = registry();
    let provider = automatic_worker(&ca, &live);
    let slot = Arc::clone(&provider.slot);
    let mut orders = 0;
    let mut available = None;
    let mut check = None;
    let server = ca.serve_until_publication(&slot, |req| match req.path.as_str() {
        "/dir" => directory(),
        "/nonce" => Reply::json(200, &json!({})),
        "/account" => Reply::json(201, &json!({"status":"valid"})),
        "/new" => {
            orders += 1;
            assert_eq!(
                orders, 1,
                "an uncertain commit must not trigger another order"
            );
            Reply::order("ready")
        }
        "/finalize" => {
            available = Some(issue_from_request(&req.payload));
            Reply::issued()
        }
        "/certificate" => {
            check = Some(Store::interrupt_confirmation());
            available.take().expect("single certificate download")
        }
        _ => panic!("unexpected retry during storage confirmation"),
    });
    let owner = Box::pin(run_acme_provider_worker(
        provider,
        LocalCa::local_http(&live),
        LocalCa::local_http(&live),
        Arc::clone(&ca.registry),
        live,
        None,
        ca.stop.clone(),
    ));
    tokio::time::timeout(Duration::from_secs(45), async {
        tokio::join!(biased;server,owner)
    })
    .await
    .expect("service must resume from the confirmed selection");
    check.expect("certificate downloaded")();
    assert_eq!(orders, 1);
    let active = slot.current().expect("activated selection");
    let restarted = automatic_worker(&ca, &registry());
    assert_eq!(
        restarted.slot.current().expect("durable selection").cert,
        active.cert
    );
    assert_eq!(restarted.slot.metadata(), slot.metadata());
}
