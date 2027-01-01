// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! A nonce fetch or an explicit badNonce retry can span a clock update.
use super::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Boundary {
    Due,
    AfterNonce,
    BeforeRetry,
    Retired,
}

async fn count_requests(boundary: Boundary) -> usize {
    let ca = LocalCa::new().await;
    let live = registry();
    let renew = 1_893_456_000;
    private_clock(&live, renew + 3600);
    let fp = fingerprint_acme(&ca.plan());
    let mut resident = renewal_identity("mock.example.test");
    resident.meta.domains_fingerprint.clone_from(&fp);
    resident.meta.ari_selected_renew_unix = Some(renew);
    resident.meta.ari_next_check_unix = Some(renew + 86_400);
    let id = resident
        .meta
        .ari_cert_id
        .clone()
        .expect("test certificate identifier");
    legacy_files(&ca.dir.0, &resident, &resident.meta);
    let provider = automatic_worker(&ca, &live);
    let store = Store::acme(&provider.plan, &fp).for_registry(&live);
    let lease = store.acquire(renew + 3600, &ca.stop).expect("order lease");
    let http = LocalCa::local_http(&live);
    let ctx = AcmeOrderContext {
        acme: &provider,
        http: &http,
        ext_http: &http,
        registry: &ca.registry,
        fp: &fp,
        replaces_cert_id: Some(&id),
        log: None,
        stop: &ca.stop,
    };
    let url = |path: &str| format!("{}{path}", ca.origin);
    let mut directory = Some(AcmeDirectoryWire {
        new_nonce: url("/nonce"),
        new_account: url("/account"),
        new_order: url("/new"),
        renewal_info: Some(url("/ari")),
        meta: None,
    });
    let mut account = Some((
        ManagedSigningKey::generate(CertKeyType::P256).expect("mock key"),
        url("/account/1"),
    ));
    let mut orders = 0;
    let mut nonces = 0;
    let serve = async {
        loop {
            let (mut socket, peer) = ca.listener.accept().await.expect("mock CA");
            assert!(peer.ip().is_loopback());
            let request = Request::read(&mut socket).await;
            let response = match request.path.as_str() {
                "/nonce" => {
                    nonces += 1;
                    assert_eq!(nonces, 1);
                    if boundary == Boundary::Retired {
                        live.retire_certificate_publication();
                    }
                    if boundary == Boundary::AfterNonce {
                        private_clock(&live, renew - 7200);
                    }
                    Reply::json(204, &json!({}))
                }
                "/new" => {
                    orders += 1;
                    assert!(orders <= 2);
                    if boundary == Boundary::BeforeRetry && orders == 1 {
                        private_clock(&live, renew - 7200);
                        Reply::problem(400, "badNonce")
                    } else {
                        Reply::problem(409, "alreadyReplaced")
                    }
                }
                _ => panic!("unexpected mock route"),
            };
            response
                .send(&mut socket, &ca.origin, &request.path, orders + nonces)
                .await;
        }
    };
    let result = tokio::time::timeout(Duration::from_secs(45), async {
        tokio::select! {
            biased;
            ()=serve=>panic!("unexpected mock termination"),
            status=Box::pin(run_single_acme_order(&ctx,&lease,&mut directory,&mut account))=>status,
        }
    })
    .await
    .expect("bounded ACME send control");
    assert_eq!(nonces, 1);
    if boundary == Boundary::Due {
        assert!(matches!(result, Ok(AcmeOrderOutcome::AlreadyReplaced(observed)) if observed==id));
    } else {
        assert!(
            matches!(result, Ok(AcmeOrderOutcome::Deferred)),
            "a deferred order must not be classified as a CA error"
        );
    }
    println!("acme_dispatch change={boundary:?} new_orders={orders}");
    orders
}

#[tokio::test]
async fn acme_rechecks_new_order_after_nonce_and_before_any_retry() {
    let mut observed = Vec::new();
    for change in [
        Boundary::Due,
        Boundary::AfterNonce,
        Boundary::BeforeRetry,
        Boundary::Retired,
    ] {
        observed.push(Box::pin(count_requests(change)).await);
    }
    assert_eq!(observed, [1, 0, 1, 0]);
}
