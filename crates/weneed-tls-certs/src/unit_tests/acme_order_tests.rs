// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use authority::{LocalCa, Nonce, Reply, issue_from_request};
use serde_json::json;

#[path = "acme_test_authority.rs"]
mod authority;

#[tokio::test]
async fn unrelated_conflict_does_not_consume_replacement_state() {
    let ca = LocalCa::new().await;
    let result = ca
        .order(|req| match req.path.as_str() {
            "/nonce" => Reply::json(204, &json!({})),
            "/new" => Reply::problem(409, "conflict"),
            _ => panic!("unexpected CA request"),
        })
        .await;
    assert!(matches!(result, Err(message) if message.contains("409")));
}

#[tokio::test]
async fn invalid_order_stops_before_fetching_authorizations() {
    let ca = LocalCa::new().await;
    let mut visited = Vec::new();
    let result = ca
        .order(|req| {
            visited.push(req.path.clone());
            match req.path.as_str() {
                "/nonce" => Reply::json(204, &json!({})),
                "/new" => Reply::json(
                    201,
                    &json!({
                        "status":"invalid", "authorizations":["@origin@/authz"],
                        "error":{"detail":"rejected order"}
                    }),
                ),
                _ => Reply::problem(400, "unexpected"),
            }
        })
        .await;
    assert!(result.is_err());
    assert_eq!(
        visited,
        ["/nonce", "/new"],
        "terminal order must not trigger challenge work"
    );
}

#[tokio::test]
async fn a_missing_response_nonce_requires_a_fresh_nonce() {
    let ca = LocalCa::new().await;
    let mut nonces = Vec::new();
    let result = ca
        .order(|req| {
            if req.path != "/nonce" {
                nonces.push(req.nonce.clone());
            }
            match req.path.as_str() {
                "/nonce" => Reply::json(204, &json!({})),
                "/new" => {
                    let mut response = Reply::order("ready");
                    response.nonce = Nonce::Missing;
                    response
                }
                "/finalize" => Reply::order("invalid"),
                _ => Reply::problem(400, "unexpected"),
            }
        })
        .await;
    assert!(result.is_err());
    assert_eq!(nonces.len(), 2);
    assert_ne!(nonces[0], nonces[1], "a consumed nonce was reused");
}

#[test]
fn replay_nonce_requires_one_unambiguous_unpadded_value() {
    let response = |values: &[&str]| CertHttpResponse {
        status: 200,
        headers: [(
            "replay-nonce".to_owned(),
            values.iter().map(|s| (*s).to_owned()).collect(),
        )]
        .into(),
        body: Vec::new(),
    };
    for value in ["-w", "_w", "AAE", "AQID", "c29tZS12YWx1ZQ"] {
        assert_eq!(replay_nonce(&response(&[value])), Some(value));
    }
    for values in [&["AQ", "Ag"], &["AQ", "AQ"], &["", "Ag"]] {
        assert_eq!(replay_nonce(&response(values)), None);
    }
}

#[tokio::test]
async fn invalid_nonce_on_success_requires_a_new_head_before_the_next_post() {
    let ca = LocalCa::new().await;
    let mut paths = Vec::new();
    let mut used = Vec::new();
    let result = ca
        .order(|req| {
            paths.push(req.path.clone());
            if req.path != "/nonce" {
                used.push(req.nonce.clone());
            }
            match req.path.as_str() {
                "/nonce" => Reply::json(204, &json!({})),
                "/new" => {
                    let mut response = Reply::order("ready");
                    response.nonce = Nonce::Supplied("invalid+nonce");
                    response
                }
                "/finalize" => Reply::order("invalid"),
                _ => Reply::problem(400, "unexpected"),
            }
        })
        .await;
    assert!(result.is_err());
    assert_eq!(paths, ["/nonce", "/new", "/nonce", "/finalize"]);
    assert_eq!(used, ["mock0001", "mock0003"]);
}

#[tokio::test]
async fn invalid_nonce_on_bad_nonce_refreshes_within_the_retry_budget() {
    let ca = LocalCa::new().await;
    let mut used = Vec::new();
    let result = ca
        .order(|req| {
            if req.path == "/nonce" {
                return Reply::json(204, &json!({}));
            }
            assert_eq!(req.path, "/new");
            used.push(req.nonce.clone());
            let mut response = Reply::problem(400, "badNonce");
            response.nonce = Nonce::Supplied("not/base64url");
            response
        })
        .await;
    assert!(matches!(result, Err(error) if error.contains("400")));
    assert_eq!(used, ["mock0001", "mock0003", "mock0005"]);
}

#[tokio::test]
async fn invalid_nonce_from_new_nonce_cannot_reach_a_signed_post() {
    for invalid in ["", "bad+nonce", "QQ==", "A", "AB"] {
        let ca = LocalCa::new().await;
        let mut requests = Vec::new();
        let result = ca
            .order(|req| {
                requests.push(req.path.clone());
                let mut reply = Reply::json(204, &json!({}));
                reply.nonce = Nonce::Supplied(invalid);
                reply
            })
            .await;
        assert_eq!(requests, ["/nonce"], "{invalid:?}");
        assert!(matches!(result, Err(error) if error.contains("Replay-Nonce")));
    }
}

#[tokio::test]
async fn final_ready_poll_is_checked_before_finalization() {
    let ca = LocalCa::new().await;
    let mut polls = 0;
    let result = ca
        .order(|req| match req.path.as_str() {
            "/nonce" => Reply::json(204, &json!({})),
            "/new" => Reply::order("pending"),
            "/order" => {
                polls += 1;
                if polls <= 30 {
                    Reply::order("pending").delay(0)
                } else {
                    Reply::problem(400, "unexpected")
                }
            }
            _ => Reply::problem(400, "unexpected"),
        })
        .await;
    assert_eq!(
        polls, 30,
        "exhausted readiness must not enter certificate polling"
    );
    assert!(matches!(result,Err(e) if e.contains("ready") && e.contains("timed out")));
}

#[tokio::test]
async fn final_invalid_response_cannot_authorize_certificate_download() {
    let ca = LocalCa::new().await;
    let mut polls = 0;
    let mut downloads = 0;
    let result = ca
        .order(|req| match req.path.as_str() {
            "/nonce" => Reply::json(204, &json!({})),
            "/new" => Reply::order("ready"),
            "/finalize" => Reply::order("processing").delay(0),
            "/order" => {
                polls += 1;
                if polls == 40 {
                    Reply::json(
                        200,
                        &json!({"status":"invalid","certificate":"@origin@/certificate"}),
                    )
                } else {
                    Reply::order("processing").delay(0)
                }
            }
            "/certificate" => {
                downloads += 1;
                Reply::problem(400, "unexpected")
            }
            _ => Reply::problem(400, "unexpected"),
        })
        .await;
    assert_eq!(polls, 40);
    assert_eq!(
        downloads, 0,
        "certificate URL on a terminal error is not an issuance"
    );
    assert!(matches!(result,Err(e) if e.contains("invalid")));
}

#[tokio::test]
async fn order_not_ready_refetches_the_same_order_and_reuses_the_csr() {
    let ca = LocalCa::new().await;
    let mut submissions = Vec::new();
    let mut visited = Vec::new();
    let mut certificate = None;
    let result = ca
        .order(|req| {
            visited.push(req.path.clone());
            match req.path.as_str() {
                "/nonce" => Reply::json(204, &json!({})),
                "/new" => Reply::order("ready"),
                "/finalize" => {
                    submissions.push(req.payload.clone());
                    if submissions.len() == 1 {
                        Reply::problem(403, "orderNotReady")
                    } else {
                        certificate = Some(issue_from_request(&req.payload));
                        Reply::issued()
                    }
                }
                "/order" => {
                    assert_eq!(req.payload.len(), 0);
                    Reply::order("ready")
                }
                "/certificate" => certificate.take().expect("finalized exactly once"),
                _ => Reply::problem(400, "unexpected"),
            }
        })
        .await;
    assert_eq!(
        visited,
        [
            "/nonce",
            "/new",
            "/finalize",
            "/order",
            "/finalize",
            "/certificate"
        ]
    );
    assert!(
        submissions[0] == submissions[1],
        "the same order must keep its CSR"
    );
    assert!(matches!(result, Ok(AcmeOrderOutcome::Issued(_))));
    assert!(
        load_warm_cert(&ca.dir.0, "fixture", None)
            .is_some()
    );
}

#[tokio::test]
async fn terminal_authorization_releases_http_challenge_without_finalizing() {
    let ca = LocalCa::new().await;
    let mut challenged = false;
    let result = ca
        .order(|req| match req.path.as_str() {
            "/nonce" => Reply::json(204, &json!({})),
            "/new" => Reply::pending_order(),
            "/authz" if !challenged => Reply::authorization("pending"),
            "/authz" => Reply::authorization("deactivated"),
            "/challenge" => {
                challenged = true;
                Reply::json(200, &json!({"status":"processing"}))
            }
            _ => panic!("no further requests after authorization failure"),
        })
        .await;
    assert!(matches!(result,Err(e) if e.contains("deactivated")));
    assert!(
        ca.registry
            .http01
            .get("mock-token", Some("mock.example.test"))
            .is_none()
    );
}

#[tokio::test]
async fn ready_order_skips_completed_authorizations() {
    let ca = LocalCa::new().await;
    let mut visited = Vec::new();
    let result = ca
        .order(|req| {
            visited.push(req.path.clone());
            match req.path.as_str() {
                "/nonce" => Reply::json(204, &json!({})),
                "/new" => Reply::json(
                    201,
                    &json!({
                        "status":"ready", "authorizations":["@origin@/authz"],
                        "finalize":"@origin@/finalize"
                    }),
                ),
                "/finalize" => Reply::order("invalid"),
                _ => Reply::problem(400, "unexpected"),
            }
        })
        .await;
    assert_eq!(visited, ["/nonce", "/new", "/finalize"]);
    assert!(matches!(result, Err(e) if e.contains("invalid")));
}

#[tokio::test]
async fn order_not_ready_rechecks_outstanding_authorizations() {
    let ca = LocalCa::new().await;
    let mut submitted = Vec::new();
    let mut polls = 0;
    let mut authz = 0;
    let mut challenged = false;
    let mut chain = None;
    let result = ca
        .order(|req| match req.path.as_str() {
            "/nonce" => Reply::json(204, &json!({})),
            "/new" => Reply::order("ready"),
            "/finalize" => {
                submitted.push(req.payload.clone());
                if submitted.len() == 1 {
                    Reply::problem(403, "orderNotReady")
                } else {
                    chain = Some(issue_from_request(&req.payload));
                    Reply::issued()
                }
            }
            "/order" => {
                polls += 1;
                match polls {
                    1 => Reply::pending_order(),
                    2 if challenged => Reply::order("ready"),
                    _ => Reply::order("invalid"),
                }
            }
            "/authz" => {
                authz += 1;
                if challenged {
                    Reply::authorization("valid")
                } else {
                    Reply::authorization("pending")
                }
            }
            "/challenge" => {
                assert!(!challenged);
                challenged = true;
                Reply::json(200, &json!({"status":"processing"}))
            }
            "/certificate" => chain.take().expect("issued once"),
            _ => Reply::problem(400, "unexpected"),
        })
        .await;
    assert_eq!(authz, 2, "pending after orderNotReady needs authorization");
    assert!(challenged);
    assert_eq!(submitted.len(), 2);
    assert!(submitted[0] == submitted[1]);
    assert!(matches!(result, Ok(AcmeOrderOutcome::Issued(_))));
    assert!(
        ca.registry
            .http01
            .get("mock-token", Some("mock.example.test"))
            .is_none()
    );
}

#[tokio::test]
async fn certificate_download_negotiates_the_pem_chain() {
    let ca = LocalCa::new().await;
    let mut chain = None;
    let result = ca
        .order(|req| match req.path.as_str() {
            "/nonce" => Reply::json(204, &json!({})),
            "/new" => Reply::order("ready"),
            "/finalize" => {
                chain = Some(issue_from_request(&req.payload));
                Reply::issued()
            }
            "/certificate" if req.accept == "application/pem-certificate-chain" => {
                assert_eq!(req.payload.len(), 0);
                chain.take().expect("single download")
            }
            "/certificate" => Reply::problem(406, "notAcceptable"),
            _ => Reply::problem(400, "unexpected"),
        })
        .await;
    assert!(
        matches!(result, Ok(AcmeOrderOutcome::Issued(_))),
        "download must accept PEM"
    );
}

#[tokio::test]
async fn genuine_replacement_conflict_is_distinct() {
    let ca = LocalCa::new().await;
    let result = ca
        .order(|req| match req.path.as_str() {
            "/nonce" => Reply::json(204, &json!({})),
            "/new" => Reply::problem(409, "alreadyReplaced"),
            _ => panic!("unexpected CA request"),
        })
        .await;
    assert!(matches!(result, Ok(AcmeOrderOutcome::AlreadyReplaced(id)) if id == "previous"));
}

#[tokio::test]
async fn ready_response_from_finalize_requests_the_same_csr_again() {
    let ca = LocalCa::new().await;
    let mut submitted = Vec::new();
    let mut chain = None;
    let result = ca
        .order(|req| match req.path.as_str() {
            "/nonce" => Reply::json(204, &json!({})),
            "/new" => Reply::order("ready"),
            "/finalize" => {
                submitted.push(req.payload.clone());
                if submitted.len() == 1 {
                    Reply::order("ready")
                } else {
                    chain = Some(issue_from_request(&req.payload));
                    Reply::issued()
                }
            }
            "/certificate" => chain.take().expect("issued once"),
            _ => Reply::problem(400, "unexpected"),
        })
        .await;
    assert_eq!(submitted.len(), 2);
    assert!(submitted[0] == submitted[1]);
    assert!(matches!(result, Ok(AcmeOrderOutcome::Issued(_))));
}

#[tokio::test]
async fn last_order_and_certificate_polls_can_still_succeed() {
    let ca = LocalCa::new().await;
    let mut ready = 0;
    let mut processing = 0;
    let mut chain = None;
    let result = ca
        .order(|req| match req.path.as_str() {
            "/nonce" => Reply::json(204, &json!({})),
            "/new" => Reply::order("pending"),
            "/order" if chain.is_none() => {
                ready += 1;
                Reply::order(if ready == 30 { "ready" } else { "pending" })
            }
            "/finalize" => {
                chain = Some(issue_from_request(&req.payload));
                Reply::order("processing")
            }
            "/order" => {
                processing += 1;
                if processing == 40 {
                    Reply::issued()
                } else {
                    Reply::order("processing")
                }
            }
            "/certificate" => chain.take().expect("single download"),
            _ => Reply::problem(400, "unexpected"),
        })
        .await;
    assert_eq!((ready, processing), (30, 40));
    assert!(matches!(result, Ok(AcmeOrderOutcome::Issued(_))));
}

#[tokio::test]
async fn new_nonce_rejects_an_unsuccessful_response() {
    let ca = LocalCa::new().await;
    let mut requests = Vec::new();
    let result = ca
        .order(|req| {
            requests.push(req.path.clone());
            Reply::problem(503, "unavailable")
        })
        .await;
    assert_eq!(requests, ["/nonce"]);
    assert!(matches!(result, Err(e) if e.contains("503")));
}

#[tokio::test]
async fn cancellation_preempts_even_a_long_retry_after() {
    let stop = CancellationToken::new();
    let wait = order::wait_to_poll(Duration::from_secs(3600), &stop);
    tokio::pin!(wait);
    tokio::select! {
        biased;
        result = &mut wait => panic!("wait unexpectedly completed: {result:?}"),
        () = std::future::ready(()) => stop.cancel(),
    }
    let result = tokio::time::timeout(Duration::from_secs(10), wait)
        .await
        .expect("stop wait");
    assert!(matches!(result, Err(e) if e.contains("cancelled")));
}

tokio::task_local! {
    static POLL_WAIT: tokio::sync::mpsc::UnboundedSender<Duration>;
}

pub(super) fn observe_wait(delay: Duration) {
    if let Ok(result) = POLL_WAIT.try_with(|observer| observer.send(delay)) {
        result.expect("live authorization observer");
    }
}

#[tokio::test]
async fn stopping_authorization_releases_the_http_challenge() {
    let ca = LocalCa::new().await;
    let (sender, mut received) = tokio::sync::mpsc::unbounded_channel();
    let mut visits = 0;
    let request = ca.order(|req| match req.path.as_str() {
        "/nonce" => Reply::json(204, &json!({})),
        "/new" => Reply::pending_order(),
        "/authz" => {
            visits += 1;
            Reply::authorization("pending")
        }
        "/challenge" => Reply::json(200, &json!({"status":"processing"})),
        _ => panic!("no other request during the wait"),
    });
    let stop = async {
        let delay = received.recv().await.expect("wait was registered");
        assert_eq!(delay, Duration::from_millis(150));
        assert!(
            ca.registry
                .http01
                .get("mock-token", Some("mock.example.test"))
                .is_some()
        );
        ca.stop.cancel();
    };
    let (result, ()) = tokio::time::timeout(Duration::from_secs(20), async {
        tokio::join!(POLL_WAIT.scope(sender, Box::pin(request)), stop)
    })
    .await
    .expect("interrupted wait did not finish");
    assert!(matches!(result, Err(e) if e.contains("cancelled")));
    assert_eq!(visits, 1);
    assert!(
        ca.registry
            .http01
            .get("mock-token", Some("mock.example.test"))
            .is_none()
    );
}

#[tokio::test]
async fn authorization_valid_on_the_last_poll_is_finalized_exactly_once() {
    let ca = LocalCa::new().await;
    let mut lookups = 0;
    let mut triggers = 0;
    let mut submissions = 0;
    let mut certificate = None;
    let result = ca
        .order(|req| match req.path.as_str() {
            "/nonce" => Reply::json(204, &json!({})),
            "/new" => Reply::pending_order(),
            "/authz" => {
                lookups += 1;
                if lookups > 1 {
                    assert!(
                        ca.registry
                            .http01
                            .get("mock-token", Some("mock.example.test"))
                            .is_some()
                    );
                }
                Reply::authorization(if lookups == 61 { "valid" } else { "pending" })
            }
            "/challenge" => {
                triggers += 1;
                Reply::json(200, &json!({"status":"processing"}))
            }
            "/order" => {
                assert!(
                    ca.registry
                        .http01
                        .get("mock-token", Some("mock.example.test"))
                        .is_none()
                );
                Reply::order("ready")
            }
            "/finalize" => {
                submissions += 1;
                certificate = Some(issue_from_request(&req.payload));
                Reply::issued()
            }
            "/certificate" => certificate.take().expect("only one certificate"),
            _ => panic!("unexpected CA request"),
        })
        .await;
    assert_eq!((lookups, triggers, submissions), (61, 1, 1));
    assert!(matches!(result, Ok(AcmeOrderOutcome::Issued(_))));
}

#[tokio::test]
async fn exhausted_authorization_releases_resources_without_a_new_order() {
    let ca = LocalCa::new().await;
    let mut lookups = 0;
    let mut triggers = 0;
    let result = ca
        .order(|req| match req.path.as_str() {
            "/nonce" => Reply::json(204, &json!({})),
            "/new" => Reply::pending_order(),
            "/authz" => {
                lookups += 1;
                Reply::authorization("pending")
            }
            "/challenge" => {
                triggers += 1;
                Reply::json(200, &json!({"status":"processing"}))
            }
            _ => panic!("exhausted authorization must not proceed"),
        })
        .await;
    assert_eq!((lookups, triggers), (61, 1));
    assert!(matches!(result, Err(e) if e.contains("timed out")));
    assert!(
        ca.registry
            .http01
            .get("mock-token", Some("mock.example.test"))
            .is_none()
    );
}

#[tokio::test]
async fn bad_nonce_consumes_only_the_supplied_retries() {
    let ca = LocalCa::new().await;
    let mut seen = Vec::new();
    let result = ca
        .order(|req| match req.path.as_str() {
            "/nonce" => Reply::json(204, &json!({})),
            "/new" => {
                seen.push(req.nonce.clone());
                Reply::problem(400, "badNonce")
            }
            _ => panic!("unexpected endpoint during nonce retries"),
        })
        .await;
    assert_eq!(seen, ["mock0001", "mock0002", "mock0003"]);
    assert!(matches!(result, Err(e) if e.contains("400")));
}

#[tokio::test]
async fn registration_round_trip_preserves_the_account_key() {
    let ca = LocalCa::new().await;
    ca.register().await.expect("register synthetic account");
    let saved = std::fs::read(ca.dir.0.join("account.key")).expect("saved account key");
    ca.register().await.expect("reuse synthetic account");
    let current = std::fs::read(ca.dir.0.join("account.key")).expect("current account key");
    assert!(
        saved == current,
        "registration unexpectedly changed the key"
    );
    let metadata = std::fs::read_to_string(ca.dir.0.join("account.json")).expect("account record");
    let account = parse_persisted_acme_account_json(&metadata).expect("persisted account");
    assert!(account.account_url.ends_with("/account/1"));
}

#[tokio::test]
async fn a_nonmatching_issued_chain_never_replaces_the_live_bundle() {
    let ca = LocalCa::new().await;
    let old = crate::cert_manager::fixtures::identity("mock.example.test");
    persist_issued_cert(&ca.dir.0, &old.cert, &old.key, &old.meta).expect("previous identity");
    let mut downloads = 0;
    let result = ca
        .order(|req| match req.path.as_str() {
            "/nonce" => Reply::json(204, &json!({})),
            "/new" => Reply::order("ready"),
            "/finalize" => Reply::issued(),
            "/certificate" => {
                downloads += 1;
                let mut reply = Reply::json(200, &json!({}));
                reply.body.clone_from(&old.cert);
                reply
            }
            _ => panic!("unexpected CA request"),
        })
        .await;
    assert_eq!(downloads, 1);
    assert!(matches!(result, Err(e) if e.contains("does not match CSR key")));
    let (active, meta) = load_warm_cert(&ca.dir.0, "fixture", None)
        .expect("prior identity");
    assert_eq!(active.cert, old.certified.cert);
    assert_eq!(meta, old.meta);
}

#[tokio::test]
async fn processing_honors_each_retry_after_until_the_certificate_is_ready() {
    let ca = LocalCa::new().await;
    let mut issued = None;
    let mut submitted_at = None;
    let mut trials = 0_u64;
    let result = ca
        .order(|req| match req.path.as_str() {
            "/nonce" => Reply::json(200, &json!({})),
            "/new" => Reply::order("ready"),
            "/finalize" => {
                issued = Some(issue_from_request(&req.payload));
                submitted_at = Some(std::time::Instant::now());
                Reply::order("processing").delay(1)
            }
            "/order" => {
                assert_eq!(req.payload.len(), 0);
                trials += 1;
                let elapsed = submitted_at
                    .expect("previous processing response")
                    .elapsed();
                assert!(
                    elapsed >= Duration::from_secs(trials),
                    "poll {trials} arrived before Retry-After: {elapsed:?}"
                );
                if trials == 1 {
                    submitted_at = Some(std::time::Instant::now());
                    Reply::order("processing").delay(2)
                } else {
                    Reply::issued()
                }
            }
            "/certificate" => issued.take().expect("single certificate download"),
            _ => panic!("unexpected endpoint during issuance"),
        })
        .await;
    assert_eq!(trials, 2);
    assert!(matches!(result, Ok(AcmeOrderOutcome::Issued(_))));
    let (_, metadata) = load_warm_cert(&ca.dir.0, "fixture", None)
        .expect("load the issued certificate from the warm cache");
    assert_eq!(metadata.domains_fingerprint, "fixture");
}

async fn stop_during_processing(hint: Option<&str>, expected: Duration) {
    let ca = LocalCa::new().await;
    let (sender, mut received) = tokio::sync::mpsc::unbounded_channel();
    let mut visited = Vec::new();
    let request = ca.order(|req| {
        visited.push(req.path.clone());
        match req.path.as_str() {
            "/nonce" => Reply::json(200, &json!({})),
            "/new" => Reply::order("ready"),
            "/finalize" => {
                let mut response = Reply::order("processing");
                response.retry = hint.map(str::to_owned);
                response
            }
            _ => panic!("stop must preempt the next order poll"),
        }
    });
    let stop = async {
        let delay = received
            .recv()
            .await
            .expect("wait registered after finalize");
        assert_eq!(delay, expected);
        ca.stop.cancel();
    };
    // The observer is signalled by the actual order wait, not by a fixture
    // timer. A runtime that missed cancellation would wait for the CA hint.
    let (outcome, ()) = tokio::time::timeout(Duration::from_secs(20), async {
        tokio::join!(biased; POLL_WAIT.scope(sender, Box::pin(request)), stop)
    })
    .await
    .expect("stop did not release a pending order wait");
    assert!(matches!(outcome, Err(e) if e.contains("cancelled")));
    assert_eq!(visited, ["/nonce", "/new", "/finalize"]);
    assert!(load_warm_cert(&ca.dir.0, "fixture", None).is_none());
}

#[tokio::test]
async fn stop_preempts_a_week_long_processing_response_without_polling() {
    stop_during_processing(Some("604800"), Duration::from_hours(168)).await;
}

#[tokio::test]
async fn processing_keeps_the_existing_floor_without_a_usable_hint() {
    for hint in [
        None,
        Some("0"),
        Some("not-a-date"),
        Some("Sun, 06 Nov 1994 08:49:37 GMT"),
    ] {
        stop_during_processing(hint, Duration::from_millis(250)).await;
    }
}

#[tokio::test]
async fn processing_rejects_unrepresentable_hints_before_another_order_request() {
    for hint in ["18446744073709551615", "18446744073709551616"] {
        let ca = LocalCa::new().await;
        let mut polls = 0;
        let result = ca
            .order(|req| match req.path.as_str() {
                "/nonce" => Reply::json(200, &json!({})),
                "/new" => Reply::order("ready"),
                "/finalize" => {
                    let mut response = Reply::order("processing");
                    response.retry = Some(hint.to_owned());
                    response
                }
                _ => {
                    polls += 1;
                    Reply::order("invalid")
                }
            })
            .await;
        assert_eq!(polls, 0, "unrepresentable Retry-After {hint}");
        assert!(matches!(result, Err(e) if e.contains("Retry-After")));
        assert!(load_warm_cert(&ca.dir.0, "fixture", None).is_none());
    }
}

#[tokio::test]
async fn unreadable_account_key_is_not_replaced() {
    let ca = LocalCa::new().await;
    let path = ca.dir.0.join("account.key");
    for original in [&[0xff, 0xfe, 0xf1][..], b"invalid PEM material", b""] {
        std::fs::write(&path, original).expect("existing account fixture");
        let result = ca.register().await;
        assert!(
            result.is_err(),
            "an unreadable existing account must stop registration"
        );
        let after = std::fs::read(&path).expect("prior account file");
        assert!(after == original, "an existing account key changed");
        assert!(
            !ca.dir
                .0
                .join("account.json")
                .try_exists()
                .expect("check account record")
        );
    }
}

#[cfg(unix)]
#[tokio::test]
async fn a_dangling_account_link_is_not_a_missing_account() {
    let ca = LocalCa::new().await;
    let path = ca.dir.0.join("account.key");
    std::os::unix::fs::symlink("missing-key", &path).expect("dangling account fixture");
    assert!(ca.register().await.is_err());
    assert_eq!(
        std::fs::read_link(&path).expect("retained account link"),
        std::path::Path::new("missing-key")
    );
}

#[tokio::test]
async fn account_record_failure_warns_and_allows_issuance() {
    let ca = LocalCa::new().await;
    let blocked = ca.dir.0.join("account.json");
    std::fs::create_dir(&blocked).expect("block account metadata replacement");
    let warnings = ca.dir.0.join("warnings.log");
    let log = crate::cert_manager::fixtures::warning_log(&warnings);
    let mut chain = None;
    let mut visited = Vec::new();
    let result = ca
        .first_order(&log, |req| {
            visited.push(req.path.clone());
            match req.path.as_str() {
                "/nonce" => Reply::json(200, &json!({})),
                "/account" => Reply::json(201, &json!({"status":"valid"})),
                "/new" => Reply::order("ready"),
                "/finalize" => {
                    chain = Some(issue_from_request(&req.payload));
                    Reply::issued()
                }
                "/certificate" => chain.take().expect("download once"),
                _ => panic!("unexpected local endpoint"),
            }
        })
        .await;
    assert!(matches!(result, Ok(AcmeOrderOutcome::Issued(_))));
    assert_eq!(
        visited,
        [
            "/nonce",
            "/account",
            "/nonce",
            "/new",
            "/finalize",
            "/certificate"
        ]
    );
    assert!(blocked.is_dir());
    assert!(load_warm_cert(&ca.dir.0, "fixture", None).is_some());
    drop(log);
    let line = std::fs::read_to_string(warnings).expect("registration warning");
    assert!(
        line.trim()
            == "WARN [certificates] ACME account metadata could not be saved; continuing with the registered account",
        "expected only a fixed, non-sensitive account warning"
    );
}

#[test]
fn concurrent_registration_keeps_the_key_published_during_generation() {
    use crate::cert_manager::fixtures::TestDirectory;

    let dir = TestDirectory::new("concurrent-registration");
    let path = dir.0.join("account.key");
    let late = ManagedSigningKey::generate(CertKeyType::P256).expect("late candidate");
    let first = automatic_account_key(&path).expect("first registration");
    let selected = publish_account_key(&path, late).expect("concurrent registration");
    let disk = automatic_account_key(&path).expect("published account key");
    assert_eq!(first.jwk_thumbprint_b64url(), selected.jwk_thumbprint_b64url());
    assert_eq!(first.jwk_thumbprint_b64url(), disk.jwk_thumbprint_b64url());
}

#[tokio::test]
async fn a_successful_acme_order_survives_a_blocked_retirement() {
    use crate::cert_manager::fixtures::renewal_identity;
    use crate::cert_manager::generation::Store;
    use std::fs;

    let ca = LocalCa::new().await;
    let store = Store::fixture(&ca.dir.0, "fixture");
    let publish = || {
        let leaf = renewal_identity("mock.example.test");
        store
            .publish_peer(&leaf.cert, &leaf.key, &leaf.meta)
            .expect("prepare shared history");
    };
    publish();
    let root = ca
        .dir
        .0
        .join(weneed_config_adapter::ISSUED_CERTIFICATE_DIRECTORY);
    let key = fs::read_dir(&root)
        .expect("managed storage")
        .map(|e| e.expect("managed object").path())
        .find(|p| p.extension().is_some_and(|ext| ext == "key"))
        .expect("first generation key");
    publish();
    let saved = ca.dir.0.join("saved");
    fs::rename(&key, &saved).expect("retain key");
    fs::create_dir(&key).expect("block retirement with a directory");

    let mut orders = 0;
    let mut chain = None;
    let completed = ca
        .order(|req| match req.path.as_str() {
            "/nonce" => Reply::json(204, &json!({})),
            "/new" => {
                orders += 1;
                Reply::order("ready")
            }
            "/finalize" => {
                chain = Some(issue_from_request(&req.payload));
                Reply::issued()
            }
            "/certificate" => chain.take().expect("single delivery"),
            _ => panic!("unexpected local CA request"),
        })
        .await;
    assert_eq!(orders, 1);
    let selected = store
        .inspect(crate::cert_crypto::now_unix_secs())
        .expect("read committed selection")
        .expect("issued leaf");
    let AcmeOrderOutcome::Issued(receipt) = completed.expect("ordinary issuance succeeded") else {
        panic!("unexpected replacement conflict");
    };
    assert!(!receipt.adopted);
    assert_eq!(receipt.active.key.cert, selected.key.cert);
    assert_eq!(receipt.active.meta, selected.meta);
    assert!(key.is_dir());
    fs::remove_dir(&key).expect("remove blocker");
    fs::rename(&saved, &key).expect("restore key");
    let reloaded = store
        .reconcile(crate::cert_crypto::now_unix_secs(), &ca.stop)
        .expect("resume cleanup")
        .active
        .expect("issued leaf");
    assert_eq!(reloaded.key.cert, selected.key.cert);
    assert!(!key.try_exists().expect("retired key"));
}
