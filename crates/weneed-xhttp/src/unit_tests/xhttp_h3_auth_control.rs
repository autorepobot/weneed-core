// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::super::ClientAbort;
use super::*;
use std::future::{pending, ready};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tokio::sync::watch;
use tokio::time::{Instant, advance, timeout};
use weneed_tls_certs::tls_client_auth::ClientCertificateAdmission;

struct Fixture {
    auth: ConnectionWatch,
    generation: Arc<AtomicU64>,
    sender: watch::Sender<u64>,
    host: CancellationToken,
}

impl Fixture {
    fn draining() -> Self {
        let generation = Arc::new(AtomicU64::new(1));
        let sender = watch::Sender::new(1);
        let admission = ClientCertificateAdmission::from_watch_for_test(
            1,
            Arc::clone(&generation),
            sender.clone(),
            false,
            None,
            None,
            None,
        );
        let mut auth = ConnectionWatch::new(Some(&admission));
        auth.begin_drain(Some(&admission));
        Self {
            auth,
            generation,
            sender,
            host: CancellationToken::new(),
        }
    }
}

#[tokio::test(start_paused = true)]
async fn a_pending_control_write_yields_to_revocation_and_host_stop() {
    for force in [false, true] {
        let Fixture {
            mut auth,
            host,
            generation,
            sender,
        } = Fixture::draining();
        let waiting = wait(&host, &mut auth, pending());
        tokio::pin!(waiting);
        tokio::select! {
            biased;
            result = &mut waiting => panic!("control write already ended: {result:?}"),
            () = ready(()) => {}
        }
        generation.store(2, Ordering::Release);
        sender.send_replace(2);
        if force {
            host.cancel();
        }
        let outcome = timeout(Duration::from_secs(1), waiting)
            .await
            .expect("control interrupted");
        if force {
            assert!(matches!(outcome, Outcome::OwnerStopped), "{outcome:?}");
        } else {
            assert!(
                matches!(outcome, Outcome::Auth(Update::Revoked)),
                "{outcome:?}"
            );
        }
    }
}

#[tokio::test(start_paused = true)]
async fn control_and_join_share_the_deadline_from_the_original_decision() {
    let mut fixture = Fixture::draining();
    let start = Instant::now();
    advance(Duration::from_secs(12)).await;
    let first = wait(&fixture.host, &mut fixture.auth, ready(Ok(()))).await;
    assert!(matches!(first, Outcome::Written(Ok(()))));
    advance(Duration::from_secs(17)).await;
    let end = timeout(
        Duration::from_secs(2),
        wait(&fixture.host, &mut fixture.auth, pending()),
    )
    .await
    .expect("the original time limit was not renewed");
    assert!(matches!(end, Outcome::Auth(Update::Deadline)), "{end:?}");
    assert_eq!(Instant::now() - start, Duration::from_secs(30));
}

#[tokio::test(start_paused = true)]
async fn completed_control_error_precedes_a_new_trust_notification() {
    let mut fixture = Fixture::draining();
    fixture.generation.store(2, Ordering::Release);
    fixture.sender.send_replace(2);
    let failed = ready(Err(H3Error::Timeout("control")));
    let result = wait(&fixture.host, &mut fixture.auth, failed).await;
    assert!(
        matches!(result, Outcome::Written(Err(H3Error::Timeout("control")))),
        "{result:?}"
    );
    assert_eq!(fixture.auth.next().await, Update::Revoked);
}

#[tokio::test]
async fn only_a_locally_cancelled_join_is_expected_after_client_retirement() {
    let task = tokio::spawn(pending::<()>());
    task.abort();
    let cancelled = task.await.expect_err("incomplete request aborted");
    assert!(cancelled.is_cancelled());
    let fault = tokio::spawn(async { panic!("intentional request fault") })
        .await
        .expect_err("panic preserved by the task owner");
    assert!(fault.is_panic());
    let mut unrelated = ConnectionWork::default();
    unrelated.record_join_error(&cancelled);
    assert!(unrelated.join_failed && unrelated.fatal.is_some());
    for reason in [ClientAbort::Revoked, ClientAbort::DrainDeadline] {
        let mut work = ConnectionWork {
            client_abort: Some(reason),
            ..ConnectionWork::default()
        };
        work.record_join_error(&cancelled);
        assert!(!work.join_failed && work.fatal.is_none());
        work.record_join_error(&fault);
        assert!(work.join_failed && work.fatal.is_some());
        let first = work.fatal.clone();
        work.record_join_error(&cancelled);
        assert_eq!(work.fatal, first);
        let mut prior = ConnectionWork {
            client_abort: Some(reason),
            fatal: Some("earlier control failure".to_owned()),
            ..ConnectionWork::default()
        };
        prior.record_join_error(&fault);
        assert!(prior.join_failed);
        assert_eq!(prior.fatal.as_deref(), Some("earlier control failure"));
    }
}
