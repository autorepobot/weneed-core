// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;

#[tokio::test]
async fn publication_is_exclusive_until_the_first_reservation() {
    let (fixture, authority) = scoped_fixture();
    let client = &fixture.client;
    let first = client
        .create_session(
            Instant::now() + Duration::from_secs(60),
            &CancellationToken::new(),
            &Arc::new(RawSessionFacts::new()),
            None,
        )
        .await
        .expect("published transport");
    let published = any_session(client);
    let mut other = open(client).await;
    let id = other.writer.session_id().map(str::to_owned);
    drop(first);
    assert_eq!(
        id.as_deref(),
        Some("anytls-2-1"),
        "another caller stole the initial dial"
    );
    tokio::time::timeout(Duration::from_secs(30), published.join())
        .await
        .expect("owner released");
    assert_eq!(authority.snapshot().active_leases, 1);
    assert_eq!(
        other
            .writer
            .write(b"still live")
            .await
            .expect("unrelated connection"),
        10
    );
    drop(other);
    client.shutdown().await;
    assert_eq!(authority.snapshot().active_leases, 0);
}

#[tokio::test]
async fn cleanup_and_drain_leave_a_pending_first_borrow_to_its_owner() {
    for pooled in [false, true] {
        let mut fx = fixture(None, Duration::from_hours(1), Duration::ZERO, 0);
        Arc::get_mut(&mut fx.client.inner)
            .expect("unique client")
            .pool_enabled = pooled;
        let initial = fx
            .client
            .create_session(
                Instant::now() + Duration::from_secs(60),
                &CancellationToken::new(),
                &Arc::new(RawSessionFacts::new()),
                None,
            )
            .await
            .expect("published transport");
        let transport = any_session(&fx.client);
        let drain = IdleDrain::new(std::iter::once(&fx.client));
        fx.client.inner.cleanup_idle();
        drain.begin();
        assert!(!transport.is_closed(), "a sweep claimed the initial dial");
        assert!(drain.pending());
        drop(initial);
        assert!(transport.is_closed());
        tokio::time::timeout(Duration::from_secs(30), transport.join())
            .await
            .expect("join");
        assert!(!drain.pending());
        fx.client.shutdown().await;
    }
}

#[tokio::test]
async fn cancellation_after_authentication_retires_a_never_borrowed_session() {
    let (fx, authority) = scoped_fixture();
    let client = fx.client.clone();
    let entered = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    *client.inner.publish_probe.lock().expect("publication hook") =
        Some((Arc::clone(&entered), Arc::clone(&release)));
    let cancel = CancellationToken::new();
    let opener = client.clone();
    let signal = cancel.clone();
    let opening = tokio::spawn(async move {
        opener
            .open(
                TargetAddress::domain("first.example", 443).expect("valid address"),
                Instant::now() + Duration::from_secs(60),
                &signal,
                Arc::new(RawSessionFacts::new()),
                None,
            )
            .await
    });
    tokio::time::timeout(Duration::from_secs(30), entered.notified())
        .await
        .expect("authenticated");
    cancel.cancel();
    release.notify_one();
    let result = tokio::time::timeout(Duration::from_secs(30), opening)
        .await
        .expect("open returned")
        .expect("join");
    assert!(matches!(
        result,
        Err(VlessRawFailure {
            kind: Kind::Cancelled,
            ..
        })
    ));
    let drain = IdleDrain::new(std::iter::once(&client));
    drain.begin();
    let pending = client
        .inner
        .sessions
        .lock()
        .expect("active connections")
        .values()
        .cloned()
        .collect::<Vec<_>>();
    for session in pending {
        assert!(
            session.is_closed(),
            "shutdown now waits on a session without a borrower"
        );
        tokio::time::timeout(Duration::from_secs(30), session.join())
            .await
            .expect("retirement");
    }
    assert!(!drain.pending());
    client.shutdown().await;
    assert_eq!(authority.snapshot().active_leases, 0);
    assert!(client.observer().snapshot(0).expect("joined pool").clean());
}

#[tokio::test]
async fn abandoned_dial_covers_expired_scope_deadline_and_invalid_target() {
    enum Abort {
        Scope,
        Deadline,
        Target,
    }
    for abort in [Abort::Scope, Abort::Deadline, Abort::Target] {
        let (fx, authority) = scoped_fixture();
        let scope = authority.resolver_scope();
        let facts = Arc::new(RawSessionFacts::new());
        let cancel = CancellationToken::new();
        let bound = Instant::now() + Duration::from_secs(60);
        let offer = fx
            .client
            .create_session(bound, &cancel, &facts, Some(scope))
            .await
            .expect("published");
        let session = any_session(&fx.client);
        assert!(!session.snapshot().accepting_new);
        let mut target = TargetAddress::domain("dial.example", 443).expect("valid address");
        let mut deadline = bound;
        match abort {
            Abort::Scope => authority
                .apply_snapshot(network_snapshot(2, 1, 2))
                .map(|_| ())
                .expect("rotate view"),
            Abort::Deadline => deadline = Instant::now(),
            Abort::Target => {
                target = TargetAddress::Domain {
                    name: String::new(),
                    port: 443,
                }
            }
        }
        let result = offer
            .session()
            .open_with_payload(
                target,
                Vec::new(),
                deadline,
                &cancel,
                facts,
                Some(scope),
                offer.origin(),
            )
            .await;
        match abort {
            Abort::Scope => assert!(matches!(result, Err(SessionOpenError::ScopeMismatch))),
            Abort::Deadline => assert!(matches!(
                result,
                Err(SessionOpenError::Failure(VlessRawFailure {
                    kind: Kind::Deadline,
                    ..
                }))
            )),
            Abort::Target => assert!(matches!(
                result,
                Err(SessionOpenError::Failure(VlessRawFailure {
                    phase: Phase::RequestHeader,
                    ..
                }))
            )),
        }
        drop(offer);
        assert!(session.is_closed());
        tokio::time::timeout(Duration::from_secs(30), session.join())
            .await
            .expect("unclaimed dial retired");
        assert!(
            fx.client
                .observer()
                .snapshot(0)
                .expect("no active leases")
                .clean()
        );
        assert_eq!(authority.snapshot().active_leases, 0);
    }
}

#[tokio::test]
async fn drain_while_publishing_hands_off_to_the_borrower_until_release() {
    let (fx, authority) = scoped_fixture();
    let facts = Arc::new(RawSessionFacts::new());
    let cancel = CancellationToken::new();
    let bound = Instant::now() + Duration::from_secs(60);
    let offer = fx
        .client
        .create_session(bound, &cancel, &facts, None)
        .await
        .expect("published");
    let session = any_session(&fx.client);
    let drain = IdleDrain::new(std::iter::once(&fx.client));
    drain.begin();
    let Ok(mut opened) = offer
        .session()
        .open_with_payload(
            TargetAddress::domain("dial.example", 443).expect("valid address"),
            Vec::new(),
            bound,
            &cancel,
            facts,
            None,
            offer.origin(),
        )
        .await
    else {
        panic!("owner lost its first reservation")
    };
    drop(offer);
    assert_eq!(
        opened
            .writer
            .write(b"borrowed")
            .await
            .expect("active during drain"),
        8
    );
    assert!(drain.pending());
    opened
        .writer
        .close_session()
        .await
        .expect("return during drain");
    tokio::time::timeout(Duration::from_secs(30), session.join())
        .await
        .expect("joined");
    assert!(!drain.pending());
    assert_eq!(authority.snapshot().active_leases, 0);
}
