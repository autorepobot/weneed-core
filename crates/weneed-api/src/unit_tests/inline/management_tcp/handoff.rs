// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Exercise the same physical listeners across unpublished, failed and committed generations.
use super::*;

fn dual(addresses: [SocketAddr; 2], values: [Option<bool>; 2]) -> PreparedApiServer {
    prepare(
        json!([
            listener(addresses[0], &["weneedHttp"], values[0], None),
            listener(addresses[1], MIXED, values[1], None)
        ]),
        AUTH,
    )
}

fn start_pair() -> ([SocketAddr; 2], ApiServerOwner) {
    for attempt in 1..=8 {
        let hold = [0, 1].map(|_| {
            TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("reserve distinct listener")
        });
        let addresses = hold
            .each_ref()
            .map(|s| s.local_addr().expect("reserved address"));
        let plan = dual(addresses, [None, Some(false)]);
        drop(hold);
        match plan.start(CancellationToken::new()) {
            Ok(owner) => return (addresses, owner),
            Err(ApiStartError::BindFailed(io::ErrorKind::AddrInUse)) if attempt < 8 => {}
            Err(error) => panic!("dual listener start failed for {addresses:?}: {error:?}"),
        }
    }
    unreachable!("the last attempt must return or report its error")
}

async fn check_both(
    addresses: [SocketAddr; 2],
    left: &mut Accepted,
    right: &mut Accepted,
    flags: [bool; 2],
    expected: &Value,
) {
    let (first, second) = tokio::join!(
        http_version(addresses[0], left, None, flags[0]),
        http_version(addresses[1], right, None, flags[1])
    );
    assert_eq!(first, *expected);
    assert_eq!(second, *expected);
}

#[tokio::test]
async fn opposite_settings_are_isolated_across_staging_rollback_and_publication() {
    timeout(BOUND, async {
        let (addresses, original) = start_pair();
        let [mut left, mut right] = addresses.map(|addr| observe(&original, addr, false));
        let mut old_left = HttpSession::open(addresses[0], &mut left, None).await;
        let mut old_right = HttpSession::open(addresses[1], &mut right, None).await;
        let version = old_left.version(true, AUTH).await;
        assert_eq!(old_right.version(false, AUTH).await, version);
        let initial = original.authority_snapshot().expect("original authority");
        let pending =
            initial
                .ws_tickets
                .issue(initial.auth_gen, initial.listener_id, initial.read_only);
        let changed = [Some(false), Some(true)];
        let handle = original.handoff_handle();

        {
            let guard = enter_api_handoff(Some(&handle));
            let staged = dual(addresses, changed)
                .start(CancellationToken::new())
                .expect("stage new options");
            check_both(addresses, &mut left, &mut right, [true, false], &version).await;
            guard.discard();
            assert!(staged.shutdown());
        }
        // A failure after the old sockets have been considered for reuse
        // must not leak either option out of the unpublished candidate.
        {
            let blocker =
                TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("hold a conflicting port");
            let occupied = blocker.local_addr().expect("conflict address");
            let guard = enter_api_handoff(Some(&handle));
            let plan = prepare(
                json!([
                    listener(addresses[0], &["weneedHttp"], changed[0], None),
                    listener(addresses[1], MIXED, changed[1], None),
                    listener(occupied, MIXED, None, None)
                ]),
                AUTH,
            );
            assert!(matches!(
                plan.start(CancellationToken::new()),
                Err(ApiStartError::BindFailed(_))
            ));
            guard.discard();
        }
        check_both(addresses, &mut left, &mut right, [true, false], &version).await;

        // The server has accepted this socket, but no protocol bytes have arrived.
        let mut silent = HttpSession::open(addresses[1], &mut right, None).await;
        let guard = enter_api_handoff(Some(&handle));
        let next = dual(addresses, changed)
            .start(CancellationToken::new())
            .expect("reuse the pair");
        assert!(guard.commit().finish());
        assert!(original.shutdown());
        let published = next.authority_snapshot().expect("published authority");
        assert_eq!(published.listener_id, initial.listener_id);
        assert_eq!(published.auth_gen, initial.auth_gen);
        assert!(!initial.auth_revoke.is_cancelled());
        assert!(published.auth_revoke.same_authority(&initial.auth_revoke));
        assert!(published.ws_tickets.consume(
            &pending,
            initial.auth_gen,
            initial.listener_id,
            initial.read_only
        ));
        check_both(addresses, &mut left, &mut right, [false, true], &version).await;
        assert_eq!(old_left.version(true, AUTH).await, version);
        assert_eq!(old_right.version(false, AUTH).await, version);
        assert_eq!(silent.version(false, AUTH).await, version);
        drop((old_left, old_right, silent));
        assert!(next.shutdown());
    })
    .await
    .expect("bounded two-listener handoff");
}

#[tokio::test]
async fn a_socket_failure_belongs_to_one_binding_across_rollback_and_reuse() {
    timeout(BOUND, async {
        let (addresses, original) = start_pair();
        let first = original.authority_snapshot().expect("initial status");
        let mut left = observe(&original, addresses[0], true);
        let mut right = observe(&original, addresses[1], false);
        let body = http_version(addresses[0], &mut left, None, true).await;
        let initial = first.bridge.tcp_no_delay_diagnostics();
        let [failure] = initial.as_slice() else {
            panic!("one failed TCP listener expected: {initial:?}");
        };
        assert_eq!(failure.address, addresses[0]);
        assert_eq!(failure.failures, 1);
        assert!(!failure.recovered);

        let handle = original.handoff_handle();
        let settings = [Some(false), Some(true)];
        let guard = enter_api_handoff(Some(&handle));
        let rollback = dual(addresses, settings)
            .start(CancellationToken::new())
            .expect("stage change");
        assert_eq!(
            http_version(addresses[1], &mut right, None, false).await,
            body
        );
        guard.discard();
        assert!(rollback.shutdown());
        assert_eq!(first.bridge.tcp_no_delay_diagnostics(), initial);

        let transfer = enter_api_handoff(Some(&handle));
        let next = dual(addresses, settings)
            .start(CancellationToken::new())
            .expect("publish reused bindings");
        assert!(transfer.commit().finish());
        let published = next.authority_snapshot().expect("current status");
        assert_eq!(first.bridge.tcp_no_delay_diagnostics(), []);
        assert_eq!(published.bridge.tcp_no_delay_diagnostics(), initial);
        assert!(original.shutdown());
        assert_eq!(
            http_version(addresses[1], &mut right, None, true).await,
            body
        );
        assert_eq!(published.bridge.tcp_no_delay_diagnostics(), initial);
        assert_eq!(
            http_version(addresses[0], &mut left, None, false).await,
            body
        );
        assert_eq!(
            published.bridge.tcp_no_delay_diagnostics(),
            [crate::api_runtime::ApiTcpNoDelayDiagnostic {
                recovered: true,
                ..*failure
            }]
        );
        assert!(next.shutdown());
        assert_eq!(published.bridge.tcp_no_delay_diagnostics(), []);
    })
    .await
    .expect("bounded listener diagnostics handoff");
}

#[tokio::test]
async fn metrics_only_handoff_transfers_diagnostics_without_a_capability_publisher() {
    timeout(BOUND, async {
        let protocols = &["prometheus"];
        let (address, original) = start_one(protocols, Some(false), None);
        original.observe_tcp(
            address,
            Box::new(|_, _| Err(io::ErrorKind::Unsupported.into())),
        );
        let old = original
            .authority_snapshot()
            .expect("initial metrics owner");
        let (status, body) = super::super::http(address, "GET", "/metrics", true).await;
        assert_eq!(status, 200);
        let metrics = std::str::from_utf8(&body).expect("metrics text");
        assert!(metrics.lines().any(|line| line == "weneed_up 1"));
        assert!(!metrics.contains("tcp_no_delay") && !metrics.contains("tcpNoDelay"));
        let initial = old.bridge.tcp_no_delay_diagnostics();
        assert_eq!(initial.len(), 1);

        let guard = enter_api_handoff(Some(&original.handoff_handle()));
        let next = prepare(listener(address, protocols, None, None), AUTH)
            .start(CancellationToken::new())
            .expect("reuse metrics listener");
        assert!(guard.commit().finish());
        let current = next.authority_snapshot().expect("current metrics owner");
        assert_eq!(
            old.bridge.tcp_no_delay_diagnostics(),
            [],
            "retired metrics owner must not observe the next generation"
        );
        assert_eq!(current.bridge.tcp_no_delay_diagnostics(), initial);
        let (again, reply) = super::super::http(address, "GET", "/metrics", true).await;
        assert_eq!(again, 200);
        let current_metrics = std::str::from_utf8(&reply).expect("metrics after reload");
        assert!(current_metrics.lines().any(|line| line == "weneed_up 1"));
        assert_eq!(
            current.bridge.tcp_no_delay_diagnostics(),
            [crate::api_runtime::ApiTcpNoDelayDiagnostic {
                failures: 2,
                last_failed_request: true,
                ..initial[0]
            }]
        );
        assert!(original.shutdown());
        assert!(next.shutdown());
        assert_eq!(current.bridge.tcp_no_delay_diagnostics(), []);
    })
    .await
    .expect("bounded metrics handoff");
}

#[tokio::test]
async fn tls_grpc_keeps_its_socket_until_an_independent_auth_change() {
    let cert = Certificate::new();
    timeout(BOUND, async {
        let (address, original) = start_one(MIXED, Some(false), Some(&cert));
        let mut observed = observe(&original, address, false);
        let (io, existing) = connect(address, &mut observed, Some(&cert), b"h2").await;
        let (sender, conn) = h2::client::handshake(io).await.expect("H2 handshake");
        let task = tokio::spawn(conn);
        let query = || request(sender.clone(), "https", address, RPC, true, Some(&[0; 5]));
        let first = query().await;
        assert_eq!(first.code.as_deref(), Some("0"));
        existing.verify(false);
        let before = original.authority_snapshot().expect("old authority");
        let transfer = enter_api_handoff(Some(&original.handoff_handle()));
        let next = prepare(listener(address, MIXED, None, Some(&cert)), AUTH)
            .start(CancellationToken::new())
            .expect("restore default");
        assert!(transfer.commit().finish());
        assert!(original.shutdown());
        let current = next.authority_snapshot().expect("new settings");
        assert_eq!(current.auth_gen, before.auth_gen);
        let version = http_version(address, &mut observed, Some(&cert), true).await;
        assert_eq!(first.payload, expect_wire(&version));
        let continued = query().await;
        assert_eq!(continued.code.as_deref(), Some("0"));
        assert_eq!(continued.payload, first.payload);
        existing.verify(false);
        drop((existing, sender));
        task.await.expect("H2 join").expect("H2 shutdown");

        let rotated = "rotated-local-fixture";
        let swap = enter_api_handoff(Some(&next.handoff_handle()));
        let final_owner = prepare(listener(address, MIXED, Some(false), Some(&cert)), rotated)
            .start(CancellationToken::new())
            .expect("change credential and setting");
        assert!(swap.commit().finish());
        let last = final_owner.authority_snapshot().expect("rotated authority");
        assert_eq!(last.auth_gen, current.auth_gen + 1);
        assert!(current.auth_revoke.is_cancelled());
        assert!(next.shutdown());
        let mut fresh = HttpSession::open(address, &mut observed, Some(&cert)).await;
        assert_eq!(fresh.version(false, rotated).await, version);
        drop(fresh);
        assert!(final_owner.shutdown());
    })
    .await
    .expect("bounded TLS handoff");
}
