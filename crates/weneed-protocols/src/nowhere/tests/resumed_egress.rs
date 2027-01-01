// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! A temporary admission fence may reject a flow after its first byte
//! consumed the only TLS standby. Withdrawal must leave the seed replaceable.

use super::*;
use crate::vless_raw_state::{VlessRawFailureKind, VlessRawPhase};

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_consumed_standby_is_replenished_after_an_aborted_handoff() {
    let cert = generate_test_cert(false);
    let clock = Arc::new(NtpClock::new(false));
    let socket = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind local portal");
    let port = socket.local_addr().expect("portal address").port();
    let portal_doc = json!({
        "general":{"schema":{"major":1,"minor":0}},
        "inbound":[{"tag":"portal","protocol":"nowhere",
            "listen":{"address":"127.0.0.1","port":port,"networks":["tcp"]},
            "settings":{"carriers":["tls"],"key":TEST_SHARED_KEY,"morph":{"enabled":false}},
            "security":{"type":"tls","settings":{"certificates":[{"cert":cert.cert_pem,"key":cert.key_pem}]}}
        }],
        "outbound":[{"tag":"up","protocol":"nowhereEgress",
            "settings":{"inbound":"portal","maxPendingTls":1,"tlsStandbyTtlSecs":120}}],
        "route":{"final":"up"}
    });
    let client_doc = json!({
        "general":{"schema":{"major":1,"minor":0}},
        "inbound":[{"tag":"client","protocol":"nowhereEgress",
            "settings":{"outbound":"up","tlsPoolMax":1,"tlsStandbyTtlSecs":120,"reconnectIntervalSecs":1}}],
        "outbound":[{"tag":"up","protocol":"nowhere","server":{"address":"127.0.0.1","port":port},
            "settings":{"carrier":"tls","key":TEST_SHARED_KEY,"morph":{"enabled":false}},
            "security":{"type":"tls","settings":{"trust":{"pinnedCertSha256Only":[cert.sha256_hex]}}}},
            {"tag":"exit","protocol":"direct"}],
        "route":{"final":"exit"}
    });
    let bound = Duration::from_secs(30);
    let portal = build_node(&portal_doc, bound, &clock, true);
    let stop = CancellationToken::new();
    let listener =
        spawn_tcp_portal_listener(socket, 0, Arc::clone(&portal.services), bound, stop.clone());
    let client = build_node(&client_doc, bound, &clock, false);
    let pool = portal
        .services
        .nowhere_egress_registry
        .pool_for_inbound_tag("portal")
        .expect("portal pool");
    assert!(
        wait_until(bound, || pool.fifo_len() == 1).await,
        "missing original seed"
    );
    let fence = client
        .reverse_pools
        .fence_claims(true)
        .expect("idle client");
    let target = Destination::new(
        Network::Tcp,
        Host::Domain(DomainName::new("handoff.example").expect("domain")),
        8443,
    );
    let cancel = CancellationToken::new();
    let connect = || {
        portal.egress_outbounds[0].connect(
            &target,
            Instant::now() + bound,
            &cancel,
            Arc::new(RawSessionFacts::new()),
            None,
        )
    };
    let Err(rejected) = connect().await else {
        panic!("a paused supervisor accepted a new request")
    };
    assert!(
        matches!(
            rejected.phase,
            VlessRawPhase::RequestHeader | VlessRawPhase::ResponseHeader
        ),
        "{rejected:?}"
    );
    assert!(
        matches!(
            rejected.kind,
            VlessRawFailureKind::Io(
                io::ErrorKind::UnexpectedEof
                    | io::ErrorKind::ConnectionAborted
                    | io::ErrorKind::ConnectionReset
                    | io::ErrorKind::BrokenPipe
                    | io::ErrorKind::NotConnected
            ) | VlessRawFailureKind::TlsMissingCloseNotify
        ),
        "{rejected:?}"
    );
    drop(fence);
    let replaced = wait_until(bound, || pool.fifo_len() == 1).await;
    if replaced {
        let ready = connect().await.expect("claim after rollback");
        let (mut reader, mut writer) = split_external_ready(ready);
        write_all_boxed(&mut writer, b"active")
            .await
            .expect("write");
        writer.0.finish_upload_boxed().await.expect("half close");
        let bytes = read_to_end_boxed(&mut reader).await.expect("reply");
        assert_eq!(bytes, b"handoff.example:8443\nactive|after-fin");
    }
    assert!(client.reverse_pools.retire(0, bound).clean());
    stop.cancel();
    listener.await.expect("join listener");
    assert!(portal.reverse_pools.retire(0, bound).clean());
    assert!(
        replaced,
        "retired TLS standby still occupies the only idle slot"
    );
}
