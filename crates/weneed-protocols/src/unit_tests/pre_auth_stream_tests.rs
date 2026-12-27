// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use weneed_config_adapter::{ApiUserCreateRequest, NativeConnectionPolicyPlan};

use super::super::protocol::{
    CMD_PACKET, TUIC_VERSION, TuicAddress, derive_ekm_token, encode_authenticate,
};

fn test_user_request() -> ApiUserCreateRequest {
    ApiUserCreateRequest {
        password: Some("pw-alpha".to_owned().into()),
        uuid: Some("11111111-1111-4111-8111-111111111111".to_owned().into()),
        name: Some("alice".to_owned()),
        enabled: true,
        ..Default::default()
    }
}

fn test_uuid_bytes() -> [u8; 16] {
    [
        0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x41, 0x11, 0x81, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
        0x11,
    ]
}

struct LoopbackPair {
    uni_limit: usize,
    client_conn: quinn::Connection,
    server_conn: quinn::Connection,
    server_ep: quinn::Endpoint,
    client_ep: quinn::Endpoint,
    runtime: TuicInboundRuntime,
}

async fn setup_loopback_pair() -> LoopbackPair {
    setup_loopback_with_limit(32).await
}

async fn setup_loopback_with_limit(uni_limit: u32) -> LoopbackPair {
    use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
    use rustls::pki_types::PrivatePkcs8KeyDer;

    let generated = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])
        .expect("generate self-signed localhost cert");
    let cert_der = generated.cert.der().clone();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut srv_tls = rustls::ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("server tls 1.3")
        .with_no_client_auth()
        .with_single_cert(
            vec![cert_der.clone()],
            PrivatePkcs8KeyDer::from(generated.signing_key.serialize_der()).into(),
        )
        .expect("server cert");
    srv_tls.alpn_protocols = vec![b"h3".to_vec()];
    let mut srv_cfg = quinn::ServerConfig::with_crypto(Arc::new(
        QuicServerConfig::try_from(srv_tls).expect("quinn server crypto"),
    ));
    let mut srv_transport = quinn::TransportConfig::default();
    srv_transport.max_concurrent_uni_streams(uni_limit.into());
    srv_cfg.transport_config(Arc::new(srv_transport));

    let server_ep = quinn::Endpoint::server(srv_cfg, SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .expect("bind loopback server endpoint");
    let srv_addr = server_ep.local_addr().expect("server local addr");

    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert_der).expect("add root cert");
    let mut tls_cli = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("client tls 1.3")
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls_cli.alpn_protocols = vec![b"h3".to_vec()];
    let mut cli_cfg = quinn::ClientConfig::new(Arc::new(
        QuicClientConfig::try_from(tls_cli).expect("quinn client crypto"),
    ));
    let mut cli_transport = quinn::TransportConfig::default();
    cli_transport.max_concurrent_uni_streams(16_u32.into());
    cli_cfg.transport_config(Arc::new(cli_transport));

    let mut client_ep = quinn::Endpoint::client(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .expect("bind loopback client endpoint");
    client_ep.set_default_client_config(cli_cfg);

    let server_handshake = async {
        let incoming = server_ep
            .accept()
            .await
            .expect("server incoming connection");
        incoming.await
    };
    let client_connecting = client_ep
        .connect(srv_addr, "localhost")
        .expect("start client connect");
    let (client_res, server_res) = tokio::join!(client_connecting, server_handshake);
    let client_conn = client_res.expect("client handshake succeeded");
    let server_conn = server_res.expect("server handshake succeeded");

    let runtime = TuicInboundRuntime::empty();
    runtime
        .add_user(&test_user_request(), &NativeConnectionPolicyPlan::default())
        .expect("add tuic test user");

    LoopbackPair {
        uni_limit: usize::try_from(uni_limit).expect("test stream count fits"),
        client_conn,
        server_conn,
        server_ep,
        client_ep,
        runtime,
    }
}

fn valid_auth_frame(client_conn: &quinn::Connection) -> [u8; 50] {
    let uuid = test_uuid_bytes();
    let token = derive_ekm_token(client_conn, &uuid, b"pw-alpha").expect("derive ekm token");
    encode_authenticate(&uuid, &token)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn valid_concurrent_authenticate_not_blocked_by_slow_packet_unistream() {
    let pair = setup_loopback_pair().await;
    let stop = CancellationToken::new();
    let server_conn_ref = pair.server_conn.clone();
    let stop_clone = stop.clone();
    let runtime_ref = pair.runtime.clone();
    let wait_task = tokio::spawn(async move {
        wait_for_authentication(
            &server_conn_ref,
            None,
            &runtime_ref,
            Duration::from_secs(10),
            pair.uni_limit,
            &stop_clone,
        )
        .await
    });

    // Client uni stream 0: Packet header declares 100-byte body, only 5 bytes sent so far.
    let mut slow_packet_uni = pair
        .client_conn
        .open_uni()
        .await
        .expect("open slow packet uni stream");
    let mut packet_prefix = Vec::new();
    packet_prefix.push(TUIC_VERSION);
    packet_prefix.push(CMD_PACKET);
    packet_prefix.extend_from_slice(&7_u16.to_be_bytes());
    packet_prefix.extend_from_slice(&9_u16.to_be_bytes());
    packet_prefix.push(1_u8);
    packet_prefix.push(0_u8);
    packet_prefix.extend_from_slice(&100_u16.to_be_bytes());
    TuicAddress::Socket("192.0.2.1:443".parse().expect("valid target socket"))
        .encode(&mut packet_prefix)
        .expect("encode packet target addr");
    packet_prefix.extend_from_slice(&[0xAB_u8; 5]);
    slow_packet_uni
        .write_all(&packet_prefix)
        .await
        .expect("write partial packet header and payload");

    // Client uni stream 4: complete valid Authenticate command.
    let mut auth_uni = pair
        .client_conn
        .open_uni()
        .await
        .expect("open authenticate uni stream");
    auth_uni
        .write_all(&valid_auth_frame(&pair.client_conn))
        .await
        .expect("write authenticate command");
    auth_uni.finish().expect("finish authenticate uni stream");

    let authed = tokio::time::timeout(Duration::from_secs(20), wait_task)
            .await
            .expect("wait_for_authentication joined within the test guard")
            .expect("wait_for_authentication task did not panic")
            .expect("pre_auth_authenticate_starved_by_slow_packet_unistream: valid concurrent Authenticate rejected");

    assert_eq!(
        authed.user.uuid,
        test_uuid_bytes(),
        "authenticated uuid matches"
    );

    assert_eq!(
        authed.staged.len(),
        1,
        "accepted partial packet must survive authentication"
    );
    drop(slow_packet_uni);
    pair.client_conn.close(0_u32.into(), b"done");
    stop.cancel();
    drop(pair.server_ep);
    drop(pair.client_ep);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn authentication_on_last_admitted_stream_completes() {
    let pair = setup_loopback_pair().await;
    let stop = CancellationToken::new();
    let mut pending = Vec::new();
    for _ in 1..MAX_PRE_AUTH_UNI_STREAMS {
        let mut stream = pair
            .client_conn
            .open_uni()
            .await
            .expect("open packet stream");
        stream
            .write_all(&[TUIC_VERSION, CMD_PACKET])
            .await
            .expect("write command");
        pending.push(stream);
    }
    let mut auth = pair
        .client_conn
        .open_uni()
        .await
        .expect("open final stream");
    auth.write_all(&valid_auth_frame(&pair.client_conn))
        .await
        .expect("write auth");
    auth.finish().expect("finish auth");
    let user = wait_for_authentication(
        &pair.server_conn,
        None,
        &pair.runtime,
        Duration::from_secs(10),
        pair.uni_limit,
        &stop,
    )
    .await
    .expect("last admitted stream must be processed");
    assert_eq!(user.user.uuid, test_uuid_bytes());
    assert_eq!(
        user.staged.len(),
        MAX_PRE_AUTH_UNI_STREAMS - 1,
        "last-slot authentication must retain all earlier packet streams"
    );
    drop(pending);
    pair.client_conn.close(0_u32.into(), b"done");
}

#[tokio::test]
async fn sole_valid_authenticate_without_prior_streams_succeeds_control() {
    let pair = setup_loopback_pair().await;
    let stop = CancellationToken::new();
    let server_conn_ref = pair.server_conn.clone();
    let runtime_ref = pair.runtime.clone();
    let wait_task = tokio::spawn(async move {
        wait_for_authentication(
            &server_conn_ref,
            None,
            &runtime_ref,
            Duration::from_secs(5),
            pair.uni_limit,
            &stop,
        )
        .await
    });

    let mut auth_uni = pair
        .client_conn
        .open_uni()
        .await
        .expect("open sole authenticate uni stream");
    auth_uni
        .write_all(&valid_auth_frame(&pair.client_conn))
        .await
        .expect("write sole authenticate command");
    auth_uni.finish().expect("finish sole authenticate stream");

    let authed = tokio::time::timeout(Duration::from_secs(20), wait_task)
        .await
        .expect("sole auth completed within bound")
        .expect("sole auth task joined")
        .expect("sole valid Authenticate must authenticate");
    assert_eq!(
        authed.user.uuid,
        test_uuid_bytes(),
        "sole auth uuid matches"
    );
    assert!(authed.staged.is_empty(), "no non-auth work was staged");

    pair.client_conn.close(0_u32.into(), b"done");
    drop(pair.server_ep);
    drop(pair.client_ep);
}

#[cfg(feature = "udp-relay")]
#[path = "pre_auth_handoff_tests.rs"]
mod handoff;

#[tokio::test]
async fn packet_declarations_do_not_reserve_full_receive_buffers() {
    use super::super::protocol::{ADDR_NONE, read_packet_uni_after_cmd};
    use std::pin::Pin;
    use std::task::{Context, Poll};
    use tokio::io::{AsyncRead, ReadBuf};

    struct HeaderOnly {
        fixed: &'static [u8],
        requested: usize,
    }
    impl AsyncRead for HeaderOnly {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            if self.fixed.is_empty() {
                self.requested = buf.remaining();
            } else {
                let n = self.fixed.len().min(buf.remaining());
                let (head, tail) = self.fixed.split_at(n);
                buf.put_slice(head);
                self.fixed = tail;
            }
            Poll::Ready(Ok(()))
        }
    }

    let mut total = 0;
    for _ in 0..MAX_PRE_AUTH_UNI_STREAMS {
        let mut input = HeaderOnly {
            fixed: &[0, 1, 0, 1, 1, 0, 0xff, 0xff, ADDR_NONE],
            requested: 0,
        };
        let err = read_packet_uni_after_cmd(&mut input)
            .await
            .expect_err("missing body");
        assert_eq!(err.kind(), std::io::ErrorKind::UnexpectedEof);
        assert_ne!(input.requested, 0, "reader reached payload");
        total += input.requested;
    }
    assert!(
        total <= MAX_PRE_AUTH_TOTAL_BYTES,
        "first body reads across 32 declarations requested {total} bytes"
    );
}
