// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Live loopback protocol tests for unified QUIC window defaults,
//! server-side `init -> max` auto-tuning, XHTTP/H3 inbound/outbound transport wiring,
//! and Chrome QUIC Parrot fixed `6 MiB / 15 MiB` lock.

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, ExtendedKeyUsagePurpose, IsCa, KeyPair,
    PKCS_ECDSA_P256_SHA256,
};
use rustls::client::{ClientHelloProfile, Resumption};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::RootCertStore;
use tokio::net::UdpSocket;
use weneed_config_adapter::{
    BrowserFingerprint, GeneralQuicLimits, NativeQuicCongestion, NativeQuicGeneralPlan,
    NativeQuicWindowPlan, parse_native_config_json,
};

use crate::plain_vless_server::PlainVlessServerPolicy;
use weneed_quic_transport::{QuicTransportSpec, QuicWindowDefaults, build_transport_config};
use weneed_xhttp::xhttp_h3_config::native_h3_transport_config;
use crate::xhttp_h3_server::inbound::Options as H3InboundOptions;
use crate::{SocksHandshakePolicy, SocksListenerPolicy, SocksSessionPolicy};

struct TestPki {
    roots: RootCertStore,
    cert_chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
    cert_pem: String,
    key_pem: String,
}

fn der_to_pem(label: &str, der: &[u8]) -> String {
    use base64ct::{Base64, Encoding as _};
    use std::fmt::Write as _;

    let b64 = Base64::encode_string(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).expect("base64 ascii"));
        out.push('\n');
    }
    let _ = writeln!(out, "-----END {label}-----");
    out
}

fn make_ecdsa_pki() -> TestPki {
    let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).expect("CA key");
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).expect("CA params");
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let issuer = CertifiedIssuer::self_signed(ca_params, ca_key).expect("CA issuer");

    let srv_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).expect("srv key");
    let mut srv_params = CertificateParams::new(vec!["localhost".to_owned()]).expect("srv params");
    srv_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let leaf = srv_params.signed_by(&srv_key, &issuer).expect("sign leaf");

    let mut roots = RootCertStore::empty();
    roots.add(issuer.der().clone()).expect("add CA root");
    let cert_der = leaf.der().clone();
    let key_der = srv_key.serialize_der();
    let cert_pem = der_to_pem("CERTIFICATE", cert_der.as_ref());
    let key_pem = der_to_pem("PRIVATE KEY", &key_der);
    TestPki {
        roots,
        cert_chain: vec![cert_der],
        key: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_der)),
        cert_pem,
        key_pem,
    }
}

fn server_tls_h3(pki: &TestPki) -> rustls::ServerConfig {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut tls = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3")
        .with_no_client_auth()
        .with_single_cert(pki.cert_chain.clone(), pki.key.clone_key())
        .expect("server cert");
    tls.alpn_protocols = vec![b"h3".to_vec()];
    tls.max_early_data_size = 0;
    tls
}

fn client_tls_h3(roots: RootCertStore, chrome_parrot: bool) -> rustls::ClientConfig {
    let provider = weneed_tls_certs::browser_tls::provider(
        Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
        chrome_parrot.then_some(BrowserFingerprint::Chrome133),
    )
    .expect("provider");
    let mut tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3")
        .with_root_certificates(roots)
        .with_no_client_auth();
    if chrome_parrot {
        tls = tls.with_client_hello_profile(ClientHelloProfile::Chrome133);
        tls.resumption = Resumption::disabled();
    }
    tls.enable_early_data = false;
    tls.alpn_protocols = vec![b"h3".to_vec()];
    tls
}

/// Pure-async UDP loopback relay injecting symmetric one-way latency so Quinn measures a
/// realistic non-zero RTT (`~2 * one_way`) and auto-tuning triggers deterministically.
struct DelayedUdpProxy {
    proxy_addr: SocketAddr,
    task: tokio::task::JoinHandle<()>,
}

impl DelayedUdpProxy {
    async fn start(server_addr: SocketAddr, one_way: Duration) -> Self {
        let front = Arc::new(
            UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
                .await
                .expect("bind front"),
        );
        let back = Arc::new(
            UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
                .await
                .expect("bind back"),
        );
        let proxy_addr = front.local_addr().expect("front addr");
        let client_slot = Arc::new(std::sync::Mutex::new(None::<SocketAddr>));

        let f_in = Arc::clone(&front);
        let b_out = Arc::clone(&back);
        let c_slot_a = Arc::clone(&client_slot);
        let f_out = Arc::clone(&front);
        let b_in = Arc::clone(&back);
        let c_slot_b = Arc::clone(&client_slot);

        let task = tokio::spawn(async move {
            let mut c_buf = vec![0u8; 65_535];
            let mut s_buf = vec![0u8; 65_535];
            loop {
                tokio::select! {
                    res = f_in.recv_from(&mut c_buf) => {
                        let Ok((n, src)) = res else { break; };
                        *c_slot_a.lock().expect("slot") = Some(src);
                        let pkt = c_buf[..n].to_vec();
                        let sock = Arc::clone(&b_out);
                        tokio::spawn(async move {
                            tokio::time::sleep(one_way).await;
                            let _ = sock.send_to(&pkt, server_addr).await;
                        });
                    }
                    res = b_in.recv_from(&mut s_buf) => {
                        let Ok((n, _)) = res else { break; };
                        let dst = *c_slot_b.lock().expect("slot");
                        if let Some(client_addr) = dst {
                            let pkt = s_buf[..n].to_vec();
                            let sock = Arc::clone(&f_out);
                            tokio::spawn(async move {
                                tokio::time::sleep(one_way).await;
                                let _ = sock.send_to(&pkt, client_addr).await;
                            });
                        }
                    }
                }
            }
        });
        Self { proxy_addr, task }
    }
}

impl Drop for DelayedUdpProxy {
    fn drop(&mut self) {
        self.task.abort();
    }
}

pub(super) async fn delayed_loopback(
    address: SocketAddr,
    delay: Duration,
) -> (SocketAddr, impl Drop) {
    let proxy = DelayedUdpProxy::start(address, delay).await;
    (proxy.proxy_addr, proxy)
}

#[tokio::test]
#[allow(
    clippy::too_many_lines,
    reason = "live loopback test verifies XHTTP/H3 server quinn_config init windows, client defaults, and 4 MiB transfer"
)]
async fn xhttp_h3_server_quinn_config_advertises_init_and_completes_multi_mb_transfer() {
    let pki = make_ecdsa_pki();
    let cfg = serde_json::json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "xh-h3-in",
            "protocol": "vless",
            "listen": {"address": "127.0.0.1", "port": 24180},
            "transport": {
                "type": "xhttp",
                "settings": {"path": "/h3/", "httpVersions": ["h3"]}
            },
            "security": {
                "type": "tls",
                "settings": {"alpn": ["h3"], "certificates": [{"cert": pki.cert_pem, "key": pki.key_pem}]}
            },
            "settings": {"users": [{"uuid": "1b7e5c31-9811-40d4-94a3-702c27622222"}]}
        }],
        "outbound": [{
            "tag": "xh-h3-out",
            "protocol": "vless",
            "server": {"address": "127.0.0.1", "port": 24180},
            "transport": {
                "type": "xhttp",
                "settings": {"path": "/h3/", "httpVersion": "h3"}
            },
            "security": {
                "type": "tls",
                "settings": {"serverName": "localhost", "insecure": true}
            },
            "settings": {"uuid": "1b7e5c31-9811-40d4-94a3-702c27622222"}
        }],
        "route": {"final": "xh-h3-out"}
    });
    let plan = parse_native_config_json(&cfg.to_string()).expect("parse H3 config");
    let in_xhttp = plan.inbounds()[0]
        .stream()
        .expect("in stream")
        .xhttp()
        .expect("in xhttp");
    let out_xhttp = plan.outbounds()[0]
        .stream()
        .expect("out stream")
        .xhttp()
        .expect("out xhttp");

    let poll = Duration::from_millis(20);
    let session = SocksSessionPolicy::new(
        SocksHandshakePolicy::new(Duration::from_secs(2), poll).expect("hs policy"),
        Duration::from_secs(5),
        poll,
    )
    .expect("session policy");
    let listener =
        SocksListenerPolicy::new(64, 64, poll, Duration::from_secs(4), session).expect("listener");
    let srv_opts = H3InboundOptions::new(
        in_xhttp,
        PlainVlessServerPolicy::new(64, 64, poll).expect("vless policy"),
        listener,
    );
    let srv_cfg = srv_opts
        .quinn_config(server_tls_h3(&pki))
        .expect("H3 server quinn config");
    let srv_ep = quinn::Endpoint::server(srv_cfg, SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .expect("bind server");
    let srv_addr = srv_ep.local_addr().expect("srv addr");

    let (cli_transport, cli_cost) = native_h3_transport_config(
        out_xhttp,
        NativeQuicGeneralPlan::default(),
        GeneralQuicLimits::default(),
    );
    assert_eq!(
        cli_cost,
        weneed_quic_transport::QuicMemoryBudget::connection_cost(20_971_520, 10_485_760)
    );
    let mut cli_cfg = weneed_h3_transport::tls::client_config_from_tls(client_tls_h3(
        pki.roots.clone(),
        false,
    ))
    .expect("client config");
    cli_cfg.transport_config(Arc::new(cli_transport));
    let mut cli_ep = quinn::Endpoint::client(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .expect("bind client");
    cli_ep.set_default_client_config(cli_cfg);

    let srv_task = tokio::spawn(async move {
        let conn = srv_ep.accept().await.expect("incoming").await.expect("accept");
        assert_eq!(
            conn.receive_window(),
            quinn::VarInt::from_u32(2_621_440),
            "XHTTP/H3 server must advertise 2.5 MiB initial connection receive window"
        );
        let (mut send, mut recv) = conn.accept_bi().await.expect("accept_bi");
        assert_eq!(
            conn.stream_receive_window(recv.id()),
            Some(quinn::VarInt::from_u32(1_048_576)),
            "XHTTP/H3 server must advertise 1 MiB initial stream receive window"
        );
        let data = recv.read_to_end(5 * 1024 * 1024).await.expect("read_to_end");
        send.write_all(&(data.len() as u64).to_be_bytes())
            .await
            .expect("ack");
        send.finish().expect("finish");
        let _ = conn.closed().await;
        data
    });

    let cli_conn = cli_ep
        .connect(srv_addr, "localhost")
        .expect("connect")
        .await
        .expect("connected");
    assert_eq!(
        cli_conn.receive_window(),
        quinn::VarInt::from_u32(20_971_520),
        "XHTTP/H3 client must advertise 20 MiB connection receive window"
    );
    let (mut send, mut recv) = cli_conn.open_bi().await.expect("open_bi");
    assert_eq!(
        cli_conn.stream_receive_window(recv.id()),
        Some(quinn::VarInt::from_u32(8_388_608)),
        "XHTTP/H3 client must advertise 8 MiB stream receive window"
    );
    let payload: Vec<u8> = (0usize..(4 * 1024 * 1024))
        .map(|i| u8::try_from(i % 251).unwrap_or(0))
        .collect();
    send.write_all(&payload).await.expect("write payload");
    send.finish().expect("finish");
    let mut ack = [0u8; 8];
    recv.read_exact(&mut ack).await.expect("read ack");
    assert_eq!(u64::from_be_bytes(ack), payload.len() as u64);
    cli_conn.close(0u32.into(), b"done");
    let received = srv_task.await.expect("server join");
    assert_eq!(received, payload);
    cli_ep.wait_idle().await;
}

#[tokio::test]
#[allow(
    clippy::too_many_lines,
    reason = "live loopback test verifies server init->max auto-tuning growth over delayed UDP relay"
)]
async fn live_loopback_server_autotune_grows_init_to_max_without_stalling() {
    const INIT_STREAM: u64 = 65_536;
    const MAX_STREAM: u64 = 524_288;
    const INIT_CONN: u64 = 131_072;
    const MAX_CONN: u64 = 1_048_576;
    const TOTAL_BYTES: usize = 3 * 1024 * 1024;
    let pki = make_ecdsa_pki();

    let (srv_transport, srv_cost) = build_transport_config(&QuicTransportSpec {
        congestion: &NativeQuicCongestion::default(),
        windows: NativeQuicWindowPlan {
            init_stream_receive_window_bytes: INIT_STREAM,
            max_stream_receive_window_bytes: MAX_STREAM,
            init_conn_receive_window_bytes: INIT_CONN,
            max_conn_receive_window_bytes: MAX_CONN,
        },
        max_idle_timeout: Duration::from_secs(30),
        keep_alive_interval: None,
        initial_packet_size_bytes: 1200,
        disable_path_mtu_discovery: false,
        node_gso: true,
        general_quic: NativeQuicGeneralPlan::default(),
        limits: GeneralQuicLimits::default(),
        window_defaults: QuicWindowDefaults::server(),
        default_send_window: weneed_config_adapter::DEFAULT_QUIC_PROXY_SEND_WINDOW,
        max_concurrent_bidi_streams: Some(64),
        max_concurrent_uni_streams: Some(64),
        congestion_override: None,
    });
    assert_eq!(
        srv_cost,
        weneed_quic_transport::QuicMemoryBudget::connection_cost(MAX_CONN, 10_485_760)
    );

    let quic_srv =
        quinn::crypto::rustls::QuicServerConfig::try_from(server_tls_h3(&pki)).expect("srv crypto");
    let mut srv_cfg = quinn::ServerConfig::with_crypto(Arc::new(quic_srv));
    srv_cfg.transport_config(Arc::new(srv_transport));
    let srv_ep = quinn::Endpoint::server(srv_cfg, SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .expect("bind server");
    let srv_addr = srv_ep.local_addr().expect("srv addr");

    // 10 ms one-way (~20 ms RTT) guarantees deterministic auto-tuning growth on any CPU speed.
    let proxy = DelayedUdpProxy::start(srv_addr, Duration::from_millis(10)).await;

    let (cli_transport, _) = build_transport_config(&QuicTransportSpec {
        congestion: &NativeQuicCongestion::default(),
        windows: NativeQuicWindowPlan::default(),
        max_idle_timeout: Duration::from_secs(30),
        keep_alive_interval: None,
        initial_packet_size_bytes: 1200,
        disable_path_mtu_discovery: false,
        node_gso: true,
        general_quic: NativeQuicGeneralPlan::default(),
        limits: GeneralQuicLimits::default(),
        window_defaults: QuicWindowDefaults::client(),
        default_send_window: weneed_config_adapter::DEFAULT_QUIC_PROXY_SEND_WINDOW,
        max_concurrent_bidi_streams: Some(64),
        max_concurrent_uni_streams: Some(64),
        congestion_override: None,
    });
    let mut cli_cfg = quinn::ClientConfig::new(Arc::new(
        quinn::crypto::rustls::QuicClientConfig::try_from(client_tls_h3(pki.roots.clone(), false))
            .expect("cli crypto"),
    ));
    cli_cfg.transport_config(Arc::new(cli_transport));
    let mut cli_ep = quinn::Endpoint::client(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .expect("bind client");
    cli_ep.set_default_client_config(cli_cfg);

    let srv_task = tokio::spawn(async move {
        let conn = srv_ep.accept().await.expect("incoming").await.expect("accept");
        assert_eq!(conn.receive_window().into_inner(), INIT_CONN);
        let (mut send, mut recv) = conn.accept_bi().await.expect("accept_bi");
        let sid = recv.id();
        assert_eq!(
            conn.stream_receive_window(sid).map(quinn::VarInt::into_inner),
            Some(INIT_STREAM)
        );
        let mut received = Vec::with_capacity(TOTAL_BYTES);
        let mut buf = vec![0u8; 64 * 1024];
        let mut peak_stream = INIT_STREAM;
        let mut peak_conn = INIT_CONN;
        while let Some(n) = recv.read(&mut buf).await.expect("read") {
            received.extend_from_slice(&buf[..n]);
            if let Some(sw) = conn.stream_receive_window(sid) {
                peak_stream = peak_stream.max(sw.into_inner());
            }
            peak_conn = peak_conn.max(conn.receive_window().into_inner());
        }
        send.write_all(&(received.len() as u64).to_be_bytes())
            .await
            .expect("ack");
        send.finish().expect("finish");
        let _ = conn.closed().await;
        (received, peak_stream, peak_conn)
    });

    let cli_conn = cli_ep
        .connect(proxy.proxy_addr, "localhost")
        .expect("connect")
        .await
        .expect("connected");
    let (mut send, mut recv) = cli_conn.open_bi().await.expect("open_bi");
    let payload: Vec<u8> = (0..TOTAL_BYTES)
        .map(|i| u8::try_from(i % 239).unwrap_or(0))
        .collect();
    send.write_all(&payload).await.expect("write payload");
    send.finish().expect("finish");
    let mut ack = [0u8; 8];
    recv.read_exact(&mut ack).await.expect("read ack");
    assert_eq!(u64::from_be_bytes(ack), TOTAL_BYTES as u64);
    cli_conn.close(0u32.into(), b"done");

    let (received, peak_stream, peak_conn) = srv_task.await.expect("server join");
    assert_eq!(received, payload);
    assert!(
        peak_stream > INIT_STREAM && peak_stream <= MAX_STREAM,
        "expected stream receive window to auto-tune upward in ({INIT_STREAM}, {MAX_STREAM}], got {peak_stream}"
    );
    assert!(
        peak_conn > INIT_CONN && peak_conn <= MAX_CONN,
        "expected connection receive window to auto-tune upward in ({INIT_CONN}, {MAX_CONN}], got {peak_conn}"
    );
    drop(proxy);
    cli_ep.wait_idle().await;
}

#[tokio::test]
#[allow(
    clippy::too_many_lines,
    reason = "live loopback test verifies Chrome QUIC Parrot client locks 6 MiB / 15 MiB fixed even with explicit window overrides"
)]
async fn live_loopback_chrome_parrot_client_locks_6m_15m_fixed_even_with_overrides() {
    const CHROME_STREAM: u64 = 6_291_456;
    const CHROME_CONN: u64 = 15_728_640;
    const TOTAL_BYTES: usize = 2 * 1024 * 1024;
    let pki = make_ecdsa_pki();

    let (srv_transport, _) = build_transport_config(&QuicTransportSpec {
        congestion: &NativeQuicCongestion::default(),
        windows: NativeQuicWindowPlan::default(),
        max_idle_timeout: Duration::from_secs(30),
        keep_alive_interval: None,
        initial_packet_size_bytes: 1200,
        disable_path_mtu_discovery: false,
        node_gso: true,
        general_quic: NativeQuicGeneralPlan::default(),
        limits: GeneralQuicLimits::default(),
        window_defaults: QuicWindowDefaults::server(),
        default_send_window: weneed_config_adapter::DEFAULT_QUIC_PROXY_SEND_WINDOW,
        max_concurrent_bidi_streams: Some(64),
        max_concurrent_uni_streams: Some(64),
        congestion_override: None,
    });
    let quic_srv =
        quinn::crypto::rustls::QuicServerConfig::try_from(server_tls_h3(&pki)).expect("srv crypto");
    let mut srv_cfg = quinn::ServerConfig::with_crypto(Arc::new(quic_srv));
    srv_cfg.transport_config(Arc::new(srv_transport));
    let srv_ep = quinn::Endpoint::server(srv_cfg, SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .expect("bind server");
    let srv_addr = srv_ep.local_addr().expect("srv addr");

    // Client attempts explicit init < max overrides (1M->8M / 2.5M->20M) alongside chrome_parrot(true).
    let (mut cli_transport, _) = build_transport_config(&QuicTransportSpec {
        congestion: &NativeQuicCongestion::default(),
        windows: NativeQuicWindowPlan {
            init_stream_receive_window_bytes: 1_048_576,
            max_stream_receive_window_bytes: 8_388_608,
            init_conn_receive_window_bytes: 2_621_440,
            max_conn_receive_window_bytes: 20_971_520,
        },
        max_idle_timeout: Duration::from_secs(30),
        keep_alive_interval: None,
        initial_packet_size_bytes: 1350,
        disable_path_mtu_discovery: false,
        node_gso: true,
        general_quic: NativeQuicGeneralPlan::default(),
        limits: GeneralQuicLimits::default(),
        window_defaults: QuicWindowDefaults::client(),
        default_send_window: weneed_config_adapter::DEFAULT_QUIC_PROXY_SEND_WINDOW,
        max_concurrent_bidi_streams: Some(64),
        max_concurrent_uni_streams: Some(64),
        congestion_override: None,
    });
    cli_transport.chrome_parrot(true);

    let mut cli_cfg = quinn::ClientConfig::new(Arc::new(
        quinn::crypto::rustls::QuicClientConfig::try_from(client_tls_h3(pki.roots.clone(), true))
            .expect("cli crypto"),
    ));
    cli_cfg.transport_config(Arc::new(cli_transport));
    let mut cli_ep = quinn::Endpoint::new(
        quinn::EndpointConfig::chrome_parrot(),
        None,
        std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("udp bind"),
        Arc::new(quinn::TokioRuntime),
    )
    .expect("chrome endpoint");
    cli_ep.set_default_client_config(cli_cfg);

    let payload: Vec<u8> = (0..TOTAL_BYTES)
        .map(|i| u8::try_from(i % 229).unwrap_or(0))
        .collect();
    let srv_payload = payload.clone();
    let srv_task = tokio::spawn(async move {
        let conn = srv_ep.accept().await.expect("incoming").await.expect("accept");
        let (mut send, mut recv) = conn.accept_bi().await.expect("accept_bi");
        let mut go = [0u8; 2];
        recv.read_exact(&mut go).await.expect("go");
        send.write_all(&srv_payload).await.expect("send payload");
        send.finish().expect("finish");
        let _ = conn.closed().await;
    });

    let cli_conn = cli_ep
        .connect(srv_addr, "localhost")
        .expect("connect")
        .await
        .expect("connected");
    assert_eq!(
        cli_conn.receive_window().into_inner(),
        CHROME_CONN,
        "Chrome Parrot client must pin initial connection receive window to 15 MiB"
    );
    let (mut send, mut recv) = cli_conn.open_bi().await.expect("open_bi");
    let sid = recv.id();
    assert_eq!(
        cli_conn.stream_receive_window(sid).map(quinn::VarInt::into_inner),
        Some(CHROME_STREAM),
        "Chrome Parrot client must pin initial stream receive window to 6 MiB"
    );
    send.write_all(b"go").await.expect("go");
    send.finish().expect("finish");

    let mut received = Vec::with_capacity(TOTAL_BYTES);
    let mut buf = vec![0u8; 64 * 1024];
    while let Some(n) = recv.read(&mut buf).await.expect("read") {
        received.extend_from_slice(&buf[..n]);
        assert_eq!(
            cli_conn.receive_window().into_inner(),
            CHROME_CONN,
            "Chrome Parrot connection receive window must stay fixed at 15 MiB"
        );
        if let Some(sw) = cli_conn.stream_receive_window(sid) {
            assert_eq!(
                sw.into_inner(),
                CHROME_STREAM,
                "Chrome Parrot stream receive window must stay fixed at 6 MiB"
            );
        }
    }
    assert_eq!(received, payload);
    assert_eq!(cli_conn.receive_window().into_inner(), CHROME_CONN);
    cli_conn.close(0u32.into(), b"done");
    srv_task.await.expect("server join");
    cli_ep.wait_idle().await;
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "verifies universal transport.type=quic client/server windows, Chrome Parrot 15 MiB budget cost, custom init<max, and global limits clamping"
)]
fn vless_quic_client_server_windows_chrome_cost_and_limits() {
    use weneed_quic_transport::QuicMemoryBudget;
    use crate::vless_quic::{
        client::Client as VlessQuicClient,
        server::Config as VlessQuicServerConfig, transport_config_with_quic_plan,
    };

    const M1: u64 = 1_048_576;
    const M2: u64 = 2_097_152;
    const M2_5: u64 = 2_621_440;
    const M4: u64 = 4_194_304;
    const M8: u64 = 8_388_608;
    const M10: u64 = 10_485_760;
    const M15: u64 = 15_728_640;
    const M20: u64 = 20_971_520;
    fn extract_tls(
        s: &weneed_config_adapter::StreamPlan,
    ) -> &weneed_config_adapter::RawTlsClientPlan {
        match s.security() {
            weneed_config_adapter::StreamSecurityPlan::Tls(tls) => tls.raw_client().unwrap(),
            _ => panic!("expected TLS"),
        }
    }

    let pki = make_ecdsa_pki();
    let cfg = serde_json::json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [
            {
                "tag": "vq-default-in",
                "protocol": "vless",
                "listen": {"address": "127.0.0.1", "port": 24301},
                "transport": {"type": "quic"},
                "security": {"type": "tls", "settings": {"certificates": [{"cert": pki.cert_pem, "key": pki.key_pem}]}},
                "settings": {"users": [{"uuid": "1b7e5c31-9811-40d4-94a3-702c27622222"}]}
            },
            {
                "tag": "vq-custom-in",
                "protocol": "vless",
                "listen": {"address": "127.0.0.1", "port": 24302},
                "transport": {
                    "type": "quic",
                    "settings": {
                        "initStreamReceiveWindowBytes": 262_144,
                        "maxStreamReceiveWindowBytes": M2,
                        "initConnReceiveWindowBytes": 524_288,
                        "maxConnReceiveWindowBytes": M4
                    }
                },
                "security": {"type": "tls", "settings": {"certificates": [{"cert": pki.cert_pem, "key": pki.key_pem}]}},
                "settings": {"users": [{"uuid": "1b7e5c31-9811-40d4-94a3-702c27622222"}]}
            }
        ],
        "outbound": [
            {
                "tag": "vq-rustls-default",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": 24301},
                "transport": {"type": "quic"},
                "security": {"type": "tls", "settings": {"serverName": "localhost", "fingerprint": "rustls", "insecure": true}},
                "settings": {"uuid": "1b7e5c31-9811-40d4-94a3-702c27622222"}
            },
            {
                "tag": "vq-rustls-custom",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": 24302},
                "transport": {
                    "type": "quic",
                    "settings": {
                        "initStreamReceiveWindowBytes": 262_144,
                        "maxStreamReceiveWindowBytes": M2,
                        "initConnReceiveWindowBytes": 524_288,
                        "maxConnReceiveWindowBytes": M4
                    }
                },
                "security": {"type": "tls", "settings": {"serverName": "localhost", "fingerprint": "rustls", "insecure": true}},
                "settings": {"uuid": "1b7e5c31-9811-40d4-94a3-702c27622222"}
            },
            {
                "tag": "vq-chrome-custom",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": 24301},
                "transport": {
                    "type": "quic",
                    "settings": {
                        "initStreamReceiveWindowBytes": 262_144,
                        "maxStreamReceiveWindowBytes": M2,
                        "initConnReceiveWindowBytes": 524_288,
                        "maxConnReceiveWindowBytes": M4
                    }
                },
                "security": {"type": "tls", "settings": {"serverName": "localhost", "fingerprint": "chrome", "insecure": true}},
                "settings": {"uuid": "1b7e5c31-9811-40d4-94a3-702c27622222"}
            }
        ],
        "route": {"final": "vq-rustls-default"}
    });
    let parsed = parse_native_config_json(&cfg.to_string()).expect("parse vless quic");

    let in_default_plan = parsed.inbounds()[0].stream().unwrap().quic().unwrap();
    let in_custom_plan = parsed.inbounds()[1].stream().unwrap().quic().unwrap();
    let out_default_stream = parsed.outbounds()[0].stream().unwrap();
    let out_custom_stream = parsed.outbounds()[1].stream().unwrap();
    let out_chrome_stream = parsed.outbounds()[2].stream().unwrap();

    // 1. Server default transport config: 1 MiB -> 8 MiB stream, 2.5 MiB -> 20 MiB conn, 8 MiB send.
    let (srv_def_cfg, srv_def_cost) = transport_config_with_quic_plan(
        true,
        in_default_plan,
        NativeQuicGeneralPlan::default(),
        GeneralQuicLimits::default(),
        0,
    );
    let srv_def_dbg = format!("{srv_def_cfg:?}");
    assert!(srv_def_dbg.contains(&format!("stream_receive_window: {M1}")), "{srv_def_dbg}");
    assert!(srv_def_dbg.contains(&format!("max_stream_receive_window: Some({M8})")), "{srv_def_dbg}");
    assert!(srv_def_dbg.contains(&format!("receive_window: {M2_5}")), "{srv_def_dbg}");
    assert!(srv_def_dbg.contains(&format!("max_receive_window: Some({M20})")), "{srv_def_dbg}");
    assert!(srv_def_dbg.contains(&format!("send_window: {M10}")), "{srv_def_dbg}");
    assert_eq!(srv_def_cost, QuicMemoryBudget::connection_cost(M20, M10));

    // 2. Client default transport config: 8 MiB -> 8 MiB stream, 20 MiB -> 20 MiB conn, 8 MiB send.
    let (cli_def_cfg, cli_def_cost) = transport_config_with_quic_plan(
        false,
        out_default_stream.quic().unwrap(),
        NativeQuicGeneralPlan::default(),
        GeneralQuicLimits::default(),
        0,
    );
    let cli_def_dbg = format!("{cli_def_cfg:?}");
    assert!(cli_def_dbg.contains(&format!("stream_receive_window: {M8}")), "{cli_def_dbg}");
    assert!(cli_def_dbg.contains(&format!("max_stream_receive_window: Some({M8})")), "{cli_def_dbg}");
    assert!(cli_def_dbg.contains(&format!("receive_window: {M20}")), "{cli_def_dbg}");
    assert!(cli_def_dbg.contains(&format!("max_receive_window: Some({M20})")), "{cli_def_dbg}");
    assert_eq!(cli_def_cost, QuicMemoryBudget::connection_cost(M20, M10));

    // 3. Server Config::new_with_quic_and_limits preserves custom windows and tight global clamping.
    let poll = Duration::from_millis(20);
    let vless_policy = PlainVlessServerPolicy::new(64, 64, poll).expect("policy");
    let srv_custom = VlessQuicServerConfig::new_with_quic_and_limits(
        Arc::new(server_tls_h3(&pki)),
        in_custom_plan,
        vless_policy,
        true,
        None,
        NativeQuicGeneralPlan::default(),
        GeneralQuicLimits::default(),
        0,
        None,
    )
    .expect("custom server config");
    let srv_custom_dbg = format!("{:?}", srv_custom.base_transport());
    assert!(srv_custom_dbg.contains("stream_receive_window: 262144"), "{srv_custom_dbg}");
    assert!(srv_custom_dbg.contains(&format!("max_stream_receive_window: Some({M2})")), "{srv_custom_dbg}");
    assert!(srv_custom_dbg.contains("receive_window: 524288"), "{srv_custom_dbg}");
    assert!(srv_custom_dbg.contains(&format!("max_receive_window: Some({M4})")), "{srv_custom_dbg}");
    assert_eq!(srv_custom.memory_cost(), QuicMemoryBudget::connection_cost(M4, M10));

    let tight = GeneralQuicLimits {
        max_memory_bytes: 0,
        stream_receive_window_bytes: M2,
        receive_window_bytes: M4,
        send_window_bytes: M2,
    };
    let srv_clamped = VlessQuicServerConfig::new_with_quic_and_limits(
        Arc::new(server_tls_h3(&pki)),
        in_default_plan,
        vless_policy,
        true,
        None,
        NativeQuicGeneralPlan::default(),
        tight,
        0,
        None,
    )
    .expect("clamped server config");
    let srv_clamped_dbg = format!("{:?}", srv_clamped.base_transport());
    assert!(srv_clamped_dbg.contains(&format!("stream_receive_window: {M1}")), "{srv_clamped_dbg}");
    assert!(srv_clamped_dbg.contains(&format!("max_stream_receive_window: Some({M2})")), "{srv_clamped_dbg}");
    assert!(srv_clamped_dbg.contains(&format!("receive_window: {M2_5}")), "{srv_clamped_dbg}");
    assert!(srv_clamped_dbg.contains(&format!("max_receive_window: Some({M4})")), "{srv_clamped_dbg}");
    assert!(srv_clamped_dbg.contains(&format!("send_window: {M2}")), "{srv_clamped_dbg}");
    assert_eq!(srv_clamped.memory_cost(), QuicMemoryBudget::connection_cost(M4, M2));

    // 4. Client::prepare_with_quic_limits accurate memory_cost for default, custom, Chrome Parrot, and tight send limit.
    let cli_default = VlessQuicClient::prepare_with_quic_limits(
        out_default_stream.quic().unwrap(),
        extract_tls(out_default_stream),
        NativeQuicGeneralPlan::default(),
        GeneralQuicLimits::default(),
    )
    .expect("default client");
    assert_eq!(cli_default.memory_cost(), QuicMemoryBudget::connection_cost(M20, M10));

    let cli_custom = VlessQuicClient::prepare_with_quic_limits(
        out_custom_stream.quic().unwrap(),
        extract_tls(out_custom_stream),
        NativeQuicGeneralPlan::default(),
        GeneralQuicLimits::default(),
    )
    .expect("custom client");
    assert_eq!(cli_custom.memory_cost(), QuicMemoryBudget::connection_cost(M4, M10));

    let cli_chrome = VlessQuicClient::prepare_with_quic_limits(
        out_chrome_stream.quic().unwrap(),
        extract_tls(out_chrome_stream),
        NativeQuicGeneralPlan::default(),
        GeneralQuicLimits::default(),
    )
    .expect("chrome client");
    assert_eq!(
        cli_chrome.memory_cost(),
        QuicMemoryBudget::connection_cost(M15, M10),
        "Chrome Parrot client memory_cost must reflect pinned 15 MiB conn receive window + send"
    );

    let cli_chrome_tight_send = VlessQuicClient::prepare_with_quic_limits(
        out_chrome_stream.quic().unwrap(),
        extract_tls(out_chrome_stream),
        NativeQuicGeneralPlan::default(),
        tight,
    )
    .expect("chrome tight send client");
    assert_eq!(
        cli_chrome_tight_send.memory_cost(),
        QuicMemoryBudget::connection_cost(M15, M2),
        "Chrome Parrot client memory_cost must reflect pinned 15 MiB conn receive window + clamped send"
    );
}

#[tokio::test]
#[allow(
    clippy::too_many_lines,
    reason = "live delayed-UDP test verifies vless_quic server transport_config_with_quic_plan auto-tunes init->max"
)]
async fn vless_quic_live_delayed_udp_server_autotune_init_to_max() {
    use crate::vless_quic::transport_config_with_quic_plan;

    const INIT_STREAM: u64 = 65_536;
    const MAX_STREAM: u64 = 524_288;
    const INIT_CONN: u64 = 131_072;
    const MAX_CONN: u64 = 1_048_576;
    const TOTAL_BYTES: usize = 3 * 1024 * 1024;
    let pki = make_ecdsa_pki();

    let cfg = serde_json::json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "vq-auto-in",
            "protocol": "vless",
            "listen": {"address": "127.0.0.1", "port": 24311},
            "transport": {
                "type": "quic",
                "settings": {
                    "initStreamReceiveWindowBytes": INIT_STREAM,
                    "maxStreamReceiveWindowBytes": MAX_STREAM,
                    "initConnReceiveWindowBytes": INIT_CONN,
                    "maxConnReceiveWindowBytes": MAX_CONN
                }
            },
            "security": {"type": "tls", "settings": {"certificates": [{"cert": pki.cert_pem, "key": pki.key_pem}]}},
            "settings": {"users": [{"uuid": "1b7e5c31-9811-40d4-94a3-702c27622222"}]}
        }],
        "outbound": [{
            "tag": "vq-auto-out",
            "protocol": "vless",
            "server": {"address": "127.0.0.1", "port": 24311},
            "transport": {"type": "quic"},
            "security": {"type": "tls", "settings": {"serverName": "localhost", "insecure": true}},
            "settings": {"uuid": "1b7e5c31-9811-40d4-94a3-702c27622222"}
        }],
        "route": {"final": "vq-auto-out"}
    });
    let parsed = parse_native_config_json(&cfg.to_string()).expect("parse vless quic autotune");
    let srv_plan = parsed.inbounds()[0].stream().unwrap().quic().unwrap();
    let cli_plan = parsed.outbounds()[0].stream().unwrap().quic().unwrap();

    let (srv_transport, _) = transport_config_with_quic_plan(
        true,
        srv_plan,
        NativeQuicGeneralPlan::default(),
        GeneralQuicLimits::default(),
        0,
    );
    let quic_srv =
        quinn::crypto::rustls::QuicServerConfig::try_from(server_tls_h3(&pki)).expect("srv crypto");
    let mut srv_cfg = quinn::ServerConfig::with_crypto(Arc::new(quic_srv));
    srv_cfg.transport_config(Arc::new(srv_transport));
    let srv_ep = quinn::Endpoint::server(srv_cfg, SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .expect("bind server");
    let srv_addr = srv_ep.local_addr().expect("srv addr");

    let proxy = DelayedUdpProxy::start(srv_addr, Duration::from_millis(10)).await;

    let (cli_transport, _) = transport_config_with_quic_plan(
        false,
        cli_plan,
        NativeQuicGeneralPlan::default(),
        GeneralQuicLimits::default(),
        0,
    );
    let mut cli_cfg = quinn::ClientConfig::new(Arc::new(
        quinn::crypto::rustls::QuicClientConfig::try_from(client_tls_h3(pki.roots.clone(), false))
            .expect("cli crypto"),
    ));
    cli_cfg.transport_config(Arc::new(cli_transport));
    let mut cli_ep = quinn::Endpoint::client(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .expect("bind client");
    cli_ep.set_default_client_config(cli_cfg);

    let srv_task = tokio::spawn(async move {
        let conn = srv_ep.accept().await.expect("incoming").await.expect("accept");
        assert_eq!(conn.receive_window().into_inner(), INIT_CONN);
        let (mut send, mut recv) = conn.accept_bi().await.expect("accept_bi");
        let sid = recv.id();
        assert_eq!(
            conn.stream_receive_window(sid).map(quinn::VarInt::into_inner),
            Some(INIT_STREAM)
        );
        let mut received = Vec::with_capacity(TOTAL_BYTES);
        let mut buf = vec![0u8; 64 * 1024];
        let mut peak_stream = INIT_STREAM;
        let mut peak_conn = INIT_CONN;
        while let Some(n) = recv.read(&mut buf).await.expect("read") {
            received.extend_from_slice(&buf[..n]);
            if let Some(sw) = conn.stream_receive_window(sid) {
                peak_stream = peak_stream.max(sw.into_inner());
            }
            peak_conn = peak_conn.max(conn.receive_window().into_inner());
        }
        send.write_all(&(received.len() as u64).to_be_bytes())
            .await
            .expect("ack");
        send.finish().expect("finish");
        let _ = conn.closed().await;
        (received, peak_stream, peak_conn)
    });

    let cli_conn = cli_ep
        .connect(proxy.proxy_addr, "localhost")
        .expect("connect")
        .await
        .expect("connected");
    assert_eq!(cli_conn.receive_window().into_inner(), 20_971_520);
    let (mut send, mut recv) = cli_conn.open_bi().await.expect("open_bi");
    assert_eq!(
        cli_conn.stream_receive_window(recv.id()).map(quinn::VarInt::into_inner),
        Some(8_388_608)
    );
    let payload: Vec<u8> = (0..TOTAL_BYTES)
        .map(|i| u8::try_from(i % 241).unwrap_or(0))
        .collect();
    send.write_all(&payload).await.expect("write payload");
    send.finish().expect("finish");
    let mut ack = [0u8; 8];
    recv.read_exact(&mut ack).await.expect("read ack");
    assert_eq!(u64::from_be_bytes(ack), TOTAL_BYTES as u64);
    cli_conn.close(0u32.into(), b"done");

    let (received, peak_stream, peak_conn) = srv_task.await.expect("server join");
    assert_eq!(received, payload);
    assert!(
        peak_stream > INIT_STREAM && peak_stream <= MAX_STREAM,
        "vless_quic server stream receive window must auto-tune upward in ({INIT_STREAM}, {MAX_STREAM}], got {peak_stream}"
    );
    assert!(
        peak_conn > INIT_CONN && peak_conn <= MAX_CONN,
        "vless_quic server conn receive window must auto-tune upward in ({INIT_CONN}, {MAX_CONN}], got {peak_conn}"
    );
    drop(proxy);
    cli_ep.wait_idle().await;
}

#[tokio::test]
#[allow(
    clippy::too_many_lines,
    reason = "verifies PreparedDnsQuic DoQ and DoH3 fixed lightweight windows, Chrome Parrot lock, accurate memory_cost, and global limits clamping"
)]
async fn dns_quic_client_bounded_windows_and_memory_cost() {
    use weneed_quic_transport::QuicMemoryBudget;
    use crate::vless_quic::client::PreparedDnsQuic;
    use weneed_config_adapter::{
        CHROME_PARROT_CONN_RECEIVE_WINDOW, CHROME_PARROT_STREAM_RECEIVE_WINDOW,
        DEFAULT_QUIC_DNS_CLIENT_STREAM_RECEIVE_WINDOW, DEFAULT_QUIC_DOH3_CLIENT_CONN_RECEIVE_WINDOW,
        DEFAULT_QUIC_DOH3_CLIENT_SEND_WINDOW, DEFAULT_QUIC_DOQ_CLIENT_CONN_RECEIVE_WINDOW,
        DEFAULT_QUIC_DOQ_CLIENT_SEND_WINDOW, NativeDnsResolverKind,
    };

    let pki = make_ecdsa_pki();
    let cfg = serde_json::json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "socks-in",
            "protocol": "socks",
            "listen": {"address": "127.0.0.1", "port": 24319}
        }],
        "dns": {
            "resolvers": [
                {
                    "tag": "doq-rustls",
                    "type": "quic",
                    "server": {"address": "127.0.0.1", "port": 853},
                    "tls": {"serverName": "localhost", "fingerprint": "rustls", "insecure": true}
                },
                {
                    "tag": "doq-chrome",
                    "type": "quic",
                    "server": {"address": "127.0.0.1", "port": 853},
                    "tls": {"serverName": "localhost", "fingerprint": "chrome", "insecure": true}
                },
                {
                    "tag": "doh3-rustls",
                    "type": "h3",
                    "server": {"address": "127.0.0.1", "port": 443},
                    "settings": {"path": "/dns-query"},
                    "tls": {"serverName": "localhost", "fingerprint": "rustls", "insecure": true}
                },
                {
                    "tag": "doh3-chrome",
                    "type": "h3",
                    "server": {"address": "127.0.0.1", "port": 443},
                    "settings": {"path": "/dns-query"},
                    "tls": {"serverName": "localhost", "fingerprint": "chrome", "insecure": true}
                }
            ],
            "final": "doq-rustls"
        },
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    let parsed = parse_native_config_json(&cfg.to_string()).expect("parse dns quic");
    let native_dns = parsed
        .dns()
        .expect("dns plan")
        .native()
        .expect("native dns");
    let resolvers: Vec<_> = native_dns.resolvers().collect();
    let doq_rustls_tls = match resolvers[0] {
        NativeDnsResolverKind::Quic { tls, .. } => tls.as_ref(),
        _ => panic!("expected Quic"),
    };
    let doq_chrome_tls = match resolvers[1] {
        NativeDnsResolverKind::Quic { tls, .. } => tls.as_ref(),
        _ => panic!("expected Quic"),
    };
    let doh3_rustls_tls = match resolvers[2] {
        NativeDnsResolverKind::Http3(plan) => &plan.tls,
        _ => panic!("expected Http3"),
    };
    let doh3_chrome_tls = match resolvers[3] {
        NativeDnsResolverKind::Http3(plan) => &plan.tls,
        _ => panic!("expected Http3"),
    };

    let no_limits = GeneralQuicLimits::default();
    let tight_limits = GeneralQuicLimits {
        max_memory_bytes: 0,
        stream_receive_window_bytes: 131_072,
        receive_window_bytes: 524_288,
        send_window_bytes: 524_288,
    };
    let large_limits = GeneralQuicLimits {
        max_memory_bytes: 0,
        stream_receive_window_bytes: 8_388_608,
        receive_window_bytes: 20_971_520,
        send_window_bytes: 10_000_000,
    };

    // 1. Default memory costs: DoQ=2 MiB, Chrome DoQ=16 MiB, DoH3=4 MiB, Chrome DoH3=17 MiB.
    let doq_r = PreparedDnsQuic::doq_with_quic_limits(
        doq_rustls_tls,
        NativeQuicGeneralPlan::default(),
        no_limits,
    )
    .expect("doq rustls");
    assert_eq!(
        doq_r.memory_cost(),
        QuicMemoryBudget::connection_cost(
            DEFAULT_QUIC_DOQ_CLIENT_CONN_RECEIVE_WINDOW,
            DEFAULT_QUIC_DOQ_CLIENT_SEND_WINDOW,
        )
    );
    assert_eq!(doq_r.memory_cost(), 2 * 1_048_576);

    let doq_c = PreparedDnsQuic::doq_with_quic_limits(
        doq_chrome_tls,
        NativeQuicGeneralPlan::default(),
        no_limits,
    )
    .expect("doq chrome");
    assert_eq!(
        doq_c.memory_cost(),
        QuicMemoryBudget::connection_cost(
            CHROME_PARROT_CONN_RECEIVE_WINDOW,
            DEFAULT_QUIC_DOQ_CLIENT_SEND_WINDOW,
        )
    );
    assert_eq!(doq_c.memory_cost(), 16 * 1_048_576);

    let doh3_r = PreparedDnsQuic::doh3_with_quic_limits(
        doh3_rustls_tls,
        NativeQuicGeneralPlan::default(),
        no_limits,
    )
    .expect("doh3 rustls");
    assert_eq!(
        doh3_r.memory_cost(),
        QuicMemoryBudget::connection_cost(
            DEFAULT_QUIC_DOH3_CLIENT_CONN_RECEIVE_WINDOW,
            DEFAULT_QUIC_DOH3_CLIENT_SEND_WINDOW,
        )
    );
    assert_eq!(doh3_r.memory_cost(), 4 * 1_048_576);

    let doh3_c = PreparedDnsQuic::doh3_with_quic_limits(
        doh3_chrome_tls,
        NativeQuicGeneralPlan::default(),
        no_limits,
    )
    .expect("doh3 chrome");
    assert_eq!(
        doh3_c.memory_cost(),
        QuicMemoryBudget::connection_cost(
            CHROME_PARROT_CONN_RECEIVE_WINDOW,
            DEFAULT_QUIC_DOH3_CLIENT_SEND_WINDOW,
        )
    );
    assert_eq!(doh3_c.memory_cost(), 17 * 1_048_576);

    // 2. Tight global limits clamp DoQ & DoH3; large global limits NEVER inflate them!
    let doq_tight = PreparedDnsQuic::doq_with_quic_limits(
        doq_rustls_tls,
        NativeQuicGeneralPlan::default(),
        tight_limits,
    )
    .expect("doq tight");
    assert_eq!(doq_tight.memory_cost(), QuicMemoryBudget::connection_cost(524_288, 524_288));

    let doh3_tight = PreparedDnsQuic::doh3_with_quic_limits(
        doh3_rustls_tls,
        NativeQuicGeneralPlan::default(),
        tight_limits,
    )
    .expect("doh3 tight");
    assert_eq!(doh3_tight.memory_cost(), QuicMemoryBudget::connection_cost(524_288, 524_288));

    let doh3_chrome_tight = PreparedDnsQuic::doh3_with_quic_limits(
        doh3_chrome_tls,
        NativeQuicGeneralPlan::default(),
        tight_limits,
    )
    .expect("doh3 chrome tight");
    assert_eq!(
        doh3_chrome_tight.memory_cost(),
        QuicMemoryBudget::connection_cost(CHROME_PARROT_CONN_RECEIVE_WINDOW, 524_288)
    );

    let doq_large = PreparedDnsQuic::doq_with_quic_limits(
        doq_rustls_tls,
        NativeQuicGeneralPlan::default(),
        large_limits,
    )
    .expect("doq large");
    assert_eq!(doq_large.memory_cost(), 2 * 1_048_576);

    let doh3_large = PreparedDnsQuic::doh3_with_quic_limits(
        doh3_rustls_tls,
        NativeQuicGeneralPlan::default(),
        large_limits,
    )
    .expect("doh3 large");
    assert_eq!(doh3_large.memory_cost(), 4 * 1_048_576);

    // 3. Live loopback verification of advertised connection & stream receive windows
    //    for non-Chrome DoQ (256K/1M), non-Chrome DoH3 (256K/2M), Chrome DoH3 (6M/15M), and tight DoQ (128K/512K).
    let mut srv_tls = server_tls_h3(&pki);
    srv_tls.alpn_protocols = vec![b"doq".to_vec(), b"h3".to_vec()];
    let srv_cfg = quinn::ServerConfig::with_crypto(Arc::new(
        quinn::crypto::rustls::QuicServerConfig::try_from(srv_tls).expect("srv crypto"),
    ));
    let srv_ep = quinn::Endpoint::server(srv_cfg, SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .expect("bind srv");
    let srv_addr = srv_ep.local_addr().expect("srv addr");

    let accept_task = tokio::spawn(async move {
        for _ in 0..4 {
            let conn = srv_ep.accept().await.expect("inc").await.expect("conn");
            let _ = conn.closed().await;
        }
    });

    for (label, prepared, chrome, expected_stream, expected_conn) in [
        (
            "doq-rustls",
            &doq_r,
            false,
            DEFAULT_QUIC_DNS_CLIENT_STREAM_RECEIVE_WINDOW,
            DEFAULT_QUIC_DOQ_CLIENT_CONN_RECEIVE_WINDOW,
        ),
        (
            "doh3-rustls",
            &doh3_r,
            false,
            DEFAULT_QUIC_DNS_CLIENT_STREAM_RECEIVE_WINDOW,
            DEFAULT_QUIC_DOH3_CLIENT_CONN_RECEIVE_WINDOW,
        ),
        (
            "doh3-chrome",
            &doh3_c,
            true,
            CHROME_PARROT_STREAM_RECEIVE_WINDOW,
            CHROME_PARROT_CONN_RECEIVE_WINDOW,
        ),
        ("doq-tight", &doq_tight, false, 131_072, 524_288),
    ] {
        let ep_cfg = if chrome {
            quinn::EndpointConfig::chrome_parrot()
        } else {
            quinn::EndpointConfig::default()
        };
        let ep = quinn::Endpoint::new(
            ep_cfg,
            None,
            std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("udp"),
            Arc::new(quinn::TokioRuntime),
        )
        .expect("cli ep");
        let conn = ep
            .connect_with(prepared.quinn_client_config().clone(), srv_addr, "localhost")
            .expect("connect")
            .await
            .expect("connected");
        assert_eq!(
            conn.receive_window().into_inner(),
            expected_conn,
            "{label}: unexpected connection receive_window"
        );
        let (_s, r) = conn.open_bi().await.expect("open_bi");
        assert_eq!(
            conn.stream_receive_window(r.id()).map(quinn::VarInt::into_inner),
            Some(expected_stream),
            "{label}: unexpected stream receive_window"
        );
        conn.close(0u32.into(), b"done");
        ep.wait_idle().await;
    }
    accept_task.await.expect("accept join");
}
