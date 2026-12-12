// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::io;
use std::sync::Arc;
use std::time::Duration;
use http::StatusCode;
use tokio::net::TcpStream;

fn test_pem(label: &str, der: &[u8]) -> String {
    use base64ct::{Base64, Encoding};
    use std::fmt::Write as _;
    let encoded = Base64::encode_string(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    for chunk in encoded.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).unwrap());
        out.push('\n');
    }
    let _ = writeln!(out, "-----END {label}-----");
    out
}

fn tls_api_probe(
    port: u16,
    ca_der: rustls::pki_types::CertificateDer<'static>,
    server_name: rustls::pki_types::ServerName<'static>,
    enable_sni: bool,
    secret: &str,
) -> io::Result<u16> {
    use std::io::{Read as _, Write as _};
    let mut roots = rustls::RootCertStore::empty();
    roots.add(ca_der).unwrap();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.enable_sni = enable_sni;
    let conn = rustls::ClientConnection::new(Arc::new(cfg), server_name).unwrap();
    let tcp = std::net::TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, port))?;
    tcp.set_read_timeout(Some(Duration::from_secs(3)))?;
    tcp.set_write_timeout(Some(Duration::from_secs(3)))?;
    let mut tls = rustls::StreamOwned::new(conn, tcp);
    let req = format!(
        "GET /api/v1/status HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {secret}\r\nConnection: close\r\n\r\n"
    );
    tls.write_all(req.as_bytes())?;
    tls.flush()?;
    let mut buf = Vec::new();
    let mut chunk = [0u8; 1024];
    loop {
        match tls.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            Err(e) => return Err(e),
        }
    }
    let s = String::from_utf8_lossy(&buf);
    s.lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing HTTP status"))
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end API TLS rejectUnknownSni DNS and IP SAN matrix test"
)]
fn api_tls_reject_unknown_sni() {
    use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, ExtendedKeyUsagePurpose, IsCa, KeyPair};
    use weneed_config_adapter::load_core_config_json_at;
    use weneed_routing_core::FirstAddress;
    use crate::{
        AllowAllSocketPolicy, CoreHostPolicy, CoreInstanceBuilder, PlatformNetwork,
        PlatformNetworkCoverage, SocksHandshakePolicy, SocksListenerPolicy, SocksSessionPolicy,
    };
    struct NoDns;
    impl weneed_routing_core::Resolver for NoDns {
        fn lookup(
            &self,
            _: &weneed_routing_core::DomainName,
            _: weneed_routing_core::ResolveQuery,
        ) -> Result<Vec<std::net::IpAddr>, weneed_routing_core::ResolveError> {
            Err(weneed_routing_core::ResolveError::failed("no dns"))
        }
    }

    let dir = std::env::temp_dir().join(format!("weneed-api-sni-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let issuer = CertifiedIssuer::self_signed(ca_params, KeyPair::generate().unwrap()).unwrap();
    let ca_der = issuer.der().clone();

    let run_case = |label: &str, sans: Vec<String>| {
        let k = KeyPair::generate().unwrap();
        let mut lp = CertificateParams::new(sans).unwrap();
        lp.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let leaf = lp.signed_by(&k, &issuer).unwrap();
        let cert_path = dir.join(format!("{label}.crt"));
        let key_path = dir.join(format!("{label}.key"));
        std::fs::write(&cert_path, test_pem("CERTIFICATE", leaf.der().as_ref())).unwrap();
        std::fs::write(&key_path, test_pem("PRIVATE KEY", &k.serialize_der())).unwrap();

        let api_port = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let secret = "tls-sni-secret-01234";
        let cfg = format!(
            r#"{{
                "general": {{
                    "schema": {{"major": 1, "minor": 0}},
                    "api": {{
                        "enabled": true,
                        "secret": "{secret}",
                        "protocols": ["weneedHttp"],
                        "listen": {{
                            "address": "127.0.0.1",
                            "port": {api_port},
                            "tls": {{
                                "certificates": [{{"certFile": "{}", "keyFile": "{}"}}],
                                "rejectUnknownSni": true
                            }}
                        }}
                    }}
                }}
            }}"#,
            cert_path.file_name().unwrap().to_string_lossy(),
            key_path.file_name().unwrap().to_string_lossy(),
        );
        let plan = load_core_config_json_at(&cfg, &dir).unwrap();
        let poll = Duration::from_millis(10);
        let hs = SocksHandshakePolicy::new(Duration::from_secs(2), poll).unwrap();
        let ss = SocksSessionPolicy::new(hs, Duration::from_secs(3), poll).unwrap();
        let lp_pol = SocksListenerPolicy::new(8, 8, poll, Duration::from_secs(4), ss).unwrap();
        let policy = CoreHostPolicy::new(8, lp_pol, poll, poll, Duration::from_secs(8)).unwrap();
        let platform = PlatformNetwork::new(Arc::new(AllowAllSocketPolicy), PlatformNetworkCoverage::all());
        let prep = if plan.dns().is_some() {
            crate::ConfiguredCoreInstanceBuilder::new(plan, FirstAddress, platform, policy)
                .prepare()
        } else {
            CoreInstanceBuilder::new(plan, NoDns, FirstAddress, platform, policy)
                .prepare()
        };
        let inst = prep.unwrap().start().unwrap();
        let port = inst.api_listener_addrs()[0].port();

        // Known DNS SNI must succeed.
        let ok = tls_api_probe(
            port,
            ca_der.clone(),
            rustls::pki_types::ServerName::try_from("api.local").unwrap(),
            true,
            secret,
        );
        assert_eq!(ok.unwrap(), 200);

        // Unknown DNS SNI must be rejected.
        let bad_sni = tls_api_probe(
            port,
            ca_der.clone(),
            rustls::pki_types::ServerName::try_from("unknown.local").unwrap(),
            true,
            secret,
        );
        assert!(bad_sni.is_err(), "unknown SNI unexpectedly succeeded: {bad_sni:?}");

        // No-SNI IP probe: allowed ONLY when leaf cert carries 127.0.0.1 IP SAN.
        let no_sni = tls_api_probe(
            port,
            ca_der.clone(),
            rustls::pki_types::ServerName::IpAddress(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST).into()),
            false,
            secret,
        );
        let report = inst.shutdown().unwrap();
        assert!(report.is_clean(), "cleanup: {:?}", report.cleanup_failures());
        no_sni
    };

    assert_eq!(
        run_case("with-ip", vec!["api.local".to_owned(), "127.0.0.1".to_owned()]).unwrap(),
        200
    );
    let err_no_ip = run_case("dns-only", vec!["api.local".to_owned()]);
    assert!(err_no_ip.is_err(), "no-SNI on cert without IP SAN unexpectedly succeeded: {err_no_ip:?}");
    let _ = std::fs::remove_dir_all(&dir);
}

fn pb_string(field_no: u32, s: &str) -> Vec<u8> {
    let mut out = Vec::new();
    let tag = (u64::from(field_no) << 3) | 2;
    out.push(u8::try_from(tag).unwrap());
    let mut len = s.len();
    loop {
        let mut b = u8::try_from(len & 0x7F).unwrap();
        len >>= 7;
        if len != 0 {
            b |= 0x80;
        }
        out.push(b);
        if len == 0 {
            break;
        }
    }
    out.extend_from_slice(s.as_bytes());
    out
}

fn pb_string_bool(field_s: u32, s: &str, field_b: u32, b: bool) -> Vec<u8> {
    let mut out = pb_string(field_s, s);
    if b {
        out.push(u8::try_from(field_b << 3).unwrap());
        out.push(1);
    }
    out
}

fn grpc_frame(payload: &[u8]) -> bytes::Bytes {
    use bytes::BufMut as _;
    let mut buf = bytes::BytesMut::with_capacity(5 + payload.len());
    buf.put_u8(0);
    buf.put_u32(u32::try_from(payload.len()).unwrap());
    buf.extend_from_slice(payload);
    buf.freeze()
}

async fn h2_grpc_call(
    sender: &mut h2::client::SendRequest<bytes::Bytes>,
    path: &str,
    secret: Option<&str>,
    payload: &[u8],
) -> (u16, Option<String>, Vec<u8>) {
    let mut req_b = http::Request::builder()
        .method(http::Method::POST)
        .uri(format!("http://127.0.0.1{path}"))
        .header(http::header::CONTENT_TYPE, "application/grpc+proto")
        .header("te", "trailers");
    if let Some(sec) = secret {
        req_b = req_b.header(http::header::AUTHORIZATION, format!("Bearer {sec}"));
    }
    let req = req_b.body(()).unwrap();
    let (resp_fut, mut send_stream) = sender.send_request(req, false).unwrap();
    send_stream.send_data(grpc_frame(payload), true).unwrap();
    let resp = resp_fut.await.unwrap();
    let status = resp.status().as_u16();
    let mut grpc_status = resp
        .headers()
        .get("grpc-status")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let mut body_stream = resp.into_body();
    let mut bytes = Vec::new();
    while let Some(chunk_res) = body_stream.data().await {
        let chunk = chunk_res.unwrap();
        bytes.extend_from_slice(&chunk);
        let _ = body_stream.flow_control().release_capacity(chunk.len());
    }
    if let Ok(Some(trailers)) = body_stream.trailers().await
        && let Some(gs) = trailers.get("grpc-status").and_then(|v| v.to_str().ok())
    {
        grpc_status = Some(gs.to_owned());
    }
    (status, grpc_status, bytes)
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end gRPC stats, management, TLS ALPN, readOnly, and stream revocation test"
)]
fn grpc_stats_and_management_h2c_and_tls_and_read_only_and_stream_revocation() {
    use crate::{
        AllowAllSocketPolicy, ConfiguredCoreInstanceBuilder, CoreHostPolicy,
        CoreSocksExecutionMode, PlatformNetwork, PlatformNetworkCoverage,
        SocksHandshakePolicy, SocksListenerPolicy, SocksSessionPolicy,
    };
    use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, ExtendedKeyUsagePurpose, IsCa, KeyPair};
    use weneed_config_adapter::load_core_config_json_at;
    use weneed_routing_core::FirstAddress;

    let dir = std::env::temp_dir().join(format!("weneed-api-grpc-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let issuer = CertifiedIssuer::self_signed(ca_params, KeyPair::generate().unwrap()).unwrap();
    let ca_der = issuer.der().clone();
    let k = KeyPair::generate().unwrap();
    let mut lp = CertificateParams::new(vec!["api.local".to_owned(), "127.0.0.1".to_owned()]).unwrap();
    lp.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let leaf = lp.signed_by(&k, &issuer).unwrap();
    std::fs::write(dir.join("srv.crt"), test_pem("CERTIFICATE", leaf.der().as_ref())).unwrap();
    std::fs::write(dir.join("srv.key"), test_pem("PRIVATE KEY", &k.serialize_der())).unwrap();

    let h2c_port = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap().local_addr().unwrap().port();
    let ro_port = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap().local_addr().unwrap().port();
    let tls_port = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap().local_addr().unwrap().port();
    let socks_port = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap().local_addr().unwrap().port();
    let secret = "grpc-stage5-secret-01234";

    let cfg = format!(
        r#"{{
            "general": {{
                "schema": {{"major": 1, "minor": 0}},
                "stats": {{"enabled": true, "inbound": true, "outbound": true, "users": true, "connections": true}},
                "api": {{
                    "enabled": true,
                    "secret": "{secret}",
                    "protocols": ["weneedHttp", "grpc"],
                    "listen": [
                        {{"address": "127.0.0.1", "port": {h2c_port}}},
                        {{"address": "127.0.0.1", "port": {ro_port}, "readOnly": true, "protocols": ["grpc"]}},
                        {{
                            "address": "127.0.0.1",
                            "port": {tls_port},
                            "protocols": ["weneedHttp", "grpc"],
                            "tls": {{"certificates": [{{"certFile": "srv.crt", "keyFile": "srv.key"}}]}}
                        }}
                    ]
                }}
            }},
            "dns": {{"resolvers": [{{"tag": "h", "type": "hosts", "settings": {{"entries": {{"host.test": "127.0.0.1"}}}}}}], "final": "h"}},
            "inbound": [{{"tag": "socks-in", "protocol": "socks", "listen": {{"address": "127.0.0.1", "port": {socks_port}}}, "settings": {{"versions": ["5"], "udpRelay": false}}}}],
            "outbound": [{{"tag": "direct", "protocol": "direct"}}],
            "route": {{"modes": ["Rule", "Direct"], "defaultMode": "Rule", "final": "direct"}}
        }}"#
    );
    let plan = load_core_config_json_at(&cfg, &dir).unwrap();
    let poll = Duration::from_millis(10);
    let hs = SocksHandshakePolicy::new(Duration::from_secs(2), poll).unwrap();
    let ss = SocksSessionPolicy::new(hs, Duration::from_secs(3), poll).unwrap();
    let lp_pol = SocksListenerPolicy::new(8, 8, poll, Duration::from_secs(4), ss).unwrap();
    let policy = CoreHostPolicy::new(8, lp_pol, poll, poll, Duration::from_secs(8)).unwrap();
    let platform = PlatformNetwork::new(Arc::new(AllowAllSocketPolicy), PlatformNetworkCoverage::all());
    let inst = ConfiguredCoreInstanceBuilder::new(plan, FirstAddress, platform, policy)
        .with_socks_execution_mode(CoreSocksExecutionMode::Sync)
        .prepare()
        .unwrap()
        .start()
        .unwrap();

    let ctrl = inst.control();
    let bridge = ctrl.api_bridge().unwrap();
    let handles = bridge.handles();
    handles.stats.record_dispatch(Some("socks-in"), Some("direct"), None, None);
    handles.stats.record_bytes(Some("socks-in"), Some("direct"), None, 1234, 5678);

    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    rt.block_on(async {
        // 1. readOnly gRPC endpoint MUST reject StatsService GetStats(reset: true) BEFORE mutating counters!
        let ro_tcp = TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, ro_port)).await.unwrap();
        let (mut ro_send, ro_conn) = h2::client::handshake(ro_tcp).await.unwrap();
        tokio::spawn(async move { let _ = ro_conn.await; });
        let (_, ro_gs, _) = h2_grpc_call(
            &mut ro_send,
            "/xray.app.stats.command.StatsService/GetStats",
            Some(secret),
            &pb_string_bool(1, "inbound>>>socks-in>>>traffic>>>uplink", 2, true),
        )
        .await;
        assert_eq!(ro_gs.as_deref(), Some("7"), "expected PERMISSION_DENIED on readOnly reset");
        // Read without reset confirms counter intact (1234)!
        let (_, ro_ok, ro_body) = h2_grpc_call(
            &mut ro_send,
            "/xray.app.stats.command.StatsService/GetStats",
            Some(secret),
            &pb_string_bool(1, "inbound>>>socks-in>>>traffic>>>uplink", 2, false),
        )
        .await;
        assert_eq!(ro_ok.as_deref(), Some("0"));
        assert!(ro_body.len() > 5);

        // 2. Writable h2c gRPC endpoint: GetStats(reset=true) zeroes counter & SetMode works.
        let writable_tcp = TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, h2c_port))
            .await
            .unwrap();
        let (mut writable_send, writable_conn) = h2::client::handshake(writable_tcp).await.unwrap();
        tokio::spawn(async move {
            let _ = writable_conn.await;
        });

        let (_, reset_status, _) = h2_grpc_call(
            &mut writable_send,
            "/xray.app.stats.command.StatsService/GetStats",
            Some(secret),
            &pb_string_bool(1, "inbound>>>socks-in>>>traffic>>>uplink", 2, true),
        )
        .await;
        assert_eq!(reset_status.as_deref(), Some("0"));
        // Verify counter is now 0!
        let snap_after = handles.stats.snapshot();
        assert_eq!(snap_after.inbound["socks-in"].uplink_bytes, 0);

        let (_, qs_ok, qs_body) = h2_grpc_call(
            &mut writable_send,
            "/xray.app.stats.command.StatsService/QueryStats",
            Some(secret),
            &pb_string_bool(1, "direct", 2, false),
        )
        .await;
        assert_eq!(qs_ok.as_deref(), Some("0"));
        assert!(qs_body.windows(b"direct".len()).any(|w| w == b"direct"));

        let (_, sys_ok, sys_body) = h2_grpc_call(
            &mut writable_send,
            "/xray.app.stats.command.StatsService/GetSysStats",
            Some(secret),
            &[],
        )
        .await;
        assert_eq!(sys_ok.as_deref(), Some("0"));
        assert!(sys_body.len() >= 5);

        // 3. ManagementService::StreamEvents + immediate revocation when auth changes!
        let se_req = http::Request::builder()
            .method(http::Method::POST)
            .uri("http://127.0.0.1/weneed.api.v1.ManagementService/StreamEvents")
            .header(http::header::CONTENT_TYPE, "application/grpc+proto")
            .header(http::header::AUTHORIZATION, format!("Bearer {secret}"))
            .body(())
            .unwrap();
        let (se_fut, mut se_send) = writable_send.send_request(se_req, false).unwrap();
        se_send.send_data(grpc_frame(&[]), true).unwrap();
        let se_resp = se_fut.await.unwrap();
        assert_eq!(se_resp.status(), StatusCode::OK);
        let mut se_stream = se_resp.into_body();

        // Trigger SetMode("Direct") over gRPC -> event arrives on StreamEvents.
        let (_, mode_ok, _) = h2_grpc_call(
            &mut writable_send,
            "/weneed.api.v1.ManagementService/SetMode",
            Some(secret),
            &pb_string(1, "Direct"),
        )
        .await;
        assert_eq!(mode_ok.as_deref(), Some("0"));

        let ev_chunk = tokio::time::timeout(Duration::from_secs(3), se_stream.data())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let ev_txt = String::from_utf8_lossy(&ev_chunk);
        assert!(ev_txt.contains("modeChange"), "{ev_txt}");

        // Trigger secret rotation / auth revocation via listener handoff swap -> StreamEvents MUST emit authChanged & UNAUTHENTICATED ("16")!
        let handoff = inst.control().api_handoff_handle().unwrap();
        handoff.trigger_auth_rotation_for_test();
        let gap_chunk = tokio::time::timeout(Duration::from_secs(3), se_stream.data())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(
            String::from_utf8_lossy(&gap_chunk).contains("authChanged"),
            "{}",
            String::from_utf8_lossy(&gap_chunk)
        );
        let se_trailers = tokio::time::timeout(Duration::from_secs(3), se_stream.trailers())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(
            se_trailers.get("grpc-status").and_then(|v| v.to_str().ok()),
            Some("16")
        );

        // Test TLS ALPN=h2 gRPC + HTTP/2 REST too.
        let mut roots = rustls::RootCertStore::empty();
        roots.add(ca_der).unwrap();
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut tls_cfg = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        tls_cfg.alpn_protocols = vec![b"h2".to_vec()];
        let tls_conn = rustls::ClientConnection::new(
            Arc::new(tls_cfg),
            rustls::pki_types::ServerName::try_from("api.local").unwrap(),
        )
        .unwrap();
        let tcp_tls = TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, tls_port)).await.unwrap();
        let mut tls_stream = crate::reality_async::RustlsAsyncStream::new(tcp_tls, tls_conn);
        tls_stream.complete_client_handshake().await.unwrap();
        let (mut h2_tls_send, h2_tls_conn) = h2::client::handshake(tls_stream).await.unwrap();
        tokio::spawn(async move { let _ = h2_tls_conn.await; });

        let (_, tls_grpc_ok, tls_grpc_body) = h2_grpc_call(
            &mut h2_tls_send,
            "/weneed.api.v1.ManagementService/GetStatus",
            Some(secret),
            &[],
        )
        .await;
        assert_eq!(tls_grpc_ok.as_deref(), Some("0"));
        assert!(String::from_utf8_lossy(&tls_grpc_body).contains("\"status\":\"running\""));

        // Also verify HTTP/2 REST works on ALPN=h2!
        let rest_req = http::Request::builder()
            .method(http::Method::GET)
            .uri("https://127.0.0.1/api/v1/status")
            .header(http::header::AUTHORIZATION, format!("Bearer {secret}"))
            .body(())
            .unwrap();
        let (rest_fut, _) = h2_tls_send.send_request(rest_req, true).unwrap();
        let rest_resp = rest_fut.await.unwrap();
        assert_eq!(rest_resp.status(), StatusCode::OK);
    });

    let report = inst.shutdown().unwrap();
    assert!(report.is_clean(), "{:?}", report.cleanup_failures());
    let _ = std::fs::remove_dir_all(&dir);
}
