// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::fs;
use std::io::{self, Read as _, Write as _};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64ct::{Base64, Encoding};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::server::WebPkiClientVerifier;
use rustls::{RootCertStore, ServerConfig, ServerConnection, StreamOwned};
use serde_json::{Value, json};
use weneed_config_adapter::{CoreConfigPlan, parse_native_config_json};
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::{Condition, FirstAddress, Host, LiveRuleSet, MatchTarget, Network, Truth};

use crate::config_driven_dns::state_store::{read_safety_anchor, sha256_bytes};
use crate::rule_set_fetcher::{CachedFetchMetadata, FetchError, FetchOutcome, fetch_group};
use crate::rule_set_manager::{PreparedRuleSets, RuleSetManager};
use crate::{
    AllowAllSocketPolicy, ConfiguredCoreInstanceBuilder, CoreHostPolicy, PlatformNetwork,
    PlatformNetworkCoverage, PlatformNetworkPurpose, SocksHandshakePolicy, SocksListenerPolicy,
    SocksSessionPolicy,
};

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(label: &str) -> Self {
        static SEQ: AtomicUsize = AtomicUsize::new(0);
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "weneed-rs-runtime-test-{label}-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn core_policy() -> CoreHostPolicy {
    let poll = Duration::from_millis(5);
    let handshake = SocksHandshakePolicy::new(Duration::from_secs(5), poll).unwrap();
    let session = SocksSessionPolicy::new(handshake, Duration::from_secs(10), poll).unwrap();
    let listener = SocksListenerPolicy::new(16, 16, poll, Duration::from_secs(3), session).unwrap();
    CoreHostPolicy::new(2, listener, poll, poll, Duration::from_secs(5)).unwrap()
}

fn test_platform() -> PlatformNetwork {
    let coverage = PlatformNetworkCoverage::none()
        .with(PlatformNetworkPurpose::FreedomTcp)
        .with(PlatformNetworkPurpose::RealityTcp);
    #[cfg(feature = "experimental-vless-raw-async")]
    let coverage = coverage
        .with(PlatformNetworkPurpose::VlessRawTcp)
        .with(PlatformNetworkPurpose::VmessRawTcp)
        .with(PlatformNetworkPurpose::TrojanRawTcp)
        .with(PlatformNetworkPurpose::ShadowsocksRawTcp);
    #[cfg(feature = "transport-anytls")]
    let coverage = coverage.with(PlatformNetworkPurpose::AnyTlsTcp);
    #[cfg(feature = "transport-hysteria2")]
    let coverage = coverage.with(PlatformNetworkPurpose::Hysteria2Udp);
    #[cfg(feature = "transport-tuic")]
    let coverage = coverage.with(PlatformNetworkPurpose::TuicUdp);
    #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
    let coverage = coverage.with(PlatformNetworkPurpose::VlessQuicUdp);
    PlatformNetwork::new(Arc::new(AllowAllSocketPolicy), coverage)
}

fn free_loopback_port() -> u16 {
    crate::test_ports::free_v4_tcp_port()
}

fn socks_inbound(tag: &str, port: u16, extra_listen: Option<Value>) -> Value {
    let mut listen = json!({"address": "127.0.0.1", "port": port});
    if let Some(Value::Object(map)) = extra_listen
        && let Some(obj) = listen.as_object_mut()
    {
        for (k, v) in map {
            obj.insert(k, v);
        }
    }
    json!({
        "tag": tag,
        "protocol": "socks",
        "listen": listen,
        "settings": {"versions": ["5"], "udpRelay": false}
    })
}

#[derive(Clone, Debug)]
struct RecordedHttpRequest {
    path: String,
    headers: Vec<(String, String)>,
    peer_client_cert_present: bool,
}

#[derive(Clone)]
struct ScriptedHttpResponse {
    status: u16,
    reason: &'static str,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl ScriptedHttpResponse {
    fn ok(body: &[u8], etag: Option<&str>, last_modified: Option<&str>) -> Self {
        let mut headers = Vec::new();
        if let Some(etag) = etag {
            headers.push(("ETag".to_owned(), etag.to_owned()));
        }
        if let Some(lm) = last_modified {
            headers.push(("Last-Modified".to_owned(), lm.to_owned()));
        }
        Self {
            status: 200,
            reason: "OK",
            headers,
            body: body.to_vec(),
        }
    }

    fn not_modified() -> Self {
        Self {
            status: 304,
            reason: "Not Modified",
            headers: Vec::new(),
            body: Vec::new(),
        }
    }

    fn redirect(location: String) -> Self {
        Self {
            status: 302,
            reason: "Found",
            headers: vec![("Location".to_owned(), location)],
            body: Vec::new(),
        }
    }
}

struct LoopbackHttpServer {
    addr: SocketAddr,
    requests: Arc<Mutex<Vec<RecordedHttpRequest>>>,
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl LoopbackHttpServer {
    fn spawn<F>(tls: Option<Arc<ServerConfig>>, handler: F) -> Self
    where
        F: Fn(&RecordedHttpRequest) -> ScriptedHttpResponse + Send + Sync + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let requests_clone = Arc::clone(&requests);
        let stop = Arc::new(AtomicBool::new(false));
        let stop_clone = Arc::clone(&stop);
        let handler = Arc::new(handler);

        let thread = std::thread::Builder::new()
            .name("test-http-srv".to_owned())
            .spawn(move || {
                while !stop_clone.load(Ordering::Acquire) {
                    match listener.accept() {
                        Ok((tcp, _)) => {
                            let _ = tcp.set_nonblocking(false);
                            let _ = tcp.set_read_timeout(Some(Duration::from_secs(5)));
                            let _ = tcp.set_write_timeout(Some(Duration::from_secs(5)));
                            let handler = Arc::clone(&handler);
                            let requests = Arc::clone(&requests_clone);
                            let tls = tls.clone();
                            std::thread::spawn(move || {
                                let _ = serve_one_connection(
                                    tcp,
                                    tls,
                                    &requests,
                                    handler.as_ref(),
                                );
                            });
                        }
                        Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                            std::thread::sleep(Duration::from_millis(10));
                        }
                        Err(_) => break,
                    }
                }
            })
            .unwrap();

        Self {
            addr,
            requests,
            stop,
            thread: Some(thread),
        }
    }

    fn url(&self, scheme: &str, path: &str) -> String {
        format!("{scheme}://{}{path}", self.addr)
    }

    fn requests(&self) -> Vec<RecordedHttpRequest> {
        self.requests.lock().unwrap().clone()
    }
}

impl Drop for LoopbackHttpServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

fn serve_one_connection(
    mut tcp: TcpStream,
    tls: Option<Arc<ServerConfig>>,
    requests: &Mutex<Vec<RecordedHttpRequest>>,
    handler: &dyn Fn(&RecordedHttpRequest) -> ScriptedHttpResponse,
) -> io::Result<()> {
    if let Some(cfg) = tls {
        let mut conn = ServerConnection::new(cfg).map_err(io::Error::other)?;
        while conn.is_handshaking() {
            let _ = conn.complete_io(&mut tcp)?;
        }
        let peer_cert_present = conn
            .peer_certificates()
            .is_some_and(|certs| !certs.is_empty());
        let mut stream = StreamOwned::new(conn, tcp);
        handle_http_io(&mut stream, peer_cert_present, requests, handler)
    } else {
        handle_http_io(&mut tcp, false, requests, handler)
    }
}

fn handle_http_io<S: io::Read + io::Write>(
    stream: &mut S,
    peer_cert_present: bool,
    requests: &Mutex<Vec<RecordedHttpRequest>>,
    handler: &dyn Fn(&RecordedHttpRequest) -> ScriptedHttpResponse,
) -> io::Result<()> {
    use std::fmt::Write as _;
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let head_end = loop {
        let n = stream.read(&mut tmp)?;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        if buf.len() > 64 * 1024 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "oversized header"));
        }
    };
    let head = std::str::from_utf8(&buf[..head_end]).map_err(io::Error::other)?;
    let mut lines = head.split("\r\n");
    let req_line = lines.next().unwrap_or("");
    let path = req_line.split_whitespace().nth(1).unwrap_or("/").to_owned();
    let mut headers = Vec::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.push((k.trim().to_ascii_lowercase(), v.trim().to_owned()));
        }
    }
    let rec = RecordedHttpRequest {
        path,
        headers,
        peer_client_cert_present: peer_cert_present,
    };
    requests.lock().unwrap().push(rec.clone());
    let resp = handler(&rec);
    let mut wire = format!(
        "HTTP/1.1 {} {}\r\nContent-Length: {}\r\nConnection: close\r\n",
        resp.status,
        resp.reason,
        resp.body.len()
    );
    for (k, v) in resp.headers {
        let _ = write!(wire, "{k}: {v}\r\n");
    }
    wire.push_str("\r\n");
    stream.write_all(wire.as_bytes())?;
    if !resp.body.is_empty() {
        stream.write_all(&resp.body)?;
    }
    stream.flush()?;
    Ok(())
}

fn pem_encode(label: &str, der: &[u8]) -> String {
    use std::fmt::Write as _;

    let b64 = Base64::encode_string(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).unwrap());
        out.push('\n');
    }
    let _ = writeln!(out, "-----END {label}-----");
    out
}

struct GeneratedTlsBundle {
    ca_cert_der: CertificateDer<'static>,
    ca_cert_pem: String,
    srv_cert_der: CertificateDer<'static>,
    srv_key_der: Vec<u8>,
    cli_cert_pem: String,
    cli_key_pem: String,
}

fn generate_ca_and_leaf_certs() -> GeneratedTlsBundle {
    use rcgen::{
        BasicConstraints, CertificateParams, CertifiedIssuer, ExtendedKeyUsagePurpose, IsCa,
        KeyPair, KeyUsagePurpose,
    };
    let mut ca = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let issuer =
        CertifiedIssuer::self_signed(ca, KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap()).unwrap();
    let ca_cert_der = issuer.der().clone();
    let ca_cert_pem = pem_encode("CERTIFICATE", ca_cert_der.as_ref());

    let mut srv_params = CertificateParams::new(vec!["127.0.0.1".to_owned()]).unwrap();
    srv_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let srv_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let srv_cert = srv_params.signed_by(&srv_key, &issuer).unwrap();

    let mut cli_params = CertificateParams::new(vec!["client.local".to_owned()]).unwrap();
    cli_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    let cli_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let cli_cert = cli_params.signed_by(&cli_key, &issuer).unwrap();

    GeneratedTlsBundle {
        ca_cert_der,
        ca_cert_pem,
        srv_cert_der: srv_cert.der().clone(),
        srv_key_der: srv_key.serialize_der(),
        cli_cert_pem: pem_encode("CERTIFICATE", cli_cert.der().as_ref()),
        cli_key_pem: pem_encode("PRIVATE KEY", &cli_key.serialize_der()),
    }
}

fn build_server_tls(
    server_cert: CertificateDer<'static>,
    server_key: Vec<u8>,
    optional_client_ca: Option<CertificateDer<'static>>,
) -> Arc<ServerConfig> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let builder = ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .unwrap();
    let mut cfg = if let Some(client_ca) = optional_client_ca {
        let mut roots = RootCertStore::empty();
        roots.add(client_ca).unwrap();
        let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider)
            .allow_unauthenticated()
            .build()
            .unwrap();
        builder
            .with_client_cert_verifier(verifier)
            .with_single_cert(
                vec![server_cert],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(server_key)),
            )
            .unwrap()
    } else {
        builder
            .with_no_client_auth()
            .with_single_cert(
                vec![server_cert],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(server_key)),
            )
            .unwrap()
    };
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Arc::new(cfg)
}

fn parse_plan(doc: &Value) -> CoreConfigPlan {
    parse_native_config_json(&doc.to_string()).unwrap()
}

fn target_ip(ip: Ipv4Addr) -> weneed_routing_core::Destination {
    weneed_routing_core::Destination::new(Network::Tcp, Host::Ip(IpAddr::V4(ip)), 443)
}

fn eval_live(live: &Arc<LiveRuleSet>, ip: Ipv4Addr) -> Truth {
    Condition::Live(Arc::clone(live)).evaluate(&MatchTarget::flow(&target_ip(ip)))
}

#[test]
fn rule_set_cold_start_cache_offline_restart_and_tamper_fallbacks() {
    let dir = TempDirGuard::new("cold");
    let state_dir = dir.path().join("state");
    let cache_path = dir.path().join("r1.cache.bin");
    let init_path = dir.path().join("r1.initial.txt");
    fs::write(&init_path, "203.0.113.0/24\n").unwrap();

    let server_v1 = LoopbackHttpServer::spawn(None, |_| {
        ScriptedHttpResponse::ok(
            b"198.51.100.0/24\n",
            Some("\"v1\""),
            Some("Mon, 01 Jan 2024 00:00:00 GMT"),
        )
    });
    let live_url = server_v1.url("http", "/r1.txt");
    let make_doc = |url: &str, include_init: bool| {
        let mut settings = json!({
            "url": url,
            "format": "textIp",
            "cachePath": cache_path.to_string_lossy(),
            "updateIntervalSecs": 0
        });
        if include_init {
            settings["initialPath"] = json!(init_path.to_string_lossy());
        }
        json!({
            "general": {
                "schema": {"major": 1, "minor": 0},
                "state": {"enabled": true, "dir": state_dir.to_string_lossy()}
            },
            "ruleSets": [{"tag": "r1", "type": "remote", "settings": settings}],
            "inbound": [socks_inbound("socks", 10881, None)],
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "route": {
                "final": "direct",
                "rules": [{"when": {"ruleSet": ["r1"]}, "action": {"type": "route", "outbound": "direct"}}]
            }
        })
    };

    // 1. Online cold start (no initialPath) writes HMAC key + cache inside profile dir.
    let plan = parse_plan(&make_doc(&live_url, false));
    let prepared = PreparedRuleSets::from_config(&plan, &test_platform(), None, None)
        .unwrap()
        .unwrap();
    let cancel = CancellationToken::new();
    let (mgr, _) = RuleSetManager::start(prepared, None, cancel.clone()).unwrap();
    let live = &plan.rule_sets().unwrap().remote_groups[0].declarations[0].live;
    assert_eq!(eval_live(live, Ipv4Addr::new(198, 51, 100, 7)), Truth::True);
    let snap = mgr.finish();
    assert_eq!(snap.cold_fetches, 1);
    let store = crate::config_driven_dns::state_store::open(
        plan.rule_sets().unwrap().state.as_ref().unwrap(),
    )
    .unwrap();
    assert!(store.directory().join("ruleset-hmac.key").is_file());
    drop(store);
    assert!(cache_path.is_file());
    assert_eq!(server_v1.requests().len(), 1);

    // 2. Stop server completely; restart with the exact same URL offline + initialPath still prefers Priority 1 HMAC cache!
    drop(server_v1);
    let plan2 = parse_plan(&make_doc(&live_url, true));
    let prepared2 = PreparedRuleSets::from_config(&plan2, &test_platform(), None, None)
        .unwrap()
        .unwrap();
    let (mgr2, _) = RuleSetManager::start(prepared2, None, cancel.clone()).unwrap();
    let live2 = &plan2.rule_sets().unwrap().remote_groups[0].declarations[0].live;
    assert_eq!(eval_live(live2, Ipv4Addr::new(198, 51, 100, 9)), Truth::True);
    assert_eq!(mgr2.finish().cold_cache_hits, 1);

    // 3. Flip a byte in cache -> tamper detected -> initialPath fallback kicks in offline.
    let mut cache_bytes = fs::read(&cache_path).unwrap();
    let idx = cache_bytes.len() - 40;
    cache_bytes[idx] ^= 0x5a;
    fs::write(&cache_path, &cache_bytes).unwrap();

    let plan3 = parse_plan(&make_doc(&live_url, true));
    let prepared3 = PreparedRuleSets::from_config(&plan3, &test_platform(), None, None)
        .unwrap()
        .unwrap();
    let (mgr3, warnings3) = RuleSetManager::start(prepared3, None, cancel.clone()).unwrap();
    let live3 = &plan3.rule_sets().unwrap().remote_groups[0].declarations[0].live;
    assert_eq!(eval_live(live3, Ipv4Addr::new(203, 0, 113, 42)), Truth::True);
    assert_eq!(eval_live(live3, Ipv4Addr::new(198, 51, 100, 9)), Truth::False);
    assert!(warnings3.iter().any(|w| w.contains("HMAC")));
    assert_eq!(mgr3.finish().cold_initial_fallbacks, 1);

    // 4. Without initialPath, tampered cache triggers online recovery & overwrites cache cleanly.
    let _ = fs::remove_file(&init_path);
    let server_v2 = LoopbackHttpServer::spawn(None, |_| {
        ScriptedHttpResponse::ok(b"192.0.2.0/24\n", Some("\"v2\""), None)
    });
    let plan4 = parse_plan(&make_doc(&server_v2.url("http", "/r1.txt"), false));
    let prepared4 = PreparedRuleSets::from_config(&plan4, &test_platform(), None, None)
        .unwrap()
        .unwrap();
    let (mgr4, _) = RuleSetManager::start(prepared4, None, cancel).unwrap();
    let live4 = &plan4.rule_sets().unwrap().remote_groups[0].declarations[0].live;
    assert_eq!(eval_live(live4, Ipv4Addr::new(192, 0, 2, 11)), Truth::True);
    assert_eq!(mgr4.finish().cold_fetches, 1);
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end conditional 304 final URI and path digest test"
)]
fn rule_set_conditional_304_respects_final_uri_and_path_digest() {
    let hit_count = Arc::new(AtomicUsize::new(0));
    let hit_clone = Arc::clone(&hit_count);
    let server = LoopbackHttpServer::spawn(None, move |req| {
        let has_inm = req
            .headers
            .iter()
            .any(|(k, v)| k == "if-none-match" && v == "\"etag-1\"");
        let n = hit_clone.fetch_add(1, Ordering::SeqCst);
        if n == 1 && has_inm {
            ScriptedHttpResponse::not_modified()
        } else {
            ScriptedHttpResponse::ok(
                b"198.51.100.0/24\n",
                Some("\"etag-1\""),
                Some("Tue, 02 Jan 2024 00:00:00 GMT"),
            )
        }
    });

    let plan = parse_plan(&json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "ruleSets": [{"tag": "r1", "type": "remote", "settings": {
            "url": server.url("http", "/list.txt"),
            "format": "textIp"
        }}],
        "inbound": [socks_inbound("socks", 10882, None)],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {
            "final": "direct",
            "rules": [{"when": {"ruleSet": ["r1"]}, "action": {"type": "route", "outbound": "direct"}}]
        }
    }));
    let group = &plan.rule_sets().unwrap().remote_groups[0];
    let platform = test_platform();
    let cancel = CancellationToken::new();

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let first = fetch_group(group, None, None, &platform, None, &cancel)
            .await
            .unwrap();
        let FetchOutcome::Fetched {
            final_uri,
            etag,
            last_modified,
            path_dns_digest,
            tls_auth_gen,
            payload,
        } = first
        else {
            panic!("expected 200 on initial fetch");
        };
        assert_eq!(payload, b"198.51.100.0/24\n");

        // Matching final_uri + path_dns_digest sends If-None-Match and receives 304.
        let second = fetch_group(
            group,
            None,
            None,
            &platform,
            Some(CachedFetchMetadata {
                final_uri: &final_uri,
                etag: etag.as_deref(),
                last_modified: last_modified.as_deref(),
                path_dns_digest,
                tls_auth_gen,
            }),
            &cancel,
        )
        .await
        .unwrap();
        assert_eq!(second, FetchOutcome::NotModified);

        // Changed final_uri must omit conditional headers (L04-05/L08-01).
        let _third = fetch_group(
            group,
            None,
            None,
            &platform,
            Some(CachedFetchMetadata {
                final_uri: "http://127.0.0.1:9999/other.txt",
                etag: etag.as_deref(),
                last_modified: last_modified.as_deref(),
                path_dns_digest,
                tls_auth_gen,
            }),
            &cancel,
        )
        .await
        .unwrap();

        // Changed path_dns_digest must omit conditional headers.
        let mut altered_digest = path_dns_digest;
        altered_digest[0] ^= 1;
        let _fourth = fetch_group(
            group,
            None,
            None,
            &platform,
            Some(CachedFetchMetadata {
                final_uri: &final_uri,
                etag: etag.as_deref(),
                last_modified: last_modified.as_deref(),
                path_dns_digest: altered_digest,
                tls_auth_gen,
            }),
            &cancel,
        )
        .await
        .unwrap();
    });

    let reqs = server.requests();
    assert_eq!(reqs.len(), 4);
    assert!(reqs[1].headers.iter().any(|(k, _)| k == "if-none-match"));
    assert!(
        reqs[2]
            .headers
            .iter()
            .all(|(k, _)| k != "if-none-match" && k != "if-modified-since")
    );
    assert!(
        reqs[3]
            .headers
            .iter()
            .all(|(k, _)| k != "if-none-match" && k != "if-modified-since")
    );
}

#[test]
fn rule_set_https_cross_origin_strips_secrets_and_rejects_downgrade() {
    let b1 = generate_ca_and_leaf_certs();
    let b2 = generate_ca_and_leaf_certs();

    let srv_b = LoopbackHttpServer::spawn(
        Some(build_server_tls(
            b2.srv_cert_der,
            b2.srv_key_der,
            Some(b1.ca_cert_der.clone()),
        )),
        |_| ScriptedHttpResponse::ok(b"203.0.113.0/24\n", None, None),
    );
    let plain_target = LoopbackHttpServer::spawn(None, |_| {
        ScriptedHttpResponse::ok(b"192.0.2.0/24\n", None, None)
    });

    let redirect_to_b = srv_b.url("https", "/final.txt");
    let downgrade_url = plain_target.url("http", "/downgrade.txt");
    let srv_a = LoopbackHttpServer::spawn(
        Some(build_server_tls(
            b1.srv_cert_der,
            b1.srv_key_der,
            Some(b1.ca_cert_der),
        )),
        move |req| {
            if req.path == "/start" {
                ScriptedHttpResponse::redirect(redirect_to_b.clone())
            } else {
                ScriptedHttpResponse::redirect(downgrade_url.clone())
            }
        },
    );

    let trust_pems = [&b1.ca_cert_pem, &b2.ca_cert_pem];
    let mk_group = |path: &str| {
        let plan = parse_plan(&json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "ruleSets": [{"tag": "sec", "type": "remote", "settings": {
                "url": srv_a.url("https", path),
                "format": "textIp",
                "headers": {"Authorization": "Bearer top-secret-token"},
                "tls": {
                    "trust": {"caCerts": trust_pems},
                    "clientCert": {"cert": b1.cli_cert_pem, "key": b1.cli_key_pem}
                }
            }}],
            "inbound": [socks_inbound("socks", 10883, None)],
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "route": {
                "final": "direct",
                "rules": [{"when": {"ruleSet": ["sec"]}, "action": {"type": "route", "outbound": "direct"}}]
            }
        }));
        plan.rule_sets().unwrap().remote_groups[0].clone()
    };

    let group_redirect = mk_group("/start");
    let group_downgrade = mk_group("/downgrade");
    let platform = test_platform();
    let cancel = CancellationToken::new();

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let out = fetch_group(&group_redirect, None, None, &platform, None, &cancel)
            .await
            .unwrap();
        let FetchOutcome::Fetched { payload, .. } = out else {
            panic!("expected fetched payload");
        };
        assert_eq!(payload, b"203.0.113.0/24\n");

        let err = fetch_group(&group_downgrade, None, None, &platform, None, &cancel)
            .await
            .unwrap_err();
        assert!(
            matches!(err, FetchError::InsecureRedirectDowngrade),
            "unexpected err: {err}"
        );
    });

    let reqs_a = srv_a.requests();
    let reqs_b = srv_b.requests();
    assert!(
        reqs_a[0]
            .headers
            .iter()
            .any(|(k, v)| k == "authorization" && v == "Bearer top-secret-token")
    );
    assert!(reqs_a[0].peer_client_cert_present);
    assert_eq!(reqs_b.len(), 1);
    assert!(reqs_b[0].headers.iter().all(|(k, _)| k != "authorization"));
    assert!(!reqs_b[0].peer_client_cert_present);
    assert!(plain_target.requests().is_empty());
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end rule-set safety shrink rejection and persisted anchor continuity test"
)]
fn rule_set_safety_reject_retains_deny_and_persists_anchor_across_restart() {
    let dir = TempDirGuard::new("safety");
    let state_dir = dir.path().join("state");
    let cache_path = dir.path().join("shared.cache.bin");

    let phase = Arc::new(AtomicUsize::new(0));
    let phase_srv = Arc::clone(&phase);
    let server = LoopbackHttpServer::spawn(None, move |_| {
        if phase_srv.load(Ordering::SeqCst) == 0 {
            ScriptedHttpResponse::ok(b"198.51.100.1\n198.51.100.2\n", Some("\"s1\""), None)
        } else {
            ScriptedHttpResponse::ok(b"198.51.100.1\n198.51.100.3\n", Some("\"s2\""), None)
        }
    });

    let build_doc = || {
        json!({
            "general": {
                "schema": {"major": 1, "minor": 0},
                "state": {"enabled": true, "dir": state_dir.to_string_lossy()}
            },
            "ruleSets": [{"tag": "shared", "type": "remote", "settings": {
                "url": server.url("http", "/shared.txt"),
                "format": "textIp",
                "cachePath": cache_path.to_string_lossy(),
                "updateIntervalSecs": 1
            }}],
            "inbound": [socks_inbound("socks", 10884, Some(json!({
                "accessControl": {
                    "allowIps": [
                        "127.0.0.1",
                        {"ruleSet": "shared", "allowedIpBounds": ["198.51.100.0/24"]}
                    ]
                }
            })))],
            "outbound": [{
                "tag": "direct",
                "protocol": "direct",
                "settings": {
                    "egressFilter": {
                        "defaultAction": "allow",
                        "rules": [{
                            "action": "deny",
                            "ruleSets": [{"ruleSet": "shared", "allowRemoteShrink": false}]
                        }]
                    }
                }
            }],
            "route": {
                "final": "direct",
                "rules": [{"when": {"ruleSet": ["shared"]}, "action": {"type": "route", "outbound": "direct"}}]
            }
        })
    };

    let plan = parse_plan(&build_doc());
    let prepared = PreparedRuleSets::from_config(&plan, &test_platform(), None, None)
        .unwrap()
        .unwrap();
    let cancel = CancellationToken::new();
    let (mgr, _) = RuleSetManager::start(prepared, None, cancel.clone()).unwrap();

    let egress = plan.outbounds()[0].egress_filter().unwrap();
    let acl = plan.inbounds()[0].access_control().unwrap();
    let live_routing = &plan.rule_sets().unwrap().remote_groups[0].declarations[0].live;

    assert!(!egress.allows(
        Network::Tcp,
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2)), 443)
    ));
    assert!(acl.allows(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2))));
    assert_eq!(eval_live(live_routing, Ipv4Addr::new(198, 51, 100, 2)), Truth::True);

    // Flip server to drop .2 and add .3, then wait for background refresh.
    phase.store(1, Ordering::SeqCst);
    let deadline = Instant::now() + Duration::from_secs(6);
    while Instant::now() < deadline {
        if eval_live(live_routing, Ipv4Addr::new(198, 51, 100, 3)) == Truth::True {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }

    // Routing LiveRuleSet & allow ACL advance cleanly to {.1, .3}.
    assert_eq!(eval_live(live_routing, Ipv4Addr::new(198, 51, 100, 3)), Truth::True);
    assert_eq!(eval_live(live_routing, Ipv4Addr::new(198, 51, 100, 2)), Truth::False);
    assert!(acl.allows(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 3))));
    assert!(!acl.allows(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2))));

    // Strict deny consumer atomically rejects shrink and retains {.1, .2}.
    assert!(!egress.allows(
        Network::Tcp,
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2)), 443)
    ));
    assert!(egress.allows(
        Network::Tcp,
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 3)), 443)
    ));

    let snap = mgr.finish();
    assert!(snap.safety_rejects >= 1);

    // L04-04 anchor continuity: persisted deny anchor stays bound to v1 sha inside profile dir; ACL anchor updated to v2 sha.
    let store = crate::config_driven_dns::state_store::open(
        plan.rule_sets().unwrap().state.as_ref().unwrap(),
    )
    .unwrap();
    let profile_dir = store.directory().to_path_buf();
    let hmac_key =
        crate::config_driven_dns::state_store::HmacKey::load_or_create(&profile_dir).unwrap();
    let v1_sha = sha256_bytes(b"198.51.100.1\n198.51.100.2\n");
    let v2_sha = sha256_bytes(b"198.51.100.1\n198.51.100.3\n");
    let consumers = &plan.rule_sets().unwrap().remote_groups[0].declarations[0].safety_consumers;
    let deny_ref = consumers
        .iter()
        .find_map(|c| c.ref_identity().filter(|id| id.contains("outbound")))
        .unwrap();
    let acl_ref = consumers
        .iter()
        .find_map(|c| c.ref_identity().filter(|id| id.contains("inbound")))
        .unwrap();
    let anchored_deny = read_safety_anchor(&hmac_key, &profile_dir, deny_ref, &v1_sha).unwrap();
    assert!(anchored_deny.contains(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2))));
    let anchored_acl = read_safety_anchor(&hmac_key, &profile_dir, acl_ref, &v2_sha).unwrap();
    assert!(anchored_acl.contains(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 3))));
    let wrong_sha = sha256_bytes(b"wrong");
    assert!(read_safety_anchor(&hmac_key, &profile_dir, deny_ref, &wrong_sha).is_none());
    drop(store);
}

#[test]
fn rule_set_local_auto_reload_updates_and_preserves_on_invalid_or_oversized() {
    let dir = TempDirGuard::new("local");
    let local_path = dir.path().join("local-ips.txt");
    fs::write(&local_path, "198.51.100.0/24\n").unwrap();

    let plan = parse_plan(&json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "ruleSets": [{"tag": "loc", "type": "local", "settings": {
            "path": local_path.to_string_lossy(),
            "format": "textIp",
            "maxSizeBytes": 128,
            "autoReload": true
        }}],
        "inbound": [socks_inbound("socks", 10885, None)],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {
            "final": "direct",
            "rules": [{"when": {"ruleSet": ["loc"]}, "action": {"type": "route", "outbound": "direct"}}]
        }
    }));

    let prepared = PreparedRuleSets::from_config(&plan, &test_platform(), None, None)
        .unwrap()
        .unwrap();
    let cancel = CancellationToken::new();
    let (mgr, _) = RuleSetManager::start(prepared, None, cancel).unwrap();
    let live = Arc::clone(&plan.rule_sets().unwrap().local_reloads[0].live);
    assert_eq!(eval_live(&live, Ipv4Addr::new(198, 51, 100, 5)), Truth::True);

    // Invalid syntax edit must keep 198.51.100.5 alive.
    fs::write(&local_path, "definitely-not-an-ip-cidr-entry-invalid\n").unwrap();
    std::thread::sleep(Duration::from_millis(800));
    assert_eq!(eval_live(&live, Ipv4Addr::new(198, 51, 100, 5)), Truth::True);

    // Oversized edit (> 128 bytes) must keep 198.51.100.5 alive.
    let big = "192.0.2.0/24\n".repeat(30);
    assert!(big.len() > 128);
    fs::write(&local_path, big).unwrap();
    std::thread::sleep(Duration::from_millis(800));
    assert_eq!(eval_live(&live, Ipv4Addr::new(198, 51, 100, 5)), Truth::True);

    // Valid edit updates atomically to 203.0.113.0/24.
    fs::write(&local_path, "203.0.113.0/24\n").unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if eval_live(&live, Ipv4Addr::new(203, 0, 113, 8)) == Truth::True {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(eval_live(&live, Ipv4Addr::new(203, 0, 113, 8)), Truth::True);
    assert_eq!(eval_live(&live, Ipv4Addr::new(198, 51, 100, 5)), Truth::False);

    let snap = mgr.finish();
    assert!(snap.local_reloads >= 1);
    assert!(snap.reload_failures >= 2);
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end CoreHost SOCKS5 remote rule-set routing and unreferenced skip test"
)]
fn rule_set_core_host_socks5_routes_via_remote_set_and_skips_unreferenced_l08_04() {
    let dir = TempDirGuard::new("corehost");
    let state_dir = dir.path().join("state");

    // Closed port proves unreferenced remote rule set never blocks cold-start (L08-04).
    let dead_port = free_loopback_port();
    let socks_port = free_loopback_port();

    let rs_server = LoopbackHttpServer::spawn(None, |_| {
        ScriptedHttpResponse::ok(b"target.test\n", Some("\"d1\""), None)
    });

    let echo_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let echo_port = echo_listener.local_addr().unwrap().port();
    let echo_stop = Arc::new(AtomicUsize::new(0));
    let echo_stop_srv = Arc::clone(&echo_stop);
    let echo_thread = std::thread::spawn(move || {
        echo_listener.set_nonblocking(true).unwrap();
        while echo_stop_srv.load(Ordering::Relaxed) == 0 {
            match echo_listener.accept() {
                Ok((mut s, _)) => {
                    let _ = s.set_nonblocking(false);
                    let _ = s.set_read_timeout(Some(Duration::from_secs(3)));
                    let mut buf = [0u8; 64];
                    if let Ok(n) = s.read(&mut buf) {
                        let _ = s.write_all(&buf[..n]);
                    }
                }
                Err(_) => std::thread::sleep(Duration::from_millis(20)),
            }
        }
    });

    let doc = json!({
        "general": {
            "schema": {"major": 1, "minor": 0},
            "state": {"enabled": true, "dir": state_dir.to_string_lossy()}
        },
        "ruleSets": [
            {
                "tag": "ref_domains",
                "type": "remote",
                "settings": {
                    "url": rs_server.url("http", "/domains.txt"),
                    "format": "textDomain",
                    "updateIntervalSecs": 0
                }
            },
            {
                "tag": "unused_remote",
                "type": "remote",
                "settings": {
                    "url": format!("http://127.0.0.1:{dead_port}/unused.txt"),
                    "format": "textDomain",
                    "updateIntervalSecs": 0
                }
            }
        ],
        "dns": {
            "resolvers": [{
                "tag": "hosts-res",
                "type": "hosts",
                "settings": {"entries": {"target.test": ["127.0.0.1"]}}
            }],
            "final": "hosts-res"
        },
        "inbound": [socks_inbound("socks-in", socks_port, None)],
        "outbound": [
            {"tag": "direct", "protocol": "direct"}
        ],
        "route": {
            "final": "direct",
            "rules": [
                {"when": {"ruleSet": ["ref_domains"]}, "action": {"type": "route", "outbound": "direct"}},
                {"action": {"type": "reject"}}
            ]
        }
    });

    let plan = parse_plan(&doc);
    let prepared = ConfiguredCoreInstanceBuilder::new(plan, FirstAddress, test_platform(), core_policy())
        .prepare()
        .unwrap();
    let socks_addr = prepared.listener_addrs()[0];
    let instance = prepared.start().unwrap();

    {
        let mut s = TcpStream::connect_timeout(&socks_addr, Duration::from_secs(3)).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        s.write_all(&[5, 1, 0]).unwrap();
        let mut auth_rep = [0u8; 2];
        s.read_exact(&mut auth_rep).unwrap();
        assert_eq!(auth_rep, [5, 0]);

        let host = b"target.test";
        let mut req = vec![5, 1, 0, 3, u8::try_from(host.len()).unwrap()];
        req.extend_from_slice(host);
        req.extend_from_slice(&echo_port.to_be_bytes());
        s.write_all(&req).unwrap();
        let mut rep_hdr = [0u8; 4];
        s.read_exact(&mut rep_hdr).unwrap();
        assert_eq!(rep_hdr[..2], [5, 0]);
        let rest_len = match rep_hdr[3] {
            1 => 6,
            4 => 18,
            3 => {
                let mut l = [0u8; 1];
                s.read_exact(&mut l).unwrap();
                usize::from(l[0]) + 2
            }
            other => panic!("unexpected atyp {other}"),
        };
        let mut discard = vec![0u8; rest_len];
        s.read_exact(&mut discard).unwrap();

        s.write_all(b"ping-rs").unwrap();
        s.shutdown(std::net::Shutdown::Write).unwrap();
        let mut echoed = [0u8; 7];
        s.read_exact(&mut echoed).unwrap();
        assert_eq!(&echoed, b"ping-rs");
    }

    let report = instance.shutdown().unwrap();
    assert!(report.is_clean(), "unexpected stop report: {report:?}");

    echo_stop.store(1, Ordering::Relaxed);
    let _ = echo_thread.join();
}

fn build_server_tls_alpn(
    server_cert: CertificateDer<'static>,
    server_key: Vec<u8>,
    optional_client_ca: Option<CertificateDer<'static>>,
    alpn: Vec<Vec<u8>>,
) -> Arc<ServerConfig> {
    let mut cfg = (*build_server_tls(server_cert, server_key, optional_client_ca)).clone();
    cfg.alpn_protocols = alpn;
    Arc::new(cfg)
}

struct LoopbackH2Server {
    addr: SocketAddr,
    requests: Arc<Mutex<Vec<RecordedHttpRequest>>>,
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl LoopbackH2Server {
    fn spawn<F>(tls: Arc<ServerConfig>, handler: F) -> Self
    where
        F: Fn(&RecordedHttpRequest) -> ScriptedHttpResponse + Send + Sync + 'static,
    {
        let std_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        std_listener.set_nonblocking(true).unwrap();
        let addr = std_listener.local_addr().unwrap();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let requests_clone = Arc::clone(&requests);
        let stop = Arc::new(AtomicBool::new(false));
        let stop_clone = Arc::clone(&stop);
        let handler = Arc::new(handler);

        let thread = std::thread::Builder::new()
            .name("test-h2-srv".to_owned())
            .spawn(move || {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap();
                rt.block_on(async move {
                    let listener = tokio::net::TcpListener::from_std(std_listener).unwrap();
                    while !stop_clone.load(Ordering::Acquire) {
                        tokio::select! {
                            accepted = listener.accept() => {
                                let Ok((tcp, _)) = accepted else { break };
                                let tls = Arc::clone(&tls);
                                let requests = Arc::clone(&requests_clone);
                                let handler = Arc::clone(&handler);
                                tokio::spawn(async move {
                                    let Ok(conn) = ServerConnection::new(tls) else { return };
                                    let mut tls_stream = crate::reality_async::RustlsAsyncStream::new(tcp, conn);
                                    if tls_stream.complete_server_handshake().await.is_err() {
                                        return;
                                    }
                                    let peer_cert_present = tls_stream
                                        .peer_certificates()
                                        .is_some_and(|certs| !certs.is_empty());
                                    let Ok(mut h2_conn) = h2::server::Builder::new().handshake(tls_stream).await else {
                                        return;
                                    };
                                    while let Some(Ok((req, mut respond))) = h2_conn.accept().await {
                                        let path = req
                                            .uri()
                                            .path_and_query()
                                            .map_or_else(|| "/".to_owned(), |pq| pq.as_str().to_owned());
                                        let mut headers = Vec::new();
                                        for (k, v) in req.headers() {
                                            if let Ok(val) = v.to_str() {
                                                headers.push((k.as_str().to_ascii_lowercase(), val.to_owned()));
                                            }
                                        }
                                        let rec = RecordedHttpRequest {
                                            path,
                                            headers,
                                            peer_client_cert_present: peer_cert_present,
                                        };
                                        requests.lock().unwrap().push(rec.clone());
                                        let resp = handler(&rec);
                                        let mut builder = http::Response::builder()
                                            .status(resp.status)
                                            .header("content-length", resp.body.len().to_string());
                                        for (k, v) in resp.headers {
                                            builder = builder.header(k.to_ascii_lowercase(), v);
                                        }
                                        let Ok(http_resp) = builder.body(()) else { return };
                                        let empty = resp.body.is_empty();
                                        let Ok(mut send) = respond.send_response(http_resp, empty) else { return };
                                        if !empty {
                                            let _ = send.send_data(bytes::Bytes::from(resp.body), true);
                                        }
                                    }
                                });
                            }
                            () = tokio::time::sleep(Duration::from_millis(10)) => {}
                        }
                    }
                });
            })
            .unwrap();

        Self {
            addr,
            requests,
            stop,
            thread: Some(thread),
        }
    }

    fn url(&self, path: &str) -> String {
        format!("https://{}{path}", self.addr)
    }

    fn requests(&self) -> Vec<RecordedHttpRequest> {
        self.requests.lock().unwrap().clone()
    }
}

impl Drop for LoopbackH2Server {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end H2 rule-set fetch, conditional 304, redirect, and ALPN test"
)]
fn rule_set_h2_fetch_conditional_304_redirect_and_alpn_enforcement() {
    let b1 = generate_ca_and_leaf_certs();
    let b2 = generate_ca_and_leaf_certs();

    let h2_b = LoopbackH2Server::spawn(
        build_server_tls_alpn(
            b2.srv_cert_der,
            b2.srv_key_der,
            Some(b1.ca_cert_der.clone()),
            vec![b"h2".to_vec(), b"http/1.1".to_vec()],
        ),
        |_| ScriptedHttpResponse::ok(b"203.0.113.0/24\n", None, None),
    );
    let redirect_b = h2_b.url("/redir.txt");

    let phase = Arc::new(AtomicUsize::new(0));
    let phase_srv = Arc::clone(&phase);
    let h2_a = LoopbackH2Server::spawn(
        build_server_tls_alpn(
            b1.srv_cert_der.clone(),
            b1.srv_key_der.clone(),
            Some(b1.ca_cert_der.clone()),
            vec![b"h2".to_vec(), b"http/1.1".to_vec()],
        ),
        move |req| match (req.path.as_str(), phase_srv.load(Ordering::SeqCst)) {
            ("/r.txt", 0) => ScriptedHttpResponse::ok(
                b"198.51.100.0/24\n",
                Some("\"h2-v1\""),
                Some("Wed, 01 Jan 2025 00:00:00 GMT"),
            ),
            ("/r.txt", _) => {
                let inm = req
                    .headers
                    .iter()
                    .find(|(k, _)| k == "if-none-match")
                    .map(|(_, v)| v.as_str());
                if inm == Some("\"h2-v1\"") {
                    ScriptedHttpResponse::not_modified()
                } else {
                    ScriptedHttpResponse::ok(b"198.51.100.0/24\n", Some("\"h2-v1\""), None)
                }
            }
            ("/start", _) => ScriptedHttpResponse::redirect(redirect_b.clone()),
            ("/huge", _) => ScriptedHttpResponse::ok(&[b'x'; 256], None, None),
            _ => ScriptedHttpResponse::ok(b"192.0.2.0/24\n", None, None),
        },
    );

    let h1_only = LoopbackHttpServer::spawn(
        Some(build_server_tls_alpn(
            b1.srv_cert_der,
            b1.srv_key_der,
            None,
            vec![b"http/1.1".to_vec()],
        )),
        |_| ScriptedHttpResponse::ok(b"198.51.100.0/24\n", None, None),
    );

    let trust_pems = [&b1.ca_cert_pem, &b2.ca_cert_pem];
    let mk_group = |url: String, alpn: Vec<&str>, max_size: u64| {
        let plan = parse_plan(&json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "ruleSets": [{"tag": "h2rs", "type": "remote", "settings": {
                "url": url,
                "format": "textIp",
                "maxSizeBytes": max_size,
                "headers": {"Authorization": "Bearer h2-secret"},
                "tls": {
                    "alpn": alpn,
                    "trust": {"caCerts": trust_pems},
                    "clientCert": {"cert": b1.cli_cert_pem, "key": b1.cli_key_pem}
                }
            }}],
            "inbound": [socks_inbound("socks", free_loopback_port(), None)],
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "route": {
                "final": "direct",
                "rules": [{"when": {"ruleSet": ["h2rs"]}, "action": {"type": "route", "outbound": "direct"}}]
            }
        }));
        plan.rule_sets().unwrap().remote_groups[0].clone()
    };

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let cancel = CancellationToken::new();

    rt.block_on(async {
        let group = mk_group(h2_a.url("/r.txt"), vec!["h2", "http/1.1"], 65536);
        let first = fetch_group(&group, None, None, &test_platform(), None, &cancel)
            .await
            .unwrap();
        let FetchOutcome::Fetched {
            final_uri,
            etag,
            last_modified,
            path_dns_digest,
            tls_auth_gen,
            payload,
        } = first
        else {
            panic!("expected initial H2 fetch");
        };
        assert_eq!(payload, b"198.51.100.0/24\n");

        phase.store(1, Ordering::SeqCst);
        let cond = CachedFetchMetadata {
            final_uri: &final_uri,
            etag: etag.as_deref(),
            last_modified: last_modified.as_deref(),
            path_dns_digest,
            tls_auth_gen,
        };
        let second = fetch_group(&group, None, None, &test_platform(), Some(cond), &cancel)
            .await
            .unwrap();
        assert_eq!(second, FetchOutcome::NotModified);

        // Redirect strips secret header and mTLS across origins over H2.
        let redir_group = mk_group(h2_a.url("/start"), vec!["h2"], 65536);
        let redir_out = fetch_group(&redir_group, None, None, &test_platform(), None, &cancel)
            .await
            .unwrap();
        let FetchOutcome::Fetched { payload: rp, .. } = redir_out else {
            panic!("expected redirected H2 payload");
        };
        assert_eq!(rp, b"203.0.113.0/24\n");

        // Strict maxSizeBytes over H2 rejects oversized payload.
        let huge_group = mk_group(h2_a.url("/huge"), vec!["h2"], 64);
        assert!(matches!(
            fetch_group(&huge_group, None, None, &test_platform(), None, &cancel).await,
            Err(FetchError::ResponseTooLarge)
        ));

        // Strict tls.alpn: ["h2"] rejects HTTP/1.1-only server downgrade.
        let h1_group = mk_group(h1_only.url("https", "/r.txt"), vec!["h2"], 65536);
        assert!(matches!(
            fetch_group(&h1_group, None, None, &test_platform(), None, &cancel).await,
            Err(FetchError::Tls(_))
        ));
    });

    let reqs_a = h2_a.requests();
    assert!(reqs_a[0].peer_client_cert_present);
    assert!(
        reqs_a[0]
            .headers
            .iter()
            .any(|(k, v)| k == "accept-encoding" && v == "identity")
    );
    assert!(
        reqs_a[0]
            .headers
            .iter()
            .any(|(k, v)| k == "authorization" && v == "Bearer h2-secret")
    );
    let reqs_b = h2_b.requests();
    assert!(!reqs_b[0].peer_client_cert_present);
    assert!(reqs_b[0].headers.iter().all(|(k, _)| k != "authorization"));
}

#[cfg(feature = "experimental-vless-raw-async")]
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end VMess detour and chained dial.detour remote rule-set fetch test"
)]
fn rule_set_vmess_detour_and_chained_dial_detour_fetch() {
    const VMESS_UUID: &str = "00112233-4455-6677-8899-aabbccddeeff";
    let rs_server = LoopbackHttpServer::spawn(None, |req| match req.path.as_str() {
        "/vm.txt" => ScriptedHttpResponse::ok(b"198.51.100.0/24\n", None, None),
        "/chain.txt" => ScriptedHttpResponse::ok(b"203.0.113.0/24\n", None, None),
        _ => ScriptedHttpResponse::ok(b"", None, None),
    });

    let vm_port = free_loopback_port();
    let vm_plan = parse_plan(&json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "vm-in",
            "protocol": "vmess",
            "listen": {"address": "127.0.0.1", "port": vm_port},
            "settings": {"users": [{"uuid": VMESS_UUID}]}
        }],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    }));
    let vm_srv = ConfiguredCoreInstanceBuilder::new(vm_plan, FirstAddress, test_platform(), core_policy())
        .prepare()
        .unwrap()
        .start()
        .unwrap();

    let socks_srv_port = free_loopback_port();
    let socks_plan = parse_plan(&json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [socks_inbound("socks-up", socks_srv_port, None)],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    }));
    let socks_srv =
        ConfiguredCoreInstanceBuilder::new(socks_plan, FirstAddress, test_platform(), core_policy())
            .prepare()
            .unwrap()
            .start()
            .unwrap();

    let cli_plan = parse_plan(&json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "ruleSets": [
            {
                "tag": "rs-vmess",
                "type": "remote",
                "settings": {
                    "url": rs_server.url("http", "/vm.txt"),
                    "format": "textIp",
                    "detour": "vmess-hop",
                    "updateIntervalSecs": 0
                }
            },
            {
                "tag": "rs-chain",
                "type": "remote",
                "settings": {
                    "url": rs_server.url("http", "/chain.txt"),
                    "format": "textIp",
                    "detour": "socks-over-vmess",
                    "updateIntervalSecs": 0
                }
            }
        ],
        "inbound": [socks_inbound("socks-in", free_loopback_port(), None)],
        "outbound": [
            {
                "tag": "vmess-hop",
                "protocol": "vmess",
                "server": {"address": "127.0.0.1", "port": vm_port},
                "settings": {
                    "uuid": VMESS_UUID,
                    "cipher": "aes-128-gcm",
                    "authenticatedLength": "legacy"
                }
            },
            {
                "tag": "socks-over-vmess",
                "protocol": "socks",
                "server": {"address": "127.0.0.1", "port": socks_srv_port},
                "settings": {"version": "5", "udpRelay": false},
                "dial": {"detour": "vmess-hop"}
            }
        ],
        "route": {
            "final": "vmess-hop",
            "rules": [
                {"when": {"ruleSet": ["rs-vmess"]}, "action": {"type": "route", "outbound": "vmess-hop"}},
                {"when": {"ruleSet": ["rs-chain"]}, "action": {"type": "route", "outbound": "socks-over-vmess"}}
            ]
        }
    }));

    // Cold-start RuleSetManager directly before the Core dispatcher starts to verify
    // standalone VMess AEAD detour + recursive dial.detour backend.
    let prepared = PreparedRuleSets::from_config(&cli_plan, &test_platform(), None, None)
        .unwrap()
        .unwrap();
    let cancel = CancellationToken::new();
    let (mgr, _warnings) = RuleSetManager::start(prepared, None, cancel).unwrap();

    let decls = &cli_plan.rule_sets().unwrap().remote_groups;
    let vm_live = &decls
        .iter()
        .flat_map(|g| g.declarations.iter())
        .find(|d| d.tag.as_ref() == "rs-vmess")
        .unwrap()
        .live;
    let chain_live = &decls
        .iter()
        .flat_map(|g| g.declarations.iter())
        .find(|d| d.tag.as_ref() == "rs-chain")
        .unwrap()
        .live;
    assert_eq!(eval_live(vm_live, Ipv4Addr::new(198, 51, 100, 9)), Truth::True);
    assert_eq!(eval_live(chain_live, Ipv4Addr::new(203, 0, 113, 9)), Truth::True);

    let snap = mgr.finish();
    assert_eq!(snap.cold_fetches, 2);
    assert!(socks_srv.shutdown().unwrap().is_clean());
    assert!(vm_srv.shutdown().unwrap().is_clean());
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end remote empty rule-set, EventBus safety diff, and TUN encroachment test"
)]
fn rule_set_remote_empty_and_event_bus_safety_diff_and_tun_encroachment() {
    let empty_srv = LoopbackHttpServer::spawn(None, |_| ScriptedHttpResponse::ok(b"", None, None));
    let empty_plan = parse_plan(&json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "ruleSets": [{
            "tag": "empty-rs",
            "type": "remote",
            "settings": {"url": empty_srv.url("http", "/empty.txt"), "format": "textIp"}
        }],
        "inbound": [socks_inbound("socks", free_loopback_port(), None)],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {
            "final": "direct",
            "rules": [{"when": {"ruleSet": ["empty-rs"]}, "action": {"type": "route", "outbound": "direct"}}]
        }
    }));
    let mut prepared_empty = PreparedRuleSets::from_config(&empty_plan, &test_platform(), None, None)
        .unwrap()
        .unwrap();
    let bus_empty = Arc::new(crate::event_bus::EventBus::new());
    prepared_empty.attach_event_bus(Arc::clone(&bus_empty));
    let mut sub_empty = bus_empty.subscribe(Some((None, 0)));
    assert_eq!(
        RuleSetManager::start(prepared_empty, None, CancellationToken::new())
            .err()
            .unwrap(),
        crate::rule_set_manager::RuleSetStartupError::ColdStartPayloadInvalid
    );
    let mut saw_cold_fail = false;
    while let Some(crate::event_bus::EventDelivery::Event(rec)) = sub_empty.try_next() {
        if rec.kind == "ruleSetReloadFailed" {
            saw_cold_fail = true;
        }
    }
    assert!(saw_cold_fail);

    let phase = Arc::new(AtomicUsize::new(0));
    let phase_srv = Arc::clone(&phase);
    let dyn_srv = LoopbackHttpServer::spawn(None, move |_| {
        match phase_srv.load(Ordering::SeqCst) {
            0 => ScriptedHttpResponse::ok(b"198.51.100.1\n198.51.100.2\n", Some("\"v1\""), None),
            1 => ScriptedHttpResponse::ok(b"198.51.100.1\n172.19.0.0/24\n", Some("\"v2\""), None),
            _ => ScriptedHttpResponse::ok(b"", Some("\"v3\""), None),
        }
    });

    let dyn_plan = parse_plan(&json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "ruleSets": [{
            "tag": "shared",
            "type": "remote",
            "settings": {
                "url": dyn_srv.url("http", "/dyn.txt"),
                "format": "textIp",
                "updateIntervalSecs": 1
            }
        }],
        "inbound": [{
            "tag": "tun-in",
            "protocol": "tun",
            "settings": {
                "address": ["172.19.0.1/30"],
                "route": {
                    "autoRoute": true,
                    "autoDetectInterface": true,
                    "excludeRuleSets": ["shared"]
                },
                "dns": {"mode": "native"}
            }
        }],
        "dns": {
            "resolvers": [{"tag": "local", "type": "hosts", "settings": {"entries": {"a.test": ["127.0.0.1"]}}}],
            "final": "local"
        },
        "outbound": [{
            "tag": "direct",
            "protocol": "direct",
            "settings": {
                "egressFilter": {
                    "defaultAction": "allow",
                    "rules": [{
                        "action": "deny",
                        "ruleSets": [{"ruleSet": "shared", "allowRemoteShrink": false}]
                    }]
                }
            }
        }],
        "route": {
            "final": "direct",
            "rules": [{"when": {"ruleSet": ["shared"]}, "action": {"type": "route", "outbound": "direct"}}]
        }
    }));

    let mut prepared = PreparedRuleSets::from_config(&dyn_plan, &test_platform(), None, None)
        .unwrap()
        .unwrap();
    let bus = Arc::new(crate::event_bus::EventBus::new());
    prepared.attach_event_bus(Arc::clone(&bus));
    let mut sub = bus.subscribe(Some((None, 0)));
    let cancel = CancellationToken::new();
    let (mgr, _) = RuleSetManager::start(prepared, None, cancel).unwrap();
    let live = &dyn_plan.rule_sets().unwrap().remote_groups[0].declarations[0].live;
    assert_eq!(eval_live(live, Ipv4Addr::new(198, 51, 100, 2)), Truth::True);

    phase.store(1, Ordering::SeqCst);
    let mut saw_safety_reject = false;
    let mut saw_tun_encroach = false;
    let deadline1 = Instant::now() + Duration::from_secs(6);
    while Instant::now() < deadline1 && !(saw_safety_reject && saw_tun_encroach) {
        while let Some(crate::event_bus::EventDelivery::Event(rec)) = sub.try_next() {
            let v: Value = serde_json::from_str(&rec.data_json).unwrap();
            if rec.kind == "ruleSetSafetyRejected" {
                assert_eq!(v["retainedPrevious"], json!(true));
                assert_eq!(v["addedIntervals"], json!(1));
                assert_eq!(v["removedIntervals"], json!(1));
                assert!(v["previousHash"].is_string());
                assert!(v["candidateHash"].is_string());
                saw_safety_reject = true;
            } else if rec.kind == "ruleSetTunDnsEncroached" {
                assert_eq!(v["tag"], json!("shared"));
                assert_eq!(v["dnsIp"], json!("172.19.0.2"));
                saw_tun_encroach = true;
            }
        }
        std::thread::sleep(Duration::from_millis(40));
    }
    assert!(saw_safety_reject && saw_tun_encroach);
    assert_eq!(eval_live(live, Ipv4Addr::new(172, 19, 0, 2)), Truth::True);

    phase.store(2, Ordering::SeqCst);
    let mut saw_hot_fail = false;
    let deadline2 = Instant::now() + Duration::from_secs(6);
    while Instant::now() < deadline2 && !saw_hot_fail {
        while let Some(crate::event_bus::EventDelivery::Event(rec)) = sub.try_next() {
            if rec.kind == "ruleSetReloadFailed" {
                let v: Value = serde_json::from_str(&rec.data_json).unwrap();
                assert_eq!(v["retainedPrevious"], json!(true));
                saw_hot_fail = true;
            }
        }
        std::thread::sleep(Duration::from_millis(40));
    }
    assert!(saw_hot_fail);
    assert_eq!(eval_live(live, Ipv4Addr::new(172, 19, 0, 2)), Truth::True);

    let snap = mgr.finish();
    assert!(snap.safety_rejects >= 1);
    assert!(snap.reload_failures >= 1);
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end G-09 remote ruleSet test verifies tlsAuthGen conditional headers, stale 304 rejection, and mid-flight guard"
)]
fn g09_remote_ruleset_tls_auth_gen_conditional_and_inflight_guard() {
    use std::sync::atomic::AtomicU64;
    use crate::rule_set_fetcher::fetch_group_with_tls_auth_gen;

    let b1 = generate_ca_and_leaf_certs();
    let mode = Arc::new(AtomicUsize::new(0));
    let tls_auth_gen = Arc::new(AtomicU64::new(1));
    let mode_srv = Arc::clone(&mode);
    let gen_srv = Arc::clone(&tls_auth_gen);

    let srv = LoopbackH2Server::spawn(
        build_server_tls_alpn(
            b1.srv_cert_der.clone(),
            b1.srv_key_der.clone(),
            None,
            vec![b"h2".to_vec(), b"http/1.1".to_vec()],
        ),
        move |req| match mode_srv.load(Ordering::SeqCst) {
            0 => ScriptedHttpResponse::ok(
                b"198.51.100.0/24\n",
                Some("\"g09-v1\""),
                Some("Wed, 01 Jan 2025 00:00:00 GMT"),
            ),
            1 => {
                let inm = req
                    .headers
                    .iter()
                    .find(|(k, _)| k == "if-none-match")
                    .map(|(_, v)| v.as_str());
                if inm == Some("\"g09-v1\"") {
                    ScriptedHttpResponse::not_modified()
                } else {
                    ScriptedHttpResponse::ok(b"198.51.100.0/24\n", Some("\"g09-v2\""), None)
                }
            }
            2 => {
                // Deliberately return 304 even when client omitted conditional validators.
                ScriptedHttpResponse::not_modified()
            }
            _ => {
                // Mid-flight tlsAuthGen advance before response finishes.
                gen_srv.fetch_add(1, Ordering::AcqRel);
                ScriptedHttpResponse::ok(b"203.0.113.0/24\n", Some("\"g09-v3\""), None)
            }
        },
    );

    let plan = parse_plan(&json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "ruleSets": [{"tag": "g09rs", "type": "remote", "settings": {
            "url": srv.url("/rules.txt"),
            "format": "textIp",
            "tls": {"trust": {"caCerts": [b1.ca_cert_pem]}}
        }}],
        "inbound": [socks_inbound("socks", free_loopback_port(), None)],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {
            "final": "direct",
            "rules": [{"when": {"ruleSet": ["g09rs"]}, "action": {"type": "route", "outbound": "direct"}}]
        }
    }));
    let group = plan.rule_sets().unwrap().remote_groups[0].clone();
    let cancel = CancellationToken::new();

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        // 1. Positive: initial fetch records tls_auth_gen = Some(1).
        let first = fetch_group_with_tls_auth_gen(
            &group,
            None,
            None,
            &test_platform(),
            None,
            &cancel,
            Some(&tls_auth_gen),
        )
        .await
        .unwrap();
        let FetchOutcome::Fetched {
            final_uri,
            etag,
            last_modified,
            path_dns_digest,
            tls_auth_gen: fetched_gen,
            payload,
        } = first
        else {
            panic!("expected 200 Fetched");
        };
        assert_eq!(payload, b"198.51.100.0/24\n");
        assert_eq!(fetched_gen, Some(1));

        // 2. Positive: same tls_auth_gen sends If-None-Match and accepts 304 Not Modified.
        mode.store(1, Ordering::SeqCst);
        let second = fetch_group_with_tls_auth_gen(
            &group,
            None,
            None,
            &test_platform(),
            Some(CachedFetchMetadata {
                final_uri: &final_uri,
                etag: etag.as_deref(),
                last_modified: last_modified.as_deref(),
                path_dns_digest,
                tls_auth_gen: fetched_gen,
            }),
            &cancel,
            Some(&tls_auth_gen),
        )
        .await
        .unwrap();
        assert_eq!(second, FetchOutcome::NotModified);

        // 3. Negative 1: advance tls_auth_gen (1 -> 2). Conditional headers MUST NOT be sent,
        //    so server returns fresh 200 with updated generation Some(2).
        tls_auth_gen.store(2, Ordering::Release);
        let third = fetch_group_with_tls_auth_gen(
            &group,
            None,
            None,
            &test_platform(),
            Some(CachedFetchMetadata {
                final_uri: &final_uri,
                etag: etag.as_deref(),
                last_modified: last_modified.as_deref(),
                path_dns_digest,
                tls_auth_gen: fetched_gen, // stale gen = Some(1)
            }),
            &cancel,
            Some(&tls_auth_gen),
        )
        .await
        .unwrap();
        match third {
            FetchOutcome::Fetched {
                etag: Some(new_etag),
                tls_auth_gen: new_gen,
                ..
            } => {
                assert_eq!(new_etag, "\"g09-v2\"");
                assert_eq!(new_gen, Some(2));
            }
            other => panic!("expected fresh 200 after tls_auth_gen bump, got {other:?}"),
        }

        // 4. Negative 2: server forcibly replies 304 when cached.tls_auth_gen is stale -> rejected!
        mode.store(2, Ordering::SeqCst);
        let err_304 = fetch_group_with_tls_auth_gen(
            &group,
            None,
            None,
            &test_platform(),
            Some(CachedFetchMetadata {
                final_uri: &final_uri,
                etag: etag.as_deref(),
                last_modified: last_modified.as_deref(),
                path_dns_digest,
                tls_auth_gen: Some(1), // stale vs current 2
            }),
            &cancel,
            Some(&tls_auth_gen),
        )
        .await
        .unwrap_err();
        assert!(
            matches!(err_304, FetchError::MalformedResponse(_)),
            "stale-gen 304 must be rejected, got {err_304:?}"
        );

        // 5. Negative 3: mid-flight tls_auth_gen advance during response -> rejected with Tls error!
        mode.store(3, Ordering::SeqCst);
        let err_inflight = fetch_group_with_tls_auth_gen(
            &group,
            None,
            None,
            &test_platform(),
            None,
            &cancel,
            Some(&tls_auth_gen),
        )
        .await
        .unwrap_err();
        assert!(
            matches!(err_inflight, FetchError::Tls(_)),
            "in-flight tls_auth_gen change must fail closed without committing, got {err_inflight:?}"
        );
    });
}

#[cfg(feature = "experimental-vless-raw-async")]
#[test]
fn rule_set_diagnostic_formatter_covers_detour_ipv6_hints() {
    use crate::platform_network::{PlatformIoErrorKind, PlatformNetworkError};
    use crate::rule_set_fetcher::{
        DialFailureCause, DialPath, TargetHostFamily, format_fetch_diagnostic,
    };
    use crate::vless_raw_state::{VlessRawFailure, VlessRawFailureKind, VlessRawPhase};

    // 1. AnyTLS detour with IPv6 literal server failing with NetworkUnreachable (cold-start).
    let anytls_unreachable = FetchError::dial_with_path(
        DialPath::Detour {
            tag: Box::from("proxy"),
            group_tag: None,
            protocol: "anytls",
            server_host_family: TargetHostFamily::Ipv6,
        },
        DialFailureCause::Outbound(
            VlessRawFailure::new(
                VlessRawPhase::Connect,
                VlessRawFailureKind::Platform(PlatformNetworkError::Connect {
                    kind: PlatformIoErrorKind::NetworkUnreachable,
                }),
            )
            .with_protocol("anytls"),
        ),
    );
    let diag = format_fetch_diagnostic(&anytls_unreachable, None, true);
    let reason = diag.event_reason();
    assert!(reason.contains("via detour \"proxy\" (anytls)"), "{reason}");
    assert!(reason.contains("[server=ipv6]"), "{reason}");
    assert!(
        reason.contains("anytls Connect: Platform(Connect { kind: NetworkUnreachable })"),
        "{reason}"
    );
    assert!(!reason.contains("VLESS raw"), "{reason}");
    assert!(reason.contains("hint:") && reason.contains("IPv6"), "{reason}");
    assert!(reason.contains("dial.ipStrategy") && reason.contains("ipv4Only"), "{reason}");
    assert!(reason.contains("preferIpv4") && reason.contains("general.state"), "{reason}");
    assert!(reason.contains("initialPath") && !reason.contains('\n'), "{reason}");
    assert!(diag.format_multiline().contains("\n  hint:"));

    // 2. Trojan detour via group failing with SourceFamilyMismatch (cold-start).
    let trojan_mismatch = FetchError::dial_with_path(
        DialPath::Detour {
            tag: Box::from("edge-tr"),
            group_tag: Some(Box::from("auto")),
            protocol: "trojan",
            server_host_family: TargetHostFamily::Domain,
        },
        DialFailureCause::Outbound(
            VlessRawFailure::new(
                VlessRawPhase::Connect,
                VlessRawFailureKind::Platform(PlatformNetworkError::SourceFamilyMismatch),
            )
            .with_protocol("trojan"),
        ),
    );
    let reason_tr = format_fetch_diagnostic(&trojan_mismatch, None, true).event_reason();
    assert!(reason_tr.contains("via detour \"edge-tr\" (trojan)"), "{reason_tr}");
    assert!(reason_tr.contains("group=\"auto\""), "{reason_tr}");
    assert!(
        reason_tr.contains("trojan Connect: Platform(SourceFamilyMismatch)"),
        "{reason_tr}"
    );
    assert!(!reason_tr.contains("VLESS raw"), "{reason_tr}");
    assert!(reason_tr.contains("IPv6") && reason_tr.contains("dial.ipStrategy"), "{reason_tr}");
    assert!(reason_tr.contains("general.state") && reason_tr.contains("initialPath"), "{reason_tr}");
}

#[cfg(feature = "experimental-vless-raw-async")]
#[test]
fn rule_set_diagnostic_formatter_covers_detour_timeout_and_deadline_hints() {
    use crate::platform_network::{PlatformIoErrorKind, PlatformNetworkError};
    use crate::rule_set_fetcher::{
        DialFailureCause, DialPath, TargetHostFamily, format_fetch_diagnostic,
    };
    use crate::vless_raw_state::{VlessRawFailure, VlessRawFailureKind, VlessRawPhase};

    let anytls_timeout = FetchError::dial_with_path(
        DialPath::Detour {
            tag: Box::from("proxy"),
            group_tag: None,
            protocol: "anytls",
            server_host_family: TargetHostFamily::Domain,
        },
        DialFailureCause::Outbound(
            VlessRawFailure::new(
                VlessRawPhase::Connect,
                VlessRawFailureKind::Platform(PlatformNetworkError::Connect {
                    kind: PlatformIoErrorKind::TimedOut,
                }),
            )
            .with_protocol("anytls"),
        ),
    );
    let reason_to_cold = format_fetch_diagnostic(&anytls_timeout, None, true).event_reason();
    assert!(reason_to_cold.contains("via detour \"proxy\" (anytls)"), "{reason_to_cold}");
    assert!(
        reason_to_cold.contains("anytls Connect: Platform(Connect { kind: TimedOut })"),
        "{reason_to_cold}"
    );
    assert!(!reason_to_cold.contains("VLESS raw"), "{reason_to_cold}");
    assert!(reason_to_cold.contains("cold-start window"), "{reason_to_cold}");
    assert!(reason_to_cold.contains("dial.domainResolver"), "{reason_to_cold}");
    assert!(reason_to_cold.contains("general.state") && reason_to_cold.contains("initialPath"), "{reason_to_cold}");

    let reason_to_refresh = format_fetch_diagnostic(&anytls_timeout, None, false).event_reason();
    assert!(reason_to_refresh.contains("dial.domainResolver"), "{reason_to_refresh}");
    assert!(
        !reason_to_refresh.contains("initialPath"),
        "background refresh must not emit cold-start fallback hint: {reason_to_refresh}"
    );

    let anytls_deadline = FetchError::dial_with_path(
        DialPath::Detour {
            tag: Box::from("proxy"),
            group_tag: None,
            protocol: "anytls",
            server_host_family: TargetHostFamily::Ipv4,
        },
        DialFailureCause::Outbound(
            VlessRawFailure::new(VlessRawPhase::Connect, VlessRawFailureKind::Deadline)
                .with_protocol("anytls"),
        ),
    );
    let reason_dl = format_fetch_diagnostic(&anytls_deadline, None, true).event_reason();
    assert!(reason_dl.contains("anytls Connect: Deadline"), "{reason_dl}");
    assert!(reason_dl.contains("dial.domainResolver") && reason_dl.contains("general.state"), "{reason_dl}");
}

#[test]
fn rule_set_diagnostic_formatter_covers_direct_cold_start_hints() {
    use crate::platform_network::{PlatformIoErrorKind, PlatformNetworkError};
    use crate::rule_set_fetcher::{
        DialFailureCause, DialPath, TargetHostFamily, format_fetch_diagnostic,
    };

    let direct_unreachable = FetchError::dial_with_path(
        DialPath::Direct {
            target_host_family: TargetHostFamily::Ipv6,
        },
        DialFailureCause::Platform(PlatformNetworkError::Connect {
            kind: PlatformIoErrorKind::NetworkUnreachable,
        }),
    );
    let reason_unreach = format_fetch_diagnostic(&direct_unreachable, None, true).event_reason();
    assert!(reason_unreach.contains("via direct") && reason_unreach.contains("[target=ipv6]"), "{reason_unreach}");
    assert!(reason_unreach.contains("IPv6") && reason_unreach.contains("dial.ipStrategy"), "{reason_unreach}");
    assert!(reason_unreach.contains("general.state") && reason_unreach.contains("initialPath"), "{reason_unreach}");

    let direct_mismatch = FetchError::dial_with_path(
        DialPath::Direct {
            target_host_family: TargetHostFamily::Domain,
        },
        DialFailureCause::Platform(PlatformNetworkError::SourceFamilyMismatch),
    );
    let reason_mismatch = format_fetch_diagnostic(&direct_mismatch, None, true).event_reason();
    assert!(reason_mismatch.contains("via direct"), "{reason_mismatch}");
    assert!(reason_mismatch.contains("SourceFamilyMismatch"), "{reason_mismatch}");
    assert!(reason_mismatch.contains("dial.ipStrategy") && reason_mismatch.contains("initialPath"), "{reason_mismatch}");

    let direct_timeout = format_fetch_diagnostic(&FetchError::TimedOut, None, true).event_reason();
    assert!(direct_timeout.contains("via direct"), "{direct_timeout}");
    assert!(direct_timeout.contains("cold-start window"), "{direct_timeout}");
    assert!(direct_timeout.contains("dial.domainResolver"), "{direct_timeout}");
    assert!(direct_timeout.contains("general.state") && direct_timeout.contains("initialPath"), "{direct_timeout}");
}

#[cfg(all(feature = "experimental-vless-raw-async", feature = "transport-anytls"))]
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end test verifies AnyTLS connect failure, AnyTLS timeout, and direct cold-start diagnostics"
)]
fn rule_set_cold_start_anytls_and_direct_failures_emit_structured_secret_free_diagnostics() {
    let secret_pw = "SUPER_SECRET_ANYTLS_PASS_9988";

    // End-to-end 1: AnyTLS detour pointing to a closed loopback port fails during AnyTLS connect.
    // Verifies `anytls Connect:` protocol label (never "VLESS raw"), detour tag/protocol/family,
    // secret-free output, fail-closed startup, and cold-start fallback hint.
    let closed_anytls_port = free_loopback_port();
    let anytls_refused_plan = parse_plan(&json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "ruleSets": [{
            "tag": "remote-anytls",
            "type": "remote",
            "settings": {
                "url": "http://127.0.0.1:1/rules.txt",
                "format": "textIp",
                "detour": "proxy-anytls",
                "timeoutSecs": 2
            }
        }],
        "inbound": [socks_inbound("s-in", free_loopback_port(), None)],
        "outbound": [
            {"tag": "direct", "protocol": "direct"},
            {
                "tag": "proxy-anytls",
                "protocol": "anytls",
                "server": {"address": "127.0.0.1", "port": closed_anytls_port},
                "security": {"type": "none"},
                "settings": {"password": secret_pw}
            }
        ],
        "route": {
            "final": "direct",
            "rules": [{"when": {"ruleSet": ["remote-anytls"]}, "action": {"type": "route", "outbound": "direct"}}]
        }
    }));

    let mut prepared =
        PreparedRuleSets::from_config(&anytls_refused_plan, &test_platform(), None, None)
            .unwrap()
            .unwrap();
    let bus = Arc::new(crate::event_bus::EventBus::new());
    prepared.attach_event_bus(Arc::clone(&bus));
    let mut sub = bus.subscribe(Some((None, 0)));

    let err = RuleSetManager::start(prepared, None, CancellationToken::new())
        .err()
        .expect("cold-start fetch without fallback must fail closed");
    assert_eq!(err, crate::rule_set_manager::RuleSetStartupError::ColdStartFetchFailed);

    let mut anytls_reason = None;
    while let Some(crate::event_bus::EventDelivery::Event(rec)) = sub.try_next() {
        if rec.kind == "ruleSetReloadFailed" {
            let v: Value = serde_json::from_str(&rec.data_json).unwrap();
            assert_eq!(v["tag"], json!("remote-anytls"));
            assert_eq!(v["source"], json!("remote_cold"));
            assert_eq!(v["retainedPrevious"], json!(false));
            anytls_reason = v["reason"].as_str().map(str::to_owned);
        }
    }
    let reason = anytls_reason.expect("expected ruleSetReloadFailed event for AnyTLS cold-start");
    assert!(reason.contains("via detour \"proxy-anytls\" (anytls)"), "{reason}");
    assert!(reason.contains("[server=ipv4]"), "{reason}");
    assert!(reason.contains("anytls Connect:"), "{reason}");
    assert!(!reason.contains("VLESS raw"), "{reason}");
    assert!(!reason.contains(secret_pw), "secret password leaked: {reason}");
    assert!(reason.contains("hint:"), "{reason}");
    assert!(reason.contains("general.state"), "{reason}");
    assert!(reason.contains("initialPath"), "{reason}");

    // End-to-end 2: AnyTLS detour against a stalled TCP listener triggers cold-start timeout hint.
    let stalled_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let stalled_port = stalled_listener.local_addr().unwrap().port();
    let anytls_timeout_plan = parse_plan(&json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "ruleSets": [{
            "tag": "remote-anytls-timeout",
            "type": "remote",
            "settings": {
                "url": "http://127.0.0.1:1/rules.txt",
                "format": "textIp",
                "detour": "proxy-anytls",
                "timeoutSecs": 1
            }
        }],
        "inbound": [socks_inbound("s-in", free_loopback_port(), None)],
        "outbound": [
            {"tag": "direct", "protocol": "direct"},
            {
                "tag": "proxy-anytls",
                "protocol": "anytls",
                "server": {"address": "127.0.0.1", "port": stalled_port},
                "security": {"type": "none"},
                "settings": {"password": secret_pw}
            }
        ],
        "route": {
            "final": "direct",
            "rules": [{"when": {"ruleSet": ["remote-anytls-timeout"]}, "action": {"type": "route", "outbound": "direct"}}]
        }
    }));

    let mut prepared_to =
        PreparedRuleSets::from_config(&anytls_timeout_plan, &test_platform(), None, None)
            .unwrap()
            .unwrap();
    let bus_to = Arc::new(crate::event_bus::EventBus::new());
    prepared_to.attach_event_bus(Arc::clone(&bus_to));
    let mut sub_to = bus_to.subscribe(Some((None, 0)));

    let err_to = RuleSetManager::start(prepared_to, None, CancellationToken::new())
        .err()
        .expect("timed-out cold-start fetch must fail closed");
    assert_eq!(err_to, crate::rule_set_manager::RuleSetStartupError::ColdStartFetchFailed);
    drop(stalled_listener);

    let mut timeout_reason = None;
    while let Some(crate::event_bus::EventDelivery::Event(rec)) = sub_to.try_next() {
        if rec.kind == "ruleSetReloadFailed" {
            let v: Value = serde_json::from_str(&rec.data_json).unwrap();
            timeout_reason = v["reason"].as_str().map(str::to_owned);
        }
    }
    let timeout_reason =
        timeout_reason.expect("expected ruleSetReloadFailed event for AnyTLS timeout");
    assert!(timeout_reason.contains("via detour \"proxy-anytls\" (anytls)"), "{timeout_reason}");
    assert!(!timeout_reason.contains("VLESS raw"), "{timeout_reason}");
    assert!(!timeout_reason.contains(secret_pw), "secret password leaked: {timeout_reason}");
    assert!(timeout_reason.contains("cold-start window"), "{timeout_reason}");
    assert!(timeout_reason.contains("dial.domainResolver"), "{timeout_reason}");
    assert!(timeout_reason.contains("general.state"), "{timeout_reason}");
    assert!(timeout_reason.contains("initialPath"), "{timeout_reason}");

    // End-to-end 3: Direct cold-start failure without detour.
    let closed_port = free_loopback_port();
    let direct_plan = parse_plan(&json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "ruleSets": [{
            "tag": "remote-direct",
            "type": "remote",
            "settings": {
                "url": format!("http://127.0.0.1:{closed_port}/rules.txt"),
                "format": "textIp",
                "timeoutSecs": 2
            }
        }],
        "inbound": [socks_inbound("s-in", free_loopback_port(), None)],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {
            "final": "direct",
            "rules": [{"when": {"ruleSet": ["remote-direct"]}, "action": {"type": "route", "outbound": "direct"}}]
        }
    }));

    let mut prepared_direct =
        PreparedRuleSets::from_config(&direct_plan, &test_platform(), None, None)
            .unwrap()
            .unwrap();
    let bus_direct = Arc::new(crate::event_bus::EventBus::new());
    prepared_direct.attach_event_bus(Arc::clone(&bus_direct));
    let mut sub_direct = bus_direct.subscribe(Some((None, 0)));

    let err_direct = RuleSetManager::start(prepared_direct, None, CancellationToken::new())
        .err()
        .expect("direct cold-start fetch without fallback must fail closed");
    assert_eq!(
        err_direct,
        crate::rule_set_manager::RuleSetStartupError::ColdStartFetchFailed
    );

    let mut direct_reason = None;
    while let Some(crate::event_bus::EventDelivery::Event(rec)) = sub_direct.try_next() {
        if rec.kind == "ruleSetReloadFailed" {
            let v: Value = serde_json::from_str(&rec.data_json).unwrap();
            assert_eq!(v["tag"], json!("remote-direct"));
            assert_eq!(v["source"], json!("remote_cold"));
            assert_eq!(v["retainedPrevious"], json!(false));
            direct_reason = v["reason"].as_str().map(str::to_owned);
        }
    }
    let direct_reason =
        direct_reason.expect("expected ruleSetReloadFailed event for direct cold-start");
    assert!(direct_reason.contains("via direct"), "{direct_reason}");
    assert!(!direct_reason.contains("VLESS raw"), "{direct_reason}");
    assert!(direct_reason.contains("hint:"), "{direct_reason}");
    assert!(direct_reason.contains("general.state"), "{direct_reason}");
    assert!(direct_reason.contains("initialPath"), "{direct_reason}");
}
