// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::HashMap;
use std::fmt::Write as _;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use base64ct::{Base64UrlUnpadded, Encoding};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use weneed_config_adapter::{AcmeDirectoryWire, RemoteOrigin};
use weneed_platform_net::log_runtime::LogRuntime;
use weneed_reality_server_flight::CancellationToken;
use x509_parser::prelude::FromDer;

use super::super::{
    AcmeCaPlan, AcmeChallengePlan, AcmeIdentifierPlan, AcmeOrderContext, AcmeOrderOutcome,
    CertKeyType, NativeAcmePlan, run_single_acme_order,
};
use crate::cert_crypto::{ManagedSigningKey, pem_encode};
use crate::cert_http::{CertHttpClient, CertHttpTrust};
use crate::cert_manager::{
    CertificateProviderRegistry, DynamicCertSlot, Http01ChallengeRegistry, PreparedAcmeMeta,
    TlsAlpn01Coordinator, fixtures::TestDirectory,
};

pub(super) struct Request {
    pub path: String,
    pub payload: Vec<u8>,
    pub nonce: String,
    pub accept: String,
}

impl Request {
    async fn read(socket: &mut TcpStream) -> Self {
        let mut bytes = Vec::new();
        let mut buf = [0; 256];
        let split = loop {
            let count = socket.read(&mut buf).await.expect("read mock CA request");
            assert_ne!(count, 0, "incomplete CA request");
            bytes.extend_from_slice(&buf[..count]);
            if let Some(pos) = bytes.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos + 4;
            }
            assert!(bytes.len() < 16384, "CA head limit");
        };
        let head = std::str::from_utf8(&bytes[..split]).expect("request head");
        let mut lines = head.lines();
        let line = lines.next().expect("request line");
        let mut words = line.split_ascii_whitespace();
        let method = words.next().expect("method").to_owned();
        let path = words.next().expect("request path").to_owned();
        let accept = lines
            .clone()
            .filter_map(|s| s.split_once(':'))
            .find(|(k, _)| k.eq_ignore_ascii_case("accept"))
            .map_or_else(String::new, |(_, value)| value.trim().to_owned());
        let len = lines
            .filter_map(|s| s.split_once(':'))
            .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
            .map_or(0, |(_, n)| {
                n.trim().parse::<usize>().expect("request length")
            });
        if method == "HEAD" || method == "GET" {
            assert_eq!(path, if method == "GET" { "/dir" } else { "/nonce" });
            assert_eq!(len, 0);
            return Self {
                path,
                payload: Vec::new(),
                nonce: String::new(),
                accept,
            };
        }
        assert_eq!(method, "POST");
        assert!((1..=65536).contains(&len), "mock request size");
        let received = bytes.len();
        assert!(received <= split + len);
        bytes.resize(split + len, 0);
        socket
            .read_exact(&mut bytes[received..])
            .await
            .expect("complete CA request");
        let jws: Value = serde_json::from_slice(&bytes[split..]).expect("mock JWS framing");
        let decode = |field: &str| {
            Base64UrlUnpadded::decode_vec(jws[field].as_str().expect("JWS field"))
                .expect("base64url field")
        };
        let header: Value = serde_json::from_slice(&decode("protected")).expect("JWS metadata");
        let nonce = header["nonce"].as_str().expect("request nonce").to_owned();
        Self {
            path,
            payload: decode("payload"),
            nonce,
            accept,
        }
    }
}

pub(super) enum Nonce {
    Generated,
    Missing,
    Supplied(&'static str),
}

pub(super) struct Reply {
    pub status: u16,
    pub body: String,
    pub retry: Option<String>,
    pub nonce: Nonce,
}

impl Reply {
    pub fn json(status: u16, value: &Value) -> Self {
        Self {
            status,
            body: value.to_string(),
            retry: None,
            nonce: Nonce::Generated,
        }
    }
    pub fn delay(mut self, seconds: u64) -> Self {
        self.retry = Some(seconds.to_string());
        self
    }
    pub fn order(status: &str) -> Self {
        Self::json(
            200,
            &json!({"status":status,"finalize":"@origin@/finalize"}),
        )
    }
    pub fn authorization(status: &str) -> Self {
        Self::json(
            200,
            &json!({
                "identifier":{"type":"dns","value":"mock.example.test"},
                "status":status,"challenges":[{"type":"http-01","status":"pending",
                    "url":"@origin@/challenge","token":"mock-token"}]
            }),
        )
    }
    pub fn pending_order() -> Self {
        Self::json(
            201,
            &json!({"status":"pending","authorizations":["@origin@/authz"],
            "finalize":"@origin@/finalize"}),
        )
    }
    pub fn issued() -> Self {
        Self::json(
            200,
            &json!({"status":"valid","certificate":"@origin@/certificate"}),
        )
    }
    pub fn problem(status: u16, code: &str) -> Self {
        Self::json(
            status,
            &json!({"type":format!("urn:ietf:params:acme:error:{code}")}),
        )
    }
    async fn send(self, stream: &mut TcpStream, origin: &str, path: &str, index: usize) {
        let body = if path == "/nonce" {
            String::new()
        } else {
            self.body.replace("@origin@", origin)
        };
        let mut headers = format!(
            "HTTP/1.1 {} Mock\r\nConnection: close\r\nContent-Length: {}\r\n",
            self.status,
            body.len()
        );
        if path == "/certificate" {
            headers.push_str("Content-Type: application/pem-certificate-chain\r\n");
        }
        match self.nonce {
            Nonce::Generated => write!(headers, "Replay-Nonce: mock{index:04}\r\n")
                .expect("format mock response header"),
            Nonce::Missing => {}
            Nonce::Supplied(value) => write!(headers, "Replay-Nonce: {value}\r\n")
                .expect("format supplied nonce"),
        }
        if let Some(seconds) = self.retry {
            write!(headers, "Retry-After: {seconds}\r\n").expect("format mock response header");
        }
        if path == "/account" {
            write!(headers, "Location: {origin}/account/1\r\n")
                .expect("format mock response header");
        }
        if path == "/new" {
            write!(headers, "Location: {origin}/order\r\n").expect("format mock response header");
        }
        headers.push_str("\r\n");
        stream
            .write_all(headers.as_bytes())
            .await
            .expect("write response head");
        stream
            .write_all(body.as_bytes())
            .await
            .expect("write response body");
        stream.shutdown().await.expect("finish response");
    }
}

// Return a synthetic certificate for the public key in this test's CSR.
// No external trusts, credentials or real CA endpoints participate.
pub(super) fn issue_from_request(payload: &[u8]) -> Reply {
    issue_for_review(payload, false)
}

fn issue_for_review(payload: &[u8], short_lifetime: bool) -> Reply {
    struct PublicKey<'a>(&'a [u8]);
    impl rcgen::PublicKeyData for PublicKey<'_> {
        fn der_bytes(&self) -> &[u8] {
            self.0
        }
        fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
            &rcgen::PKCS_ECDSA_P256_SHA256
        }
    }
    let body: Value = serde_json::from_slice(payload).expect("finalize body");
    let der =
        Base64UrlUnpadded::decode_vec(body["csr"].as_str().expect("csr")).expect("encoded CSR");
    let (rest, req) = x509_parser::certification_request::X509CertificationRequest::from_der(&der)
        .expect("parse synthetic CSR");
    assert_eq!(rest.len(), 0);
    let key = PublicKey(
        req.certification_request_info
            .subject_pki
            .subject_public_key
            .data
            .as_ref(),
    );
    let issuer = rcgen::Issuer::new(
        rcgen::CertificateParams::default(),
        rcgen::KeyPair::generate().expect("test issuer"),
    );
    let mut params = rcgen::CertificateParams::new(vec!["mock.example.test".to_owned()])
        .expect("leaf parameters");
    if short_lifetime {
        params.not_before = rcgen::date_time_ymd(2029, 12, 31);
        params.not_after = rcgen::date_time_ymd(2030, 1, 2);
    }
    let leaf = params.signed_by(&key, &issuer).expect("sign test CSR");
    Reply {
        status: 200,
        body: pem_encode("CERTIFICATE", leaf.der()),
        retry: None,
        nonce: Nonce::Generated,
    }
}

enum RequestMode<'a> {
    Registered,
    RegisterOnly,
    FirstOrder(&'a Arc<LogRuntime>),
}

pub(super) struct LocalCa {
    listener: TcpListener,
    origin: String,
    pub registry: Arc<CertificateProviderRegistry>,
    pub stop: CancellationToken,
    pub dir: TestDirectory,
}

impl LocalCa {
    pub async fn new() -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind synthetic CA");
        let origin = format!("http://{}", listener.local_addr().expect("local address"));
        let registry = Arc::new(CertificateProviderRegistry {
            providers: HashMap::new(),
            http01: Arc::new(Http01ChallengeRegistry::default()),
            alpn01: Arc::new(TlsAlpn01Coordinator::default()),
        });
        Self {
            listener,
            origin,
            registry,
            stop: CancellationToken::new(),
            dir: TestDirectory::new("acme-order"),
        }
    }

    fn plan(&self) -> NativeAcmePlan {
        let port = self.listener.local_addr().expect("listener").port();
        NativeAcmePlan {
            domains: vec![AcmeIdentifierPlan::DnsExact("mock.example.test".to_owned())]
                .into_boxed_slice(),
            default_server_name: "mock.example.test".into(),
            ca: AcmeCaPlan::CustomUrl {
                directory_url: format!("{}/dir", self.origin).into(),
                origin: RemoteOrigin {
                    https: false,
                    host: "127.0.0.1".into(),
                    port,
                },
                is_loopback_http: true,
            },
            email: None,
            account_key: None,
            data_dir: self.dir.0.clone(),
            key_type: CertKeyType::P256,
            profile: "".into(),
            external_account: None,
            ocsp_stapling: false,
            ca_cert: None,
            detour: None,
            detour_index: None,
            domain_resolver: None,
            detour_solely_self_dependent: false,
            challenge: AcmeChallengePlan::Http01 {
                listen: vec![SocketAddr::from((Ipv4Addr::LOCALHOST, 0))].into_boxed_slice(),
                default_port_80: false,
            },
        }
    }

    pub async fn order(
        &self,
        respond: impl FnMut(&Request) -> Reply,
    ) -> Result<AcmeOrderOutcome, String> {
        self.exchange(RequestMode::Registered, respond)
            .await?
            .ok_or_else(|| "missing test order outcome".to_owned())
    }

    pub async fn register(&self) -> Result<(), String> {
        self.exchange(RequestMode::RegisterOnly, |req| match req.path.as_str() {
            "/nonce" => Reply::json(204, &json!({})),
            "/account" => Reply::json(201, &json!({"status":"valid"})),
            _ => panic!("unexpected registration endpoint"),
        })
        .await
        .map(|_| ())
    }

    pub async fn first_order(
        &self,
        log: &Arc<LogRuntime>,
        respond: impl FnMut(&Request) -> Reply,
    ) -> Result<AcmeOrderOutcome, String> {
        self.exchange(RequestMode::FirstOrder(log), respond)
            .await?
            .ok_or_else(|| "missing first order outcome".to_owned())
    }

    async fn exchange(
        &self,
        mode: RequestMode<'_>,
        mut respond: impl FnMut(&Request) -> Reply,
    ) -> Result<Option<AcmeOrderOutcome>, String> {
        let http = CertHttpClient {
            platform: weneed_platform_net::PlatformNetwork::default(),
            live_reload: None,
            transport: None,
            detour_index: None,
            domain_resolver: None,
            user_agent: "local-ca-test".into(),
            trust: CertHttpTrust::Default,
        };
        let acme = PreparedAcmeMeta {
            tag: "test".into(),
            plan: self.plan(),
            slot: Arc::new(DynamicCertSlot::new("test".into(), false)),
            trust: CertHttpTrust::Default,
            initial_account_key: None,
        };
        let endpoint = |path: &str| format!("{}{path}", self.origin);
        let mut directory = Some(AcmeDirectoryWire {
            new_nonce: endpoint("/nonce"),
            new_account: endpoint("/account"),
            new_order: endpoint("/new"),
            renewal_info: Some(endpoint("/ari")),
            meta: None,
        });
        let mut account = matches!(mode, RequestMode::Registered).then(|| {
            (
                ManagedSigningKey::generate(CertKeyType::P256).expect("account key"),
                endpoint("/account/1"),
            )
        });
        let ctx = AcmeOrderContext {
            acme: &acme,
            http: &http,
            ext_http: &http,
            registry: &self.registry,
            fp: "fixture",
            replaces_cert_id: Some("previous"),
            log: match mode {
                RequestMode::FirstOrder(log) => Some(log),
                _ => None,
            },
            stop: &self.stop,
        };
        let serve = async {
            let mut count = 0;
            loop {
                let (mut stream, peer) = self
                    .listener
                    .accept()
                    .await
                    .expect("accept local CA request");
                assert!(peer.ip().is_loopback());
                let req = Request::read(&mut stream).await;
                count += 1;
                assert!(count <= 128, "unexpected polling loop");
                let reply = respond(&req);
                reply
                    .send(&mut stream, &self.origin, &req.path, count)
                    .await;
            }
        };
        tokio::time::timeout(Duration::from_secs(60),async {
            tokio::select! {
                biased;
                ()=serve=>panic!("mock CA exited"),
                result=async {
                    if matches!(mode, RequestMode::RegisterOnly) {
                        super::super::ensure_acme_account(&acme,&http,&http,directory.as_ref().expect("directory"),None,&self.stop).await?;
                        return Ok(None);
                    }
                    let store = crate::cert_manager::generation::Store::acme(&acme.plan, ctx.fp);
                    let lease = store.acquire(crate::cert_crypto::now_unix_secs(), &self.stop)
                        .map_err(|error| error.to_string())?;
                    Box::pin(run_single_acme_order(&ctx, &lease, &mut directory, &mut account)).await.map(Some)
                }=>result,
            }
        }).await.expect("local ACME order exceeded guard")
    }
}

#[path = "acme_conflict_worker.rs"]
mod conflict_worker;

#[path = "origin_download_tests.rs"]
mod origin_download_recovery;
