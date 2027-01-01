// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Check the server end of real sockets after protocol traffic and TLS.
use super::{AUTH, BOUND, HTTP, RPC, expect_wire, load_core_config_json, request, test_state};
use crate::api_runtime::listener_io::BoxedApiIo;
use crate::api_runtime::{ApiServerOwner, ApiStartError, PreparedApiServer, enter_api_handoff};
use crate::reality_async::RustlsAsyncStream;
use base64ct::{Base64, Encoding as _};
use http::StatusCode;
use rustls::{ClientConfig, ClientConnection, RootCertStore};
use serde_json::{Value, json};
use std::io;
use std::net::{Ipv4Addr, SocketAddr, TcpListener};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio::time::timeout;
use weneed_reality_server_flight::CancellationToken;

#[path = "management_tcp/handoff.rs"]
mod handoff;

const MIXED: &[&str] = &["weneedHttp", "grpc"];

struct Certificate {
    tls: Value,
    roots: RootCertStore,
}

impl Certificate {
    fn new() -> Self {
        let pair = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])
            .expect("one local certificate");
        let pem = |label: &str, content: &[u8]| {
            format!(
                "-----BEGIN {label}-----\n{}\n-----END {label}-----\n",
                Base64::encode_string(content)
            )
        };
        let mut roots = RootCertStore::empty();
        roots.add(pair.cert.der().clone()).expect("fixture trust");
        let tls = json!({"certificates":[{
            "cert":pem("CERTIFICATE",pair.cert.der()),
            "key":pem("PRIVATE KEY",&pair.signing_key.serialize_der())
        }]});
        Self { tls, roots }
    }

    async fn connect(&self, socket: TcpStream, alpn: &[u8]) -> BoxedApiIo {
        let mut config = ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3")
        .with_root_certificates(self.roots.clone())
        .with_no_client_auth();
        config.alpn_protocols = vec![alpn.to_vec()];
        let client = ClientConnection::new(
            Arc::new(config),
            "localhost".try_into().expect("local name"),
        )
        .expect("test TLS client");
        let mut io = RustlsAsyncStream::from_client(socket, client);
        io.complete_client_handshake()
            .await
            .expect("verified TLS handshake");
        assert_eq!(io.negotiated_alpn(), Some(alpn));
        assert_eq!(
            io.negotiated_protocol_version(),
            Some(rustls::ProtocolVersion::TLSv1_3)
        );
        Box::new(io)
    }
}

fn listener(
    address: SocketAddr,
    protocols: &[&str],
    value: Option<bool>,
    cert: Option<&Certificate>,
) -> Value {
    let mut item = json!({"address":address.ip(),"port":address.port(),"protocols":protocols});
    if let Some(value) = value {
        item["tcpNoDelay"] = json!(value);
    }
    if let Some(cert) = cert {
        item["tls"] = cert.tls.clone();
    }
    item
}

fn prepare(entries: Value, secret: &str) -> PreparedApiServer {
    let mut cfg = json!({"general":{"schema":{"major":1,"minor":0},
        "lifecycle":{"shutdownDrainSecs":0},
        "api":{"enabled":true,"readOnly":true,"secret":secret}}});
    cfg["general"]["api"]["listen"] = entries;
    let plan = load_core_config_json(&cfg.to_string()).expect("management plan");
    let backend = Arc::clone(&test_state(true, None, &[]).bridge);
    PreparedApiServer::prepare(&plan, backend).expect("prepare listeners")
}

fn start_one(
    protocols: &[&str],
    value: Option<bool>,
    cert: Option<&Certificate>,
) -> (SocketAddr, ApiServerOwner) {
    super::super::start_prepared_on_free_port(|address| {
        prepare(listener(address, protocols, value, cert), AUTH)
    })
}

fn duplicate(socket: &TcpStream) -> io::Result<std::net::TcpStream> {
    #[cfg(unix)]
    {
        use std::os::fd::AsFd;
        socket.as_fd().try_clone_to_owned().map(Into::into)
    }
    #[cfg(windows)]
    {
        use std::os::windows::io::AsSocket;
        socket.as_socket().try_clone_to_owned().map(Into::into)
    }
}

struct Observation {
    socket: std::net::TcpStream,
    requested: bool,
    simulated_failure: bool,
}

impl Observation {
    fn verify(&self, policy: bool) {
        assert_eq!(self.requested, policy);
        let expected = if self.simulated_failure {
            !policy
        } else {
            policy
        };
        assert_eq!(
            self.socket.nodelay().expect("accepted TCP_NODELAY"),
            expected
        );
    }
}

type Accepted = mpsc::UnboundedReceiver<Observation>;

fn observe(owner: &ApiServerOwner, address: SocketAddr, fail_once: bool) -> Accepted {
    let (tx, rx) = mpsc::unbounded_channel();
    let failure = AtomicBool::new(fail_once);
    owner.observe_tcp(
        address,
        Box::new(move |socket, requested| {
            // Preload the opposite setting so a skipped false write cannot pass.
            socket.set_nodelay(!requested)?;
            let simulated_failure = failure.swap(false, Ordering::Relaxed);
            tx.send(Observation {
                socket: duplicate(socket)?,
                requested,
                simulated_failure,
            })
            .map_err(|_| io::ErrorKind::BrokenPipe)?;
            if simulated_failure {
                return Err(io::ErrorKind::Unsupported.into());
            }
            Ok(())
        }),
    );
    rx
}

async fn connect(
    address: SocketAddr,
    accepted: &mut Accepted,
    cert: Option<&Certificate>,
    alpn: &[u8],
) -> (BoxedApiIo, Observation) {
    let socket = TcpStream::connect(address).await.expect("loopback connect");
    let server = accepted.recv().await.expect("accepted descriptor");
    assert_eq!(
        server.socket.peer_addr().expect("peer"),
        socket.local_addr().expect("client")
    );
    let io: BoxedApiIo = if let Some(cert) = cert {
        cert.connect(socket, alpn).await
    } else {
        Box::new(socket)
    };
    (io, server)
}

struct HttpSession {
    socket: Observation,
    io: BufReader<BoxedApiIo>,
    address: SocketAddr,
}

impl HttpSession {
    async fn open(
        address: SocketAddr,
        accepted: &mut Accepted,
        cert: Option<&Certificate>,
    ) -> Self {
        let (io, socket) = connect(address, accepted, cert, b"http/1.1").await;
        Self {
            socket,
            io: BufReader::new(io),
            address,
        }
    }

    async fn exchange_status(&mut self, query: &str) -> String {
        self.io
            .get_mut()
            .write_all(query.as_bytes())
            .await
            .expect("HTTP request");
        self.io
            .get_mut()
            .flush()
            .await
            .expect("submit HTTP request");
        let mut head = String::new();
        self.io.read_line(&mut head).await.expect("status");
        head
    }

    async fn version(&mut self, policy: bool, token: &str) -> Value {
        let query = format!(
            "GET {HTTP} HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {token}\r\nConnection: keep-alive\r\n\r\n",
            self.address
        );
        let head = self.exchange_status(&query).await;
        assert!(head.starts_with("HTTP/1.1 200 "), "{head:?}");
        let mut length = None;
        loop {
            let mut line = String::new();
            assert_ne!(
                self.io.read_line(&mut line).await.expect("header"),
                0,
                "early EOF"
            );
            if line == "\r\n" {
                break;
            }
            if let Some((key, val)) = line.split_once(':')
                && key.eq_ignore_ascii_case("content-length")
            {
                assert!(
                    length
                        .replace(val.trim().parse::<usize>().expect("body size"))
                        .is_none()
                );
            }
        }
        let mut body = vec![0; length.expect("content length")];
        self.io
            .read_exact(&mut body)
            .await
            .expect("entire HTTP response");
        self.socket.verify(policy);
        let parsed: Value = serde_json::from_slice(&body).expect("version JSON");
        assert_eq!(parsed["name"], "weneed-core");
        parsed
    }
}

async fn http_version(
    address: SocketAddr,
    accepted: &mut Accepted,
    cert: Option<&Certificate>,
    policy: bool,
) -> Value {
    let mut session = HttpSession::open(address, accepted, cert).await;
    session.version(policy, AUTH).await
}

async fn multiplexed(
    address: SocketAddr,
    accepted: &mut Accepted,
    cert: Option<&Certificate>,
    policy: bool,
    version: &Value,
    shared: bool,
) {
    let (io, socket) = connect(address, accepted, cert, b"h2").await;
    let (sender, conn) = h2::client::handshake(io).await.expect("HTTP/2 connection");
    let task = tokio::spawn(conn);
    let scheme = if cert.is_some() { "https" } else { "http" };
    let call = || request(sender.clone(), scheme, address, RPC, true, Some(&[0; 5]));
    let (a, b, c, d) = tokio::join!(call(), call(), call(), call());
    let expected = expect_wire(version);
    for response in [a, b, c, d] {
        assert_eq!(response.status, StatusCode::OK);
        assert_eq!(response.code.as_deref(), Some("0"));
        assert_eq!(response.payload, expected);
    }
    if shared {
        let response = request(sender.clone(), scheme, address, HTTP, true, None).await;
        assert_eq!(response.status, StatusCode::OK);
        assert_eq!(
            serde_json::from_slice::<Value>(&response.payload).expect("H2 version"),
            *version
        );
    }
    socket.verify(policy);
    drop((sender, socket));
    task.await
        .expect("join H2 driver")
        .expect("graceful H2 close");
}

#[tokio::test]
async fn accepted_options_reach_http_grpc_and_mixed_endpoints_with_and_without_tls() {
    let identity = Certificate::new();
    for cert in [None, Some(&identity)] {
        for flag in [None, Some(true), Some(false)] {
            timeout(BOUND, async {
                let policy = flag.unwrap_or(true);
                let (address, http) = start_one(&["weneedHttp"], flag, cert);
                let version =
                    http_version(address, &mut observe(&http, address, false), cert, policy).await;
                assert!(http.shutdown());
                for protocols in [&["grpc"][..], MIXED] {
                    let (address, owner) = start_one(protocols, flag, cert);
                    let mut accepted = observe(&owner, address, false);
                    let shared = protocols == MIXED;
                    if shared {
                        assert_eq!(
                            http_version(address, &mut accepted, cert, policy).await,
                            version
                        );
                    }
                    multiplexed(address, &mut accepted, cert, policy, &version, shared).await;
                    assert!(owner.shutdown());
                }
                println!(
                    "accepted policy={flag:?} tls={} http=true grpc=true mixed=true streams=4",
                    cert.is_some()
                );
            })
            .await
            .expect("bounded management matrix");
        }
    }
}

#[tokio::test]
async fn tuning_failure_does_not_drop_connections_or_relax_authentication() {
    timeout(BOUND, async {
        for setting in [None, Some(false)] {
            let policy = setting.unwrap_or(true);
            let (address, owner) = start_one(MIXED, setting, None);
            let state = owner.authority_snapshot().expect("published listener");
            let bridge = &state.bridge;
            assert_eq!(bridge.tcp_no_delay_diagnostics(), []);
            let mut accepted = observe(&owner, address, true);
            let mut first = HttpSession::open(address, &mut accepted, None).await;
            assert!(first.socket.simulated_failure);
            let version = first.version(policy, AUTH).await;
            assert_eq!(first.version(policy, AUTH).await, version);
            let failure = crate::api_runtime::ApiTcpNoDelayDiagnostic {
                address,
                failures: 1,
                first_requested: policy,
                first_error: io::ErrorKind::Unsupported,
                last_failed_request: policy,
                recovered: false,
            };
            assert_eq!(bridge.tcp_no_delay_diagnostics(), [failure]);
            // The failed socket must still authenticate every request on it.
            let request =
                format!("GET {HTTP} HTTP/1.1\r\nHost: {address}\r\nConnection: close\r\n\r\n");
            let status = first.exchange_status(&request).await;
            assert!(status.starts_with("HTTP/1.1 401 "), "{status:?}");
            drop(first);
            assert_eq!(
                http_version(address, &mut accepted, None, policy).await,
                version
            );
            assert_eq!(
                bridge.tcp_no_delay_diagnostics(),
                [crate::api_runtime::ApiTcpNoDelayDiagnostic {
                    recovered: true,
                    ..failure
                }]
            );
            assert!(owner.shutdown());
            assert_eq!(bridge.tcp_no_delay_diagnostics(), []);
        }
    })
    .await
    .expect("bounded failure recovery");
}
