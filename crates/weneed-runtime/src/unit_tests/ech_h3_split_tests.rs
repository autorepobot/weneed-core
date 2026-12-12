// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use weneed_protocols::native_socks_transport::{NativeSocksWrite, NativeStreamingWrite};
use weneed_protocols::socks_raw_async_session::{RawUploadReady, VlessRawUploadReady};
use weneed_protocols::vless_quic::client::ClientRegistry;
use weneed_protocols::vless_raw_native::RawEndpoint;
use weneed_protocols::vless_raw_state::{
    RawCounters, RawSessionFacts, VlessRawFailure, VlessRawFailureKind,
};
use weneed_routing_core::{Destination, Host, Network};

const BOUND: Duration = Duration::from_secs(20);
const INNER: &str = "inner.example";
const ORIGINAL: &str = "outer-a.example";
const ROTATED: &str = "outer-b.example";

struct ObservedRequest {
    method: http::Method,
    inherited: bool,
    sequence: Option<String>,
    body: Vec<u8>,
}

#[derive(Default)]
struct Observed {
    handshakes: Mutex<Vec<bool>>,
    connections: Mutex<Vec<quinn::Connection>>,
    requests: Mutex<Vec<ObservedRequest>>,
    errors: Mutex<Vec<String>>,
}

struct Leg {
    endpoint: quinn::Endpoint,
    seen: Arc<Observed>,
    listener: tokio::task::JoinHandle<()>,
}

struct Identity {
    outer: CertifiedKey,
    inner: CertifiedKey,
    config: Vec<u8>,
    key: HpkePrivateKey,
}

impl Identity {
    fn server(&self, seen: &Arc<Observed>) -> quinn::ServerConfig {
        let observer = Arc::clone(seen);
        let ech = ServerEchConfig::from_config_list_bytes(
            &self.config,
            ALL_SUPPORTED_SUITES[0],
            clone_sk(&self.key),
            Some(&self.config),
            Some(Arc::new(move |event: &ServerEchObservation| {
                observer.handshakes.lock().unwrap().push(event.accepted);
            })),
        )
        .unwrap();
        let tls = build_tls_server_config(
            ORIGINAL,
            self.outer.clone(),
            INNER,
            self.inner.clone(),
            vec![b"h3".to_vec()],
            Some(Arc::new(ech)),
        );
        let crypto =
            quinn::crypto::rustls::QuicServerConfig::try_from(Arc::unwrap_or_clone(tls)).unwrap();
        quinn::ServerConfig::with_crypto(Arc::new(crypto))
    }
}

async fn serve(connection: quinn::Connection, seen: Arc<Observed>) {
    use weneed_h3_transport::{h3, h3_quinn};
    seen.connections.lock().unwrap().push(connection.clone());
    let mut server: h3::server::Connection<h3_quinn::Connection, Bytes> =
        match h3::server::builder()
            .build(h3_quinn::Connection::new(connection))
            .await
        {
            Ok(server) => server,
            Err(error) => {
                seen.errors.lock().unwrap().push(format!("h3 build: {error}"));
                return;
            }
        };
    loop {
        let incoming = match server.accept().await {
            Ok(Some(incoming)) => incoming,
            Ok(None) => break,
            Err(error) => {
                seen.errors
                    .lock()
                    .unwrap()
                    .push(format!("h3 accept: {error}"));
                break;
            }
        };
        let (request, mut stream) = match incoming.resolve_request().await {
            Ok(resolved) => resolved,
            Err(error) => {
                seen.errors
                    .lock()
                    .unwrap()
                    .push(format!("h3 resolve: {error}"));
                break;
            }
        };
        // Drain the request receive half to QUIC FIN for both GET and POST so
        // dropping the stream does not emit STOP_SENDING(0) before the client's
        // first-request finish (which writes an HTTP/3 GREASE frame) completes.
        let mut body = Vec::new();
        loop {
            match stream.recv_data().await {
                Ok(Some(mut part)) => {
                    body.extend_from_slice(&part.copy_to_bytes(part.remaining()));
                }
                Ok(None) => break,
                Err(error) => {
                    seen.errors
                        .lock()
                        .unwrap()
                        .push(format!("h3 recv_data: {error}"));
                    break;
                }
            }
        }
        let inherited = request
            .headers()
            .get("x-inherited")
            .is_some_and(|v| v == "probe");
        let sequence = request
            .uri()
            .query()
            .and_then(|query| query.split('&').find_map(|v| v.strip_prefix("seq=")))
            .map(str::to_owned);
        seen.requests.lock().unwrap().push(ObservedRequest {
            method: request.method().clone(),
            inherited,
            sequence,
            body,
        });
        let response = Response::builder().status(StatusCode::OK).body(()).unwrap();
        if stream.send_response(response).await.is_ok() {
            let _ = stream.finish().await;
        }
    }
}

impl Leg {
    fn start(identity: &Identity) -> Self {
        let seen = Arc::<Observed>::default();
        let endpoint =
            quinn::Endpoint::server(identity.server(&seen), (Ipv4Addr::LOCALHOST, 0).into())
                .unwrap();
        let acceptor = endpoint.clone();
        let observations = Arc::clone(&seen);
        let listener = tokio::spawn(async move {
            let mut sessions = tokio::task::JoinSet::new();
            while let Some(incoming) = acceptor.accept().await {
                let log = Arc::clone(&observations);
                sessions.spawn(async move {
                    match incoming.await {
                        Ok(conn) => serve(conn, log).await,
                        Err(error) => {
                            log.errors
                                .lock()
                                .unwrap()
                                .push(format!("quic accept: {error}"));
                        }
                    }
                });
            }
            while let Some(result) = sessions.join_next().await {
                result.unwrap();
            }
        });
        Self {
            endpoint,
            seen,
            listener,
        }
    }

    fn port(&self) -> u16 {
        self.endpoint.local_addr().unwrap().port()
    }

    async fn finish(self) {
        self.endpoint.close(0x100u32.into(), b"");
        self.seen.connections.lock().unwrap().clear();
        self.listener.await.unwrap();
        self.endpoint.wait_idle().await;
    }
}

struct Pair {
    _dir: TempDirGuard,
    upload: Leg,
    download: Leg,
    rotated: Identity,
    client: RawEndpoint,
    registry: Arc<ClientRegistry>,
}

impl Pair {
    fn new(mismatch: bool) -> Self {
        let dir = TempDirGuard::new("split-h3");
        let ca = issue_ca("Split H3 ECH CA");
        let (outer, _, _, _) = issue_leaf(&ca, &[ORIGINAL, ROTATED], false);
        let (inner, _, _, _) = issue_leaf(&ca, &[INNER], false);
        let ca_file = dir.0.join("ca.pem");
        fs::write(&ca_file, pem_cert(ca.der().as_ref())).unwrap();
        let identity = |id, name| {
            let (config, key, _) = new_ech_keypair(id, name);
            Identity {
                outer: outer.clone(),
                inner: inner.clone(),
                config,
                key,
            }
        };
        let first = identity(21, ORIGINAL);
        let rotated = identity(22, ROTATED);
        let upload = Leg::start(&first);
        let download = Leg::start(if mismatch { &rotated } else { &first });
        let cfg = json!({
            "general":{"schema":{"major":1,"minor":0}},
            "inbound":[{"tag":"local","protocol":"socks","listen":{"address":"127.0.0.1","port":10801}}],
            "outbound":[{"tag":"split","protocol":"vless",
                "server":{"address":"127.0.0.1","port":upload.port()},
                "settings":{"uuid":"00112233-4455-6677-8899-aabbccddeeff"},
                "security":{"type":"tls","settings":{
                    "serverName":INNER,"alpn":["h3"],"trustAutoReload":false,
                    "trust":{"caCertFiles":[ca_file.to_string_lossy()]},
                    "ech":{"enabled":true,"config":Base64::encode_string(&first.config)}
                }},
                "transport":{"type":"xhttp","settings":{
                    "httpVersion":"h3","mode":"packet-up","host":INNER,"path":"/split/",
                    "headers":{"X-Inherited":"probe"},"padding":{"bytes":1},
                    "placement":{"seq":{"in":"query","key":"seq"}},
                    "packetUp":{"minPostsIntervalMs":0},"xmux":{"maxConnections":1,"maxRequests":200},
                    "download":{"host":INNER,"httpVersion":"h3",
                        "server":{"address":"127.0.0.1","port":download.port()}}
                }}
            }],"route":{"final":"split"}
        });
        let plan = parse_native_config_json(&cfg.to_string()).unwrap();
        let security = CoreVlessClientConfig::standard(None).unwrap();
        let mut client = RawEndpoint::prepare(
            &plan.outbounds()[0],
            permissive_platform(),
            Some(&security),
            Arc::new(RawCounters::default()),
            None,
            Arc::new(FirstAddress),
        )
        .unwrap();
        let registry = Arc::new(ClientRegistry::new(4, 2));
        client.set_quic_registry(&registry);
        Self {
            _dir: dir,
            upload,
            download,
            rotated,
            client,
            registry,
        }
    }

    fn diagnostic_summary(&self) -> String {
        format!(
            "registry={:?}, upload(handshakes={:?}, conns={}, reqs={}, errors={:?}), download(handshakes={:?}, conns={}, reqs={}, errors={:?})",
            self.registry.snapshot(),
            *self.upload.seen.handshakes.lock().unwrap(),
            self.upload.seen.connections.lock().unwrap().len(),
            self.upload.seen.requests.lock().unwrap().len(),
            *self.upload.seen.errors.lock().unwrap(),
            *self.download.seen.handshakes.lock().unwrap(),
            self.download.seen.connections.lock().unwrap().len(),
            self.download.seen.requests.lock().unwrap().len(),
            *self.download.seen.errors.lock().unwrap(),
        )
    }

    async fn send(&self, data: &[u8]) -> Result<(), (VlessRawFailure, String)> {
        let target = Destination::new(Network::Tcp, Host::Ip(Ipv4Addr::LOCALHOST.into()), 443);
        let facts = Arc::new(RawSessionFacts::new());
        let ready = self
            .client
            .begin(
                &target,
                Instant::now() + BOUND,
                &facts.cancellation,
                Arc::clone(&facts),
            )
            .await
            .map_err(|error| {
                let diag = format!(
                    "facts={:?}, {}",
                    facts.snapshot(),
                    self.diagnostic_summary()
                );
                (error, diag)
            })?;
        let RawUploadReady::Vless(VlessRawUploadReady { mut writer, .. }) = ready else {
            panic!("expected a split VLESS upload")
        };
        assert_eq!(writer.write(data).await.unwrap(), data.len());
        writer.finish_upload().await.unwrap();
        Ok(())
    }

    async fn send_ok(&self, data: &[u8]) {
        if let Err((error, diag)) = self.send(data).await {
            panic!("split H3 send failed: {error:?}; {diag}");
        }
    }

    async fn send_err_kind(&self, data: &[u8]) -> VlessRawFailureKind {
        self.send(data)
            .await
            .expect_err("expected split H3 send to fail")
            .0
            .kind
    }

    async fn verify(&self, data: &[&[u8]]) {
        tokio::time::timeout(BOUND, async {
            while self.download.seen.requests.lock().unwrap().len() < data.len() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
        let uploads = self.upload.seen.requests.lock().unwrap();
        let downloads = self.download.seen.requests.lock().unwrap();
        assert_eq!(uploads.len(), 2 * data.len());
        assert_eq!(downloads.len(), data.len());
        assert!(
            uploads
                .iter()
                .all(|r| r.method == http::Method::POST && r.inherited)
        );
        let prefaces = uploads
            .iter()
            .filter(|r| r.sequence.as_deref() == Some("0"));
        assert_eq!(prefaces.filter(|r| !r.body.is_empty()).count(), data.len());
        let mut packets = uploads
            .iter()
            .filter(|r| r.sequence.as_deref() == Some("1"));
        for expected in data {
            assert_eq!(packets.next().unwrap().body.as_slice(), *expected);
        }
        assert!(packets.next().is_none());
        assert!(
            downloads
                .iter()
                .all(|r| r.method == http::Method::GET && r.inherited)
        );
    }

    async fn finish(self) {
        self.registry.shutdown(BOUND).await;
        let snapshot = self.registry.snapshot();
        assert!(snapshot.clean(), "{snapshot:?}");
        tokio::join!(self.upload.finish(), self.download.finish());
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ech_h3_split_cold_start_authenticates_before_download() {
    let pair = Pair::new(false);
    pair.send_ok(b"first").await;
    pair.verify(&[b"first"]).await;
    assert_eq!(*pair.upload.seen.handshakes.lock().unwrap(), [true]);
    assert_eq!(*pair.download.seen.handshakes.lock().unwrap(), [true]);
    pair.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ech_h3_split_hot_parent_reuses_authenticated_identity() {
    let pair = Pair::new(false);
    pair.send_ok(b"first").await;
    pair.send_ok(b"next").await;
    pair.verify(&[b"first", b"next"]).await;
    assert_eq!(pair.registry.snapshot().connections_established, 2);
    assert_eq!(*pair.download.seen.handshakes.lock().unwrap(), [true]);
    pair.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ech_h3_split_refuses_mismatched_download_name_before_get() {
    let pair = Pair::new(true);
    assert_eq!(
        pair.send_err_kind(b"reject").await,
        VlessRawFailureKind::Io(io::ErrorKind::PermissionDenied)
    );
    assert_eq!(*pair.upload.seen.handshakes.lock().unwrap(), [true]);
    assert_eq!(*pair.download.seen.handshakes.lock().unwrap(), [false]);
    pair.verify(&[]).await;
    pair.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ech_h3_split_retry_name_drift_rejects_cached_download() {
    let pair = Pair::new(false);
    pair.send_ok(b"first").await;
    pair.verify(&[b"first"]).await;
    pair.upload
        .endpoint
        .set_server_config(Some(pair.rotated.server(&pair.upload.seen)));
    pair.upload.seen.connections.lock().unwrap()[0].close(0x100u32.into(), b"rotate");
    tokio::time::timeout(BOUND, async {
        while pair.registry.snapshot().active_connections() != 1 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(
        pair.send_err_kind(b"reject").await,
        VlessRawFailureKind::Io(io::ErrorKind::PermissionDenied)
    );
    assert_eq!(
        *pair.upload.seen.handshakes.lock().unwrap(),
        [true, false, true]
    );
    assert_eq!(*pair.download.seen.handshakes.lock().unwrap(), [true]);
    pair.verify(&[b"first"]).await;
    pair.finish().await;
}
