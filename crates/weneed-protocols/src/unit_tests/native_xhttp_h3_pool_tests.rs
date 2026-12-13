// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use crate::native_socks_transport::{NativeSocksWrite, NativeStreamingWrite};
use crate::socks_raw_async_session::{RawUploadReady, VlessRawUploadReady};
use crate::vless_quic::client::ClientRegistry;
use crate::vless_raw_native::RawEndpoint;
use crate::vless_raw_state::{RawCounters, RawSessionFacts};
use crate::{AllowAllSocketPolicy, PlatformNetwork, PlatformNetworkCoverage};
use bytes::Bytes;
use http::StatusCode;
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant};
use tokio::sync::Notify;
use weneed_h3_transport::{
    endpoint::{H3EndpointOwner, STEP_TIMEOUT, bounded},
    error::H3Error,
    server::H3ServerConnection,
    task_runtime::{LiveCounts, Snapshot, TrackedRuntime},
    tls,
};
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::{Destination, FirstAddress, Host, Network};

const SERVER_NAME: &str = "h3.test";

#[derive(Default)]
struct ServerObservations {
    connections: usize,
    requests: Vec<ServerRequest>,
}

struct ServerRequest {
    method: String,
    uri: String,
    seq: Option<String>,
    body: Vec<u8>,
}

type ObservedRequest = (String, String, Option<String>, Vec<u8>);

#[derive(Clone)]
struct ControlledClose {
    code: Option<u32>,
    response_finished: Arc<Notify>,
    release: Arc<Notify>,
}

struct TestServer {
    address: SocketAddr,
    ca_pem: String,
    stop: CancellationToken,
    observations: Arc<Mutex<ServerObservations>>,
    terminal: Arc<Mutex<Option<Result<(), String>>>>,
    thread: Option<thread::JoinHandle<()>>,
}

impl TestServer {
    fn authority(&self) -> String {
        format!("{SERVER_NAME}:{}", self.address.port())
    }

    fn start(expected_peer_close: Option<ControlledClose>, final_payload: Option<&'static [u8]>) -> Self {
        let certified = rcgen::generate_simple_self_signed(vec![SERVER_NAME.to_owned()])
            .expect("rcgen certificate");
        use base64ct::Encoding as _;
        let encoded = base64ct::Base64::encode_string(certified.cert.der().as_ref());
        let ca_pem = format!("-----BEGIN CERTIFICATE-----\n{encoded}\n-----END CERTIFICATE-----\n");
        let certificate = CertificateDer::from(certified.cert);
        let private_key = PrivatePkcs8KeyDer::from(certified.signing_key.serialize_der());
        let stop = CancellationToken::new();
        let observations = Arc::new(Mutex::new(ServerObservations::default()));
        let terminal = Arc::new(Mutex::new(None));
        let (address_tx, address_rx) = mpsc::channel();
        let (thread_stop, thread_observations, thread_terminal) = (
            stop.clone(),
            Arc::clone(&observations),
            Arc::clone(&terminal),
        );
        let thread = thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("server island");
            let result = runtime
                .block_on(server_main(
                    address_tx,
                    certificate,
                    private_key,
                    thread_stop,
                    thread_observations,
                    expected_peer_close,
                    final_payload,
                ))
                .map_err(|error| format!("{error}"));
            *thread_terminal.lock().unwrap() = Some(result);
        });
        let address = address_rx.recv().expect("server address");
        Self {
            address,
            ca_pem,
            stop,
            observations,
            terminal,
            thread: Some(thread),
        }
    }

    fn observed(&self) -> (usize, Vec<ObservedRequest>) {
        let observations = self.observations.lock().unwrap();
        let requests = observations
            .requests
            .iter()
            .map(|request| {
                (
                    request.method.clone(),
                    request.uri.clone(),
                    request.seq.clone(),
                    request.body.clone(),
                )
            })
            .collect();
        (observations.connections, requests)
    }

    fn stop(mut self) {
        self.stop.cancel();
        self.thread
            .take()
            .expect("server thread")
            .join()
            .expect("server thread join");
        let terminal = self.terminal.lock().unwrap().take();
        assert_eq!(terminal, Some(Ok(())), "server terminal must be clean");
    }
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.stop.cancel();
        if let Some(worker) = self.thread.take() {
            let _ = worker.join();
        }
    }
}

async fn server_main(
    address_tx: mpsc::Sender<SocketAddr>,
    certificate: CertificateDer<'static>,
    private_key: PrivatePkcs8KeyDer<'static>,
    stop: CancellationToken,
    observations: Arc<Mutex<ServerObservations>>,
    expected_peer_close: Option<ControlledClose>,
    final_payload: Option<&'static [u8]>,
) -> Result<(), H3Error> {
    let counts = Arc::new(LiveCounts::default());
    let tracked = Arc::new(TrackedRuntime::new(Arc::clone(&counts.tasks)));
    let owner = H3EndpointOwner::server(
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        tls::server_config(vec![certificate], private_key.into())?,
        &counts,
        &tracked,
    )?;
    address_tx
        .send(owner.local_addr()?)
        .map_err(|_| H3Error::Protocol("address channel closed".to_owned()))?;

    'connections: loop {
        if stop.is_cancelled() {
            break 'connections;
        }
        let accepted = tokio::select! {
            biased;
            () = stop.cancelled() => break 'connections,
            result = H3ServerConnection::accept(&owner, &counts) => result,
        };
        let mut connection = match accepted {
            Ok(connection) => connection,
            Err(H3Error::Timeout(_)) => continue 'connections,
            Err(error) => return Err(error),
        };
        observations.lock().unwrap().connections += 1;
        'requests: loop {
            if stop.is_cancelled() {
                connection.shutdown().await?;
                continue 'connections;
            }
            let incoming = tokio::select! {
                biased;
                () = stop.cancelled() => {
                    connection.shutdown().await?;
                    break 'connections;
                }
                result = connection.recv_request(&counts) => result,
            };
            let mut request = match incoming {
                Ok(request) => request,
                Err(H3Error::Timeout(_)) => continue 'requests,
                Err(_) => continue 'connections,
            };
            let head = request.request();
            let method = head.method().to_string();
            let uri = head.uri().to_string();
            let seq = head
                .uri()
                .query()
                .and_then(|query| query.split('&').find_map(|pair| pair.strip_prefix("seq=")))
                .map(str::to_owned);
            let body = request.recv_full_body().await?;
            let final_request = final_payload.is_some_and(|expected| expected == body.as_slice());
            observations.lock().unwrap().requests.push(ServerRequest {
                method,
                uri,
                seq: seq.clone(),
                body,
            });
            let response = http::Response::builder()
                .status(StatusCode::OK)
                .body(())
                .map_err(|error| H3Error::Protocol(format!("response build: {error}")))?;
            request.respond(response, Bytes::new()).await?;
            if final_request {
                let reason = bounded("client H3 close", connection.quic_handle().closed()).await?;
                assert!(matches!(reason, quinn::ConnectionError::ApplicationClosed(ref close)
                    if close.error_code.into_inner() == 0x100), "unexpected native H3 peer close: {reason:?}");
                break 'connections;
            }
            if seq.as_deref() == Some("1")
                && observations.lock().unwrap().connections == 1
                && let Some(control) = &expected_peer_close
            {
                control.response_finished.notify_one();
                tokio::select! {
                    () = stop.cancelled() => break 'connections,
                    result = bounded("completed POST close release", control.release.notified()) => result?,
                }
                if let Some(code) = control.code {
                    connection
                        .quic_handle()
                        .close(code.into(), b"completed POST");
                } else if let Ok((mut send, _)) = connection.quic_handle().open_bi().await {
                    let _ = send.finish();
                    let _ = bounded("client H3 protocol close", connection.quic_handle().closed()).await;
                }
                continue 'connections;
            }
        }
    }
    let address = owner.close_and_drain().await?;
    weneed_h3_transport::endpoint::immediate_rebind(address)?;
    assert_eq!(counts.snapshot(), Snapshot::ZERO);
    Ok(())
}

struct NativeClient {
    endpoint: RawEndpoint,
    registry: Arc<ClientRegistry>,
    counters: Arc<RawCounters>,
}

impl NativeClient {
    fn new(server: &TestServer) -> Self {
        Self::with_registry(server, ClientRegistry::new(4, 2))
    }

    fn with_registry(server: &TestServer, registry: ClientRegistry) -> Self {
        let cfg = serde_json::json!({
            "general":{"schema":{"major":1,"minor":0}},
            "inbound":[{"tag":"local","protocol":"socks","listen":{"address":"127.0.0.1","port":10801}}],
            "outbound":[{"tag":"h3-out","protocol":"vless","server":{"address":"127.0.0.1","port":server.address.port()},
                "settings":{"uuid":"00112233-4455-6677-8899-aabbccddeeff"},
                "security":{"type":"tls","settings":{"serverName":SERVER_NAME,"trust":{"caCerts":[server.ca_pem]}}},
                "transport":{"type":"xhttp","settings":{"host":server.authority(),"path":"/api/",
                    "httpVersion":"h3","mode":"packet-up","padding":{"bytes":1},
                    "packetUp":{"minPostsIntervalMs":0},"placement":{"seq":{"in":"query","key":"seq"}},
                    "xmux":{"maxConnections":1,"maxRequests":200}}}}],
            "route":{"final":"h3-out"}
        });
        let cfg = weneed_config_adapter::parse_native_config_json(&cfg.to_string()).unwrap();
        let stream = cfg.outbounds()[0].stream().unwrap();
        assert!(crate::xhttp_h1_packet_outbound::Client::prepare(stream).is_err());
        assert!(crate::xhttp_h1_outbound::Client::prepare(stream).is_err());
        assert!(crate::xhttp_h2_outbound::UploadPlan::prepare(stream).is_err());
        let counters = Arc::<RawCounters>::default();
        let registry = Arc::new(registry);
        use rustls::pki_types::pem::PemObject as _;
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(CertificateDer::from_pem_slice(server.ca_pem.as_bytes()).unwrap())
            .unwrap();
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let verifier = rustls::client::WebPkiServerVerifier::builder_with_provider(
            Arc::new(roots),
            Arc::clone(&provider),
        )
        .build()
        .unwrap();
        let deadlines = crate::RealityClientDeadlinePolicy::new(
            STEP_TIMEOUT,
            STEP_TIMEOUT,
            STEP_TIMEOUT,
            Duration::from_millis(5),
        )
        .unwrap();
        let security =
            crate::CoreVlessClientConfig::new(deadlines, [26, 6, 27], provider, verifier);
        let mut endpoint = RawEndpoint::prepare(
            &cfg.outbounds()[0],
            PlatformNetwork::new(
                Arc::new(AllowAllSocketPolicy),
                PlatformNetworkCoverage::all(),
            ),
            Some(&security),
            Arc::clone(&counters),
            None,
            Arc::new(FirstAddress),
        )
        .unwrap();
        endpoint.set_quic_registry(&registry);
        Self {
            endpoint,
            registry,
            counters,
        }
    }

    async fn send(&self, payloads: &[&[u8]]) -> String {
        let facts = Arc::new(RawSessionFacts::new());
        let target = Destination::new(Network::Tcp, Host::Ip(Ipv4Addr::LOCALHOST.into()), 443);
        let ready = self
            .endpoint
            .begin(
                &target,
                Instant::now() + STEP_TIMEOUT,
                &facts.cancellation,
                Arc::clone(&facts),
            )
            .await
            .unwrap();
        let RawUploadReady::Vless(VlessRawUploadReady { mut writer, .. }) = ready else {
            panic!("expected an H3 VLESS session")
        };
        let id = writer.session_id().unwrap().to_owned();
        assert!(!id.is_empty());
        for &payload in payloads {
            assert_eq!(writer.write(payload).await.unwrap(), payload.len());
        }
        assert!(matches!(
            writer.finish_upload().await.unwrap(),
            crate::VlessRawUploadEnd::XhttpPacketUploadsDrained { .. }
        ));
        id
    }

    async fn shutdown(&self) {
        // Quinn can spend three PTOs draining. The registry still joins its
        // supervisors after that budget expires, so bound the join separately.
        tokio::time::timeout(
            STEP_TIMEOUT + Duration::from_secs(2),
            self.registry.shutdown(STEP_TIMEOUT),
        )
        .await
        .expect("H3 registry shutdown stalled");
        let terminal = self.registry.snapshot();
        assert_eq!(terminal.drain_timeouts, 0, "{terminal:?}");
    }

    async fn wait_parent_end(&self) {
        tokio::time::timeout(STEP_TIMEOUT, async {
            while self.registry.snapshot().connections != 0 {
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        })
        .await
        .expect("H3 parent retained after observed QUIC close");
    }
}

fn verify_packets(
    server: &TestServer,
    expected_connections: usize,
    expected: &[(&str, &str, &[u8])],
) {
    let (connections, requests) = server.observed();
    assert_eq!(connections, expected_connections);
    let mut packets = requests
        .iter()
        .filter(|(method, _, seq, _)| method == "POST" && seq.as_deref() != Some("0"))
        .map(|(_, uri, seq, body)| {
            (
                uri.parse::<http::Uri>().unwrap(),
                seq.as_deref().unwrap(),
                body,
            )
        });
    for &(id, seq, body) in expected {
        let (uri, actual_seq, seen) = packets.next().unwrap();
        assert!(
            uri.path()
                .trim_end_matches('/')
                .ends_with(&format!("/{id}")),
            "{uri}"
        );
        assert_eq!(actual_seq, seq);
        assert_eq!(seen.as_slice(), body);
    }
    assert!(packets.next().is_none(), "extra application POST");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn existing_h3_packet_attempts_reuse_the_physical_parent() {
    let server = TestServer::start(None, Some(b"gamma"));
    let client = NativeClient::new(&server);
    let id = client.send(&[b"alpha", b"beta"]).await;
    let second = client.send(&[b"gamma"]).await;
    assert_ne!(id, second);
    client.shutdown().await;
    assert!(
        client.registry.snapshot().clean(),
        "{:?}",
        client.registry.snapshot()
    );
    assert_eq!(client.counters.io.values().0, 0);
    verify_packets(
        &server,
        1,
        &[
            (&id, "1", b"alpha"),
            (&id, "2", b"beta"),
            (&second, "1", b"gamma"),
        ],
    );
    server.stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fresh_h3_session_after_idle_parent_close_uses_a_new_quic_connection() {
    let close = ControlledClose {
        code: Some(0x100),
        response_finished: Arc::new(Notify::new()),
        release: Arc::new(Notify::new()),
    };
    let server = TestServer::start(Some(close.clone()), Some(b"two"));
    let client = NativeClient::new(&server);
    let first = client.send(&[b"one"]).await;
    tokio::time::timeout(STEP_TIMEOUT, close.response_finished.notified())
        .await
        .unwrap();
    close.release.notify_one();
    client.wait_parent_end().await;
    let second = client.send(&[b"two"]).await;
    assert_ne!(first, second);
    client.shutdown().await;
    assert!(
        client.registry.snapshot().clean(),
        "{:?}",
        client.registry.snapshot()
    );
    verify_packets(&server, 2, &[(&first, "1", b"one"), (&second, "1", b"two")]);
    server.stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h3_single_parent_can_redial_as_soon_as_the_peer_closes() {
    exercise_h3_replacement(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn turnover_shared_h3_redials_with_one_connection_window() {
    exercise_h3_replacement(true).await;
}

async fn exercise_h3_replacement(tight: bool) {
    let close = ControlledClose {
        code: Some(0x100),
        response_finished: Arc::new(Notify::new()),
        release: Arc::new(Notify::new()),
    };
    let server = TestServer::start(Some(close.clone()), Some(b"two"));
    let budget = crate::quic_shared::QuicMemoryBudget::new(if tight { u64::MAX } else { 0 });
    let client = NativeClient::with_registry(
        &server,
        ClientRegistry::new(4, 2).with_shared_memory_budget(Arc::clone(&budget)),
    );
    let first = client.send(&[b"one"]).await;
    bounded("first H3 response", close.response_finished.notified())
        .await
        .unwrap();
    let cost = budget.used_bytes();
    assert_eq!(cost, 31_457_280);
    if tight {
        budget.set_limit_bytes(cost);
    }
    close.release.notify_one();
    bounded("H3 parent retirement", async {
        while client.registry.snapshot().active_connections() != 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    let second = client.send(&[b"two"]).await;
    assert_ne!(first, second);
    if tight {
        assert!(budget.used_bytes() <= cost);
        assert_eq!(budget.snapshot().peak_used_bytes, cost);
        assert_eq!(budget.snapshot().rejected_total, 0);
    }
    client.shutdown().await;
    assert_eq!(budget.used_bytes(), 0);
    let end = client.registry.snapshot();
    assert!(end.peak_retiring_per_pool > 0);
    assert_eq!(end.connections_established, 2);
    assert_eq!(end.retiring_connections, 0);
    assert!(end.clean(), "{end:?}");
    verify_packets(&server, 2, &[(&first, "1", b"one"), (&second, "1", b"two")]);
    server.stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h3_pool_shutdown_preserves_driver_failure_after_resources_are_drained() {
    let close = ControlledClose {
        code: Some(0x102),
        response_finished: Arc::new(Notify::new()),
        release: Arc::new(Notify::new()),
    };
    let server = TestServer::start(Some(close.clone()), None);
    let client = NativeClient::new(&server);
    let id = client.send(&[b"marker"]).await;
    tokio::time::timeout(STEP_TIMEOUT, close.response_finished.notified())
        .await
        .unwrap();
    close.release.notify_one();
    client.wait_parent_end().await;
    client.shutdown().await;
    let terminal = client.registry.snapshot();
    assert_eq!(terminal.connections, 0);
    assert_eq!(terminal.streams, 0);
    assert_eq!(terminal.tasks_started, terminal.tasks_joined);
    assert_eq!(terminal.workers_started, terminal.workers_joined);
    verify_packets(&server, 1, &[(&id, "1", b"marker")]);
    server.stop();
    assert_eq!(terminal.h3_driver_failures, 1);
    assert_eq!(terminal.task_failures, 0);
    assert!(
        !terminal.clean(),
        "nonzero H3 driver close was lost: {terminal:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h3_pool_preserves_local_h3_protocol_violation_driver_failure() {
    let close = ControlledClose {
        code: None,
        response_finished: Arc::new(Notify::new()),
        release: Arc::new(Notify::new()),
    };
    let server = TestServer::start(Some(close.clone()), None);
    let client = NativeClient::new(&server);
    let id = client.send(&[b"marker"]).await;
    tokio::time::timeout(STEP_TIMEOUT, close.response_finished.notified())
        .await
        .unwrap();
    close.release.notify_one();
    client.wait_parent_end().await;
    client.shutdown().await;
    let terminal = client.registry.snapshot();
    assert_eq!(terminal.connections, 0);
    assert_eq!(terminal.streams, 0);
    assert_eq!(terminal.tasks_started, terminal.tasks_joined);
    assert_eq!(terminal.workers_started, terminal.workers_joined);
    verify_packets(&server, 1, &[(&id, "1", b"marker")]);
    server.stop();
    assert_eq!(terminal.h3_driver_failures, 1);
    assert_eq!(terminal.task_failures, 0);
    assert!(
        !terminal.clean(),
        "local H3 protocol violation was lost: {terminal:?}"
    );
}
