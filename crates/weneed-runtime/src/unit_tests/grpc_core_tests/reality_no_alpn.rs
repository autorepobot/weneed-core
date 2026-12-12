// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Mechanism scope: an existing low-level authenticated REALITY client with
//! `profile=None` talks to the formal configuration-driven Core gRPC server.
//! JSON still selects its existing fingerprint profile; no new JSON/profile
//! option, cryptographic parameter or insecure certificate verifier is added.
//! A strict task-root TLS1.3 client separately proves ordinary TLS with no
//! ALPN cannot enter the formal h2-configured Core gRPC service.
use super::*;
use std::sync::atomic::AtomicUsize;

use weneed_reality_server_flight::CancellationToken;
use weneed_reality_wire::{RealityClientAuth, RealityMldsa65Verifier};
use rustls::client::danger::ServerCertVerifier;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use weneed_transport_core::RealityClientConnectionFactory;

use crate::grpc_transport::{GrpcStream, StreamLease};
use crate::grpc_wire::{GrpcMode, ResponseCompletion, StatusPolicy};
use crate::reality_async::RustlsAsyncStream;
use crate::reality_client::{NativeRealityEstablished, RealityClientConnector};
use crate::xhttp_request_cancellation::XhttpRequestCancellation;

trait TestIo: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> TestIo for T {}
type BoxIo = Box<dyn TestIo>;

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}

fn provider_and_verifier() -> (
    Arc<rustls::crypto::CryptoProvider>,
    Arc<dyn ServerCertVerifier>,
) {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut roots = rustls::RootCertStore::empty();
    roots.add(CertificateDer::from(ORDINARY_ROOT)).unwrap();
    let verifier = rustls::client::WebPkiServerVerifier::builder_with_provider(
        Arc::new(roots),
        Arc::clone(&provider),
    )
    .build()
    .unwrap();
    (provider, verifier)
}

fn connector(wrong_key: bool, wrong_name: bool, mldsa: Option<&[u8]>) -> RealityClientConnector {
    let (provider, verifier) = provider_and_verifier();
    let secret = if wrong_key {
        [0x37; 32]
    } else {
        REALITY_SECRET
    };
    let key = weneed_vless_encryption::x25519_public_key(&secret).unwrap();
    let short_id = [0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80];
    // None is the existing native ClientConfig path, whose ALPN list is empty.
    let factory = if let Some(verify) = mldsa {
        RealityClientConnectionFactory::new_with_mldsa65(
            [26, 6, 27],
            key,
            &short_id,
            provider,
            verifier,
            Arc::new(RealityMldsa65Verifier::from_bytes(verify).unwrap()),
            None,
        )
    } else {
        RealityClientConnectionFactory::new([26, 6, 27], key, &short_id, provider, verifier, None)
    }
    .unwrap();
    let deadlines = RealityClientDeadlinePolicy::new(
        Duration::from_secs(5),
        Duration::from_secs(2),
        Duration::from_secs(2),
        Duration::from_millis(10),
    )
    .unwrap();
    RealityClientConnector::new_with_platform(
        factory,
        ServerName::try_from(if wrong_name {
            "wrong.grpc-core.invalid"
        } else {
            REALITY_NAME
        })
        .unwrap()
        .to_owned(),
        deadlines,
        platform(),
    )
}

async fn connect(
    connector: &RealityClientConnector,
    address: SocketAddr,
) -> Result<NativeRealityEstablished, RealityClientRuntimeError> {
    // This production entry is available under experimental-vless-raw-async;
    // the shorthand connect_native also requires the separate H2 feature.
    connector
        .connect_native_with_tcp_observation(
            address,
            None,
            Some(Instant::now() + BOUND),
            XhttpRequestCancellation::single(CancellationToken::new()),
            |_| {},
        )
        .await
}

fn authenticated(outcome: NativeRealityEstablished) -> BoxIo {
    let NativeRealityEstablished::RealityAuthenticated(stream) = outcome else {
        panic!("ordinary certificate fallback must not become a gRPC tunnel");
    };
    assert_eq!(
        stream.negotiated_protocol_version(),
        Some(rustls::ProtocolVersion::TLSv1_3)
    );
    assert_eq!(stream.negotiated_alpn(), None);
    eprintln!(
        "GRPC_REALITY_NATIVE_HANDSHAKE verification=RealityAuthenticated tls_version=TLSv1_3 negotiated_alpn=None profile=None"
    );
    Box::new(stream)
}

struct Lease(Arc<AtomicUsize>);
impl StreamLease for Lease {}
impl Drop for Lease {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

#[derive(Debug)]
struct RpcReceipt {
    upload_len: usize,
    upload_sha256: String,
    download_len: usize,
    download_sha256: String,
    status: Option<ResponseCompletion>,
}

fn request_header(target: SocketAddr) -> Vec<u8> {
    let mut user_id = [0; 16];
    user_id[15] = 1;
    let request = weneed_vless_wire::RequestHeader {
        user_id,
        command: weneed_vless_wire::Command::Tcp,
        destination: Some(weneed_vless_wire::Destination {
            port: target.port(),
            address: weneed_vless_wire::Address::Domain(TARGET_DOMAIN.to_owned()),
        }),
        addons: weneed_vless_wire::HeaderAddons::default(),
    };
    let mut bytes = Vec::new();
    weneed_vless_wire::encode_request(&mut bytes, &request).unwrap();
    bytes
}

async fn rpc(
    io: BoxIo,
    target: SocketAddr,
    salt: usize,
    bound: Duration,
) -> Result<RpcReceipt, std::io::Error> {
    let (sender, driver) = tokio::time::timeout(BOUND, h2::client::handshake(io))
        .await
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "H2 handshake deadline"))?
        .map_err(std::io::Error::other)?;
    let driver = tokio::spawn(driver);
    let leases = Arc::new(AtomicUsize::new(0));
    let result = tokio::time::timeout(bound, async {
        let mut sender = sender.ready().await.map_err(std::io::Error::other)?;
        let request = http::Request::builder()
            .method("POST")
            .uri("https://authority.grpc-core.invalid/GrpcCore/Upload")
            .header("content-type", "application/grpc")
            .header("te", "trailers")
            .body(())
            .map_err(std::io::Error::other)?;
        let (response, send) = sender
            .send_request(request, false)
            .map_err(std::io::Error::other)?;
        leases.fetch_add(1, Ordering::AcqRel);
        let mut stream = GrpcStream::client(
            response,
            send,
            GrpcMode::Tun,
            StatusPolicy::Strict,
            None,
            Box::new(Lease(Arc::clone(&leases))),
        );
        let upload = payload(70_003, salt);
        stream.write_all(&request_header(target)).await?;
        stream.write_all(&upload).await?;
        stream.shutdown().await?;
        let mut prefix = [0; 2];
        stream.read_exact(&mut prefix).await?;
        if prefix != [0, 0] {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "VLESS response header differs",
            ));
        }
        let mut download = Vec::new();
        (&mut stream)
            .take(79_112)
            .read_to_end(&mut download)
            .await?;
        if download != payload(79_111, salt + 1) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "business response differs",
            ));
        }
        let receipt = RpcReceipt {
            upload_len: upload.len(),
            upload_sha256: sha256(&upload),
            download_len: download.len(),
            download_sha256: sha256(&download),
            status: stream.completion(),
        };
        if receipt.status != Some(ResponseCompletion::GrpcOk) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "actual successful final gRPC status missing",
            ));
        }
        Ok(receipt)
    })
    .await
    .map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "test RPC observation deadline",
        )
    })
    .and_then(std::convert::identity);
    // This mechanism client owns its driver directly, rather than Core's pool.
    // Explicit task cancellation/join is cleanup after the RPC observation,
    // never a claim that RPC trailers imply physical TLS/TCP closure.
    driver.abort();
    let driver_outcome = driver.await;
    eprintln!(
        "GRPC_REALITY_NATIVE_DRIVER_RECLAIM driver_outcome={driver_outcome:?} active_rpc_leases={}",
        leases.load(Ordering::Acquire)
    );
    assert_eq!(leases.load(Ordering::Acquire), 0);
    result
}

fn start_reality_server(assets: &Assets, proof: bool) -> CoreInstance {
    let listener = reservation();
    let mut value = server_value(listener.local_addr().unwrap());
    assets.stream(
        &mut value["inbound"][0],
        Cell::new(Outer::Reality, 0),
        true,
    );
    if proof {
        value["inbound"][0]["security"]["settings"]["mldsa65Seed"] =
            json!(base64(&MLDSA_SEED, true));
    }
    start_server(&value, listener)
}

fn assert_terminal(control: &CoreControl, report: &CoreRunReport, address: SocketAddr) {
    assert!(report.cleanup_failures().is_empty(), "{report:?}");
    assert!(!report.shutdown_bound_exceeded(), "{report:?}");
    let state = control.native_vless_server_snapshot().unwrap();
    assert_eq!(
        (
            state.active,
            state.handshakes,
            state.session_tasks,
            state.raw_io,
            state.worker_threads,
            state.tasks_aborted,
        ),
        (0, 0, 0, 0, 0, 0),
        "{state:?}",
    );
    assert_eq!(state.tasks_started, state.tasks_joined, "{state:?}");
    let Some(VlessServerCoreReport::Grpc(grpc)) = report.native_vless_server() else {
        panic!("actual gRPC report missing");
    };
    assert_eq!(
        (
            grpc.parents_active,
            grpc.parent_handshakes_active,
            grpc.queued_rpcs,
            grpc.parent_task_panics,
        ),
        (0, 0, 0, 0),
    );
    assert_eq!(grpc.parent_tasks_started, grpc.parent_tasks_joined);
    assert_eq!(grpc.parent_tasks_finished, grpc.parent_tasks_joined);
    assert!(TcpListener::bind(address).is_ok());
}

fn close_and_report(server: CoreInstance, requests: usize) -> Arc<CoreRunReport> {
    let control = server.control();
    finish_server(server, requests, requests);
    let report = control.wait().unwrap();
    let Some(VlessServerCoreReport::Grpc(grpc)) = report.native_vless_server() else {
        panic!("actual gRPC report missing");
    };
    assert_eq!(
        (
            grpc.parents_active,
            grpc.parent_handshakes_active,
            grpc.queued_rpcs
        ),
        (0, 0, 0)
    );
    assert_eq!(grpc.parent_tasks_started, grpc.parent_tasks_joined);
    assert_eq!(grpc.parent_tasks_finished, grpc.parent_tasks_joined);
    report
}

#[test]
fn grpc_core_server_accepts_authenticated_reality_without_alpn_for_real_h2_rpc() {
    let assets = Assets::new(Outer::Reality);
    let server = start_reality_server(&assets, false);
    let address = server.listener_addrs()[0];
    let target = Target::after_upload_eof(payload(70_003, 239), payload(79_111, 240));
    let runtime = runtime();
    let observed = runtime.block_on(async {
        let outcome = connect(&connector(false, false, None), address)
            .await
            .map_err(std::io::Error::other)?;
        rpc(authenticated(outcome), target.address, 239, BOUND).await
    });
    // Always stop/join the formal server before reporting old-gate failure.
    let control = server.control();
    let report = server.shutdown().unwrap();
    assert_terminal(&control, &report, address);
    eprintln!(
        "GRPC_REALITY_NO_ALPN_RPC observed={observed:?} server={:?}",
        report.native_vless_server()
    );
    if observed.is_err() {
        drop(target);
    } else {
        target.join();
    }
    let receipt = observed.expect(
        "authenticated REALITY/TLS1.3 with no negotiated ALPN must reach the formal Core H2/gRPC service",
    );
    assert_eq!((receipt.upload_len, receipt.download_len), (70_003, 79_111));
    assert_eq!(receipt.upload_sha256, sha256(&payload(70_003, 239)));
    assert_eq!(receipt.download_sha256, sha256(&payload(79_111, 240)));
    let Some(VlessServerCoreReport::Grpc(grpc)) = report.native_vless_server() else {
        panic!("actual gRPC report missing");
    };
    assert_eq!(
        (
            grpc.parents_accepted,
            grpc.requests_received,
            grpc.request_end_streams_received,
            grpc.response_trailers_queued
        ),
        (1, 1, 1, 1)
    );
}

async fn ordinary_none_alpn(address: SocketAddr) -> Result<BoxIo, std::io::Error> {
    let (provider, _) = provider_and_verifier();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(CertificateDer::from(ORDINARY_ROOT)).unwrap();
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(std::io::Error::other)?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let connection = rustls::ClientConnection::new(
        Arc::new(config),
        ServerName::try_from(REALITY_NAME).unwrap().to_owned(),
    )
    .map_err(std::io::Error::other)?;
    let socket = tokio::net::TcpStream::connect(address).await?;
    let mut stream = RustlsAsyncStream::from_client(socket, connection);
    tokio::time::timeout(BOUND, stream.complete_client_handshake())
        .await
        .map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "ordinary certificate fallback deadline",
            )
        })??;
    assert_eq!(
        stream.negotiated_protocol_version(),
        Some(rustls::ProtocolVersion::TLSv1_3)
    );
    assert_eq!(stream.negotiated_alpn(), None);
    Ok(Box::new(stream))
}

async fn explicit_http1_alpn(address: SocketAddr) -> Result<(), std::io::Error> {
    let (provider, verifier) = provider_and_verifier();
    let key = weneed_vless_encryption::x25519_public_key(&REALITY_SECRET).unwrap();
    let auth = RealityClientAuth::new(
        [26, 6, 27],
        key,
        &[0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80],
        verifier,
    )
    .unwrap();
    // This is the production REALITY verifier/session-id construction, not
    // an insecure verifier. Only the ordinary native ALPN list differs.
    let mut config = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .map_err(std::io::Error::other)?
        .dangerous()
        .with_custom_certificate_verifier(auth.certificate_verifier())
        .with_no_client_auth()
        .with_client_hello_session_id_provider(auth.session_id_provider());
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let connection = rustls::ClientConnection::new(
        Arc::new(config),
        ServerName::try_from(REALITY_NAME).unwrap().to_owned(),
    )
    .map_err(std::io::Error::other)?;
    let socket = tokio::net::TcpStream::connect(address).await?;
    let mut stream = RustlsAsyncStream::from_client(socket, connection);
    let result = tokio::time::timeout(BOUND, stream.complete_client_handshake())
        .await
        .map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "explicit HTTP/1.1 ALPN deadline",
            )
        })?;
    eprintln!(
        "GRPC_REALITY_HTTP1_OFFER handshake={result:?} verification={:?} negotiated_alpn={:?}",
        auth.verification_outcome(),
        stream.negotiated_alpn()
    );
    result
}

#[test]
fn grpc_core_no_alpn_identity_and_ordinary_certificate_fallback_never_become_proxy_rpcs() {
    let assets = Assets::new(Outer::Reality);
    let server = start_reality_server(&assets, false);
    let address = server.listener_addrs()[0];
    let target_count = reservation();
    target_count.set_nonblocking(true).unwrap();
    let target_address = target_count.local_addr().unwrap();
    let runtime = runtime();
    runtime.block_on(async {
        let wrong = connect(&connector(true, false, None), address)
            .await
            .unwrap();
        let NativeRealityEstablished::WebPkiFallback(stream) = wrong else {
            panic!("wrong REALITY key must not authenticate");
        };
        assert_eq!(stream.negotiated_alpn(), None);
        let attempted = rpc(
            Box::new(stream),
            target_address,
            241,
            Duration::from_millis(400),
        )
        .await;
        assert!(
            attempted.is_err(),
            "ordinary fallback unexpectedly produced successful gRPC: {attempted:?}"
        );
        let wrong_name = connect(&connector(false, true, None), address).await;
        assert!(
            matches!(
                wrong_name,
                Err(RealityClientRuntimeError::Tls(_)
                    | RealityClientRuntimeError::Authentication(_))
            ),
            "wrong identity must retain its typed certificate/authentication source: {wrong_name:?}"
        );
        let ordinary = ordinary_none_alpn(address).await.unwrap();
        let attempted = rpc(ordinary, target_address, 243, Duration::from_millis(400)).await;
        assert!(
            attempted.is_err(),
            "non-REALITY ordinary TLS must not become proxy RPC: {attempted:?}"
        );
        let http1 = explicit_http1_alpn(address).await;
        assert!(
            http1.is_err(),
            "formal H2 Core service accepted an explicit HTTP/1.1 ALPN offer"
        );
    });
    assert!(
        matches!(target_count.accept(),Err(error) if error.kind()==std::io::ErrorKind::WouldBlock),
        "an authentication/fallback path established an application target connection"
    );
    let recovery = Target::after_upload_eof(payload(70_003, 245), payload(79_111, 246));
    let result = runtime.block_on(async {
        let io = authenticated(
            connect(&connector(false, false, None), address)
                .await
                .unwrap(),
        );
        rpc(io, recovery.address, 245, BOUND).await
    });
    let control = server.control();
    let report = server.shutdown().unwrap();
    assert_terminal(&control, &report, address);
    if result.is_ok() {
        recovery.join();
    } else {
        drop(recovery);
    }
    let receipt = result.expect("same formal Core must recover for authenticated None-ALPN RPC");
    assert_eq!(receipt.status, Some(ResponseCompletion::GrpcOk));
    let Some(VlessServerCoreReport::Grpc(grpc)) = report.native_vless_server() else {
        panic!("gRPC report absent");
    };
    assert_eq!(
        (
            grpc.requests_received,
            grpc.request_end_streams_received,
            grpc.response_trailers_queued
        ),
        (1, 1, 1)
    );
    assert!(
        matches!(target_count.accept(),Err(error) if error.kind()==std::io::ErrorKind::WouldBlock)
    );
    eprintln!(
        "GRPC_REALITY_NO_ALPN_AUTH_SCOPE target_connections_for_failed_paths=0 accepted_proxy_rpcs=1 successful_recovery={receipt:?} parents={}",
        grpc.parents_accepted
    );
}

fn mldsa_public(seed: &[u8; 32]) -> Vec<u8> {
    weneed_reality_server::RealityCertificateTemplate::generate_with_mldsa65_seed(seed)
        .unwrap()
        .mldsa65_verify_key()
        .unwrap()
        .to_vec()
}

#[test]
fn grpc_core_no_alpn_mldsa_wrong_verify_rejects_then_correct_and_legacy_authenticate() {
    let assets = Assets::large_reality();
    let server = start_reality_server(&assets, true);
    let address = server.listener_addrs()[0];
    let runtime = runtime();
    let target_count = reservation();
    target_count.set_nonblocking(true).unwrap();
    let wrong = mldsa_public(&[0x36; 32]);
    let rejected = runtime.block_on(connect(&connector(false, false, Some(&wrong)), address));
    assert!(
        matches!(
            rejected,
            Err(RealityClientRuntimeError::Tls(_) | RealityClientRuntimeError::Authentication(_))
        ),
        "wrong ML-DSA verify must retain its actual typed authentication error: {rejected:?}"
    );
    assert!(
        matches!(target_count.accept(),Err(error) if error.kind()==std::io::ErrorKind::WouldBlock)
    );
    let correct = mldsa_public(&MLDSA_SEED);
    let mut receipts = Vec::new();
    for (verify, salt) in [(Some(correct.as_slice()), 247), (None, 249)] {
        let target = Target::after_upload_eof(payload(70_003, salt), payload(79_111, salt + 1));
        let observed = runtime.block_on(async {
            let io = authenticated(
                connect(&connector(false, false, verify), address)
                    .await
                    .unwrap(),
            );
            rpc(io, target.address, salt, BOUND).await
        });
        if observed.is_ok() {
            target.join();
        } else {
            drop(target);
        }
        receipts.push(observed);
    }
    let report = close_and_report(server, 2);
    for receipt in receipts {
        assert_eq!(receipt.unwrap().status, Some(ResponseCompletion::GrpcOk));
    }
    let Some(VlessServerCoreReport::Grpc(grpc)) = report.native_vless_server() else {
        panic!("gRPC report absent");
    };
    assert_eq!(
        (
            grpc.parents_accepted,
            grpc.requests_received,
            grpc.response_trailers_queued
        ),
        (3, 2, 2)
    );
    assert!(
        matches!(target_count.accept(),Err(error) if error.kind()==std::io::ErrorKind::WouldBlock)
    );
    eprintln!(
        "GRPC_REALITY_NO_ALPN_MLDSA wrong_verify_typed_failure=true failed_target_connections=0 correct_verify_status_zero=true legacy_verify_status_zero=true parent_tasks_joined={}",
        grpc.parent_tasks_joined
    );
}

async fn task_tls_none_alpn(
    address: SocketAddr,
    certificate_file: &str,
) -> Result<BoxIo, std::io::Error> {
    let certificate_pem = std::fs::read(certificate_file)?;
    let certificate =
        CertificateDer::from_pem_slice(&certificate_pem).map_err(std::io::Error::other)?;
    let mut roots = rustls::RootCertStore::empty();
    roots.add(certificate).map_err(std::io::Error::other)?;
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(std::io::Error::other)?
        .with_root_certificates(roots)
        .with_no_client_auth();
    assert_eq!(config.alpn_protocols, [] as [Vec<u8>; 0]);
    let connection = rustls::ClientConnection::new(
        Arc::new(config),
        ServerName::try_from(TLS_NAME).unwrap().to_owned(),
    )
    .map_err(std::io::Error::other)?;
    let socket = tokio::net::TcpStream::connect(address).await?;
    let mut stream = RustlsAsyncStream::from_client(socket, connection);
    tokio::time::timeout(BOUND, stream.complete_client_handshake())
        .await
        .map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "strict ordinary TLS handshake deadline",
            )
        })??;
    assert_eq!(
        stream.negotiated_protocol_version(),
        Some(rustls::ProtocolVersion::TLSv1_3)
    );
    assert_eq!(stream.negotiated_alpn(), None);
    eprintln!(
        "GRPC_ORDINARY_TLS_NO_ALPN_HANDSHAKE strict_certificate_and_sni_verified=true tls_version=TLSv1_3 negotiated_alpn=None"
    );
    Ok(Box::new(stream))
}

#[test]
fn grpc_core_ordinary_tls_without_alpn_rejects_before_h2_or_proxy_business() {
    let assets = Assets::new(Outer::Tls);
    let listener = reservation();
    let mut value = server_value(listener.local_addr().unwrap());
    assets.stream(
        &mut value["inbound"][0],
        Cell::new(Outer::Tls, 0),
        true,
    );
    assert_eq!(
        value["inbound"][0]["security"]["settings"]["alpn"],
        json!(["h2"])
    );
    let server = start_server(&value, listener);
    let address = server.listener_addrs()[0];
    let target = reservation();
    target.set_nonblocking(true).unwrap();
    let target_address = target.local_addr().unwrap();
    let observed = runtime().block_on(async {
        // The nested Result distinguishes a real strict TLS handshake from
        // the subsequent expected H2/RPC rejection at the ALPN gate.
        let io = task_tls_none_alpn(address, &assets.certificates.certificate).await?;
        Ok::<_, std::io::Error>(rpc(io, target_address, 251, BOUND).await)
    });
    let control = server.control();
    let report = server.shutdown().unwrap();
    assert_terminal(&control, &report, address);
    let state = control.native_vless_server_snapshot().unwrap();
    assert_eq!(
        [
            state.reserved_active,
            state.reserved_handshakes,
            state.raw_reads_pending,
            state.raw_writes_pending,
            state.raw_shutdowns_pending,
            state.target_reads_pending,
            state.target_writes_pending,
            state.bridge_queued,
            state.bridge_inflight,
            state.bridge_active,
            state.bridge_worker_alive,
            state.sessions_started,
            state.vless_responses_flushed,
        ],
        [0; 13],
        "{state:?}",
    );
    assert!(!state.listener_alive && !state.owner_alive && !state.runtime_alive);
    let attempted = observed.expect("valid task certificate/SNI must complete strict TLS1.3");
    assert!(attempted.is_err(), "missing ALPN accepted: {attempted:?}");
    assert_eq!(state.tls_handshake_failures, 1);
    assert_eq!(
        state.first_handshake_failure.as_deref(),
        Some("gRPC requires TLS1.3 and h2 ALPN")
    );
    let Some(VlessServerCoreReport::Grpc(grpc)) = report.native_vless_server() else {
        panic!("actual gRPC report missing");
    };
    assert_eq!(
        (
            grpc.parents_accepted,
            grpc.requests_received,
            grpc.request_end_streams_received,
            grpc.response_trailers_queued,
            grpc.read_progress_frames,
        ),
        (1, 0, 0, 0, 0),
    );
    assert!(grpc.first_rpc_identities.is_empty());
    assert!(
        matches!(target.accept(), Err(error) if error.kind() == std::io::ErrorKind::WouldBlock),
        "ordinary TLS with no ALPN reached the business target"
    );
    drop(target);
    assert!(TcpListener::bind(target_address).is_ok());
    eprintln!(
        "GRPC_ORDINARY_TLS_NO_ALPN_REJECT strict_tls_handshake=true target_connections=0 h2_frames=0 proxy_rpcs=0 observed={attempted:?} cleanup={state:?}"
    );
}
