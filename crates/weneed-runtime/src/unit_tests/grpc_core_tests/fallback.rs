// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! REALITY transparent fallback remains a byte relay after establishment.
//! A real TLS1.3 connection completes strict certificate verification before
//! waiting beyond the Core establishment deadline and exchanging more data.
//! This connection never becomes a gRPC RPC or an authenticated VLESS tunnel.
use super::*;
use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};

use rustls::pki_types::{PrivatePkcs8KeyDer, ServerName};
use rustls::{
    ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection, StreamOwned,
};

const NAME: &str = "fallback.grpc-core.example.test";
const ESTABLISHMENT: Duration = Duration::from_millis(250);
const AFTER_ESTABLISHMENT: Duration = Duration::from_millis(900);

fn server_policy() -> CoreHostPolicy {
    let poll = Duration::from_millis(5);
    let handshake = SocksHandshakePolicy::new(Duration::from_millis(100), poll).unwrap();
    let session = SocksSessionPolicy::new(handshake, ESTABLISHMENT, poll).unwrap();
    let listener = SocksListenerPolicy::new(1, 1, poll, Duration::from_secs(3), session).unwrap();
    CoreHostPolicy::new(1, listener, poll, poll, Duration::from_secs(5))
        .unwrap()
        .with_grpc(GrpcCorePolicy {
            max_connections: 1,
            max_streams_per_connection: 1,
            ..GrpcCorePolicy::strict()
        })
}

fn tls_configs() -> (Arc<ClientConfig>, Arc<ServerConfig>) {
    let generated = rcgen::generate_simple_self_signed(vec![NAME.to_owned()]).unwrap();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut roots = RootCertStore::empty();
    roots.add(generated.cert.der().clone()).unwrap();
    let mut client = ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    client.alpn_protocols = vec![b"h2".to_vec()];
    client.resumption = rustls::client::Resumption::disabled();
    let mut server = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![generated.cert.der().clone()],
            PrivatePkcs8KeyDer::from(generated.signing_key.serialize_der()).into(),
        )
        .unwrap();
    server.alpn_protocols = vec![b"h2".to_vec()];
    server.send_tls13_tickets = 0;
    server.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
    (Arc::new(client), Arc::new(server))
}

#[derive(Debug)]
struct Receipt {
    version: rustls::ProtocolVersion,
    cipher: rustls::CipherSuite,
    before_up: String,
    before_down: String,
    later_up: String,
    later_down: String,
    close_notify_received: bool,
    tcp_eof_received: bool,
}

fn fallback_target(config: Arc<ServerConfig>) -> (Target, Arc<Mutex<Option<Receipt>>>) {
    let receipt = Arc::new(Mutex::new(None));
    let returned = Arc::clone(&receipt);
    let target = Target::script(move |socket| {
        let mut tls = StreamOwned::new(ServerConnection::new(config).unwrap(), socket);
        let mut before = vec![0; 4096];
        tls.read_exact(&mut before).unwrap();
        assert_eq!(before, payload(4096, 181));
        assert!(!tls.conn.is_handshaking());
        let version = tls.conn.protocol_version().unwrap();
        let cipher = tls.conn.negotiated_cipher_suite().unwrap().suite();
        let before_down = payload(3072, 182);
        tls.write_all(&before_down).unwrap();
        tls.flush().unwrap();

        let mut later = vec![0; 19_331];
        tls.read_exact(&mut later).unwrap();
        assert_eq!(later, payload(19_331, 183));
        let later_down = payload(23_347, 184);
        tls.write_all(&later_down).unwrap();
        tls.flush().unwrap();
        let mut byte = [0];
        assert_eq!(
            tls.read(&mut byte).unwrap(),
            0,
            "target requires authenticated client close_notify"
        );
        tls.conn.send_close_notify();
        tls.flush().unwrap();
        tls.sock.shutdown(Shutdown::Write).unwrap();
        assert_eq!(
            tls.sock.read(&mut byte).unwrap(),
            0,
            "target TCP upload EOF is distinct from TLS close_notify"
        );
        *returned.lock().unwrap() = Some(Receipt {
            version,
            cipher,
            before_up: sha256(&before),
            before_down: sha256(&before_down),
            later_up: sha256(&later),
            later_down: sha256(&later_down),
            close_notify_received: true,
            tcp_eof_received: true,
        });
        eprintln!(
            "GRPC_REALITY_FALLBACK_TARGET before_up_len={} before_up_sha256={} before_down_len={} before_down_sha256={} later_up_len={} later_up_sha256={} later_down_len={} later_down_sha256={}",
            before.len(),
            sha256(&before),
            before_down.len(),
            sha256(&before_down),
            later.len(),
            sha256(&later),
            later_down.len(),
            sha256(&later_down)
        );
    });
    (target, receipt)
}

fn ordinary_tls_client(address: SocketAddr, config: Arc<ClientConfig>) -> Receipt {
    let socket = TcpStream::connect_timeout(&address, BOUND).unwrap();
    bounded(&socket);
    // This is an ordinary strict TLS client with no REALITY authentication
    // data. It must reach the configured fallback target without gRPC HEADERS.
    let connection = ClientConnection::new(config, ServerName::try_from(NAME).unwrap()).unwrap();
    let mut tls = StreamOwned::new(connection, socket);
    let before_up = payload(4096, 181);
    tls.write_all(&before_up).unwrap();
    tls.flush().unwrap();
    let mut before_down = vec![0; 3072];
    tls.read_exact(&mut before_down).unwrap();
    assert_eq!(before_down, payload(3072, 182));
    assert!(!tls.conn.is_handshaking());
    let version = tls.conn.protocol_version().unwrap();
    let cipher = tls.conn.negotiated_cipher_suite().unwrap().suite();
    assert_eq!(tls.conn.alpn_protocol(), Some(b"h2".as_slice()));
    let first_round_completed = Instant::now();
    thread::sleep(AFTER_ESTABLISHMENT);

    let later_up = payload(19_331, 183);
    tls.write_all(&later_up).unwrap();
    tls.flush().unwrap();
    let mut later_down = vec![0; 23_347];
    tls.read_exact(&mut later_down).unwrap();
    assert_eq!(later_down, payload(23_347, 184));
    let continued_after = first_round_completed.elapsed();
    tls.conn.send_close_notify();
    tls.flush().unwrap();
    tls.sock.shutdown(Shutdown::Write).unwrap();
    let mut byte = [0];
    assert_eq!(
        tls.read(&mut byte).unwrap(),
        0,
        "client requires authenticated target close_notify"
    );
    assert_eq!(
        tls.sock.read(&mut byte).unwrap(),
        0,
        "fallback TCP response EOF remains separate"
    );
    assert!(continued_after >= AFTER_ESTABLISHMENT && continued_after > ESTABLISHMENT);
    eprintln!(
        "GRPC_REALITY_FALLBACK_CLIENT establishment_ms={} delay_after_completed_handshake_ms={} continued_business_after_us={} before_up_len={} before_down_len={} later_up_len={} later_down_len={}",
        ESTABLISHMENT.as_millis(),
        AFTER_ESTABLISHMENT.as_millis(),
        continued_after.as_micros(),
        before_up.len(),
        before_down.len(),
        later_up.len(),
        later_down.len()
    );
    Receipt {
        version,
        cipher,
        before_up: sha256(&before_up),
        before_down: sha256(&before_down),
        later_up: sha256(&later_up),
        later_down: sha256(&later_down),
        close_notify_received: true,
        tcp_eof_received: true,
    }
}

#[test]
fn grpc_core_reality_transparent_tls_fallback_remains_active_after_core_establishment_deadline() {
    let (client_config, target_config) = tls_configs();
    let (target, target_receipt) = fallback_target(target_config);
    let listener = reservation();
    let mut value = server_value(listener.local_addr().unwrap());
    value["inbound"][0]["security"] = json!({
        "type": "reality",
        "settings": {
            "dest": target.address.to_string(),
            "serverNames": [REALITY_NAME],
            "privateKey": base64(&REALITY_SECRET, true),
            "shortIds": ["1020304050607080"]
        }
    });
    let plan = parse_native_config_json(&value.to_string()).unwrap();
    let prepared =
        ConfiguredCoreInstanceBuilder::new(plan, FirstAddress, platform(), server_policy())
            .with_socks_execution_mode(CoreSocksExecutionMode::NativeVlessRawServerExperimental)
            .prepare()
            .unwrap();
    drop(listener);
    let server = prepared.start().unwrap();
    let address = server.listener_addrs()[0];
    let control = server.control();

    // Capture assertion failures only to finish all owned resources before
    // propagating the original client/target protocol failure unchanged.
    let client_result = catch_unwind(AssertUnwindSafe(|| {
        ordinary_tls_client(address, client_config)
    }));
    let target_result = catch_unwind(AssertUnwindSafe(|| target.join()));
    let terminal = finish_server(server, 0, 0);
    let report = control.wait().unwrap();
    eprintln!(
        "GRPC_REALITY_FALLBACK_RECLAIM client_ok={} target_ok={} actual_grpc_requests=0 raw_io={} session_tasks={}",
        client_result.is_ok(),
        target_result.is_ok(),
        terminal.raw_io,
        terminal.session_tasks
    );
    let client = match client_result {
        Ok(receipt) => receipt,
        Err(original) => resume_unwind(original),
    };
    if let Err(original) = target_result {
        resume_unwind(original);
    }
    let target = target_receipt.lock().unwrap().take().unwrap();
    assert_eq!(
        (client.version, target.version),
        (
            rustls::ProtocolVersion::TLSv1_3,
            rustls::ProtocolVersion::TLSv1_3
        )
    );
    assert_eq!(client.cipher, target.cipher);
    assert_eq!(client.before_up, target.before_up);
    assert_eq!(client.before_down, target.before_down);
    assert_eq!(client.later_up, target.later_up);
    assert_eq!(client.later_down, target.later_down);
    assert!(client.close_notify_received && target.close_notify_received);
    assert!(client.tcp_eof_received && target.tcp_eof_received);
    let Some(VlessServerCoreReport::Grpc(grpc)) = report.native_vless_server() else {
        panic!("actual gRPC listener report missing");
    };
    assert_eq!((grpc.parents_accepted, grpc.parents_peak), (1, 1));
    assert_eq!(
        (
            grpc.requests_received,
            grpc.requests_rejected,
            grpc.request_end_streams_received,
            grpc.response_trailers_queued
        ),
        (0, 0, 0, 0),
        "ordinary TLS fallback must never become a proxy RPC: {grpc:?}"
    );
    assert!(grpc.first_rpc_identities.is_empty());
    assert_eq!(
        (
            grpc.parents_active,
            grpc.parent_handshakes_active,
            grpc.queued_rpcs
        ),
        (0, 0, 0)
    );
    assert_eq!(grpc.parent_tasks_started, grpc.parent_tasks_joined);
    assert!(TcpListener::bind(address).is_ok());
    eprintln!(
        "GRPC_REALITY_FALLBACK_AFTER_DEADLINE client={client:?} target={target:?} parent={grpc:?}"
    );
}
