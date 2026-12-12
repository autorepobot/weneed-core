// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Real cryptographic inner TLS over both formal gRPC Cores. SHA256 receipts
//! cover the actual inner TLS wire in each direction, independently of gRPC
//! framing and parent authentication. Business flight dependencies force later
//! writes to cross the observed Vision transition instead of coalescing them.
use super::*;
use aws_lc_rs::digest::{Context, SHA256};
use rustls::pki_types::{PrivatePkcs8KeyDer, ServerName};
use rustls::{
    ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection, StreamOwned,
};

const INNER_NAME: &str = "inner.grpc-core.example.test";
const ROUNDS: [usize; 3] = [4096, 32_771, 65_539];

fn configs(tls13: bool) -> (Arc<ClientConfig>, Arc<ServerConfig>) {
    let generated = rcgen::generate_simple_self_signed(vec![INNER_NAME.to_owned()]).unwrap();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let version = if tls13 {
        &rustls::version::TLS13
    } else {
        &rustls::version::TLS12
    };
    let mut roots = RootCertStore::empty();
    roots.add(generated.cert.der().clone()).unwrap();
    let mut client = ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[version])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    client.resumption = rustls::client::Resumption::disabled();
    let mut server = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[version])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![generated.cert.der().clone()],
            PrivatePkcs8KeyDer::from(generated.signing_key.serialize_der()).into(),
        )
        .unwrap();
    server.send_tls13_tickets = 0;
    server.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
    (Arc::new(client), Arc::new(server))
}

#[derive(Debug)]
struct Receipt {
    read_len: usize,
    written_len: usize,
    read_sha256: String,
    written_sha256: String,
    version: rustls::ProtocolVersion,
    cipher: rustls::CipherSuite,
    raw_tail: usize,
}

struct Wire {
    socket: TcpStream,
    read: Context,
    written: Context,
    read_len: usize,
    written_len: usize,
}

impl Wire {
    fn new(socket: TcpStream) -> Self {
        bounded(&socket);
        Self {
            socket,
            read: Context::new(&SHA256),
            written: Context::new(&SHA256),
            read_len: 0,
            written_len: 0,
        }
    }

    fn drain(&mut self) -> usize {
        let mut buffer = [0; 512];
        let mut count = 0;
        loop {
            let got = self.read(&mut buffer).unwrap();
            if got == 0 {
                return count;
            }
            count += got;
            assert!(
                count <= buffer.len(),
                "unexpected suffix after inner TLS close_notify"
            );
        }
    }

    fn receipt(
        &self,
        version: rustls::ProtocolVersion,
        cipher: rustls::CipherSuite,
        raw_tail: usize,
    ) -> Receipt {
        fn hex(bytes: &[u8]) -> String {
            use std::fmt::Write as _;
            let mut result = String::new();
            for byte in bytes {
                write!(result, "{byte:02x}").unwrap();
            }
            result
        }
        Receipt {
            read_len: self.read_len,
            written_len: self.written_len,
            read_sha256: hex(self.read.clone().finish().as_ref()),
            written_sha256: hex(self.written.clone().finish().as_ref()),
            version,
            cipher,
            raw_tail,
        }
    }
}

impl Read for Wire {
    fn read(&mut self, output: &mut [u8]) -> std::io::Result<usize> {
        let count = self.socket.read(output)?;
        self.read.update(&output[..count]);
        self.read_len += count;
        Ok(count)
    }
}

impl Write for Wire {
    fn write(&mut self, input: &[u8]) -> std::io::Result<usize> {
        let count = self.socket.write(input)?;
        self.written.update(&input[..count]);
        self.written_len += count;
        Ok(count)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.socket.flush()
    }
}

fn flight(round: usize, reply: bool) -> Vec<u8> {
    payload(ROUNDS[round], if reply { 67 + round } else { 41 + round })
}

fn target(config: Arc<ServerConfig>) -> (Target, Arc<Mutex<Option<Receipt>>>) {
    let receipt = Arc::new(Mutex::new(None));
    let returned = Arc::clone(&receipt);
    let target = Target::script(move |socket| {
        let mut tls = StreamOwned::new(ServerConnection::new(config).unwrap(), Wire::new(socket));
        for round in 0..ROUNDS.len() {
            let expected = flight(round, false);
            let mut received = vec![0; expected.len()];
            tls.read_exact(&mut received).unwrap();
            assert_eq!(received, expected, "inner TLS target flight {round}");
            let reply = flight(round, true);
            tls.write_all(&reply).unwrap();
            tls.flush().unwrap();
            eprintln!(
                "GRPC_INNER_TARGET round={round} upload_len={} upload_sha256={} download_len={} download_sha256={}",
                received.len(),
                sha256(&received),
                reply.len(),
                sha256(&reply)
            );
        }
        assert!(!tls.conn.is_handshaking());
        let version = tls.conn.protocol_version().unwrap();
        let cipher = tls.conn.negotiated_cipher_suite().unwrap().suite();
        let mut byte = [0];
        assert_eq!(
            tls.read(&mut byte).unwrap(),
            0,
            "authenticated inner client close_notify"
        );
        tls.conn.send_close_notify();
        tls.flush().unwrap();
        // Wait for the separate request END_STREAM -> target upload EOF.
        // Only afterward does dropping this target close response transport.
        let tail = tls.sock.drain();
        assert_eq!(tail, 0);
        *returned.lock().unwrap() = Some(tls.sock.receipt(version, cipher, tail));
    });
    (target, receipt)
}

fn exchange_inner(address: SocketAddr, target: SocketAddr, config: Arc<ClientConfig>) -> Receipt {
    let socket = socks_connect(address, target, &[]);
    let connection =
        ClientConnection::new(config, ServerName::try_from(INNER_NAME).unwrap()).unwrap();
    let mut tls = StreamOwned::new(connection, Wire::new(socket));
    for round in 0..ROUNDS.len() {
        let upload = flight(round, false);
        tls.write_all(&upload).unwrap();
        tls.flush().unwrap();
        let expected = flight(round, true);
        let mut received = vec![0; expected.len()];
        tls.read_exact(&mut received).unwrap();
        assert_eq!(received, expected, "inner TLS client flight {round}");
        eprintln!(
            "GRPC_INNER_CLIENT round={round} upload_len={} upload_sha256={} download_len={} download_sha256={}",
            upload.len(),
            sha256(&upload),
            received.len(),
            sha256(&received)
        );
    }
    assert!(!tls.conn.is_handshaking());
    let version = tls.conn.protocol_version().unwrap();
    let cipher = tls.conn.negotiated_cipher_suite().unwrap().suite();
    tls.conn.send_close_notify();
    tls.flush().unwrap();
    let mut byte = [0];
    assert_eq!(
        tls.read(&mut byte).unwrap(),
        0,
        "authenticated inner server close_notify"
    );
    tls.sock.socket.shutdown(Shutdown::Write).unwrap();
    let tail = tls.sock.drain();
    assert_eq!(tail, 0);
    tls.sock.receipt(version, cipher, tail)
}

fn audit_receipts(client: &Receipt, target: &Receipt, tls13: bool) {
    let expected = if tls13 {
        rustls::ProtocolVersion::TLSv1_3
    } else {
        rustls::ProtocolVersion::TLSv1_2
    };
    assert_eq!((client.version, target.version), (expected, expected));
    assert_eq!(client.cipher, target.cipher);
    assert_eq!((client.raw_tail, target.raw_tail), (0, 0));
    assert_eq!(client.written_len, target.read_len, "inner c2s wire length");
    assert_eq!(
        client.written_sha256, target.read_sha256,
        "inner c2s wire digest"
    );
    assert_eq!(target.written_len, client.read_len, "inner s2c wire length");
    assert_eq!(
        target.written_sha256, client.read_sha256,
        "inner s2c wire digest"
    );
}

fn audit_direct(
    records: &[CoreNativeRawSocksSessionRecord],
    server: &RawServerAsyncSnapshot,
    cell: Cell,
    tls13: bool,
) {
    let io = &records[0].report.io;
    assert_eq!(io.body_mode, Some(VlessRawBodyMode::VisionEncrypted));
    assert_eq!(
        io.grpc_response_completion,
        Some(GrpcResponseCompletion::GrpcStatusOk)
    );
    assert_eq!(io.encryption_direct_read_committed, tls13, "{io:?}");
    assert_eq!(io.encryption_direct_write_committed, tls13, "{io:?}");
    assert_eq!(
        server.encryption_direct_read_committed,
        usize::from(tls13),
        "{server:?}"
    );
    assert_eq!(
        server.encryption_direct_write_committed,
        usize::from(tls13),
        "{server:?}"
    );
    if tls13 {
        assert!(io.encryption_direct_read_bytes > 0, "{io:?}");
        assert!(io.encryption_direct_write_accepted_bytes > 0, "{io:?}");
        assert!(server.encryption_direct_raw_read_bytes > 0, "{server:?}");
        assert!(
            server.encryption_direct_raw_write_accepted_bytes > 0,
            "{server:?}"
        );
    } else {
        assert_eq!(
            (
                io.encryption_direct_read_bytes,
                io.encryption_direct_write_accepted_bytes
            ),
            (0, 0)
        );
        assert_eq!(
            (
                server.encryption_direct_raw_read_bytes,
                server.encryption_direct_raw_write_accepted_bytes
            ),
            (0, 0)
        );
    }
    if cell.outer == Outer::Tls {
        assert_eq!(io.negotiated_tls_version, Some(0x0304));
        assert_eq!(io.negotiated_alpn_escaped.as_deref(), Some("h2"));
    }
    if cell.outer == Outer::Reality {
        assert!(io.authenticated_at.is_some());
    }
}

fn run(outer: Outer, tls13: bool) {
    let cell = Cell {
        outer,
        appearance: Some(match outer {
            Outer::None => "native",
            Outer::Tls => "xorpub",
            Outer::Reality => "random",
        }),
        rtt: "1rtt",
        key: Key::X25519,
        vision: true,
    };
    for multi in [false, true] {
        let assets = Assets::new(outer);
        let Pair { client, server } = pair(cell, multi, &assets);
        let (client_config, server_config) = configs(tls13);
        let (target, receipt) = target(server_config);
        let client_receipt =
            exchange_inner(client.listener_addrs()[0], target.address, client_config);
        target.join();
        let target_receipt = receipt.lock().unwrap().take().unwrap();
        audit_receipts(&client_receipt, &target_receipt, tls13);
        let records = finish_client(client, 1, 0);
        let server = finish_server(server, 1, 1);
        audit_direct(&records, &server, cell, tls13);
        eprintln!(
            "GRPC_REAL_INNER_TLS outer={outer:?} multi={multi} inner_tls13={tls13} appearance={:?} client={client_receipt:?} target={target_receipt:?} client_direct={:?} server_direct=({},{})",
            cell.appearance,
            records[0].report.io,
            server.encryption_direct_read_committed,
            server.encryption_direct_write_committed
        );
    }
}

#[test]
fn grpc_core_inner_tls13_native_vision_none_tun_and_multi() {
    run(Outer::None, true);
}
#[test]
fn grpc_core_inner_tls13_xorpub_vision_tls_tun_and_multi() {
    run(Outer::Tls, true);
}
#[test]
fn grpc_core_inner_tls13_random_vision_reality_tun_and_multi() {
    run(Outer::Reality, true);
}
#[test]
fn grpc_core_inner_tls12_native_vision_none_negative_tun_and_multi() {
    run(Outer::None, false);
}
#[test]
fn grpc_core_inner_tls12_xorpub_vision_tls_negative_tun_and_multi() {
    run(Outer::Tls, false);
}
#[test]
fn grpc_core_inner_tls12_random_vision_reality_negative_tun_and_multi() {
    run(Outer::Reality, false);
}
