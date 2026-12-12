// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Actual rustls client/server business sessions over the formal SOCKS/Core
//! chain. Request/reply dependencies separate application flights without a
//! clock delay. These fixtures follow the qualified `StreamOwned` endpoints in
//! `tests/vless_direct_go/fixture.rs` and `reality_vision_server_async/inner.rs`.

use super::*;
use aws_lc_rs::digest::{Context, SHA256};
use rustls::pki_types::{PrivatePkcs8KeyDer, ServerName};
use rustls::{
    ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection, StreamOwned,
};

const INNER_NAME: &str = "inner.ws-core.example.test";
const ROUND_LENGTHS: [usize; 3] = [4096, 32_771, 65_539];

fn configs(tls13: bool) -> (Arc<ClientConfig>, Arc<ServerConfig>) {
    let certificate = rcgen::generate_simple_self_signed(vec![INNER_NAME.to_owned()]).unwrap();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let version = if tls13 {
        &rustls::version::TLS13
    } else {
        &rustls::version::TLS12
    };
    let mut roots = RootCertStore::empty();
    roots.add(certificate.cert.der().clone()).unwrap();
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
            vec![certificate.cert.der().clone()],
            PrivatePkcs8KeyDer::from(certificate.signing_key.serialize_der()).into(),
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
    tls_version: rustls::ProtocolVersion,
    cipher: rustls::CipherSuite,
    rounds: usize,
    raw_tail_len: usize,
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

    fn receipt(
        &self,
        version: rustls::ProtocolVersion,
        cipher: rustls::CipherSuite,
        raw_tail_len: usize,
    ) -> Receipt {
        fn hex(bytes: &[u8]) -> String {
            use std::fmt::Write as _;
            let mut output = String::with_capacity(bytes.len() * 2);
            for byte in bytes {
                write!(output, "{byte:02x}").unwrap();
            }
            output
        }
        Receipt {
            read_len: self.read_len,
            written_len: self.written_len,
            read_sha256: hex(self.read.clone().finish().as_ref()),
            written_sha256: hex(self.written.clone().finish().as_ref()),
            tls_version: version,
            cipher,
            rounds: ROUND_LENGTHS.len(),
            raw_tail_len,
        }
    }

    fn drain_to_eof(&mut self) -> usize {
        // Bounded scratch space: a late byte is a protocol failure, not an
        // invitation to allocate a complete peer-controlled suffix.
        let mut scratch = [0; 512];
        let mut count = 0;
        loop {
            let got = self.read(&mut scratch).unwrap();
            if got == 0 {
                return count;
            }
            count += got;
            assert!(
                count <= scratch.len(),
                "inner TLS had an unexpected raw suffix"
            );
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

fn pattern(round: usize, reply: bool) -> Vec<u8> {
    payload(
        ROUND_LENGTHS[round],
        if reply { 67 + round } else { 41 + round },
    )
}

fn inner_target(config: Arc<ServerConfig>) -> (TargetPeer, Arc<Mutex<Option<Receipt>>>) {
    let receipt = Arc::new(Mutex::new(None));
    let returned = Arc::clone(&receipt);
    let target = TargetPeer::script(move |listener, stop, active| {
        let socket = accept(&listener, &stop).unwrap();
        *active.lock().unwrap() = Some(socket.try_clone().unwrap());
        let mut tls = StreamOwned::new(ServerConnection::new(config).unwrap(), Wire::new(socket));
        for round in 0..ROUND_LENGTHS.len() {
            let expected = pattern(round, false);
            let mut actual = vec![0; expected.len()];
            tls.read_exact(&mut actual).unwrap();
            assert_eq!(actual, expected, "real inner TLS target round {round}");
            let reply = pattern(round, true);
            tls.write_all(&reply).unwrap();
            tls.flush().unwrap();
            eprintln!(
                "WS_INNER_TARGET round={round} upload_len={} upload_sha256={} download_len={} download_sha256={}",
                actual.len(),
                sha256(&actual),
                reply.len(),
                sha256(&reply)
            );
        }
        assert!(
            !tls.conn.is_handshaking(),
            "business bytes preceded a completed real handshake"
        );
        let version = tls.conn.protocol_version().unwrap();
        let cipher = tls.conn.negotiated_cipher_suite().unwrap().suite();
        let mut byte = [0];
        assert_eq!(
            tls.read(&mut byte).unwrap(),
            0,
            "expected authenticated inner close_notify"
        );
        tls.conn.send_close_notify();
        tls.flush().unwrap();
        // The app's authenticated TLS EOF is complete before the outer WS
        // whole-connection close. Wait for that separate carrier event.
        let tail = tls.sock.drain_to_eof();
        assert_eq!(tail, 0);
        *returned.lock().unwrap() = Some(tls.sock.receipt(version, cipher, tail));
        *active.lock().unwrap() = None;
    });
    (target, receipt)
}

fn inner_exchange(address: SocketAddr, target: SocketAddr, config: Arc<ClientConfig>) -> Receipt {
    let socket = socks_connect(address, target.port(), &[]);
    let connection =
        ClientConnection::new(config, ServerName::try_from(INNER_NAME).unwrap()).unwrap();
    let mut tls = StreamOwned::new(connection, Wire::new(socket));
    for round in 0..ROUND_LENGTHS.len() {
        let upload = pattern(round, false);
        tls.write_all(&upload).unwrap();
        tls.flush().unwrap();
        let expected = pattern(round, true);
        let mut received = vec![0; expected.len()];
        tls.read_exact(&mut received).unwrap();
        assert_eq!(received, expected, "real inner TLS client round {round}");
        // This reply is the barrier before the next same-direction flight:
        // the next payload cannot coalesce into the preceding server flight.
        eprintln!(
            "WS_INNER_CLIENT round={round} upload_len={} upload_sha256={} download_len={} download_sha256={}",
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
        "inner TLS peer must send close_notify"
    );
    // Only after both complete inner TLS directions does local upload EOF
    // request WS Close. There is no WS independent-half-close assumption.
    tls.sock.socket.shutdown(Shutdown::Write).unwrap();
    let tail = tls.sock.drain_to_eof();
    assert_eq!(tail, 0);
    tls.sock.receipt(version, cipher, tail)
}

pub(super) fn run(wss: bool, tls13: bool) {
    let name = match (wss, tls13) {
        (false, true) => "ws-real-tls13-native",
        (true, true) => "wss-real-tls13-random",
        (false, false) => "ws-real-tls12-native",
        (true, false) => "wss-real-tls12-random",
    };
    let case = Case {
        name,
        wss,
        appearance: Some(if wss { "random" } else { "native" }),
        rtt: "1rtt",
        key: KeyKind::X25519,
        vision: true,
        early_data: 4096,
        heartbeat: 0,
    };
    let certificates = Certificates::new(name);
    let server = start_server(case, &certificates, false);
    let client = start_client(case, server.listener_addrs()[0], &certificates);
    let (client_config, server_config) = configs(tls13);
    let (target, receipt) = inner_target(server_config);
    let client_receipt = inner_exchange(client.listener_addrs()[0], target.address, client_config);
    target.join();
    let server_receipt = receipt.lock().unwrap().take().unwrap();
    let expected_version = if tls13 {
        rustls::ProtocolVersion::TLSv1_3
    } else {
        rustls::ProtocolVersion::TLSv1_2
    };
    assert_eq!(client_receipt.tls_version, expected_version);
    assert_eq!(server_receipt.tls_version, expected_version);
    assert_eq!(client_receipt.cipher, server_receipt.cipher);
    assert_eq!(client_receipt.rounds, 3);
    assert_eq!(server_receipt.rounds, 3);
    assert_eq!(
        (client_receipt.raw_tail_len, server_receipt.raw_tail_len),
        (0, 0)
    );
    assert_eq!(
        client_receipt.written_len, server_receipt.read_len,
        "inner c2s wire length"
    );
    assert_eq!(
        client_receipt.written_sha256, server_receipt.read_sha256,
        "inner c2s wire digest"
    );
    assert_eq!(
        server_receipt.written_len, client_receipt.read_len,
        "inner s2c wire length"
    );
    assert_eq!(
        server_receipt.written_sha256, client_receipt.read_sha256,
        "inner s2c wire digest"
    );
    let records = finish_client(client, case);
    assert_client_direct(&records, tls13);
    let client_io = &records[0].report.io;
    let snapshot = finish_server(server, case, 1);
    let commits = usize::from(tls13);
    assert_eq!(
        snapshot.encryption_direct_read_committed, commits,
        "{snapshot:?}"
    );
    assert_eq!(
        snapshot.encryption_direct_write_committed, commits,
        "{snapshot:?}"
    );
    if tls13 {
        assert!(
            snapshot.encryption_direct_raw_read_bytes > 0,
            "{snapshot:?}"
        );
        assert!(
            snapshot.encryption_direct_raw_write_accepted_bytes > 0,
            "{snapshot:?}"
        );
    } else {
        assert_eq!(
            snapshot.encryption_direct_raw_read_bytes, 0,
            "TLS1.2 is a negative control"
        );
        assert_eq!(
            snapshot.encryption_direct_raw_write_accepted_bytes, 0,
            "TLS1.2 is a negative control"
        );
    }
    eprintln!(
        "WS_REAL_INNER_TLS case={name} version={expected_version:?} cipher={:?} client={client_receipt:?} target={server_receipt:?} server_direct_read={} server_direct_write={} server_direct_read_bytes={} server_direct_write_bytes={} client_direct_read={} client_direct_write={} client_direct_read_bytes={} client_direct_write_accepted_bytes={}",
        client_receipt.cipher,
        snapshot.encryption_direct_read_committed,
        snapshot.encryption_direct_write_committed,
        snapshot.encryption_direct_raw_read_bytes,
        snapshot.encryption_direct_raw_write_accepted_bytes,
        client_io.encryption_direct_read_committed,
        client_io.encryption_direct_write_committed,
        client_io.encryption_direct_read_bytes,
        client_io.encryption_direct_write_accepted_bytes
    );
}
