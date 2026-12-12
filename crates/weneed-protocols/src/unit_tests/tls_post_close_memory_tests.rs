// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Public rustls APIs with genuine records held exclusively in memory.
use super::*;
use rustls::Connection;

fn paired_configs(tls12: bool) -> (Arc<ClientConfig>, Arc<ServerConfig>) {
    let certificate = rcgen::generate_simple_self_signed(vec!["raw.test".to_owned()]).unwrap();
    let der = certificate.cert.der().clone();
    let key = PrivatePkcs8KeyDer::from(certificate.signing_key.serialize_der());
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let version = if tls12 {
        &rustls::version::TLS12
    } else {
        &rustls::version::TLS13
    };
    let mut roots = rustls::RootCertStore::empty();
    roots.add(der.clone()).unwrap();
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
        .with_single_cert(vec![der], key.into())
        .unwrap();
    server.send_tls13_tickets = 0;
    (Arc::new(client), Arc::new(server))
}

fn drain(connection: &mut Connection) -> Vec<u8> {
    let mut wire = Vec::new();
    while connection.wants_write() {
        assert!(connection.write_tls(&mut wire).unwrap() > 0);
    }
    wire
}

fn feed(connection: &mut Connection, wire: Vec<u8>) -> Result<bool, rustls::Error> {
    let mut input = Cursor::new(wire);
    let mut closed = false;
    while input.position() < input.get_ref().len() as u64 {
        assert!(connection.read_tls(&mut input).unwrap() > 0);
        closed |= connection.process_new_packets()?.peer_has_closed();
    }
    Ok(closed)
}

fn pair(tls12: bool) -> (Connection, Connection) {
    let (cc, sc) = paired_configs(tls12);
    let mut client = Connection::Client(client(cc));
    let mut server = Connection::Server(ServerConnection::new(sc).unwrap());
    for _ in 0..32 {
        feed(&mut server, drain(&mut client)).unwrap();
        feed(&mut client, drain(&mut server)).unwrap();
        if !client.is_handshaking() && !server.is_handshaking() && !client.wants_write() {
            let version = if tls12 {
                rustls::ProtocolVersion::TLSv1_2
            } else {
                rustls::ProtocolVersion::TLSv1_3
            };
            assert_eq!(client.protocol_version(), Some(version));
            assert_eq!(server.protocol_version(), Some(version));
            return (client, server);
        }
    }
    panic!("bounded memory handshake did not finish");
}

#[derive(Default)]
struct Offered(Vec<u8>);
impl io::Write for Offered {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.extend_from_slice(bytes);
        Err(io::ErrorKind::WouldBlock.into())
    }
    fn write_vectored(&mut self, bytes: &[io::IoSlice<'_>]) -> io::Result<usize> {
        for bytes in bytes {
            self.0.extend_from_slice(bytes);
        }
        Err(io::ErrorKind::WouldBlock.into())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn offered(connection: &mut Connection) -> Vec<u8> {
    if !connection.wants_write() {
        return Vec::new();
    }
    let mut output = Offered::default();
    assert_eq!(
        connection.write_tls(&mut output).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    assert_ne!(output.0, [] as [u8; 0]);
    output.0
}

fn rejected_record(peer: &mut Connection, format_case: bool) -> Vec<u8> {
    if format_case {
        return vec![0xff, 3, 3, 0, 1, 0];
    }
    peer.writer().write_all(b"memory-validation-case").unwrap();
    let mut wire = drain(peer);
    *wire.last_mut().unwrap() ^= 1;
    wire
}

#[test]
fn buffered_error_preserves_queued_output_plaintext_and_sticky_type() {
    let mut cases = 0;
    for tls12 in [false, true] {
        for server_role in [false, true] {
            // 0: original pre-close alert branch; 1: queued; 2: drained locally.
            for close_stage in 0..3 {
                for format_case in [false, true] {
                    let (client, server) = pair(tls12);
                    let (mut target, mut peer) = if server_role {
                        (server, client)
                    } else {
                        (client, server)
                    };
                    let accepted = b"retained-inbound-plaintext";
                    peer.writer().write_all(accepted).unwrap();
                    assert!(!feed(&mut target, drain(&mut peer)).unwrap());
                    target
                        .writer()
                        .write_all(b"retained-outbound-plaintext")
                        .unwrap();
                    if close_stage != 0 {
                        target.send_close_notify();
                    }
                    if close_stage == 2 {
                        assert!(feed(&mut peer, drain(&mut target)).unwrap());
                    }
                    // A genuine TLS1.3 update request is processed after local
                    // closing. Its deferred response must not be forced out by
                    // this error-return change. No empty write is used.
                    if !tls12 && close_stage != 0 {
                        peer.refresh_traffic_keys().unwrap();
                        let update = drain(&mut peer);
                        assert_ne!(update, [] as [u8; 0]);
                        assert!(!feed(&mut target, update).unwrap());
                    }
                    let before = offered(&mut target);
                    let error =
                        feed(&mut target, rejected_record(&mut peer, format_case)).unwrap_err();
                    if format_case {
                        assert!(matches!(error, rustls::Error::InvalidMessage(_)));
                    } else {
                        assert_eq!(error, rustls::Error::DecryptError);
                    }
                    assert_eq!(target.process_new_packets().unwrap_err(), error);
                    assert_eq!(target.process_new_packets().unwrap_err(), error);
                    let after = offered(&mut target);
                    if close_stage != 0 {
                        assert_eq!(
                            after, before,
                            "existing wire queue changed after local close"
                        );
                    } else {
                        assert!(
                            after.len() > before.len(),
                            "ordinary fatal alert must still be queued"
                        );
                    }
                    let mut plaintext = vec![0; accepted.len()];
                    target.reader().read_exact(&mut plaintext).unwrap();
                    assert_eq!(plaintext, accepted);
                    assert_eq!(
                        target.reader().read(&mut [0; 1]).unwrap_err().kind(),
                        io::ErrorKind::WouldBlock
                    );
                    // Calling close again neither replaces the first error nor
                    // changes the existing pending control/application output.
                    target.send_close_notify();
                    assert_eq!(offered(&mut target), after);
                    assert_eq!(target.process_new_packets().unwrap_err(), error);
                    let wire = drain(&mut target);
                    assert_eq!(wire, after);
                    if close_stage == 1 {
                        assert!(feed(&mut peer, wire).unwrap());
                    } else if close_stage == 0 {
                        assert!(matches!(
                            feed(&mut peer, wire),
                            Err(rustls::Error::AlertReceived(_))
                        ));
                    } else {
                        assert_eq!(wire, [] as [u8; 0]);
                    }
                    println!(
                        "TLS_MEMORY_MATRIX tls12={tls12} server={server_role} close_stage={close_stage} format={format_case} error={error:?} queued_before={} queued_after={}",
                        before.len(),
                        after.len()
                    );
                    cases += 1;
                }
            }
        }
    }
    assert_eq!(cases, 24);
}

enum MemoryUnbuffered {
    Client(rustls::client::UnbufferedClientConnection),
    Server(rustls::server::UnbufferedServerConnection),
}

impl MemoryUnbuffered {
    // The public API has client/server-specific status types. Handle each
    // identically, retain discard accounting and never use a socket helper.
    fn step(
        &mut self,
        incoming: &mut Vec<u8>,
        outgoing: &mut Vec<u8>,
        close: bool,
    ) -> Result<bool, rustls::Error> {
        use rustls::unbuffered::ConnectionState;
        macro_rules! process {
            ($conn:expr) => {{
                let status = $conn.process_tls_records(incoming);
                let mut discard = status.discard;
                let ready = match status.state? {
                    ConnectionState::EncodeTlsData(mut encode) => {
                        let mut bytes = vec![0; 65536];
                        let count = encode.encode(&mut bytes).unwrap();
                        outgoing.extend_from_slice(&bytes[..count]);
                        false
                    }
                    ConnectionState::TransmitTlsData(transmit) => {
                        transmit.done();
                        false
                    }
                    ConnectionState::WriteTraffic(mut write) => {
                        if close {
                            let mut bytes = vec![0; 65536];
                            let count = write.queue_close_notify(&mut bytes).unwrap();
                            assert!(count > 0);
                            outgoing.extend_from_slice(&bytes[..count]);
                        }
                        true
                    }
                    ConnectionState::ReadTraffic(mut read) => {
                        while let Some(record) = read.next_record() {
                            let record = record.unwrap();
                            discard += record.discard;
                        }
                        false
                    }
                    ConnectionState::BlockedHandshake => false,
                    state => panic!("unexpected memory fixture state {state:?}"),
                };
                incoming.drain(..discard);
                Ok(ready)
            }};
        }
        match self {
            Self::Client(conn) => process!(conn),
            Self::Server(conn) => process!(conn),
        }
    }
}

#[test]
fn unbuffered_public_error_after_local_close_is_returned_without_second_output() {
    for tls12 in [false, true] {
        for server_role in [false, true] {
            let (cc, sc) = paired_configs(tls12);
            let (mut target, mut peer) = if server_role {
                (
                    MemoryUnbuffered::Server(
                        rustls::server::UnbufferedServerConnection::new(sc).unwrap(),
                    ),
                    Connection::Client(client(cc)),
                )
            } else {
                (
                    MemoryUnbuffered::Client(
                        rustls::client::UnbufferedClientConnection::new(
                            cc,
                            ServerName::try_from("raw.test").unwrap(),
                        )
                        .unwrap(),
                    ),
                    Connection::Server(ServerConnection::new(sc).unwrap()),
                )
            };
            let mut incoming = drain(&mut peer);
            let mut handshake_ready = false;
            for _ in 0..128 {
                let mut output = Vec::new();
                let ready = target.step(&mut incoming, &mut output, false).unwrap();
                feed(&mut peer, output).unwrap();
                incoming.extend(drain(&mut peer));
                if ready && !peer.is_handshaking() && incoming.is_empty() {
                    handshake_ready = true;
                    break;
                }
            }
            assert!(handshake_ready);
            let mut notify = Vec::new();
            assert!(target.step(&mut incoming, &mut notify, true).unwrap());
            assert!(feed(&mut peer, notify).unwrap());
            incoming.extend(rejected_record(&mut peer, false));
            let mut after = Vec::new();
            let error = target.step(&mut incoming, &mut after, false).unwrap_err();
            assert_eq!(error, rustls::Error::DecryptError);
            assert_eq!(after, [] as [u8; 0]);
            // Unbuffered deframe errors do not use the buffered connection's
            // sticky-state assignment. This test makes no such claim.
            println!(
                "TLS_MEMORY_UNBUFFERED tls12={tls12} server={server_role} error={error:?} extra_output={}",
                after.len()
            );
        }
    }
}
