// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Real rustls records through the production Vision downlink and bounded I/O.
use super::*;
use rustls::pki_types::{PrivatePkcs8KeyDer, ServerName};
use rustls::{ClientConfig, ClientConnection, Connection, RootCertStore, ServerConfig};
use serde_json::{Value, json};
use rustls::ServerConnection;
use std::io::{self, Cursor, Read, Write};
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
use std::task::{Context, Poll as TaskPoll, Wake, Waker};
use tokio::io::{AsyncRead, AsyncWrite, DuplexStream, ReadBuf};
use weneed_vision_core::{
    ClientHelloState, FrameEncoder, ServerHelloState, TlsClassification, VisionCommand,
    VisionFrameDecoder,
};

const ID: [u8; 16] = *b"activation-proof";
const APPLICATION: &[u8] = b"real TLS record after committed server flight";
const MAX_WIRE: usize = 65_536;

fn hash(bytes: &[u8]) -> String {
    const HEX: &[u8] = b"0123456789abcdef";
    let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, bytes);
    let mut output = String::with_capacity(64);
    for byte in digest.as_ref() {
        output.push(char::from(HEX[usize::from(byte >> 4)]));
        output.push(char::from(HEX[usize::from(byte & 15)]));
    }
    output
}

fn save(name: &str, value: &Value) {
    let directory = std::env::var_os("WENEED_VISION_ACTIVATION_DIR")
        .or_else(|| std::env::var_os("WENEED_RAW_TLS_DIR"));
    if let Some(directory) = directory {
        let directory = PathBuf::from(directory);
        std::fs::create_dir_all(&directory).unwrap();
        std::fs::write(
            directory.join(format!("{name}.json")),
            serde_json::to_vec_pretty(value).unwrap(),
        )
        .unwrap();
    }
}

struct RealRecords {
    hello: Vec<u8>,
    flight: Vec<u8>,
    handshake_tail: Vec<u8>,
    application: Vec<u8>,
    version: String,
}

fn drain(connection: &mut Connection) -> Vec<u8> {
    let mut wire = Vec::new();
    while connection.wants_write() {
        assert!(connection.write_tls(&mut wire).unwrap() > 0);
        assert!(wire.len() <= MAX_WIRE);
    }
    wire
}

fn feed(connection: &mut Connection, bytes: &[u8]) {
    let mut cursor = Cursor::new(bytes);
    while cursor.position() < bytes.len() as u64 {
        assert!(connection.read_tls(&mut cursor).unwrap() > 0);
        connection.process_new_packets().unwrap();
    }
}

fn real_records(tls13: bool) -> RealRecords {
    let certificate =
        rcgen::generate_simple_self_signed(vec!["activation.test".to_owned()]).unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(certificate.cert.der().clone()).unwrap();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let version = if tls13 {
        &rustls::version::TLS13
    } else {
        &rustls::version::TLS12
    };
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
    let mut client = Connection::Client(
        ClientConnection::new(
            Arc::new(client),
            ServerName::try_from("activation.test").unwrap(),
        )
        .unwrap(),
    );
    let mut server = Connection::Server(ServerConnection::new(Arc::new(server)).unwrap());
    let hello = drain(&mut client);
    feed(&mut server, &hello);
    let flight = drain(&mut server);
    feed(&mut client, &flight);
    let mut handshake_tail = Vec::new();
    for _ in 0..64 {
        let from_client = drain(&mut client);
        feed(&mut server, &from_client);
        let from_server = drain(&mut server);
        feed(&mut client, &from_server);
        handshake_tail.extend(from_server);
        assert!(handshake_tail.len() <= MAX_WIRE);
        if !client.is_handshaking()
            && !server.is_handshaking()
            && !client.wants_write()
            && !server.wants_write()
        {
            break;
        }
    }
    assert!(!client.is_handshaking() && !server.is_handshaking());
    assert_eq!(client.protocol_version(), server.protocol_version());
    server.writer().write_all(APPLICATION).unwrap();
    let application = drain(&mut server);
    feed(&mut client, &application);
    let mut decoded = vec![0; APPLICATION.len()];
    client.reader().read_exact(&mut decoded).unwrap();
    assert_eq!(decoded, APPLICATION);
    RealRecords {
        hello,
        flight,
        handshake_tail,
        application,
        version: format!("{:?}", client.protocol_version()),
    }
}

fn record_layout(bytes: &[u8]) -> Vec<Value> {
    let mut cursor = 0;
    let mut rows = Vec::new();
    while cursor < bytes.len() {
        assert!(cursor + 5 <= bytes.len());
        let end =
            cursor + 5 + usize::from(u16::from_be_bytes([bytes[cursor + 3], bytes[cursor + 4]]));
        assert!(end <= bytes.len());
        rows.push(json!({"offset":cursor,"end":end,"type":bytes[cursor],"bytes":end-cursor}));
        cursor = end;
    }
    rows
}

fn records_evidence(records: &RealRecords) -> Value {
    json!({"actual_tls_version":records.version,"strict_real_handshake":true,"client_hello_bytes":records.hello.len(),"client_hello_sha256":hash(&records.hello),"server_flight_bytes":records.flight.len(),"server_flight_sha256":hash(&records.flight),"server_flight_records":record_layout(&records.flight),"remaining_handshake_bytes":records.handshake_tail.len(),"application_bytes":records.application.len(),"application_sha256":hash(&records.application),"application_records":record_layout(&records.application),"application_decrypted_exact":true})
}

fn setup(records: &RealRecords) -> (TlsClassification, VisionDownlink) {
    let (summary, client, server) = vision_tls_classifiers(TlsClassifierLimits::default());
    let mut upstream = VisionUplink::new(ID, client, RawBypassCapability::BufferedCopy);
    let mut encoder = FrameEncoder::new(ID);
    let frame = encoder
        .prepare(&records.hello, 0, VisionCommand::Continue)
        .unwrap();
    encoder.complete_write(frame.operation()).unwrap();
    upstream.push(frame.bytes()).unwrap();
    assert_eq!(upstream.output(), records.hello);
    upstream.consume(records.hello.len()).unwrap();
    assert_eq!(summary.client_hello(), ClientHelloState::Observed);
    assert_eq!(summary.server_hello(), ServerHelloState::Searching);
    (
        summary,
        VisionDownlink::new(ID, server, RawBypassCapability::BufferedCopy),
    )
}

fn command(downlink: &VisionDownlink) -> Option<VisionCommand> {
    match &downlink.pending {
        DownlinkPending::Frame { frame, .. } => Some(frame.command()),
        _ => None,
    }
}

fn drain_batch(downlink: &mut VisionDownlink, wire: &mut Vec<u8>) {
    while !downlink.is_idle() {
        let count = wire.write(downlink.output()).unwrap();
        assert!(count > 0);
        downlink.consume(count).unwrap();
    }
}

fn decode(wire: &[u8]) -> Vec<u8> {
    VisionFrameDecoder::new(ID).push(wire).unwrap().content
}

#[test]
fn real_tls13_coalesced_flight_waits_for_committed_classification() {
    let records = real_records(true);
    let (summary, mut downlink) = setup(&records);
    let mut wire = Vec::new();
    downlink.start(&records.flight).unwrap();
    let first = command(&downlink);
    let before = summary.server_hello();
    drain_batch(&mut downlink, &mut wire);
    let after = summary.server_hello();
    downlink.start(&records.application).unwrap();
    let next = command(&downlink);
    drain_batch(&mut downlink, &mut wire);
    let expected = [&records.flight[..], &records.application].concat();
    let exact = decode(&wire) == expected;
    save(
        "real_tls13_coalesced",
        &json!({"records":records_evidence(&records),"actual_input_batches":[records.flight.len(),records.application.len()],"first_command":format!("{first:?}"),"classification_before_write":format!("{before:?}"),"classification_after_commit":format!("{after:?}"),"next_command":format!("{next:?}"),"direct":downlink.is_direct(),"decoded_exact":exact}),
    );
    assert_eq!(before, ServerHelloState::Searching);
    assert!(matches!(
        after,
        ServerHelloState::Tls13 { direct: true, .. }
    ));
    assert_eq!(first, Some(VisionCommand::Continue));
    assert_eq!(next, Some(VisionCommand::Direct));
    assert!(downlink.is_direct() && exact);
}

#[test]
fn real_tls13_fragmented_flight_preserves_record_boundaries_and_bytes() {
    let records = real_records(true);
    let hello_end = 5 + usize::from(u16::from_be_bytes([records.flight[3], records.flight[4]]));
    let lengths = vec![
        vec![2, 3, records.flight.len() - 5],
        vec![hello_end, records.flight.len() - hello_end - 1, 1],
        vec![records.flight.len() - 1, 1],
    ];
    let mut results = Vec::new();
    for parts in lengths {
        let (summary, mut downlink) = setup(&records);
        let mut wire = Vec::new();
        let mut offset = 0;
        let mut events = Vec::new();
        for length in &parts {
            downlink
                .start(&records.flight[offset..offset + length])
                .unwrap();
            let before = summary.server_hello();
            let current = command(&downlink);
            drain_batch(&mut downlink, &mut wire);
            events.push(json!({"input_offset":offset,"input_bytes":length,"command":format!("{current:?}"),"before_actual_write":format!("{before:?}"),"after_commit":format!("{:?}",summary.server_hello()),"direct":downlink.is_direct()}));
            offset += length;
        }
        downlink.start(&records.application).unwrap();
        drain_batch(&mut downlink, &mut wire);
        let exact = decode(&wire) == [&records.flight[..], &records.application].concat();
        results.push(json!({"actual_input_batches":parts,"events":events,"eventual_direct":downlink.is_direct(),"decoded_exact":exact}));
    }
    save(
        "real_tls13_fragmented",
        &json!({"records":records_evidence(&records),"cases":results}),
    );
    assert!(
        results
            .iter()
            .all(|row| row["eventual_direct"] == true && row["decoded_exact"] == true)
    );
}

#[test]
fn real_tls12_terminal_classification_keeps_end_without_direct() {
    let records = real_records(false);
    let (summary, mut downlink) = setup(&records);
    let handshake = [&records.flight[..], &records.handshake_tail].concat();
    let mut wire = Vec::new();
    downlink.start(&handshake).unwrap();
    drain_batch(&mut downlink, &mut wire);
    let committed = summary.server_hello();
    downlink.start(&records.application).unwrap();
    let next = command(&downlink);
    drain_batch(&mut downlink, &mut wire);
    let exact = decode(&wire) == [&handshake[..], &records.application].concat();
    save(
        "real_tls12_terminal",
        &json!({"records":records_evidence(&records),"committed_classification":format!("{committed:?}"),"next_command":format!("{next:?}"),"direct":downlink.is_direct(),"decoded_exact":exact}),
    );
    assert!(matches!(committed, ServerHelloState::NotTls13 { .. }));
    assert_eq!(next, Some(VisionCommand::End));
    assert!(!downlink.is_direct() && exact);
}

#[derive(Default)]
struct WakeCount(AtomicUsize);
impl Wake for WakeCount {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::AcqRel);
    }
    fn wake_by_ref(self: &Arc<Self>) {
        self.0.fetch_add(1, Ordering::AcqRel);
    }
}

fn receive_ready(receiver: &mut DuplexStream, cx: &mut Context<'_>, wire: &mut Vec<u8>) -> usize {
    let mut bytes = [0; 7];
    let mut read = ReadBuf::new(&mut bytes);
    match Pin::new(receiver).poll_read(cx, &mut read) {
        TaskPoll::Ready(Ok(())) => {
            let count = read.filled().len();
            wire.extend_from_slice(read.filled());
            count
        }
        other => panic!("duplex receiver did not consume accepted bytes: {other:?}"),
    }
}

#[test]
fn real_tls13_partial_write_pending_commits_only_after_actual_acceptance() {
    let records = real_records(true);
    let (summary, mut downlink) = setup(&records);
    downlink.start(&records.flight).unwrap();
    let first = command(&downlink);
    let (mut writer, mut receiver) = tokio::io::duplex(7);
    let wake_count = Arc::new(WakeCount::default());
    let waker = Waker::from(Arc::clone(&wake_count));
    let mut cx = Context::from_waker(&waker);
    let accepted = match Pin::new(&mut writer).poll_write(&mut cx, downlink.output()) {
        TaskPoll::Ready(Ok(count)) => count,
        other => panic!("first partial write: {other:?}"),
    };
    assert_eq!(accepted, 7);
    downlink.consume(accepted).unwrap();
    let pending = Pin::new(&mut writer)
        .poll_write(&mut cx, downlink.output())
        .is_pending();
    let before = summary.server_hello();
    let early_direct = downlink.is_direct();
    let mut wire = Vec::new();
    receive_ready(&mut receiver, &mut cx, &mut wire);
    let notified = wake_count.0.load(Ordering::Acquire);
    let mut completed_writes = 1;
    while !downlink.is_idle() {
        let count = match Pin::new(&mut writer).poll_write(&mut cx, downlink.output()) {
            TaskPoll::Ready(Ok(count)) => count,
            other => panic!("resumed partial write: {other:?}"),
        };
        assert!(count > 0 && count <= 7);
        completed_writes += 1;
        downlink.consume(count).unwrap();
        receive_ready(&mut receiver, &mut cx, &mut wire);
    }
    let after = summary.server_hello();
    downlink.start(&records.application).unwrap();
    let next = command(&downlink);
    drain_batch(&mut downlink, &mut wire);
    let exact = decode(&wire) == [&records.flight[..], &records.application].concat();
    save(
        "real_tls13_pending",
        &json!({"records":records_evidence(&records),"io":"actual tokio duplex capacity7","partial_first_write":accepted,"actual_pending":pending,"wakes_after_real_read":notified,"write_calls":completed_writes,"before_completion":format!("{before:?}"),"after_completion":format!("{after:?}"),"early_direct":early_direct,"first_command":format!("{first:?}"),"next_command":format!("{next:?}"),"decoded_exact":exact}),
    );
    assert!(pending && notified > 0 && completed_writes > 1 && !early_direct && exact);
    assert_eq!(before, ServerHelloState::Searching);
    assert!(matches!(
        after,
        ServerHelloState::Tls13 { direct: true, .. }
    ));
    assert_eq!(first, Some(VisionCommand::Continue));
    assert_eq!(next, Some(VisionCommand::Direct));
}

#[test]
fn real_tls13_partial_write_failure_never_publishes_or_replays() {
    let records = real_records(true);
    let (summary, mut downlink) = setup(&records);
    downlink.start(&records.flight).unwrap();
    let (mut writer, receiver) = tokio::io::duplex(7);
    let waker = Waker::from(Arc::new(WakeCount::default()));
    let mut cx = Context::from_waker(&waker);
    let accepted = match Pin::new(&mut writer).poll_write(&mut cx, downlink.output()) {
        TaskPoll::Ready(Ok(count)) => count,
        other => panic!("partial write: {other:?}"),
    };
    downlink.consume(accepted).unwrap();
    assert!(
        Pin::new(&mut writer)
            .poll_write(&mut cx, downlink.output())
            .is_pending()
    );
    drop(receiver);
    let failure = match Pin::new(&mut writer).poll_write(&mut cx, downlink.output()) {
        TaskPoll::Ready(Err(error)) => error,
        other => panic!("closed pipe did not fail: {other:?}"),
    };
    downlink.fail_pending_frame();
    let classification = summary.server_hello();
    let retry = downlink
        .writer
        .start_batch(&[&records.flight], &mut downlink.entropy);
    save(
        "real_tls13_io_failure",
        &json!({"records":records_evidence(&records),"accepted_known_prefix":accepted,"actual_pending_before_close":true,"actual_error":format!("{:?}",failure.kind()),"classification_after_error":format!("{classification:?}"),"direct":downlink.is_direct(),"retry_poisoned":matches!(retry,Err(VisionWriterError::Poisoned))}),
    );
    assert_eq!(accepted, 7);
    assert_eq!(failure.kind(), io::ErrorKind::BrokenPipe);
    assert_eq!(classification, ServerHelloState::Searching);
    assert!(!downlink.is_direct());
    assert!(matches!(retry, Err(VisionWriterError::Poisoned)));
}
