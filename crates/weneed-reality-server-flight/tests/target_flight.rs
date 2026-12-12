// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::io::{self, Cursor, Read};
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::{Duration, Instant};

use weneed_reality_server_flight::{
    CancellationToken, FlightError, FlightLifetime, FlightLimits, TLS_MAX_PLAINTEXT_PAYLOAD,
    TLS13_MAX_CIPHERTEXT_PAYLOAD, TlsRecordContentType, UndecidedTargetFlight,
};

const CONTENT_TYPE_HANDSHAKE: u8 = 22;
const CONTENT_TYPE_APPLICATION_DATA: u8 = 23;
const TLS12_RECORD_VERSION: [u8; 2] = [0x03, 0x03];
const HELLO_RETRY_REQUEST_RANDOM: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];
const LARGE_CERTIFICATE_FIXTURE: &[u8] =
    include_bytes!("../../weneed-reality-wire/tests/fixtures/ordinary-large-leaf.der");

#[derive(Clone)]
struct HelloOptions {
    legacy_version: u16,
    random: [u8; 32],
    session_id: Vec<u8>,
    cipher_suite: u16,
    compression: u8,
    extensions: Vec<(u16, Vec<u8>)>,
}

impl Default for HelloOptions {
    fn default() -> Self {
        Self {
            legacy_version: 0x0303,
            random: [0x5a; 32],
            session_id: Vec::new(),
            cipher_suite: 0x1301,
            compression: 0,
            extensions: vec![
                (0x002b, vec![0x03, 0x04]),
                (
                    0x0033,
                    [vec![0x00, 0x1d, 0x00, 0x20], vec![0x42; 32]].concat(),
                ),
            ],
        }
    }
}

fn flight_limits(
    replay_bytes: usize,
    max_records: usize,
    max_server_hello_bytes: usize,
) -> FlightLimits {
    FlightLimits::new(
        replay_bytes,
        max_records,
        max_server_hello_bytes,
        replay_bytes.min(257),
    )
    .unwrap()
}

fn new_flight(
    base: Instant,
    limits: FlightLimits,
    cancellation: CancellationToken,
) -> UndecidedTargetFlight {
    UndecidedTargetFlight::new(
        limits,
        FlightLifetime::new(base + Duration::from_secs(30), cancellation),
    )
}

fn default_flight(base: Instant) -> UndecidedTargetFlight {
    new_flight(
        base,
        flight_limits(128 * 1024, 64, 16 * 1024),
        CancellationToken::new(),
    )
}

fn tls_record(content_type: u8, payload: &[u8]) -> Vec<u8> {
    let payload_len = u16::try_from(payload.len()).expect("test record payload fits in u16");
    let mut record = Vec::with_capacity(5 + payload.len());
    record.push(content_type);
    record.extend_from_slice(&TLS12_RECORD_VERSION);
    record.extend_from_slice(&payload_len.to_be_bytes());
    record.extend_from_slice(payload);
    record
}

fn tls_record_header(content_type: u8, version: u16, payload_len: usize) -> [u8; 5] {
    let payload_len = u16::try_from(payload_len).expect("test record length fits in u16");
    let [version_hi, version_lo] = version.to_be_bytes();
    let [length_hi, length_lo] = payload_len.to_be_bytes();
    [content_type, version_hi, version_lo, length_hi, length_lo]
}

fn server_hello(options: HelloOptions) -> Vec<u8> {
    let session_id_len = u8::try_from(options.session_id.len())
        .expect("test session ID length must fit in one byte");
    let mut extensions = Vec::new();
    for (extension_type, extension_body) in options.extensions {
        extensions.extend_from_slice(&extension_type.to_be_bytes());
        extensions.extend_from_slice(
            &u16::try_from(extension_body.len())
                .expect("test extension fits in u16")
                .to_be_bytes(),
        );
        extensions.extend_from_slice(&extension_body);
    }

    let mut body = Vec::new();
    body.extend_from_slice(&options.legacy_version.to_be_bytes());
    body.extend_from_slice(&options.random);
    body.push(session_id_len);
    body.extend_from_slice(&options.session_id);
    body.extend_from_slice(&options.cipher_suite.to_be_bytes());
    body.push(options.compression);
    body.extend_from_slice(
        &u16::try_from(extensions.len())
            .expect("test extensions fit in u16")
            .to_be_bytes(),
    );
    body.extend_from_slice(&extensions);

    let body_len = body.len();
    let encoded_body_len = u32::try_from(body_len).expect("test handshake length fits in u32");
    assert!(encoded_body_len <= 0x00ff_ffff);
    let encoded_body_len = encoded_body_len.to_be_bytes();
    let mut handshake = Vec::with_capacity(4 + body_len);
    handshake.push(2);
    handshake.extend_from_slice(&encoded_body_len[1..]);
    handshake.extend_from_slice(&body);
    handshake
}

fn valid_server_hello_record() -> Vec<u8> {
    tls_record(
        CONTENT_TYPE_HANDSHAKE,
        &server_hello(HelloOptions::default()),
    )
}

fn assert_invalid_server_hello(options: HelloOptions, expected_reason: &'static str) {
    let base = Instant::now();
    let mut flight = default_flight(base);
    let error = flight
        .ingest_at(
            base + Duration::from_millis(1),
            &tls_record(CONTENT_TYPE_HANDSHAKE, &server_hello(options)),
        )
        .unwrap_err();
    assert_eq!(error, FlightError::InvalidServerHello(expected_reason));
    assert!(flight.is_poisoned());
}

#[test]
fn one_byte_fragmentation_publishes_valid_shape_at_record_boundary() {
    let base = Instant::now();
    let record = valid_server_hello_record();
    let mut flight = default_flight(base);

    for (index, byte) in record.iter().enumerate() {
        let report = flight
            .ingest_at(base + Duration::from_millis(1), &[*byte])
            .unwrap();
        assert_eq!(
            report.total_records(),
            usize::from(index + 1 == record.len())
        );
        assert_eq!(report.at_record_boundary(), index + 1 == record.len());
    }

    let authenticated = flight
        .authenticate_at(base + Duration::from_millis(2))
        .unwrap();
    let shape = authenticated.shape();
    assert_eq!(shape.records().len(), 1);
    assert_eq!(
        shape.records()[0].content_type(),
        TlsRecordContentType::Handshake
    );
    assert_eq!(shape.records()[0].encoded_len(), record.len());
    assert_eq!(shape.server_hello().cipher_suite(), 0x1301);
    assert_eq!(shape.server_hello().supported_version(), 0x0304);
    assert_eq!(shape.server_hello().key_share_group(), 0x001d);
    assert_eq!(shape.server_hello().extension_types(), &[0x002b, 0x0033]);
}

#[test]
fn coalesced_records_are_observed_without_conflating_record_boundaries() {
    let base = Instant::now();
    let hello = valid_server_hello_record();
    let application = tls_record(CONTENT_TYPE_APPLICATION_DATA, &[0xa5; 73]);
    let combined = [hello.as_slice(), application.as_slice()].concat();
    let mut flight = default_flight(base);

    let report = flight
        .ingest_at(base + Duration::from_millis(1), &combined)
        .unwrap();
    assert_eq!(report.completed_records(), 2);
    assert_eq!(report.total_records(), 2);
    assert!(report.server_hello_observed());
    assert!(report.at_record_boundary());

    let shape = flight
        .authenticate_at(base + Duration::from_millis(2))
        .unwrap()
        .into_shape();
    assert_eq!(shape.records().len(), 2);
    assert_eq!(shape.records()[0].payload_len(), hello.len() - 5);
    assert_eq!(shape.records()[1].payload_len(), 73);
}

#[test]
fn record_sized_reads_and_metadata_snapshots_preserve_the_single_owner() {
    let base = Instant::now();
    let hello = valid_server_hello_record();
    let live = b"live target suffix";
    let mut flight = default_flight(base);

    assert_eq!(flight.next_record_read_limit(), 5);
    flight
        .ingest_at(base + Duration::from_millis(1), &hello[..2])
        .unwrap();
    assert_eq!(flight.next_record_read_limit(), 3);
    assert_eq!(
        flight.shape_snapshot().unwrap_err(),
        FlightError::IncompleteRecordAtDecision
    );
    assert!(!flight.is_poisoned());

    flight
        .ingest_at(base + Duration::from_millis(2), &hello[2..9])
        .unwrap();
    assert_eq!(flight.next_record_read_limit(), hello.len() - 9);
    flight
        .ingest_at(base + Duration::from_millis(3), &hello[9..])
        .unwrap();
    assert_eq!(flight.next_record_read_limit(), 5);

    let snapshot = flight.shape_snapshot().unwrap();
    assert_eq!(snapshot.records().len(), 1);
    assert_eq!(snapshot.records()[0].encoded_len(), hello.len());
    assert_eq!(flight.replay_bytes_retained(), hello.len());

    let mut fallback = flight
        .into_fallback_at(base + Duration::from_millis(4), Cursor::new(live))
        .unwrap();
    let mut output = Vec::new();
    fallback.read_to_end(&mut output).unwrap();
    assert_eq!(output, [hello.as_slice(), live].concat());
}

#[test]
fn server_hello_may_span_multiple_tls_records() {
    let base = Instant::now();
    let handshake = server_hello(HelloOptions::default());
    let split = 19;
    let first = tls_record(CONTENT_TYPE_HANDSHAKE, &handshake[..split]);
    let second = tls_record(CONTENT_TYPE_HANDSHAKE, &handshake[split..]);
    let mut flight = default_flight(base);

    let first_report = flight
        .ingest_at(base + Duration::from_millis(1), &first)
        .unwrap();
    assert!(!first_report.server_hello_observed());
    assert!(first_report.at_record_boundary());
    let second_report = flight
        .ingest_at(base + Duration::from_millis(2), &second)
        .unwrap();
    assert!(second_report.server_hello_observed());

    let shape = flight
        .authenticate_at(base + Duration::from_millis(3))
        .unwrap()
        .into_shape();
    assert_eq!(shape.records().len(), 2);
    assert_eq!(shape.records()[0].payload_len(), split);
    assert_eq!(shape.records()[1].payload_len(), handshake.len() - split);
}

#[test]
fn flight_size_is_not_confused_with_record_or_certificate_size() {
    assert_eq!(LARGE_CERTIFICATE_FIXTURE.len(), 12_624);
    let base = Instant::now();
    let hello = valid_server_hello_record();
    let certificate_record = tls_record(CONTENT_TYPE_APPLICATION_DATA, LARGE_CERTIFICATE_FIXTURE);
    let observed_8273 = tls_record(CONTENT_TYPE_APPLICATION_DATA, &[0x39; 8_273]);
    let combined = [
        hello.as_slice(),
        certificate_record.as_slice(),
        observed_8273.as_slice(),
    ]
    .concat();
    let mut flight = default_flight(base);

    flight
        .ingest_at(base + Duration::from_millis(1), &combined)
        .unwrap();
    let shape = flight
        .authenticate_at(base + Duration::from_millis(2))
        .unwrap()
        .into_shape();
    assert_eq!(shape.records().len(), 3);
    assert_eq!(shape.records()[1].payload_len(), 12_624);
    assert_eq!(shape.records()[2].payload_len(), 8_273);
}

#[test]
fn tls13_ciphertext_record_boundary_is_enforced_exactly() {
    for length in [
        TLS13_MAX_CIPHERTEXT_PAYLOAD - 1,
        TLS13_MAX_CIPHERTEXT_PAYLOAD,
    ] {
        let base = Instant::now();
        let mut flight = default_flight(base);
        flight
            .ingest_at(
                base + Duration::from_millis(1),
                &valid_server_hello_record(),
            )
            .unwrap();
        flight
            .ingest_at(
                base + Duration::from_millis(2),
                &tls_record(CONTENT_TYPE_APPLICATION_DATA, &vec![0x11; length]),
            )
            .unwrap();
        let shape = flight
            .authenticate_at(base + Duration::from_millis(3))
            .unwrap()
            .into_shape();
        assert_eq!(shape.records()[1].payload_len(), length);
    }

    let base = Instant::now();
    let mut flight = default_flight(base);
    flight
        .ingest_at(
            base + Duration::from_millis(1),
            &valid_server_hello_record(),
        )
        .unwrap();
    let error = flight
        .ingest_at(
            base + Duration::from_millis(2),
            &tls_record_header(
                CONTENT_TYPE_APPLICATION_DATA,
                0x0303,
                TLS13_MAX_CIPHERTEXT_PAYLOAD + 1,
            ),
        )
        .unwrap_err();
    assert_eq!(
        error,
        FlightError::RecordTooLarge {
            content_type: CONTENT_TYPE_APPLICATION_DATA,
            length: TLS13_MAX_CIPHERTEXT_PAYLOAD + 1,
            limit: TLS13_MAX_CIPHERTEXT_PAYLOAD,
        }
    );
}

#[test]
fn plaintext_record_boundary_is_enforced_before_allocating_body() {
    let base = Instant::now();
    let mut flight = default_flight(base);
    let error = flight
        .ingest_at(
            base + Duration::from_millis(1),
            &tls_record_header(
                CONTENT_TYPE_HANDSHAKE,
                0x0303,
                TLS_MAX_PLAINTEXT_PAYLOAD + 1,
            ),
        )
        .unwrap_err();
    assert_eq!(
        error,
        FlightError::RecordTooLarge {
            content_type: CONTENT_TYPE_HANDSHAKE,
            length: TLS_MAX_PLAINTEXT_PAYLOAD + 1,
            limit: TLS_MAX_PLAINTEXT_PAYLOAD,
        }
    );
}

#[test]
fn malformed_record_headers_poison_the_undecided_state() {
    let cases = [
        (
            tls_record_header(19, 0x0303, 1),
            FlightError::InvalidRecordType(19),
        ),
        (
            tls_record_header(CONTENT_TYPE_HANDSHAKE, 0x0301, 1),
            FlightError::InvalidRecordVersion(0x0301),
        ),
        (
            tls_record_header(CONTENT_TYPE_HANDSHAKE, 0x0303, 0),
            FlightError::EmptyRecord,
        ),
        (
            tls_record_header(CONTENT_TYPE_APPLICATION_DATA, 0x0303, 1),
            FlightError::ExpectedServerHelloRecord(CONTENT_TYPE_APPLICATION_DATA),
        ),
    ];

    for (header, expected) in cases {
        let base = Instant::now();
        let mut flight = default_flight(base);
        assert_eq!(
            flight
                .ingest_at(base + Duration::from_millis(1), &header)
                .unwrap_err(),
            expected
        );
        assert!(flight.is_poisoned());
        assert_eq!(
            flight
                .ingest_at(base + Duration::from_millis(2), &[0])
                .unwrap_err(),
            FlightError::Poisoned
        );
    }
}

#[test]
fn eof_distinguishes_truncated_header_body_and_server_hello() {
    let base = Instant::now();
    let mut header = default_flight(base);
    header
        .ingest_at(base + Duration::from_millis(1), &[22, 3, 3])
        .unwrap();
    assert_eq!(
        header
            .finish_target_eof_at(base + Duration::from_millis(2))
            .unwrap_err(),
        FlightError::TruncatedRecordHeader { received: 3 }
    );

    let mut body = default_flight(base);
    let mut partial_body = tls_record_header(CONTENT_TYPE_HANDSHAKE, 0x0303, 10).to_vec();
    partial_body.extend_from_slice(&[2, 0, 0]);
    body.ingest_at(base + Duration::from_millis(1), &partial_body)
        .unwrap();
    assert_eq!(
        body.finish_target_eof_at(base + Duration::from_millis(2))
            .unwrap_err(),
        FlightError::TruncatedRecordBody {
            expected: 10,
            received: 3,
        }
    );

    let mut hello = default_flight(base);
    hello
        .ingest_at(
            base + Duration::from_millis(1),
            &tls_record(CONTENT_TYPE_HANDSHAKE, &[2, 0, 0, 10, 3, 3]),
        )
        .unwrap();
    assert_eq!(
        hello
            .finish_target_eof_at(base + Duration::from_millis(2))
            .unwrap_err(),
        FlightError::TruncatedServerHello
    );
}

#[test]
fn server_hello_limits_and_handshake_type_are_checked_incrementally() {
    let base = Instant::now();
    let mut too_large = new_flight(base, flight_limits(1024, 8, 50), CancellationToken::new());
    assert_eq!(
        too_large
            .ingest_at(
                base + Duration::from_millis(1),
                &tls_record(CONTENT_TYPE_HANDSHAKE, &[2, 0, 0, 51]),
            )
            .unwrap_err(),
        FlightError::ServerHelloTooLarge {
            length: 51,
            limit: 50,
        }
    );

    let mut wrong_type = default_flight(base);
    assert_eq!(
        wrong_type
            .ingest_at(
                base + Duration::from_millis(1),
                &tls_record(CONTENT_TYPE_HANDSHAKE, &[1, 0, 0, 0]),
            )
            .unwrap_err(),
        FlightError::UnexpectedHandshakeType(1)
    );
}

#[test]
fn incompatible_server_hello_variants_are_rejected() {
    assert_invalid_server_hello(
        HelloOptions {
            legacy_version: 0x0302,
            ..HelloOptions::default()
        },
        "legacy version is not TLS 1.2",
    );
    assert_invalid_server_hello(
        HelloOptions {
            random: HELLO_RETRY_REQUEST_RANDOM,
            ..HelloOptions::default()
        },
        "HelloRetryRequest is not a final ServerHello",
    );
    assert_invalid_server_hello(
        HelloOptions {
            session_id: vec![0; 33],
            ..HelloOptions::default()
        },
        "session ID is longer than 32 bytes",
    );
    assert_invalid_server_hello(
        HelloOptions {
            cipher_suite: 0x1304,
            ..HelloOptions::default()
        },
        "cipher suite is not a TLS 1.3 suite",
    );
    assert_invalid_server_hello(
        HelloOptions {
            compression: 1,
            ..HelloOptions::default()
        },
        "legacy compression method is not zero",
    );
    assert_invalid_server_hello(
        HelloOptions {
            extensions: vec![(0x0033, vec![0, 0x1d, 0, 1, 7])],
            ..HelloOptions::default()
        },
        "missing supported_versions extension",
    );
    assert_invalid_server_hello(
        HelloOptions {
            extensions: vec![(0x002b, vec![0x03, 0x03]), (0x0033, vec![0, 0x1d, 0, 1, 7])],
            ..HelloOptions::default()
        },
        "supported_versions did not select TLS 1.3",
    );
    assert_invalid_server_hello(
        HelloOptions {
            extensions: vec![(0x002b, vec![0x03, 0x04])],
            ..HelloOptions::default()
        },
        "missing key_share extension",
    );
    assert_invalid_server_hello(
        HelloOptions {
            extensions: vec![
                (0x002b, vec![0x03, 0x04]),
                (0x002b, vec![0x03, 0x04]),
                (0x0033, vec![0, 0x1d, 0, 1, 7]),
            ],
            ..HelloOptions::default()
        },
        "duplicate extension",
    );
    assert_invalid_server_hello(
        HelloOptions {
            extensions: vec![(0x002b, vec![0x03, 0x04]), (0x0033, vec![0, 0x1d, 0, 2, 7])],
            ..HelloOptions::default()
        },
        "key_share key length does not match extension",
    );
}

#[test]
fn replay_limit_exhaustion_is_atomic_and_forbids_fallback() {
    let base = Instant::now();
    let mut flight = new_flight(base, flight_limits(5, 4, 256), CancellationToken::new());
    let error = flight
        .ingest_at(base + Duration::from_millis(1), &[22, 3, 3, 0, 1, 2])
        .unwrap_err();
    assert_eq!(
        error,
        FlightError::ReplayLimitExceeded {
            limit: 5,
            attempted: 6,
        }
    );
    assert_eq!(flight.replay_bytes_retained(), 0);
    assert!(flight.is_poisoned());
    assert_eq!(
        flight
            .into_fallback_at(base + Duration::from_millis(2), Cursor::new(Vec::new()))
            .err()
            .unwrap(),
        FlightError::Poisoned
    );
}

struct OneByteReader {
    inner: Cursor<Vec<u8>>,
}

impl OneByteReader {
    fn new(bytes: &[u8]) -> Self {
        Self {
            inner: Cursor::new(bytes.to_vec()),
        }
    }
}

impl Read for OneByteReader {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        if output.is_empty() {
            return Ok(0);
        }
        self.inner.read(&mut output[..1])
    }
}

#[test]
fn fallback_replays_partial_prefix_once_then_continues_live_reader() {
    let base = Instant::now();
    let prefix = [22, 3, 3, 0, 9, 2, 0, 0];
    let live = b"live target bytes";
    let token = CancellationToken::new();
    let mut flight = new_flight(base, flight_limits(128, 4, 64), token.clone());
    for chunk in prefix.chunks(2) {
        flight
            .ingest_at(base + Duration::from_millis(1), chunk)
            .unwrap();
    }

    let mut fallback = flight
        .into_fallback_at(base + Duration::from_millis(2), OneByteReader::new(live))
        .unwrap();
    assert_eq!(fallback.reader().replay_bytes_remaining(), prefix.len());
    assert_eq!(
        fallback
            .remaining_at(base + Duration::from_secs(3))
            .unwrap(),
        Duration::from_secs(27)
    );
    assert_eq!(fallback.read(&mut []).unwrap(), 0);

    let mut output = Vec::new();
    fallback.read_to_end(&mut output).unwrap();
    assert_eq!(output, [prefix.as_slice(), live].concat());
    assert_eq!(fallback.reader().replay_bytes_remaining(), 0);
    token.cancel();
    assert_eq!(
        fallback
            .remaining_at(base + Duration::from_secs(4))
            .unwrap_err(),
        FlightError::Cancelled
    );
}

#[test]
fn authentication_preserves_the_original_absolute_lifetime() {
    let base = Instant::now();
    let token = CancellationToken::new();
    let mut flight = new_flight(base, flight_limits(4096, 4, 1024), token.clone());
    flight
        .ingest_at(base + Duration::from_secs(2), &valid_server_hello_record())
        .unwrap();
    let authenticated = flight
        .authenticate_at(base + Duration::from_secs(4))
        .unwrap();
    assert_eq!(
        authenticated
            .remaining_at(base + Duration::from_secs(10))
            .unwrap(),
        Duration::from_secs(20)
    );
    assert_eq!(
        authenticated.lifetime().deadline(),
        base + Duration::from_secs(30)
    );
    token.cancel();
    assert_eq!(
        authenticated
            .remaining_at(base + Duration::from_secs(11))
            .unwrap_err(),
        FlightError::Cancelled
    );
}

#[test]
fn cancellation_and_deadline_poison_observation_without_refreshing_budget() {
    let base = Instant::now();
    let token = CancellationToken::new();
    let mut cancelled = new_flight(base, flight_limits(1024, 4, 512), token.clone());
    let barrier = Arc::new(Barrier::new(2));
    let worker_barrier = Arc::clone(&barrier);
    let worker = thread::spawn(move || {
        worker_barrier.wait();
        token.cancel();
    });
    barrier.wait();
    worker.join().unwrap();
    assert_eq!(
        cancelled
            .ingest_at(base + Duration::from_secs(1), &[22])
            .unwrap_err(),
        FlightError::Cancelled
    );
    assert!(cancelled.is_poisoned());

    let mut expired = default_flight(base);
    assert_eq!(
        expired
            .ingest_at(base + Duration::from_secs(30), &[22])
            .unwrap_err(),
        FlightError::DeadlineExceeded
    );
    assert!(expired.is_poisoned());
}

#[test]
fn record_count_limit_fails_closed() {
    let base = Instant::now();
    let mut flight = new_flight(base, flight_limits(4096, 1, 1024), CancellationToken::new());
    flight
        .ingest_at(
            base + Duration::from_millis(1),
            &valid_server_hello_record(),
        )
        .unwrap();
    assert_eq!(
        flight
            .ingest_at(
                base + Duration::from_millis(2),
                &tls_record(CONTENT_TYPE_APPLICATION_DATA, &[1]),
            )
            .unwrap_err(),
        FlightError::TooManyRecords { limit: 1 }
    );
    assert!(flight.is_poisoned());
}

#[test]
fn authenticated_decision_requires_server_hello_and_record_boundary() {
    let base = Instant::now();
    let missing = default_flight(base);
    assert_eq!(
        missing
            .authenticate_at(base + Duration::from_millis(1))
            .unwrap_err(),
        FlightError::MissingServerHello
    );

    let mut partial = default_flight(base);
    partial
        .ingest_at(base + Duration::from_millis(1), &[22, 3, 3])
        .unwrap();
    assert_eq!(
        partial
            .authenticate_at(base + Duration::from_millis(2))
            .unwrap_err(),
        FlightError::IncompleteRecordAtDecision
    );
}

#[test]
fn independent_connections_do_not_share_shape_replay_or_cancellation() {
    let base = Instant::now();
    let mut workers = Vec::new();
    for index in 0..32u8 {
        workers.push(thread::spawn(move || {
            let options = HelloOptions {
                session_id: vec![index; usize::from(index % 8)],
                ..HelloOptions::default()
            };
            let record = tls_record(CONTENT_TYPE_HANDSHAKE, &server_hello(options));
            let token = CancellationToken::new();
            let mut flight = new_flight(base, flight_limits(record.len() + 16, 4, 1024), token);
            flight
                .ingest_at(base + Duration::from_millis(1), &record)
                .unwrap();
            assert_eq!(flight.replay_bytes_retained(), record.len());
            flight
                .authenticate_at(base + Duration::from_millis(2))
                .unwrap()
                .shape()
                .server_hello()
                .session_id_len()
        }));
    }

    let observed: Vec<_> = workers
        .into_iter()
        .map(|worker| worker.join().unwrap())
        .collect();
    let expected: Vec<_> = (0..32usize).map(|index| index % 8).collect();
    assert_eq!(observed, expected);
}

#[test]
fn explicit_limits_reject_ambiguous_zero_or_oversized_segments() {
    assert_eq!(
        FlightLimits::new(0, 1, 1, 1).unwrap_err(),
        FlightError::InvalidLimits("max_replay_bytes must be non-zero")
    );
    assert_eq!(
        FlightLimits::new(1, 0, 1, 1).unwrap_err(),
        FlightError::InvalidLimits("max_records must be non-zero")
    );
    assert_eq!(
        FlightLimits::new(1, 1, 0, 1).unwrap_err(),
        FlightError::InvalidLimits("max_server_hello_bytes must be non-zero")
    );
    assert_eq!(
        FlightLimits::new(8, 1, 1, 0).unwrap_err(),
        FlightError::InvalidLimits("replay segment size must be within the replay budget")
    );
    assert_eq!(
        FlightLimits::new(8, 1, 1, 9).unwrap_err(),
        FlightError::InvalidLimits("replay segment size must be within the replay budget")
    );
}
