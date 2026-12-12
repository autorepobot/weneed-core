// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::fmt;
use std::sync::{
    Arc,
    atomic::{AtomicU8, AtomicU32, Ordering},
};

const TLS_HANDSHAKE_CONTENT_TYPE: u8 = 22;
const TLS_CHANGE_CIPHER_SPEC_CONTENT_TYPE: u8 = 20;
const CLIENT_HELLO_TYPE: u8 = 1;
const SERVER_HELLO_TYPE: u8 = 2;
const SUPPORTED_VERSIONS_EXTENSION: u16 = 43;
const TLS_1_3_VERSION: u16 = 0x0304;
const TLS_AES_128_GCM_SHA256: u16 = 0x1301;
const TLS_AES_256_GCM_SHA384: u16 = 0x1302;
const TLS_CHACHA20_POLY1305_SHA256: u16 = 0x1303;
const TLS_AES_128_CCM_SHA256: u16 = 0x1304;
#[cfg(test)]
const TLS_AES_128_CCM_8_SHA256: u16 = 0x1305;
const TLS_RECORD_HEADER_LEN: usize = 5;
const HELLO_RETRY_REQUEST_RANDOM: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TlsClassifierLimits {
    observed_bytes: usize,
    records: usize,
    record_payload: usize,
    handshake_message: usize,
}

impl Default for TlsClassifierLimits {
    fn default() -> Self {
        Self {
            observed_bytes: 65_536,
            records: 32,
            record_payload: 18_432,
            handshake_message: 65_536,
        }
    }
}

impl TlsClassifierLimits {
    /// Creates bounded record and handshake classification limits.
    ///
    /// # Errors
    ///
    /// Rejects zero limits and a handshake limit smaller than its four-byte
    /// header.
    pub fn new(
        max_observed_bytes: usize,
        max_records: usize,
        max_record_payload: usize,
        max_handshake_message: usize,
    ) -> Result<Self, TlsClassifierLimitsError> {
        if max_observed_bytes == 0 {
            return Err(TlsClassifierLimitsError::ZeroObservedBytes);
        }
        if max_records == 0 {
            return Err(TlsClassifierLimitsError::ZeroRecords);
        }
        if max_record_payload == 0 {
            return Err(TlsClassifierLimitsError::ZeroRecordPayload);
        }
        if max_handshake_message < 4 {
            return Err(TlsClassifierLimitsError::HandshakeTooSmall);
        }
        Ok(Self {
            observed_bytes: max_observed_bytes,
            records: max_records,
            record_payload: max_record_payload,
            handshake_message: max_handshake_message,
        })
    }

    #[must_use]
    pub const fn max_observed_bytes(self) -> usize {
        self.observed_bytes
    }

    #[must_use]
    pub const fn max_records(self) -> usize {
        self.records
    }

    #[must_use]
    pub const fn max_record_payload(self) -> usize {
        self.record_payload
    }

    #[must_use]
    pub const fn max_handshake_message(self) -> usize {
        self.handshake_message
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TlsClassifierLimitsError {
    ZeroObservedBytes,
    ZeroRecords,
    ZeroRecordPayload,
    HandshakeTooSmall,
}

impl fmt::Display for TlsClassifierLimitsError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ZeroObservedBytes => formatter.write_str("TLS byte budget is zero"),
            Self::ZeroRecords => formatter.write_str("TLS record budget is zero"),
            Self::ZeroRecordPayload => formatter.write_str("TLS record payload limit is zero"),
            Self::HandshakeTooSmall => {
                formatter.write_str("TLS handshake limit is smaller than its header")
            }
        }
    }
}

impl std::error::Error for TlsClassifierLimitsError {}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum ClientHelloState {
    Searching = 0,
    Observed = 1,
    NotTls = 2,
    Exhausted = 3,
}

impl ClientHelloState {
    fn from_atomic(value: u8) -> Self {
        match value {
            1 => Self::Observed,
            2 => Self::NotTls,
            3 => Self::Exhausted,
            _ => Self::Searching,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ServerHelloState {
    Searching,
    Tls13 { cipher_suite: u16, direct: bool },
    NotTls13 { cipher_suite: u16 },
    NotTls,
    Exhausted,
}

struct SharedClassification {
    client: AtomicU8,
    server: AtomicU32,
}

#[derive(Clone)]
pub struct TlsClassification {
    shared: Arc<SharedClassification>,
}

impl fmt::Debug for TlsClassification {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TlsClassification")
            .field("client_hello", &self.client_hello())
            .field("server_hello", &self.server_hello())
            .finish()
    }
}

impl TlsClassification {
    #[must_use]
    pub fn client_hello(&self) -> ClientHelloState {
        ClientHelloState::from_atomic(self.shared.client.load(Ordering::Acquire))
    }

    #[must_use]
    pub fn server_hello(&self) -> ServerHelloState {
        decode_server_state(self.shared.server.load(Ordering::Acquire))
    }

    #[must_use]
    pub fn direct_copy_eligible(&self) -> bool {
        self.client_hello() == ClientHelloState::Observed
            && matches!(
                self.server_hello(),
                ServerHelloState::Tls13 { direct: true, .. }
            )
    }

    #[must_use]
    pub fn nested_tls_observed(&self) -> bool {
        self.client_hello() == ClientHelloState::Observed
            || matches!(
                self.server_hello(),
                ServerHelloState::Tls13 { .. } | ServerHelloState::NotTls13 { .. }
            )
    }

    #[must_use]
    pub fn classification_abandoned(&self) -> bool {
        matches!(
            self.client_hello(),
            ClientHelloState::NotTls | ClientHelloState::Exhausted
        ) || matches!(
            self.server_hello(),
            ServerHelloState::NotTls | ServerHelloState::Exhausted
        )
    }
}

/// Creates independent uplink/downlink classifiers and their shared summary.
#[must_use]
pub fn vision_tls_classifiers(
    limits: TlsClassifierLimits,
) -> (
    TlsClassification,
    ClientHelloClassifier,
    ServerHelloClassifier,
) {
    let shared = Arc::new(SharedClassification {
        client: AtomicU8::new(ClientHelloState::Searching as u8),
        server: AtomicU32::new(0),
    });
    (
        TlsClassification {
            shared: Arc::clone(&shared),
        },
        ClientHelloClassifier {
            records: TlsRecordDecoder::new(limits),
            handshake: HandshakeCollector::new(CLIENT_HELLO_TYPE, limits.handshake_message),
            shared: Arc::clone(&shared),
            terminal: false,
        },
        ServerHelloClassifier {
            records: TlsRecordDecoder::new(limits),
            handshake: HandshakeCollector::new(SERVER_HELLO_TYPE, limits.handshake_message),
            shared,
            terminal: false,
            hello_retry_seen: false,
        },
    )
}

pub struct ClientHelloClassifier {
    records: TlsRecordDecoder,
    handshake: HandshakeCollector,
    shared: Arc<SharedClassification>,
    terminal: bool,
}

impl fmt::Debug for ClientHelloClassifier {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ClientHelloClassifier")
            .field("state", &self.classification().client_hello())
            .field("terminal", &self.terminal)
            .field("observed_bytes", &self.records.observed_bytes)
            .field("record_count", &self.records.record_count)
            .field("record_buffer_len", &self.records.buffered.len())
            .field("handshake_buffer_len", &self.handshake.bytes.len())
            .field("shared_refs", &Arc::strong_count(&self.shared))
            .finish()
    }
}

impl ClientHelloClassifier {
    pub(crate) fn classification(&self) -> TlsClassification {
        TlsClassification {
            shared: Arc::clone(&self.shared),
        }
    }

    /// Observes uplink plaintext without retaining bytes after classification.
    pub fn observe(&mut self, input: &[u8]) -> ClientHelloState {
        if self.terminal {
            return ClientHelloState::from_atomic(self.shared.client.load(Ordering::Acquire));
        }
        let outcome = self.records.push(input);
        for record in outcome.records {
            if record.content_type != TLS_HANDSHAKE_CONTENT_TYPE
                || record.version_major != 3
                || record.version_minor > 3
            {
                return self.finish(ClientHelloState::NotTls);
            }
            match self.handshake.push(&record.payload) {
                HandshakeProgress::Pending => {}
                HandshakeProgress::Complete(message) => {
                    let state = if parse_client_hello(&message) {
                        ClientHelloState::Observed
                    } else {
                        ClientHelloState::NotTls
                    };
                    return self.finish(state);
                }
                HandshakeProgress::Invalid => return self.finish(ClientHelloState::NotTls),
            }
        }
        if outcome.exhausted || outcome.invalid {
            return self.finish(ClientHelloState::Exhausted);
        }
        ClientHelloState::Searching
    }

    /// Ends observation and marks an incomplete classification as exhausted.
    pub fn finish_stream(&mut self) -> ClientHelloState {
        if self.terminal {
            ClientHelloState::from_atomic(self.shared.client.load(Ordering::Acquire))
        } else {
            self.finish(ClientHelloState::Exhausted)
        }
    }

    fn finish(&mut self, state: ClientHelloState) -> ClientHelloState {
        self.terminal = true;
        self.shared.client.store(state as u8, Ordering::Release);
        state
    }
}

pub struct ServerHelloClassifier {
    records: TlsRecordDecoder,
    handshake: HandshakeCollector,
    shared: Arc<SharedClassification>,
    terminal: bool,
    hello_retry_seen: bool,
}

impl fmt::Debug for ServerHelloClassifier {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ServerHelloClassifier")
            .field("state", &self.classification().server_hello())
            .field("terminal", &self.terminal)
            .field("hello_retry_seen", &self.hello_retry_seen)
            .field("observed_bytes", &self.records.observed_bytes)
            .field("record_count", &self.records.record_count)
            .field("record_buffer_len", &self.records.buffered.len())
            .field("handshake_buffer_len", &self.handshake.bytes.len())
            .field("shared_refs", &Arc::strong_count(&self.shared))
            .finish()
    }
}

impl ServerHelloClassifier {
    pub(crate) fn classification(&self) -> TlsClassification {
        TlsClassification {
            shared: Arc::clone(&self.shared),
        }
    }

    /// Observes downlink plaintext and publishes a parsed `ServerHello` result.
    pub fn observe(&mut self, input: &[u8]) -> ServerHelloState {
        if self.terminal {
            return decode_server_state(self.shared.server.load(Ordering::Acquire));
        }
        let outcome = self.records.push(input);
        for record in outcome.records {
            if self.hello_retry_seen && is_dummy_change_cipher_spec(&record) {
                continue;
            }
            if record.content_type != TLS_HANDSHAKE_CONTENT_TYPE
                || record.version_major != 3
                || record.version_minor != 3
            {
                return self.finish(ServerHelloState::NotTls);
            }
            match self.handshake.push(&record.payload) {
                HandshakeProgress::Pending => {}
                HandshakeProgress::Complete(message) => match parse_server_hello(&message) {
                    ParsedServerHello::HelloRetryRequest if !self.hello_retry_seen => {
                        self.hello_retry_seen = true;
                        self.handshake = HandshakeCollector::new(
                            SERVER_HELLO_TYPE,
                            self.records.limits.handshake_message,
                        );
                    }
                    ParsedServerHello::HelloRetryRequest => {
                        return self.finish(ServerHelloState::NotTls);
                    }
                    ParsedServerHello::Final(state) => return self.finish(state),
                },
                HandshakeProgress::Invalid => return self.finish(ServerHelloState::NotTls),
            }
        }
        if outcome.exhausted {
            return self.finish(ServerHelloState::Exhausted);
        }
        if outcome.invalid {
            return self.finish(ServerHelloState::NotTls);
        }
        ServerHelloState::Searching
    }

    /// Ends observation and marks an incomplete classification as exhausted.
    pub fn finish_stream(&mut self) -> ServerHelloState {
        if self.terminal {
            decode_server_state(self.shared.server.load(Ordering::Acquire))
        } else {
            self.finish(ServerHelloState::Exhausted)
        }
    }

    fn finish(&mut self, state: ServerHelloState) -> ServerHelloState {
        self.terminal = true;
        self.shared
            .server
            .store(encode_server_state(state), Ordering::Release);
        state
    }
}

fn is_dummy_change_cipher_spec(record: &TlsRecord) -> bool {
    record.content_type == TLS_CHANGE_CIPHER_SPEC_CONTENT_TYPE
        && record.version_major == 3
        && record.version_minor == 3
        && record.payload == [1]
}

struct TlsRecord {
    content_type: u8,
    version_major: u8,
    version_minor: u8,
    payload: Vec<u8>,
}

#[derive(Default)]
struct RecordOutcome {
    records: Vec<TlsRecord>,
    invalid: bool,
    exhausted: bool,
}

struct TlsRecordDecoder {
    limits: TlsClassifierLimits,
    buffered: Vec<u8>,
    observed_bytes: usize,
    record_count: usize,
    terminal: bool,
}

impl TlsRecordDecoder {
    fn new(limits: TlsClassifierLimits) -> Self {
        Self {
            limits,
            buffered: Vec::new(),
            observed_bytes: 0,
            record_count: 0,
            terminal: false,
        }
    }

    fn push(&mut self, input: &[u8]) -> RecordOutcome {
        if self.terminal {
            return RecordOutcome {
                exhausted: true,
                ..RecordOutcome::default()
            };
        }
        let remaining_budget = self
            .limits
            .observed_bytes
            .saturating_sub(self.observed_bytes);
        let accepted = input.len().min(remaining_budget);
        if let Some(prefix) = input.get(..accepted) {
            self.buffered.extend_from_slice(prefix);
        }
        self.observed_bytes += accepted;

        let mut outcome = RecordOutcome::default();
        while let Some(&[content_type, version_major, version_minor, len_hi, len_lo]) =
            self.buffered.first_chunk::<TLS_RECORD_HEADER_LEN>()
        {
            let payload_length = usize::from(u16::from_be_bytes([len_hi, len_lo]));
            if payload_length > self.limits.record_payload {
                outcome.invalid = true;
                self.terminal = true;
                break;
            }
            let Some(record_length) = TLS_RECORD_HEADER_LEN.checked_add(payload_length) else {
                outcome.invalid = true;
                self.terminal = true;
                break;
            };
            let Some(payload) = self
                .buffered
                .get(TLS_RECORD_HEADER_LEN..record_length)
                .map(<[u8]>::to_vec)
            else {
                break;
            };
            if self.record_count == self.limits.records {
                outcome.exhausted = true;
                self.terminal = true;
                break;
            }
            self.record_count += 1;
            outcome.records.push(TlsRecord {
                content_type,
                version_major,
                version_minor,
                payload,
            });
            self.buffered.drain(..record_length);
            if self.record_count == self.limits.records {
                outcome.exhausted = true;
                self.terminal = true;
                break;
            }
        }
        if accepted < input.len() || self.observed_bytes == self.limits.observed_bytes {
            outcome.exhausted = true;
            self.terminal = true;
        }
        outcome
    }
}

struct HandshakeCollector {
    expected_type: u8,
    maximum: usize,
    expected_length: Option<usize>,
    bytes: Vec<u8>,
    terminal: bool,
}

impl HandshakeCollector {
    fn new(expected_type: u8, maximum: usize) -> Self {
        Self {
            expected_type,
            maximum,
            expected_length: None,
            bytes: Vec::new(),
            terminal: false,
        }
    }

    fn push(&mut self, payload: &[u8]) -> HandshakeProgress {
        if self.terminal {
            return HandshakeProgress::Invalid;
        }
        let remaining = self.maximum.saturating_sub(self.bytes.len());
        if payload.len() > remaining {
            self.terminal = true;
            return HandshakeProgress::Invalid;
        }
        self.bytes.extend_from_slice(payload);
        if self.expected_length.is_none()
            && let Some(&[kind, b1, b2, b3]) = self.bytes.first_chunk::<4>()
        {
            if kind != self.expected_type {
                self.terminal = true;
                return HandshakeProgress::Invalid;
            }
            let body_length =
                (usize::from(b1) << 16) | (usize::from(b2) << 8) | usize::from(b3);
            let Some(total_length) = body_length.checked_add(4) else {
                self.terminal = true;
                return HandshakeProgress::Invalid;
            };
            if total_length > self.maximum {
                self.terminal = true;
                return HandshakeProgress::Invalid;
            }
            self.expected_length = Some(total_length);
        }
        let Some(expected_length) = self.expected_length else {
            return HandshakeProgress::Pending;
        };
        let Some(complete) = self.bytes.get(..expected_length).map(<[u8]>::to_vec) else {
            return HandshakeProgress::Pending;
        };
        self.terminal = true;
        HandshakeProgress::Complete(complete)
    }
}

enum HandshakeProgress {
    Pending,
    Complete(Vec<u8>),
    Invalid,
}

fn parse_client_hello(message: &[u8]) -> bool {
    let Some(body) = handshake_body(message, CLIENT_HELLO_TYPE) else {
        return false;
    };
    let mut cursor = Cursor::new(body);
    if cursor.u16() != Some(0x0303) || cursor.take(32).is_none() {
        return false;
    }
    let Some(session_id_length) = cursor.u8().map(usize::from) else {
        return false;
    };
    if session_id_length > 32 || cursor.take(session_id_length).is_none() {
        return false;
    }
    let Some(cipher_length) = cursor.u16().map(usize::from) else {
        return false;
    };
    if cipher_length == 0 || cipher_length % 2 != 0 || cursor.take(cipher_length).is_none() {
        return false;
    }
    let Some(compression_length) = cursor.u8().map(usize::from) else {
        return false;
    };
    if compression_length == 0 || cursor.take(compression_length).is_none() {
        return false;
    }
    if cursor.is_empty() {
        return true;
    }
    let Some(extensions) = cursor.length_prefixed_u16() else {
        return false;
    };
    cursor.is_empty() && extensions_are_well_formed(extensions)
}

fn extensions_are_well_formed(extensions: &[u8]) -> bool {
    let mut cursor = Cursor::new(extensions);
    while !cursor.is_empty() {
        if cursor.u16().is_none() || cursor.length_prefixed_u16().is_none() {
            return false;
        }
    }
    true
}

enum ParsedServerHello {
    HelloRetryRequest,
    Final(ServerHelloState),
}

fn parse_server_hello(message: &[u8]) -> ParsedServerHello {
    let Some(body) = handshake_body(message, SERVER_HELLO_TYPE) else {
        return ParsedServerHello::Final(ServerHelloState::NotTls);
    };
    let mut cursor = Cursor::new(body);
    if cursor.u16() != Some(0x0303) {
        return ParsedServerHello::Final(ServerHelloState::NotTls);
    }
    let Some(random) = cursor.take(32) else {
        return ParsedServerHello::Final(ServerHelloState::NotTls);
    };
    let is_hello_retry_request = random == HELLO_RETRY_REQUEST_RANDOM;
    let Some(session_id_length) = cursor.u8().map(usize::from) else {
        return ParsedServerHello::Final(ServerHelloState::NotTls);
    };
    if session_id_length > 32 || cursor.take(session_id_length).is_none() {
        return ParsedServerHello::Final(ServerHelloState::NotTls);
    }
    let Some(cipher_suite) = cursor.u16() else {
        return ParsedServerHello::Final(ServerHelloState::NotTls);
    };
    if cursor.u8() != Some(0) {
        return ParsedServerHello::Final(ServerHelloState::NotTls);
    }
    let Some(extensions) = cursor.length_prefixed_u16() else {
        return ParsedServerHello::Final(ServerHelloState::NotTls);
    };
    if !cursor.is_empty() {
        return ParsedServerHello::Final(ServerHelloState::NotTls);
    }
    let selected_version = match selected_server_version(extensions) {
        Ok(version) => version,
        Err(ExtensionParseError::Malformed) => {
            return ParsedServerHello::Final(ServerHelloState::NotTls);
        }
    };
    match selected_version {
        Some(TLS_1_3_VERSION) if is_hello_retry_request => ParsedServerHello::HelloRetryRequest,
        Some(TLS_1_3_VERSION) => ParsedServerHello::Final(ServerHelloState::Tls13 {
            cipher_suite,
            direct: matches!(
                cipher_suite,
                TLS_AES_128_GCM_SHA256
                    | TLS_AES_256_GCM_SHA384
                    | TLS_CHACHA20_POLY1305_SHA256
                    | TLS_AES_128_CCM_SHA256
            ),
        }),
        _ if is_hello_retry_request => ParsedServerHello::Final(ServerHelloState::NotTls),
        _ => ParsedServerHello::Final(ServerHelloState::NotTls13 { cipher_suite }),
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ExtensionParseError {
    Malformed,
}

fn selected_server_version(extensions: &[u8]) -> Result<Option<u16>, ExtensionParseError> {
    let mut selected = None;
    let mut cursor = Cursor::new(extensions);
    while !cursor.is_empty() {
        let extension_type = cursor.u16().ok_or(ExtensionParseError::Malformed)?;
        let data = cursor
            .length_prefixed_u16()
            .ok_or(ExtensionParseError::Malformed)?;
        if extension_type == SUPPORTED_VERSIONS_EXTENSION {
            let Ok(version_bytes) = <[u8; 2]>::try_from(data) else {
                return Err(ExtensionParseError::Malformed);
            };
            if selected.is_some() {
                return Err(ExtensionParseError::Malformed);
            }
            selected = Some(u16::from_be_bytes(version_bytes));
        }
    }
    Ok(selected)
}

fn handshake_body(message: &[u8], expected_type: u8) -> Option<&[u8]> {
    let (&[kind, b1, b2, b3], body) = message.split_first_chunk::<4>()?;
    if kind != expected_type {
        return None;
    }
    let body_length = (usize::from(b1) << 16) | (usize::from(b2) << 8) | usize::from(b3);
    (body.len() == body_length).then_some(body)
}

#[derive(Clone, Copy)]
struct Cursor<'a> {
    remaining: &'a [u8],
}

impl<'a> Cursor<'a> {
    const fn new(remaining: &'a [u8]) -> Self {
        Self { remaining }
    }

    fn take(&mut self, length: usize) -> Option<&'a [u8]> {
        let (value, remaining) = self.remaining.split_at_checked(length)?;
        self.remaining = remaining;
        Some(value)
    }

    fn u8(&mut self) -> Option<u8> {
        let (&byte, remaining) = self.remaining.split_first()?;
        self.remaining = remaining;
        Some(byte)
    }

    fn u16(&mut self) -> Option<u16> {
        let (&bytes, remaining) = self.remaining.split_first_chunk::<2>()?;
        self.remaining = remaining;
        Some(u16::from_be_bytes(bytes))
    }

    fn length_prefixed_u16(&mut self) -> Option<&'a [u8]> {
        let length = usize::from(self.u16()?);
        self.take(length)
    }

    const fn is_empty(self) -> bool {
        self.remaining.is_empty()
    }
}

fn encode_server_state(state: ServerHelloState) -> u32 {
    match state {
        ServerHelloState::Searching => 0,
        ServerHelloState::Tls13 {
            cipher_suite,
            direct: true,
        } => (u32::from(cipher_suite) << 8) | 1,
        ServerHelloState::Tls13 {
            cipher_suite,
            direct: false,
        } => (u32::from(cipher_suite) << 8) | 2,
        ServerHelloState::NotTls13 { cipher_suite } => (u32::from(cipher_suite) << 8) | 3,
        ServerHelloState::NotTls => 4,
        ServerHelloState::Exhausted => 5,
    }
}

fn decode_server_state(encoded: u32) -> ServerHelloState {
    let Ok(cipher_suite) = u16::try_from(encoded >> 8) else {
        return ServerHelloState::Searching;
    };
    match encoded & 0xff {
        1 => ServerHelloState::Tls13 {
            cipher_suite,
            direct: true,
        },
        2 => ServerHelloState::Tls13 {
            cipher_suite,
            direct: false,
        },
        3 => ServerHelloState::NotTls13 { cipher_suite },
        4 => ServerHelloState::NotTls,
        5 => ServerHelloState::Exhausted,
        _ => ServerHelloState::Searching,
    }
}

#[cfg(test)]
mod tests {
    use std::thread;

    use super::*;

    fn handshake(kind: u8, body: &[u8]) -> Vec<u8> {
        let length = u32::try_from(body.len()).unwrap();
        let encoded_length = length.to_be_bytes();
        let mut message = vec![
            kind,
            encoded_length[1],
            encoded_length[2],
            encoded_length[3],
        ];
        message.extend_from_slice(body);
        message
    }

    fn record(version: [u8; 2], payload: &[u8]) -> Vec<u8> {
        let length = u16::try_from(payload.len()).unwrap();
        let mut wire = vec![TLS_HANDSHAKE_CONTENT_TYPE, version[0], version[1]];
        wire.extend_from_slice(&length.to_be_bytes());
        wire.extend_from_slice(payload);
        wire
    }

    fn tls13_client_hello() -> Vec<u8> {
        let mut body = vec![0x03, 0x03];
        body.extend_from_slice(&[0x11; 32]);
        body.push(0);
        body.extend_from_slice(&2_u16.to_be_bytes());
        body.extend_from_slice(&0x1301_u16.to_be_bytes());
        body.push(1);
        body.push(0);
        let versions = [0, 43, 0, 5, 4, 3, 4, 3, 3];
        body.extend_from_slice(&u16::try_from(versions.len()).unwrap().to_be_bytes());
        body.extend_from_slice(&versions);
        record([3, 1], &handshake(CLIENT_HELLO_TYPE, &body))
    }

    fn server_hello_with_random(
        random: [u8; 32],
        cipher: u16,
        compression: u8,
        extensions: &[u8],
    ) -> Vec<u8> {
        let mut body = vec![0x03, 0x03];
        body.extend_from_slice(&random);
        body.push(0);
        body.extend_from_slice(&cipher.to_be_bytes());
        body.push(compression);
        body.extend_from_slice(&u16::try_from(extensions.len()).unwrap().to_be_bytes());
        body.extend_from_slice(extensions);
        record([3, 3], &handshake(SERVER_HELLO_TYPE, &body))
    }

    fn server_hello_with_extensions(cipher: u16, compression: u8, extensions: &[u8]) -> Vec<u8> {
        server_hello_with_random([0x22; 32], cipher, compression, extensions)
    }

    fn server_hello(version: Option<u16>, cipher: u16) -> Vec<u8> {
        let mut extensions = Vec::new();
        if let Some(version) = version {
            extensions.extend_from_slice(&SUPPORTED_VERSIONS_EXTENSION.to_be_bytes());
            extensions.extend_from_slice(&2_u16.to_be_bytes());
            extensions.extend_from_slice(&version.to_be_bytes());
        }
        server_hello_with_extensions(cipher, 0, &extensions)
    }

    #[test]
    fn tls13_classification_is_fragmentation_independent() {
        let client_wire = tls13_client_hello();
        let server_wire = server_hello(Some(TLS_1_3_VERSION), 0x1301);
        for chunk_size in 1..=server_wire.len() {
            let (summary, mut client, mut server) =
                vision_tls_classifiers(TlsClassifierLimits::default());
            for chunk in client_wire.chunks(chunk_size) {
                client.observe(chunk);
            }
            for chunk in server_wire.chunks(chunk_size) {
                server.observe(chunk);
            }
            assert_eq!(summary.client_hello(), ClientHelloState::Observed);
            assert_eq!(
                summary.server_hello(),
                ServerHelloState::Tls13 {
                    cipher_suite: 0x1301,
                    direct: true,
                }
            );
            assert!(summary.direct_copy_eligible());
        }
    }

    #[test]
    fn direct_requires_both_directions_and_an_eligible_cipher() {
        let (summary, mut client, mut server) =
            vision_tls_classifiers(TlsClassifierLimits::default());
        server.observe(&server_hello(Some(TLS_1_3_VERSION), 0x1301));
        assert!(!summary.direct_copy_eligible());
        client.observe(&tls13_client_hello());
        assert!(summary.direct_copy_eligible());

        let (summary, mut client, mut server) =
            vision_tls_classifiers(TlsClassifierLimits::default());
        client.observe(&tls13_client_hello());
        server.observe(&server_hello(
            Some(TLS_1_3_VERSION),
            TLS_AES_128_CCM_8_SHA256,
        ));
        assert_eq!(
            summary.server_hello(),
            ServerHelloState::Tls13 {
                cipher_suite: TLS_AES_128_CCM_8_SHA256,
                direct: false,
            }
        );
        assert!(!summary.direct_copy_eligible());

        let (summary, mut client, mut server) =
            vision_tls_classifiers(TlsClassifierLimits::default());
        client.observe(&tls13_client_hello());
        server.observe(&server_hello(Some(TLS_1_3_VERSION), 0x13ff));
        assert_eq!(
            summary.server_hello(),
            ServerHelloState::Tls13 {
                cipher_suite: 0x13ff,
                direct: false,
            }
        );
        assert!(!summary.direct_copy_eligible());
    }

    #[test]
    fn hello_retry_request_waits_for_the_final_server_hello() {
        let versions = [0, 43, 0, 2, 3, 4];
        let hello_retry_request = server_hello_with_random(
            HELLO_RETRY_REQUEST_RANDOM,
            TLS_AES_128_GCM_SHA256,
            0,
            &versions,
        );
        let final_server_hello = server_hello(Some(TLS_1_3_VERSION), TLS_AES_128_GCM_SHA256);
        let dummy_ccs = [TLS_CHANGE_CIPHER_SPEC_CONTENT_TYPE, 3, 3, 0, 1, 1];

        for chunk_size in 1..=hello_retry_request.len() {
            let (summary, mut client, mut server) =
                vision_tls_classifiers(TlsClassifierLimits::default());
            client.observe(&tls13_client_hello());
            for chunk in hello_retry_request.chunks(chunk_size) {
                assert_eq!(server.observe(chunk), ServerHelloState::Searching);
            }
            assert!(!summary.direct_copy_eligible());
            assert_eq!(server.observe(&dummy_ccs), ServerHelloState::Searching);
            assert_eq!(
                server.observe(&final_server_hello),
                ServerHelloState::Tls13 {
                    cipher_suite: TLS_AES_128_GCM_SHA256,
                    direct: true,
                }
            );
            assert!(summary.direct_copy_eligible());
        }
    }

    #[test]
    fn repeated_or_malformed_hello_retry_request_is_terminal() {
        let versions = [0, 43, 0, 2, 3, 4];
        let hello_retry_request = server_hello_with_random(
            HELLO_RETRY_REQUEST_RANDOM,
            TLS_AES_128_GCM_SHA256,
            0,
            &versions,
        );
        let (_, _, mut repeated) = vision_tls_classifiers(TlsClassifierLimits::default());
        assert_eq!(
            repeated.observe(&hello_retry_request),
            ServerHelloState::Searching
        );
        assert_eq!(
            repeated.observe(&hello_retry_request),
            ServerHelloState::NotTls
        );

        let tls12_hrr =
            server_hello_with_random(HELLO_RETRY_REQUEST_RANDOM, TLS_AES_128_GCM_SHA256, 0, &[]);
        let (_, _, mut malformed) = vision_tls_classifiers(TlsClassifierLimits::default());
        assert_eq!(malformed.observe(&tls12_hrr), ServerHelloState::NotTls);
    }

    #[test]
    fn tls12_and_malformed_inputs_do_not_enable_direct_copy() {
        let (summary, mut client, mut server) =
            vision_tls_classifiers(TlsClassifierLimits::default());
        client.observe(&tls13_client_hello());
        assert_eq!(
            server.observe(&server_hello(None, 0xc02f)),
            ServerHelloState::NotTls13 {
                cipher_suite: 0xc02f,
            }
        );
        assert!(!summary.direct_copy_eligible());

        let (_, mut client, _) = vision_tls_classifiers(TlsClassifierLimits::default());
        let mut invalid_record_version = tls13_client_hello();
        invalid_record_version[2] = 4;
        assert_eq!(
            client.observe(&invalid_record_version),
            ClientHelloState::NotTls
        );

        let (summary, mut client, mut server) =
            vision_tls_classifiers(TlsClassifierLimits::default());
        assert_eq!(client.observe(b"not tls"), ClientHelloState::Searching);
        assert_eq!(client.finish_stream(), ClientHelloState::Exhausted);
        assert_eq!(server.observe(&[23, 3, 3, 0, 0]), ServerHelloState::NotTls);
        assert!(!summary.direct_copy_eligible());

        let (_, _, mut server) = vision_tls_classifiers(TlsClassifierLimits::default());
        assert_eq!(
            server.observe(&server_hello_with_extensions(
                TLS_AES_128_GCM_SHA256,
                1,
                &[0, 43, 0, 2, 3, 4],
            )),
            ServerHelloState::NotTls
        );

        let (_, _, mut server) = vision_tls_classifiers(TlsClassifierLimits::default());
        assert_eq!(
            server.observe(&server_hello_with_extensions(
                TLS_AES_128_GCM_SHA256,
                0,
                &[0, 43, 0, 1, 3],
            )),
            ServerHelloState::NotTls
        );
    }

    #[test]
    fn byte_and_record_budgets_are_terminal_and_bounded() {
        let limits = TlsClassifierLimits::new(8, 1, 4, 16).unwrap();
        let (summary, mut client, mut server) = vision_tls_classifiers(limits);
        assert_eq!(
            client.observe(&[22, 3, 1, 0, 4, 1, 0, 0]),
            ClientHelloState::Exhausted
        );
        assert_eq!(summary.client_hello(), ClientHelloState::Exhausted);
        assert_eq!(
            server.observe(&[22, 3, 3, 0, 4]),
            ServerHelloState::Searching
        );
        assert_eq!(server.observe(&[2, 0, 0]), ServerHelloState::Exhausted);

        let exact_byte_limit = TlsClassifierLimits::new(5, 2, 4, 16).unwrap();
        let (_, mut client, _) = vision_tls_classifiers(exact_byte_limit);
        assert_eq!(
            client.observe(&[22, 3, 1, 0, 0]),
            ClientHelloState::Exhausted
        );

        let exact_record_limit = TlsClassifierLimits::new(16, 1, 4, 16).unwrap();
        let (_, mut client, _) = vision_tls_classifiers(exact_record_limit);
        assert_eq!(
            client.observe(&[22, 3, 1, 0, 0]),
            ClientHelloState::Exhausted
        );

        let client_wire = tls13_client_hello();
        let client_payload = client_wire.len() - TLS_RECORD_HEADER_LEN;
        let exact_success =
            TlsClassifierLimits::new(client_wire.len(), 1, client_payload, client_payload).unwrap();
        let (_, mut client, _) = vision_tls_classifiers(exact_success);
        assert_eq!(
            client.observe(&client_wire),
            ClientHelloState::Observed,
            "a complete ClientHello in the final permitted record must win over exhaustion"
        );
    }

    #[test]
    fn shared_summary_is_safe_under_concurrent_direction_updates() {
        let (summary, mut client, mut server) =
            vision_tls_classifiers(TlsClassifierLimits::default());
        let observer = summary.clone();
        let client_wire = tls13_client_hello();
        let server_wire = server_hello(Some(TLS_1_3_VERSION), 0x1302);
        let client_thread = thread::spawn(move || {
            for chunk in client_wire.chunks(3) {
                client.observe(chunk);
            }
        });
        let server_thread = thread::spawn(move || {
            for chunk in server_wire.chunks(2) {
                server.observe(chunk);
            }
        });
        while !client_thread.is_finished() || !server_thread.is_finished() {
            let _ = observer.direct_copy_eligible();
        }
        client_thread.join().unwrap();
        server_thread.join().unwrap();
        assert!(summary.direct_copy_eligible());
    }

    #[test]
    fn classifier_debug_reports_state_without_buffered_handshake_bytes() {
        let (summary, mut client, _) = vision_tls_classifiers(TlsClassifierLimits::default());
        let hello = tls13_client_hello();
        let fragment = &hello[..17];
        client.observe(fragment);

        let fragment_debug = format!("{fragment:?}");
        let classifier_debug = format!("{client:?}");
        assert!(classifier_debug.contains("record_buffer_len"));
        assert!(!classifier_debug.contains(&fragment_debug));
        assert!(!format!("{summary:?}").contains(&fragment_debug));
    }
}
