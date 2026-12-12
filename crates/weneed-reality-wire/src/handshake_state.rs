// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::fmt;
use std::sync::Mutex;

use rustls::Error;
use rustls::client::ClientHandshakeObserver;

const CLIENT_HELLO_HANDSHAKE_TYPE: u8 = 1;
const SERVER_HELLO_HANDSHAKE_TYPE: u8 = 2;
const HANDSHAKE_HEADER_LEN: usize = 4;
const MAX_CLIENT_HELLO_LEN: usize = 128 * 1024;
const MAX_SERVER_HELLO_LEN: usize = 64 * 1024;

#[derive(Default)]
struct HandshakeState {
    client_hello: Option<Vec<u8>>,
    client_hello_count: u8,
    server_hello: Option<Vec<u8>>,
    consumed: bool,
}

/// Exact hello messages required by Reality's optional ML-DSA-65 proof.
pub(crate) struct RealityHandshakeState {
    state: Mutex<HandshakeState>,
}

impl fmt::Debug for RealityHandshakeState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RealityHandshakeState")
            .finish_non_exhaustive()
    }
}

impl RealityHandshakeState {
    pub(crate) fn new() -> Self {
        Self {
            state: Mutex::new(HandshakeState::default()),
        }
    }

    pub(crate) fn take(&self) -> Result<RealityHelloTranscript, HandshakeStateError> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| HandshakeStateError::Poisoned)?;
        if state.consumed {
            return Err(HandshakeStateError::Consumed);
        }
        let state = &mut *state;
        let (client_hello, server_hello) = match (&mut state.client_hello, &mut state.server_hello)
        {
            (None, _) => return Err(HandshakeStateError::MissingClientHello),
            (_, None) => return Err(HandshakeStateError::MissingServerHello),
            (Some(client_hello), Some(server_hello)) => {
                (std::mem::take(client_hello), std::mem::take(server_hello))
            }
        };
        state.client_hello = None;
        state.server_hello = None;
        state.consumed = true;
        Ok(RealityHelloTranscript {
            client_hello,
            server_hello,
        })
    }

    fn record_client_hello(&self, encoded: &[u8]) -> Result<(), HandshakeStateError> {
        validate_handshake_message(encoded, CLIENT_HELLO_HANDSHAKE_TYPE, MAX_CLIENT_HELLO_LEN)?;
        let mut state = self
            .state
            .lock()
            .map_err(|_| HandshakeStateError::Poisoned)?;
        if state.consumed {
            return Err(HandshakeStateError::Consumed);
        }
        if state.server_hello.is_some() {
            return Err(HandshakeStateError::ClientHelloAfterServerHello);
        }
        if state.client_hello_count >= 2 {
            return Err(HandshakeStateError::TooManyClientHellos);
        }

        state.client_hello = Some(encoded.to_vec());
        state.client_hello_count += 1;
        Ok(())
    }

    fn record_server_hello(&self, encoded: &[u8]) -> Result<(), HandshakeStateError> {
        validate_handshake_message(encoded, SERVER_HELLO_HANDSHAKE_TYPE, MAX_SERVER_HELLO_LEN)?;
        let mut state = self
            .state
            .lock()
            .map_err(|_| HandshakeStateError::Poisoned)?;
        if state.consumed {
            return Err(HandshakeStateError::Consumed);
        }
        if state.client_hello.is_none() {
            return Err(HandshakeStateError::ServerHelloBeforeClientHello);
        }
        if state.server_hello.is_some() {
            return Err(HandshakeStateError::DuplicateServerHello);
        }

        state.server_hello = Some(encoded.to_vec());
        Ok(())
    }
}

impl ClientHandshakeObserver for RealityHandshakeState {
    fn observe_client_hello(&self, encoded: &[u8]) -> Result<(), Error> {
        self.record_client_hello(encoded)
            .map_err(handshake_observation_error)
    }

    fn observe_server_hello(&self, encoded: &[u8]) -> Result<(), Error> {
        self.record_server_hello(encoded)
            .map_err(handshake_observation_error)
    }
}

pub(crate) struct RealityHelloTranscript {
    pub(crate) client_hello: Vec<u8>,
    pub(crate) server_hello: Vec<u8>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum HandshakeStateError {
    InvalidEncoding(&'static str),
    MessageTooLarge { actual: usize, maximum: usize },
    TooManyClientHellos,
    ClientHelloAfterServerHello,
    ServerHelloBeforeClientHello,
    DuplicateServerHello,
    MissingClientHello,
    MissingServerHello,
    Consumed,
    Poisoned,
}

impl fmt::Display for HandshakeStateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidEncoding(reason) => write!(f, "invalid hello encoding: {reason}"),
            Self::MessageTooLarge { actual, maximum } => {
                write!(f, "hello is {actual} bytes; maximum is {maximum}")
            }
            Self::TooManyClientHellos => f.write_str("more than two ClientHellos were observed"),
            Self::ClientHelloAfterServerHello => {
                f.write_str("ClientHello was observed after the final ServerHello")
            }
            Self::ServerHelloBeforeClientHello => {
                f.write_str("ServerHello was observed before a ClientHello")
            }
            Self::DuplicateServerHello => f.write_str("final ServerHello was observed twice"),
            Self::MissingClientHello => f.write_str("final ClientHello is missing"),
            Self::MissingServerHello => f.write_str("final ServerHello is missing"),
            Self::Consumed => f.write_str("hello transcript was already consumed"),
            Self::Poisoned => f.write_str("hello transcript state is unavailable"),
        }
    }
}

fn validate_handshake_message(
    encoded: &[u8],
    expected_type: u8,
    maximum: usize,
) -> Result<(), HandshakeStateError> {
    let Some(&[msg_type, b1, b2, b3]) = encoded.first_chunk::<HANDSHAKE_HEADER_LEN>() else {
        return Err(HandshakeStateError::InvalidEncoding(
            "message is shorter than its header",
        ));
    };
    if msg_type != expected_type {
        return Err(HandshakeStateError::InvalidEncoding(
            "unexpected handshake type",
        ));
    }
    if encoded.len() > maximum {
        return Err(HandshakeStateError::MessageTooLarge {
            actual: encoded.len(),
            maximum,
        });
    }
    let declared = (usize::from(b1) << 16) | (usize::from(b2) << 8) | usize::from(b3);
    if declared != encoded.len() - HANDSHAKE_HEADER_LEN {
        return Err(HandshakeStateError::InvalidEncoding(
            "declared length does not match the message",
        ));
    }
    Ok(())
}

fn handshake_observation_error(error: HandshakeStateError) -> Error {
    Error::General(format!("Reality handshake observation: {error}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn handshake_message(message_type: u8, payload: &[u8]) -> Vec<u8> {
        let length = u32::try_from(payload.len()).unwrap().to_be_bytes();
        let mut encoded = vec![message_type, length[1], length[2], length[3]];
        encoded.extend_from_slice(payload);
        encoded
    }

    #[test]
    fn hrr_client_hello_replaces_the_initial_one() {
        let state = RealityHandshakeState::new();
        let first = handshake_message(CLIENT_HELLO_HANDSHAKE_TYPE, b"first");
        let retry = handshake_message(CLIENT_HELLO_HANDSHAKE_TYPE, b"retry");
        let server = handshake_message(SERVER_HELLO_HANDSHAKE_TYPE, b"server");
        state.record_client_hello(&first).unwrap();
        state.record_client_hello(&retry).unwrap();
        state.record_server_hello(&server).unwrap();

        let transcript = state.take().unwrap();
        assert_eq!(transcript.client_hello, retry);
        assert_eq!(transcript.server_hello, server);
        assert!(matches!(state.take(), Err(HandshakeStateError::Consumed)));
    }

    #[test]
    fn invalid_order_and_excess_messages_fail_closed() {
        let client = handshake_message(CLIENT_HELLO_HANDSHAKE_TYPE, b"client");
        let server = handshake_message(SERVER_HELLO_HANDSHAKE_TYPE, b"server");

        let state = RealityHandshakeState::new();
        assert_eq!(
            state.record_server_hello(&server),
            Err(HandshakeStateError::ServerHelloBeforeClientHello)
        );
        state.record_client_hello(&client).unwrap();
        state.record_client_hello(&client).unwrap();
        assert_eq!(
            state.record_client_hello(&client),
            Err(HandshakeStateError::TooManyClientHellos)
        );
        state.record_server_hello(&server).unwrap();
        assert_eq!(
            state.record_server_hello(&server),
            Err(HandshakeStateError::DuplicateServerHello)
        );
        assert_eq!(
            state.record_client_hello(&client),
            Err(HandshakeStateError::ClientHelloAfterServerHello)
        );
    }

    #[test]
    fn malformed_or_oversized_messages_are_rejected_before_storage() {
        let state = RealityHandshakeState::new();
        assert!(matches!(
            state.record_client_hello(&[CLIENT_HELLO_HANDSHAKE_TYPE, 0, 0]),
            Err(HandshakeStateError::InvalidEncoding(_))
        ));
        assert!(matches!(
            state.record_client_hello(&[SERVER_HELLO_HANDSHAKE_TYPE, 0, 0, 0]),
            Err(HandshakeStateError::InvalidEncoding(_))
        ));
        assert!(matches!(
            state.record_client_hello(&[CLIENT_HELLO_HANDSHAKE_TYPE, 0, 0, 1]),
            Err(HandshakeStateError::InvalidEncoding(_))
        ));

        let oversized = vec![0; MAX_CLIENT_HELLO_LEN + 1];
        let encoded = handshake_message(CLIENT_HELLO_HANDSHAKE_TYPE, &oversized);
        assert!(matches!(
            state.record_client_hello(&encoded),
            Err(HandshakeStateError::MessageTooLarge { .. })
        ));
    }
}
