// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::io::{Read, Write};
use std::sync::Arc;

use weneed_vless_wire::{
    Command, Destination, HeaderAddons, RequestHeader, decode_request, decode_response,
    encode_request, encode_response,
};

use crate::{Account, AccountRegistry, AuthenticatedAccount, RouteToken, SessionError};

/// Request fields retained after the credential bytes have been authenticated.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RequestMetadata {
    command: Command,
    destination: Option<Destination>,
    addons: HeaderAddons,
}

impl RequestMetadata {
    /// Creates typed request metadata. The wire codec validates the command and destination.
    #[must_use]
    pub fn new(command: Command, destination: Option<Destination>, addons: HeaderAddons) -> Self {
        Self {
            command,
            destination,
            addons,
        }
    }

    /// Returns the wire command.
    #[must_use]
    pub const fn command(&self) -> Command {
        self.command
    }

    /// Returns the optional TCP/UDP destination.
    #[must_use]
    pub const fn destination(&self) -> Option<&Destination> {
        self.destination.as_ref()
    }

    /// Returns the decoded header addons without applying body policy.
    #[must_use]
    pub const fn addons(&self) -> &HeaderAddons {
        &self.addons
    }
}

/// Marker for an outbound session whose request header has not been sent.
pub struct OutboundNew;

/// Marker for an outbound session whose request header was sent exactly once.
pub struct OutboundRequestSent;

/// State for an outbound session with a validated response header.
pub struct OutboundEstablished {
    response_addons: HeaderAddons,
}

struct OutboundCommon {
    account: Arc<Account>,
    route_token: RouteToken,
    request: RequestMetadata,
}

/// Consuming outbound VLESS header state machine.
///
/// A new session has no response transition until its request write succeeds:
///
/// ```compile_fail
/// use weneed_vless_session::{OutboundNew, OutboundSession};
/// let session: OutboundSession<OutboundNew> = todo!();
/// let mut response = &[][..];
/// let _ = session.read_response(&mut response);
/// ```
pub struct OutboundSession<State> {
    common: OutboundCommon,
    state: State,
}

impl OutboundSession<OutboundNew> {
    /// Creates a session using the route bytes from the configured account ID.
    #[must_use]
    pub fn new(account: Arc<Account>, request: RequestMetadata) -> Self {
        let route_token = account.default_route_token();
        Self {
            common: OutboundCommon {
                account,
                route_token,
                request,
            },
            state: OutboundNew,
        }
    }

    /// Selects explicit route bytes before any wire output is attempted.
    #[must_use]
    pub fn with_route_token(mut self, route_token: RouteToken) -> Self {
        self.common.route_token = route_token;
        self
    }

    /// Writes the request header once and consumes this state even on failure.
    ///
    /// # Errors
    ///
    /// Returns a wire validation or I/O error. A partial write is ambiguous and
    /// terminal: this consumed session is never returned for retry.
    pub fn send_request<W: Write>(
        self,
        writer: &mut W,
    ) -> Result<OutboundSession<OutboundRequestSent>, SessionError> {
        let header = RequestHeader {
            user_id: self.common.account.sent_user_id(self.common.route_token),
            command: self.common.request.command,
            destination: self.common.request.destination.clone(),
            addons: self.common.request.addons.clone(),
        };
        encode_request(writer, &header)?;
        Ok(OutboundSession {
            common: self.common,
            state: OutboundRequestSent,
        })
    }
}

impl<State> OutboundSession<State> {
    /// Returns the immutable account used by this session.
    #[must_use]
    pub fn account(&self) -> &Arc<Account> {
        &self.common.account
    }

    /// Returns the route token selected for this session.
    #[must_use]
    pub const fn route_token(&self) -> RouteToken {
        self.common.route_token
    }

    /// Returns the typed request metadata.
    #[must_use]
    pub const fn request(&self) -> &RequestMetadata {
        &self.common.request
    }
}

impl OutboundSession<OutboundRequestSent> {
    /// Reads and validates the response header once, consuming on any failure.
    ///
    /// # Errors
    ///
    /// Returns a wire I/O, version, or addons error. A partial read is terminal
    /// and this consumed session is never returned for retry.
    pub fn read_response<R: Read>(
        self,
        reader: &mut R,
    ) -> Result<OutboundSession<OutboundEstablished>, SessionError> {
        let response_addons = decode_response(reader)?;
        Ok(OutboundSession {
            common: self.common,
            state: OutboundEstablished { response_addons },
        })
    }
}

impl OutboundSession<OutboundEstablished> {
    /// Returns the validated response addons.
    #[must_use]
    pub const fn response_addons(&self) -> &HeaderAddons {
        &self.state.response_addons
    }
}

/// Marker for an inbound session awaiting its only request header.
#[derive(Default)]
pub struct InboundAwaitingRequest;

/// State for an authenticated inbound request.
pub struct InboundRequestAccepted {
    authenticated: AuthenticatedAccount,
    request: RequestMetadata,
}

/// State for an inbound request whose response header was sent once.
pub struct InboundEstablished {
    accepted: InboundRequestAccepted,
    response_addons: HeaderAddons,
}

/// Consuming inbound VLESS header state machine.
///
/// An awaiting session cannot emit a response before authentication:
///
/// ```compile_fail
/// use weneed_vless_session::{InboundAwaitingRequest, InboundSession};
/// use weneed_vless_wire::HeaderAddons;
/// let session: InboundSession<InboundAwaitingRequest> = InboundSession::new();
/// let mut response = Vec::new();
/// let _ = session.send_response(&mut response, HeaderAddons::default());
/// ```
pub struct InboundSession<State> {
    state: State,
}

impl InboundSession<InboundAwaitingRequest> {
    /// Creates an inbound session with no parsed or authenticated state.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: InboundAwaitingRequest,
        }
    }

    /// Reads one request header, authenticates it, and drops raw credential bytes.
    ///
    /// # Errors
    ///
    /// Returns a wire error, a fail-closed registry error, or
    /// [`SessionError::UnknownAccount`]. Any consumed prefix is terminal for
    /// this session state.
    pub fn read_request<R: Read>(
        self,
        reader: &mut R,
        registry: &AccountRegistry,
    ) -> Result<InboundSession<InboundRequestAccepted>, SessionError> {
        let header = decode_request(reader)?;
        let authenticated = registry
            .lookup_sent_id(header.user_id)?
            .ok_or(SessionError::UnknownAccount)?;
        let request = RequestMetadata {
            command: header.command,
            destination: header.destination,
            addons: header.addons,
        };
        Ok(InboundSession {
            state: InboundRequestAccepted {
                authenticated,
                request,
            },
        })
    }
}

impl Default for InboundSession<InboundAwaitingRequest> {
    fn default() -> Self {
        Self::new()
    }
}

impl InboundSession<InboundRequestAccepted> {
    /// Returns the matched account and exact route token.
    #[must_use]
    pub const fn authenticated(&self) -> &AuthenticatedAccount {
        &self.state.authenticated
    }

    /// Returns request metadata after credential bytes were removed.
    #[must_use]
    pub const fn request(&self) -> &RequestMetadata {
        &self.state.request
    }

    /// Writes the response header once and consumes this state on any outcome.
    ///
    /// # Errors
    ///
    /// Returns a wire validation or I/O error. A partial write is ambiguous and
    /// terminal: this consumed session is never returned for retry.
    pub fn send_response<W: Write>(
        self,
        writer: &mut W,
        response_addons: HeaderAddons,
    ) -> Result<InboundSession<InboundEstablished>, SessionError> {
        encode_response(writer, &response_addons)?;
        Ok(InboundSession {
            state: InboundEstablished {
                accepted: self.state,
                response_addons,
            },
        })
    }
}

impl InboundSession<InboundEstablished> {
    /// Returns the matched account and exact route token.
    #[must_use]
    pub const fn authenticated(&self) -> &AuthenticatedAccount {
        &self.state.accepted.authenticated
    }

    /// Returns request metadata after credential bytes were removed.
    #[must_use]
    pub const fn request(&self) -> &RequestMetadata {
        &self.state.accepted.request
    }

    /// Returns the response addons that were written successfully.
    #[must_use]
    pub const fn response_addons(&self) -> &HeaderAddons {
        &self.state.response_addons
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io;
    use weneed_vless_wire::{Address, VISION_FLOW, WireError};

    const ID: [u8; 16] = [
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee,
        0xff,
    ];

    struct OneByteReader<R>(R);

    impl<R: Read> Read for OneByteReader<R> {
        fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
            let length = output.len().min(1);
            self.0.read(&mut output[..length])
        }
    }

    struct OneByteWriter(Vec<u8>);

    impl Write for OneByteWriter {
        fn write(&mut self, input: &[u8]) -> io::Result<usize> {
            let length = input.len().min(1);
            self.0.extend_from_slice(&input[..length]);
            Ok(length)
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    struct FailAfterWriter {
        remaining: usize,
        written: Vec<u8>,
    }

    impl Write for FailAfterWriter {
        fn write(&mut self, input: &[u8]) -> io::Result<usize> {
            if self.remaining == 0 {
                return Err(io::Error::new(io::ErrorKind::BrokenPipe, "injected"));
            }
            let length = input.len().min(self.remaining);
            self.written.extend_from_slice(&input[..length]);
            self.remaining -= length;
            Ok(length)
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn registry() -> (AccountRegistry, Arc<Account>) {
        let registry = AccountRegistry::new();
        let account = registry
            .add(Account::new(
                ID,
                "user@example.com".to_owned(),
                0,
                VISION_FLOW.to_owned(),
            ))
            .unwrap();
        (registry, account)
    }

    fn request() -> RequestMetadata {
        RequestMetadata::new(
            Command::Tcp,
            Some(Destination {
                port: 443,
                address: Address::Domain("www.example.com".to_owned()),
            }),
            HeaderAddons {
                flow: VISION_FLOW.to_owned(),
                seed: vec![1, 2, 3],
            },
        )
    }

    #[test]
    fn fragmented_full_client_server_header_sequence_round_trips() {
        let (registry, account) = registry();
        let route_token = RouteToken::from_bytes([0xab, 0xcd]);
        let expected_request = request();

        let mut request_wire = OneByteWriter(Vec::new());
        let outbound = OutboundSession::new(account, expected_request.clone())
            .with_route_token(route_token)
            .send_request(&mut request_wire)
            .unwrap();

        let mut request_reader = OneByteReader(request_wire.0.as_slice());
        let inbound = InboundSession::new()
            .read_request(&mut request_reader, &registry)
            .unwrap();
        assert_eq!(inbound.request(), &expected_request);
        assert_eq!(inbound.authenticated().route_token(), route_token);

        let response = HeaderAddons::default();
        let mut response_wire = OneByteWriter(Vec::new());
        let inbound = inbound
            .send_response(&mut response_wire, response.clone())
            .unwrap();
        assert_eq!(inbound.response_addons(), &response);

        let mut response_reader = OneByteReader(response_wire.0.as_slice());
        let outbound = outbound.read_response(&mut response_reader).unwrap();
        assert_eq!(outbound.response_addons(), &response);
    }

    #[test]
    fn unknown_account_error_is_credential_free() {
        let mut wire = Vec::new();
        let request = RequestHeader {
            user_id: ID,
            command: Command::Mux,
            destination: None,
            addons: HeaderAddons::default(),
        };
        encode_request(&mut wire, &request).unwrap();
        let error = InboundSession::new()
            .read_request(&mut wire.as_slice(), &AccountRegistry::new())
            .err()
            .unwrap();
        assert!(matches!(error, SessionError::UnknownAccount));
        let message = format!("{error:?} {error}");
        assert!(!message.contains("001122"));
    }

    #[test]
    fn partial_request_write_is_terminal_error() {
        let (_, account) = registry();
        let mut writer = FailAfterWriter {
            remaining: 7,
            written: Vec::new(),
        };
        let error = OutboundSession::new(account, request())
            .send_request(&mut writer)
            .err()
            .unwrap();
        assert!(matches!(
            error,
            SessionError::Wire(WireError::Io(ref error))
                if error.kind() == io::ErrorKind::BrokenPipe
        ));
        assert_eq!(writer.written.len(), 7);
    }

    #[test]
    fn partial_response_write_is_terminal_error() {
        let (registry, account) = registry();
        let mut wire = Vec::new();
        let _outbound = OutboundSession::new(account, request())
            .send_request(&mut wire)
            .unwrap();
        let inbound = InboundSession::new()
            .read_request(&mut wire.as_slice(), &registry)
            .unwrap();
        let mut writer = FailAfterWriter {
            remaining: 1,
            written: Vec::new(),
        };
        let error = inbound
            .send_response(
                &mut writer,
                HeaderAddons {
                    flow: VISION_FLOW.to_owned(),
                    seed: vec![1, 2, 3],
                },
            )
            .err()
            .unwrap();
        assert!(matches!(error, SessionError::Wire(WireError::Io(_))));
        assert_eq!(writer.written.len(), 1);
    }

    #[test]
    fn invalid_response_version_is_terminal_error() {
        let (_, account) = registry();
        let mut request_wire = Vec::new();
        let outbound = OutboundSession::new(account, request())
            .send_request(&mut request_wire)
            .unwrap();
        let error = outbound
            .read_response(&mut [1u8, 0].as_slice())
            .err()
            .unwrap();
        assert!(matches!(
            error,
            SessionError::Wire(WireError::UnsupportedVersion(1))
        ));
    }

    #[test]
    fn mux_and_reverse_are_authenticated_without_claiming_dispatch() {
        let (registry, account) = registry();
        for command in [Command::Mux, Command::Reverse] {
            let metadata = RequestMetadata::new(command, None, HeaderAddons::default());
            let mut wire = Vec::new();
            OutboundSession::new(Arc::clone(&account), metadata.clone())
                .send_request(&mut wire)
                .unwrap();
            let inbound = InboundSession::new()
                .read_request(&mut wire.as_slice(), &registry)
                .unwrap();
            assert_eq!(inbound.request(), &metadata);
        }
    }
}
