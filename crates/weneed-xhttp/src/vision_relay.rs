// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::error::Error;
use std::fmt;
use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::time::Duration;

use mio::event::Source;
use mio::net::TcpStream as MioTcpStream;
use mio::{Events, Interest, Poll, Registry, Token};
use weneed_reality_server_flight::CancellationToken;
use weneed_reality_server_runtime::{
    AuthenticatedRelayHandoff, AuthenticatedRelayTermination, TlsRecordBoundary,
};
use rustls::ServerConnection;
use weneed_vision_core::{
    ClientHelloClassifier, EncoderEffect, PaddingParameters, PreparedFrame, RawBypassCapability,
    ServerHelloClassifier, TlsClassifierLimits, VisionDeliveryId, VisionReadEffect, VisionReader,
    VisionReaderError, VisionWriteProgress, VisionWriteStart, VisionWriter, VisionWriterError,
    VisionWriterLimits, vision_tls_classifiers,
};

use crate::{SystemPaddingEntropy, SystemPaddingEntropyError};

const CLIENT_TOKEN: Token = Token(0);
const TARGET_TOKEN: Token = Token(1);
const RELAY_BUFFER_BYTES: usize = 16 * 1024;
const TLS_OUTPUT_LIMIT: usize = 64 * 1024;

/// Terminal failure of one server-side Vision-over-Reality TCP relay.
#[derive(Debug)]
pub enum VisionRelayError {
    /// A lifecycle value could not form a live relay.
    InvalidPolicy(&'static str),
    /// A platform socket or poll operation failed.
    Io {
        operation: &'static str,
        source: io::Error,
    },
    /// The outer Reality Rustls state rejected a TLS record.
    Rustls(rustls::Error),
    /// The peer's Vision uplink was malformed or violated a delivery barrier.
    Reader(VisionReaderError),
    /// The local Vision downlink could not prepare or commit a frame.
    Writer(VisionWriterError<SystemPaddingEntropyError>),
}

impl VisionRelayError {
    fn io(operation: &'static str, source: io::Error) -> Self {
        Self::Io { operation, source }
    }
}

impl fmt::Display for VisionRelayError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPolicy(reason) => {
                write!(formatter, "invalid Vision relay policy: {reason}")
            }
            Self::Io { operation, source } => write!(formatter, "{operation}: {source}"),
            Self::Rustls(error) => write!(formatter, "outer Reality Rustls failed: {error}"),
            Self::Reader(error) => write!(formatter, "Vision uplink decode failed: {error}"),
            Self::Writer(error) => write!(formatter, "Vision downlink encode failed: {error}"),
        }
    }
}

impl Error for VisionRelayError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            Self::Rustls(error) => Some(error),
            Self::Reader(error) => Some(error),
            Self::Writer(error) => Some(error),
            Self::InvalidPolicy(_) => None,
        }
    }
}

impl From<rustls::Error> for VisionRelayError {
    fn from(error: rustls::Error) -> Self {
        Self::Rustls(error)
    }
}

impl From<VisionReaderError> for VisionRelayError {
    fn from(error: VisionReaderError) -> Self {
        Self::Reader(error)
    }
}

impl From<VisionWriterError<SystemPaddingEntropyError>> for VisionRelayError {
    fn from(error: VisionWriterError<SystemPaddingEntropyError>) -> Self {
        Self::Writer(error)
    }
}

/// Relays one authenticated Reality connection through server-side Vision.
///
/// The handoff is consumed exactly once. The relay keeps the outer Rustls
/// state, both direction-local Vision transforms, and both sockets under one
/// poll owner. It never reconnects or retries an ambiguously accepted frame.
///
/// # Errors
///
/// Returns the first socket, polling, TLS, Vision framing, or lifecycle error.
pub fn relay_vision_tcp(
    handoff: AuthenticatedRelayHandoff,
    target: TcpStream,
    user_id: [u8; 16],
) -> Result<AuthenticatedRelayTermination, VisionRelayError> {
    relay_vision_tcp_with_padding(handoff, target, user_id, PaddingParameters::default())
}

/// # Errors
///
/// Returns `VisionRelayError` if validation, state transition, or transport execution fails.
pub fn relay_vision_tcp_with_padding(
    handoff: AuthenticatedRelayHandoff,
    target: TcpStream,
    user_id: [u8; 16],
    padding: PaddingParameters,
) -> Result<AuthenticatedRelayTermination, VisionRelayError> {
    let (mut connection, client, cancellation, cancellation_poll, tls_read_boundary) =
        handoff.into_record_bounded_parts();
    clear_temporary_deadlines(&client, "authenticated Vision client")?;
    clear_temporary_deadlines(&target, "Vision relay target")?;
    client
        .set_nonblocking(true)
        .map_err(|error| VisionRelayError::io("making Vision client nonblocking", error))?;
    target
        .set_nonblocking(true)
        .map_err(|error| VisionRelayError::io("making Vision target nonblocking", error))?;
    connection.set_buffer_limit(Some(TLS_OUTPUT_LIMIT));

    let mut relay = VisionTcpRelay::new(
        connection,
        MioTcpStream::from_std(client),
        MioTcpStream::from_std(target),
        (cancellation, cancellation_poll),
        user_id,
        padding,
        tls_read_boundary,
    )?;
    let result = relay.run();
    if result.is_err() || matches!(result, Ok(AuthenticatedRelayTermination::Cancelled)) {
        relay.shutdown_both();
    }
    result
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ClientReadMode {
    Tls,
    DirectPendingPrefixDrain,
    Direct,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ClientWriteMode {
    Tls,
    DirectPending,
    Direct,
}

struct VisionTcpRelay {
    connection: ServerConnection,
    tls_read_boundary: TlsRecordBoundary,
    client: MioTcpStream,
    target: MioTcpStream,
    cancellation: CancellationToken,
    cancellation_poll: Duration,
    poll: Poll,
    events: Events,
    client_registration: Option<SocketInterests>,
    target_registration: Option<SocketInterests>,
    uplink: VisionUplink,
    downlink: VisionDownlink,
    client_socket_read: ReadState,
    client_plaintext_read: ReadState,
    target_read: ReadState,
    target_write: WriteState,
    close_notify: CloseNotifyState,
    client_write: WriteState,
    client_read_mode: ClientReadMode,
    client_write_mode: ClientWriteMode,
}

impl VisionTcpRelay {
    fn new(
        connection: ServerConnection,
        client: MioTcpStream,
        target: MioTcpStream,
        (cancellation, cancellation_poll): (CancellationToken, Duration),
        user_id: [u8; 16],
        padding: PaddingParameters,
        tls_read_boundary: TlsRecordBoundary,
    ) -> Result<Self, VisionRelayError> {
        if cancellation_poll.is_zero() {
            return Err(VisionRelayError::InvalidPolicy(
                "cancellation poll interval must be non-zero",
            ));
        }
        let poll = Poll::new()
            .map_err(|error| VisionRelayError::io("creating Vision relay poller", error))?;
        let (uplink, downlink) = vision_direction_transforms_with_options(
            user_id,
            RawBypassCapability::BufferedCopy,
            padding,
            false,
        );
        Ok(Self {
            connection,
            tls_read_boundary,
            client,
            target,
            cancellation,
            cancellation_poll,
            poll,
            events: Events::with_capacity(8),
            client_registration: None,
            target_registration: None,
            uplink,
            downlink,
            client_socket_read: ReadState::Open,
            client_plaintext_read: ReadState::Open,
            target_read: ReadState::Open,
            target_write: WriteState::Open,
            close_notify: CloseNotifyState::Pending,
            client_write: WriteState::Open,
            client_read_mode: ClientReadMode::Tls,
            client_write_mode: ClientWriteMode::Tls,
        })
    }

    fn run(&mut self) -> Result<AuthenticatedRelayTermination, VisionRelayError> {
        loop {
            if self.cancellation.is_cancelled() {
                return Ok(AuthenticatedRelayTermination::Cancelled);
            }

            if self.pump_once()? {
                continue;
            }
            if self.is_complete() {
                return Ok(AuthenticatedRelayTermination::EndOfStream);
            }

            self.sync_registrations()?;
            if self.client_registration.is_none() && self.target_registration.is_none() {
                return Err(VisionRelayError::InvalidPolicy(
                    "relay stalled without a socket interest",
                ));
            }

            self.events.clear();
            match self
                .poll
                .poll(&mut self.events, Some(self.cancellation_poll))
            {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => {
                    return Err(VisionRelayError::io(
                        "waiting for Vision relay readiness",
                        error,
                    ));
                }
            }
        }
    }

    fn pump_once(&mut self) -> Result<bool, VisionRelayError> {
        let mut progressed = false;
        progressed |= self.drain_client_plaintext()?;
        progressed |= self.flush_uplink_to_target()?;
        progressed |= self.read_client_tls()?;
        progressed |= self.drain_client_plaintext()?;
        progressed |= self.feed_downlink_to_client()?;
        progressed |= self.flush_client_tls()?;
        progressed |= self.read_target()?;
        progressed |= self.feed_downlink_to_client()?;
        progressed |= self.flush_client_tls()?;
        progressed |= self.apply_half_closes()?;
        Ok(progressed)
    }

    fn drain_client_plaintext(&mut self) -> Result<bool, VisionRelayError> {
        if self.client_plaintext_read == ReadState::Eof
            || !self.uplink.can_accept_input()
            || self.client_read_mode == ClientReadMode::Direct
        {
            return Ok(false);
        }
        let mut input = [0_u8; RELAY_BUFFER_BYTES];
        match self.connection.reader().read(&mut input) {
            Ok(0) => {
                if self.client_read_mode == ClientReadMode::DirectPendingPrefixDrain {
                    self.client_read_mode = ClientReadMode::Direct;
                    return Ok(true);
                }
                self.uplink.finish()?;
                self.client_plaintext_read = ReadState::Eof;
                Ok(true)
            }
            Ok(read) => {
                self.uplink.push(input.get(..read).unwrap_or(&input))?;
                Ok(true)
            }
            Err(error)
                if error.kind() == io::ErrorKind::WouldBlock
                    && self.client_read_mode == ClientReadMode::DirectPendingPrefixDrain =>
            {
                self.client_read_mode = ClientReadMode::Direct;
                Ok(true)
            }
            Err(error) if is_would_block_or_interrupted(&error) => Ok(false),
            Err(error)
                if error.kind() == io::ErrorKind::UnexpectedEof
                    && self.client_read_mode == ClientReadMode::DirectPendingPrefixDrain =>
            {
                self.client_read_mode = ClientReadMode::Direct;
                Ok(true)
            }
            Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => Err(
                VisionRelayError::io("reading Vision client plaintext", error),
            ),
            Err(error) => Err(VisionRelayError::io(
                "reading Vision client plaintext",
                error,
            )),
        }
    }

    fn read_client_tls(&mut self) -> Result<bool, VisionRelayError> {
        if self.uplink.take_direct_transition() {
            debug_assert!(self.uplink.is_direct());
            if !self.tls_read_boundary.is_at_record_boundary() {
                return Err(VisionRelayError::InvalidPolicy(
                    "Vision Direct read committed inside an outer TLS record",
                ));
            }
            if self.client_read_mode == ClientReadMode::Tls {
                self.client_read_mode = ClientReadMode::DirectPendingPrefixDrain;
            }
        }
        if self.client_socket_read == ReadState::Eof
            || self.client_plaintext_read == ReadState::Eof
            || !self.uplink.can_accept_input()
        {
            return Ok(false);
        }
        match self.client_read_mode {
            ClientReadMode::DirectPendingPrefixDrain => return Ok(false),
            ClientReadMode::Direct => return self.read_client_raw(),
            ClientReadMode::Tls => {}
        }
        // While the final Direct frame is still being flushed, processing a
        // peer TLS record could append an automatic control after that frame.
        // Flush the old write layer first; afterward TLS controls stay unsent.
        if self.client_write_mode == ClientWriteMode::DirectPending
            || !self.connection.wants_read()
        {
            return Ok(false);
        }
        match self
            .connection
            .read_tls(&mut self.tls_read_boundary.reader(&mut self.client))
        {
            Ok(read) => {
                if read == 0 {
                    self.client_socket_read = ReadState::Eof;
                }
                self.connection.process_new_packets()?;
                Ok(true)
            }
            Err(error) if is_would_block_or_interrupted(&error) => Ok(false),
            // Rustls reports bounded plaintext backpressure as `Other`.
            Err(error) if error.kind() == io::ErrorKind::Other => Ok(false),
            Err(error) => Err(VisionRelayError::io(
                "reading Vision client TLS records",
                error,
            )),
        }
    }

    fn read_client_raw(&mut self) -> Result<bool, VisionRelayError> {
        let mut input = [0_u8; RELAY_BUFFER_BYTES];
        match self.client.read(&mut input) {
            Ok(0) => {
                self.uplink.finish()?;
                self.client_socket_read = ReadState::Eof;
                self.client_plaintext_read = ReadState::Eof;
                Ok(true)
            }
            Ok(read) => {
                self.uplink.push(input.get(..read).unwrap_or(&input))?;
                Ok(true)
            }
            Err(error) if is_would_block_or_interrupted(&error) => Ok(false),
            Err(error) => Err(VisionRelayError::io("reading Direct client bytes", error)),
        }
    }

    fn flush_uplink_to_target(&mut self) -> Result<bool, VisionRelayError> {
        if self.target_write == WriteState::Shutdown || self.uplink.is_idle() {
            return Ok(false);
        }
        match self.target.write(self.uplink.output()) {
            Ok(0) => Err(VisionRelayError::io(
                "writing decoded Vision uplink to target",
                io::Error::new(io::ErrorKind::WriteZero, "target relay write returned zero"),
            )),
            Ok(written) => {
                self.uplink.consume(written)?;
                Ok(true)
            }
            Err(error) if is_would_block_or_interrupted(&error) => Ok(false),
            Err(error) => Err(VisionRelayError::io(
                "writing decoded Vision uplink to target",
                error,
            )),
        }
    }

    fn read_target(&mut self) -> Result<bool, VisionRelayError> {
        if self.target_read == ReadState::Eof
            || !self.downlink.is_idle()
            || self.client_write_mode == ClientWriteMode::DirectPending
        {
            return Ok(false);
        }
        let mut input = [0_u8; RELAY_BUFFER_BYTES];
        match self.target.read(&mut input) {
            Ok(0) => {
                self.target_read = ReadState::Eof;
                Ok(true)
            }
            Ok(read) => {
                self.downlink.start(input.get(..read).unwrap_or(&input))?;
                Ok(true)
            }
            Err(error) if is_would_block_or_interrupted(&error) => Ok(false),
            Err(error) => Err(VisionRelayError::io("reading Vision relay target", error)),
        }
    }

    fn feed_downlink_to_client(&mut self) -> Result<bool, VisionRelayError> {
        if self.downlink.is_idle() || self.client_write_mode == ClientWriteMode::DirectPending {
            return Ok(false);
        }
        if self.client_write_mode == ClientWriteMode::Direct {
            return self.feed_downlink_raw();
        }
        match self.connection.writer().write(self.downlink.output()) {
            Ok(0) => Ok(false),
            Ok(written) => {
                self.downlink.consume(written)?;
                if self.downlink.take_direct_transition() {
                    self.client_write_mode = ClientWriteMode::DirectPending;
                }
                debug_assert!(
                    self.client_write_mode != ClientWriteMode::DirectPending
                        || self.downlink.is_direct()
                );
                Ok(true)
            }
            Err(error) if is_would_block_or_interrupted(&error) => Ok(false),
            Err(error) => {
                self.downlink.fail_pending_frame();
                Err(VisionRelayError::io(
                    "buffering encoded Vision downlink for client",
                    error,
                ))
            }
        }
    }

    fn feed_downlink_raw(&mut self) -> Result<bool, VisionRelayError> {
        match self.client.write(self.downlink.output()) {
            Ok(0) => Err(VisionRelayError::io(
                "writing Direct downlink to client",
                io::Error::new(
                    io::ErrorKind::WriteZero,
                    "Direct client write returned zero",
                ),
            )),
            Ok(written) => {
                self.downlink.consume(written)?;
                Ok(true)
            }
            Err(error) if is_would_block_or_interrupted(&error) => Ok(false),
            Err(error) => Err(VisionRelayError::io(
                "writing Direct downlink to client",
                error,
            )),
        }
    }

    fn flush_client_tls(&mut self) -> Result<bool, VisionRelayError> {
        // A still-TLS read direction can enqueue alerts or key updates. The
        // peer has committed to raw reads, so none may escape after this point.
        if self.client_write_mode == ClientWriteMode::Direct
            || self.client_write == WriteState::Shutdown
        {
            return Ok(false);
        }
        if !self.connection.wants_write() {
            return Ok(self.commit_direct_write_if_flushed());
        }
        match self.connection.write_tls(&mut self.client) {
            Ok(0) => Ok(false),
            Ok(_) => {
                self.commit_direct_write_if_flushed();
                Ok(true)
            }
            Err(error) if is_would_block_or_interrupted(&error) => Ok(false),
            Err(error) => Err(VisionRelayError::io(
                "writing Vision client TLS records",
                error,
            )),
        }
    }

    fn commit_direct_write_if_flushed(&mut self) -> bool {
        if self.client_write_mode == ClientWriteMode::DirectPending
            && !self.connection.wants_write()
        {
            self.client_write_mode = ClientWriteMode::Direct;
            return true;
        }
        false
    }

    fn apply_half_closes(&mut self) -> Result<bool, VisionRelayError> {
        let mut progressed = false;
        if self.client_plaintext_read == ReadState::Eof
            && self.uplink.is_idle()
            && self.target_write == WriteState::Open
        {
            self.target
                .shutdown(Shutdown::Write)
                .map_err(|error| VisionRelayError::io("half-closing Vision target", error))?;
            self.target_write = WriteState::Shutdown;
            progressed = true;
        }
        if self.target_read == ReadState::Eof
            && self.downlink.is_idle()
            && self.client_write_mode != ClientWriteMode::DirectPending
            && self.close_notify == CloseNotifyState::Pending
        {
            if self.client_write_mode == ClientWriteMode::Direct {
                self.close_notify = CloseNotifyState::SuppressedForDirect;
            } else {
                self.connection.send_close_notify();
                self.close_notify = CloseNotifyState::Sent;
            }
            progressed = true;
        }
        if self.close_notify != CloseNotifyState::Pending
            && (self.client_write_mode == ClientWriteMode::Direct || !self.connection.wants_write())
            && self.client_write == WriteState::Open
        {
            self.client
                .shutdown(Shutdown::Write)
                .map_err(|error| VisionRelayError::io("half-closing Vision client", error))?;
            self.client_write = WriteState::Shutdown;
            progressed = true;
        }
        Ok(progressed)
    }

    fn is_complete(&self) -> bool {
        self.client_plaintext_read == ReadState::Eof
            && self.target_write == WriteState::Shutdown
            && self.target_read == ReadState::Eof
            && self.client_write == WriteState::Shutdown
            && self.uplink.is_idle()
            && self.downlink.is_idle()
            && (self.client_write_mode == ClientWriteMode::Direct || !self.connection.wants_write())
    }

    fn sync_registrations(&mut self) -> Result<(), VisionRelayError> {
        let client = SocketInterests {
            read: self.client_socket_read == ReadState::Open
                && self.client_plaintext_read == ReadState::Open
                && self.uplink.can_accept_input()
                && (self.client_read_mode != ClientReadMode::Tls
                    || (self.client_write_mode != ClientWriteMode::DirectPending
                        && self.connection.wants_read())),
            write: self.client_write == WriteState::Open
                && if self.client_write_mode == ClientWriteMode::Direct {
                    !self.downlink.is_idle()
                } else {
                    self.connection.wants_write()
                },
        };
        let target = SocketInterests {
            read: self.target_read == ReadState::Open
                && self.downlink.is_idle()
                && self.client_write_mode != ClientWriteMode::DirectPending,
            write: self.target_write == WriteState::Open && !self.uplink.is_idle(),
        };
        sync_registration(
            self.poll.registry(),
            &mut self.client,
            CLIENT_TOKEN,
            &mut self.client_registration,
            client,
        )
        .map_err(|error| VisionRelayError::io("updating Vision client interest", error))?;
        sync_registration(
            self.poll.registry(),
            &mut self.target,
            TARGET_TOKEN,
            &mut self.target_registration,
            target,
        )
        .map_err(|error| VisionRelayError::io("updating Vision target interest", error))?;
        Ok(())
    }

    fn shutdown_both(&self) {
        let _ignored = self.client.shutdown(Shutdown::Both);
        let _ignored = self.target.shutdown(Shutdown::Both);
    }
}

pub struct VisionUplink {
    reader: VisionReader,
    output: PendingBytes,
    pending_direct: Option<VisionDeliveryId>,
    direct: bool,
    direct_transition: bool,
    finished: bool,
}

impl VisionUplink {
    #[cfg(test)]
    fn new(
        user_id: [u8; 16],
        classifier: ClientHelloClassifier,
        capability: RawBypassCapability,
    ) -> Self {
        Self::new_with_options(user_id, classifier, capability, false)
    }

    fn new_with_options(
        user_id: [u8; 16],
        classifier: ClientHelloClassifier,
        capability: RawBypassCapability,
        strict_marker_check: bool,
    ) -> Self {
        Self {
            reader: VisionReader::uplink(user_id, classifier, capability)
                .with_strict_marker_check(strict_marker_check),
            output: PendingBytes::default(),
            pending_direct: None,
            direct: false,
            direct_transition: false,
            finished: false,
        }
    }

    #[must_use]
    pub const fn is_direct(&self) -> bool {
        self.direct
    }

    /// Returns the one-shot effect only after every decoded prefix byte was delivered.
    pub fn take_direct_transition(&mut self) -> bool {
        std::mem::take(&mut self.direct_transition)
    }

    #[must_use]
    pub fn can_accept_input(&self) -> bool {
        !self.finished && self.output.is_empty() && self.pending_direct.is_none()
    }

    #[must_use]
    pub fn is_idle(&self) -> bool {
        self.output.is_empty() && self.pending_direct.is_none()
    }

    #[must_use]
    pub fn output(&self) -> &[u8] {
        self.output.filled()
    }

    /// # Errors
    ///
    /// Returns `VisionReaderError` if validation, state transition, or transport execution fails.
    pub fn push(&mut self, input: &[u8]) -> Result<(), VisionReaderError> {
        debug_assert!(self.can_accept_input());
        let decoded = self.reader.push(input)?;
        self.install(decoded.content, decoded.effect)
    }

    /// # Errors
    ///
    /// Returns `VisionReaderError` if validation, state transition, or transport execution fails.
    pub fn finish(&mut self) -> Result<(), VisionReaderError> {
        debug_assert!(self.can_accept_input());
        let decoded = self.reader.finish()?;
        self.finished = true;
        self.install(decoded.content, decoded.effect)
    }

    fn install(
        &mut self,
        content: Vec<u8>,
        effect: Option<VisionReadEffect>,
    ) -> Result<(), VisionReaderError> {
        debug_assert!(self.output.is_empty());
        self.output.replace(content);
        if let Some(VisionReadEffect::SwitchToRawAfterDelivery { delivery, .. }) = effect {
            self.pending_direct = Some(delivery);
            self.confirm_direct_if_drained()?;
        }
        Ok(())
    }

    /// # Errors
    ///
    /// Returns `VisionReaderError` if validation, state transition, or transport execution fails.
    pub fn consume(&mut self, count: usize) -> Result<(), VisionReaderError> {
        self.output.consume(count);
        self.confirm_direct_if_drained()
    }

    fn confirm_direct_if_drained(&mut self) -> Result<(), VisionReaderError> {
        if self.output.is_empty()
            && let Some(delivery) = self.pending_direct.take()
        {
            self.reader.confirm_direct_delivery(delivery)?;
            self.direct = true;
            self.direct_transition = true;
        }
        Ok(())
    }
}

pub struct VisionDownlink {
    writer: VisionWriter,
    entropy: SystemPaddingEntropy,
    pending: DownlinkPending,
    direct: bool,
    direct_transition: bool,
}

impl VisionDownlink {
    #[cfg(test)]
    fn new(
        user_id: [u8; 16],
        classifier: ServerHelloClassifier,
        capability: RawBypassCapability,
    ) -> Self {
        Self::new_with_options(
            user_id,
            classifier,
            PaddingParameters::default(),
            capability,
        )
    }

    fn new_with_options(
        user_id: [u8; 16],
        classifier: ServerHelloClassifier,
        padding: PaddingParameters,
        capability: RawBypassCapability,
    ) -> Self {
        Self {
            writer: VisionWriter::downlink(
                user_id,
                classifier,
                padding,
                VisionWriterLimits::default(),
                capability,
            ),
            entropy: SystemPaddingEntropy::new(),
            pending: DownlinkPending::Empty,
            direct: false,
            direct_transition: false,
        }
    }

    #[must_use]
    pub const fn is_direct(&self) -> bool {
        self.direct
    }

    /// The owner must still flush the old carrier before writing raw bytes.
    pub fn take_direct_transition(&mut self) -> bool {
        std::mem::take(&mut self.direct_transition)
    }

    #[must_use]
    pub fn is_idle(&self) -> bool {
        matches!(self.pending, DownlinkPending::Empty)
    }

    /// # Errors
    ///
    /// Returns `VisionWriterError<SystemPaddingEntropyError>` if validation, state transition, or transport execution fails.
    pub fn start(
        &mut self,
        input: &[u8],
    ) -> Result<(), VisionWriterError<SystemPaddingEntropyError>> {
        debug_assert!(self.is_idle());
        self.pending = match self.writer.start_batch(&[input], &mut self.entropy)? {
            VisionWriteStart::Transparent => {
                DownlinkPending::Transparent(PendingBytes::from(input.to_vec()))
            }
            VisionWriteStart::Frame(frame) => DownlinkPending::Frame { frame, offset: 0 },
        };
        Ok(())
    }

    #[must_use]
    pub fn output(&self) -> &[u8] {
        match &self.pending {
            DownlinkPending::Empty => &[],
            DownlinkPending::Transparent(bytes) => bytes.filled(),
            DownlinkPending::Frame { frame, offset } => frame.bytes().get(*offset..).unwrap_or(&[]),
        }
    }

    /// Query before consume(count): only the successful wire range
    /// intersecting application content contributes to accepted counters.
    #[cfg(feature = "experimental-vless-raw-async")]
    #[must_use]
    pub fn accepted_content_len(&self, count: usize) -> usize {
        match &self.pending {
            DownlinkPending::Empty => 0,
            DownlinkPending::Transparent(bytes) => {
                debug_assert!(count <= bytes.filled().len());
                count
            }
            DownlinkPending::Frame { frame, offset } => {
                debug_assert!(count <= frame.bytes().len() - *offset);
                let content = frame.content_range();
                content.end.min(*offset + count)
                    .saturating_sub(content.start.max(*offset))
            }
        }
    }

    /// # Errors
    ///
    /// Returns `VisionWriterError<SystemPaddingEntropyError>` if validation, state transition, or transport execution fails.
    pub fn consume(
        &mut self,
        count: usize,
    ) -> Result<(), VisionWriterError<SystemPaddingEntropyError>> {
        let completed = match &mut self.pending {
            DownlinkPending::Empty => {
                debug_assert_eq!(count, 0);
                return Ok(());
            }
            DownlinkPending::Transparent(bytes) => {
                bytes.consume(count);
                if bytes.is_empty() {
                    self.pending = DownlinkPending::Empty;
                }
                return Ok(());
            }
            DownlinkPending::Frame { frame, offset } => {
                debug_assert!(*offset + count <= frame.bytes().len());
                *offset += count;
                (*offset == frame.bytes().len()).then(|| frame.operation())
            }
        };

        let Some(operation) = completed else {
            return Ok(());
        };
        self.pending = match self.writer.complete_frame(operation)? {
            VisionWriteProgress::NextFrame(frame) => DownlinkPending::Frame { frame, offset: 0 },
            VisionWriteProgress::BatchComplete(effect) => {
                if effect == EncoderEffect::SwitchToRawAfterWrite {
                    self.direct = true;
                    self.direct_transition = true;
                }
                DownlinkPending::Empty
            }
        };
        Ok(())
    }

    pub fn fail_pending_frame(&mut self) {
        let operation = match &self.pending {
            DownlinkPending::Frame { frame, .. } => Some(frame.operation()),
            DownlinkPending::Empty | DownlinkPending::Transparent(_) => None,
        };
        if let Some(operation) = operation {
            let _ignored = self
                .writer
                .fail_frame::<SystemPaddingEntropyError>(operation);
        }
    }
}

#[must_use]
pub fn vision_direction_transforms(user_id: [u8; 16]) -> (VisionUplink, VisionDownlink) {
    vision_direction_transforms_with_capability(user_id, RawBypassCapability::BufferedCopy)
}

#[must_use]
pub fn vision_direction_transforms_with_capability(
    user_id: [u8; 16],
    capability: RawBypassCapability,
) -> (VisionUplink, VisionDownlink) {
    vision_direction_transforms_with_options(
        user_id,
        capability,
        PaddingParameters::default(),
        false,
    )
}

#[must_use]
pub fn vision_direction_transforms_with_options(
    user_id: [u8; 16],
    capability: RawBypassCapability,
    padding: PaddingParameters,
    strict_marker_check: bool,
) -> (VisionUplink, VisionDownlink) {
    let (_, client_classifier, server_classifier) =
        vision_tls_classifiers(TlsClassifierLimits::default());
    (
        VisionUplink::new_with_options(user_id, client_classifier, capability, strict_marker_check),
        VisionDownlink::new_with_options(user_id, server_classifier, padding, capability),
    )
}

enum DownlinkPending {
    Empty,
    Transparent(PendingBytes),
    Frame { frame: PreparedFrame, offset: usize },
}

#[derive(Default)]
struct PendingBytes {
    bytes: Vec<u8>,
    offset: usize,
}

impl From<Vec<u8>> for PendingBytes {
    fn from(bytes: Vec<u8>) -> Self {
        Self { bytes, offset: 0 }
    }
}

impl PendingBytes {
    fn replace(&mut self, bytes: Vec<u8>) {
        debug_assert!(self.is_empty());
        self.bytes = bytes;
        self.offset = 0;
    }

    fn is_empty(&self) -> bool {
        self.offset == self.bytes.len()
    }

    fn filled(&self) -> &[u8] {
        self.bytes.get(self.offset..).unwrap_or(&[])
    }

    fn consume(&mut self, count: usize) {
        debug_assert!(self.offset + count <= self.bytes.len());
        self.offset += count;
        if self.is_empty() {
            self.bytes.clear();
            self.offset = 0;
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ReadState {
    Open,
    Eof,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum WriteState {
    Open,
    Shutdown,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum CloseNotifyState {
    Pending,
    Sent,
    SuppressedForDirect,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct SocketInterests {
    read: bool,
    write: bool,
}

impl SocketInterests {
    fn mio(self) -> Option<Interest> {
        match (self.read, self.write) {
            (false, false) => None,
            (true, false) => Some(Interest::READABLE),
            (false, true) => Some(Interest::WRITABLE),
            (true, true) => Some(Interest::READABLE.add(Interest::WRITABLE)),
        }
    }
}

fn sync_registration<S: Source>(
    registry: &Registry,
    source: &mut S,
    token: Token,
    current: &mut Option<SocketInterests>,
    desired: SocketInterests,
) -> io::Result<()> {
    if current.as_ref() == Some(&desired) {
        return Ok(());
    }
    match (*current, desired.mio()) {
        (None, Some(interest)) => registry.register(source, token, interest)?,
        (Some(_), Some(interest)) => registry.reregister(source, token, interest)?,
        (Some(_), None) => registry.deregister(source)?,
        (None, None) => {}
    }
    *current = desired.mio().map(|_| desired);
    Ok(())
}

fn clear_temporary_deadlines(
    stream: &TcpStream,
    context: &'static str,
) -> Result<(), VisionRelayError> {
    stream
        .set_read_timeout(None)
        .map_err(|error| VisionRelayError::io(context, error))?;
    stream
        .set_write_timeout(None)
        .map_err(|error| VisionRelayError::io(context, error))
}

fn is_would_block_or_interrupted(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
    )
}

#[cfg(test)]
mod tests {
    use weneed_vision_core::{DecoderEffect, FrameEncoder, VisionCommand, VisionFrameDecoder};

    use super::*;

    const USER_ID: [u8; 16] = *b"0123456789abcdef";

    fn committed_frame(command: VisionCommand, content: &[u8]) -> Vec<u8> {
        let mut encoder = FrameEncoder::new(USER_ID);
        let frame = encoder.prepare(content, 0, command).unwrap();
        let operation = frame.operation();
        let bytes = frame.into_bytes();
        encoder.complete_write(operation).unwrap();
        bytes
    }

    #[cfg(feature = "experimental-vless-raw-async")]
    #[test]
    fn downlink_counts_only_successful_content_ranges_across_partial_frame() {
        let (_, mut downlink) = vision_direction_transforms(USER_ID);
        let mut encoder = FrameEncoder::new(USER_ID);
        let frame = encoder.prepare(b"content", 9, VisionCommand::Continue).unwrap();
        let content = frame.content_range();
        downlink.pending = DownlinkPending::Frame { frame, offset: 0 };
        assert_eq!(downlink.accepted_content_len(content.start - 1), 0);
        if let DownlinkPending::Frame { offset, .. } = &mut downlink.pending { *offset = content.start - 1; }
        assert_eq!(downlink.accepted_content_len(4), 3);
        if let DownlinkPending::Frame { offset, .. } = &mut downlink.pending { *offset = content.start + 3; }
        assert_eq!(downlink.accepted_content_len(4 + 9), 4);
        if let DownlinkPending::Frame { offset, .. } = &mut downlink.pending { *offset = content.end; }
        assert_eq!(downlink.accepted_content_len(9), 0);
        downlink.pending = DownlinkPending::Transparent(PendingBytes::from(b"raw".to_vec()));
        assert_eq!(downlink.accepted_content_len(2), 2);
    }

    #[test]
    fn direct_relay_completes_transferred_partial_tls_header_before_raw_handoff() {
        use std::net::TcpListener;

        fn sockets() -> (TcpStream, TcpStream) {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let peer = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
            let (socket, _) = listener.accept().unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            (socket, peer)
        }

        let (mut tls_client, mut tls_server) =
            crate::reality_async::direct_tests::established_tls_pair();
        tls_client
            .writer()
            .write_all(&committed_frame(VisionCommand::Direct, b"framed"))
            .unwrap();
        let mut wire = Vec::new();
        while tls_client.wants_write() {
            tls_client.write_tls(&mut wire).unwrap();
        }
        let mut boundary = TlsRecordBoundary::default();
        let mut prefix = io::Cursor::new(&wire[..3]);
        assert_eq!(
            tls_server
                .read_tls(&mut boundary.reader(&mut prefix))
                .unwrap(),
            3
        );
        tls_server.process_new_packets().unwrap();
        assert!(!boundary.is_at_record_boundary());

        let (client_socket, mut client_peer) = sockets();
        let (target_socket, mut target_peer) = sockets();
        let mut remaining = wire[3..].to_vec();
        remaining.extend_from_slice(b"-raw-tail");
        client_peer.write_all(&remaining).unwrap();
        let mut relay = VisionTcpRelay::new(
            tls_server,
            MioTcpStream::from_std(client_socket),
            MioTcpStream::from_std(target_socket),
            (CancellationToken::new(), Duration::from_millis(10)),
            USER_ID,
            PaddingParameters::default(),
            boundary,
        )
        .unwrap();
        while !relay.tls_read_boundary.is_at_record_boundary() {
            assert!(relay.read_client_tls().unwrap());
            assert_eq!(relay.client_read_mode, ClientReadMode::Tls);
        }
        assert!(relay.drain_client_plaintext().unwrap());
        assert_eq!(relay.uplink.output(), b"framed");
        while !relay.uplink.is_idle() {
            assert!(relay.flush_uplink_to_target().unwrap());
        }
        assert!(!relay.read_client_tls().unwrap());
        assert_ne!(relay.client_read_mode, ClientReadMode::Tls);
        assert!(relay.drain_client_plaintext().unwrap());
        let mut raw_tail = Vec::new();
        while raw_tail.len() < b"-raw-tail".len() {
            assert!(relay.read_client_tls().unwrap());
            assert_ne!(relay.uplink.output(), [] as [u8; 0]);
            raw_tail.extend_from_slice(relay.uplink.output());
            while !relay.uplink.is_idle() {
                assert!(relay.flush_uplink_to_target().unwrap());
            }
        }
        assert_eq!(raw_tail, b"-raw-tail");
        let mut delivered = [0; 15];
        target_peer.read_exact(&mut delivered).unwrap();
        assert_eq!(&delivered, b"framed-raw-tail");
    }

    #[test]
    fn uplink_direct_waits_until_every_decoded_byte_is_delivered() {
        let (_, client, _) = vision_tls_classifiers(TlsClassifierLimits::default());
        let mut uplink = VisionUplink::new(USER_ID, client, RawBypassCapability::BufferedCopy);
        let mut input = committed_frame(VisionCommand::Direct, b"framed");
        input.extend_from_slice(b"-preread");
        uplink.push(&input).unwrap();

        assert_eq!(uplink.output(), b"framed-preread");
        assert!(!uplink.is_direct());
        assert!(!uplink.take_direct_transition());
        assert!(!uplink.can_accept_input());
        uplink.consume(uplink.output().len() - 1).unwrap();
        assert!(!uplink.can_accept_input());
        assert!(!uplink.is_direct());
        assert!(!uplink.take_direct_transition());
        uplink.consume(1).unwrap();
        assert!(uplink.can_accept_input());
        assert!(uplink.is_direct());
        assert!(uplink.take_direct_transition());
        assert!(!uplink.take_direct_transition());
        assert!(uplink.is_direct());

        uplink.push(b"-later").unwrap();
        assert_eq!(uplink.output(), b"-later");
    }

    #[test]
    fn unavailable_carrier_rejects_peer_direct_before_exposing_a_handoff() {
        let (mut uplink, mut downlink) =
            vision_direction_transforms_with_capability(USER_ID, RawBypassCapability::Unavailable);
        let input = committed_frame(VisionCommand::Direct, b"payload");
        assert!(matches!(
            uplink.push(&input),
            Err(VisionReaderError::UnsupportedDirect)
        ));
        assert!(!uplink.is_direct());
        assert!(!uplink.take_direct_transition());
        assert!(!downlink.is_direct());
        assert!(!downlink.take_direct_transition());
    }

    #[test]
    #[cfg(feature = "experimental-vless-raw-async")]
    fn downlink_direct_effect_waits_for_final_frame_byte_and_is_one_shot() {
        use crate::vless_raw_vision_tests::{
            tls13_app_record, tls13_client_hello_record, tls13_server_hello_record,
        };
        let (mut uplink, mut downlink) = vision_direction_transforms(USER_ID);
        let hello = committed_frame(VisionCommand::Continue, &tls13_client_hello_record());
        uplink.push(&hello).unwrap();
        uplink.consume(uplink.output().len()).unwrap();
        downlink.start(&tls13_server_hello_record()).unwrap();
        while !downlink.is_idle() {
            downlink.consume(downlink.output().len()).unwrap();
        }
        assert!(!downlink.is_direct());
        assert!(!downlink.take_direct_transition());
        downlink
            .start(&tls13_app_record(b"inner application"))
            .unwrap();
        let final_byte = downlink.output().len() - 1;
        downlink.consume(final_byte).unwrap();
        assert!(!downlink.is_direct());
        assert!(!downlink.take_direct_transition());
        downlink.consume(1).unwrap();
        assert!(downlink.is_direct());
        assert!(downlink.take_direct_transition());
        assert!(!downlink.take_direct_transition());
        downlink.start(b"later raw bytes").unwrap();
        assert_eq!(downlink.output(), b"later raw bytes");
        downlink.consume(downlink.output().len()).unwrap();
        assert!(downlink.is_direct());
        assert!(!downlink.take_direct_transition());
    }

    #[test]
    fn uplink_finish_rejects_truncated_framing() {
        let (_, client, _) = vision_tls_classifiers(TlsClassifierLimits::default());
        let mut uplink = VisionUplink::new(USER_ID, client, RawBypassCapability::BufferedCopy);
        let mut input = committed_frame(VisionCommand::Continue, b"truncated");
        input.truncate(input.len() - 1);
        uplink.push(&input).unwrap();
        let delivered = uplink.output().len();
        uplink.consume(delivered).unwrap();
        assert!(matches!(
            uplink.finish(),
            Err(VisionReaderError::Decoder(_))
        ));
    }

    #[test]
    fn downlink_commits_only_after_the_complete_frame_is_accepted() {
        let (_, _, server) = vision_tls_classifiers(TlsClassifierLimits::default());
        let mut downlink = VisionDownlink::new(USER_ID, server, RawBypassCapability::BufferedCopy);
        downlink.start(b"downlink payload").unwrap();
        let wire = downlink.output().to_vec();
        let last = wire.len() - 1;

        downlink.consume(last).unwrap();
        assert!(!downlink.is_idle());
        downlink.consume(1).unwrap();
        assert!(downlink.is_idle());

        let mut decoder = VisionFrameDecoder::new(USER_ID);
        let output = decoder.push(&wire).unwrap();
        assert_eq!(output.content, b"downlink payload");
    }

    #[test]
    fn downlink_drains_every_frame_of_one_bounded_batch() {
        let (_, _, server) = vision_tls_classifiers(TlsClassifierLimits::default());
        let mut downlink = VisionDownlink::new(USER_ID, server, RawBypassCapability::BufferedCopy);
        let input = vec![0x5a; RELAY_BUFFER_BYTES];
        downlink.start(&input).unwrap();

        let mut wire = Vec::new();
        while !downlink.is_idle() {
            let output = downlink.output().to_vec();
            wire.extend_from_slice(&output);
            downlink.consume(output.len()).unwrap();
        }

        let mut decoder = VisionFrameDecoder::new(USER_ID);
        let output = decoder.push(&wire).unwrap();
        assert_eq!(output.content, input);
        assert!(matches!(
            output.effect,
            None | Some(DecoderEffect::FramingEnded)
        ));
    }

    #[test]
    fn downlink_hard_failure_poisoning_prevents_frame_retry() {
        let (_, _, server) = vision_tls_classifiers(TlsClassifierLimits::default());
        let mut downlink = VisionDownlink::new(USER_ID, server, RawBypassCapability::BufferedCopy);
        downlink.start(b"ambiguous frame").unwrap();
        downlink.consume(1).unwrap();
        downlink.fail_pending_frame();

        assert!(matches!(
            downlink
                .writer
                .start_batch(&[b"retry"], &mut downlink.entropy),
            Err(VisionWriterError::Poisoned)
        ));
    }

    #[test]
    fn socket_interests_cover_every_registration_shape() {
        for (read, write, expected) in [
            (false, false, false),
            (true, false, true),
            (false, true, true),
            (true, true, true),
        ] {
            assert_eq!(SocketInterests { read, write }.mio().is_some(), expected);
        }
    }
}

#[cfg(test)]
#[path = "unit_tests/vision_activation_tls_tests.rs"]
mod vision_activation_tls_tests;
