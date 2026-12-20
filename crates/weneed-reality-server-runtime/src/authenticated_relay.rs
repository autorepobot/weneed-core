// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::time::Duration;

use mio::event::Source;
use mio::net::TcpStream as MioTcpStream;
use mio::{Events, Interest, Poll, Registry, Token};
use weneed_reality_server_flight::CancellationToken;
use rustls::ServerConnection;

use crate::RuntimeError;
use crate::io::clear_temporary_deadlines;

const CLIENT_TOKEN: Token = Token(0);
const TARGET_TOKEN: Token = Token(1);
const RELAY_BUFFER_BYTES: usize = 16 * 1024;
const TLS_OUTPUT_LIMIT: usize = 64 * 1024;

/// Terminal outcome of one authenticated Reality-to-TCP relay.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AuthenticatedRelayTermination {
    /// Both application directions reached their independent end of stream.
    EndOfStream,
    /// The owning Reality server requested cancellation.
    Cancelled,
}

pub(crate) fn relay_tcp(
    mut connection: ServerConnection,
    client: TcpStream,
    target: TcpStream,
    cancellation: CancellationToken,
    cancellation_poll: Duration,
) -> Result<AuthenticatedRelayTermination, RuntimeError> {
    clear_temporary_deadlines(&client)?;
    clear_temporary_deadlines(&target)?;
    client
        .set_nonblocking(true)
        .map_err(|error| RuntimeError::io("making authenticated client nonblocking", error))?;
    target
        .set_nonblocking(true)
        .map_err(|error| RuntimeError::io("making relay target nonblocking", error))?;

    // Bound post-handshake plaintext/TLS output retained by Rustls while the
    // client applies backpressure. Incoming plaintext already has Rustls' own
    // fixed limit and is drained into another fixed-size relay buffer below.
    connection.set_buffer_limit(Some(TLS_OUTPUT_LIMIT));

    let mut relay = AuthenticatedTcpRelay::new(
        connection,
        MioTcpStream::from_std(client),
        MioTcpStream::from_std(target),
        cancellation,
        cancellation_poll,
    )?;
    let result = relay.run();
    if result.is_err() || matches!(result, Ok(AuthenticatedRelayTermination::Cancelled)) {
        relay.shutdown_both();
    }
    result
}

struct AuthenticatedTcpRelay {
    connection: ServerConnection,
    client: MioTcpStream,
    target: MioTcpStream,
    cancellation: CancellationToken,
    cancellation_poll: Duration,
    poll: Poll,
    events: Events,
    client_registration: Option<SocketInterests>,
    target_registration: Option<SocketInterests>,
    client_to_target: RelayBuffer,
    target_to_client: RelayBuffer,
    client_socket_read: ReadState,
    client_plaintext_read: ReadState,
    target_read: ReadState,
    target_write: WriteState,
    close_notify: CloseNotifyState,
    client_write: WriteState,
}

impl AuthenticatedTcpRelay {
    fn new(
        connection: ServerConnection,
        client: MioTcpStream,
        target: MioTcpStream,
        cancellation: CancellationToken,
        cancellation_poll: Duration,
    ) -> Result<Self, RuntimeError> {
        if cancellation_poll.is_zero() {
            return Err(RuntimeError::InvalidPolicy(
                "authenticated relay cancellation poll must be non-zero",
            ));
        }
        let poll = Poll::new()
            .map_err(|error| RuntimeError::io("creating authenticated relay poller", error))?;
        let target_read_cap = connection
            .effective_max_plaintext()
            .clamp(1, RELAY_BUFFER_BYTES);
        Ok(Self {
            connection,
            client,
            target,
            cancellation,
            cancellation_poll,
            poll,
            events: Events::with_capacity(8),
            client_registration: None,
            target_registration: None,
            client_to_target: RelayBuffer::new(),
            target_to_client: RelayBuffer::new_with_cap(target_read_cap),
            client_socket_read: ReadState::Open,
            client_plaintext_read: ReadState::Open,
            target_read: ReadState::Open,
            target_write: WriteState::Open,
            close_notify: CloseNotifyState::Pending,
            client_write: WriteState::Open,
        })
    }

    fn run(&mut self) -> Result<AuthenticatedRelayTermination, RuntimeError> {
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
                return Err(RuntimeError::InvalidPolicy(
                    "authenticated relay stalled without a socket interest",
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
                    return Err(RuntimeError::io(
                        "waiting for authenticated relay readiness",
                        error,
                    ));
                }
            }
        }
    }

    fn pump_once(&mut self) -> Result<bool, RuntimeError> {
        let mut progressed = false;
        progressed |= self.drain_client_plaintext()?;
        progressed |= self.flush_client_to_target()?;
        progressed |= self.read_client_tls()?;
        progressed |= self.drain_client_plaintext()?;
        progressed |= self.feed_target_plaintext()?;
        progressed |= self.flush_client_tls()?;
        progressed |= self.read_target()?;
        progressed |= self.feed_target_plaintext()?;
        progressed |= self.flush_client_tls()?;
        progressed |= self.apply_half_closes()?;
        Ok(progressed)
    }

    fn drain_client_plaintext(&mut self) -> Result<bool, RuntimeError> {
        if self.client_plaintext_read == ReadState::Eof || !self.client_to_target.has_spare() {
            return Ok(false);
        }
        let result = self
            .connection
            .reader()
            .read(self.client_to_target.spare_mut());
        match result {
            Ok(0) => {
                self.client_plaintext_read = ReadState::Eof;
                Ok(true)
            }
            Ok(read) => {
                self.client_to_target.advance(read);
                Ok(true)
            }
            Err(error) if is_would_block_or_interrupted(&error) => Ok(false),
            Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => Err(
                RuntimeError::UnexpectedEof("authenticated Reality client application stream"),
            ),
            Err(error) => Err(RuntimeError::io(
                "reading authenticated client plaintext",
                error,
            )),
        }
    }

    fn read_client_tls(&mut self) -> Result<bool, RuntimeError> {
        if self.client_socket_read == ReadState::Eof
            || self.client_plaintext_read == ReadState::Eof
            || !self.client_to_target.has_spare()
            || !self.connection.wants_read()
        {
            return Ok(false);
        }
        match self.connection.read_tls(&mut self.client) {
            Ok(read) => {
                if read == 0 {
                    self.client_socket_read = ReadState::Eof;
                }
                self.connection.process_new_packets()?;
                Ok(true)
            }
            Err(error) if is_would_block_or_interrupted(&error) => Ok(false),
            // Rustls uses `Other` to report its bounded plaintext
            // backpressure. Draining through `reader()` is the only remedy.
            Err(error) if error.kind() == io::ErrorKind::Other => Ok(false),
            Err(error) => Err(RuntimeError::io(
                "reading authenticated client TLS records",
                error,
            )),
        }
    }

    fn flush_client_to_target(&mut self) -> Result<bool, RuntimeError> {
        if self.target_write == WriteState::Shutdown || self.client_to_target.is_empty() {
            return Ok(false);
        }
        match self.target.write(self.client_to_target.filled()) {
            Ok(0) => Err(RuntimeError::io(
                "writing authenticated plaintext to target",
                io::Error::new(io::ErrorKind::WriteZero, "target relay write returned zero"),
            )),
            Ok(written) => {
                self.client_to_target.consume(written);
                Ok(true)
            }
            Err(error) if is_would_block_or_interrupted(&error) => Ok(false),
            Err(error) => Err(RuntimeError::io(
                "writing authenticated plaintext to target",
                error,
            )),
        }
    }

    fn read_target(&mut self) -> Result<bool, RuntimeError> {
        if self.target_read == ReadState::Eof || !self.target_to_client.has_spare() {
            return Ok(false);
        }
        match self.target.read(self.target_to_client.spare_mut()) {
            Ok(0) => {
                self.target_read = ReadState::Eof;
                Ok(true)
            }
            Ok(read) => {
                self.target_to_client.advance(read);
                Ok(true)
            }
            Err(error) if is_would_block_or_interrupted(&error) => Ok(false),
            Err(error) => Err(RuntimeError::io("reading relay target", error)),
        }
    }

    fn feed_target_plaintext(&mut self) -> Result<bool, RuntimeError> {
        if self.target_to_client.is_empty() {
            return Ok(false);
        }
        match self
            .connection
            .writer()
            .write(self.target_to_client.filled())
        {
            Ok(0) => Ok(false),
            Ok(written) => {
                self.target_to_client.consume(written);
                Ok(true)
            }
            Err(error) if is_would_block_or_interrupted(&error) => Ok(false),
            Err(error) => Err(RuntimeError::io(
                "buffering target plaintext for authenticated client",
                error,
            )),
        }
    }

    fn flush_client_tls(&mut self) -> Result<bool, RuntimeError> {
        if !self.connection.wants_write() || self.client_write == WriteState::Shutdown {
            return Ok(false);
        }
        match self.connection.write_tls(&mut self.client) {
            Ok(0) => Ok(false),
            Ok(_) => Ok(true),
            Err(error) if is_would_block_or_interrupted(&error) => Ok(false),
            Err(error) => Err(RuntimeError::io(
                "writing authenticated client TLS records",
                error,
            )),
        }
    }

    fn apply_half_closes(&mut self) -> Result<bool, RuntimeError> {
        let mut progressed = false;
        if self.client_plaintext_read == ReadState::Eof
            && self.client_to_target.is_empty()
            && self.target_write == WriteState::Open
        {
            self.target
                .shutdown(Shutdown::Write)
                .map_err(|error| RuntimeError::io("half-closing relay target", error))?;
            self.target_write = WriteState::Shutdown;
            progressed = true;
        }
        if self.target_read == ReadState::Eof
            && self.target_to_client.is_empty()
            && self.close_notify == CloseNotifyState::Pending
        {
            self.connection.send_close_notify();
            self.close_notify = CloseNotifyState::Sent;
            progressed = true;
        }
        if self.close_notify == CloseNotifyState::Sent
            && !self.connection.wants_write()
            && self.client_write == WriteState::Open
        {
            self.client
                .shutdown(Shutdown::Write)
                .map_err(|error| RuntimeError::io("half-closing authenticated client", error))?;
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
            && self.client_to_target.is_empty()
            && self.target_to_client.is_empty()
            && !self.connection.wants_write()
    }

    fn sync_registrations(&mut self) -> Result<(), RuntimeError> {
        let client = SocketInterests {
            read: self.client_socket_read == ReadState::Open
                && self.client_plaintext_read == ReadState::Open
                && self.client_to_target.has_spare()
                && self.connection.wants_read(),
            write: self.client_write == WriteState::Open && self.connection.wants_write(),
        };
        let target = SocketInterests {
            read: self.target_read == ReadState::Open && self.target_to_client.has_spare(),
            write: self.target_write == WriteState::Open && !self.client_to_target.is_empty(),
        };
        sync_registration(
            self.poll.registry(),
            &mut self.client,
            CLIENT_TOKEN,
            &mut self.client_registration,
            client,
        )
        .map_err(|error| RuntimeError::io("updating authenticated client interest", error))?;
        sync_registration(
            self.poll.registry(),
            &mut self.target,
            TARGET_TOKEN,
            &mut self.target_registration,
            target,
        )
        .map_err(|error| RuntimeError::io("updating relay target interest", error))?;
        Ok(())
    }

    fn shutdown_both(&self) {
        let _ignored = self.client.shutdown(Shutdown::Both);
        let _ignored = self.target.shutdown(Shutdown::Both);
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

struct RelayBuffer {
    bytes: Vec<u8>,
    start: usize,
    end: usize,
}

impl RelayBuffer {
    fn new() -> Self {
        Self::new_with_cap(RELAY_BUFFER_BYTES)
    }

    fn new_with_cap(capacity: usize) -> Self {
        Self {
            bytes: vec![0; capacity.clamp(1, RELAY_BUFFER_BYTES)],
            start: 0,
            end: 0,
        }
    }

    fn is_empty(&self) -> bool {
        self.start == self.end
    }

    fn has_spare(&self) -> bool {
        self.start > 0 || self.end < self.bytes.len()
    }

    fn filled(&self) -> &[u8] {
        self.bytes.get(self.start..self.end).unwrap_or(&[])
    }

    fn spare_mut(&mut self) -> &mut [u8] {
        if self.end == self.bytes.len() && self.start > 0 {
            self.bytes.copy_within(self.start..self.end, 0);
            self.end -= self.start;
            self.start = 0;
        }
        self.bytes.get_mut(self.end..).unwrap_or(&mut [])
    }

    fn advance(&mut self, count: usize) {
        debug_assert!(self.end + count <= self.bytes.len());
        self.end += count;
    }

    fn consume(&mut self, count: usize) {
        debug_assert!(self.start + count <= self.end);
        self.start += count;
        if self.start == self.end {
            self.start = 0;
            self.end = 0;
        }
    }
}

fn is_would_block_or_interrupted(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relay_buffer_compacts_without_growing() {
        let mut buffer = RelayBuffer::new();
        let capacity = buffer.spare_mut().len();
        buffer.advance(capacity);
        buffer.consume(capacity / 2);
        assert_eq!(buffer.spare_mut().len(), capacity / 2);
        buffer.advance(capacity / 2);
        assert_eq!(buffer.filled().len(), capacity);
        assert_eq!(buffer.bytes.len(), RELAY_BUFFER_BYTES);
    }

    #[test]
    fn socket_interests_cover_every_registration_shape() {
        assert!(
            SocketInterests {
                read: false,
                write: false
            }
            .mio()
            .is_none()
        );
        assert!(
            SocketInterests {
                read: true,
                write: false
            }
            .mio()
            .is_some()
        );
        assert!(
            SocketInterests {
                read: false,
                write: true
            }
            .mio()
            .is_some()
        );
        assert!(
            SocketInterests {
                read: true,
                write: true
            }
            .mio()
            .is_some()
        );
    }
}
