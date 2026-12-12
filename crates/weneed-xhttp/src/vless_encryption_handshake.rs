// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::fmt;
use std::io::{self, Read, Write};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use weneed_config_adapter::{
    VlessInboundDecryptionPlan, VlessOutboundEncryptionPlan, VlessPaddingPlan, VlessPublicKey,
    VlessRoundTrip, VlessSecretKey, VlessXorMode,
};
use weneed_vless_encryption::{
    CLIENT_ONE_RTT_SERVER_PREFIX_LEN, ClientHandshakeConfig, ClientHandshakeStart, ClientTicket,
    CryptoRandom, EstablishedCrypto, HandshakeError, HandshakeFlight, PaddingPolicy, PaddingRange,
    PublicRelayKey, RecordCipher, ReuseMode, SecretRelayKey, ServerHandshakeConfig,
    ServerHandshakePrelude, ServerOneRttPending, ServerOneRttResult, ServerTicketStore,
    ServerZeroRttPending, SystemRandom, XorMode, expired_ticket_rejection, finish_client_one_rtt,
    finish_server_one_rtt, finish_server_zero_rtt, open_server_prelude, start_client_handshake,
};
#[cfg(feature = "experimental-vless-raw-async")]
use weneed_vless_encryption::ClientOneRttPending;
use zeroize::Zeroizing;

use crate::{EncryptedVlessStream, EncryptedVlessStreamBuildError};

const ENCRYPTED_LENGTH_LEN: usize = 18;

#[derive(Debug)]
pub enum EncryptionRuntimeError {
    Io(io::Error),
    Handshake(HandshakeError),
    Stream(EncryptedVlessStreamBuildError),
    StatePoisoned,
}

impl fmt::Display for EncryptionRuntimeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(formatter, "VLESS encryption I/O failed: {error}"),
            Self::Handshake(error) => error.fmt(formatter),
            Self::Stream(error) => error.fmt(formatter),
            Self::StatePoisoned => formatter.write_str("VLESS encryption shared state is poisoned"),
        }
    }
}

impl std::error::Error for EncryptionRuntimeError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            Self::Handshake(error) => Some(error),
            Self::Stream(error) => Some(error),
            Self::StatePoisoned => None,
        }
    }
}

impl From<io::Error> for EncryptionRuntimeError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<HandshakeError> for EncryptionRuntimeError {
    fn from(error: HandshakeError) -> Self {
        Self::Handshake(error)
    }
}

impl From<EncryptedVlessStreamBuildError> for EncryptionRuntimeError {
    fn from(error: EncryptedVlessStreamBuildError) -> Self {
        Self::Stream(error)
    }
}

#[derive(Debug)]
struct MonotonicClock {
    origin: Instant,
}

impl MonotonicClock {
    fn new() -> Self {
        Self {
            origin: Instant::now(),
        }
    }

    fn now_seconds(&self) -> u64 {
        self.origin.elapsed().as_secs()
    }

    fn sleep_millis(millis: u64) {
        if millis > 0 {
            thread::sleep(Duration::from_millis(millis));
        }
    }
}

/// Cloneable client policy whose ticket cache is shared across connections.
#[derive(Clone)]
pub struct ClientEncryptionRuntime {
    config: ClientHandshakeConfig,
    ticket: Arc<Mutex<Option<ClientTicket>>>,
    clock: Arc<MonotonicClock>,
}

impl fmt::Debug for ClientEncryptionRuntime {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ClientEncryptionRuntime")
            .field("config", &"[redacted]")
            .field("ticket", &"[redacted]")
            .field("clock", &"monotonic")
            .finish()
    }
}

impl ClientEncryptionRuntime {
    /// # Errors
    ///
    /// Returns `HandshakeError` if validation, state transition, or transport execution fails.
    pub fn from_plan(
        plan: &VlessOutboundEncryptionPlan,
    ) -> Result<Option<Self>, HandshakeError> {
        let VlessOutboundEncryptionPlan::MlKem768X25519Plus {
            xor_mode,
            round_trip,
            padding,
            public_keys,
        } = plan
        else {
            return Ok(None);
        };
        let public_keys = public_keys
            .iter()
            .map(|key| match key {
                VlessPublicKey::X25519(key) => PublicRelayKey::X25519(*key),
                VlessPublicKey::MlKem768(key) => PublicRelayKey::MlKem768(key.clone()),
            })
            .collect();
        let config = ClientHandshakeConfig::new(
            public_keys,
            map_xor_mode(*xor_mode),
            match round_trip {
                VlessRoundTrip::ZeroRtt => ReuseMode::ZeroRtt,
                VlessRoundTrip::OneRtt => ReuseMode::OneRtt,
            },
            map_padding(padding.as_ref())?,
            preferred_record_cipher(),
        )?;
        Ok(Some(Self {
            config,
            ticket: Arc::new(Mutex::new(None)),
            clock: Arc::new(MonotonicClock::new()),
        }))
    }

    /// # Errors
    ///
    /// Returns `EncryptionRuntimeError` if validation, state transition, or transport execution fails.
    pub fn handshake<S: Read + Write>(
        &self,
        mut stream: S,
    ) -> Result<EncryptedVlessStream<S>, EncryptionRuntimeError> {
        let now = self.clock.now_seconds();
        let cached = self
            .ticket
            .lock()
            .map_err(|_| EncryptionRuntimeError::StatePoisoned)?
            .clone();
        let mut random = SystemRandom::new();
        match start_client_handshake(&self.config, cached.as_ref(), now, &mut random)? {
            ClientHandshakeStart::ZeroRtt {
                flight,
                established,
            } => {
                write_flight(&mut stream, &flight)?;
                Ok(EncryptedVlessStream::new(stream, established)?)
            }
            ClientHandshakeStart::OneRtt { flight, pending } => {
                write_flight(&mut stream, &flight)?;
                let mut response = [0_u8; CLIENT_ONE_RTT_SERVER_PREFIX_LEN];
                stream.read_exact(&mut response)?;
                let result = finish_client_one_rtt(pending, &response, self.clock.now_seconds())?;
                let (established, ticket) = result.into_parts();
                *self
                    .ticket
                    .lock()
                    .map_err(|_| EncryptionRuntimeError::StatePoisoned)? = ticket;
                Ok(EncryptedVlessStream::new(stream, established)?)
            }
        }
    }

    /// Starts the client handshake as a pure step: ticket-slot read, clock
    /// sample and flight construction, never IO. The raw async driver owns
    /// all flight writes, gap sleeps and the server-prefix read (A01).
    ///
    /// # Errors
    ///
    /// Returns `EncryptionRuntimeError` if validation, state transition, or transport execution fails.
    #[cfg(feature = "experimental-vless-raw-async")]
    pub fn start(&self) -> Result<ClientHandshakeStart, EncryptionRuntimeError> {
        let now = self.clock.now_seconds();
        let cached = self
            .ticket
            .lock()
            .map_err(|_| EncryptionRuntimeError::StatePoisoned)?
            .clone();
        let mut random = SystemRandom::new();
        Ok(start_client_handshake(
            &self.config,
            cached.as_ref(),
            now,
            &mut random,
        )?)
    }

    /// Finishes a one-RTT handshake from the fixed server prefix and caches
    /// the issued ticket. Pure crypto plus the shared ticket slot; no IO.
    ///
    /// # Errors
    ///
    /// Returns `EncryptionRuntimeError` if validation, state transition, or transport execution fails.
    #[cfg(feature = "experimental-vless-raw-async")]
    pub fn finish_one_rtt(
        &self,
        pending: ClientOneRttPending,
        response: &[u8; CLIENT_ONE_RTT_SERVER_PREFIX_LEN],
    ) -> Result<EstablishedCrypto, EncryptionRuntimeError> {
        let result = finish_client_one_rtt(pending, response, self.clock.now_seconds())?;
        let (established, ticket) = result.into_parts();
        *self
            .ticket
            .lock()
            .map_err(|_| EncryptionRuntimeError::StatePoisoned)? = ticket;
        Ok(established)
    }

    #[cfg(any(test, feature = "test-support"))]
    #[must_use]
    pub fn has_cached_ticket(&self) -> bool {
        self.ticket.lock().is_ok_and(|ticket| ticket.is_some())
    }
}

/// Cloneable server policy whose ticket/replay table is shared across connections.
#[derive(Clone)]
pub struct ServerEncryptionRuntime {
    config: ServerHandshakeConfig,
    tickets: Arc<Mutex<ServerTicketStore>>,
    clock: Arc<MonotonicClock>,
}

impl fmt::Debug for ServerEncryptionRuntime {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ServerEncryptionRuntime")
            .field("config", &"[redacted]")
            .field("tickets", &"[redacted]")
            .field("clock", &"monotonic")
            .finish()
    }
}

impl ServerEncryptionRuntime {
    /// # Errors
    ///
    /// Returns `HandshakeError` if validation, state transition, or transport execution fails.
    pub fn from_plan(
        plan: &VlessInboundDecryptionPlan,
    ) -> Result<Option<Self>, HandshakeError> {
        let VlessInboundDecryptionPlan::MlKem768X25519Plus {
            xor_mode,
            seconds_from,
            seconds_to,
            closed_ticket_range,
            ticket_limits,
            padding,
            secret_keys,
        } = plan
        else {
            return Ok(None);
        };
        let secret_keys = secret_keys
            .iter()
            .map(|key| match key {
                VlessSecretKey::X25519(key) => SecretRelayKey::X25519(Zeroizing::new(**key)),
                VlessSecretKey::MlKem768(key) => SecretRelayKey::MlKem768(Zeroizing::new(**key)),
            })
            .collect();
        let config = ServerHandshakeConfig::new(
            secret_keys,
            map_xor_mode(*xor_mode),
            *seconds_from,
            *seconds_to,
            map_padding(padding.as_ref())?,
        )?.with_closed_ticket_range(*closed_ticket_range);
        Ok(Some(Self {
            config,
            tickets: Arc::new(Mutex::new(ticket_limits.map_or_else(ServerTicketStore::new, |limits| {
                ServerTicketStore::with_limits(limits.max_sessions, limits.max_replays, limits.max_replays_per_session)
            }))),
            clock: Arc::new(MonotonicClock::new()),
        }))
    }

    /// Exact IV-plus-relay prefix length the server reads before the
    /// encrypted length (shared by the sync and async drivers).
    ///
    /// # Errors
    ///
    /// Returns `EncryptionRuntimeError` if validation, state transition, or transport execution fails.
    pub fn iv_and_relays_len(&self) -> Result<usize, EncryptionRuntimeError> {
        Ok(self.config.iv_and_relays_len()?)
    }

    /// Clock sample for the handshake drivers. Each driver takes this once
    /// where the `next` ciphertext finishes reading (the pre-batch sync
    /// position), then passes it into the ticket commit steps; a ticket-lock
    /// wait afterwards can never move the expiry judgment (review R1).
    #[must_use]
    pub fn now_seconds(&self) -> u64 {
        self.clock.now_seconds()
    }

    /// Authenticates the client prelude without IO or shared state.
    ///
    /// # Errors
    ///
    /// Returns `EncryptionRuntimeError` if validation, state transition, or transport execution fails.
    pub fn open_prelude(
        &self,
        iv_and_relays: &[u8],
        encrypted_length: &[u8],
    ) -> Result<ServerHandshakePrelude, EncryptionRuntimeError> {
        Ok(open_server_prelude(
            &self.config,
            iv_and_relays,
            encrypted_length,
        )?)
    }

    /// Commits a zero-RTT transition against the shared ticket store. The
    /// lock covers only the pure transition; no IO, padding wait, or queue
    /// wait happens under it (async contract: locks never cross an await).
    /// `now` is the caller's pre-lock sample taken where the `next`
    /// ciphertext finished reading, so the expiry judgment matches the
    /// pre-batch sync engine even when the lock wait crosses the expiry
    /// moment (review R1).
    ///
    /// # Errors
    ///
    /// Returns `EncryptionRuntimeError` if validation, state transition, or transport execution fails.
    pub fn finish_zero_rtt(
        &self,
        pending: &ServerZeroRttPending,
        encrypted_ticket: &[u8],
        now: u64,
        random: &mut dyn CryptoRandom,
    ) -> Result<EstablishedCrypto, EncryptionRuntimeError> {
        let mut tickets = self
            .tickets
            .lock()
            .map_err(|_| EncryptionRuntimeError::StatePoisoned)?;
        let result = finish_server_zero_rtt(pending, encrypted_ticket, &mut tickets, now, random);
        drop(tickets);
        Ok(result?)
    }

    /// Commits a one-RTT transition with the same lock discipline and the
    /// same caller-supplied pre-lock sample; the granted ticket's
    /// `expires_at = now + seconds` therefore starts where the client input
    /// completed, exactly like the pre-batch sync engine (review R1).
    ///
    /// # Errors
    ///
    /// Returns `EncryptionRuntimeError` if validation, state transition, or transport execution fails.
    pub fn finish_one_rtt(
        &self,
        pending: ServerOneRttPending,
        encrypted_client_pfs: &[u8],
        now: u64,
        random: &mut dyn CryptoRandom,
    ) -> Result<ServerOneRttResult, EncryptionRuntimeError> {
        let mut tickets = self
            .tickets
            .lock()
            .map_err(|_| EncryptionRuntimeError::StatePoisoned)?;
        let result = finish_server_one_rtt(
            &self.config,
            pending,
            encrypted_client_pfs,
            &mut tickets,
            now,
            random,
        );
        drop(tickets);
        Ok(result?)
    }

    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-vless-raw-async"))]
    pub fn lock_tickets_for_test(&self) -> std::sync::MutexGuard<'_, ServerTicketStore> {
        self.tickets
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// # Errors
    ///
    /// Returns `EncryptionRuntimeError` if validation, state transition, or transport execution fails.
    pub fn handshake<S: Read + Write>(
        &self,
        mut stream: S,
    ) -> Result<EncryptedVlessStream<S>, EncryptionRuntimeError> {
        let relay_len = self.iv_and_relays_len()?;
        let mut iv_and_relays = Zeroizing::new(vec![0_u8; relay_len]);
        stream.read_exact(&mut iv_and_relays)?;
        let mut encrypted_length = Zeroizing::new([0_u8; ENCRYPTED_LENGTH_LEN]);
        stream.read_exact(encrypted_length.as_mut())?;
        let prelude = self.open_prelude(&iv_and_relays, encrypted_length.as_slice())?;
        let mut next = Zeroizing::new(vec![0_u8; prelude.next_ciphertext_len()]);
        stream.read_exact(&mut next)?;
        // Pre-batch position: the expiry sample is taken where the input
        // completes, before the ticket-store lock (review R1).
        let now = self.now_seconds();
        let mut random = SystemRandom::new();

        let established = match prelude {
            ServerHandshakePrelude::ZeroRtt(pending) => {
                match self.finish_zero_rtt(&pending, &next, now, &mut random) {
                    Ok(established) => established,
                    Err(EncryptionRuntimeError::Handshake(HandshakeError::ExpiredTicket)) => {
                        let rejection = expired_ticket_rejection(&mut random)?;
                        stream.write_all(&rejection)?;
                        stream.flush()?;
                        return Err(HandshakeError::ExpiredTicket.into());
                    }
                    Err(error) => return Err(error),
                }
            }
            ServerHandshakePrelude::OneRtt(pending) => {
                let result = self.finish_one_rtt(pending, &next, now, &mut random)?;
                let mut padding_length = Zeroizing::new([0_u8; ENCRYPTED_LENGTH_LEN]);
                stream.read_exact(padding_length.as_mut())?;
                let body_len = result
                    .client_padding()
                    .open_length(padding_length.as_slice())?;
                let mut padding_body = Zeroizing::new(vec![0_u8; body_len]);
                stream.read_exact(&mut padding_body)?;
                result
                    .client_padding()
                    .authenticate_body(body_len, &padding_body)?;
                write_flight(&mut stream, result.flight())?;
                let (_, established, _) = result.into_parts();
                established
            }
        };
        Ok(EncryptedVlessStream::new(stream, established)?)
    }
}

fn write_flight(
    stream: &mut impl Write,
    flight: &HandshakeFlight,
) -> Result<(), EncryptionRuntimeError> {
    let mut offset = 0_usize;
    for (index, length) in flight.fragment_lengths().iter().copied().enumerate() {
        let end = offset
            .checked_add(length)
            .ok_or(EncryptionRuntimeError::Handshake(
                HandshakeError::InvalidMessage,
            ))?;
        let fragment = flight
            .bytes()
            .get(offset..end)
            .ok_or(EncryptionRuntimeError::Handshake(
                HandshakeError::InvalidMessage,
            ))?;
        if !fragment.is_empty() {
            stream.write_all(fragment)?;
        }
        offset = end;
        if let Some(gap) = flight.gaps_millis().get(index).copied() {
            MonotonicClock::sleep_millis(gap);
        }
    }
    if offset != flight.bytes().len() {
        return Err(HandshakeError::InvalidMessage.into());
    }
    stream.flush()?;
    Ok(())
}

fn map_padding(plan: Option<&VlessPaddingPlan>) -> Result<Option<PaddingPolicy>, HandshakeError> {
    plan.map(|plan| {
        let lengths = plan
            .lengths()
            .iter()
            .map(|range| PaddingRange::new(range.probability_percent(), range.from(), range.to()))
            .collect::<Result<Vec<_>, _>>()?;
        let gaps = plan
            .gaps_millis()
            .iter()
            .map(|range| PaddingRange::new(range.probability_percent(), range.from(), range.to()))
            .collect::<Result<Vec<_>, _>>()?;
        PaddingPolicy::new(lengths, gaps).map(|padding| padding.with_closed_sampling(plan.closed()))
    })
    .transpose()
    .map_err(HandshakeError::from)
}

const fn map_xor_mode(mode: VlessXorMode) -> XorMode {
    match mode {
        VlessXorMode::Native => XorMode::Native,
        VlessXorMode::XorPublic => XorMode::XorPublic,
        VlessXorMode::Random => XorMode::Random,
    }
}

fn preferred_record_cipher() -> RecordCipher {
    if rustls::crypto::has_aes_gcm_hardware() {
        RecordCipher::Aes256Gcm
    } else {
        RecordCipher::ChaCha20Poly1305
    }
}

#[cfg(test)]
mod preferred_cipher_tests {
    use super::*;

    #[test]
    fn preferred_record_cipher_switches_dynamically_on_aes_hardware_capability() {
        let with_aes = rustls::crypto::with_aes_hardware_override(Some(true), preferred_record_cipher);
        let without_aes =
            rustls::crypto::with_aes_hardware_override(Some(false), preferred_record_cipher);
        assert_eq!(with_aes, RecordCipher::Aes256Gcm);
        assert_eq!(without_aes, RecordCipher::ChaCha20Poly1305);
    }
}
