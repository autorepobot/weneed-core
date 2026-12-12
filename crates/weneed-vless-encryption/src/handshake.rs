// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::{BTreeMap, HashSet};
use std::error::Error;
use std::fmt;

use zeroize::Zeroizing;

use crate::{
    CryptoError, CryptoRandom, MLKEM768_CIPHERTEXT_LEN, MLKEM768_PUBLIC_KEY_LEN, MLKEM768_SEED_LEN,
    PaddingPolicy, PublicRelayKey, RecordCipher, SHARED_KEY_LEN, SecretRelayKey, X25519_KEY_LEN,
    build_client_relays, derive_key_bytes, mlkem768_decapsulate, mlkem768_encapsulate,
    mlkem768_public_key_from_seed, open_client_relays, open_record, sample_padding, seal_record,
    x25519_public_key, x25519_shared_key,
};

const HANDSHAKE_LENGTH_CIPHERTEXT_LEN: usize = 18;
const CLIENT_PFS_PUBLIC_LEN: usize = MLKEM768_PUBLIC_KEY_LEN + X25519_KEY_LEN;
const CLIENT_PFS_CIPHERTEXT_LEN: usize = CLIENT_PFS_PUBLIC_LEN + 16;
const CLIENT_PFS_EXCHANGE_LEN: usize = HANDSHAKE_LENGTH_CIPHERTEXT_LEN + CLIENT_PFS_CIPHERTEXT_LEN;
const SERVER_PFS_PUBLIC_LEN: usize = MLKEM768_CIPHERTEXT_LEN + X25519_KEY_LEN;
const SERVER_PFS_CIPHERTEXT_LEN: usize = SERVER_PFS_PUBLIC_LEN + 16;
const TICKET_LEN: usize = 16;
const ENCRYPTED_TICKET_LEN: usize = TICKET_LEN + 16;
const MIN_PADDING_LEN: usize = 35;
const MIN_ENCRYPTED_PADDING_LEN: usize = MIN_PADDING_LEN - HANDSHAKE_LENGTH_CIPHERTEXT_LEN;
const MAX_ENCRYPTED_PADDING_LEN: usize = 65_535;
const MAX_SEQUENCE: u128 = (1_u128 << 96) - 1;
const EXPLICIT_MAX_NONCE: [u8; 12] = [u8::MAX; 12];
const MAX_SERVER_TICKETS: usize = 1_024;
const MAX_REPLAYS_PER_TICKET: usize = 4_096;

/// Fixed server bytes a one-RTT client reads before deferred server padding.
pub const CLIENT_ONE_RTT_SERVER_PREFIX_LEN: usize =
    SERVER_PFS_CIPHERTEXT_LEN + ENCRYPTED_TICKET_LEN + HANDSHAKE_LENGTH_CIPHERTEXT_LEN;

/// Public-key and record-header masking mode.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum XorMode {
    /// No masking.
    Native,
    /// Mask only long-term public relay bytes.
    XorPublic,
    /// Mask long-term public relay bytes and every encrypted record header.
    Random,
}

impl XorMode {
    const fn masks_public(self) -> bool {
        !matches!(self, Self::Native)
    }

    const fn masks_record_headers(self) -> bool {
        matches!(self, Self::Random)
    }
}

/// Client handshake reuse policy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReuseMode {
    /// Reuse a live ticket for a zero-RTT connection; otherwise establish one first.
    ZeroRtt,
    /// Always perform a one-RTT handshake and do not retain a ticket.
    OneRtt,
}

/// Immutable client handshake policy.
#[derive(Clone, Debug)]
pub struct ClientHandshakeConfig {
    public_keys: Vec<PublicRelayKey>,
    xor_mode: XorMode,
    reuse_mode: ReuseMode,
    padding: Option<PaddingPolicy>,
    cipher: RecordCipher,
}

impl ClientHandshakeConfig {
    /// Creates a client policy. Key count and encodings are revalidated at handshake time.
    ///
    /// # Errors
    ///
    /// Returns [`HandshakeError::InvalidMessage`] when the relay-key count is
    /// empty or exceeds the protocol bound.
    pub fn new(
        public_keys: Vec<PublicRelayKey>,
        xor_mode: XorMode,
        reuse_mode: ReuseMode,
        padding: Option<PaddingPolicy>,
        cipher: RecordCipher,
    ) -> Result<Self, HandshakeError> {
        if public_keys.is_empty() || public_keys.len() > crate::MAX_RELAY_KEYS {
            return Err(HandshakeError::InvalidMessage);
        }
        Ok(Self {
            public_keys,
            xor_mode,
            reuse_mode,
            padding,
            cipher,
        })
    }
}

/// Cached zero-RTT material. Debug output is fully redacted.
#[derive(Clone)]
pub struct ClientTicket {
    expires_at: u64,
    pfs_key: Zeroizing<[u8; 64]>,
    ticket: Zeroizing<[u8; TICKET_LEN]>,
}

impl ClientTicket {
    /// Returns whether the injected monotonic time is strictly before expiry.
    #[must_use]
    pub const fn is_live(&self, now: u64) -> bool {
        now < self.expires_at
    }
}

impl fmt::Debug for ClientTicket {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ClientTicket")
            .field("expires_at", &self.expires_at)
            .field("pfs_key", &"[redacted]")
            .field("ticket", &"[redacted]")
            .finish()
    }
}

/// One already sampled handshake flight and its fragmentation schedule.
pub struct HandshakeFlight {
    bytes: Vec<u8>,
    fragment_lengths: Vec<usize>,
    gaps_millis: Vec<u64>,
}

impl HandshakeFlight {
    /// Exact bytes to write in order.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Exact write fragment lengths whose sum equals `bytes().len()`.
    #[must_use]
    pub fn fragment_lengths(&self) -> &[usize] {
        &self.fragment_lengths
    }

    /// Optional gap after the corresponding fragment.
    #[must_use]
    pub fn gaps_millis(&self) -> &[u64] {
        &self.gaps_millis
    }

    /// Actual heap capacity, in bytes, of the wire data and its sampled schedule.
    #[must_use]
    pub fn heap_capacity(&self) -> usize {
        self.bytes.capacity()
            + self.fragment_lengths.capacity() * std::mem::size_of::<usize>()
            + self.gaps_millis.capacity() * std::mem::size_of::<u64>()
    }
}

impl fmt::Debug for HandshakeFlight {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("HandshakeFlight")
            .field("bytes", &"[redacted]")
            .field("byte_len", &self.bytes.len())
            .field("fragment_lengths", &self.fragment_lengths)
            .field("gaps_millis", &self.gaps_millis)
            .finish()
    }
}

/// Inbound record initialization selected by the handshake.
pub enum InboundBootstrap {
    /// Context is known. A one-RTT client may still need to consume authenticated padding.
    Ready {
        context: Vec<u8>,
        sequence: u128,
        mask_iv: Option<[u8; 16]>,
        pending_padding_len: Option<usize>,
    },
    /// A zero-RTT client must first read the server's 16-byte random context.
    ServerRandom,
}

impl fmt::Debug for InboundBootstrap {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ready {
                sequence,
                pending_padding_len,
                ..
            } => formatter
                .debug_struct("Ready")
                .field("context", &"[redacted]")
                .field("sequence", sequence)
                .field("mask_iv", &"[redacted]")
                .field("pending_padding_len", pending_padding_len)
                .finish(),
            Self::ServerRandom => formatter.write_str("ServerRandom"),
        }
    }
}

/// Record-layer material produced by an authenticated handshake.
pub struct EstablishedCrypto {
    cipher: RecordCipher,
    united_key: Zeroizing<Vec<u8>>,
    outbound_context: Vec<u8>,
    outbound_sequence: u128,
    outbound_mask_iv: Option<[u8; 16]>,
    outbound_prefix: Vec<u8>,
    inbound: InboundBootstrap,
}

impl EstablishedCrypto {
    fn heap_capacity(&self) -> usize {
        let inbound = match &self.inbound {
            InboundBootstrap::Ready { context, .. } => context.capacity(),
            InboundBootstrap::ServerRandom => 0,
        };
        self.united_key.capacity()
            + self.outbound_context.capacity()
            + self.outbound_prefix.capacity()
            + inbound
    }

    #[must_use]
    pub const fn cipher(&self) -> RecordCipher {
        self.cipher
    }

    #[must_use]
    pub fn united_key(&self) -> &[u8] {
        &self.united_key
    }

    #[must_use]
    pub fn outbound_context(&self) -> &[u8] {
        &self.outbound_context
    }

    #[must_use]
    pub const fn outbound_sequence(&self) -> u128 {
        self.outbound_sequence
    }

    #[must_use]
    pub const fn outbound_mask_iv(&self) -> Option<&[u8; 16]> {
        self.outbound_mask_iv.as_ref()
    }

    #[must_use]
    pub fn outbound_prefix(&self) -> &[u8] {
        &self.outbound_prefix
    }

    #[must_use]
    pub const fn inbound(&self) -> &InboundBootstrap {
        &self.inbound
    }

    /// Authenticates the deferred one-RTT padding before the first application record.
    ///
    /// # Errors
    ///
    /// Returns an error when no padding is pending, the length differs from
    /// the authenticated length, or AEAD authentication fails.
    pub fn authenticate_pending_padding(&self, ciphertext: &[u8]) -> Result<(), HandshakeError> {
        let InboundBootstrap::Ready {
            context,
            sequence,
            pending_padding_len: Some(expected_len),
            ..
        } = &self.inbound
        else {
            return Err(HandshakeError::InvalidMessage);
        };
        if ciphertext.len() != *expected_len {
            return Err(HandshakeError::InvalidMessage);
        }
        open_message(
            self.cipher,
            context,
            &self.united_key,
            sequence + 1,
            ciphertext,
        )?;
        Ok(())
    }
}

impl fmt::Debug for EstablishedCrypto {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("EstablishedCrypto")
            .field("cipher", &self.cipher)
            .field("united_key", &"[redacted]")
            .field("outbound_context", &"[redacted]")
            .field("outbound_sequence", &self.outbound_sequence)
            .field("outbound_mask_iv", &"[redacted]")
            .field("outbound_prefix", &"[redacted]")
            .field("inbound", &self.inbound)
            .finish()
    }
}

/// Expected handshake rejection.
#[derive(Debug)]
pub enum HandshakeError {
    /// One cryptographic operation failed.
    Crypto(CryptoError),
    /// A length, state transition, or transcript shape is invalid.
    InvalidMessage,
    /// A ticket is absent or expired.
    ExpiredTicket,
    /// A ticket/NFS pair was used more than once.
    ReplayDetected,
    /// A bounded ticket, replay, or handshake resource is full.
    ResourceLimit,
    /// An injected monotonic deadline overflowed.
    TimeOverflow,
}

impl fmt::Display for HandshakeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Crypto(error) => write!(formatter, "VLESS encryption handshake failed: {error}"),
            Self::InvalidMessage => formatter.write_str("invalid VLESS encryption handshake"),
            Self::ExpiredTicket => formatter.write_str("VLESS encryption ticket expired"),
            Self::ReplayDetected => formatter.write_str("VLESS encryption replay detected"),
            Self::ResourceLimit => formatter.write_str("VLESS encryption resource limit reached"),
            Self::TimeOverflow => {
                formatter.write_str("VLESS encryption monotonic deadline overflow")
            }
        }
    }
}

impl Error for HandshakeError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Crypto(error) => Some(error),
            Self::InvalidMessage
            | Self::ExpiredTicket
            | Self::ReplayDetected
            | Self::ResourceLimit
            | Self::TimeOverflow => None,
        }
    }
}

impl From<CryptoError> for HandshakeError {
    fn from(error: CryptoError) -> Self {
        Self::Crypto(error)
    }
}

/// First client transition.
pub enum ClientHandshakeStart {
    /// Ticket reuse is immediately ready for encrypted VLESS request records.
    ZeroRtt {
        flight: HandshakeFlight,
        established: EstablishedCrypto,
    },
    /// A one-RTT flight must receive and authenticate the fixed server prefix.
    OneRtt {
        flight: HandshakeFlight,
        pending: ClientOneRttPending,
    },
}

/// Secret client state retained only until the one-RTT server prefix arrives.
pub struct ClientOneRttPending {
    cipher: RecordCipher,
    xor_mode: XorMode,
    reuse_mode: ReuseMode,
    iv: [u8; 16],
    nfs_key: Zeroizing<[u8; SHARED_KEY_LEN]>,
    mlkem_seed: Zeroizing<[u8; MLKEM768_SEED_LEN]>,
    x25519_private: Zeroizing<[u8; X25519_KEY_LEN]>,
    client_pfs_public: Vec<u8>,
}

impl fmt::Debug for ClientOneRttPending {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ClientOneRttPending")
            .field("cipher", &self.cipher)
            .field("xor_mode", &self.xor_mode)
            .field("reuse_mode", &self.reuse_mode)
            .field("iv", &"[redacted]")
            .field("nfs_key", &"[redacted]")
            .field("mlkem_seed", &"[redacted]")
            .field("x25519_private", &"[redacted]")
            .field("client_pfs_public", &"[redacted]")
            .finish()
    }
}

/// Completed one-RTT client transition.
pub struct ClientOneRttResult {
    established: EstablishedCrypto,
    ticket: Option<ClientTicket>,
}

impl ClientOneRttResult {
    #[must_use]
    pub const fn established(&self) -> &EstablishedCrypto {
        &self.established
    }

    #[must_use]
    pub const fn ticket(&self) -> Option<&ClientTicket> {
        self.ticket.as_ref()
    }

    #[must_use]
    pub fn into_parts(self) -> (EstablishedCrypto, Option<ClientTicket>) {
        (self.established, self.ticket)
    }
}

/// Starts a client handshake with injected entropy and monotonic time.
///
/// # Errors
///
/// Returns an error for invalid configuration or transcript lengths, failed
/// randomness, key exchange, masking, padding sampling, or AEAD operations.
pub fn start_client_handshake(
    config: &ClientHandshakeConfig,
    cached_ticket: Option<&ClientTicket>,
    now: u64,
    random: &mut dyn CryptoRandom,
) -> Result<ClientHandshakeStart, HandshakeError> {
    let padding = sample_padding(config.padding.as_ref(), random)?;
    let relay = build_client_relays(&config.public_keys, config.xor_mode.masks_public(), random)?;
    let nfs_key = Zeroizing::new(*relay.final_shared_key());

    if let Some(start) = try_start_client_zero_rtt(
        config,
        cached_ticket,
        now,
        relay.iv(),
        relay.encoded_relays(),
        &nfs_key,
    )? {
        return Ok(start);
    }

    let mut mlkem_seed = Zeroizing::new([0_u8; MLKEM768_SEED_LEN]);
    random
        .fill(mlkem_seed.as_mut())
        .map_err(CryptoError::from)?;
    let mlkem_public = mlkem768_public_key_from_seed(&mlkem_seed)?;
    let mut x25519_private = Zeroizing::new([0_u8; X25519_KEY_LEN]);
    random
        .fill(x25519_private.as_mut())
        .map_err(CryptoError::from)?;
    let x25519_public = x25519_public_key(&x25519_private)?;
    let mut client_pfs_public = Vec::with_capacity(CLIENT_PFS_PUBLIC_LEN);
    client_pfs_public.extend_from_slice(mlkem_public.as_slice());
    client_pfs_public.extend_from_slice(&x25519_public);

    let encrypted_length = seal_message(
        config.cipher,
        relay.iv(),
        nfs_key.as_slice(),
        1,
        &encode_length(CLIENT_PFS_CIPHERTEXT_LEN)?,
    )?;
    let encrypted_pfs = seal_message(
        config.cipher,
        relay.iv(),
        nfs_key.as_slice(),
        2,
        &client_pfs_public,
    )?;
    let padding_bytes = seal_padding(
        config.cipher,
        relay.iv(),
        nfs_key.as_slice(),
        3,
        padding.total_length(),
    )?;
    let prefix_len = 16 + relay.encoded_relays().len() + CLIENT_PFS_EXCHANGE_LEN;
    let mut hello = Vec::with_capacity(prefix_len + padding_bytes.len());
    hello.extend_from_slice(relay.iv());
    hello.extend_from_slice(relay.encoded_relays());
    hello.extend_from_slice(&encrypted_length);
    hello.extend_from_slice(&encrypted_pfs);
    hello.extend_from_slice(&padding_bytes);
    let flight = fragmented_flight(hello, prefix_len, &padding)?;

    Ok(ClientHandshakeStart::OneRtt {
        flight,
        pending: ClientOneRttPending {
            cipher: config.cipher,
            xor_mode: config.xor_mode,
            reuse_mode: config.reuse_mode,
            iv: *relay.iv(),
            nfs_key,
            mlkem_seed,
            x25519_private,
            client_pfs_public,
        },
    })
}

fn try_start_client_zero_rtt(
    config: &ClientHandshakeConfig,
    cached_ticket: Option<&ClientTicket>,
    now: u64,
    iv: &[u8; 16],
    encoded_relays: &[u8],
    nfs_key: &[u8; SHARED_KEY_LEN],
) -> Result<Option<ClientHandshakeStart>, HandshakeError> {
    if config.reuse_mode != ReuseMode::ZeroRtt {
        return Ok(None);
    }
    let Some(ticket) = cached_ticket.filter(|ticket| ticket.is_live(now)) else {
        return Ok(None);
    };
    let united_key = unite_keys(&ticket.pfs_key, nfs_key);
    let encrypted_length = seal_message(
        config.cipher,
        iv,
        nfs_key,
        1,
        &encode_length(ENCRYPTED_TICKET_LEN)?,
    )?;
    let encrypted_ticket = seal_message(config.cipher, iv, nfs_key, 2, ticket.ticket.as_slice())?;
    let mut hello = Vec::with_capacity(
        16 + encoded_relays.len() + encrypted_length.len() + encrypted_ticket.len(),
    );
    hello.extend_from_slice(iv);
    hello.extend_from_slice(encoded_relays);
    hello.extend_from_slice(&encrypted_length);
    hello.extend_from_slice(&encrypted_ticket);
    Ok(Some(ClientHandshakeStart::ZeroRtt {
        flight: single_flight(hello),
        established: EstablishedCrypto {
            cipher: config.cipher,
            united_key,
            outbound_context: encrypted_ticket,
            outbound_sequence: 0,
            outbound_mask_iv: config.xor_mode.masks_record_headers().then_some(*iv),
            outbound_prefix: Vec::new(),
            inbound: InboundBootstrap::ServerRandom,
        },
    }))
}

/// Authenticates the one-RTT server prefix and creates record-layer state.
///
/// # Errors
///
/// Returns an error for a malformed server prefix, failed PFS exchange,
/// invalid ticket or padding metadata, authentication failure, or time overflow.
pub fn finish_client_one_rtt(
    pending: ClientOneRttPending,
    server_prefix: &[u8],
    now: u64,
) -> Result<ClientOneRttResult, HandshakeError> {
    if server_prefix.len() != CLIENT_ONE_RTT_SERVER_PREFIX_LEN {
        return Err(HandshakeError::InvalidMessage);
    }
    let (encrypted_pfs, rest) = server_prefix
        .split_at_checked(SERVER_PFS_CIPHERTEXT_LEN)
        .ok_or(HandshakeError::InvalidMessage)?;
    let (encrypted_ticket, encrypted_padding_length) = rest
        .split_at_checked(ENCRYPTED_TICKET_LEN)
        .ok_or(HandshakeError::InvalidMessage)?;
    let server_pfs_public = open_message_explicit(
        pending.cipher,
        &pending.iv,
        pending.nfs_key.as_slice(),
        &EXPLICIT_MAX_NONCE,
        encrypted_pfs,
    )?;
    if server_pfs_public.len() != SERVER_PFS_PUBLIC_LEN {
        return Err(HandshakeError::InvalidMessage);
    }
    let (ciphertext_bytes, peer_x25519_bytes) = server_pfs_public
        .split_at_checked(MLKEM768_CIPHERTEXT_LEN)
        .ok_or(HandshakeError::InvalidMessage)?;
    let ciphertext: &[u8; MLKEM768_CIPHERTEXT_LEN] = ciphertext_bytes
        .try_into()
        .map_err(|_| HandshakeError::InvalidMessage)?;
    let mlkem_key = mlkem768_decapsulate(&pending.mlkem_seed, ciphertext)?;
    let peer_x25519: &[u8; X25519_KEY_LEN] = peer_x25519_bytes
        .try_into()
        .map_err(|_| HandshakeError::InvalidMessage)?;
    let x25519_key = x25519_shared_key(&pending.x25519_private, peer_x25519)?;
    let pfs_key = concatenate_pfs(&mlkem_key, &x25519_key);
    let united_key = unite_keys(&pfs_key, &pending.nfs_key);

    let ticket_plaintext = open_message(
        pending.cipher,
        &server_pfs_public,
        &united_key,
        1,
        encrypted_ticket,
    )?;
    let ticket: [u8; TICKET_LEN] = ticket_plaintext
        .as_slice()
        .try_into()
        .map_err(|_| HandshakeError::InvalidMessage)?;
    let padding_length = open_message(
        pending.cipher,
        &server_pfs_public,
        &united_key,
        2,
        encrypted_padding_length,
    )?;
    let pending_padding_len = decode_length(&padding_length)?;
    if !(MIN_ENCRYPTED_PADDING_LEN..=MAX_ENCRYPTED_PADDING_LEN).contains(&pending_padding_len) {
        return Err(HandshakeError::InvalidMessage);
    }

    let seconds = usize::from(u16::from_be_bytes([ticket[0], ticket[1]]));
    let new_ticket = if pending.reuse_mode == ReuseMode::ZeroRtt && seconds > 0 {
        let lifetime = u64::try_from(seconds).map_err(|_| HandshakeError::TimeOverflow)?;
        Some(ClientTicket {
            expires_at: now
                .checked_add(lifetime)
                .ok_or(HandshakeError::TimeOverflow)?,
            pfs_key,
            ticket: Zeroizing::new(ticket),
        })
    } else {
        None
    };
    let masked = pending.xor_mode.masks_record_headers();
    Ok(ClientOneRttResult {
        established: EstablishedCrypto {
            cipher: pending.cipher,
            united_key,
            outbound_context: pending.client_pfs_public,
            outbound_sequence: 0,
            outbound_mask_iv: masked.then_some(pending.iv),
            outbound_prefix: Vec::new(),
            inbound: InboundBootstrap::Ready {
                context: server_pfs_public,
                sequence: 2,
                mask_iv: masked.then_some(ticket),
                pending_padding_len: Some(pending_padding_len),
            },
        },
        ticket: new_ticket,
    })
}

/// Immutable server handshake policy.
#[derive(Clone, Debug)]
pub struct ServerHandshakeConfig {
    secret_keys: Vec<SecretRelayKey>,
    xor_mode: XorMode,
    seconds_from: u16,
    seconds_to: Option<u16>,
    closed_ticket_range: bool,
    padding: Option<PaddingPolicy>,
}

impl ServerHandshakeConfig {
    /// Creates a bounded server policy using seconds measured by an injected monotonic clock.
    ///
    /// # Errors
    ///
    /// Returns [`HandshakeError::InvalidMessage`] for an invalid relay-key
    /// count, reversed expiry range, or expiry outside the encoded range.
    pub fn new(
        secret_keys: Vec<SecretRelayKey>,
        xor_mode: XorMode,
        seconds_from: u64,
        seconds_to: Option<u64>,
        padding: Option<PaddingPolicy>,
    ) -> Result<Self, HandshakeError> {
        if secret_keys.is_empty()
            || secret_keys.len() > crate::MAX_RELAY_KEYS
            || seconds_to.is_some_and(|to| seconds_from > to)
        {
            return Err(HandshakeError::InvalidMessage);
        }
        let seconds_from =
            u16::try_from(seconds_from).map_err(|_| HandshakeError::InvalidMessage)?;
        let seconds_to = seconds_to
            .map(|seconds| u16::try_from(seconds).map_err(|_| HandshakeError::InvalidMessage))
            .transpose()?;
        Ok(Self {
            secret_keys,
            xor_mode,
            seconds_from,
            seconds_to,
            closed_ticket_range: false,
            padding,
        })
    }

    /// Uses the inclusive native ticket lifetime interval.
    #[must_use]
    pub const fn with_closed_ticket_range(mut self, enabled: bool) -> Self {
        self.closed_ticket_range = enabled;
        self
    }

    /// Exact IV-plus-relay prefix length the server reads before the encrypted length.
    ///
    /// # Errors
    ///
    /// Returns [`HandshakeError::InvalidMessage`] if the bounded prefix length overflows.
    pub fn iv_and_relays_len(&self) -> Result<usize, HandshakeError> {
        self.secret_keys
            .iter()
            .try_fold(16_usize, |sum, key| {
                sum.checked_add(key.relay_len())
                    .ok_or(HandshakeError::InvalidMessage)
            })?
            .checked_add((self.secret_keys.len() - 1) * 32)
            .ok_or(HandshakeError::InvalidMessage)
    }
}

/// Bounded server-side zero-RTT sessions and replay fingerprints.
pub struct ServerTicketStore {
    sessions: BTreeMap<[u8; TICKET_LEN], ServerTicketSession>,
    max_sessions: usize,
    max_replays: Option<usize>,
    max_replays_per_session: usize,
    replay_count: usize,
}

struct ServerTicketSession {
    expires_at: u64,
    pfs_key: Zeroizing<[u8; 64]>,
    replay_fingerprints: HashSet<[u8; 32]>,
}

impl ServerTicketStore {
    /// Creates an empty bounded ticket store.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            sessions: BTreeMap::new(),
            max_sessions: MAX_SERVER_TICKETS,
            max_replays: None,
            max_replays_per_session: MAX_REPLAYS_PER_TICKET,
            replay_count: 0,
        }
    }

    /// Creates an empty store with native capacity limits.
    #[must_use]
    pub const fn with_limits(
        max_sessions: std::num::NonZeroUsize,
        max_replays: std::num::NonZeroUsize,
        max_replays_per_session: std::num::NonZeroUsize,
    ) -> Self {
        Self {
            sessions: BTreeMap::new(),
            max_sessions: max_sessions.get(),
            max_replays: Some(max_replays.get()),
            max_replays_per_session: max_replays_per_session.get(),
            replay_count: 0,
        }
    }

    /// Current number of live or not-yet-pruned sessions.
    #[must_use]
    pub fn len(&self) -> usize {
        self.sessions.len()
    }

    /// Returns whether the store contains no sessions.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.sessions.is_empty()
    }

    /// Removes sessions whose monotonic deadline has passed.
    pub fn prune_expired(&mut self, now: u64) {
        self.sessions.retain(|_, session| {
            if now < session.expires_at {
                true
            } else {
                self.replay_count -= session.replay_fingerprints.len();
                false
            }
        });
    }

    fn insert(
        &mut self,
        ticket: [u8; TICKET_LEN],
        pfs_key: Zeroizing<[u8; 64]>,
        expires_at: u64,
        now: u64,
    ) -> Result<(), HandshakeError> {
        self.prune_expired(now);
        if self.sessions.len() >= self.max_sessions || self.sessions.contains_key(&ticket) {
            return Err(HandshakeError::ResourceLimit);
        }
        self.sessions.insert(
            ticket,
            ServerTicketSession {
                expires_at,
                pfs_key,
                replay_fingerprints: HashSet::new(),
            },
        );
        Ok(())
    }

    fn consume(
        &mut self,
        ticket: &[u8; TICKET_LEN],
        nfs_key: &[u8; SHARED_KEY_LEN],
        now: u64,
    ) -> Result<Zeroizing<[u8; 64]>, HandshakeError> {
        let Some(session) = self.sessions.get_mut(ticket) else {
            return Err(HandshakeError::ExpiredTicket);
        };
        if now >= session.expires_at {
            if let Some(expired) = self.sessions.remove(ticket) {
                self.replay_count = self
                    .replay_count
                    .saturating_sub(expired.replay_fingerprints.len());
            }
            return Err(HandshakeError::ExpiredTicket);
        }
        if session.replay_fingerprints.len() >= self.max_replays_per_session
            || self.max_replays.is_some_and(|limit| self.replay_count >= limit)
        {
            return Err(HandshakeError::ResourceLimit);
        }
        let fingerprint = *blake3::hash(nfs_key).as_bytes();
        if !session.replay_fingerprints.insert(fingerprint) {
            return Err(HandshakeError::ReplayDetected);
        }
        self.replay_count += 1;
        Ok(session.pfs_key.clone())
    }
}

impl Default for ServerTicketStore {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for ServerTicketStore {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ServerTicketStore")
            .field("session_count", &self.sessions.len())
            .field("sessions", &"[redacted]")
            .finish_non_exhaustive()
    }
}

/// Server transition after authenticating the IV, relay chain, and first encrypted length.
pub enum ServerHandshakePrelude {
    ZeroRtt(ServerZeroRttPending),
    OneRtt(ServerOneRttPending),
}

impl ServerHandshakePrelude {
    /// Exact next ciphertext length required by the selected branch.
    #[must_use]
    pub const fn next_ciphertext_len(&self) -> usize {
        match self {
            Self::ZeroRtt(_) => ENCRYPTED_TICKET_LEN,
            Self::OneRtt(pending) => pending.encrypted_pfs_len,
        }
    }
}

/// Secret zero-RTT server state retained until the encrypted ticket arrives.
pub struct ServerZeroRttPending {
    cipher: RecordCipher,
    xor_mode: XorMode,
    iv: [u8; 16],
    nfs_key: Zeroizing<[u8; SHARED_KEY_LEN]>,
}

/// Secret one-RTT server state retained until the encrypted PFS public keys arrive.
pub struct ServerOneRttPending {
    cipher: RecordCipher,
    xor_mode: XorMode,
    iv: [u8; 16],
    nfs_key: Zeroizing<[u8; SHARED_KEY_LEN]>,
    encrypted_pfs_len: usize,
}

macro_rules! redacted_pending_debug {
    ($type:ty, $name:literal) => {
        impl fmt::Debug for $type {
            fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter
                    .debug_struct($name)
                    .field("cipher", &self.cipher)
                    .field("xor_mode", &self.xor_mode)
                    .field("iv", &"[redacted]")
                    .field("nfs_key", &"[redacted]")
                    .finish_non_exhaustive()
            }
        }
    };
}

redacted_pending_debug!(ServerZeroRttPending, "ServerZeroRttPending");
redacted_pending_debug!(ServerOneRttPending, "ServerOneRttPending");

/// Authenticates a server prelude and detects the client's AEAD without downgrade.
///
/// # Errors
///
/// Returns an error for an invalid prefix or length, unauthenticated relay
/// chain, unsupported AEAD transcript, or malformed branch length.
pub fn open_server_prelude(
    config: &ServerHandshakeConfig,
    iv_and_relays: &[u8],
    encrypted_length: &[u8],
) -> Result<ServerHandshakePrelude, HandshakeError> {
    if iv_and_relays.len() != config.iv_and_relays_len()?
        || encrypted_length.len() != HANDSHAKE_LENGTH_CIPHERTEXT_LEN
    {
        return Err(HandshakeError::InvalidMessage);
    }
    let (iv_bytes, relays) = iv_and_relays
        .split_at_checked(16)
        .ok_or(HandshakeError::InvalidMessage)?;
    let iv: [u8; 16] = iv_bytes
        .try_into()
        .map_err(|_| HandshakeError::InvalidMessage)?;
    let nfs_key = open_client_relays(
        &config.secret_keys,
        config.xor_mode.masks_public(),
        &iv,
        relays,
    )?;
    let (cipher, plaintext) = match open_message(
        RecordCipher::Aes256Gcm,
        &iv,
        nfs_key.as_slice(),
        1,
        encrypted_length,
    ) {
        Ok(plaintext) => (RecordCipher::Aes256Gcm, plaintext),
        Err(_) => (
            RecordCipher::ChaCha20Poly1305,
            open_message(
                RecordCipher::ChaCha20Poly1305,
                &iv,
                nfs_key.as_slice(),
                1,
                encrypted_length,
            )?,
        ),
    };
    let length = decode_length(&plaintext)?;
    if length == ENCRYPTED_TICKET_LEN {
        return Ok(ServerHandshakePrelude::ZeroRtt(ServerZeroRttPending {
            cipher,
            xor_mode: config.xor_mode,
            iv,
            nfs_key,
        }));
    }
    if !(CLIENT_PFS_CIPHERTEXT_LEN..=MAX_ENCRYPTED_PADDING_LEN).contains(&length) {
        return Err(HandshakeError::InvalidMessage);
    }
    Ok(ServerHandshakePrelude::OneRtt(ServerOneRttPending {
        cipher,
        xor_mode: config.xor_mode,
        iv,
        nfs_key,
        encrypted_pfs_len: length,
    }))
}

/// Completes a server zero-RTT transition and atomically records replay state.
///
/// # Errors
///
/// Returns an error for an invalid or unauthenticated ticket, expiry, replay,
/// resource exhaustion, random-source failure, or malformed transcript.
pub fn finish_server_zero_rtt(
    pending: &ServerZeroRttPending,
    encrypted_ticket: &[u8],
    tickets: &mut ServerTicketStore,
    now: u64,
    random: &mut dyn CryptoRandom,
) -> Result<EstablishedCrypto, HandshakeError> {
    if encrypted_ticket.len() != ENCRYPTED_TICKET_LEN {
        return Err(HandshakeError::InvalidMessage);
    }
    let ticket_plaintext = open_message(
        pending.cipher,
        &pending.iv,
        pending.nfs_key.as_slice(),
        2,
        encrypted_ticket,
    )?;
    let ticket: [u8; TICKET_LEN] = ticket_plaintext
        .try_into()
        .map_err(|_| HandshakeError::InvalidMessage)?;
    let pfs_key = tickets.consume(&ticket, &pending.nfs_key, now)?;
    let united_key = unite_keys(&pfs_key, &pending.nfs_key);
    let mut server_random = [0_u8; 16];
    random.fill(&mut server_random).map_err(CryptoError::from)?;
    let masked = pending.xor_mode.masks_record_headers();
    Ok(EstablishedCrypto {
        cipher: pending.cipher,
        united_key,
        outbound_context: server_random.to_vec(),
        outbound_sequence: 0,
        outbound_mask_iv: masked.then_some(server_random),
        outbound_prefix: server_random.to_vec(),
        inbound: InboundBootstrap::Ready {
            context: encrypted_ticket.to_vec(),
            sequence: 0,
            mask_iv: masked.then_some(pending.iv),
            pending_padding_len: None,
        },
    })
}

/// Server-side proof that the already-sent client padding is authenticated.
pub struct ClientPaddingExpectation {
    cipher: RecordCipher,
    iv: [u8; 16],
    nfs_key: Zeroizing<[u8; SHARED_KEY_LEN]>,
}

impl ClientPaddingExpectation {
    /// Authenticates and decodes the client's encrypted padding-body length.
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid ciphertext length, authentication
    /// failure, or decoded padding length outside protocol bounds.
    pub fn open_length(&self, encrypted_length: &[u8]) -> Result<usize, HandshakeError> {
        if encrypted_length.len() != HANDSHAKE_LENGTH_CIPHERTEXT_LEN {
            return Err(HandshakeError::InvalidMessage);
        }
        let plaintext = open_message(
            self.cipher,
            &self.iv,
            self.nfs_key.as_slice(),
            3,
            encrypted_length,
        )?;
        let length = decode_length(&plaintext)?;
        if !(MIN_ENCRYPTED_PADDING_LEN..=MAX_ENCRYPTED_PADDING_LEN).contains(&length) {
            return Err(HandshakeError::InvalidMessage);
        }
        Ok(length)
    }

    /// Authenticates the exact client padding body selected by `open_length`.
    ///
    /// # Errors
    ///
    /// Returns an error when the body length differs or authentication fails.
    pub fn authenticate_body(
        &self,
        expected_len: usize,
        encrypted_body: &[u8],
    ) -> Result<(), HandshakeError> {
        if encrypted_body.len() != expected_len {
            return Err(HandshakeError::InvalidMessage);
        }
        open_message(
            self.cipher,
            &self.iv,
            self.nfs_key.as_slice(),
            4,
            encrypted_body,
        )?;
        Ok(())
    }
}

impl fmt::Debug for ClientPaddingExpectation {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ClientPaddingExpectation")
            .field("cipher", &self.cipher)
            .field("iv", &"[redacted]")
            .field("nfs_key", &"[redacted]")
            .finish()
    }
}

/// Completed server one-RTT transition.
pub struct ServerOneRttResult {
    flight: HandshakeFlight,
    established: EstablishedCrypto,
    client_padding: ClientPaddingExpectation,
}

impl ServerOneRttResult {
    /// Actual heap capacity held until the response is sent and the record
    /// state is handed off. The client padding expectation has no heap fields.
    #[must_use]
    pub fn heap_capacity(&self) -> usize {
        self.flight.heap_capacity() + self.established.heap_capacity()
    }

    #[must_use]
    pub const fn flight(&self) -> &HandshakeFlight {
        &self.flight
    }

    #[must_use]
    pub const fn established(&self) -> &EstablishedCrypto {
        &self.established
    }

    #[must_use]
    pub const fn client_padding(&self) -> &ClientPaddingExpectation {
        &self.client_padding
    }

    #[must_use]
    pub fn into_parts(self) -> (HandshakeFlight, EstablishedCrypto, ClientPaddingExpectation) {
        (self.flight, self.established, self.client_padding)
    }
}

/// Completes a server one-RTT PFS exchange, stores a bounded ticket, and samples its flight.
///
/// # Errors
///
/// Returns an error for malformed PFS material, failed key exchange or AEAD,
/// random-source failure, ticket-store exhaustion, or time/length overflow.
pub fn finish_server_one_rtt(
    config: &ServerHandshakeConfig,
    pending: ServerOneRttPending,
    encrypted_client_pfs: &[u8],
    tickets: &mut ServerTicketStore,
    now: u64,
    random: &mut dyn CryptoRandom,
) -> Result<ServerOneRttResult, HandshakeError> {
    if encrypted_client_pfs.len() != pending.encrypted_pfs_len {
        return Err(HandshakeError::InvalidMessage);
    }
    let client_pfs_plaintext = open_message(
        pending.cipher,
        &pending.iv,
        pending.nfs_key.as_slice(),
        2,
        encrypted_client_pfs,
    )?;
    let (client_pfs_public, _) = client_pfs_plaintext
        .split_at_checked(CLIENT_PFS_PUBLIC_LEN)
        .ok_or(HandshakeError::InvalidMessage)?;
    let (mlkem_bytes, x25519_bytes) = client_pfs_public
        .split_at_checked(MLKEM768_PUBLIC_KEY_LEN)
        .ok_or(HandshakeError::InvalidMessage)?;
    let mlkem_public: &[u8; MLKEM768_PUBLIC_KEY_LEN] = mlkem_bytes
        .try_into()
        .map_err(|_| HandshakeError::InvalidMessage)?;
    let mlkem_exchange = mlkem768_encapsulate(mlkem_public, random)?;
    let peer_x25519: &[u8; X25519_KEY_LEN] = x25519_bytes
        .try_into()
        .map_err(|_| HandshakeError::InvalidMessage)?;
    let mut x25519_private = Zeroizing::new([0_u8; X25519_KEY_LEN]);
    random
        .fill(x25519_private.as_mut())
        .map_err(CryptoError::from)?;
    let x25519_public = x25519_public_key(&x25519_private)?;
    let x25519_key = x25519_shared_key(&x25519_private, peer_x25519)?;
    let pfs_key = concatenate_pfs(&mlkem_exchange.shared_key, &x25519_key);
    let mut server_pfs_public = Vec::with_capacity(SERVER_PFS_PUBLIC_LEN);
    server_pfs_public.extend_from_slice(mlkem_exchange.ciphertext.as_slice());
    server_pfs_public.extend_from_slice(&x25519_public);
    let united_key = unite_keys(&pfs_key, &pending.nfs_key);

    let seconds = sample_ticket_seconds(config, random)?;
    let mut ticket = [0_u8; TICKET_LEN];
    random.fill(&mut ticket).map_err(CryptoError::from)?;
    ticket[..2].copy_from_slice(&seconds.to_be_bytes());
    if seconds > 0 {
        let expires_at = now
            .checked_add(u64::from(seconds))
            .ok_or(HandshakeError::TimeOverflow)?;
        tickets.insert(ticket, pfs_key, expires_at, now)?;
    }

    let encrypted_server_pfs = seal_message_explicit(
        pending.cipher,
        &pending.iv,
        pending.nfs_key.as_slice(),
        &EXPLICIT_MAX_NONCE,
        &server_pfs_public,
    )?;
    let encrypted_ticket =
        seal_message(pending.cipher, &server_pfs_public, &united_key, 1, &ticket)?;
    let padding = sample_padding(config.padding.as_ref(), random)?;
    let encrypted_padding = seal_padding(
        pending.cipher,
        &server_pfs_public,
        &united_key,
        2,
        padding.total_length(),
    )?;
    let response_prefix_len = SERVER_PFS_CIPHERTEXT_LEN + ENCRYPTED_TICKET_LEN;
    let mut response = Vec::with_capacity(response_prefix_len + encrypted_padding.len());
    response.extend_from_slice(&encrypted_server_pfs);
    response.extend_from_slice(&encrypted_ticket);
    response.extend_from_slice(&encrypted_padding);
    let flight = fragmented_flight(response, response_prefix_len, &padding)?;
    let masked = pending.xor_mode.masks_record_headers();

    Ok(ServerOneRttResult {
        flight,
        established: EstablishedCrypto {
            cipher: pending.cipher,
            united_key,
            outbound_context: server_pfs_public,
            outbound_sequence: 3,
            outbound_mask_iv: masked.then_some(ticket),
            outbound_prefix: Vec::new(),
            inbound: InboundBootstrap::Ready {
                context: client_pfs_public.to_vec(),
                sequence: 0,
                mask_iv: masked.then_some(pending.iv),
                pending_padding_len: None,
            },
        },
        client_padding: ClientPaddingExpectation {
            cipher: pending.cipher,
            iv: pending.iv,
            nfs_key: pending.nfs_key,
        },
    })
}

/// Generates the bounded invalid-record noise used to retire an expired client ticket.
///
/// # Errors
///
/// Returns an error when length sampling or the injected random source fails.
pub fn expired_ticket_rejection(random: &mut dyn CryptoRandom) -> Result<Vec<u8>, HandshakeError> {
    let length = crate::padding::sample_half_open(1_279, 2_279, random)?;
    let length = usize::try_from(length).map_err(|_| HandshakeError::InvalidMessage)?;
    let mut rejection = vec![0_u8; length];
    random.fill(&mut rejection).map_err(CryptoError::from)?;
    if let Some(first) = rejection.first_mut() {
        *first = 0;
    }
    Ok(rejection)
}

fn sample_ticket_seconds(
    config: &ServerHandshakeConfig,
    random: &mut dyn CryptoRandom,
) -> Result<u16, HandshakeError> {
    let seconds = if let Some(to) = config.seconds_to {
        if config.closed_ticket_range {
            crate::padding::sample_closed(u32::from(config.seconds_from), u32::from(to), random)?
        } else {
            crate::padding::sample_half_open(u32::from(config.seconds_from), u32::from(to), random)?
        }
    } else if config.seconds_from == 0 {
        0
    } else {
        let percent = crate::padding::sample_half_open(50, 100, random)?;
        u32::from(config.seconds_from) * percent / 100
    };
    u16::try_from(seconds).map_err(|_| HandshakeError::InvalidMessage)
}

fn seal_message_explicit(
    cipher: RecordCipher,
    context: &[u8],
    key_material: &[u8],
    nonce: &[u8; 12],
    plaintext: &[u8],
) -> Result<Vec<u8>, HandshakeError> {
    let key = derive_key_bytes(context, key_material);
    seal_record(cipher, &key, nonce, plaintext, &[]).map_err(Into::into)
}

fn single_flight(bytes: Vec<u8>) -> HandshakeFlight {
    let length = bytes.len();
    HandshakeFlight {
        bytes,
        fragment_lengths: vec![length],
        gaps_millis: Vec::new(),
    }
}

fn fragmented_flight(
    bytes: Vec<u8>,
    prefix_len: usize,
    padding: &crate::PaddingSchedule,
) -> Result<HandshakeFlight, HandshakeError> {
    let mut fragment_lengths = padding.fragment_lengths().to_vec();
    let first = fragment_lengths
        .first_mut()
        .ok_or(HandshakeError::InvalidMessage)?;
    *first = first
        .checked_add(prefix_len)
        .ok_or(HandshakeError::InvalidMessage)?;
    let total = fragment_lengths.iter().try_fold(0_usize, |sum, length| {
        sum.checked_add(*length)
            .ok_or(HandshakeError::InvalidMessage)
    })?;
    if total != bytes.len() {
        return Err(HandshakeError::InvalidMessage);
    }
    Ok(HandshakeFlight {
        bytes,
        fragment_lengths,
        gaps_millis: padding.gaps_millis().to_vec(),
    })
}

fn seal_padding(
    cipher: RecordCipher,
    context: &[u8],
    key_material: &[u8],
    first_sequence: u128,
    total_length: usize,
) -> Result<Vec<u8>, HandshakeError> {
    if !(MIN_PADDING_LEN..=65_553).contains(&total_length) {
        return Err(HandshakeError::InvalidMessage);
    }
    let encrypted_body_len = total_length - HANDSHAKE_LENGTH_CIPHERTEXT_LEN;
    let plaintext_body_len = total_length - (2 * 16 + 2);
    let encrypted_length = seal_message(
        cipher,
        context,
        key_material,
        first_sequence,
        &encode_length(encrypted_body_len)?,
    )?;
    let encrypted_body = seal_message(
        cipher,
        context,
        key_material,
        first_sequence + 1,
        &vec![0_u8; plaintext_body_len],
    )?;
    let mut padding = Vec::with_capacity(total_length);
    padding.extend_from_slice(&encrypted_length);
    padding.extend_from_slice(&encrypted_body);
    Ok(padding)
}

fn seal_message(
    cipher: RecordCipher,
    context: &[u8],
    key_material: &[u8],
    sequence: u128,
    plaintext: &[u8],
) -> Result<Vec<u8>, HandshakeError> {
    let key = derive_key_bytes(context, key_material);
    let nonce = nonce_from_sequence(sequence)?;
    seal_record(cipher, &key, &nonce, plaintext, &[]).map_err(Into::into)
}

fn open_message(
    cipher: RecordCipher,
    context: &[u8],
    key_material: &[u8],
    sequence: u128,
    ciphertext: &[u8],
) -> Result<Vec<u8>, HandshakeError> {
    let key = derive_key_bytes(context, key_material);
    let nonce = nonce_from_sequence(sequence)?;
    open_record(cipher, &key, &nonce, ciphertext, &[]).map_err(Into::into)
}

fn open_message_explicit(
    cipher: RecordCipher,
    context: &[u8],
    key_material: &[u8],
    nonce: &[u8; 12],
    ciphertext: &[u8],
) -> Result<Vec<u8>, HandshakeError> {
    let key = derive_key_bytes(context, key_material);
    open_record(cipher, &key, nonce, ciphertext, &[]).map_err(Into::into)
}

fn nonce_from_sequence(sequence: u128) -> Result<[u8; 12], HandshakeError> {
    if sequence == 0 || sequence > MAX_SEQUENCE {
        return Err(HandshakeError::InvalidMessage);
    }
    let encoded = sequence.to_be_bytes();
    encoded[4..]
        .try_into()
        .map_err(|_| HandshakeError::InvalidMessage)
}

fn encode_length(length: usize) -> Result<[u8; 2], HandshakeError> {
    u16::try_from(length)
        .map(u16::to_be_bytes)
        .map_err(|_| HandshakeError::InvalidMessage)
}

fn decode_length(plaintext: &[u8]) -> Result<usize, HandshakeError> {
    let bytes: [u8; 2] = plaintext
        .try_into()
        .map_err(|_| HandshakeError::InvalidMessage)?;
    Ok(usize::from(u16::from_be_bytes(bytes)))
}

fn concatenate_pfs(
    mlkem: &[u8; SHARED_KEY_LEN],
    x25519: &[u8; SHARED_KEY_LEN],
) -> Zeroizing<[u8; 64]> {
    let mut output = Zeroizing::new([0_u8; 64]);
    let (left, right) = output.split_at_mut(SHARED_KEY_LEN);
    left.copy_from_slice(mlkem);
    right.copy_from_slice(x25519);
    output
}

fn unite_keys(pfs: &[u8; 64], nfs: &[u8; SHARED_KEY_LEN]) -> Zeroizing<Vec<u8>> {
    let mut output = Zeroizing::new(Vec::with_capacity(64 + SHARED_KEY_LEN));
    output.extend_from_slice(pfs);
    output.extend_from_slice(nfs);
    output
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        HeaderMasker, PaddingRange, RandomError, RecordOpener, RecordSealer,
        mlkem768_public_key_from_seed,
    };

    struct HashRandom {
        domain: &'static [u8],
        counter: u64,
    }

    impl HashRandom {
        const fn new(domain: &'static [u8]) -> Self {
            Self { domain, counter: 0 }
        }
    }

    impl CryptoRandom for HashRandom {
        fn fill(&mut self, output: &mut [u8]) -> Result<(), RandomError> {
            for chunk in output.chunks_mut(32) {
                let mut hasher = blake3::Hasher::new();
                hasher.update(self.domain);
                hasher.update(&self.counter.to_be_bytes());
                let block = hasher.finalize();
                chunk.copy_from_slice(&block.as_bytes()[..chunk.len()]);
                self.counter = self.counter.wrapping_add(1);
            }
            Ok(())
        }
    }

    fn configs(
        xor_mode: XorMode,
        reuse_mode: ReuseMode,
        cipher: RecordCipher,
    ) -> (ClientHandshakeConfig, ServerHandshakeConfig) {
        let x_secret = Zeroizing::new([0x41; X25519_KEY_LEN]);
        let mlkem_seed = Zeroizing::new([0x52; MLKEM768_SEED_LEN]);
        let public_keys = vec![
            PublicRelayKey::X25519(x25519_public_key(&x_secret).unwrap()),
            PublicRelayKey::MlKem768(mlkem768_public_key_from_seed(&mlkem_seed).unwrap()),
        ];
        let secret_keys = vec![
            SecretRelayKey::X25519(x_secret),
            SecretRelayKey::MlKem768(mlkem_seed),
        ];
        let padding =
            PaddingPolicy::new(vec![PaddingRange::new(100, 35, 35).unwrap()], Vec::new()).unwrap();
        (
            ClientHandshakeConfig::new(
                public_keys,
                xor_mode,
                reuse_mode,
                Some(padding.clone()),
                cipher,
            )
            .unwrap(),
            ServerHandshakeConfig::new(secret_keys, xor_mode, 60, Some(61), Some(padding)).unwrap(),
        )
    }

    fn one_rtt(
        client_config: &ClientHandshakeConfig,
        server_config: &ServerHandshakeConfig,
        now: u64,
        tickets: &mut ServerTicketStore,
    ) -> (EstablishedCrypto, EstablishedCrypto, Option<ClientTicket>) {
        let start = start_client_handshake(
            client_config,
            None,
            now,
            &mut HashRandom::new(b"client-one-rtt"),
        )
        .unwrap();
        let ClientHandshakeStart::OneRtt { flight, pending } = start else {
            panic!("missing ticket must select one-RTT");
        };
        let hello = flight.bytes();
        let prefix_len = server_config.iv_and_relays_len().unwrap();
        let encrypted_length_end = prefix_len + HANDSHAKE_LENGTH_CIPHERTEXT_LEN;
        let prelude = open_server_prelude(
            server_config,
            &hello[..prefix_len],
            &hello[prefix_len..encrypted_length_end],
        )
        .unwrap();
        let ServerHandshakePrelude::OneRtt(server_pending) = prelude else {
            panic!("initial handshake must select one-RTT");
        };
        let pfs_end = encrypted_length_end + server_pending.encrypted_pfs_len;
        let server_result = finish_server_one_rtt(
            server_config,
            server_pending,
            &hello[encrypted_length_end..pfs_end],
            tickets,
            now,
            &mut HashRandom::new(b"server-one-rtt"),
        )
        .unwrap();
        let client_padding = server_result.client_padding();
        let client_padding_body_len = client_padding
            .open_length(&hello[pfs_end..pfs_end + HANDSHAKE_LENGTH_CIPHERTEXT_LEN])
            .unwrap();
        client_padding
            .authenticate_body(
                client_padding_body_len,
                &hello[pfs_end + HANDSHAKE_LENGTH_CIPHERTEXT_LEN..],
            )
            .unwrap();

        let response = server_result.flight().bytes();
        let client_result =
            finish_client_one_rtt(pending, &response[..CLIENT_ONE_RTT_SERVER_PREFIX_LEN], now)
                .unwrap();
        client_result
            .established()
            .authenticate_pending_padding(&response[CLIENT_ONE_RTT_SERVER_PREFIX_LEN..])
            .unwrap();
        let (client_established, ticket) = client_result.into_parts();
        let (_, server_established, _) = server_result.into_parts();
        (client_established, server_established, ticket)
    }

    fn zero_rtt(
        client_config: &ClientHandshakeConfig,
        server_config: &ServerHandshakeConfig,
        ticket: &ClientTicket,
        now: u64,
        tickets: &mut ServerTicketStore,
    ) -> (EstablishedCrypto, EstablishedCrypto, Vec<u8>) {
        let start = start_client_handshake(
            client_config,
            Some(ticket),
            now,
            &mut HashRandom::new(b"client-zero-rtt"),
        )
        .unwrap();
        let ClientHandshakeStart::ZeroRtt {
            flight,
            established: client_established,
        } = start
        else {
            panic!("live ticket must select zero-RTT");
        };
        let hello = flight.bytes().to_vec();
        let prefix_len = server_config.iv_and_relays_len().unwrap();
        let length_end = prefix_len + HANDSHAKE_LENGTH_CIPHERTEXT_LEN;
        let prelude = open_server_prelude(
            server_config,
            &hello[..prefix_len],
            &hello[prefix_len..length_end],
        )
        .unwrap();
        let ServerHandshakePrelude::ZeroRtt(pending) = prelude else {
            panic!("ticket flight must select zero-RTT");
        };
        let server_established = finish_server_zero_rtt(
            &pending,
            &hello[length_end..],
            tickets,
            now,
            &mut HashRandom::new(b"server-zero-rtt"),
        )
        .unwrap();
        (client_established, server_established, hello)
    }

    fn assert_direction(
        sender: &EstablishedCrypto,
        receiver: &EstablishedCrypto,
        receiver_server_random: Option<&[u8]>,
        payload: &[u8],
    ) {
        let mut sealer = RecordSealer::new_with_sequence(
            sender.cipher,
            &sender.outbound_context,
            &sender.united_key,
            sender.outbound_sequence,
        )
        .unwrap();
        let mut wire = sealer.seal_next(payload).unwrap();
        if let Some(iv) = sender.outbound_mask_iv {
            let mut masker = HeaderMasker::new(&sender.united_key, &iv);
            masker.apply((&mut wire[..5]).try_into().unwrap()).unwrap();
        }

        let (context, mut sequence, mask_iv, pending_padding) = match &receiver.inbound {
            InboundBootstrap::Ready {
                context,
                sequence,
                mask_iv,
                pending_padding_len,
            } => (
                context.as_slice(),
                *sequence,
                *mask_iv,
                *pending_padding_len,
            ),
            InboundBootstrap::ServerRandom => {
                let context = receiver_server_random.expect("server random is required");
                let context: &[u8; 16] = context.try_into().unwrap();
                (context.as_slice(), 0, Some(*context), None)
            }
        };
        if pending_padding.is_some() {
            sequence += 1;
        }
        if let Some(iv) = mask_iv {
            let mut masker = HeaderMasker::new(&receiver.united_key, &iv);
            masker.apply((&mut wire[..5]).try_into().unwrap()).unwrap();
        }
        let mut opener = RecordOpener::new_with_sequence(
            receiver.cipher,
            context,
            &receiver.united_key,
            sequence,
        )
        .unwrap();
        assert_eq!(opener.open_next(&wire).unwrap(), payload);
    }

    fn assert_duplex(client: &EstablishedCrypto, server: &EstablishedCrypto) {
        assert_direction(client, server, None, b"client-to-server");
        let server_random =
            (!server.outbound_prefix.is_empty()).then_some(server.outbound_prefix.as_slice());
        assert_direction(server, client, server_random, b"server-to-client");
    }

    #[test]
    fn one_rtt_all_xor_modes_and_both_ciphers_authenticate_duplex_records() {
        for xor_mode in [XorMode::Native, XorMode::XorPublic, XorMode::Random] {
            for cipher in [RecordCipher::Aes256Gcm, RecordCipher::ChaCha20Poly1305] {
                let (client_config, server_config) = configs(xor_mode, ReuseMode::OneRtt, cipher);
                let (client, server, ticket) = one_rtt(
                    &client_config,
                    &server_config,
                    100,
                    &mut ServerTicketStore::new(),
                );
                assert!(ticket.is_none());
                assert_duplex(&client, &server);
            }
        }
    }

    #[test]
    fn zero_rtt_ticket_reuse_replay_and_expiry_are_fail_closed() {
        let (client_config, server_config) =
            configs(XorMode::Random, ReuseMode::ZeroRtt, RecordCipher::Aes256Gcm);
        let mut tickets = ServerTicketStore::new();
        let (_, _, ticket) = one_rtt(&client_config, &server_config, 10, &mut tickets);
        let ticket = ticket.expect("zero-RTT policy must cache a live ticket");
        assert!(ticket.is_live(69));
        assert!(!ticket.is_live(70));
        let (client, server, hello) =
            zero_rtt(&client_config, &server_config, &ticket, 11, &mut tickets);
        assert_duplex(&client, &server);

        let prefix_len = server_config.iv_and_relays_len().unwrap();
        let length_end = prefix_len + HANDSHAKE_LENGTH_CIPHERTEXT_LEN;
        let ServerHandshakePrelude::ZeroRtt(replay) = open_server_prelude(
            &server_config,
            &hello[..prefix_len],
            &hello[prefix_len..length_end],
        )
        .unwrap() else {
            panic!("replay shape changed");
        };
        assert!(matches!(
            finish_server_zero_rtt(
                &replay,
                &hello[length_end..],
                &mut tickets,
                12,
                &mut HashRandom::new(b"replay")
            ),
            Err(HandshakeError::ReplayDetected)
        ));

        let ServerHandshakePrelude::ZeroRtt(expired) = open_server_prelude(
            &server_config,
            &hello[..prefix_len],
            &hello[prefix_len..length_end],
        )
        .unwrap() else {
            panic!("expired shape changed");
        };
        assert!(matches!(
            finish_server_zero_rtt(
                &expired,
                &hello[length_end..],
                &mut tickets,
                70,
                &mut HashRandom::new(b"expired")
            ),
            Err(HandshakeError::ExpiredTicket)
        ));
    }

    #[test]
    fn transcript_mutation_truncation_and_padding_mutation_fail_closed() {
        let (client_config, server_config) = configs(
            XorMode::XorPublic,
            ReuseMode::OneRtt,
            RecordCipher::ChaCha20Poly1305,
        );
        let start = start_client_handshake(
            &client_config,
            None,
            0,
            &mut HashRandom::new(b"negative-client"),
        )
        .unwrap();
        let ClientHandshakeStart::OneRtt { flight, pending: _ } = start else {
            panic!("expected one-RTT");
        };
        let hello = flight.bytes();
        let prefix_len = server_config.iv_and_relays_len().unwrap();
        assert!(matches!(
            open_server_prelude(
                &server_config,
                &hello[..prefix_len - 1],
                &hello[prefix_len..prefix_len + HANDSHAKE_LENGTH_CIPHERTEXT_LEN]
            ),
            Err(HandshakeError::InvalidMessage)
        ));

        let (client, _, _) = one_rtt(
            &client_config,
            &server_config,
            0,
            &mut ServerTicketStore::new(),
        );
        let InboundBootstrap::Ready {
            pending_padding_len: Some(length),
            ..
        } = client.inbound()
        else {
            panic!("client must retain server padding");
        };
        let mut mutated = vec![0_u8; *length];
        assert!(matches!(
            client.authenticate_pending_padding(&mutated),
            Err(HandshakeError::Crypto(CryptoError::AuthenticationFailed))
        ));
        mutated.pop();
        assert!(matches!(
            client.authenticate_pending_padding(&mutated),
            Err(HandshakeError::InvalidMessage)
        ));
    }

    #[test]
    fn debug_and_expired_rejection_never_expose_handshake_material() {
        let (client_config, _) =
            configs(XorMode::Native, ReuseMode::OneRtt, RecordCipher::Aes256Gcm);
        let start = start_client_handshake(
            &client_config,
            None,
            0,
            &mut HashRandom::new(b"debug-client"),
        )
        .unwrap();
        let ClientHandshakeStart::OneRtt { flight, pending } = start else {
            panic!("expected one-RTT");
        };
        assert!(format!("{flight:?}").contains("[redacted]"));
        assert!(format!("{pending:?}").contains("[redacted]"));
        let rejection = expired_ticket_rejection(&mut HashRandom::new(b"rejection")).unwrap();
        assert!((1_279..2_279).contains(&rejection.len()));
        assert_eq!(rejection[0], 0);
    }
}
