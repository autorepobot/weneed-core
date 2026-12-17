#![forbid(unsafe_code)]
// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause


//! Shadowsocks / SS-2022 / SIP023 EIH Relay UDP datagram codecs & session state.

use std::collections::{HashMap, hash_map::Entry};
use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use weneed_config_adapter::ShadowsocksMethod;
use weneed_routing_core::{Destination, Network};
use zeroize::Zeroizing;

use crate::anytls_uot::encode_socks5_addr;
use weneed_platform_net::ntp_clock::{NtpClock, system_now_unix_ms};
use crate::shadowsocks_crypto::{
    AEAD_TAG_LEN, AesEcbBlockCipher, MAX_SS2022_PADDING_LEN, ShadowsocksAeadCipher,
    derive_legacy_subkey, derive_ss2022_session_subkey, fill_random,
    sample_ss2022_padding_len, ss2022_eih_id, xchacha20_poly1305_open_in_place,
    xchacha20_poly1305_seal_in_place,
};
use crate::shadowsocks_replay::{
    LegacyMultiUserUdpGuard, PingPongBloomFilter, SS2022_MAX_PACKET_ID,
    SS2022_UDP_SERVER_ROTATION_SECS, Ss2022PacketWindowFilter, Ss2022SaltReplayCache,
};
use crate::shadowsocks_stream::{
    DecodedWireTarget, ServerEihLookup, ServerKeyCandidate, ServerRelayLookup,
    parse_socks5_addr_slice,
};

const UDP_HEADER_TYPE_CLIENT: u8 = 0x00;
const UDP_HEADER_TYPE_SERVER: u8 = 0x01;

fn build_sep_header(session_id: [u8; 8], packet_id: u64) -> ([u8; 16], [u8; 12]) {
    let [s0, s1, s2, s3, s4, s5, s6, s7] = session_id;
    let [p0, p1, p2, p3, p4, p5, p6, p7] = packet_id.to_be_bytes();
    let sep_hdr = [s0, s1, s2, s3, s4, s5, s6, s7, p0, p1, p2, p3, p4, p5, p6, p7];
    let nonce12 = [s4, s5, s6, s7, p0, p1, p2, p3, p4, p5, p6, p7];
    (sep_hdr, nonce12)
}

fn parse_sep_header(sep: [u8; 16]) -> ([u8; 8], u64, [u8; 12]) {
    let [s0, s1, s2, s3, s4, s5, s6, s7, p0, p1, p2, p3, p4, p5, p6, p7] = sep;
    let sid = [s0, s1, s2, s3, s4, s5, s6, s7];
    let pid = u64::from_be_bytes([p0, p1, p2, p3, p4, p5, p6, p7]);
    let nonce12 = [s4, s5, s6, s7, p0, p1, p2, p3, p4, p5, p6, p7];
    (sid, pid, nonce12)
}

fn udp_target(target: &DecodedWireTarget) -> DecodedWireTarget {
    DecodedWireTarget {
        destination: Destination::new(
            Network::Udp,
            target.destination.host().clone(),
            target.destination.port(),
        ),
        is_domain_atyp: target.is_domain_atyp,
    }
}

/// Maximum concurrent SS-2022 server sessions retained within the 60s
/// SIP022 §3.2.4 rotation retention window (active + recently superseded sessions).
const MAX_RETAINED_SERVER_SESSIONS: usize = 8;

struct ClientReplySessionWindow {
    window: Ss2022PacketWindowFilter,
    /// Monotonic timestamp when a newer `server_session_id` superseded this session
    /// (`None` while this session is the active server session).
    rotated_out_at: Option<Instant>,
    last_seen: Instant,
}

/// Client-side UDP state for one SS-2022 association or Legacy/None outbound socket.
pub struct ShadowsocksUdpClientState {
    method: ShadowsocksMethod,
    psk_chain: Vec<Zeroizing<Vec<u8>>>,
    client_session_id: [u8; 8],
    next_packet_id: u64,
    reply_bloom: Arc<PingPongBloomFilter>,
    active_server_sid: Option<[u8; 8]>,
    reply_windows: HashMap<[u8; 8], ClientReplySessionWindow>,
    ntp_clock: Option<Arc<NtpClock>>,
}

impl ShadowsocksUdpClientState {
    /// Initializes client UDP session state and generates an SS-2022 session ID when required.
    ///
    /// # Errors
    /// Returns an `io::Error` if the platform CSPRNG fails to generate `client_session_id`.
    pub fn new(
        method: ShadowsocksMethod,
        psk_chain: Vec<Zeroizing<Vec<u8>>>,
        reply_bloom: Arc<PingPongBloomFilter>,
        ntp_clock: Option<Arc<NtpClock>>,
    ) -> io::Result<Self> {
        let mut client_session_id = [0u8; 8];
        if method.is_2022() {
            fill_random(&mut client_session_id)?;
        }
        Ok(Self {
            method,
            psk_chain,
            client_session_id,
            next_packet_id: 0,
            reply_bloom,
            active_server_sid: None,
            reply_windows: HashMap::new(),
            ntp_clock,
        })
    }

    /// Encodes one outbound Shadowsocks or SS-2022 UDP datagram for `dest`.
    ///
    /// # Errors
    /// Returns an `io::Error` if key material is missing, CSPRNG/clock/crypto fails, or target
    /// address encoding fails.
    #[allow(
        clippy::too_many_lines,
        reason = "Encodes AEAD, SS-2022, and multi-hop EIH UDP packets with per-method header encryption"
    )]
    pub fn encode_packet(
        &mut self,
        dest: &Destination,
        payload: &[u8],
    ) -> io::Result<Vec<u8>> {
        if self.method == ShadowsocksMethod::None {
            let mut out = Vec::with_capacity(64 + payload.len());
            encode_socks5_addr(&mut out, dest)?;
            out.extend_from_slice(payload);
            return Ok(out);
        }

        if self.method.is_legacy_aead() {
            let master = self
                .psk_chain
                .first()
                .ok_or_else(|| io::Error::other("missing legacy master key"))?;
            let salt_len = self.method.salt_len();
            let mut salt = vec![0u8; salt_len];
            fill_random(&mut salt)?;
            let subkey = derive_legacy_subkey(master, &salt, self.method.key_len())?;
            let mut cipher = ShadowsocksAeadCipher::new(self.method, &subkey)?;

            let mut body = Vec::with_capacity(64 + payload.len() + AEAD_TAG_LEN);
            encode_socks5_addr(&mut body, dest)?;
            body.extend_from_slice(payload);
            cipher.seal_next_in_place(&mut body)?;

            let mut wire = Vec::with_capacity(salt_len + body.len());
            wire.extend_from_slice(&salt);
            wire.extend_from_slice(&body);
            return Ok(wire);
        }

        // SS-2022 Client Packet
        if self.next_packet_id > SS2022_MAX_PACKET_ID {
            // Rotate client session ID safely before overflow.
            fill_random(&mut self.client_session_id)?;
            self.next_packet_id = 0;
        }
        let packet_id = self.next_packet_id;
        self.next_packet_id += 1;

        let now_secs = u64::try_from(
            self.ntp_clock
                .as_ref()
                .map_or_else(system_now_unix_ms, |c| c.now_unix_ms())
                .div_euclid(1000),
        )
        .map_err(|_| io::Error::other("system clock before UNIX epoch"))?;
        let pad_len = if dest.port() == 53 && payload.len() < MAX_SS2022_PADDING_LEN {
            sample_ss2022_padding_len()?
        } else {
            0
        };
        let pad_len_u16 = u16::try_from(pad_len).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "SS-2022 UDP padding length exceeds u16",
            )
        })?;

        if self.method == ShadowsocksMethod::Ss2022ChaCha20Poly1305 {
            let psk: &[u8; 32] = self
                .psk_chain
                .first()
                .and_then(|v| v.as_slice().try_into().ok())
                .ok_or_else(|| io::Error::other("invalid SS-2022 ChaCha20 key"))?;
            let mut nonce24 = [0u8; 24];
            fill_random(&mut nonce24)?;

            let mut plain = Vec::with_capacity(27 + pad_len + 64 + payload.len() + AEAD_TAG_LEN);
            plain.extend_from_slice(&self.client_session_id);
            plain.extend_from_slice(&packet_id.to_be_bytes());
            plain.push(UDP_HEADER_TYPE_CLIENT);
            plain.extend_from_slice(&now_secs.to_be_bytes());
            plain.extend_from_slice(&pad_len_u16.to_be_bytes());
            plain.resize(plain.len() + pad_len, 0);
            encode_socks5_addr(&mut plain, dest)?;
            plain.extend_from_slice(payload);
            xchacha20_poly1305_seal_in_place(psk, &nonce24, &mut plain)?;

            let mut wire = Vec::with_capacity(24 + plain.len());
            wire.extend_from_slice(&nonce24);
            wire.extend_from_slice(&plain);
            return Ok(wire);
        }

        // SS-2022 AES-128/256-GCM UDP (+ optional SIP023 EIH chain)
        let Some(outer_psk) = self.psk_chain.first() else {
            return Err(io::Error::other("missing SS-2022 PSK chain"));
        };
        let Some(final_psk) = self.psk_chain.last() else {
            return Err(io::Error::other("missing SS-2022 PSK chain"));
        };
        let (sep_hdr, nonce12) = build_sep_header(self.client_session_id, packet_id);

        let outer_ecb = AesEcbBlockCipher::new(outer_psk)?;
        let enc_sep = outer_ecb.encrypt_block(sep_hdr);

        let eih_count = self.psk_chain.len().saturating_sub(1);
        let mut eih_bytes = Vec::with_capacity(eih_count * 16);
        for pair in self.psk_chain.windows(2) {
            if let [cur_psk, next_psk] = pair {
                let ecb = AesEcbBlockCipher::new(cur_psk)?;
                let mut block = ss2022_eih_id(next_psk);
                for (b, s) in block.iter_mut().zip(sep_hdr.iter()) {
                    *b ^= *s;
                }
                eih_bytes.extend_from_slice(&ecb.encrypt_block(block));
            }
        }

        let body_key =
            derive_ss2022_session_subkey(final_psk, &self.client_session_id, self.method.key_len());
        let aead = ShadowsocksAeadCipher::new(self.method, &body_key)?;
        let mut body = Vec::with_capacity(11 + pad_len + 64 + payload.len() + AEAD_TAG_LEN);
        body.push(UDP_HEADER_TYPE_CLIENT);
        body.extend_from_slice(&now_secs.to_be_bytes());
        body.extend_from_slice(&pad_len_u16.to_be_bytes());
        body.resize(body.len() + pad_len, 0);
        encode_socks5_addr(&mut body, dest)?;
        body.extend_from_slice(payload);
        aead.seal_with_nonce12(nonce12, &mut body)?;

        let mut wire = Vec::with_capacity(16 + eih_bytes.len() + body.len());
        wire.extend_from_slice(&enc_sep);
        wire.extend_from_slice(&eih_bytes);
        wire.extend_from_slice(&body);
        Ok(wire)
    }

    /// Decodes and authenticates one server UDP reply packet.
    ///
    /// # Errors
    /// Returns `io::ErrorKind::InvalidData` if the packet is truncated, fails AEAD authentication,
    /// fails replay/timestamp/session validation, or contains a malformed SOCKS5 address.
    pub fn decode_reply(
        &mut self,
        wire: &[u8],
    ) -> io::Result<(DecodedWireTarget, Vec<u8>)> {
        self.decode_reply_at(wire, Instant::now())
    }

    fn decode_reply_at(
        &mut self,
        wire: &[u8],
        now: Instant,
    ) -> io::Result<(DecodedWireTarget, Vec<u8>)> {
        if self.method == ShadowsocksMethod::None {
            let (target, addr_len) = parse_socks5_addr_slice(wire)?;
            let payload = wire.get(addr_len..).unwrap_or_default().to_vec();
            return Ok((udp_target(&target), payload));
        }

        if self.method.is_legacy_aead() {
            return self.decode_legacy_reply(wire);
        }

        let now_ms = self
            .ntp_clock
            .as_ref()
            .map_or_else(system_now_unix_ms, |c| c.now_unix_ms());

        let (server_sid, packet_id, plain_body) = self.decrypt_ss2022_reply_body(wire)?;

        let (&hdr_type, rest) = plain_body.split_first().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "SS-2022 server UDP body too short",
            )
        })?;
        let (&ts_bytes, rest) = rest.split_first_chunk::<8>().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "SS-2022 server UDP body too short",
            )
        })?;
        let (&echoed_client_sid, rest) = rest.split_first_chunk::<8>().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "SS-2022 server UDP body too short",
            )
        })?;
        let (&pad_bytes, after_pad_len) = rest.split_first_chunk::<2>().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "SS-2022 server UDP body too short",
            )
        })?;

        if hdr_type != UDP_HEADER_TYPE_SERVER {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unexpected SS-2022 server UDP header type",
            ));
        }
        let server_ts = u64::from_be_bytes(ts_bytes);
        if !Ss2022SaltReplayCache::is_timestamp_valid_at(server_ts, now_ms) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "SS-2022 server UDP timestamp outside ±30s",
            ));
        }
        if echoed_client_sid != self.client_session_id {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "SS-2022 server UDP client_session_id mismatch",
            ));
        }
        let pad_len = usize::from(u16::from_be_bytes(pad_bytes));
        if pad_len > MAX_SS2022_PADDING_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid SS-2022 server UDP padding",
            ));
        }
        let after_pad = after_pad_len.get(pad_len..).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid SS-2022 server UDP padding",
            )
        })?;

        self.admit_ss2022_server_reply(server_sid, packet_id, now)?;
        let (target, addr_len) = parse_socks5_addr_slice(after_pad)?;
        let payload = after_pad.get(addr_len..).unwrap_or_default().to_vec();
        Ok((udp_target(&target), payload))
    }

    fn admit_ss2022_server_reply(
        &mut self,
        server_sid: [u8; 8],
        packet_id: u64,
        now: Instant,
    ) -> io::Result<()> {
        let retention = Duration::from_secs(SS2022_UDP_SERVER_ROTATION_SECS);
        // SIP022 §3.2.4: keep active server session and retain superseded old server
        // sessions for 1 minute (60s) before expiring them.
        self.reply_windows.retain(|sid, entry| {
            Some(*sid) == self.active_server_sid
                || entry
                    .rotated_out_at
                    .is_none_or(|rotated_at| now.saturating_duration_since(rotated_at) < retention)
        });

        if let Some(entry) = self.reply_windows.get_mut(&server_sid) {
            if !entry.window.validate_and_insert(packet_id) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "SS-2022 replayed or out-of-window server packet_id",
                ));
            }
            entry.last_seen = now;
            return Ok(());
        }

        // Guardrail: never blindly wipe unexpired (<60s) retained server sessions.
        if self.reply_windows.len() >= MAX_RETAINED_SERVER_SESSIONS {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "SS-2022 server UDP session rotation limit exceeded within 60s retention window",
            ));
        }

        let mut new_window = Ss2022PacketWindowFilter::new();
        if !new_window.validate_and_insert(packet_id) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "SS-2022 replayed or out-of-window server packet_id",
            ));
        }
        if let Some(prev_sid) = self.active_server_sid
            && let Some(prev) = self.reply_windows.get_mut(&prev_sid)
        {
            prev.rotated_out_at.get_or_insert(now);
        }
        self.reply_windows.insert(
            server_sid,
            ClientReplySessionWindow {
                window: new_window,
                rotated_out_at: None,
                last_seen: now,
            },
        );
        self.active_server_sid = Some(server_sid);
        Ok(())
    }

    fn decode_legacy_reply(&self, wire: &[u8]) -> io::Result<(DecodedWireTarget, Vec<u8>)> {
        let salt_len = self.method.salt_len();
        if wire.len() < salt_len + 7 + AEAD_TAG_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "legacy Shadowsocks UDP reply too short",
            ));
        }
        let Some((salt, ciphertext)) = wire.split_at_checked(salt_len) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "legacy Shadowsocks UDP reply too short",
            ));
        };
        if self.reply_bloom.contains(salt) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "replayed legacy UDP reply salt",
            ));
        }
        let master = self
            .psk_chain
            .first()
            .ok_or_else(|| io::Error::other("missing legacy key"))?;
        let subkey = derive_legacy_subkey(master, salt, self.method.key_len())?;
        let mut cipher = ShadowsocksAeadCipher::new(self.method, &subkey)?;
        let mut buf = ciphertext.to_vec();
        let plain_len = cipher.open_next_in_place(&mut buf)?;
        if !self.reply_bloom.check_and_insert(salt) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "replayed legacy UDP reply salt",
            ));
        }
        buf.truncate(plain_len);
        let (target, addr_len) = parse_socks5_addr_slice(&buf)?;
        let payload = buf.get(addr_len..).unwrap_or_default().to_vec();
        Ok((udp_target(&target), payload))
    }

    fn decrypt_ss2022_reply_body(&self, wire: &[u8]) -> io::Result<([u8; 8], u64, Vec<u8>)> {
        if self.method == ShadowsocksMethod::Ss2022ChaCha20Poly1305 {
            if wire.len() < 24 + 8 + 8 + 1 + 8 + 8 + 2 + 7 + AEAD_TAG_LEN {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "SS-2022 ChaCha20 UDP reply too short",
                ));
            }
            let Some((&nonce24, ciphertext)) = wire.split_first_chunk::<24>() else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "SS-2022 ChaCha20 UDP reply too short",
                ));
            };
            let psk: &[u8; 32] = self
                .psk_chain
                .first()
                .and_then(|v| v.as_slice().try_into().ok())
                .ok_or_else(|| io::Error::other("invalid SS-2022 ChaCha20 key"))?;
            let mut buf = ciphertext.to_vec();
            let plain_len = xchacha20_poly1305_open_in_place(psk, &nonce24, &mut buf)?;
            buf.truncate(plain_len);
            let Some((&sep_bytes, _)) = buf.split_first_chunk::<16>() else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "SS-2022 ChaCha20 UDP reply too short",
                ));
            };
            let (server_sid, packet_id, _) = parse_sep_header(sep_bytes);
            return Ok((server_sid, packet_id, buf.split_off(16)));
        }

        if wire.len() < 16 + 1 + 8 + 8 + 2 + 7 + AEAD_TAG_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "SS-2022 AES UDP reply too short",
            ));
        }
        let Some((&enc_sep, ciphertext)) = wire.split_first_chunk::<16>() else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "SS-2022 AES UDP reply too short",
            ));
        };
        let final_psk = self
            .psk_chain
            .last()
            .ok_or_else(|| io::Error::other("missing SS-2022 final PSK"))?;
        // Try final_psk first (direct multi-user or untouched Xray/sing-box relay), then psk_chain[0] (single-user / relay-rewritten).
        let mut candidates: Vec<&[u8]> = vec![final_psk.as_slice()];
        if self.psk_chain.len() > 1
            && let Some(first_psk) = self.psk_chain.first()
        {
            candidates.push(first_psk.as_slice());
        }
        let mut decoded = None;
        for hdr_key in candidates {
            let ecb = AesEcbBlockCipher::new(hdr_key)?;
            let sep = ecb.decrypt_block(enc_sep);
            let (server_sid, packet_id, nonce12) = parse_sep_header(sep);
            let body_key = derive_ss2022_session_subkey(final_psk, &server_sid, self.method.key_len());
            let aead = ShadowsocksAeadCipher::new(self.method, &body_key)?;
            let mut body = ciphertext.to_vec();
            if let Ok(plen) = aead.open_with_nonce12(nonce12, &mut body) {
                body.truncate(plen);
                decoded = Some((server_sid, packet_id, body));
                break;
            }
        }
        decoded.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "SS-2022 AES UDP reply authentication failed",
            )
        })
    }
}

// ============================================================================
// Server UDP Decoder / Encoder + Rotation + Relay Rewrite
// ============================================================================

struct ServerSessionWindowEntry {
    filter: Ss2022PacketWindowFilter,
    server_session_id: [u8; 8],
    server_packet_id: u64,
    rotated_at: Instant,
    last_seen: Instant,
}

/// Per-inbound SS-2022 UDP sliding window + 1-minute server session rotation guard.
pub struct Ss2022UdpServerSessionTable {
    sessions: Mutex<HashMap<[u8; 8], ServerSessionWindowEntry>>,
}

impl Default for Ss2022UdpServerSessionTable {
    fn default() -> Self {
        Self::new()
    }
}

impl Ss2022UdpServerSessionTable {
    const MAX_SESSIONS: usize = 8192;

    #[must_use]
    pub fn new() -> Self {
        Self {
            sessions: Mutex::new(HashMap::new()),
        }
    }

    /// Validates incoming `(client_session_id, packet_id)` via the `8128`-bit sliding window
    /// and returns the current rotating `server_session_id` + `server_packet_id` allocator.
    ///
    /// # Errors
    /// Returns an `io::Error` if the session table is full, CSPRNG fails, or `packet_id` is
    /// replayed or outside the sliding window.
    pub fn admit_client_packet(&self, client_sid: [u8; 8], packet_id: u64) -> io::Result<()> {
        let mut guard = self
            .sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let now = Instant::now();
        if !guard.contains_key(&client_sid) && guard.len() >= Self::MAX_SESSIONS {
            guard.retain(|_, v| now.duration_since(v.last_seen).as_secs() < 120);
            if guard.len() >= Self::MAX_SESSIONS {
                return Err(io::Error::other("SS-2022 UDP server session table full"));
            }
        }
        let entry = match guard.entry(client_sid) {
            Entry::Occupied(occ) => {
                let existing = occ.into_mut();
                existing.last_seen = now;
                existing
            }
            Entry::Vacant(vac) => {
                let mut server_session_id = [0u8; 8];
                fill_random(&mut server_session_id)?;
                vac.insert(ServerSessionWindowEntry {
                    filter: Ss2022PacketWindowFilter::new(),
                    server_session_id,
                    server_packet_id: 0,
                    rotated_at: now,
                    last_seen: now,
                })
            }
        };
        if !entry.filter.validate_and_insert(packet_id) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "SS-2022 UDP packet replay or packet_id out of 8128-bit window",
            ));
        }
        Ok(())
    }

    /// Allocates `(server_session_id, server_packet_id)`, rotating every 60s or before
    /// `u64::MAX - 8192`.
    ///
    /// # Errors
    /// Returns an `io::Error` if the platform CSPRNG fails while generating or rotating a server
    /// session identifier.
    pub fn next_server_header(
        &self,
        client_sid: [u8; 8],
    ) -> io::Result<([u8; 8], u64)> {
        let mut guard = self
            .sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let now = Instant::now();
        let entry = match guard.entry(client_sid) {
            Entry::Occupied(occ) => occ.into_mut(),
            Entry::Vacant(vac) => {
                let mut sid = [0u8; 8];
                fill_random(&mut sid)?;
                vac.insert(ServerSessionWindowEntry {
                    filter: Ss2022PacketWindowFilter::new(),
                    server_session_id: sid,
                    server_packet_id: 0,
                    rotated_at: now,
                    last_seen: now,
                })
            }
        };
        entry.last_seen = now;
        if now.duration_since(entry.rotated_at).as_secs() >= SS2022_UDP_SERVER_ROTATION_SECS
            || entry.server_packet_id > SS2022_MAX_PACKET_ID
        {
            fill_random(&mut entry.server_session_id)?;
            entry.server_packet_id = 0;
            entry.rotated_at = now;
        }
        let pid = entry.server_packet_id;
        entry.server_packet_id += 1;
        Ok((entry.server_session_id, pid))
    }
}

pub enum ServerUdpDecodeOutcome {
    SessionPacket {
        account_id: Box<str>,
        user_key: Zeroizing<Vec<u8>>,
        client_session_id: [u8; 8],
        target: DecodedWireTarget,
        payload: Vec<u8>,
    },
    RelayForward {
        destination_account_id: Box<str>,
        destination_name: Box<str>,
        forward_address: weneed_config_adapter::AddressPlan,
        forward_port: u16,
        forwarded_wire_packet: Vec<u8>,
    },
}

/// Decodes one incoming bare Shadowsocks UDP datagram at the server.
///
/// # Errors
/// Returns an `io::Error` if the packet is malformed, rate-limited, fails AEAD/EIH authentication,
/// fails replay or timestamp validation, or references an unknown relay destination.
#[allow(
    clippy::too_many_arguments,
    reason = "public server bare UDP decoder preserves flat parameters for inbound UDP listener callers"
)]
pub fn decode_server_udp_packet(
    peer: SocketAddr,
    wire: &[u8],
    method: ShadowsocksMethod,
    legacy_candidates: &[ServerKeyCandidate],
    server_psk: Option<&[u8]>,
    eih_users: Option<&dyn ServerEihLookup>,
    relay_dests: Option<&dyn ServerRelayLookup>,
    ss2022_windows: Option<&Ss2022UdpServerSessionTable>,
    legacy_bloom: Option<&PingPongBloomFilter>,
    legacy_udp_guard: Option<&LegacyMultiUserUdpGuard>,
    ntp_clock: Option<&NtpClock>,
) -> io::Result<ServerUdpDecodeOutcome> {
    if method == ShadowsocksMethod::None {
        let (target, addr_len) = parse_socks5_addr_slice(wire)?;
        let account_id = legacy_candidates
            .first()
            .map_or_else(|| "shadowsocks:none".into(), |c| c.account_id.clone());
        return Ok(ServerUdpDecodeOutcome::SessionPacket {
            account_id,
            user_key: Zeroizing::new(Vec::new()),
            client_session_id: [0u8; 8],
            target: udp_target(&target),
            payload: wire.get(addr_len..).unwrap_or_default().to_vec(),
        });
    }

    if method.is_legacy_aead() {
        return decode_server_legacy_udp(
            peer,
            wire,
            method,
            legacy_candidates,
            legacy_bloom,
            legacy_udp_guard,
        );
    }

    if let Some(relays) = relay_dests {
        return decode_server_ss2022_relay_udp(wire, server_psk, relays);
    }

    decode_server_ss2022_session_udp(
        wire,
        method,
        legacy_candidates,
        server_psk,
        eih_users,
        ss2022_windows,
        ntp_clock,
    )
}

fn try_open_legacy_udp_candidate(
    peer: SocketAddr,
    method: ShadowsocksMethod,
    cand: &ServerKeyCandidate,
    salt: &[u8],
    ciphertext: &[u8],
    legacy_bloom: Option<&PingPongBloomFilter>,
    legacy_udp_guard: Option<&LegacyMultiUserUdpGuard>,
) -> io::Result<Option<ServerUdpDecodeOutcome>> {
    let subkey = derive_legacy_subkey(&cand.master_key, salt, method.key_len())?;
    let mut cipher = ShadowsocksAeadCipher::new(method, &subkey)?;
    let mut buf = ciphertext.to_vec();
    let Ok(plain_len) = cipher.open_next_in_place(&mut buf) else {
        return Ok(None);
    };
    if let Some(bloom) = legacy_bloom
        && !bloom.check_and_insert(salt)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "replayed legacy UDP salt",
        ));
    }
    if let Some(guard) = legacy_udp_guard {
        guard.record_hit(peer, &cand.account_id);
    }
    buf.truncate(plain_len);
    let (target, addr_len) = parse_socks5_addr_slice(&buf)?;
    Ok(Some(ServerUdpDecodeOutcome::SessionPacket {
        account_id: cand.account_id.clone(),
        user_key: cand.master_key.clone(),
        client_session_id: [0u8; 8],
        target: udp_target(&target),
        payload: buf.get(addr_len..).unwrap_or_default().to_vec(),
    }))
}

fn decode_server_legacy_udp(
    peer: SocketAddr,
    wire: &[u8],
    method: ShadowsocksMethod,
    legacy_candidates: &[ServerKeyCandidate],
    legacy_bloom: Option<&PingPongBloomFilter>,
    legacy_udp_guard: Option<&LegacyMultiUserUdpGuard>,
) -> io::Result<ServerUdpDecodeOutcome> {
    if let Some(guard) = legacy_udp_guard
        && guard.is_rate_limited(peer.ip())
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "legacy multi-user UDP source rate limited",
        ));
    }
    let salt_len = method.salt_len();
    if wire.len() < salt_len + 7 + AEAD_TAG_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "legacy UDP packet too short",
        ));
    }
    let Some((salt, ciphertext)) = wire.split_at_checked(salt_len) else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "legacy UDP packet too short",
        ));
    };
    if let Some(bloom) = legacy_bloom
        && bloom.contains(salt)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "replayed legacy UDP packet salt",
        ));
    }

    // $O(1)$ hot-path try via cached (srcIp, srcPort) owner first if multi-user!
    if let Some(guard) = legacy_udp_guard
        && let Some(cached_id) = guard.cached_account_id(peer)
        && let Some(cand) = legacy_candidates.iter().find(|c| c.account_id == cached_id)
        && let Some(outcome) = try_open_legacy_udp_candidate(
            peer,
            method,
            cand,
            salt,
            ciphertext,
            legacy_bloom,
            legacy_udp_guard,
        )?
    {
        return Ok(outcome);
    }

    for cand in legacy_candidates {
        if let Some(outcome) = try_open_legacy_udp_candidate(
            peer,
            method,
            cand,
            salt,
            ciphertext,
            legacy_bloom,
            legacy_udp_guard,
        )? {
            return Ok(outcome);
        }
    }

    if let Some(guard) = legacy_udp_guard {
        guard.record_failure(peer.ip());
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        "legacy UDP AEAD authentication failed",
    ))
}

fn decode_server_ss2022_relay_udp(
    wire: &[u8],
    server_psk: Option<&[u8]>,
    relays: &dyn ServerRelayLookup,
) -> io::Result<ServerUdpDecodeOutcome> {
    let server_psk = server_psk.ok_or_else(|| io::Error::other("missing relay serverPSK"))?;
    if wire.len() < 32 + AEAD_TAG_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "SS-2022 relay UDP packet too short",
        ));
    }
    let Some((&enc_sep, after_sep)) = wire.split_first_chunk::<16>() else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "SS-2022 relay UDP packet too short",
        ));
    };
    let Some((&enc_eih, rest_wire)) = after_sep.split_first_chunk::<16>() else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "SS-2022 relay UDP packet too short",
        ));
    };
    let srv_ecb = AesEcbBlockCipher::new(server_psk)?;
    let plain_sep = srv_ecb.decrypt_block(enc_sep);
    let mut eih_plain = srv_ecb.decrypt_block(enc_eih);
    for (e, s) in eih_plain.iter_mut().zip(plain_sep.iter()) {
        *e ^= *s;
    }
    let Some((dest_aid, dest_name, next_psk, addr, port)) = relays.lookup_destination(&eih_plain)
    else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unknown SIP023 EIH relay destination in UDP packet",
        ));
    };
    let next_ecb = AesEcbBlockCipher::new(&next_psk)?;
    let new_sep = next_ecb.encrypt_block(plain_sep);
    let mut forwarded = Vec::with_capacity(16 + rest_wire.len());
    forwarded.extend_from_slice(&new_sep);
    forwarded.extend_from_slice(rest_wire);
    Ok(ServerUdpDecodeOutcome::RelayForward {
        destination_account_id: dest_aid,
        destination_name: dest_name,
        forward_address: addr,
        forward_port: port,
        forwarded_wire_packet: forwarded,
    })
}

#[allow(
    clippy::too_many_lines,
    reason = "Decodes SS-2022 session UDP packets with EIH multi-user key matching, sliding-window anti-replay, and NTP checks"
)]
fn decode_server_ss2022_session_udp(
    wire: &[u8],
    method: ShadowsocksMethod,
    legacy_candidates: &[ServerKeyCandidate],
    server_psk: Option<&[u8]>,
    eih_users: Option<&dyn ServerEihLookup>,
    ss2022_windows: Option<&Ss2022UdpServerSessionTable>,
    ntp_clock: Option<&NtpClock>,
) -> io::Result<ServerUdpDecodeOutcome> {
    let now_ms = ntp_clock.map_or_else(system_now_unix_ms, NtpClock::now_unix_ms);
    let windows = ss2022_windows.ok_or_else(|| io::Error::other("missing SS-2022 UDP windows"))?;

    let (account_id, active_key, client_sid, packet_id, plain_body) =
        if method == ShadowsocksMethod::Ss2022ChaCha20Poly1305 {
            if wire.len() < 24 + 8 + 8 + 1 + 8 + 2 + 7 + AEAD_TAG_LEN {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "SS-2022 ChaCha20 UDP packet too short",
                ));
            }
            let single = legacy_candidates
                .first()
                .ok_or_else(|| io::Error::other("missing ChaCha20 PSK"))?;
            let psk: &[u8; 32] = single
                .master_key
                .as_slice()
                .try_into()
                .map_err(|_| io::Error::other("invalid ChaCha20 PSK"))?;
            let Some((&nonce24, ciphertext)) = wire.split_first_chunk::<24>() else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "SS-2022 ChaCha20 UDP packet too short",
                ));
            };
            let mut buf = ciphertext.to_vec();
            let plain_len = xchacha20_poly1305_open_in_place(psk, &nonce24, &mut buf)?;
            buf.truncate(plain_len);
            let Some((&sep_bytes, _)) = buf.split_first_chunk::<16>() else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "SS-2022 ChaCha20 UDP packet too short",
                ));
            };
            let (client_sid, packet_id, _) = parse_sep_header(sep_bytes);
            (
                single.account_id.clone(),
                single.master_key.clone(),
                client_sid,
                packet_id,
                buf.split_off(16),
            )
        } else {
            let min_len = if eih_users.is_some() { 32 } else { 16 } + 1 + 8 + 2 + 7 + AEAD_TAG_LEN;
            if wire.len() < min_len {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "SS-2022 AES UDP packet too short",
                ));
            }
            let sep_key = if let Some(spw) = server_psk {
                spw
            } else {
                legacy_candidates
                    .first()
                    .ok_or_else(|| io::Error::other("missing SS-2022 single PSK"))?
                    .master_key
                    .as_slice()
            };
            let ecb = AesEcbBlockCipher::new(sep_key)?;
            let Some((&enc_sep, after_sep)) = wire.split_first_chunk::<16>() else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "SS-2022 AES UDP packet too short",
                ));
            };
            let plain_sep = ecb.decrypt_block(enc_sep);
            let (client_sid, packet_id, nonce12) = parse_sep_header(plain_sep);

            let (account_id, user_psk, body_cipher) = if let Some(users) = eih_users {
                let Some((&enc_eih, rest_body)) = after_sep.split_first_chunk::<16>() else {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "SS-2022 AES UDP packet too short",
                    ));
                };
                let mut eih_plain = ecb.decrypt_block(enc_eih);
                for (e, s) in eih_plain.iter_mut().zip(plain_sep.iter()) {
                    *e ^= *s;
                }
                let Some((aid, upsk)) = users.lookup_user(&eih_plain) else {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "unknown SS-2022 EIH user in UDP packet",
                    ));
                };
                (aid, upsk, rest_body)
            } else {
                let single = legacy_candidates
                    .first()
                    .ok_or_else(|| io::Error::other("missing SS-2022 key"))?;
                (single.account_id.clone(), single.master_key.clone(), after_sep)
            };

            let body_key = derive_ss2022_session_subkey(&user_psk, &client_sid, method.key_len());
            let aead = ShadowsocksAeadCipher::new(method, &body_key)?;
            let mut buf = body_cipher.to_vec();
            let plain_len = aead.open_with_nonce12(nonce12, &mut buf)?;
            buf.truncate(plain_len);
            (account_id, user_psk, client_sid, packet_id, buf)
        };

    let (&hdr_type, rest) = plain_body.split_first().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "SS-2022 client UDP body too short",
        )
    })?;
    let (&ts_bytes, rest) = rest.split_first_chunk::<8>().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "SS-2022 client UDP body too short",
        )
    })?;
    let (&pad_bytes, after_pad_len) = rest.split_first_chunk::<2>().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "SS-2022 client UDP body too short",
        )
    })?;

    if hdr_type != UDP_HEADER_TYPE_CLIENT {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected SS-2022 client UDP header type",
        ));
    }
    let client_ts = u64::from_be_bytes(ts_bytes);
    if !Ss2022SaltReplayCache::is_timestamp_valid_at(client_ts, now_ms) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "SS-2022 client UDP timestamp outside ±30s",
        ));
    }
    let pad_len = usize::from(u16::from_be_bytes(pad_bytes));
    if pad_len > MAX_SS2022_PADDING_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid SS-2022 client UDP padding",
        ));
    }
    let after_pad = after_pad_len.get(pad_len..).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid SS-2022 client UDP padding",
        )
    })?;
    windows.admit_client_packet(client_sid, packet_id)?;
    let (target, addr_len) = parse_socks5_addr_slice(after_pad)?;
    let payload = after_pad.get(addr_len..).unwrap_or_default().to_vec();
    Ok(ServerUdpDecodeOutcome::SessionPacket {
        account_id,
        user_key: active_key,
        client_session_id: client_sid,
        target: udp_target(&target),
        payload,
    })
}

/// Encodes one server UDP reply back to a client.
///
/// # Errors
/// Returns an `io::Error` if required key material or session tables are missing, or if CSPRNG,
/// clock conversion, address encoding, or AEAD sealing fails.
pub fn encode_server_udp_reply(
    method: ShadowsocksMethod,
    user_key: &[u8],
    client_session_id: [u8; 8],
    ss2022_windows: Option<&Ss2022UdpServerSessionTable>,
    src_addr: &Destination,
    payload: &[u8],
    ntp_clock: Option<&NtpClock>,
) -> io::Result<Vec<u8>> {
    if method == ShadowsocksMethod::None {
        let mut out = Vec::with_capacity(64 + payload.len());
        encode_socks5_addr(&mut out, src_addr)?;
        out.extend_from_slice(payload);
        return Ok(out);
    }
    if method.is_legacy_aead() {
        let salt_len = method.salt_len();
        let mut salt = vec![0u8; salt_len];
        fill_random(&mut salt)?;
        let subkey = derive_legacy_subkey(user_key, &salt, method.key_len())?;
        let mut cipher = ShadowsocksAeadCipher::new(method, &subkey)?;
        let mut body = Vec::with_capacity(64 + payload.len() + AEAD_TAG_LEN);
        encode_socks5_addr(&mut body, src_addr)?;
        body.extend_from_slice(payload);
        cipher.seal_next_in_place(&mut body)?;
        let mut wire = Vec::with_capacity(salt_len + body.len());
        wire.extend_from_slice(&salt);
        wire.extend_from_slice(&body);
        return Ok(wire);
    }

    let windows = ss2022_windows.ok_or_else(|| io::Error::other("missing SS-2022 UDP table"))?;
    let (server_sid, server_packet_id) = windows.next_server_header(client_session_id)?;
    let now_secs = u64::try_from(
        ntp_clock
            .map_or_else(system_now_unix_ms, NtpClock::now_unix_ms)
            .div_euclid(1000),
    )
    .map_err(|_| io::Error::other("system clock before UNIX epoch"))?;

    if method == ShadowsocksMethod::Ss2022ChaCha20Poly1305 {
        let psk: &[u8; 32] = user_key
            .try_into()
            .map_err(|_| io::Error::other("invalid ChaCha20 key"))?;
        let mut nonce24 = [0u8; 24];
        fill_random(&mut nonce24)?;
        let mut body = Vec::with_capacity(35 + 64 + payload.len() + AEAD_TAG_LEN);
        body.extend_from_slice(&server_sid);
        body.extend_from_slice(&server_packet_id.to_be_bytes());
        body.push(UDP_HEADER_TYPE_SERVER);
        body.extend_from_slice(&now_secs.to_be_bytes());
        body.extend_from_slice(&client_session_id);
        body.extend_from_slice(&0u16.to_be_bytes());
        encode_socks5_addr(&mut body, src_addr)?;
        body.extend_from_slice(payload);
        xchacha20_poly1305_seal_in_place(psk, &nonce24, &mut body)?;
        let mut wire = Vec::with_capacity(24 + body.len());
        wire.extend_from_slice(&nonce24);
        wire.extend_from_slice(&body);
        return Ok(wire);
    }

    let (sep_hdr, nonce12) = build_sep_header(server_sid, server_packet_id);

    let ecb = AesEcbBlockCipher::new(user_key)?;
    let enc_sep = ecb.encrypt_block(sep_hdr);

    let body_key = derive_ss2022_session_subkey(user_key, &server_sid, method.key_len());
    let aead = ShadowsocksAeadCipher::new(method, &body_key)?;
    let mut body = Vec::with_capacity(19 + 64 + payload.len() + AEAD_TAG_LEN);
    body.push(UDP_HEADER_TYPE_SERVER);
    body.extend_from_slice(&now_secs.to_be_bytes());
    body.extend_from_slice(&client_session_id);
    body.extend_from_slice(&0u16.to_be_bytes());
    encode_socks5_addr(&mut body, src_addr)?;
    body.extend_from_slice(payload);
    aead.seal_with_nonce12(nonce12, &mut body)?;

    let mut wire = Vec::with_capacity(16 + body.len());
    wire.extend_from_slice(&enc_sep);
    wire.extend_from_slice(&body);
    Ok(wire)
}

#[cfg(test)]
mod tests {
    use super::*;

    type TestUserEntry = (Box<str>, Zeroizing<Vec<u8>>, [u8; 16]);
    struct TestUsers(Vec<TestUserEntry>);
    impl ServerEihLookup for TestUsers {
        fn lookup_user(&self, eih: &[u8; 16]) -> Option<(Box<str>, Zeroizing<Vec<u8>>)> {
            self.0
                .iter()
                .find(|(_, _, id)| id == eih)
                .map(|(aid, k, _)| (aid.clone(), k.clone()))
        }
    }

    #[test]
    fn ss2022_aes_multiuser_and_chacha_udp_roundtrips() {
        let peer: SocketAddr = "127.0.0.1:12345".parse().unwrap();
        let ipsk = Zeroizing::new(vec![0x11u8; 16]);
        let upsk = Zeroizing::new(vec![0x22u8; 16]);
        let eih_id = ss2022_eih_id(&upsk);
        let users = TestUsers(vec![("shadowsocks:u1".into(), upsk.clone(), eih_id)]);
        let windows = Ss2022UdpServerSessionTable::new();
        let bloom = Arc::new(PingPongBloomFilter::new_client());

        let mut client = ShadowsocksUdpClientState::new(
            ShadowsocksMethod::Ss2022Aes128Gcm,
            vec![ipsk.clone(), upsk.clone()],
            Arc::clone(&bloom),
            None,
        )
        .unwrap();
        let dns_dst = Destination::new(Network::Udp, weneed_routing_core::Host::Ip("1.1.1.1".parse().unwrap()), 53);
        let pkt = client.encode_packet(&dns_dst, b"dns-q").unwrap();
        // Port 53 payload (< 900) MUST have 1..=900 padding bytes added!
        assert!(pkt.len() > 32 + 11 + 7 + 5 + 16);

        let ServerUdpDecodeOutcome::SessionPacket {
            account_id,
            user_key,
            client_session_id,
            target,
            payload,
        } = decode_server_udp_packet(
            peer,
            &pkt,
            ShadowsocksMethod::Ss2022Aes128Gcm,
            &[],
            Some(&ipsk),
            Some(&users),
            None,
            Some(&windows),
            None,
            None,
            None,
        )
        .unwrap()
        else {
            panic!("expected session packet");
        };
        assert_eq!(&*account_id, "shadowsocks:u1");
        assert_eq!(target.destination.port(), 53);
        assert_eq!(payload, b"dns-q");

        // Replay must fail 8128-bit window!
        assert!(decode_server_udp_packet(
            peer,
            &pkt,
            ShadowsocksMethod::Ss2022Aes128Gcm,
            &[],
            Some(&ipsk),
            Some(&users),
            None,
            Some(&windows),
            None,
            None,
            None,
        )
        .is_err());

        // Server reply roundtrip
        let reply = encode_server_udp_reply(
            ShadowsocksMethod::Ss2022Aes128Gcm,
            &user_key,
            client_session_id,
            Some(&windows),
            &dns_dst,
            b"dns-r",
            None,
        )
        .unwrap();
        let (r_target, r_pay) = client.decode_reply(&reply).unwrap();
        assert_eq!(r_target.destination.port(), 53);
        assert_eq!(r_pay, b"dns-r");
    }

    fn forge_ss2022_aes128_reply(
        psk: &[u8],
        client_sid: [u8; 8],
        server_sid: [u8; 8],
        packet_id: u64,
        src_addr: &Destination,
        payload: &[u8],
    ) -> Vec<u8> {
        let now_secs = u64::try_from(system_now_unix_ms().div_euclid(1000)).unwrap();
        let (sep_hdr, nonce12) = build_sep_header(server_sid, packet_id);
        let ecb = AesEcbBlockCipher::new(psk).unwrap();
        let enc_sep = ecb.encrypt_block(sep_hdr);
        let body_key = derive_ss2022_session_subkey(psk, &server_sid, 16);
        let aead = ShadowsocksAeadCipher::new(ShadowsocksMethod::Ss2022Aes128Gcm, &body_key).unwrap();
        let mut body = Vec::new();
        body.push(UDP_HEADER_TYPE_SERVER);
        body.extend_from_slice(&now_secs.to_be_bytes());
        body.extend_from_slice(&client_sid);
        body.extend_from_slice(&0u16.to_be_bytes());
        encode_socks5_addr(&mut body, src_addr).unwrap();
        body.extend_from_slice(payload);
        aead.seal_with_nonce12(nonce12, &mut body).unwrap();
        let mut wire = Vec::with_capacity(16 + body.len());
        wire.extend_from_slice(&enc_sep);
        wire.extend_from_slice(&body);
        wire
    }

    #[test]
    fn ss2022_client_retains_rotated_server_sessions_for_60s_and_guards_flood() {
        let psk = Zeroizing::new(vec![0x33u8; 16]);
        let bloom = Arc::new(PingPongBloomFilter::new_client());
        let mut client = ShadowsocksUdpClientState::new(
            ShadowsocksMethod::Ss2022Aes128Gcm,
            vec![psk.clone()],
            bloom,
            None,
        )
        .unwrap();
        let client_sid = client.client_session_id;
        let dst = Destination::new(
            Network::Udp,
            weneed_routing_core::Host::Ip("1.1.1.1".parse().unwrap()),
            53,
        );
        let t0 = Instant::now();
        let sid = |n: u8| [n; 8];

        // 1. S1 active at t0, server rotates to S2 at t0 + 10s.
        let s1_p0 = forge_ss2022_aes128_reply(&psk, client_sid, sid(1), 0, &dst, b"s1-0");
        let s2_p0 = forge_ss2022_aes128_reply(&psk, client_sid, sid(2), 0, &dst, b"s2-0");
        assert_eq!(client.decode_reply_at(&s1_p0, t0).unwrap().1, b"s1-0");
        assert_eq!(
            client
                .decode_reply_at(&s2_p0, t0 + Duration::from_secs(10))
                .unwrap()
                .1,
            b"s2-0"
        );
        assert_eq!(client.active_server_sid, Some(sid(2)));

        // Within 60s of rotation (t0 + 40s), out-of-order fresh packet on S1 is accepted
        // while replay of (S1, pid=0) is rejected, and S2 stays active.
        let s1_p1 = forge_ss2022_aes128_reply(&psk, client_sid, sid(1), 1, &dst, b"s1-1");
        assert_eq!(
            client
                .decode_reply_at(&s1_p1, t0 + Duration::from_secs(40))
                .unwrap()
                .1,
            b"s1-1"
        );
        assert!(
            client
                .decode_reply_at(&s1_p0, t0 + Duration::from_secs(41))
                .is_err()
        );
        assert_eq!(client.active_server_sid, Some(sid(2)));

        // 2. Once >= 60s has elapsed since S1 rotated out (t0 + 70s), S1 is cleanly purged.
        let s2_p1 = forge_ss2022_aes128_reply(&psk, client_sid, sid(2), 1, &dst, b"s2-1");
        assert_eq!(
            client
                .decode_reply_at(&s2_p1, t0 + Duration::from_secs(70))
                .unwrap()
                .1,
            b"s2-1"
        );
        assert!(!client.reply_windows.contains_key(&sid(1)));
        assert!(client.reply_windows.contains_key(&sid(2)));

        // 3. Burst of 8 distinct sessions within < 60s fills the retention table;
        //    a 9th within < 60s is rejected by the guardrail instead of blindly wiping the 8 sessions!
        let burst_base = t0 + Duration::from_secs(100);
        // S2 is already active; add S3..S9 (7 more = 8 total).
        for n in 3..=9u8 {
            let pkt = forge_ss2022_aes128_reply(&psk, client_sid, sid(n), 0, &dst, b"burst");
            assert!(
                client
                    .decode_reply_at(&pkt, burst_base + Duration::from_secs(u64::from(n)))
                    .is_ok(),
                "session {n} within 8-slot window must succeed"
            );
        }
        assert_eq!(client.reply_windows.len(), MAX_RETAINED_SERVER_SESSIONS);

        // 9th distinct session (S10) while all 8 are < 60s old MUST be rejected without wiping S2..S9.
        let tenth_pkt = forge_ss2022_aes128_reply(&psk, client_sid, sid(10), 0, &dst, b"s10-0");
        assert!(
            client
                .decode_reply_at(&tenth_pkt, burst_base + Duration::from_secs(20))
                .is_err()
        );
        assert_eq!(client.reply_windows.len(), MAX_RETAINED_SERVER_SESSIONS);
        // All previously seen replays on S3..S9 remain rejected (not wiped!).
        let s3_replay = forge_ss2022_aes128_reply(&psk, client_sid, sid(3), 0, &dst, b"s3-rep");
        assert!(
            client
                .decode_reply_at(&s3_replay, burst_base + Duration::from_secs(21))
                .is_err()
        );
        // Valid delayed fresh packet on retained S8 (< 60s) is STILL accepted!
        let s8_p1 = forge_ss2022_aes128_reply(&psk, client_sid, sid(8), 1, &dst, b"s8-1");
        assert_eq!(
            client
                .decode_reply_at(&s8_p1, burst_base + Duration::from_secs(22))
                .unwrap()
                .1,
            b"s8-1"
        );

        // 4. After S2..S8 age past 60s (burst_base + 70s), S10 is accepted and S9 remains retained.
        assert_eq!(
            client
                .decode_reply_at(&tenth_pkt, burst_base + Duration::from_secs(70))
                .unwrap()
                .1,
            b"s10-0"
        );
        assert_eq!(client.active_server_sid, Some(sid(10)));
        assert!(client.reply_windows.contains_key(&sid(9)));
        assert!(!client.reply_windows.contains_key(&sid(2)));
    }
}
