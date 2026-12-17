#![forbid(unsafe_code)]
// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause


//! Legacy AEAD, `"none"`, and SS-2022 TCP stream codecs + active-probing defenses.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use weneed_config_adapter::{ShadowsocksMethod, blake3_derive_key};
use weneed_routing_core::{Destination, DomainName, Host, Network};
use zeroize::Zeroizing;

use crate::anytls_uot::encode_socks5_addr;
use weneed_platform_net::ntp_clock::{NtpClock, system_now_unix_ms};
use crate::shadowsocks_crypto::{
    AEAD_TAG_LEN, AesEcbBlockCipher, MAX_SS2022_PADDING_LEN, ShadowsocksAeadCipher,
    derive_legacy_subkey, derive_ss2022_identity_subkey, derive_ss2022_session_subkey, fill_random,
    sample_ss2022_padding_len, ss2022_eih_id,
};
use crate::shadowsocks_replay::{PingPongBloomFilter, SaltCheckError, Ss2022SaltReplayCache};

pub const LEGACY_AEAD_MAX_CHUNK_LEN: usize = 0x3FFF;
pub const SS2022_MAX_CHUNK_LEN: usize = 0xFFFF;
const SS2022_HDR_TYPE_CLIENT: u8 = 0x00;
const SS2022_HDR_TYPE_SERVER: u8 = 0x01;
const MAX_SS2022_INITIAL_HEADER_PAYLOAD: usize = 60_000;

/// Wire target decoded from a SOCKS5/Shadowsocks address header.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DecodedWireTarget {
    pub destination: Destination,
    pub is_domain_atyp: bool,
}

/// Parses a SOCKS5 address + port prefix from `buf`, strictly allowing ATYP `0x01`/`0x03`/`0x04`
/// and rejecting OTA flag bits (`0x10`). Does NOT allow `port == 0` unless domain is `UoT` magic.
///
/// # Errors
/// Returns `io::ErrorKind::UnexpectedEof` if `buf` is truncated, or `io::ErrorKind::InvalidData`
/// if ATYP is unsupported or the domain is empty/malformed.
pub fn parse_socks5_addr_slice(buf: &[u8]) -> io::Result<(DecodedWireTarget, usize)> {
    let (&atyp, rest) = buf.split_first().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "empty Shadowsocks address header",
        )
    })?;
    let (host, is_domain_atyp, after_host, addr_end) = match atyp {
        0x01 => {
            let Some((octets, tail)) = rest.split_first_chunk::<4>() else {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated IPv4 Shadowsocks address",
                ));
            };
            (Host::Ip(IpAddr::V4(Ipv4Addr::from(*octets))), false, tail, 5)
        }
        0x04 => {
            let Some((octets, tail)) = rest.split_first_chunk::<16>() else {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated IPv6 Shadowsocks address",
                ));
            };
            (
                Host::Ip(IpAddr::V6(Ipv6Addr::from(*octets)).to_canonical()),
                false,
                tail,
                17,
            )
        }
        0x03 => {
            let Some((&dlen_u8, after_len)) = rest.split_first() else {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated domain length",
                ));
            };
            let dlen = usize::from(dlen_u8);
            if dlen == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "empty Shadowsocks domain address",
                ));
            }
            if after_len.len() < dlen + 2 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated domain Shadowsocks address",
                ));
            }
            let Some((domain_bytes, tail)) = after_len.split_at_checked(dlen) else {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated domain Shadowsocks address",
                ));
            };
            let domain_str = std::str::from_utf8(domain_bytes).map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid UTF-8 domain in Shadowsocks address",
                )
            })?;
            if let Ok(ip) = domain_str.parse::<IpAddr>() {
                (Host::Ip(ip.to_canonical()), false, tail, 2 + dlen)
            } else {
                let domain = DomainName::new(domain_str.to_owned()).map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        "invalid domain in Shadowsocks address",
                    )
                })?;
                (Host::Domain(domain), true, tail, 2 + dlen)
            }
        }
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unsupported Shadowsocks address type (OTA or unknown ATYP rejected)",
            ));
        }
    };
    let Some((&port_bytes, _)) = after_host.split_first_chunk::<2>() else {
        let msg = match atyp {
            0x01 => "truncated IPv4 Shadowsocks address",
            0x04 => "truncated IPv6 Shadowsocks address",
            _ => "truncated domain Shadowsocks address",
        };
        return Err(io::Error::new(io::ErrorKind::UnexpectedEof, msg));
    };
    let port = u16::from_be_bytes(port_bytes);
    let total_len = addr_end + 2;
    Ok((
        DecodedWireTarget {
            destination: Destination::new(Network::Tcp, host, port),
            is_domain_atyp,
        },
        total_len,
    ))
}

/// Async version reading exact header bytes for unframed (`method: "none"`) streams.
///
/// # Errors
/// Returns an `io::Error` if reading from `reader` fails or if the decoded address is invalid.
pub async fn read_socks5_addr_async<R: AsyncRead + Unpin + ?Sized>(
    reader: &mut R,
) -> io::Result<DecodedWireTarget> {
    let mut atyp = [0u8; 1];
    reader.read_exact(&mut atyp).await?;
    let mut raw = Vec::with_capacity(264);
    raw.push(atyp[0]);
    match atyp[0] {
        0x01 => {
            let mut tail = [0u8; 4 + 2];
            reader.read_exact(&mut tail).await?;
            raw.extend_from_slice(&tail);
        }
        0x04 => {
            let mut tail = [0u8; 16 + 2];
            reader.read_exact(&mut tail).await?;
            raw.extend_from_slice(&tail);
        }
        0x03 => {
            let mut len_b = [0u8; 1];
            reader.read_exact(&mut len_b).await?;
            let dlen = usize::from(len_b[0]);
            if dlen == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "empty Shadowsocks domain address",
                ));
            }
            raw.push(len_b[0]);
            let mut tail = vec![0u8; dlen + 2];
            reader.read_exact(&mut tail).await?;
            raw.extend_from_slice(&tail);
        }
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unsupported Shadowsocks address type",
            ));
        }
    }
    let (decoded, _) = parse_socks5_addr_slice(&raw)?;
    Ok(decoded)
}

#[must_use]
pub fn is_sing_uot_domain(dest: &Destination) -> Option<bool> {
    let Host::Domain(dom) = dest.host() else {
        return None;
    };
    if dom.as_str().eq_ignore_ascii_case("sp.v2.udp-over-tcp.arpa") {
        Some(true)
    } else if dom.as_str().eq_ignore_ascii_case("sp.udp-over-tcp.arpa") {
        Some(false)
    } else {
        None
    }
}

#[must_use]
pub fn is_sing_mux_domain(dest: &Destination) -> bool {
    matches!(
        dest.host(),
        Host::Domain(dom) if dom.as_str().eq_ignore_ascii_case("sp.mux.sing-box.arpa")
    )
}

#[must_use]
pub fn is_forbidden_mux_cool_domain(dest: &Destination) -> bool {
    matches!(
        dest.host(),
        Host::Domain(dom) if dom.as_str().eq_ignore_ascii_case("v1.mux.cool")
    )
}

/// Configures immediate `SO_LINGER(0)` on a bare TCP stream to trigger TCP RST on SS-2022 failure.
pub fn apply_tcp_rst_linger(stream: &TcpStream) {
    let _ = socket2::SockRef::from(stream).set_linger(Some(Duration::ZERO));
}

/// Deterministic keyed drain on bare TCP for legacy AEAD active-probing resistance.
pub async fn deterministic_legacy_drain<R: AsyncRead + Unpin + Send>(
    reader: &mut R,
    drain_secret: &[u8],
    observed_prefix: &[u8],
    max_wait: Duration,
) {
    deterministic_legacy_drain_dyn(reader, drain_secret, observed_prefix, max_wait).await;
}

async fn deterministic_legacy_drain_dyn(
    reader: &mut (dyn AsyncRead + Unpin + Send),
    drain_secret: &[u8],
    observed_prefix: &[u8],
    max_wait: Duration,
) {
    let mut mat = Zeroizing::new(Vec::with_capacity(drain_secret.len() + observed_prefix.len()));
    mat.extend_from_slice(drain_secret);
    let prefix_sample = observed_prefix
        .split_at_checked(128)
        .map_or(observed_prefix, |(head, _)| head);
    mat.extend_from_slice(prefix_sample);
    let [d0, d1, ..] = *blake3_derive_key("weneed-ss-legacy-drain-v1", &mat);
    let target_bytes = 64usize + (usize::from(u16::from_le_bytes([d0, d1])) % 1400);
    let deadline = Instant::now() + max_wait.min(Duration::from_secs(3));
    let mut drained = 0usize;
    let mut scratch = [0u8; 512];
    while drained < target_bytes {
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        let rem = deadline.saturating_duration_since(now);
        match tokio::time::timeout(rem, reader.read(&mut scratch)).await {
            Ok(Ok(0) | Err(_)) | Err(_) => break,
            Ok(Ok(n)) => drained = drained.saturating_add(n),
        }
    }
}

/// Generates a CSPRNG salt guaranteed not to equal `forbidden`.
fn generate_distinct_salt(len: usize, forbidden: Option<&[u8]>) -> io::Result<Zeroizing<Vec<u8>>> {
    let mut salt = Zeroizing::new(vec![0u8; len]);
    loop {
        fill_random(&mut salt)?;
        if forbidden != Some(salt.as_slice()) {
            return Ok(salt);
        }
    }
}

/// Writes one AEAD chunk (`[enc_len(2B)+tag][enc_payload+tag]`) to `buf`.
fn append_aead_chunk(
    cipher: &mut ShadowsocksAeadCipher,
    payload: &[u8],
    out: &mut Vec<u8>,
) -> io::Result<()> {
    if payload.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "AEAD chunk payload cannot be empty",
        ));
    }
    let plen = u16::try_from(payload.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "AEAD chunk exceeds 65535 bytes"))?;
    let mut len_block = Vec::with_capacity(2 + AEAD_TAG_LEN);
    len_block.extend_from_slice(&plen.to_be_bytes());
    cipher.seal_next_in_place(&mut len_block)?;
    out.extend_from_slice(&len_block);

    let mut payload_block = Vec::with_capacity(payload.len() + AEAD_TAG_LEN);
    payload_block.extend_from_slice(payload);
    cipher.seal_next_in_place(&mut payload_block)?;
    out.extend_from_slice(&payload_block);
    Ok(())
}

// ============================================================================
// Client Request / Response Stream Codec
// ============================================================================

pub struct ClientStreamWriter<W> {
    io: W,
    mode: ClientWriterMode,
}

enum ClientWriterMode {
    None,
    Aead {
        cipher: ShadowsocksAeadCipher,
        max_chunk: usize,
    },
}

fn drain_cached_slice(cached: &mut Vec<u8>, offset: &mut usize, out: &mut [u8]) -> usize {
    let Some(avail) = cached.get(*offset..) else {
        cached.clear();
        *offset = 0;
        return 0;
    };
    let n = avail.len().min(out.len());
    if let (Some(dst), Some(src)) = (out.get_mut(..n), avail.get(..n)) {
        dst.copy_from_slice(src);
    }
    *offset += n;
    if *offset >= cached.len() {
        cached.clear();
        *offset = 0;
    }
    n
}

fn copy_plain_or_cache(
    plain: Vec<u8>,
    cached: &mut Vec<u8>,
    offset: &mut usize,
    out: &mut [u8],
) -> usize {
    let n = plain.len().min(out.len());
    if let (Some(dst), Some(src)) = (out.get_mut(..n), plain.get(..n)) {
        dst.copy_from_slice(src);
    }
    if n < plain.len() {
        *cached = plain;
        *offset = n;
    }
    n
}

impl<W: AsyncWrite + Unpin> ClientStreamWriter<W> {
    /// Connects at the Shadowsocks layer and immediately transmits the request header
    /// (coalescing optional `initial_payload` or SS-2022 `[1, 900]` padding so Server-First
    /// protocols never deadlock).
    ///
    /// # Errors
    /// Returns an `io::Error` if key material is missing, CSPRNG/crypto fails, target encoding
    /// fails, or writing to `io` fails.
    pub async fn connect_and_send_header(
        mut io: W,
        method: ShadowsocksMethod,
        psk_chain: &[Zeroizing<Vec<u8>>],
        target: &Destination,
        initial_payload: &[u8],
        ntp_clock: Option<&NtpClock>,
    ) -> io::Result<(Self, Option<Zeroizing<Vec<u8>>>)> {
        if method == ShadowsocksMethod::None {
            let mut wire = Vec::with_capacity(64 + initial_payload.len());
            encode_socks5_addr(&mut wire, target)?;
            wire.extend_from_slice(initial_payload);
            io.write_all(&wire).await?;
            io.flush().await?;
            return Ok((
                Self {
                    io,
                    mode: ClientWriterMode::None,
                },
                None,
            ));
        }

        let salt_len = method.salt_len();
        let req_salt = generate_distinct_salt(salt_len, None)?;

        if method.is_legacy_aead() {
            let master = psk_chain
                .first()
                .ok_or_else(|| io::Error::other("missing legacy master key"))?;
            let subkey = derive_legacy_subkey(master, &req_salt, method.key_len())?;
            let mut cipher = ShadowsocksAeadCipher::new(method, &subkey)?;

            let mut hdr_plain = Vec::with_capacity(64 + initial_payload.len());
            encode_socks5_addr(&mut hdr_plain, target)?;
            let first_take = initial_payload
                .len()
                .min(LEGACY_AEAD_MAX_CHUNK_LEN.saturating_sub(hdr_plain.len()));
            let (first_init, rest_init) = initial_payload
                .split_at_checked(first_take)
                .unwrap_or((initial_payload, &[]));
            hdr_plain.extend_from_slice(first_init);

            let mut wire = Vec::with_capacity(salt_len + hdr_plain.len() + 64 + initial_payload.len());
            wire.extend_from_slice(&req_salt);
            append_aead_chunk(&mut cipher, &hdr_plain, &mut wire)?;
            for chunk in rest_init.chunks(LEGACY_AEAD_MAX_CHUNK_LEN) {
                append_aead_chunk(&mut cipher, chunk, &mut wire)?;
            }
            io.write_all(&wire).await?;
            io.flush().await?;
            return Ok((
                Self {
                    io,
                    mode: ClientWriterMode::Aead {
                        cipher,
                        max_chunk: LEGACY_AEAD_MAX_CHUNK_LEN,
                    },
                },
                Some(req_salt),
            ));
        }

        Self::send_ss2022_header(io, method, psk_chain, req_salt, target, initial_payload, ntp_clock)
            .await
    }

    async fn send_ss2022_header(
        mut io: W,
        method: ShadowsocksMethod,
        psk_chain: &[Zeroizing<Vec<u8>>],
        req_salt: Zeroizing<Vec<u8>>,
        target: &Destination,
        initial_payload: &[u8],
        ntp_clock: Option<&NtpClock>,
    ) -> io::Result<(Self, Option<Zeroizing<Vec<u8>>>)> {
        // SS-2022 Request Header + EIH + [1, 900] padding when initial_payload.len() < 900.
        let Some(final_psk) = psk_chain.last() else {
            return Err(io::Error::other("missing SS-2022 PSK"));
        };
        let session_subkey = derive_ss2022_session_subkey(final_psk, &req_salt, method.key_len());
        let mut cipher = ShadowsocksAeadCipher::new(method, &session_subkey)?;

        let header_init_len = initial_payload.len().min(MAX_SS2022_INITIAL_HEADER_PAYLOAD);
        let (header_init, rest_init) = initial_payload
            .split_at_checked(header_init_len)
            .unwrap_or((initial_payload, &[]));
        let padding_len = if header_init.len() < MAX_SS2022_PADDING_LEN {
            sample_ss2022_padding_len()?
        } else {
            0
        };

        let mut addr_buf = Vec::with_capacity(264);
        encode_socks5_addr(&mut addr_buf, target)?;
        let var_len = addr_buf.len() + 2 + padding_len + header_init.len();
        let var_len_u16 = u16::try_from(var_len).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "SS-2022 variable header too large",
            )
        })?;
        let padding_len_u16 = u16::try_from(padding_len).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "SS-2022 padding length exceeds u16",
            )
        })?;

        let now_secs = u64::try_from(
            ntp_clock
                .map_or_else(system_now_unix_ms, NtpClock::now_unix_ms)
                .div_euclid(1000),
        )
        .map_err(|_| io::Error::other("system clock before UNIX epoch"))?;

        let mut fixed_block = Vec::with_capacity(11 + AEAD_TAG_LEN);
        fixed_block.push(SS2022_HDR_TYPE_CLIENT);
        fixed_block.extend_from_slice(&now_secs.to_be_bytes());
        fixed_block.extend_from_slice(&var_len_u16.to_be_bytes());
        cipher.seal_next_in_place(&mut fixed_block)?;

        let mut var_block = Vec::with_capacity(var_len + AEAD_TAG_LEN);
        var_block.extend_from_slice(&addr_buf);
        var_block.extend_from_slice(&padding_len_u16.to_be_bytes());
        if padding_len > 0 {
            var_block.resize(var_block.len() + padding_len, 0);
        }
        var_block.extend_from_slice(header_init);
        cipher.seal_next_in_place(&mut var_block)?;

        let eih_count = psk_chain.len().saturating_sub(1);
        let mut wire = Vec::with_capacity(
            req_salt.len() + eih_count * 16 + fixed_block.len() + var_block.len() + 128,
        );
        wire.extend_from_slice(&req_salt);
        for pair in psk_chain.windows(2) {
            if let [cur_psk, next_psk] = pair {
                let id_subkey =
                    derive_ss2022_identity_subkey(cur_psk, &req_salt, method.key_len());
                let ecb = AesEcbBlockCipher::new(&id_subkey)?;
                let next_hash = ss2022_eih_id(next_psk);
                wire.extend_from_slice(&ecb.encrypt_block(next_hash));
            }
        }
        wire.extend_from_slice(&fixed_block);
        wire.extend_from_slice(&var_block);

        for chunk in rest_init.chunks(SS2022_MAX_CHUNK_LEN) {
            append_aead_chunk(&mut cipher, chunk, &mut wire)?;
        }
        io.write_all(&wire).await?;
        io.flush().await?;

        Ok((
            Self {
                io,
                mode: ClientWriterMode::Aead {
                    cipher,
                    max_chunk: SS2022_MAX_CHUNK_LEN,
                },
            },
            Some(req_salt),
        ))
    }

    /// Encrypts and writes `data` to the underlying Shadowsocks stream.
    ///
    /// # Errors
    /// Returns an `io::Error` if AEAD sealing or writing/flushing fails.
    pub async fn write_payload(&mut self, data: &[u8]) -> io::Result<()> {
        if data.is_empty() {
            return Ok(());
        }
        match &mut self.mode {
            ClientWriterMode::None => {
                self.io.write_all(data).await?;
                self.io.flush().await
            }
            ClientWriterMode::Aead { cipher, max_chunk } => {
                let mut wire = Vec::with_capacity(data.len() + 64);
                for chunk in data.chunks(*max_chunk) {
                    append_aead_chunk(cipher, chunk, &mut wire)?;
                }
                self.io.write_all(&wire).await?;
                self.io.flush().await
            }
        }
    }

    /// Shuts down the write half of the underlying stream.
    ///
    /// # Errors
    /// Returns an `io::Error` if shutting down the underlying stream fails.
    pub async fn shutdown(&mut self) -> io::Result<()> {
        self.io.shutdown().await
    }
}

pub struct ClientStreamReader<R> {
    io: R,
    method: ShadowsocksMethod,
    psk: Zeroizing<Vec<u8>>,
    request_salt: Option<Zeroizing<Vec<u8>>>,
    response_bloom: Arc<PingPongBloomFilter>,
    ntp_clock: Option<Arc<NtpClock>>,
    cipher: Option<ShadowsocksAeadCipher>,
    handshake_done: bool,
    eof_reached: bool,
    cached: Vec<u8>,
    offset: usize,
}

impl<R: AsyncRead + Unpin> ClientStreamReader<R> {
    #[must_use]
    pub fn new(
        io: R,
        method: ShadowsocksMethod,
        psk: Zeroizing<Vec<u8>>,
        request_salt: Option<Zeroizing<Vec<u8>>>,
        response_bloom: Arc<PingPongBloomFilter>,
        ntp_clock: Option<Arc<NtpClock>>,
    ) -> Self {
        Self {
            io,
            method,
            psk,
            request_salt,
            response_bloom,
            ntp_clock,
            cipher: None,
            handshake_done: method == ShadowsocksMethod::None,
            eof_reached: false,
            cached: Vec::new(),
            offset: 0,
        }
    }

    /// Reads and decrypts payload bytes from the server response stream.
    ///
    /// # Errors
    /// Returns an `io::Error` if the response handshake, replay check, AEAD opening, or underlying
    /// stream read fails.
    pub async fn read_payload(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        if self.offset < self.cached.len() {
            return Ok(drain_cached_slice(&mut self.cached, &mut self.offset, out));
        }
        if self.eof_reached {
            return Ok(0);
        }
        if self.method == ShadowsocksMethod::None {
            let n = self.io.read(out).await?;
            if n == 0 {
                self.eof_reached = true;
            }
            return Ok(n);
        }

        if !self.handshake_done {
            if !self.read_server_handshake().await? {
                self.eof_reached = true;
                return Ok(0);
            }
            self.handshake_done = true;
            if self.offset < self.cached.len() {
                return Ok(drain_cached_slice(&mut self.cached, &mut self.offset, out));
            }
        }

        let max_chunk = if self.method.is_2022() {
            SS2022_MAX_CHUNK_LEN
        } else {
            LEGACY_AEAD_MAX_CHUNK_LEN
        };
        let cipher = self
            .cipher
            .as_mut()
            .ok_or_else(|| io::Error::other("missing Shadowsocks client response cipher"))?;
        match read_aead_chunk(&mut self.io, cipher, max_chunk).await? {
            None => {
                self.eof_reached = true;
                Ok(0)
            }
            Some(plain) => Ok(copy_plain_or_cache(
                plain,
                &mut self.cached,
                &mut self.offset,
                out,
            )),
        }
    }

    #[allow(
        clippy::too_many_lines,
        reason = "Reads and validates Shadowsocks 2022/AEAD server response salt, header, and timestamp window"
    )]
    async fn read_server_handshake(&mut self) -> io::Result<bool> {
        let salt_len = self.method.salt_len();
        let req_salt = self
            .request_salt
            .as_ref()
            .ok_or_else(|| io::Error::other("missing request salt"))?;

        let mut salt = Zeroizing::new(vec![0u8; salt_len]);
        let mut first = [0u8; 1];
        let n0 = self.io.read(&mut first).await?;
        if n0 == 0 {
            return Ok(false);
        }
        if let Some((first_slot, tail)) = salt.split_first_mut() {
            *first_slot = first[0];
            if !tail.is_empty() {
                self.io.read_exact(tail).await?;
            }
        }
        if salt.as_slice() == req_salt.as_slice() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Shadowsocks server echoed client request salt",
            ));
        }
        if !self.response_bloom.check_and_insert(&salt) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "replayed Shadowsocks server response salt",
            ));
        }

        if self.method.is_legacy_aead() {
            let subkey = derive_legacy_subkey(&self.psk, &salt, self.method.key_len())?;
            self.cipher = Some(ShadowsocksAeadCipher::new(self.method, &subkey)?);
            return Ok(true);
        }

        // SS-2022 Fixed response header: type(1) + ts(8) + req_salt(salt_len) + init_len(2)
        let fixed_plain_len = 1 + 8 + salt_len + 2;
        let mut fixed_buf = vec![0u8; fixed_plain_len + AEAD_TAG_LEN];
        self.io.read_exact(&mut fixed_buf).await?;

        let subkey = derive_ss2022_session_subkey(&self.psk, &salt, self.method.key_len());
        let mut cipher = ShadowsocksAeadCipher::new(self.method, &subkey)?;
        let plen = cipher.open_next_in_place(&mut fixed_buf)?;
        let fixed_plain = fixed_buf
            .get(..plen)
            .filter(|s| s.len() == fixed_plain_len)
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "unexpected SS-2022 response header length",
                )
            })?;
        let (&hdr_type, rest) = fixed_plain.split_first().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "unexpected SS-2022 response header length",
            )
        })?;
        if hdr_type != SS2022_HDR_TYPE_SERVER {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid SS-2022 server header type",
            ));
        }
        let (&ts_bytes, rest) = rest.split_first_chunk::<8>().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "unexpected SS-2022 response header length",
            )
        })?;
        let server_ts = u64::from_be_bytes(ts_bytes);
        let now_ms = self
            .ntp_clock
            .as_ref()
            .map_or_else(system_now_unix_ms, |c| c.now_unix_ms());
        if !Ss2022SaltReplayCache::is_timestamp_valid_at(server_ts, now_ms) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "SS-2022 server response timestamp outside ±30s window",
            ));
        }
        let (echoed_salt, rest) = rest.split_at_checked(salt_len).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "unexpected SS-2022 response header length",
            )
        })?;
        if echoed_salt != req_salt.as_slice() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "SS-2022 server response request_salt mismatch",
            ));
        }
        let (&init_len_bytes, _) = rest.split_first_chunk::<2>().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "unexpected SS-2022 response header length",
            )
        })?;
        let init_len = usize::from(u16::from_be_bytes(init_len_bytes));
        if init_len > 0 {
            let mut init_buf = vec![0u8; init_len + AEAD_TAG_LEN];
            self.io.read_exact(&mut init_buf).await?;
            let open_len = cipher.open_next_in_place(&mut init_buf)?;
            init_buf.truncate(open_len);
            self.cached = init_buf;
            self.offset = 0;
        }
        self.cipher = Some(cipher);
        Ok(true)
    }
}

async fn read_aead_chunk<R: AsyncRead + Unpin>(
    io: &mut R,
    cipher: &mut ShadowsocksAeadCipher,
    max_chunk: usize,
) -> io::Result<Option<Vec<u8>>> {
    let mut len_buf = [0u8; 2 + AEAD_TAG_LEN];
    let n0 = io.read(&mut len_buf[..1]).await?;
    if n0 == 0 {
        return Ok(None);
    }
    io.read_exact(&mut len_buf[1..]).await?;
    let dec_len = cipher.open_next_in_place(&mut len_buf)?;
    if dec_len != 2 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid AEAD length block",
        ));
    }
    let payload_len = usize::from(u16::from_be_bytes([len_buf[0], len_buf[1]]));
    if payload_len == 0 || payload_len > max_chunk {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "AEAD chunk length out of bounds",
        ));
    }
    let mut payload_buf = vec![0u8; payload_len + AEAD_TAG_LEN];
    io.read_exact(&mut payload_buf).await?;
    let plain_len = cipher.open_next_in_place(&mut payload_buf)?;
    payload_buf.truncate(plain_len);
    Ok(Some(payload_buf))
}

// ============================================================================
// Server Handshake / Body Stream Codecs
// ============================================================================

/// Outcome of reading a Shadowsocks inbound TCP request header.
pub enum ServerHandshakeOutcome {
    Session {
        account_id: Box<str>,
        user_key: Zeroizing<Vec<u8>>,
        request_salt: Option<Zeroizing<Vec<u8>>>,
        target: DecodedWireTarget,
        initial_payload: Vec<u8>,
        read_cipher: Option<ShadowsocksAeadCipher>,
    },
    Relay {
        destination_account_id: Box<str>,
        destination_name: Box<str>,
        forward_address: weneed_config_adapter::AddressPlan,
        forward_port: u16,
        request_salt: Vec<u8>,
    },
}

/// Server-side authentication key descriptor supplied by `ShadowsocksInboundRuntime`.
#[derive(Clone)]
pub struct ServerKeyCandidate {
    pub account_id: Box<str>,
    pub master_key: Zeroizing<Vec<u8>>,
}

/// Lookup callback for SS-2022 EIH (`uPSK` hash `[u8; 16]`).
pub trait ServerEihLookup: Send + Sync {
    fn lookup_user(&self, eih: &[u8; 16]) -> Option<(Box<str>, Zeroizing<Vec<u8>>)>;
}

/// Lookup callback for SS-2022 SIP023 Relay (`next_psk` hash `[u8; 16]`).
pub trait ServerRelayLookup: Send + Sync {
    #[allow(
        clippy::type_complexity,
        reason = "public SIP023 relay lookup trait returns (account_id, name, next_psk, address, port) tuple matching ShadowsocksInboundRuntime"
    )]
    fn lookup_destination(
        &self,
        eih: &[u8; 16],
    ) -> Option<(Box<str>, Box<str>, Zeroizing<Vec<u8>>, weneed_config_adapter::AddressPlan, u16)>;
}

#[derive(Debug)]
pub enum ServerHandshakeError {
    Io(io::Error),
    ReplayOrRateLimit(
        SaltCheckError,
    ),
    AuthFailed { seen_prefix: Vec<u8> },
    InvalidRequest(
        String,
    ),
}

impl From<io::Error> for ServerHandshakeError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

struct ServerHandshakeInputs<'a> {
    method: ShadowsocksMethod,
    legacy_candidates: &'a [ServerKeyCandidate],
    server_psk: Option<&'a [u8]>,
    eih_users: Option<&'a dyn ServerEihLookup>,
    relay_dests: Option<&'a dyn ServerRelayLookup>,
    ss2022_salt_cache: Option<&'a Ss2022SaltReplayCache>,
    legacy_bloom: Option<&'a PingPongBloomFilter>,
}

/// Reads and authenticates a Shadowsocks client TCP request header.
///
/// # Errors
/// Returns `ServerHandshakeError` on stream I/O failure, replay/rate-limit rejection, AEAD
/// authentication failure, or malformed client header framing.
#[allow(
    clippy::too_many_arguments,
    reason = "public server handshake entry point preserves flat parameters for inbound callers"
)]
pub async fn read_server_handshake<R: AsyncRead + Unpin + Send>(
    io: &mut R,
    method: ShadowsocksMethod,
    legacy_candidates: &[ServerKeyCandidate],
    server_psk: Option<&[u8]>,
    eih_users: Option<&dyn ServerEihLookup>,
    relay_dests: Option<&dyn ServerRelayLookup>,
    ss2022_salt_cache: Option<&Ss2022SaltReplayCache>,
    legacy_bloom: Option<&PingPongBloomFilter>,
) -> Result<ServerHandshakeOutcome, ServerHandshakeError> {
    let inputs = ServerHandshakeInputs {
        method,
        legacy_candidates,
        server_psk,
        eih_users,
        relay_dests,
        ss2022_salt_cache,
        legacy_bloom,
    };
    read_server_handshake_dyn(io, &inputs).await
}

async fn read_server_handshake_dyn(
    io: &mut (dyn AsyncRead + Unpin + Send),
    inputs: &ServerHandshakeInputs<'_>,
) -> Result<ServerHandshakeOutcome, ServerHandshakeError> {
    if inputs.method == ShadowsocksMethod::None {
        let target = read_socks5_addr_async(io).await?;
        let account_id = inputs
            .legacy_candidates
            .first()
            .map_or_else(|| "shadowsocks:none".into(), |c| c.account_id.clone());
        return Ok(ServerHandshakeOutcome::Session {
            account_id,
            user_key: Zeroizing::new(Vec::new()),
            request_salt: None,
            target,
            initial_payload: Vec::new(),
            read_cipher: None,
        });
    }

    let salt_len = inputs.method.salt_len();
    let mut salt = Zeroizing::new(vec![0u8; salt_len]);
    io.read_exact(&mut salt).await?;
    let seen_prefix = salt.to_vec();

    if inputs.method.is_legacy_aead() {
        return read_legacy_server_handshake(io, inputs, salt, seen_prefix).await;
    }
    if let Some(relays) = inputs.relay_dests {
        return read_ss2022_relay_handshake(io, inputs.method, inputs.server_psk, relays, salt, seen_prefix)
            .await;
    }
    read_ss2022_server_handshake(io, inputs, salt, seen_prefix).await
}

async fn read_legacy_server_handshake(
    io: &mut (dyn AsyncRead + Unpin + Send),
    inputs: &ServerHandshakeInputs<'_>,
    salt: Zeroizing<Vec<u8>>,
    mut seen_prefix: Vec<u8>,
) -> Result<ServerHandshakeOutcome, ServerHandshakeError> {
    if let Some(bloom) = inputs.legacy_bloom
        && bloom.contains(&salt)
    {
        return Err(ServerHandshakeError::AuthFailed { seen_prefix });
    }

    let mut len_cipher = [0u8; 2 + AEAD_TAG_LEN];
    io.read_exact(&mut len_cipher).await?;
    seen_prefix.extend_from_slice(&len_cipher);

    let mut matched = None;
    for cand in inputs.legacy_candidates {
        let subkey = derive_legacy_subkey(&cand.master_key, &salt, inputs.method.key_len())?;
        let mut cipher = ShadowsocksAeadCipher::new(inputs.method, &subkey)?;
        let mut try_len = len_cipher;
        if cipher.open_next_in_place(&mut try_len).is_ok() {
            let plen = usize::from(u16::from_be_bytes([try_len[0], try_len[1]]));
            if plen == 0 || plen > LEGACY_AEAD_MAX_CHUNK_LEN {
                return Err(ServerHandshakeError::AuthFailed { seen_prefix });
            }
            matched = Some((cand, cipher, plen));
            break;
        }
    }

    let Some((cand, mut cipher, plen)) = matched else {
        return Err(ServerHandshakeError::AuthFailed { seen_prefix });
    };

    let mut payload_buf = vec![0u8; plen + AEAD_TAG_LEN];
    io.read_exact(&mut payload_buf).await?;
    let sample = payload_buf
        .split_at_checked(64)
        .map_or(payload_buf.as_slice(), |(head, _)| head);
    seen_prefix.extend_from_slice(sample);
    let Ok(dec_len) = cipher.open_next_in_place(&mut payload_buf) else {
        return Err(ServerHandshakeError::AuthFailed { seen_prefix });
    };
    payload_buf.truncate(dec_len);

    // Register salt only AFTER first chunk authenticated cleanly!
    if let Some(bloom) = inputs.legacy_bloom
        && !bloom.check_and_insert(&salt)
    {
        return Err(ServerHandshakeError::AuthFailed { seen_prefix });
    }

    let (target, addr_len) = parse_socks5_addr_slice(&payload_buf)
        .map_err(|e| ServerHandshakeError::InvalidRequest(e.to_string()))?;
    let initial_payload = payload_buf.get(addr_len..).unwrap_or_default().to_vec();

    Ok(ServerHandshakeOutcome::Session {
        account_id: cand.account_id.clone(),
        user_key: cand.master_key.clone(),
        request_salt: Some(salt),
        target,
        initial_payload,
        read_cipher: Some(cipher),
    })
}

async fn read_ss2022_relay_handshake(
    io: &mut (dyn AsyncRead + Unpin + Send),
    method: ShadowsocksMethod,
    server_psk: Option<&[u8]>,
    relays: &dyn ServerRelayLookup,
    salt: Zeroizing<Vec<u8>>,
    mut seen_prefix: Vec<u8>,
) -> Result<ServerHandshakeOutcome, ServerHandshakeError> {
    let server_psk = server_psk.ok_or_else(|| {
        ServerHandshakeError::InvalidRequest("missing serverPassword for relay".to_owned())
    })?;
    let mut eih = [0u8; 16];
    io.read_exact(&mut eih).await?;
    seen_prefix.extend_from_slice(&eih);

    let id_subkey = derive_ss2022_identity_subkey(server_psk, &salt, method.key_len());
    let ecb = AesEcbBlockCipher::new(&id_subkey)?;
    let next_eih_id = ecb.decrypt_block(eih);

    let Some((account_id, name, _next_psk, addr, port)) = relays.lookup_destination(&next_eih_id)
    else {
        return Err(ServerHandshakeError::AuthFailed { seen_prefix });
    };
    Ok(ServerHandshakeOutcome::Relay {
        destination_account_id: account_id,
        destination_name: name,
        forward_address: addr,
        forward_port: port,
        request_salt: salt.to_vec(),
    })
}

async fn read_ss2022_server_handshake(
    io: &mut (dyn AsyncRead + Unpin + Send),
    inputs: &ServerHandshakeInputs<'_>,
    salt: Zeroizing<Vec<u8>>,
    mut seen_prefix: Vec<u8>,
) -> Result<ServerHandshakeOutcome, ServerHandshakeError> {
    // SS-2022 Non-Relay Server: Precheck replay cache BEFORE decryption, insert ONLY AFTER!
    let cache = inputs.ss2022_salt_cache.ok_or_else(|| {
        ServerHandshakeError::InvalidRequest("missing SS-2022 salt replay cache".to_owned())
    })?;
    let now_ms = cache
        .precheck(&salt)
        .map_err(ServerHandshakeError::ReplayOrRateLimit)?;

    let (account_id, active_psk) = if let Some(users) = inputs.eih_users {
        let server_psk = inputs.server_psk.ok_or_else(|| {
            ServerHandshakeError::InvalidRequest("missing serverPassword".to_owned())
        })?;
        let mut eih = [0u8; 16];
        io.read_exact(&mut eih).await?;
        seen_prefix.extend_from_slice(&eih);

        let id_subkey = derive_ss2022_identity_subkey(server_psk, &salt, inputs.method.key_len());
        let ecb = AesEcbBlockCipher::new(&id_subkey)?;
        let user_eih_id = ecb.decrypt_block(eih);
        let Some((aid, upsk)) = users.lookup_user(&user_eih_id) else {
            return Err(ServerHandshakeError::AuthFailed { seen_prefix });
        };
        (aid, upsk)
    } else {
        let Some(single) = inputs.legacy_candidates.first() else {
            return Err(ServerHandshakeError::AuthFailed { seen_prefix });
        };
        (single.account_id.clone(), single.master_key.clone())
    };

    let subkey = derive_ss2022_session_subkey(&active_psk, &salt, inputs.method.key_len());
    let mut cipher = ShadowsocksAeadCipher::new(inputs.method, &subkey)?;

    // Fixed header: 1B type + 8B ts + 2B var_len = 11B (+ 16B tag = 27B)
    let mut fixed_buf = [0u8; 11 + AEAD_TAG_LEN];
    io.read_exact(&mut fixed_buf).await?;
    seen_prefix.extend_from_slice(&fixed_buf);
    match cipher.open_next_in_place(&mut fixed_buf) {
        Ok(11) => {}
        _ => return Err(ServerHandshakeError::AuthFailed { seen_prefix }),
    }

    let [hdr_type, t0, t1, t2, t3, t4, t5, t6, t7, v0, v1, ..] = fixed_buf;
    if hdr_type != SS2022_HDR_TYPE_CLIENT {
        return Err(ServerHandshakeError::InvalidRequest(
            "invalid SS-2022 client header type".to_owned(),
        ));
    }
    let client_ts = u64::from_be_bytes([t0, t1, t2, t3, t4, t5, t6, t7]);
    if !Ss2022SaltReplayCache::is_timestamp_valid_at(client_ts, now_ms) {
        return Err(ServerHandshakeError::InvalidRequest(
            "SS-2022 client timestamp outside ±30s window".to_owned(),
        ));
    }
    let var_len = usize::from(u16::from_be_bytes([v0, v1]));
    if var_len < 9 {
        return Err(ServerHandshakeError::InvalidRequest(
            "SS-2022 variable header too short".to_owned(),
        ));
    }

    let mut var_buf = vec![0u8; var_len + AEAD_TAG_LEN];
    io.read_exact(&mut var_buf).await?;
    let Ok(var_dec_len) = cipher.open_next_in_place(&mut var_buf) else {
        return Err(ServerHandshakeError::AuthFailed { seen_prefix });
    };
    var_buf.truncate(var_dec_len);

    let (target, addr_len) = parse_socks5_addr_slice(&var_buf)
        .map_err(|e| ServerHandshakeError::InvalidRequest(e.to_string()))?;
    let after_addr = var_buf.get(addr_len..).ok_or_else(|| {
        ServerHandshakeError::InvalidRequest("missing SS-2022 padding length".to_owned())
    })?;
    let Some((&pad_bytes, after_pad_len)) = after_addr.split_first_chunk::<2>() else {
        return Err(ServerHandshakeError::InvalidRequest(
            "missing SS-2022 padding length".to_owned(),
        ));
    };
    let pad_len = usize::from(u16::from_be_bytes(pad_bytes));
    if pad_len > MAX_SS2022_PADDING_LEN {
        return Err(ServerHandshakeError::InvalidRequest(
            "SS-2022 padding length exceeds 900".to_owned(),
        ));
    }
    let initial_slice = after_pad_len.get(pad_len..).ok_or_else(|| {
        ServerHandshakeError::InvalidRequest(
            "SS-2022 variable header truncated within padding".to_owned(),
        )
    })?;
    let initial_payload = initial_slice.to_vec();
    if pad_len == 0 && initial_payload.is_empty() {
        return Err(ServerHandshakeError::InvalidRequest(
            "SS-2022 request rejected: padding_len == 0 and initial_payload is empty".to_owned(),
        ));
    }

    // Authenticated! Insert request salt into 61s Fail-Closed replay cache NOW.
    cache
        .insert_verified(&salt)
        .map_err(ServerHandshakeError::ReplayOrRateLimit)?;

    Ok(ServerHandshakeOutcome::Session {
        account_id,
        user_key: active_psk,
        request_salt: Some(salt),
        target,
        initial_payload,
        read_cipher: Some(cipher),
    })
}

/// Combined server post-handshake stream implementing `AsyncRead` and `AsyncWrite`.
pub struct ServerStreamReader<R> {
    io: R,
    method: ShadowsocksMethod,
    cipher: Option<ShadowsocksAeadCipher>,
    cached: Vec<u8>,
    offset: usize,
    eof: bool,
}

impl<R: AsyncRead + Unpin> ServerStreamReader<R> {
    #[must_use]
    pub fn new(
        io: R,
        method: ShadowsocksMethod,
        cipher: Option<ShadowsocksAeadCipher>,
        initial_payload: Vec<u8>,
    ) -> Self {
        Self {
            io,
            method,
            cipher,
            cached: initial_payload,
            offset: 0,
            eof: false,
        }
    }

    /// Reads and decrypts client payload bytes from the stream.
    ///
    /// # Errors
    /// Returns an `io::Error` if the read cipher is missing, AEAD authentication fails, or reading
    /// from the underlying stream fails.
    pub async fn read_payload(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        if self.offset < self.cached.len() {
            return Ok(drain_cached_slice(&mut self.cached, &mut self.offset, out));
        }
        if self.eof {
            return Ok(0);
        }
        if self.method == ShadowsocksMethod::None {
            let n = self.io.read(out).await?;
            if n == 0 {
                self.eof = true;
            }
            return Ok(n);
        }
        let max_chunk = if self.method.is_2022() {
            SS2022_MAX_CHUNK_LEN
        } else {
            LEGACY_AEAD_MAX_CHUNK_LEN
        };
        let cipher = self
            .cipher
            .as_mut()
            .ok_or_else(|| io::Error::other("missing server read cipher"))?;
        match read_aead_chunk(&mut self.io, cipher, max_chunk).await? {
            None => {
                self.eof = true;
                Ok(0)
            }
            Some(plain) => Ok(copy_plain_or_cache(
                plain,
                &mut self.cached,
                &mut self.offset,
                out,
            )),
        }
    }
}

pub struct ServerStreamWriter<W> {
    io: W,
    method: ShadowsocksMethod,
    psk: Zeroizing<Vec<u8>>,
    request_salt: Option<Zeroizing<Vec<u8>>>,
    ntp_clock: Option<Arc<NtpClock>>,
    cipher: Option<ShadowsocksAeadCipher>,
}

impl<W: AsyncWrite + Unpin> ServerStreamWriter<W> {
    #[must_use]
    pub fn new(
        io: W,
        method: ShadowsocksMethod,
        psk: Zeroizing<Vec<u8>>,
        request_salt: Option<Zeroizing<Vec<u8>>>,
        ntp_clock: Option<Arc<NtpClock>>,
    ) -> Self {
        Self {
            io,
            method,
            psk,
            request_salt,
            ntp_clock,
            cipher: None,
        }
    }

    /// Lazily emits the Shadowsocks response header on the first write and seals `data`.
    ///
    /// # Errors
    /// Returns an `io::Error` if salt generation, key derivation, AEAD sealing, or stream I/O fails.
    pub async fn write_payload(&mut self, data: &[u8]) -> io::Result<()> {
        if data.is_empty() {
            return Ok(());
        }
        if self.method == ShadowsocksMethod::None {
            self.io.write_all(data).await?;
            return self.io.flush().await;
        }
        let max_chunk = if self.method.is_2022() {
            SS2022_MAX_CHUNK_LEN
        } else {
            LEGACY_AEAD_MAX_CHUNK_LEN
        };
        let mut wire = Vec::with_capacity(data.len() + 128);
        let mut rest = data;
        let cipher = if let Some(cipher) = self.cipher.as_mut() {
            cipher
        } else {
            let salt_len = self.method.salt_len();
            let req_salt = self.request_salt.as_deref().map(Vec::as_slice);
            let resp_salt = generate_distinct_salt(salt_len, req_salt)?;
            wire.extend_from_slice(&resp_salt);

            let initialized = if self.method.is_legacy_aead() {
                let subkey = derive_legacy_subkey(&self.psk, &resp_salt, self.method.key_len())?;
                ShadowsocksAeadCipher::new(self.method, &subkey)?
            } else {
                let req_salt = req_salt.ok_or_else(|| io::Error::other("missing request salt"))?;
                let subkey =
                    derive_ss2022_session_subkey(&self.psk, &resp_salt, self.method.key_len());
                let mut c = ShadowsocksAeadCipher::new(self.method, &subkey)?;
                let first_len = rest.len().min(SS2022_MAX_CHUNK_LEN);
                let (first_slice, tail) = rest.split_at_checked(first_len).unwrap_or((rest, &[]));
                rest = tail;

                let now_secs = u64::try_from(
                    self.ntp_clock
                        .as_ref()
                        .map_or_else(system_now_unix_ms, |clk| clk.now_unix_ms())
                        .div_euclid(1000),
                )
                .map_err(|_| io::Error::other("system clock before UNIX epoch"))?;
                let first_len_u16 = u16::try_from(first_slice.len()).map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "SS-2022 initial response payload exceeds u16",
                    )
                })?;

                let fixed_len = 1 + 8 + salt_len + 2;
                let mut fixed_hdr = Vec::with_capacity(fixed_len + AEAD_TAG_LEN);
                fixed_hdr.push(SS2022_HDR_TYPE_SERVER);
                fixed_hdr.extend_from_slice(&now_secs.to_be_bytes());
                fixed_hdr.extend_from_slice(req_salt);
                fixed_hdr.extend_from_slice(&first_len_u16.to_be_bytes());
                c.seal_next_in_place(&mut fixed_hdr)?;
                wire.extend_from_slice(&fixed_hdr);

                if !first_slice.is_empty() {
                    let mut init_chunk = Vec::with_capacity(first_slice.len() + AEAD_TAG_LEN);
                    init_chunk.extend_from_slice(first_slice);
                    c.seal_next_in_place(&mut init_chunk)?;
                    wire.extend_from_slice(&init_chunk);
                }
                c
            };
            self.cipher.insert(initialized)
        };

        for chunk in rest.chunks(max_chunk) {
            append_aead_chunk(cipher, chunk, &mut wire)?;
        }
        self.io.write_all(&wire).await?;
        self.io.flush().await
    }

    /// Shuts down the write half of the underlying stream.
    ///
    /// # Errors
    /// Returns an `io::Error` if shutting down the underlying stream fails.
    pub async fn shutdown(&mut self) -> io::Result<()> {
        self.io.shutdown().await
    }
}

#[cfg(feature = "udp-relay")]
impl<R: AsyncRead + Unpin> crate::anytls_uot::UotAsyncRead for ClientStreamReader<R> {
    async fn uot_read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.read_payload(buf).await
    }
}

#[cfg(feature = "udp-relay")]
impl<W: AsyncWrite + Unpin> crate::anytls_uot::UotAsyncWrite for ClientStreamWriter<W> {
    async fn uot_write_all(&mut self, buf: &[u8]) -> io::Result<()> {
        self.write_payload(buf).await
    }

    async fn uot_close(&mut self) -> io::Result<()> {
        self.shutdown().await
    }
}

/// Runs both duplex bridge halves inside a single Tokio task so carrier drivers (such as
/// `legacy_http::h2_stream::ClientIo`) never lose their socket read waker across tasks.
fn spawn_duplex_tasks<F1, F2>(r2w: F1, w2r: F2)
where
    F1: std::future::Future<Output = ()> + Send + 'static,
    F2: std::future::Future<Output = ()> + Send + 'static,
{
    tokio::spawn(async move {
        let mut r_done = false;
        let mut w_done = false;
        tokio::pin!(r2w, w2r);
        while !r_done || !w_done {
            tokio::select! {
                () = &mut r2w, if !r_done => {
                    r_done = true;
                }
                () = &mut w2r, if !w_done => {
                    w_done = true;
                }
            }
        }
    });
}

pub fn spawn_client_duplex_bridge<R, W>(
    mut reader: ClientStreamReader<R>,
    mut writer: ClientStreamWriter<W>,
) -> tokio::io::DuplexStream
where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    let (client_side, server_side) = tokio::io::duplex(64 * 1024);
    let (mut bridge_rd, mut bridge_wr) = tokio::io::split(server_side);
    let cancel = weneed_reality_server_flight::CancellationToken::new();
    let rd_cancel = cancel.clone();
    let r2w = async move {
        let mut buf = vec![0u8; 32 * 1024];
        loop {
            tokio::select! {
                biased;
                () = rd_cancel.cancelled() => break,
                res = reader.read_payload(&mut buf) => match res {
                    Ok(0) => {
                        let _ = bridge_wr.shutdown().await;
                        break;
                    }
                    Ok(n) => {
                        let Some(slice) = buf.get(..n) else {
                            rd_cancel.cancel();
                            break;
                        };
                        if bridge_wr.write_all(slice).await.is_err() {
                            rd_cancel.cancel();
                            break;
                        }
                    }
                    Err(_) => {
                        rd_cancel.cancel();
                        break;
                    }
                }
            }
        }
    };
    let w2r = async move {
        let mut buf = vec![0u8; 32 * 1024];
        loop {
            tokio::select! {
                biased;
                () = cancel.cancelled() => break,
                res = bridge_rd.read(&mut buf) => match res {
                    Ok(0) => {
                        let _ = writer.shutdown().await;
                        break;
                    }
                    Ok(n) => {
                        let Some(slice) = buf.get(..n) else {
                            cancel.cancel();
                            break;
                        };
                        if writer.write_payload(slice).await.is_err() {
                            cancel.cancel();
                            break;
                        }
                    }
                    Err(_) => {
                        cancel.cancel();
                        break;
                    }
                }
            }
        }
    };
    spawn_duplex_tasks(r2w, w2r);
    client_side
}

pub fn spawn_server_duplex_bridge<R, W>(
    mut reader: ServerStreamReader<R>,
    mut writer: ServerStreamWriter<W>,
) -> tokio::io::DuplexStream
where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    let (app_side, ss_side) = tokio::io::duplex(64 * 1024);
    let (mut bridge_rd, mut bridge_wr) = tokio::io::split(ss_side);
    let cancel = weneed_reality_server_flight::CancellationToken::new();
    let rd_cancel = cancel.clone();
    let r2w = async move {
        let mut buf = vec![0u8; 32 * 1024];
        loop {
            tokio::select! {
                biased;
                () = rd_cancel.cancelled() => break,
                res = reader.read_payload(&mut buf) => match res {
                    Ok(0) => {
                        let _ = bridge_wr.shutdown().await;
                        break;
                    }
                    Ok(n) => {
                        let Some(slice) = buf.get(..n) else {
                            rd_cancel.cancel();
                            break;
                        };
                        if bridge_wr.write_all(slice).await.is_err() {
                            rd_cancel.cancel();
                            break;
                        }
                    }
                    Err(_) => {
                        rd_cancel.cancel();
                        break;
                    }
                }
            }
        }
    };
    let w2r = async move {
        let mut buf = vec![0u8; 32 * 1024];
        loop {
            tokio::select! {
                biased;
                () = cancel.cancelled() => break,
                res = bridge_rd.read(&mut buf) => match res {
                    Ok(0) => {
                        let _ = writer.shutdown().await;
                        break;
                    }
                    Ok(n) => {
                        let Some(slice) = buf.get(..n) else {
                            cancel.cancel();
                            break;
                        };
                        if writer.write_payload(slice).await.is_err() {
                            cancel.cancel();
                            break;
                        }
                    }
                    Err(_) => {
                        cancel.cancel();
                        break;
                    }
                }
            }
        }
    };
    spawn_duplex_tasks(r2w, w2r);
    app_side
}
