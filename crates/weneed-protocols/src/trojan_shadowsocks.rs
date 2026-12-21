#![forbid(unsafe_code)]
// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause


//! Native Trojan-Go secondary Shadowsocks AEAD stream wrapper.
//!
//! Implements SIP004/AEAD stream framing (`aes-128-gcm`, `aes-256-gcm`,
//! `chacha20-ietf-poly1305`) using `aws-lc-rs` HKDF-SHA1 (`"ss-subkey"`) and a
//! self-contained safe RFC 1321 MD5 `EVP_BytesToKey` key derivation so no
//! workspace `Cargo.toml` / `Cargo.lock` drift is introduced (`zero_drift`).

use std::fmt;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use aws_lc_rs::aead::{
    AES_128_GCM, AES_256_GCM, Aad, Algorithm, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey,
};
use aws_lc_rs::hkdf::{HKDF_SHA1_FOR_LEGACY_USE_ONLY, Salt};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use weneed_config_adapter::{TrojanShadowsocksCipher, TrojanShadowsocksPlan};
use zeroize::Zeroizing;

const MAX_SS_CHUNK_LEN: usize = 0x3FFF;
const SS_TAG_LEN: usize = 16;
const SS_LEN_CHUNK_LEN: usize = 2 + SS_TAG_LEN;
const SS_MAX_SALT_LEN: usize = 32;
const SS_SUBKEY_INFO: &[u8] = b"ss-subkey";

/// Self-contained RFC 1321 MD5 digest for legacy `EVP_BytesToKey` compatibility only.
fn md5_digest(input: &[u8]) -> [u8; 16] {
    #[rustfmt::skip]
    const K: [u32; 64] = [
        0xd76a_a478, 0xe8c7_b756, 0x2420_70db, 0xc1bd_ceee,
        0xf57c_0faf, 0x4787_c62a, 0xa830_4613, 0xfd46_9501,
        0x6980_98d8, 0x8b44_f7af, 0xffff_5bb1, 0x895c_d7be,
        0x6b90_1122, 0xfd98_7193, 0xa679_438e, 0x49b4_0821,
        0xf61e_2562, 0xc040_b340, 0x265e_5a51, 0xe9b6_c7aa,
        0xd62f_105d, 0x0244_1453, 0xd8a1_e681, 0xe7d3_fbc8,
        0x21e1_cde6, 0xc337_07d6, 0xf4d5_0d87, 0x455a_14ed,
        0xa9e3_e905, 0xfcef_a3f8, 0x676f_02d9, 0x8d2a_4c8a,
        0xfffa_3942, 0x8771_f681, 0x6d9d_6122, 0xfde5_380c,
        0xa4be_ea44, 0x4bde_cfa9, 0xf6bb_4b60, 0xbebf_bc70,
        0x289b_7ec6, 0xeaa1_27fa, 0xd4ef_3085, 0x0488_1d05,
        0xd9d4_d039, 0xe6db_99e5, 0x1fa2_7cf8, 0xc4ac_5665,
        0xf429_2244, 0x432a_ff97, 0xab94_23a7, 0xfc93_a039,
        0x655b_59c3, 0x8f0c_cc92, 0xffef_f47d, 0x8584_5dd1,
        0x6fa8_7e4f, 0xfe2c_e6e0, 0xa301_4314, 0x4e08_11a1,
        0xf753_7e82, 0xbd3a_f235, 0x2ad7_d2bb, 0xeb86_d391,
    ];
    #[rustfmt::skip]
    const SHIFTS: [u32; 64] = [
        7, 12, 17, 22,  7, 12, 17, 22,  7, 12, 17, 22,  7, 12, 17, 22,
        5,  9, 14, 20,  5,  9, 14, 20,  5,  9, 14, 20,  5,  9, 14, 20,
        4, 11, 16, 23,  4, 11, 16, 23,  4, 11, 16, 23,  4, 11, 16, 23,
        6, 10, 15, 21,  6, 10, 15, 21,  6, 10, 15, 21,  6, 10, 15, 21,
    ];

    let bit_len = (input.len() as u64).wrapping_mul(8);
    let mut padded = input.to_vec();
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_le_bytes());

    let mut a0: u32 = 0x6745_2301;
    let mut b0: u32 = 0xefcd_ab89;
    let mut c0: u32 = 0x98ba_dcfe;
    let mut d0: u32 = 0x1032_5476;

    let (blocks, _) = padded.as_chunks::<64>();
    for block in blocks {
        let mut words = [0u32; 16];
        let (word_bytes, _) = block.as_chunks::<4>();
        for (dst, &bytes) in words.iter_mut().zip(word_bytes) {
            *dst = u32::from_le_bytes(bytes);
        }
        let mut a = a0;
        let mut b = b0;
        let mut c = c0;
        let mut d = d0;
        for (round, (&k_val, &shift)) in K.iter().zip(SHIFTS.iter()).enumerate() {
            let (func, msg_idx) = match round {
                0..=15 => ((b & c) | ((!b) & d), round),
                16..=31 => ((d & b) | ((!d) & c), (5 * round + 1) % 16),
                32..=47 => (b ^ c ^ d, (3 * round + 5) % 16),
                _ => (c ^ (b | (!d)), (7 * round) % 16),
            };
            let temp = d;
            d = c;
            c = b;
            let word = words.get(msg_idx).copied().unwrap_or(0);
            let sum = a.wrapping_add(func).wrapping_add(k_val).wrapping_add(word);
            b = b.wrapping_add(sum.rotate_left(shift));
            a = temp;
        }
        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }

    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&a0.to_le_bytes());
    out[4..8].copy_from_slice(&b0.to_le_bytes());
    out[8..12].copy_from_slice(&c0.to_le_bytes());
    out[12..16].copy_from_slice(&d0.to_le_bytes());
    out
}

fn evp_bytes_to_key(password: &[u8], key_len: usize) -> Zeroizing<Vec<u8>> {
    let mut derived = Zeroizing::new(Vec::with_capacity(key_len + 16));
    let mut block = Zeroizing::new([0u8; 16]);
    let mut has_prev = false;
    while derived.len() < key_len {
        let mut msg = Zeroizing::new(Vec::with_capacity(16 + password.len()));
        if has_prev {
            msg.extend_from_slice(block.as_ref());
        }
        msg.extend_from_slice(password);
        *block = md5_digest(&msg);
        derived.extend_from_slice(block.as_ref());
        has_prev = true;
    }
    derived.truncate(key_len);
    derived
}

const fn aead_algorithm(cipher: TrojanShadowsocksCipher) -> &'static Algorithm {
    match cipher {
        TrojanShadowsocksCipher::Aes128Gcm => &AES_128_GCM,
        TrojanShadowsocksCipher::Aes256Gcm => &AES_256_GCM,
        TrojanShadowsocksCipher::ChaCha20Poly1305 => &CHACHA20_POLY1305,
    }
}

fn derive_subkey(
    cipher: TrojanShadowsocksCipher,
    master_key: &[u8],
    salt: &[u8],
) -> io::Result<LessSafeKey> {
    let alg = aead_algorithm(cipher);
    let hkdf_salt = Salt::new(HKDF_SHA1_FOR_LEGACY_USE_ONLY, salt);
    let prk = hkdf_salt.extract(master_key);
    let okm = prk
        .expand(&[SS_SUBKEY_INFO], alg)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "ss-subkey HKDF expand failed"))?;
    let mut raw_key = Zeroizing::new(vec![0u8; cipher.key_len()]);
    okm.fill(raw_key.as_mut())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "ss-subkey HKDF fill failed"))?;
    let unbound = UnboundKey::new(alg, &raw_key)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "ss AEAD key init failed"))?;
    Ok(LessSafeKey::new(unbound))
}

fn increment_nonce_le(nonce: &mut [u8; 12]) {
    for byte in nonce {
        *byte = byte.wrapping_add(1);
        if *byte != 0 {
            break;
        }
    }
}

enum ReadPhase {
    NeedSalt { filled: usize, buf: [u8; SS_MAX_SALT_LEN] },
    NeedLen { filled: usize, buf: [u8; SS_LEN_CHUNK_LEN] },
    NeedPayload { total: usize, filled: usize, buf: Vec<u8> },
    ReadyPlain { off: usize, len: usize, buf: Vec<u8> },
}

/// Encrypted Trojan-Go secondary Shadowsocks AEAD carrier wrapper.
pub struct ShadowsocksAeadStream<IO> {
    inner: IO,
    cipher: TrojanShadowsocksCipher,
    master_key: Zeroizing<Vec<u8>>,
    read_phase: ReadPhase,
    read_key: Option<LessSafeKey>,
    read_nonce: [u8; 12],
    read_eof: bool,
    write_key: Option<LessSafeKey>,
    write_nonce: [u8; 12],
    write_buf: Vec<u8>,
    write_pos: usize,
    drain: weneed_platform_net::buffered_write::DrainState,
}

impl<IO> weneed_platform_net::RecordPlaintextBudget for ShadowsocksAeadStream<IO> {}

impl<IO> fmt::Debug for ShadowsocksAeadStream<IO> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ShadowsocksAeadStream")
            .field("cipher", &self.cipher)
            .finish_non_exhaustive()
    }
}

impl<IO> ShadowsocksAeadStream<IO> {
    pub fn new(inner: IO, plan: &TrojanShadowsocksPlan) -> Self {
        Self::new_with_parts(inner, plan.method(), plan.password())
    }

    pub fn new_with_parts(
        inner: IO,
        cipher: TrojanShadowsocksCipher,
        password: &str,
    ) -> Self {
        let master_key = evp_bytes_to_key(password.as_bytes(), cipher.key_len());
        Self {
            inner,
            cipher,
            master_key,
            read_phase: ReadPhase::NeedSalt {
                filled: 0,
                buf: [0u8; SS_MAX_SALT_LEN],
            },
            read_key: None,
            read_nonce: [0u8; 12],
            read_eof: false,
            write_key: None,
            write_nonce: [0u8; 12],
            write_buf: Vec::new(),
            write_pos: 0,
            drain: weneed_platform_net::buffered_write::DrainState::default(),
        }
    }

    pub fn get_ref(&self) -> &IO {
        &self.inner
    }

    pub fn get_mut(&mut self) -> &mut IO {
        &mut self.inner
    }

    fn drain_write_buf(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>>
    where
        IO: AsyncWrite + Unpin,
    {
        self.drain.check()?;
        let result = self.poll_ciphertext(cx);
        self.drain.finish(cx, result)
    }

    fn poll_ciphertext(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>>
    where
        IO: AsyncWrite + Unpin,
    {
        while let Some(remaining) = self.write_buf.get(self.write_pos..) {
            if remaining.is_empty() {
                break;
            }
            let n = ready!(Pin::new(&mut self.inner).poll_write(cx, remaining))?;
            if n == 0 {
                return Poll::Ready(Err(io::Error::from(io::ErrorKind::WriteZero)));
            }
            self.write_pos += n;
        }
        self.write_buf.clear();
        self.write_pos = 0;
        Poll::Ready(Ok(()))
    }

    fn poll_read_salt(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<bool>>
    where
        IO: AsyncRead + Unpin,
    {
        if self.read_eof {
            return Poll::Ready(Ok(true));
        }
        let salt_len = self.cipher.salt_len();
        let ReadPhase::NeedSalt { filled, buf: salt_buf } = &mut self.read_phase else {
            return Poll::Ready(Ok(false));
        };
        let Some(dst) = salt_buf.get_mut(*filled..salt_len) else {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid Shadowsocks salt read state",
            )));
        };
        let mut rb = ReadBuf::new(dst);
        ready!(Pin::new(&mut self.inner).poll_read(cx, &mut rb))?;
        let read_now = rb.filled().len();
        if read_now == 0 {
            if *filled == 0 {
                self.read_eof = true;
                return Poll::Ready(Ok(true));
            }
            return Poll::Ready(Err(io::Error::from(io::ErrorKind::UnexpectedEof)));
        }
        *filled += read_now;
        if *filled == salt_len {
            let Some(salt_slice) = salt_buf.get(..salt_len) else {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid Shadowsocks salt slice",
                )));
            };
            let key = derive_subkey(self.cipher, &self.master_key, salt_slice)?;
            self.read_key = Some(key);
            self.read_nonce = [0u8; 12];
            self.read_phase = ReadPhase::NeedLen {
                filled: 0,
                buf: [0u8; SS_LEN_CHUNK_LEN],
            };
        }
        Poll::Ready(Ok(false))
    }

    fn poll_read_len(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<bool>>
    where
        IO: AsyncRead + Unpin,
    {
        if self.read_eof {
            return Poll::Ready(Ok(true));
        }
        let ReadPhase::NeedLen { filled, buf: len_buf } = &mut self.read_phase else {
            return Poll::Ready(Ok(false));
        };
        let Some(dst) = len_buf.get_mut(*filled..SS_LEN_CHUNK_LEN) else {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid Shadowsocks length read state",
            )));
        };
        let mut rb = ReadBuf::new(dst);
        ready!(Pin::new(&mut self.inner).poll_read(cx, &mut rb))?;
        let read_now = rb.filled().len();
        if read_now == 0 {
            if *filled == 0 {
                self.read_eof = true;
                return Poll::Ready(Ok(true));
            }
            return Poll::Ready(Err(io::Error::from(io::ErrorKind::UnexpectedEof)));
        }
        *filled += read_now;
        if *filled == SS_LEN_CHUNK_LEN {
            let key = self.read_key.as_ref().ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "missing Shadowsocks read key")
            })?;
            let nonce = Nonce::assume_unique_for_key(self.read_nonce);
            increment_nonce_le(&mut self.read_nonce);
            let pt = key
                .open_in_place(nonce, Aad::empty(), len_buf.as_mut_slice())
                .map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        "Shadowsocks AEAD length tag mismatch",
                    )
                })?;
            let Some((&len_bytes, _)) = pt.split_first_chunk::<2>() else {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid Shadowsocks AEAD length block",
                )));
            };
            let raw_len = u16::from_be_bytes(len_bytes);
            let payload_len = usize::from(raw_len & 0x3FFF);
            if (raw_len & !0x3FFF) != 0 || payload_len == 0 {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid Shadowsocks AEAD chunk length",
                )));
            }
            let total = payload_len + SS_TAG_LEN;
            self.read_phase = ReadPhase::NeedPayload {
                total,
                filled: 0,
                buf: vec![0u8; total],
            };
        }
        Poll::Ready(Ok(false))
    }

    fn poll_read_payload(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>>
    where
        IO: AsyncRead + Unpin,
    {
        let ReadPhase::NeedPayload { total, filled, buf: chunk_buf } = &mut self.read_phase else {
            return Poll::Ready(Ok(()));
        };
        let Some(dst) = chunk_buf.get_mut(*filled..*total) else {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid Shadowsocks payload read state",
            )));
        };
        let mut rb = ReadBuf::new(dst);
        ready!(Pin::new(&mut self.inner).poll_read(cx, &mut rb))?;
        let read_now = rb.filled().len();
        if read_now == 0 {
            return Poll::Ready(Err(io::Error::from(io::ErrorKind::UnexpectedEof)));
        }
        *filled += read_now;
        if *filled == *total {
            let key = self.read_key.as_ref().ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "missing Shadowsocks payload key")
            })?;
            let nonce = Nonce::assume_unique_for_key(self.read_nonce);
            increment_nonce_le(&mut self.read_nonce);
            let Some(cipher_slice) = chunk_buf.get_mut(..*total) else {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid Shadowsocks payload slice",
                )));
            };
            let pt_len = key
                .open_in_place(nonce, Aad::empty(), cipher_slice)
                .map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        "Shadowsocks AEAD payload tag mismatch",
                    )
                })?
                .len();
            let moved_buf = std::mem::take(chunk_buf);
            self.read_phase = ReadPhase::ReadyPlain {
                off: 0,
                len: pt_len,
                buf: moved_buf,
            };
        }
        Poll::Ready(Ok(()))
    }
}

impl<IO: AsyncRead + Unpin> AsyncRead for ShadowsocksAeadStream<IO> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            match &mut this.read_phase {
                ReadPhase::ReadyPlain { off, len, buf: plain } => {
                    let avail = plain.get(*off..*len).unwrap_or_default();
                    let take = avail.len().min(buf.remaining());
                    if let Some(chunk) = avail.get(..take) {
                        buf.put_slice(chunk);
                    }
                    *off += take;
                    if *off >= *len {
                        let recycled = std::mem::take(plain);
                        this.read_phase = ReadPhase::NeedLen {
                            filled: 0,
                            buf: [0u8; SS_LEN_CHUNK_LEN],
                        };
                        let _ = recycled;
                    }
                    return Poll::Ready(Ok(()));
                }
                ReadPhase::NeedSalt { .. } => {
                    if ready!(this.poll_read_salt(cx))? {
                        return Poll::Ready(Ok(()));
                    }
                }
                ReadPhase::NeedLen { .. } => {
                    if ready!(this.poll_read_len(cx))? {
                        return Poll::Ready(Ok(()));
                    }
                }
                ReadPhase::NeedPayload { .. } => {
                    ready!(this.poll_read_payload(cx))?;
                }
            }
        }
    }
}

impl<IO: AsyncWrite + Unpin> AsyncWrite for ShadowsocksAeadStream<IO> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        ready!(this.drain_write_buf(cx))?;
        let take = buf.len().min(MAX_SS_CHUNK_LEN);
        let payload_slice = buf.get(..take).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "Shadowsocks write chunk out of bounds",
            )
        })?;
        this.write_buf.clear();
        this.write_pos = 0;

        let key = if let Some(key) = this.write_key.as_ref() {
            key
        } else {
            let salt_len = this.cipher.salt_len();
            let mut salt = [0u8; SS_MAX_SALT_LEN];
            let salt_slice = salt.get_mut(..salt_len).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "invalid Shadowsocks salt length")
            })?;
            aws_lc_rs::rand::fill(salt_slice)
                .map_err(|_| io::Error::other("CSPRNG failure generating Shadowsocks salt"))?;
            let key = derive_subkey(this.cipher, &this.master_key, salt_slice)?;
            this.write_buf.extend_from_slice(salt_slice);
            this.write_nonce = [0u8; 12];
            this.write_key.insert(key)
        };

        let len_start = this.write_buf.len();
        let len_be = u16::try_from(take)
            .map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "Shadowsocks AEAD chunk length overflow",
                )
            })?
            .to_be_bytes();
        let nonce_len = Nonce::assume_unique_for_key(this.write_nonce);
        increment_nonce_le(&mut this.write_nonce);
        let mut len_block = Zeroizing::new(Vec::with_capacity(SS_LEN_CHUNK_LEN));
        len_block.extend_from_slice(&len_be);
        key.seal_in_place_append_tag(nonce_len, Aad::empty(), &mut *len_block)
            .map_err(|_| io::Error::other("Shadowsocks length seal failed"))?;
        this.write_buf.extend_from_slice(&len_block);
        let _ = len_start;

        let nonce_payload = Nonce::assume_unique_for_key(this.write_nonce);
        increment_nonce_le(&mut this.write_nonce);
        let mut payload_block = Vec::with_capacity(take + SS_TAG_LEN);
        payload_block.extend_from_slice(payload_slice);
        key.seal_in_place_append_tag(nonce_payload, Aad::empty(), &mut payload_block)
            .map_err(|_| io::Error::other("Shadowsocks payload seal failed"))?;
        this.write_buf.extend_from_slice(&payload_block);

        // The ciphertext is owned now. Only its unsent suffix crosses polls.
        if let Poll::Ready(Err(error)) = this.drain_write_buf(cx) {
            this.drain.defer(error);
        }
        Poll::Ready(Ok(take))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        ready!(this.drain_write_buf(cx))?;
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        ready!(this.drain_write_buf(cx))?;
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    fn hex_str(bytes: &[u8]) -> String {
        use std::fmt::Write;
        let mut out = String::with_capacity(bytes.len() * 2);
        for b in bytes {
            let _ = write!(out, "{b:02x}");
        }
        out
    }

    #[test]
    fn rfc1321_md5_vectors_match() {
        assert_eq!(
            hex_str(&md5_digest(b"")),
            "d41d8cd98f00b204e9800998ecf8427e"
        );
        assert_eq!(
            hex_str(&md5_digest(b"abc")),
            "900150983cd24fb0d6963f7d28e17f72"
        );
        assert_eq!(
            hex_str(&md5_digest(b"message digest")),
            "f96b697d7cb7938d525a2f31aaf161d0"
        );
        assert_eq!(
            hex_str(&md5_digest(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789")),
            "d174ab98d277d9f5a5611c2c9f419d9f"
        );
    }

    #[tokio::test]
    async fn ownership_regression_ss_interrupted_after_prefix() {
        use weneed_platform_net::test_support::WriteFault;
        let cipher = TrojanShadowsocksCipher::Aes128Gcm;
        let inner = WriteFault::after(3, io::ErrorKind::Interrupted);
        let mut client = ShadowsocksAeadStream::new_with_parts(inner, cipher, "test");
        client.write_all(b"first").await.expect("first payload");
        client.write_all(b"!").await.expect("second payload");
        client.flush().await.expect("flush");
        let mut peer = ShadowsocksAeadStream::new_with_parts(
            client.get_ref().bytes.as_slice(), cipher, "test",
        );
        let mut actual = Vec::new();
        peer.read_to_end(&mut actual).await.expect("decode");
        assert_eq!(actual, b"first!");
    }

    #[tokio::test]
    async fn short_writes_never_report_a_previous_plaintext_count() {
        let (tx, rx) = tokio::io::duplex(1);
        let cipher = TrojanShadowsocksCipher::Aes128Gcm;
        let mut client = ShadowsocksAeadStream::new_with_parts(tx, cipher, "test");
        let mut peer = ShadowsocksAeadStream::new_with_parts(rx, cipher, "test");
        std::future::poll_fn(|cx| {
            assert!(matches!(Pin::new(&mut client).poll_write(cx, b"first"), Poll::Ready(Ok(5))));
            assert!(Pin::new(&mut client).poll_write(cx, b"cancel").is_pending());
            Poll::Ready(())
        }).await;
        let send = async {
            assert_eq!(client.write(b"!").await.expect("next write"), 1);
            client.shutdown().await.expect("shutdown");
        };
        let receive = async {
            let mut actual = Vec::new();
            peer.read_to_end(&mut actual).await.expect("read");
            assert_eq!(actual, b"first!");
        };
        tokio::time::timeout(std::time::Duration::from_secs(20), async {
            tokio::join!(send, receive);
        }).await.expect("one-byte carrier must drain");
    }

    #[tokio::test]
    async fn shadowsocks_aead_roundtrip_all_ciphers_multi_chunk_and_tamper_reject() {
        for cipher in [
            TrojanShadowsocksCipher::Aes128Gcm,
            TrojanShadowsocksCipher::Aes256Gcm,
            TrojanShadowsocksCipher::ChaCha20Poly1305,
        ] {
            let (c_raw, s_raw) = tokio::io::duplex(64 * 1024);
            let mut client = ShadowsocksAeadStream::new_with_parts(c_raw, cipher, "ss-secret-pass");
            let mut server = ShadowsocksAeadStream::new_with_parts(s_raw, cipher, "ss-secret-pass");

            let payload: Vec<u8> = (0..22_500usize)
                .map(|i| u8::try_from(i % 251).unwrap_or(0))
                .collect();
            let send_payload = payload.clone();
            let writer_task = tokio::spawn(async move {
                client.write_all(&send_payload).await.unwrap();
                client.shutdown().await.unwrap();
            });

            let mut received = Vec::with_capacity(payload.len());
            let mut byte = [0u8; 1];
            loop {
                let n = server.read(&mut byte).await.unwrap();
                if n == 0 {
                    break;
                }
                received.push(byte[0]);
            }
            writer_task.await.unwrap();
            assert_eq!(received, payload, "mismatch for {cipher:?}");

            // Wrong password or tampered ciphertext must fail with InvalidData immediately.
            let (tamper_client_raw, mut tamper_server_raw) = tokio::io::duplex(4096);
            let mut client2 =
                ShadowsocksAeadStream::new_with_parts(tamper_client_raw, cipher, "ss-secret-pass");
            client2.write_all(b"hello-trojan-ss").await.unwrap();
            let mut raw_bytes = vec![0u8; 256];
            let read_n = tamper_server_raw.read(&mut raw_bytes).await.unwrap();
            raw_bytes.truncate(read_n);
            let cursor = std::io::Cursor::new(raw_bytes.clone());
            let mut bad_server = ShadowsocksAeadStream::new_with_parts(cursor, cipher, "wrong-secret");
            let mut sink = [0u8; 16];
            let err = bad_server.read(&mut sink).await.unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);

            let mut tampered = raw_bytes;
            let last = tampered.len() - 1;
            tampered[last] ^= 0x80;
            let mut good_server =
                ShadowsocksAeadStream::new_with_parts(std::io::Cursor::new(tampered), cipher, "ss-secret-pass");
            let err2 = good_server.read(&mut sink).await.unwrap_err();
            assert_eq!(err2.kind(), io::ErrorKind::InvalidData);
        }
    }
}
