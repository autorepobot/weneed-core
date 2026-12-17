// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Stateless reset handling for an endpoint and its underlying socket.

use crate::QUIC_SHORT_HEADER_BIT;
use aws_lc_rs::{hmac, rand as lc_rand};
use quinn::EndpointConfig;
use quinn::{
    AsyncUdpSocket, UdpPoller,
    udp::{RecvMeta, Transmit},
};
use std::io::{self, IoSliceMut};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, ready};
use std::time::Duration;

const RESET_TOKEN_LEN: usize = 16;
const RESET_RING_CAPACITY: usize = 64;
const QUIC_DEFAULT_LOCAL_CID_LEN: usize = 8;
const ONE_YEAR: Duration = Duration::from_hours(24 * 365);

/// Known-key HMAC adapter enabling [`StatelessResetFilterSocket`] to identify and drop stateless resets.
pub struct KnownHmacKey {
    key: hmac::Key,
}

impl std::fmt::Debug for KnownHmacKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KnownHmacKey").finish_non_exhaustive()
    }
}

impl KnownHmacKey {
    fn random() -> io::Result<Arc<Self>> {
        let mut secret = [0u8; 32];
        lc_rand::fill(&mut secret).map_err(|_| io::Error::other("random reset key generation"))?;
        Ok(Arc::new(Self {
            key: hmac::Key::new(hmac::HMAC_SHA256, &secret),
        }))
    }

    #[must_use]
    fn reset_token_for(&self, dst_cid: &[u8]) -> [u8; RESET_TOKEN_LEN] {
        let tag = hmac::sign(&self.key, dst_cid);
        let mut out = [0u8; RESET_TOKEN_LEN];
        if let Some(prefix) = tag.as_ref().get(..RESET_TOKEN_LEN) {
            out.copy_from_slice(prefix);
        }
        out
    }
}

impl quinn::crypto::HmacKey for KnownHmacKey {
    fn sign(&self, data: &[u8], signature_out: &mut [u8]) {
        let tag = hmac::sign(&self.key, data);
        let tag_bytes = tag.as_ref();
        if let Some(dst) = signature_out.get_mut(..tag_bytes.len()) {
            dst.copy_from_slice(tag_bytes);
        }
    }

    fn signature_len(&self) -> usize {
        32
    }

    fn verify(&self, data: &[u8], signature: &[u8]) -> Result<(), quinn::crypto::CryptoError> {
        hmac::verify(&self.key, data, signature).map_err(|_| quinn::crypto::CryptoError)
    }
}

#[derive(Debug)]
struct ResetTokenRing {
    entries: [[u8; RESET_TOKEN_LEN]; RESET_RING_CAPACITY],
    cursor: usize,
    count: usize,
}

impl ResetTokenRing {
    const fn new() -> Self {
        Self {
            entries: [[0u8; RESET_TOKEN_LEN]; RESET_RING_CAPACITY],
            cursor: 0,
            count: 0,
        }
    }

    fn push(&mut self, token: [u8; RESET_TOKEN_LEN]) {
        if let Some(slot) = self.entries.get_mut(self.cursor) {
            *slot = token;
        }
        self.cursor = (self.cursor + 1) % RESET_RING_CAPACITY;
        if self.count < RESET_RING_CAPACITY {
            self.count += 1;
        }
    }

    fn contains(&self, candidate: &[u8]) -> bool {
        if candidate.len() != RESET_TOKEN_LEN {
            return false;
        }
        self.entries
            .get(..self.count)
            .unwrap_or(&self.entries)
            .iter()
            .any(|entry| entry == candidate)
    }
}

/// Builds a [`quinn::EndpointConfig`] and returns an optional [`KnownHmacKey`] when stateless resets are disabled.
///
/// # Errors
///
/// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
pub fn prepare_endpoint_config(
    disable_stateless_reset: bool,
) -> io::Result<(EndpointConfig, Option<Arc<KnownHmacKey>>)> {
    if !disable_stateless_reset {
        return Ok((EndpointConfig::default(), None));
    }
    let key = KnownHmacKey::random()?;
    let mut cfg = EndpointConfig::new(Arc::clone(&key) as Arc<dyn quinn::crypto::HmacKey>);
    cfg.min_reset_interval(ONE_YEAR);
    Ok((cfg, Some(key)))
}

/// Socket wrapper that drops server-generated QUIC Stateless Reset packets when `disableStatelessReset: true`.
#[derive(Debug)]
pub struct StatelessResetFilterSocket {
    inner: Arc<dyn AsyncUdpSocket>,
    reset_key: Arc<KnownHmacKey>,
    tokens: Mutex<ResetTokenRing>,
}

impl StatelessResetFilterSocket {
    #[must_use]
    pub fn new(inner: Arc<dyn AsyncUdpSocket>, reset_key: Arc<KnownHmacKey>) -> Arc<Self> {
        Arc::new(Self {
            inner,
            reset_key,
            tokens: Mutex::new(ResetTokenRing::new()),
        })
    }

    fn record_incoming(&self, packet: &[u8]) {
        // Record reset token for every short-header QUIC datagram arriving at this server socket.
        if let Some((&first, rest)) = packet.split_first()
            && (first & QUIC_SHORT_HEADER_BIT) == 0
            && let Some(cid) = rest.get(..QUIC_DEFAULT_LOCAL_CID_LEN)
        {
            let token = self.reset_key.reset_token_for(cid);
            self.tokens
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(token);
        }
    }

    fn is_stateless_reset(&self, contents: &[u8], segment_size: Option<usize>) -> bool {
        if segment_size.is_some()
            || contents.len() < 21
            || contents
                .first()
                .is_none_or(|&first| (first & QUIC_SHORT_HEADER_BIT) != 0)
        {
            return false;
        }
        let Some(tail) = contents.last_chunk::<RESET_TOKEN_LEN>() else {
            return false;
        };
        self.tokens
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains(tail)
    }
}

impl AsyncUdpSocket for StatelessResetFilterSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Arc::clone(&self.inner).create_io_poller()
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        if self.is_stateless_reset(transmit.contents, transmit.segment_size) {
            return Ok(());
        }
        self.inner.try_send(transmit)
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        buffers: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let count = ready!(self.inner.poll_recv(cx, buffers, meta))?;
        for (buf, item) in buffers.iter().zip(meta.iter()).take(count) {
            let len = item.len.min(buf.len());
            let step = if item.stride == 0 || item.stride > len {
                len
            } else {
                item.stride
            };
            if step > 0
                && let Some(slice) = buf.get(..len)
            {
                for datagram in slice.chunks(step) {
                    self.record_incoming(datagram);
                }
            }
        }
        Poll::Ready(Ok(count))
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        self.inner.max_transmit_segments()
    }

    fn max_receive_segments(&self) -> usize {
        self.inner.max_receive_segments()
    }

    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }
}

#[cfg(test)]
mod tests;
