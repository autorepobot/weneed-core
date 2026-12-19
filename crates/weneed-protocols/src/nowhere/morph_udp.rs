// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Quinn `AsyncUdpSocket` wrapper implementing Morph UDP 12-byte Nonce envelope
//! masking, per-socket client 12-byte UDP Prelude emission, per-segment GSO
//! independent Nonces, GRO per-segment unmasking, and Portal QUIC version filtering.

use std::fmt;
use std::io::{self, IoSliceMut};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, ready};

use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, UdpPoller};
use weneed_nowhere_wire::morph::{
    MORPH_UDP_NONCE_LEN, MORPH_UDP_PRELUDE_LEN, MorphCipher, MorphGrade, MorphKeys,
    MorphPreludePolicy, MorphUdpCodec, QUIC_VERSION_1, generate_udp_prelude,
    is_supported_quic_ingress_packet,
};

const MAX_WIRE_SEGMENT_LEN: usize = 2048;
const CLIENT_RECV_BATCH_SLOTS: usize = 16;
const SERVER_GRO_RECV_BATCH_SLOTS: usize = 8;
const MIN_GRO_SLOT_BYTES: usize = 65_536;
const SUPPORTED_INGRESS_VERSIONS: &[u32] = &[QUIC_VERSION_1];

fn is_soft_prelude_error(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionRefused
    ) || matches!(err.raw_os_error(), Some(10054 | 10040))
}

/// Morph UDP socket adapter sitting between Quinn (or `MultiSocketUdpAdapter` /
/// `PerListenUdpSocket` / `HoppingUdpSocket`) and the physical OS UDP socket.
pub(super) struct MorphUdpSocket {
    inner: Arc<dyn AsyncUdpSocket>,
    send_codec: MorphUdpCodec,
    recv_codec: MorphUdpCodec,
    is_server: bool,
    pending_prelude: Option<Mutex<Option<[u8; MORPH_UDP_PRELUDE_LEN]>>>,
    recv_scratch: Mutex<Vec<Vec<u8>>>,
}

impl fmt::Debug for MorphUdpSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MorphUdpSocket")
            .field("is_server", &self.is_server)
            .field("grade", &self.send_codec.grade())
            .finish_non_exhaustive()
    }
}

impl MorphUdpSocket {
    /// Wraps a newly bound/dialed client UDP socket so its first outgoing transmit
    /// emits a fresh 12-byte UDP Prelude under `prelude_policy`.
    pub(super) fn new_client(
        inner: Arc<dyn AsyncUdpSocket>,
        grade: MorphGrade,
        cipher: MorphCipher,
        keys: &MorphKeys,
        prelude_policy: MorphPreludePolicy,
    ) -> io::Result<Arc<Self>> {
        let prelude = generate_udp_prelude(prelude_policy)
            .map_err(|err| io::Error::other(err.to_string()))?;
        let segs = inner.max_receive_segments().max(1);
        let slot_len = if segs > 1 {
            (MAX_WIRE_SEGMENT_LEN * segs).max(MIN_GRO_SLOT_BYTES)
        } else {
            MAX_WIRE_SEGMENT_LEN
        };
        let slot_count = if segs > 1 {
            SERVER_GRO_RECV_BATCH_SLOTS
        } else {
            CLIENT_RECV_BATCH_SLOTS
        };
        Ok(Arc::new(Self {
            inner,
            send_codec: MorphUdpCodec::new(grade, cipher, keys.udp_c2s()),
            recv_codec: MorphUdpCodec::new(grade, cipher, keys.udp_s2c()),
            is_server: false,
            pending_prelude: Some(Mutex::new(Some(prelude))),
            recv_scratch: Mutex::new(vec![vec![0u8; slot_len]; slot_count]),
        }))
    }

    /// Wraps a Portal server UDP socket with Morph UDP unmasking and silent QUIC
    /// version filtering before `PerListenUdpSocket` / `MultiSocketUdpAdapter` / Quinn.
    #[must_use]
    pub(super) fn new_server(
        inner: Arc<dyn AsyncUdpSocket>,
        grade: MorphGrade,
        cipher: MorphCipher,
        keys: &MorphKeys,
    ) -> Arc<Self> {
        let segs = inner.max_receive_segments().max(1);
        let slot_len = if segs > 1 {
            (MAX_WIRE_SEGMENT_LEN * segs).max(MIN_GRO_SLOT_BYTES)
        } else {
            MAX_WIRE_SEGMENT_LEN
        };
        let slot_count = if segs > 1 {
            SERVER_GRO_RECV_BATCH_SLOTS
        } else {
            CLIENT_RECV_BATCH_SLOTS
        };
        Arc::new(Self {
            inner,
            send_codec: MorphUdpCodec::new(grade, cipher, keys.udp_s2c()),
            recv_codec: MorphUdpCodec::new(grade, cipher, keys.udp_c2s()),
            is_server: true,
            pending_prelude: None,
            recv_scratch: Mutex::new(vec![vec![0u8; slot_len]; slot_count]),
        })
    }

    fn flush_pending_prelude(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        let Some(prelude_lock) = &self.pending_prelude else {
            return Ok(());
        };
        let mut guard = prelude_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(prelude) = *guard else {
            return Ok(());
        };
        match self.inner.try_send(&Transmit {
            destination: transmit.destination,
            ecn: None,
            contents: &prelude,
            segment_size: None,
            src_ip: transmit.src_ip,
        }) {
            Ok(()) => {
                *guard = None;
                Ok(())
            }
            Err(err) if is_soft_prelude_error(&err) => {
                *guard = None;
                Ok(())
            }
            Err(err) => Err(err),
        }
    }

    fn send_gso_or_chunks(&self, transmit: &Transmit<'_>, seg_len: usize) -> io::Result<()> {
        let total_chunks = transmit.contents.len().div_ceil(seg_len);
        let uniform_non_final = transmit
            .contents
            .chunks(seg_len)
            .enumerate()
            .all(|(idx, chunk)| idx + 1 == total_chunks || chunk.len() == seg_len);

        if self.inner.max_transmit_segments() > 1 && uniform_non_final {
            let mut combined =
                Vec::with_capacity(transmit.contents.len() + total_chunks * MORPH_UDP_NONCE_LEN);
            let mut single = Vec::with_capacity(seg_len + MORPH_UDP_NONCE_LEN);
            for chunk in transmit.contents.chunks(seg_len) {
                self.send_codec
                    .seal_datagram_random_nonce(chunk, &mut single)
                    .map_err(|err| io::Error::other(err.to_string()))?;
                combined.extend_from_slice(&single);
            }
            return self.inner.try_send(&Transmit {
                destination: transmit.destination,
                ecn: transmit.ecn,
                contents: &combined,
                segment_size: Some(seg_len + MORPH_UDP_NONCE_LEN),
                src_ip: transmit.src_ip,
            });
        }

        let mut sealed = Vec::with_capacity(seg_len + MORPH_UDP_NONCE_LEN);
        for chunk in transmit.contents.chunks(seg_len) {
            self.send_codec
                .seal_datagram_random_nonce(chunk, &mut sealed)
                .map_err(|err| io::Error::other(err.to_string()))?;
            self.inner.try_send(&Transmit {
                destination: transmit.destination,
                ecn: transmit.ecn,
                contents: &sealed,
                segment_size: None,
                src_ip: transmit.src_ip,
            })?;
        }
        Ok(())
    }

    fn unpack_received_item(
        &self,
        raw_bytes: &mut [u8],
        item: &RecvMeta,
        buffers: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
        out: &mut usize,
    ) {
        let raw_stride = if item.stride > 0 && item.stride < raw_bytes.len() {
            item.stride
        } else {
            raw_bytes.len()
        };
        if raw_stride == 0 {
            return;
        }

        let mut active_offset = 0usize;
        let mut active_stride = 0usize;
        let mut active_open = false;
        let mut active_tail_seen = false;

        for seg in raw_bytes.chunks_mut(raw_stride) {
            let Ok(clear) = self.recv_codec.open_datagram_in_place(seg) else {
                continue;
            };
            if self.is_server
                && !is_supported_quic_ingress_packet(clear, SUPPORTED_INGRESS_VERSIONS)
            {
                continue;
            }
            let clear_len = clear.len();
            if active_open {
                let fits_active = !active_tail_seen
                    && clear_len <= active_stride
                    && buffers
                        .get(*out)
                        .is_some_and(|dst| active_offset.saturating_add(clear_len) <= dst.len());
                if !fits_active {
                    if let Some(dst_meta) = meta.get_mut(*out) {
                        *dst_meta = RecvMeta {
                            addr: item.addr,
                            len: active_offset,
                            stride: active_stride,
                            ecn: item.ecn,
                            dst_ip: item.dst_ip,
                        };
                    }
                    *out += 1;
                    active_open = false;
                }
            }
            if *out >= buffers.len() || *out >= meta.len() {
                return;
            }
            if active_open {
                let Some(dst_buf) = buffers.get_mut(*out) else {
                    return;
                };
                let end = active_offset + clear_len;
                let Some(dst_slice) = dst_buf.get_mut(active_offset..end) else {
                    continue;
                };
                dst_slice.copy_from_slice(clear);
                active_offset = end;
                if clear_len < active_stride {
                    active_tail_seen = true;
                }
            } else {
                let Some(dst_buf) = buffers.get_mut(*out) else {
                    return;
                };
                let Some(dst_slice) = dst_buf.get_mut(..clear_len) else {
                    continue;
                };
                dst_slice.copy_from_slice(clear);
                active_offset = clear_len;
                active_stride = clear_len;
                active_open = true;
                active_tail_seen = false;
            }
        }

        if active_open && *out < meta.len() {
            if let Some(dst_meta) = meta.get_mut(*out) {
                *dst_meta = RecvMeta {
                    addr: item.addr,
                    len: active_offset,
                    stride: active_stride,
                    ecn: item.ecn,
                    dst_ip: item.dst_ip,
                };
            }
            *out += 1;
        }
    }
}

impl AsyncUdpSocket for MorphUdpSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Arc::clone(&self.inner).create_io_poller()
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        if transmit.contents.is_empty() {
            return Ok(());
        }
        self.flush_pending_prelude(transmit)?;

        if let Some(seg_len) = transmit
            .segment_size
            .filter(|&s| s > 0 && s < transmit.contents.len())
        {
            return self.send_gso_or_chunks(transmit, seg_len);
        }

        let mut sealed = Vec::with_capacity(MORPH_UDP_NONCE_LEN + transmit.contents.len());
        self.send_codec
            .seal_datagram_random_nonce(transmit.contents, &mut sealed)
            .map_err(|err| io::Error::other(err.to_string()))?;
        self.inner.try_send(&Transmit {
            destination: transmit.destination,
            ecn: transmit.ecn,
            contents: &sealed,
            segment_size: None,
            src_ip: transmit.src_ip,
        })
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        buffers: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let mut scratch = self
            .recv_scratch
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let batch = buffers.len().min(meta.len()).min(scratch.len());
        if batch == 0 {
            return Poll::Ready(Ok(0));
        }

        let mut raw_meta = [RecvMeta {
            addr: SocketAddr::from(([0, 0, 0, 0], 0)),
            len: 0,
            stride: 0,
            ecn: None,
            dst_ip: None,
        }; CLIENT_RECV_BATCH_SLOTS];

        for _ in 0..16 {
            let Some(scratch_batch) = scratch.get_mut(..batch) else {
                return Poll::Ready(Ok(0));
            };
            let mut raw_slices: Vec<IoSliceMut<'_>> = scratch_batch
                .iter_mut()
                .map(|buf| IoSliceMut::new(buf.as_mut_slice()))
                .collect();
            let Some(meta_batch) = raw_meta.get_mut(..batch) else {
                return Poll::Ready(Ok(0));
            };
            let count = ready!(self.inner.poll_recv(cx, &mut raw_slices, meta_batch))?;
            if count == 0 {
                return Poll::Ready(Ok(0));
            }
            let mut out = 0usize;
            for idx in 0..count.min(batch) {
                if out >= buffers.len() || out >= meta.len() {
                    break;
                }
                let (Some(raw_buf), Some(item)) = (scratch_batch.get_mut(idx), meta_batch.get(idx))
                else {
                    break;
                };
                let pkt_len = item.len.min(raw_buf.len());
                if let Some(valid_raw) = raw_buf.get_mut(..pkt_len) {
                    self.unpack_received_item(valid_raw, item, buffers, meta, &mut out);
                }
            }
            if out > 0 {
                return Poll::Ready(Ok(out));
            }
        }
        cx.waker().wake_by_ref();
        Poll::Pending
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
