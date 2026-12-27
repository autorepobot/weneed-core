// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use std::io::IoSliceMut;
use std::task::{Context, Poll, Waker};

type ScriptedSlots = Vec<(RecvMeta, Vec<u8>)>;

#[derive(Debug)]
struct ScriptedInnerUdp {
    local_addr_value: SocketAddr,
    scripted_batch: Mutex<Option<ScriptedSlots>>,
}

#[derive(Debug)]
struct ReadyStubPoller;

impl UdpPoller for ReadyStubPoller {
    fn poll_writable(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl AsyncUdpSocket for ScriptedInnerUdp {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(ReadyStubPoller)
    }

    fn try_send(&self, _transmit: &Transmit<'_>) -> io::Result<()> {
        Ok(())
    }

    fn poll_recv(
        &self,
        _cx: &mut Context<'_>,
        buffers: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let mut guard = self
            .scripted_batch
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(batch) = guard.take() else {
            return Poll::Pending;
        };
        let count = batch.len().min(buffers.len()).min(meta.len());
        for (idx, (slot_meta, slot_bytes)) in batch.into_iter().take(count).enumerate() {
            let Some(dst_buf) = buffers.get_mut(idx) else {
                continue;
            };
            let Some(dst_slice) = dst_buf.get_mut(..slot_bytes.len()) else {
                continue;
            };
            dst_slice.copy_from_slice(&slot_bytes);
            let Some(dst_meta) = meta.get_mut(idx) else {
                continue;
            };
            *dst_meta = slot_meta;
        }
        Poll::Ready(Ok(count))
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.local_addr_value)
    }

    fn max_receive_segments(&self) -> usize {
        64
    }
}

fn run_one_poll_batch(mode: ObfsMode, batch: ScriptedSlots) -> Vec<(SocketAddr, Vec<u8>)> {
    let local_addr = SocketAddr::from(([127, 0, 0, 1], 0));
    let scripted = ScriptedInnerUdp {
        local_addr_value: local_addr,
        scripted_batch: Mutex::new(Some(batch)),
    };
    let socket = ObfsUdpSocket {
        inner: Arc::new(scripted),
        mode,
        pending_tx: Mutex::new(VecDeque::new()),
    };
    let mut storage = vec![vec![0u8; 1024]; 8];
    let mut bufs: Vec<IoSliceMut<'_>> = Vec::with_capacity(storage.len());
    for entry_vec in &mut storage {
        bufs.push(IoSliceMut::new(entry_vec.as_mut_slice()));
    }
    let mut metas = [RecvMeta::default(); 8];
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    let polled = socket.poll_recv(&mut cx, bufs.as_mut_slice(), &mut metas);
    let Poll::Ready(Ok(count)) = polled else {
        panic!("scripted inner batch must produce Poll::Ready(Ok(_)) from poll_recv");
    };
    assert!(
        count <= bufs.len() && count <= metas.len(),
        "poll_recv returned count exceeding caller buffer capacity"
    );
    let mut delivered = Vec::with_capacity(count);
    for (meta_entry, buf_entry) in metas.iter().zip(bufs.iter()).take(count) {
        let Some(bytes) = buf_entry.get(..meta_entry.len) else {
            panic!("returned RecvMeta.len must fit within corresponding buffer");
        };
        delivered.push((meta_entry.addr, bytes.to_vec()));
    }
    delivered.sort();
    delivered
}

#[test]
fn obfs_poll_recv_preserves_coalesced_and_separate_peer_datagrams() {
    let alpha_peer: SocketAddr = "127.0.0.1:41001".parse().expect("valid alpha peer addr");
    let bravo_peer: SocketAddr = "127.0.0.1:42002".parse().expect("valid bravo peer addr");
    let salamander = SalamanderObfs::new("obfs-test-psk-123").expect("valid salamander password");

    let mut first_plain = vec![0xA1u8; 40];
    first_plain[0] = 0x11;
    let mut second_plain = vec![0xB2u8; 40];
    second_plain[0] = 0x22;
    let mut bravo_plain = vec![0xC3u8; 40];
    bravo_plain[0] = 0x33;

    let first_wire = salamander.obfuscate(&first_plain);
    let second_wire = salamander.obfuscate(&second_plain);
    let bravo_wire = salamander.obfuscate(&bravo_plain);
    assert_eq!(first_wire.len(), second_wire.len());
    let wire_stride = first_wire.len();

    let mut coalesced_bytes = Vec::with_capacity(first_wire.len() + second_wire.len());
    coalesced_bytes.extend_from_slice(&first_wire);
    coalesced_bytes.extend_from_slice(&second_wire);
    let coalesced_len = coalesced_bytes.len();

    // Slot 0 carries two coalesced wire datagrams (RecvMeta.len = 2*stride, stride = datagram size,
    // matching quinn-udp Linux GRO and Windows UDP_COALESCED_INFO URO layout). Slot 1 carries an
    // independent datagram from a different peer at the next buffer index.
    let batch = vec![
        (
            RecvMeta {
                addr: alpha_peer,
                len: coalesced_len,
                stride: wire_stride,
                ecn: None,
                dst_ip: None,
            },
            coalesced_bytes,
        ),
        (
            RecvMeta {
                addr: bravo_peer,
                len: bravo_wire.len(),
                stride: bravo_wire.len(),
                ecn: None,
                dst_ip: None,
            },
            bravo_wire,
        ),
    ];

    let mut expected = vec![
        (alpha_peer, first_plain),
        (alpha_peer, second_plain),
        (bravo_peer, bravo_plain),
    ];
    expected.sort();

    let mode = ObfsMode::Salamander(salamander);
    let delivered = run_one_poll_batch(mode, batch);
    assert_eq!(
        delivered, expected,
        "obfs poll_recv must deliver exact deobfuscated packets without clobbering unread buffers"
    );
}

#[test]
fn obfs_poll_recv_single_segment_per_buffer_control() {
    let alpha_peer: SocketAddr = "127.0.0.1:41111".parse().expect("valid control alpha addr");
    let bravo_peer: SocketAddr = "127.0.0.1:42222".parse().expect("valid control bravo addr");
    let salamander = SalamanderObfs::new("obfs-test-psk-123").expect("valid control password");

    let first_plain = b"control-alpha-datagram-payload-0123456789".to_vec();
    let bravo_plain = b"control-bravo-datagram-payload-987654321".to_vec();
    let first_wire = salamander.obfuscate(&first_plain);
    let bravo_wire = salamander.obfuscate(&bravo_plain);

    let batch = vec![
        (
            RecvMeta {
                addr: alpha_peer,
                len: first_wire.len(),
                stride: first_wire.len(),
                ecn: None,
                dst_ip: None,
            },
            first_wire,
        ),
        (
            RecvMeta {
                addr: bravo_peer,
                len: bravo_wire.len(),
                stride: bravo_wire.len(),
                ecn: None,
                dst_ip: None,
            },
            bravo_wire,
        ),
    ];
    let mut expected = vec![(alpha_peer, first_plain), (bravo_peer, bravo_plain)];
    expected.sort();

    let mode = ObfsMode::Salamander(salamander);
    let delivered = run_one_poll_batch(mode, batch);
    assert_eq!(
        delivered, expected,
        "single-segment control datagrams must roundtrip unchanged"
    );
}
