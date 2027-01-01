// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Per-QUIC-connection active UDP `FlowId` route table, bounded `ReassemblyPool`
//! (max 64 partial packets, 10s monotonic `Instant` TTL), and shared connection
//! `UdpByteBudget` (`udpQueueBytes`).

use std::collections::{BTreeMap, VecDeque};
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use bytes::Bytes;
use tokio::sync::Notify;
use weneed_nowhere_wire::quic_frames::{
    FlowId, NextPacketId, QuicUdpFrame, decode_addressed_udp_body, encode_addressed_udp_body,
    split_quic_udp_datagram,
};
use weneed_nowhere_wire::reassembly::{
    DEFAULT_UDP_QUEUE_BYTES, MIN_UDP_QUEUE_BYTES, REASSEMBLY_TTL, ReassemblyOutcome,
    ReassemblyPool, UdpByteBudget, UdpByteLease,
};
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::{Destination, Network};

use super::super::address::{
    destination_to_nowhere_address, nowhere_address_to_destination, wire_error_to_io,
};
use super::transport::effective_datagram_data_limit;

const MAX_ACTIVE_ROUTES: usize = 1024;
const MAX_QUEUED_DATAGRAMS_PER_FLOW: usize = 256;
const REASSEMBLY_SWEEP_STEP: Duration = Duration::from_secs(1);

struct RouteSignal {
    ready: Notify,
    stop: CancellationToken,
    local_finish: AtomicBool,
}

struct QueuedDatagram {
    body: Bytes,
    _lease: UdpByteLease,
}

struct RouteEntry {
    signal: Arc<RouteSignal>,
    active: bool,
    queue: VecDeque<QueuedDatagram>,
}

impl Drop for RouteEntry {
    fn drop(&mut self) {
        self.signal.stop.cancel();
    }
}

struct TableState {
    entries: BTreeMap<FlowId, RouteEntry>,
    reassembly: ReassemblyPool,
}

pub(in crate::nowhere) struct Table {
    state: Mutex<TableState>,
    budget: Arc<UdpByteBudget>,
    authenticated: AtomicBool,
    morph_enabled: bool,
    initial_packet_size_bytes: u16,
}

impl Table {
    #[must_use]
    pub(in crate::nowhere) fn new(
        udp_queue_bytes: u64,
        initially_authenticated: bool,
        morph_enabled: bool,
        initial_packet_size_bytes: u16,
    ) -> Arc<Self> {
        let cap_usize = usize::try_from(udp_queue_bytes)
            .unwrap_or(DEFAULT_UDP_QUEUE_BYTES)
            .max(MIN_UDP_QUEUE_BYTES);
        let budget = UdpByteBudget::new(cap_usize);
        let reassembly = ReassemblyPool::new(Arc::clone(&budget));
        Arc::new(Self {
            state: Mutex::new(TableState {
                entries: BTreeMap::new(),
                reassembly,
            }),
            budget,
            authenticated: AtomicBool::new(initially_authenticated),
            morph_enabled,
            initial_packet_size_bytes,
        })
    }

    pub(in crate::nowhere) fn mark_authenticated(&self) {
        self.authenticated.store(true, Ordering::Release);
    }

    fn lock_state(&self) -> MutexGuard<'_, TableState> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub(in crate::nowhere) fn reserve(self: &Arc<Self>, id: FlowId) -> Option<Registration> {
        let mut st = self.lock_state();
        if st.entries.len() >= MAX_ACTIVE_ROUTES || st.entries.contains_key(&id) {
            return None;
        }
        let signal = Arc::new(RouteSignal {
            ready: Notify::new(),
            stop: CancellationToken::new(),
            local_finish: AtomicBool::new(false),
        });
        st.entries.insert(
            id,
            RouteEntry {
                signal: Arc::clone(&signal),
                active: false,
                queue: VecDeque::new(),
            },
        );
        Some(Registration {
            table: Arc::clone(self),
            id,
            signal,
        })
    }

    fn evict_expired(&self, now: Instant) -> bool {
        let mut st = self.lock_state();
        st.reassembly.evict_expired(now);
        st.reassembly.active_assemblies() > 0
    }

    pub(super) fn dispatch_datagram(&self, raw: &Bytes, now: Instant) -> Option<bool> {
        if !self.authenticated.load(Ordering::Acquire) {
            return None;
        }
        let Ok(frame) = QuicUdpFrame::decode(raw) else {
            return None;
        };
        let flow_id = frame.flow_id();

        let mut st = self.lock_state();
        st.reassembly.evict_expired(now);
        let is_active = st
            .entries
            .get(&flow_id)
            .is_some_and(|entry| entry.active);
        if !is_active {
            return Some(st.reassembly.active_assemblies() > 0);
        }

        match frame {
            QuicUdpFrame::Close { .. } => {
                st.reassembly.purge_flow(flow_id);
                let removed = st.entries.remove(&flow_id);
                let has_pending = st.reassembly.active_assemblies() > 0;
                drop(st);
                drop(removed);
                Some(has_pending)
            }
            QuicUdpFrame::Data { body, .. } => {
                if body.is_empty() {
                    return Some(st.reassembly.active_assemblies() > 0);
                }
                if let Some(entry) = st.entries.get_mut(&flow_id)
                    && entry.queue.len() < MAX_QUEUED_DATAGRAMS_PER_FLOW
                    && let Some(lease) = self.budget.try_reserve(body.len())
                {
                    entry.queue.push_back(QueuedDatagram {
                        body,
                        _lease: lease,
                    });
                    entry.signal.ready.notify_one();
                }
                Some(st.reassembly.active_assemblies() > 0)
            }
            QuicUdpFrame::Fragment {
                packet_id,
                index,
                count,
                total_len,
                slice,
                ..
            } => {
                let outcome = st.reassembly.insert_fragment(
                    flow_id, packet_id, index, count, total_len, slice, now,
                );
                if let ReassemblyOutcome::Complete(done) = outcome
                    && let Some(entry) = st.entries.get_mut(&flow_id)
                    && entry.queue.len() < MAX_QUEUED_DATAGRAMS_PER_FLOW
                {
                    entry.queue.push_back(QueuedDatagram {
                        body: done.body,
                        _lease: done.lease,
                    });
                    entry.signal.ready.notify_one();
                }
                Some(st.reassembly.active_assemblies() > 0)
            }
        }
    }

    pub(in crate::nowhere) async fn receive(&self, conn: &quinn::Connection) {
        let mut next_sweep: Option<Instant> = None;
        loop {
            tokio::select! {
                biased;
                () = crate::connection_policy::sleep_until_optional(
                    next_sweep.map(tokio::time::Instant::from_std),
                ) => {
                    let now = Instant::now();
                    next_sweep = self
                        .evict_expired(now)
                        .then(|| now + REASSEMBLY_SWEEP_STEP.min(REASSEMBLY_TTL));
                }
                incoming = conn.read_datagram() => {
                    let Ok(data) = incoming else { break };
                    let now = Instant::now();
                    if let Some(has_partials) = self.dispatch_datagram(&data, now) {
                        next_sweep = has_partials
                            .then(|| now + REASSEMBLY_SWEEP_STEP.min(REASSEMBLY_TTL));
                    }
                }
            }
            tokio::task::consume_budget().await;
        }
        self.close();
    }

    pub(in crate::nowhere) fn close(&self) {
        let removed_entries = {
            let mut st = self.lock_state();
            st.reassembly.clear();
            std::mem::take(&mut st.entries)
        };
        drop(removed_entries);
    }
}

pub(in crate::nowhere) struct Registration {
    table: Arc<Table>,
    id: FlowId,
    signal: Arc<RouteSignal>,
}

impl Registration {
    pub(in crate::nowhere) fn activate(self, conn: &quinn::Connection) -> io::Result<(Read, Write, Control)> {
        {
            let mut st = self.table.lock_state();
            let slot = st
                .entries
                .get_mut(&self.id)
                .ok_or(io::ErrorKind::NotConnected)?;
            slot.active = true;
        }
        let read = Read {
            table: Arc::clone(&self.table),
            id: self.id,
            signal: Arc::clone(&self.signal),
        };
        let write = Write {
            conn: conn.clone(),
            id: self.id,
            packet_ids: NextPacketId::new(),
            morph_enabled: self.table.morph_enabled,
            initial_packet_size_bytes: self.table.initial_packet_size_bytes,
            signal: Arc::clone(&self.signal),
        };
        Ok((read, write, Control(self)))
    }

    fn remove(&self) {
        let mut st = self.table.lock_state();
        if st
            .entries
            .get(&self.id)
            .is_some_and(|entry| Arc::ptr_eq(&entry.signal, &self.signal))
        {
            st.reassembly.purge_flow(self.id);
            let entry = st.entries.remove(&self.id);
            drop(st);
            drop(entry);
        }
    }
}

impl Drop for Registration {
    fn drop(&mut self) {
        self.remove();
    }
}

pub(in crate::nowhere) struct Control(Registration);

impl Control {
    pub(super) fn local_finish_requested(&self) -> bool {
        self.0.signal.local_finish.load(Ordering::Acquire)
    }

    pub(in crate::nowhere) async fn ended(&self) {
        self.0.signal.stop.cancelled().await;
    }
}

pub(in crate::nowhere) struct Read {
    table: Arc<Table>,
    id: FlowId,
    signal: Arc<RouteSignal>,
}

impl Read {
    pub(in crate::nowhere) async fn recv(&mut self) -> io::Result<Option<(Destination, Vec<u8>)>> {
        loop {
            if self.signal.stop.is_cancelled() {
                return Ok(None);
            }
            let queued = {
                let mut st = self.table.lock_state();
                let Some(slot) = st
                    .entries
                    .get_mut(&self.id)
                    .filter(|e| Arc::ptr_eq(&e.signal, &self.signal))
                else {
                    return Ok(None);
                };
                slot.queue.pop_front()
            };
            if let Some(item) = queued {
                if let Ok((addr, payload)) = decode_addressed_udp_body(&item.body)
                    && let Ok(dest) = nowhere_address_to_destination(&addr, Network::Udp)
                {
                    return Ok(Some((dest, payload.to_vec())));
                }
                continue;
            }
            tokio::select! {
                () = self.signal.stop.cancelled() => return Ok(None),
                () = self.signal.ready.notified() => {}
            }
        }
    }
}

pub(in crate::nowhere) struct Write {
    conn: quinn::Connection,
    id: FlowId,
    packet_ids: NextPacketId,
    morph_enabled: bool,
    initial_packet_size_bytes: u16,
    signal: Arc<RouteSignal>,
}

impl Write {
    pub(in crate::nowhere) async fn send(&mut self, target: &Destination, payload: &[u8]) -> io::Result<()> {
        if target.network() != Network::Udp {
            return Err(io::Error::from(io::ErrorKind::InvalidInput));
        }
        let wire_addr = destination_to_nowhere_address(target)?;
        let body = encode_addressed_udp_body(&wire_addr, payload).map_err(wire_error_to_io)?;
        let limit = effective_datagram_data_limit(
            &self.conn,
            self.morph_enabled,
            self.initial_packet_size_bytes,
        )
        .ok_or(io::ErrorKind::Unsupported)?;
        let frames = split_quic_udp_datagram(self.id, body, limit, || self.packet_ids.next_id())
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err.to_string()))?;

        for frame in frames {
            let encoded = frame
                .encode_to_bytes()
                .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err.to_string()))?;
            tokio::select! {
                biased;
                () = self.signal.stop.cancelled() => return Err(io::ErrorKind::BrokenPipe.into()),
                result = self.conn.send_datagram_wait(encoded) => match result {
                    Ok(()) => {}
                    Err(quinn::SendDatagramError::TooLarge) => {
                        return Err(io::ErrorKind::InvalidInput.into());
                    }
                    Err(_) => return Err(io::ErrorKind::BrokenPipe.into()),
                }
            }
        }
        Ok(())
    }

    pub(super) fn finish(&self) {
        // Publish explicit close intent before the advisory frame or wakeup.
        // A dropped writer or a withdrawn route must not imply graceful FIN.
        self.signal.local_finish.store(true, Ordering::Release);
        self.stop();
    }

    fn stop(&self) {
        if !self.signal.stop.is_cancelled() {
            if let Ok(close_bytes) = (QuicUdpFrame::Close { flow_id: self.id }).encode_to_bytes()
                && self.conn.send_datagram(close_bytes).is_err()
            {
                // Best-effort advisory CLOSE datagram; control stream closure retires the route.
            }
            self.signal.stop.cancel();
        }
    }
}

impl Drop for Write {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn malformed_datagram_returns_none_and_preserves_pending_reassembly_sweep() {
        let table = Table::new(64 * 1024, true, false, 1200);
        let flow_id = FlowId::new(1).expect("non-zero flow id");
        let _reg = table.reserve(flow_id).expect("reserve flow");
        {
            let mut st = table.lock_state();
            st.entries
                .get_mut(&flow_id)
                .expect("registered entry")
                .active = true;
        }

        let now = Instant::now();
        let partial_frame = QuicUdpFrame::Fragment {
            flow_id,
            packet_id: std::num::NonZeroU32::new(7).expect("non-zero packet id"),
            index: 0,
            count: 2,
            total_len: 12,
            slice: Bytes::from_static(b"abcdef"),
        };
        let encoded_partial = partial_frame
            .encode_to_bytes()
            .expect("encode partial fragment");
        assert_eq!(table.dispatch_datagram(&encoded_partial, now), Some(true));

        // A single malformed datagram must return `None` so `receive()` preserves its
        // armed `next_sweep` timer rather than clearing it while partial assemblies remain.
        let malformed = Bytes::from_static(&[0xff]);
        assert_eq!(table.dispatch_datagram(&malformed, now), None);
        assert!(table.evict_expired(now));
        assert!(!table.evict_expired(now + REASSEMBLY_TTL + Duration::from_secs(1)));
    }
}
