// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use crate::{AbiResult, BAD_STATE, INVALID_ARGUMENT, NOT_READY, OK, PENDING, lock};
use std::collections::VecDeque;
use std::io;
use std::mem::MaybeUninit;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, TryLockError};
use std::time::{Duration, Instant};
use weneed_runtime::tun_core::PacketIo;

pub(super) const MTU: usize = 1500;
pub(super) const MAX_BATCH: u32 = 64;
const MAX_QUEUE: u32 = 64;
const MAX_TRACE: u32 = 256;

#[repr(C)]
pub struct Packet {
    len: u32,
    bytes: [u8; MTU],
}

impl Packet {
    fn copy_from(bytes: &[u8]) -> Self {
        let len = bytes.len().min(MTU);
        let mut packet = Self {
            len: u32::try_from(len).unwrap_or(u32::MAX),
            bytes: [0; MTU],
        };
        if let (Some(dst), Some(src)) = (packet.bytes.get_mut(..len), bytes.get(..len)) {
            dst.copy_from_slice(src);
        }
        packet
    }

    #[cfg(test)]
    fn validate_ip(&self) -> AbiResult<()> {
        let len = self.len as usize;
        let Some(slice) = self.bytes.get(..len) else {
            return Err(INVALID_ARGUMENT);
        };
        validate_ip_bytes(slice)
    }
}

fn validate_ip_bytes(bytes: &[u8]) -> AbiResult<()> {
    let len = bytes.len();
    let Some(&first) = bytes.first() else {
        return Err(INVALID_ARGUMENT);
    };
    if len > MTU {
        return Err(INVALID_ARGUMENT);
    }
    match first >> 4 {
        4 => {
            let Some(&[_, _, len_hi, len_lo, ..]) = bytes.first_chunk::<20>() else {
                return Err(INVALID_ARGUMENT);
            };
            let header_len = usize::from(first & 15) * 4;
            let ip_len = usize::from(u16::from_be_bytes([len_hi, len_lo]));
            if header_len < 20 || header_len > len || len != ip_len {
                return Err(INVALID_ARGUMENT);
            }
            Ok(())
        }
        6 => {
            let Some(&[_, _, _, _, len_hi, len_lo, ..]) = bytes.first_chunk::<40>() else {
                return Err(INVALID_ARGUMENT);
            };
            let payload_len = usize::from(u16::from_be_bytes([len_hi, len_lo]));
            if 40usize.saturating_add(payload_len) != len {
                return Err(INVALID_ARGUMENT);
            }
            Ok(())
        }
        _ => Err(INVALID_ARGUMENT),
    }
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
#[repr(u32)]
enum Phase {
    #[default]
    NotReady = 1,
    Ready = 2,
    Stopping = 3,
    Closed = 4,
}

#[derive(Clone, Copy, Default)]
#[repr(C)]
pub struct PacketStatus {
    generation: u64,
    accepted: u64,
    core_received: u64,
    core_queued: u64,
    returned: u64,
    ingress_discarded: u64,
    egress_discarded: u64,
    egress_stalls: u64,
    trace_dropped: u64,
    phase: Phase,
    capacity: u32,
    ingress_depth: u32,
    egress_depth: u32,
    ingress_peak: u32,
    egress_peak: u32,
    writable_waiters: u32,
    reserved: u32,
}

#[derive(Clone, Copy)]
#[repr(u32)]
enum Event {
    Ready = 1,
    CoreReceive = 2,
    CoreSend = 3,
    EgressFull = 4,
    WaitBegin = 5,
    WaitEnd = 6,
    StopRequested = 7,
    DiscardIngress = 8,
    DiscardEgress = 9,
    Closed = 10,
    CoreJoined = 11,
}

#[repr(C)]
pub struct PacketTrace {
    sequence: u64,
    event: Event,
    detail: i32,
    ingress_depth: u32,
    egress_depth: u32,
    writable_waiters: u32,
    packet: Packet,
}

#[derive(Default)]
struct Queues {
    status: PacketStatus,
    ingress: VecDeque<Vec<u8>>,
    egress: VecDeque<Vec<u8>>,
    trace: VecDeque<PacketTrace>,
    trace_sequence: u64,
    egress_stalled: bool,
}

impl Queues {
    fn require_ready(&self) -> AbiResult<()> {
        match self.status.phase {
            Phase::NotReady => Err(NOT_READY),
            Phase::Ready => Ok(()),
            Phase::Stopping | Phase::Closed => Err(BAD_STATE),
        }
    }

    fn writable(&self) -> bool {
        self.status.ingress_depth < self.status.capacity
    }

    fn record(&mut self, cap: usize, event: Event, detail: i32, bytes: &[u8]) {
        if cap == 0 {
            return;
        }
        self.trace_sequence += 1;
        if self.trace.len() == cap {
            self.status.trace_dropped += 1;
            return;
        }
        self.trace.push_back(PacketTrace {
            sequence: self.trace_sequence,
            event,
            detail,
            ingress_depth: self.status.ingress_depth,
            egress_depth: self.status.egress_depth,
            writable_waiters: self.status.writable_waiters,
            packet: Packet::copy_from(bytes),
        });
    }
}

pub(super) struct PacketChannel {
    queues: Mutex<Queues>,
    writable: Condvar,
    trace_capacity: usize,
}

impl PacketChannel {
    pub(super) fn new(generation: u64, capacity: u32, trace_capacity: u32) -> AbiResult<Self> {
        if !(1..=MAX_QUEUE).contains(&capacity) || trace_capacity > MAX_TRACE {
            return Err(INVALID_ARGUMENT);
        }
        Ok(Self {
            queues: Mutex::new(Queues {
                status: PacketStatus {
                    generation,
                    capacity,
                    ..PacketStatus::default()
                },
                ingress: VecDeque::with_capacity(capacity as usize),
                egress: VecDeque::with_capacity(capacity as usize),
                trace: VecDeque::with_capacity(trace_capacity as usize),
                ..Queues::default()
            }),
            writable: Condvar::new(),
            trace_capacity: trace_capacity as usize,
        })
    }

    pub(super) fn mark_ready(&self) -> bool {
        let mut q = lock(&self.queues);
        if q.status.phase != Phase::NotReady {
            return false;
        }
        q.status.phase = Phase::Ready;
        q.record(self.trace_capacity, Event::Ready, OK, &[]);
        true
    }

    pub(super) fn status(&self) -> PacketStatus {
        lock(&self.queues).status
    }

    /// Copies a validated prefix from caller-owned `MaybeUninit<Packet>` slots without
    /// reading unused tail bytes beyond each packet's `len`.
    ///
    /// # Safety
    /// Each slot in `packets` must have an initialized `len` field and, when `len <= MTU`,
    /// initialized `bytes[..len]` remaining immutable for the duration of this call.
    pub(super) unsafe fn submit_uninit(&self, packets: &[MaybeUninit<Packet>]) -> AbiResult<u32> {
        let mut q = lock(&self.queues);
        q.require_ready()?;
        let mut slices: Vec<&[u8]> = Vec::with_capacity(packets.len());
        for slot in packets {
            let ptr = slot.as_ptr();
            // SAFETY: `ptr` comes from `&MaybeUninit<Packet>` (aligned, non-null) and caller
            // guarantees the `len` field is initialized.
            let len = unsafe { (&raw const (*ptr).len).read() } as usize;
            if len == 0 || len > MTU {
                return Err(INVALID_ARGUMENT);
            }
            // SAFETY: `len` is in `1..=MTU`, `bytes` is a `[u8; MTU]` field inside `Packet`,
            // and caller guarantees `bytes[..len]` are initialized and immutable during this call.
            let slice =
                unsafe { std::slice::from_raw_parts((&raw const (*ptr).bytes).cast::<u8>(), len) };
            validate_ip_bytes(slice)?;
            slices.push(slice);
        }
        let free = q.status.capacity.saturating_sub(q.status.ingress_depth) as usize;
        let accepted = slices.len().min(free);
        for slice in slices.iter().take(accepted) {
            q.ingress.push_back((*slice).to_vec());
        }
        let accepted_u32 = u32::try_from(accepted).unwrap_or(u32::MAX);
        q.status.ingress_depth = q.status.ingress_depth.saturating_add(accepted_u32);
        q.status.ingress_peak = q.status.ingress_peak.max(q.status.ingress_depth);
        q.status.accepted = q.status.accepted.saturating_add(u64::from(accepted_u32));
        Ok(accepted_u32)
    }

    #[cfg(test)]
    pub(super) fn submit(&self, packets: &[Packet]) -> AbiResult<u32> {
        // SAFETY: `&[Packet]` has identical layout to `&[MaybeUninit<Packet>]` and all fields
        // are initialized and immutable for the duration of the call.
        let uninit = unsafe {
            std::slice::from_raw_parts(
                packets.as_ptr().cast::<MaybeUninit<Packet>>(),
                packets.len(),
            )
        };
        // SAFETY: All `Packet` fields are initialized in `&[Packet]`.
        unsafe { self.submit_uninit(uninit) }
    }

    pub(super) fn take(&self, output: &mut [MaybeUninit<Packet>]) -> AbiResult<u32> {
        let mut q = lock(&self.queues);
        q.require_ready()?;
        let count = output.len().min(q.egress.len());
        if count == 0 {
            return Err(PENDING);
        }
        for (slot, bytes) in output.iter_mut().zip(q.egress.drain(..count)) {
            slot.write(Packet::copy_from(&bytes));
        }
        let count_u32 = u32::try_from(count).unwrap_or(u32::MAX);
        q.status.egress_depth = q.status.egress_depth.saturating_sub(count_u32);
        q.status.returned = q.status.returned.saturating_add(u64::from(count_u32));
        Ok(count_u32)
    }

    pub(super) fn wait_writable(&self, timeout: Duration) -> AbiResult<()> {
        let deadline = Instant::now().checked_add(timeout);
        let mut q = lock(&self.queues);
        q.require_ready()?;
        if q.writable() {
            return Ok(());
        }
        if timeout.is_zero() {
            return Err(PENDING);
        }
        q.status.writable_waiters = q.status.writable_waiters.saturating_add(1);
        q.record(self.trace_capacity, Event::WaitBegin, OK, &[]);
        let result = loop {
            if let Err(code) = q.require_ready() {
                break Err(code);
            }
            if q.writable() {
                break Ok(());
            }
            let remaining =
                deadline.map_or(timeout, |dl| dl.saturating_duration_since(Instant::now()));
            if remaining.is_zero() {
                break Err(PENDING);
            }
            (q, _) = self
                .writable
                .wait_timeout(q, remaining)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        };
        q.status.writable_waiters = q.status.writable_waiters.saturating_sub(1);
        q.record(
            self.trace_capacity,
            Event::WaitEnd,
            result.err().unwrap_or(OK),
            &[],
        );
        result
    }

    pub(super) fn request_stop(&self) {
        let mut q = lock(&self.queues);
        if matches!(q.status.phase, Phase::NotReady | Phase::Ready) {
            q.status.phase = Phase::Stopping;
            q.record(self.trace_capacity, Event::StopRequested, OK, &[]);
            self.writable.notify_all();
        }
    }

    pub(super) fn close(&self) {
        let mut q = lock(&self.queues);
        if q.status.phase == Phase::Closed {
            return;
        }
        while let Some(packet) = q.ingress.pop_front() {
            q.status.ingress_depth -= 1;
            q.status.ingress_discarded += 1;
            q.record(self.trace_capacity, Event::DiscardIngress, OK, &packet);
        }
        while let Some(packet) = q.egress.pop_front() {
            q.status.egress_depth -= 1;
            q.status.egress_discarded += 1;
            q.record(self.trace_capacity, Event::DiscardEgress, OK, &packet);
        }
        q.status.phase = Phase::Closed;
        q.record(self.trace_capacity, Event::Closed, OK, &[]);
        self.writable.notify_all();
    }

    pub(super) fn core_joined(&self, stack_discarded: i32) {
        lock(&self.queues).record(self.trace_capacity, Event::CoreJoined, stack_discarded, &[]);
    }

    pub(super) fn take_trace(&self) -> AbiResult<PacketTrace> {
        lock(&self.queues).trace.pop_front().ok_or(PENDING)
    }

    fn try_queues(&self) -> io::Result<MutexGuard<'_, Queues>> {
        match self.queues.try_lock() {
            Ok(guard) => Ok(guard),
            Err(TryLockError::Poisoned(error)) => Ok(error.into_inner()),
            Err(TryLockError::WouldBlock) => Err(io::ErrorKind::WouldBlock.into()),
        }
    }
}

pub(super) struct ChannelPacketIo(pub(super) Arc<PacketChannel>);

impl PacketIo for ChannelPacketIo {
    fn mtu(&self) -> usize {
        MTU
    }

    fn try_recv(&mut self) -> io::Result<Option<Vec<u8>>> {
        let mut q = self.0.try_queues()?;
        if q.status.phase != Phase::Ready {
            return Ok(None);
        }
        // Once a send has actually stalled, leave input with the host FIFO
        // until it drains output. A full queue alone still permits ingress.
        if q.egress_stalled && q.status.egress_depth == q.status.capacity {
            return Ok(None);
        }
        let was_full = !q.writable();
        let packet = q.ingress.pop_front();
        if let Some(bytes) = packet.as_ref() {
            q.status.ingress_depth -= 1;
            q.status.core_received += 1;
            q.record(self.0.trace_capacity, Event::CoreReceive, OK, bytes);
            if was_full {
                self.0.writable.notify_all();
            }
        }
        Ok(packet)
    }

    fn try_send(&mut self, packet: &[u8]) -> io::Result<()> {
        if packet.len() > MTU {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let mut q = self.0.try_queues()?;
        if q.status.phase != Phase::Ready {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        if q.status.egress_depth == q.status.capacity {
            if !q.egress_stalled {
                q.egress_stalled = true;
                q.status.egress_stalls += 1;
                q.record(self.0.trace_capacity, Event::EgressFull, OK, packet);
            }
            return Err(io::ErrorKind::WouldBlock.into());
        }
        q.egress_stalled = false;
        q.egress.push_back(packet.to_vec());
        q.status.egress_depth += 1;
        q.status.egress_peak = q.status.egress_peak.max(q.status.egress_depth);
        q.status.core_queued += 1;
        q.record(self.0.trace_capacity, Event::CoreSend, OK, packet);
        Ok(())
    }

    fn close(&mut self) {
        self.0.close();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ipv4_packet(total_len: u16) -> Packet {
        let mut bytes = [0u8; MTU];
        bytes[0] = 0x45;
        bytes[2..4].copy_from_slice(&total_len.to_be_bytes());
        Packet {
            bytes,
            len: u32::from(total_len),
        }
    }

    fn ipv6_packet(payload_len: u16, total_len: u32) -> Packet {
        let mut bytes = [0u8; MTU];
        bytes[0] = 0x60;
        bytes[4..6].copy_from_slice(&payload_len.to_be_bytes());
        Packet {
            bytes,
            len: total_len,
        }
    }

    #[test]
    fn validate_ip_accepts_valid_ipv4_and_ipv6_packets() {
        let mtu_u16 = u16::try_from(MTU).unwrap();
        let mtu_u32 = u32::try_from(MTU).unwrap();
        assert_eq!(ipv4_packet(20).validate_ip(), Ok(()));
        assert_eq!(ipv4_packet(mtu_u16).validate_ip(), Ok(()));
        assert_eq!(ipv6_packet(0, 40).validate_ip(), Ok(()));
        assert_eq!(ipv6_packet(24, 64).validate_ip(), Ok(()));
        assert_eq!(ipv6_packet(mtu_u16 - 40, mtu_u32).validate_ip(), Ok(()));
    }

    #[test]
    fn validate_ip_rejects_malformed_versions_and_lengths() {
        let mtu_u16 = u16::try_from(MTU).unwrap();
        let mtu_u32 = u32::try_from(MTU).unwrap();
        let mut bad_ver = ipv6_packet(0, 40);
        bad_ver.bytes[0] = 0x50;
        assert_eq!(bad_ver.validate_ip(), Err(INVALID_ARGUMENT));
        assert_eq!(ipv4_packet(19).validate_ip(), Err(INVALID_ARGUMENT));
        assert_eq!(ipv6_packet(0, 39).validate_ip(), Err(INVALID_ARGUMENT));
        assert_eq!(ipv6_packet(10, 49).validate_ip(), Err(INVALID_ARGUMENT));
        assert_eq!(ipv6_packet(10, 51).validate_ip(), Err(INVALID_ARGUMENT));
        assert_eq!(
            ipv6_packet(mtu_u16 - 39, mtu_u32 + 1).validate_ip(),
            Err(INVALID_ARGUMENT)
        );
    }

    #[test]
    fn stalled_egress_holds_ingress_until_the_host_makes_room() {
        let channel = Arc::new(PacketChannel::new(1, 1, 16).unwrap());
        assert!(channel.mark_ready());
        let mut io = ChannelPacketIo(Arc::clone(&channel));
        let packet = ipv4_packet(20);
        io.try_send(&packet.bytes[..20]).unwrap();
        // Filling the last egress slot by itself is not a stall.
        assert_eq!(channel.submit(&[ipv4_packet(21)]), Ok(1));
        assert_eq!(io.try_recv().unwrap().unwrap().len(), 21);
        assert_eq!(
            io.try_send(&packet.bytes[..20]).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        assert_eq!(channel.submit(&[ipv4_packet(22)]), Ok(1));
        assert_eq!(io.try_recv().unwrap(), None);
        assert_eq!(channel.wait_writable(Duration::ZERO), Err(PENDING));
        let mut out = [MaybeUninit::uninit()];
        assert_eq!(channel.take(&mut out), Ok(1));
        assert_eq!(io.try_recv().unwrap().unwrap().len(), 22);
        assert_eq!(channel.wait_writable(Duration::ZERO), Ok(()));
        io.try_send(&packet.bytes[..20]).unwrap();
        assert_eq!(channel.take(&mut out), Ok(1));
        assert_eq!(io.try_recv().unwrap(), None);
    }

    #[test]
    fn packet_channel_accepts_ipv6_ingress_packets() {
        let channel = Arc::new(PacketChannel::new(1, 4, 8).unwrap());
        assert!(channel.mark_ready());
        let mut io = ChannelPacketIo(Arc::clone(&channel));
        let pkt = ipv6_packet(16, 56);
        let offered = channel.submit(&[pkt]).unwrap();
        assert_eq!(offered, 1);
        let received = io.try_recv().unwrap().unwrap();
        assert_eq!(received.len(), 56);
        assert_eq!(received[0] >> 4, 6);
    }

    #[test]
    fn submit_uninit_reads_only_initialized_prefix_bytes() {
        assert_eq!(std::mem::offset_of!(PacketTrace, packet), 28);
        let channel = Arc::new(PacketChannel::new(1, 4, 8).unwrap());
        assert!(channel.mark_ready());
        let mut slot = MaybeUninit::<Packet>::uninit();
        let ptr = slot.as_mut_ptr();
        let mut v4_hdr = [0_u8; 20];
        v4_hdr[0] = 0x45;
        v4_hdr[2..4].copy_from_slice(&20_u16.to_be_bytes());
        // SAFETY: Write only `len` and the first 20 bytes of `bytes`, leaving tail uninitialized.
        unsafe {
            (&raw mut (*ptr).len).write(20);
            std::ptr::copy_nonoverlapping(
                v4_hdr.as_ptr(),
                (&raw mut (*ptr).bytes).cast::<u8>(),
                v4_hdr.len(),
            );
        }
        // SAFETY: `len` and `bytes[..20]` are initialized above.
        let accepted = unsafe { channel.submit_uninit(std::slice::from_ref(&slot)) }.unwrap();
        assert_eq!(accepted, 1);
    }
}
