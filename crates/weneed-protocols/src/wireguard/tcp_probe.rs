// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Per-device observation of one test TCP stream at the plaintext IP boundary.
//! Counts payload sequence space only, not SYN, FIN, duplicate ACKs or retransmits.
use std::sync::{Arc, Mutex};

use weneed_netstack_proto::wire::{IpPacket, TcpFlags, TcpSegment, transport::TcpOption};

#[derive(Clone, Debug, Default)]
pub(crate) struct Probe(Arc<Mutex<Flight>>);

#[derive(Clone, Copy, Debug, Default)]
pub(super) struct Flight {
    base: Option<u32>,
    client_port: Option<u16>,
    client_scale: Option<u8>,
    server_scale: Option<u8>,
    pub(super) sent: u32,
    acknowledged: u32,
    pub(super) peak: u32,
    largest_window: u32,
    gaps: usize,
}

fn tcp(packet: &[u8]) -> Option<TcpSegment<'_>> {
    let ip = IpPacket::parse(packet)?;
    if ip.header.protocol != 6 {
        return None;
    }
    TcpSegment::parse(ip.header.source, ip.header.destination, ip.payload, true)
}

fn scale(segment: &TcpSegment<'_>) -> Option<u8> {
    segment.option_iter().find_map(|opt| match opt {
        TcpOption::WindowScale(shift) if shift <= 14 => Some(shift),
        _ => None,
    })
}

impl Probe {
    pub(super) fn snapshot(&self) -> Flight {
        *self.0.lock().expect("flight observation")
    }

    pub(super) fn send(&self, packet: &[u8]) {
        let Some(segment) = tcp(packet) else { return };
        if segment.destination_port != 8888 {
            return;
        }
        let mut f = self.0.lock().expect("outbound observer");
        if segment.flags.contains(TcpFlags::SYN) {
            f.base = Some(segment.sequence.wrapping_add(1));
            f.client_port = Some(segment.source_port);
            f.client_scale = scale(&segment);
        } else if !segment.payload.is_empty() && f.client_port == Some(segment.source_port) {
            f.data(
                segment.sequence,
                u32::try_from(segment.payload.len()).expect("TCP segment length"),
            );
        }
    }

    pub(super) fn receive(&self, packet: &[u8]) {
        let Some(segment) = tcp(packet) else { return };
        let mut f = self.0.lock().expect("inbound observer");
        if segment.source_port != 8888
            || f.client_port != Some(segment.destination_port)
            || !segment.flags.contains(TcpFlags::ACK)
        {
            return;
        }
        if segment.flags.contains(TcpFlags::SYN) {
            f.server_scale = scale(&segment);
        } else {
            let window = u32::from(segment.window) << f.server_scale.unwrap_or(0);
            f.largest_window = f.largest_window.max(window);
            f.ack(segment.acknowledgment);
        }
    }
}

impl Flight {
    // This FIFO fixture uses a single transfer much shorter than half the
    // sequence space. Normalize to the first data byte even across wrap.
    fn data(&mut self, sequence: u32, len: u32) {
        let start = sequence.wrapping_sub(self.base.expect("SYN before payload"));
        if start > self.sent {
            self.gaps += 1;
            return;
        }
        self.sent = self
            .sent
            .max(start.checked_add(len).expect("bounded transfer"));
        self.peak = self.peak.max(self.sent - self.acknowledged);
    }

    fn ack(&mut self, sequence: u32) {
        let offset = sequence.wrapping_sub(self.base.expect("SYN before ACK"));
        if offset <= self.sent + 1 {
            self.acknowledged = self.acknowledged.max(offset.min(self.sent));
        }
    }

    pub(super) fn assert_complete(self, expected: usize) {
        assert!(
            self.client_scale.is_some() && self.server_scale.is_some(),
            "missing window scale: {self:?}"
        );
        assert!(
            self.largest_window > u32::from(u16::MAX),
            "advertised window too small: {self:?}"
        );
        assert_eq!(self.gaps, 0, "non-contiguous sequence space: {self:?}");
        assert_eq!(
            self.sent,
            u32::try_from(expected).expect("test transfer fits in TCP sequence space"),
            "missing outbound bytes: {self:?}"
        );
        assert_eq!(self.acknowledged, self.sent, "incomplete ACK: {self:?}");
    }
}

#[test]
fn a_retransmitted_32kib_window_is_still_only_32kib_in_flight() {
    let mut flight = Flight {
        base: Some(0),
        ..Flight::default()
    };
    for offset in (0..2_097_152).step_by(32_768) {
        flight.data(offset, 32_768);
        flight.data(offset, 32_768);
        flight.ack(offset + 32_768);
    }
    assert_eq!(flight.peak, 32_768);
    assert_eq!(flight.sent, 2_097_152);
}

#[test]
fn wrapped_sequences_and_retransmissions_cannot_inflate_the_flight_peak() {
    let base = u32::MAX - 10;
    let mut flight = Flight {
        base: Some(base),
        ..Flight::default()
    };
    flight.data(base, 20);
    flight.data(base, 20);
    flight.ack(base.wrapping_add(15));
    flight.ack(base.wrapping_add(8));
    flight.data(base.wrapping_add(10), 25);
    assert_eq!(flight.peak, 20);
    assert_eq!(flight.sent, 35);
    flight.ack(base.wrapping_add(36));
    assert_eq!(flight.acknowledged, 35);
}
