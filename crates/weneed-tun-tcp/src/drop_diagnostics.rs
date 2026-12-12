// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Bounded, packet-owner-local rejection attribution.
//!
//! Legacy aggregate counters remain in `TunTcpSnapshot`. This module records
//! exactly one detailed reason for each corresponding rejection and never uses
//! a sample buffer as an unbounded queue.

use std::collections::{BTreeMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, Mutex};

const MAX_SAMPLES: usize = 256;
const MAX_SAMPLE_BYTES: usize = 128;
const MAX_TOTAL_SAMPLE_BYTES: usize = 32 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DropDiagnosticsConfig {
    pub instance_id: u64,
    pub max_samples: usize,
    pub max_bytes_per_sample: usize,
    pub max_total_sample_bytes: usize,
    pub export_limit: usize,
}
impl Default for DropDiagnosticsConfig {
    fn default() -> Self {
        Self {
            instance_id: 0,
            max_samples: 64,
            max_bytes_per_sample: 64,
            max_total_sample_bytes: 8192,
            export_limit: 64,
        }
    }
}
impl DropDiagnosticsConfig {
    pub(crate) fn validate(self) -> bool {
        self.max_samples <= MAX_SAMPLES
            && self.max_bytes_per_sample <= MAX_SAMPLE_BYTES
            && self.max_total_sample_bytes <= MAX_TOTAL_SAMPLE_BYTES
            && self.export_limit <= MAX_SAMPLES
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum DropReason {
    PacketTooShort,
    MtuExceeded,
    IpVersionUnsupported,
    Ipv4HeaderInvalid,
    Ipv4LengthInvalid,
    Ipv4ChecksumInvalid,
    Ipv4FlagsInvalid,
    Ipv6HeaderInvalid,
    Ipv6LengthInvalid,
    FragmentUnsupported,
    ProtocolUnsupported,
    TcpHeaderInvalid,
    TcpChecksumInvalid,
    UdpHeaderInvalid,
    UdpLengthInvalid,
    UdpChecksumInvalid,
    AddressInvalid,
    PortInvalid,
    UdpIngressCapacity,
    UdpOutputInvalid,
    TcpFlowCapacity,
    TcpAcceptedCapacity,
    TcpUnexpectedPacket,
    Stopped,
    Unknown,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum DropAggregate {
    None,
    Invalid,
    Unsupported,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DropIngress {
    TunIngress,
    UdpIngressQueue,
    UdpReplyEncode,
    TcpFlowAdmission,
    Shutdown,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DropSample {
    pub instance_id: u64,
    pub sequence: u64,
    pub ingress: DropIngress,
    pub reason: DropReason,
    pub packet_len: usize,
    pub protocol: Option<u8>,
    pub source: Option<IpAddr>,
    pub destination: Option<IpAddr>,
    pub source_port: Option<u16>,
    pub destination_port: Option<u16>,
    pub packet_prefix: Vec<u8>,
    pub truncated: bool,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DropDiagnosticsExport {
    pub instance_id: u64,
    pub total_events: u64,
    pub by_reason: BTreeMap<DropReason, u64>,
    pub samples_saved: u64,
    pub samples_not_saved: u64,
    pub samples_truncated: u64,
    pub sample_bytes_retained: usize,
    pub config: DropDiagnosticsConfig,
    pub samples: Vec<DropSample>,
    pub export_omitted: usize,
}

#[derive(Debug)]
struct DropDiagnostics {
    config: DropDiagnosticsConfig,
    total_events: u64,
    by_reason: BTreeMap<DropReason, u64>,
    samples: VecDeque<DropSample>,
    samples_saved: u64,
    samples_not_saved: u64,
    samples_truncated: u64,
    sample_bytes_retained: usize,
    next_sequence: u64,
}
impl DropDiagnostics {
    fn new(config: DropDiagnosticsConfig) -> Self {
        Self {
            config,
            total_events: 0,
            by_reason: BTreeMap::new(),
            samples: VecDeque::new(),
            samples_saved: 0,
            samples_not_saved: 0,
            samples_truncated: 0,
            sample_bytes_retained: 0,
            next_sequence: 1,
        }
    }
    fn record(&mut self, ingress: DropIngress, reason: DropReason, packet: Option<&[u8]>) {
        self.total_events = self.total_events.saturating_add(1);
        let count = self.by_reason.get(&reason).copied().unwrap_or(0);
        self.by_reason.insert(reason, count.saturating_add(1));
        let sequence = self.next_sequence;
        self.next_sequence = self.next_sequence.saturating_add(1);
        let packet_len = packet.map_or(0, <[u8]>::len);
        let prefix_len = packet_len.min(self.config.max_bytes_per_sample);
        let truncated = packet_len > prefix_len;
        if truncated {
            self.samples_truncated = self.samples_truncated.saturating_add(1);
        }
        let retain = self.config.max_samples > 0
            && self.samples.len() < self.config.max_samples
            && self.sample_bytes_retained.saturating_add(prefix_len)
                <= self.config.max_total_sample_bytes;
        if !retain {
            self.samples_not_saved = self.samples_not_saved.saturating_add(1);
            return;
        }
        let (protocol, source, destination, source_port, destination_port) =
            packet.map_or((None, None, None, None, None), parse_packet_metadata);
        let packet_prefix = packet.map_or_else(Vec::new, |bytes| {
            bytes.get(..prefix_len).unwrap_or_default().to_vec()
        });
        self.sample_bytes_retained = self.sample_bytes_retained.saturating_add(prefix_len);
        self.samples_saved = self.samples_saved.saturating_add(1);
        self.samples.push_back(DropSample {
            instance_id: self.config.instance_id,
            sequence,
            ingress,
            reason,
            packet_len,
            protocol,
            source,
            destination,
            source_port,
            destination_port,
            packet_prefix,
            truncated,
        });
    }
    fn export(&self) -> DropDiagnosticsExport {
        let take = self.samples.len().min(self.config.export_limit);
        DropDiagnosticsExport {
            instance_id: self.config.instance_id,
            total_events: self.total_events,
            by_reason: self.by_reason.clone(),
            samples_saved: self.samples_saved,
            samples_not_saved: self.samples_not_saved,
            samples_truncated: self.samples_truncated,
            sample_bytes_retained: self.sample_bytes_retained,
            config: self.config,
            samples: self.samples.iter().take(take).cloned().collect(),
            export_omitted: self.samples.len().saturating_sub(take),
        }
    }
}

type PacketMetadata = (
    Option<u8>,
    Option<IpAddr>,
    Option<IpAddr>,
    Option<u16>,
    Option<u16>,
);

fn ipv6_upper_layer(packet: &[u8]) -> (Option<u8>, Option<usize>) {
    let Some(mut next_header) = packet.get(6).copied() else {
        return (None, None);
    };
    let mut offset = 40usize;
    if packet.len() < offset {
        return (Some(next_header), None);
    }
    for _ in 0..8 {
        match next_header {
            0 | 43 | 60 => {
                let Some(next) = packet.get(offset).copied() else {
                    return (Some(next_header), None);
                };
                let Some(ext_len) = packet.get(offset + 1).copied() else {
                    return (Some(next_header), None);
                };
                let header_bytes = (usize::from(ext_len) + 1) * 8;
                if packet.len() < offset + header_bytes {
                    return (Some(next_header), None);
                }
                next_header = next;
                offset += header_bytes;
            }
            44 => {
                let Some(frag_hdr) = packet.get(offset..offset.saturating_add(8)) else {
                    return (Some(next_header), None);
                };
                let [next, _, off_hi, off_lo, ..] = *frag_hdr else {
                    return (Some(next_header), None);
                };
                let frag_offset = u16::from_be_bytes([off_hi, off_lo]) & 0xfff8;
                if frag_offset != 0 {
                    return (Some(next_header), None);
                }
                next_header = next;
                offset += 8;
            }
            _ => return (Some(next_header), Some(offset)),
        }
    }
    (Some(next_header), None)
}

fn parse_packet_metadata(packet: &[u8]) -> PacketMetadata {
    let Some(&first) = packet.first() else {
        return (None, None, None, None, None);
    };
    match first >> 4 {
        4 => {
            let protocol = packet.get(9).copied();
            let (source, destination) = if let Some(&[
                ..,
                s0,
                s1,
                s2,
                s3,
                d0,
                d1,
                d2,
                d3,
            ]) = packet.first_chunk::<20>()
            {
                (
                    Some(IpAddr::V4(Ipv4Addr::new(s0, s1, s2, s3))),
                    Some(IpAddr::V4(Ipv4Addr::new(d0, d1, d2, d3))),
                )
            } else {
                (None, None)
            };
            let header = usize::from(first & 0x0f).saturating_mul(4);
            let (source_port, destination_port) = if (20..=60).contains(&header)
                && matches!(protocol, Some(6 | 17))
                && let Some(&[s0, s1, d0, d1]) = packet.get(header..header.saturating_add(4))
            {
                (
                    Some(u16::from_be_bytes([s0, s1])),
                    Some(u16::from_be_bytes([d0, d1])),
                )
            } else {
                (None, None)
            };
            (protocol, source, destination, source_port, destination_port)
        }
        6 => {
            let (protocol, transport_offset) = ipv6_upper_layer(packet);
            let (source, destination) = if let (Some(src), Some(dst)) = (
                packet.get(8..24).and_then(|s| <[u8; 16]>::try_from(s).ok()),
                packet.get(24..40).and_then(|s| <[u8; 16]>::try_from(s).ok()),
            ) {
                (
                    Some(IpAddr::V6(Ipv6Addr::from(src))),
                    Some(IpAddr::V6(Ipv6Addr::from(dst))),
                )
            } else {
                (None, None)
            };
            let (source_port, destination_port) = match transport_offset {
                Some(header)
                    if matches!(protocol, Some(6 | 17))
                        && let Some(&[s0, s1, d0, d1]) =
                            packet.get(header..header.saturating_add(4)) =>
                {
                    (
                        Some(u16::from_be_bytes([s0, s1])),
                        Some(u16::from_be_bytes([d0, d1])),
                    )
                }
                _ => (None, None),
            };
            (protocol, source, destination, source_port, destination_port)
        }
        _ => (None, None, None, None, None),
    }
}

#[derive(Clone, Debug)]
pub struct DropDiagnosticsHandle(Arc<Mutex<DropDiagnostics>>);
impl DropDiagnosticsHandle {
    pub(crate) fn new(config: DropDiagnosticsConfig) -> Self {
        Self(Arc::new(Mutex::new(DropDiagnostics::new(config))))
    }
    pub(crate) fn record(
        &self,
        ingress: DropIngress,
        reason: DropReason,
        packet: Option<&[u8]>,
        aggregate: DropAggregate,
        counters: &mut crate::TunTcpSnapshot,
    ) {
        match aggregate {
            DropAggregate::None => {}
            DropAggregate::Invalid => counters.invalid_packets += 1,
            DropAggregate::Unsupported => counters.unsupported_packets += 1,
        }
        counters.drop_events = counters.drop_events.saturating_add(1);
        let mut diagnostics = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        diagnostics.record(ingress, reason, packet);
        counters.drop_samples_saved = diagnostics.samples_saved;
        counters.drop_samples_not_saved = diagnostics.samples_not_saved;
        counters.drop_samples_truncated = diagnostics.samples_truncated;
    }
    #[must_use]
    pub fn export(&self) -> DropDiagnosticsExport {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .export()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipv6_drop_metadata_extracts_addresses_and_ports() {
        let mut pkt = vec![0u8; 48];
        pkt[0] = 0x60;
        pkt[4..6].copy_from_slice(&8u16.to_be_bytes());
        pkt[6] = 17;
        pkt[7] = 64;
        let src = Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 2);
        let dst = Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888);
        pkt[8..24].copy_from_slice(&src.octets());
        pkt[24..40].copy_from_slice(&dst.octets());
        pkt[40..42].copy_from_slice(&53000u16.to_be_bytes());
        pkt[42..44].copy_from_slice(&53u16.to_be_bytes());
        let (proto, got_src, got_dst, sport, dport) = parse_packet_metadata(&pkt);
        assert_eq!(proto, Some(17));
        assert_eq!(got_src, Some(IpAddr::V6(src)));
        assert_eq!(got_dst, Some(IpAddr::V6(dst)));
        assert_eq!(sport, Some(53000));
        assert_eq!(dport, Some(53));
    }
    #[test]
    fn bounded_samples_and_safe_metadata() {
        let handle = DropDiagnosticsHandle::new(DropDiagnosticsConfig {
            instance_id: 9,
            max_samples: 2,
            max_bytes_per_sample: 16,
            max_total_sample_bytes: 20,
            export_limit: 1,
        });
        let mut counters = crate::TunTcpSnapshot::default();
        let packet = [0u8; 40];
        handle.record(
            DropIngress::TunIngress,
            DropReason::PacketTooShort,
            Some(&packet),
            DropAggregate::Invalid,
            &mut counters,
        );
        handle.record(
            DropIngress::TunIngress,
            DropReason::PacketTooShort,
            Some(&packet),
            DropAggregate::Invalid,
            &mut counters,
        );
        handle.record(
            DropIngress::TunIngress,
            DropReason::Unknown,
            Some(&packet),
            DropAggregate::Invalid,
            &mut counters,
        );
        let export = handle.export();
        assert_eq!(counters.invalid_packets, 3);
        assert_eq!(export.total_events, 3);
        assert_eq!(export.samples_saved, 1);
        assert_eq!(export.samples_not_saved, 2);
        assert_eq!(export.samples_truncated, 3);
        assert_eq!(export.sample_bytes_retained, 16);
        assert_eq!(export.export_omitted, 0);
        assert_eq!(export.samples[0].packet_prefix.len(), 16);
        assert_eq!(export.samples[0].protocol, None);
        assert_eq!(export.samples[0].source, None);
    }
}
