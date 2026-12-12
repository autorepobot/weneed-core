// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Session-start and idle-reset UDP noise packet generator (`udpNoise`, `Spec L1216`).

use std::future::Future;
use std::io;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use weneed_routing_core::{UdpNoisePayloadKind, UdpNoisePlan};

use super::sample_range_u64;

#[derive(Clone, Debug)]
pub struct UdpNoiseSender {
    plan: Arc<UdpNoisePlan>,
    sent_initial: bool,
    last_send_at: Option<Instant>,
    next_reset_threshold: Option<Duration>,
}

impl UdpNoiseSender {
    #[must_use]
    pub fn new(plan: Arc<UdpNoisePlan>) -> Self {
        let next_reset_threshold = Self::sample_reset_threshold(&plan);
        Self {
            plan,
            sent_initial: false,
            last_send_at: None,
            next_reset_threshold,
        }
    }

    #[must_use]
    pub const fn plan(&self) -> &Arc<UdpNoisePlan> {
        &self.plan
    }

    #[must_use]
    pub const fn sent_initial(&self) -> bool {
        self.sent_initial
    }

    fn sample_reset_threshold(plan: &UdpNoisePlan) -> Option<Duration> {
        if plan.reset_secs.max > 0 {
            Some(Duration::from_secs(sample_range_u64(plan.reset_secs).max(1)))
        } else {
            None
        }
    }

    #[must_use]
    pub fn is_due_at(&self, now: Instant) -> bool {
        if !self.plan.enabled {
            return false;
        }
        if !self.sent_initial {
            return true;
        }
        if let (Some(threshold), Some(last)) = (self.next_reset_threshold, self.last_send_at) {
            now.saturating_duration_since(last) >= threshold
        } else {
            false
        }
    }

    fn generate_packets(&self, peer_ip: IpAddr) -> Vec<(Vec<u8>, u64)> {
        let peer_canon = peer_ip.to_canonical();
        let mut out = Vec::new();
        for pkt in &self.plan.packets {
            if !pkt.apply_to.matches_ip(peer_canon) {
                continue;
            }
            let payload = match &pkt.kind {
                UdpNoisePayloadKind::Bytes(bytes) => bytes.to_vec(),
                UdpNoisePayloadKind::Random { length, byte_range } => {
                    let len = usize::try_from(sample_range_u64(*length))
                        .unwrap_or(64)
                        .clamp(1, 65_507);
                    let mut raw = vec![0_u8; len];
                    if aws_lc_rs::rand::fill(&mut raw).is_err() {
                        raw.fill(byte_range.min);
                    } else {
                        for b in &mut raw {
                            *b = byte_range.map_byte(*b);
                        }
                    }
                    raw
                }
            };
            let delay_ms = sample_range_u64(pkt.delay_ms);
            out.push((payload, delay_ms));
        }
        out
    }

    /// Synchronously generates due noise packets along with their configured inter-packet delays
    /// (`delayMs`) so async callers that hold a non-async lock can drop the lock before awaiting.
    pub fn collect_due_noise_packets_with_delays(
        &mut self,
        peer_ip: IpAddr,
        now: Instant,
    ) -> Vec<(Vec<u8>, u64)> {
        if !self.is_due_at(now) {
            return Vec::new();
        }
        let packets = self.generate_packets(peer_ip);
        self.sent_initial = true;
        self.last_send_at = Some(now);
        self.next_reset_threshold = Self::sample_reset_threshold(&self.plan);
        packets
    }

    /// Synchronously generates due noise packets for non-async transmit paths (e.g. QUIC `try_send`),
    /// covering both initial noise (`!sent_initial`) and `resetSecs` idle resend.
    pub fn collect_due_noise_packets(&mut self, peer_ip: IpAddr, now: Instant) -> Vec<Vec<u8>> {
        self.collect_due_noise_packets_with_delays(peer_ip, now)
            .into_iter()
            .map(|(payload, _delay_ms)| payload)
            .collect()
    }

    /// Emits configured noise packets before the next application datagram when either this is the
    /// initial send (`!sent_initial`) or `resetSecs` idle threshold has elapsed.
    ///
    /// # Errors
    /// Propagates any error returned by the caller-provided `transmit` closure.
    pub async fn send_noise_if_needed<F, Fut>(
        &mut self,
        peer_ip: IpAddr,
        mut transmit: F,
    ) -> io::Result<()>
    where
        F: FnMut(Vec<u8>) -> Fut,
        Fut: Future<Output = io::Result<()>>,
    {
        if !self.is_due_at(Instant::now()) {
            return Ok(());
        }

        for (payload, delay_ms) in self.generate_packets(peer_ip) {
            transmit(payload).await?;
            if delay_ms > 0 {
                tokio::time::sleep(Duration::from_millis(delay_ms)).await;
            }
        }
        self.sent_initial = true;
        self.last_send_at = Some(Instant::now());
        self.next_reset_threshold = Self::sample_reset_threshold(&self.plan);
        Ok(())
    }

    pub fn record_app_activity_at(&mut self, now: Instant) {
        self.sent_initial = true;
        self.last_send_at = Some(now);
        if self.next_reset_threshold.is_none() {
            self.next_reset_threshold = Self::sample_reset_threshold(&self.plan);
        }
    }

    pub fn record_app_activity(&mut self) {
        self.record_app_activity_at(Instant::now());
    }
}

#[cfg(test)]
mod udp_noise_sync_tests {
    use super::*;
    use std::net::Ipv4Addr;
    use weneed_routing_core::{InclusiveRangeU64, UdpNoiseApplyTo, UdpNoisePacketPlan};

    fn test_plan(enabled: bool, reset_secs: u64) -> Arc<UdpNoisePlan> {
        Arc::new(UdpNoisePlan {
            enabled,
            packets: vec![UdpNoisePacketPlan {
                kind: UdpNoisePayloadKind::Bytes(Box::from(*b"NOISE_SYNC")),
                delay_ms: InclusiveRangeU64 { min: 0, max: 0 },
                apply_to: UdpNoiseApplyTo::Both,
            }]
            .into_boxed_slice(),
            reset_secs: InclusiveRangeU64 {
                min: reset_secs,
                max: reset_secs,
            },
        })
    }

    #[test]
    fn collect_due_noise_packets_honors_initial_and_reset_secs_idle_resend() {
        let peer = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let t0 = Instant::now();

        // Positive: initial send emits noise; immediate send does not; idle >= resetSecs resends.
        let mut sender = UdpNoiseSender::new(test_plan(true, 5));
        assert_eq!(
            sender.collect_due_noise_packets(peer, t0),
            vec![b"NOISE_SYNC".to_vec()]
        );
        assert_eq!(
            sender.collect_due_noise_packets(peer, t0 + Duration::from_secs(4)),
            Vec::<Vec<u8>>::new()
        );
        assert_eq!(
            sender.collect_due_noise_packets(peer, t0 + Duration::from_secs(5)),
            vec![b"NOISE_SYNC".to_vec()]
        );

        // Negative: resetSecs == 0 emits initial noise once and never resends after idle.
        let mut no_reset = UdpNoiseSender::new(test_plan(true, 0));
        assert_eq!(
            no_reset.collect_due_noise_packets(peer, t0),
            vec![b"NOISE_SYNC".to_vec()]
        );
        assert_eq!(
            no_reset.collect_due_noise_packets(peer, t0 + Duration::from_secs(3600)),
            Vec::<Vec<u8>>::new()
        );

        // Negative: disabled plan never emits noise.
        let mut disabled = UdpNoiseSender::new(test_plan(false, 1));
        assert_eq!(
            disabled.collect_due_noise_packets(peer, t0),
            Vec::<Vec<u8>>::new()
        );
    }
}
