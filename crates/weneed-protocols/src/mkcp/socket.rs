// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::io;
use std::net::IpAddr;
use std::sync::Arc;

use tokio::net::UdpSocket;
use tokio::sync::Mutex;

use weneed_platform_net::anti_dpi::UdpNoiseSender;
use crate::{NetworkAuthority, PathLease};

/// Connected UDP with admission checked at the actual nonblocking syscall.
pub struct LeasedUdp {
    pub socket: weneed_platform_net::platform_network::OutboundSocket<UdpSocket>,
    pub authority: NetworkAuthority,
    pub lease: PathLease,
    pub udp_noise: Option<Arc<Mutex<UdpNoiseSender>>>,
    pub peer_ip: Option<IpAddr>,
}

impl LeasedUdp {
    /// Receives a datagram after verifying active path-lease admission.
    ///
    /// # Errors
    /// Returns an error if path admission is revoked or the underlying UDP receive fails.
    pub async fn recv(&self, bytes: &mut [u8]) -> io::Result<usize> {
        loop {
            self.socket.readable().await?;
            let result = self
                .authority
                .with_path_lease_admission(&self.lease, || self.socket.try_recv(bytes));
            match result.map_err(admission_error)? {
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                result => return result,
            }
        }
    }

    async fn send_raw(&self, bytes: &[u8]) -> io::Result<usize> {
        loop {
            self.socket.writable().await?;
            let result = self
                .authority
                .with_path_lease_admission(&self.lease, || self.socket.try_send(bytes));
            match result.map_err(admission_error)? {
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                result => return result,
            }
        }
    }

    /// Sends a datagram (preceded by any configured UDP noise) after checking path admission.
    ///
    /// # Errors
    /// Returns an error if path admission is revoked or sending the noise or payload datagram fails.
    pub async fn send(&self, bytes: &[u8]) -> io::Result<usize> {
        if let (Some(noise_arc), Some(peer_ip)) = (self.udp_noise.as_ref(), self.peer_ip) {
            let mut sender = noise_arc.lock().await;
            sender
                .send_noise_if_needed(peer_ip, |pkt| async move {
                    self.send_raw(&pkt).await.map(|_| ())
                })
                .await?;
        }
        let sent = self.send_raw(bytes).await?;
        if let Some(noise_arc) = self.udp_noise.as_ref() {
            noise_arc.lock().await.record_app_activity();
        }
        Ok(sent)
    }
}

fn admission_error(error: crate::NetworkAdmissionError) -> io::Error {
    io::Error::new(io::ErrorKind::ConnectionAborted, error)
}

#[cfg(test)]
mod mkcp_udp_noise_tests {
    use super::*;
    use std::net::Ipv4Addr;
    use std::time::{Duration, Instant};
    use weneed_platform_net::PlatformNetwork;
    use weneed_platform_net::platform_network::OutboundDialConfig;
    use weneed_reality_server_flight::CancellationToken;
    use weneed_routing_core::{
        InclusiveRangeU64, UdpNoiseApplyTo, UdpNoisePacketPlan, UdpNoisePayloadKind, UdpNoisePlan,
    };

    #[tokio::test]
    async fn mkcp_leased_udp_preserves_and_emits_udp_noise() {
        let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let peer_addr = peer.local_addr().unwrap();
        let cancel = CancellationToken::new();

        // Positive: into_parts_with_udp_noise retains udpNoise and emits it before first mKCP datagram.
        let dial = OutboundDialConfig {
            udp_noise: Some(UdpNoisePlan {
                enabled: true,
                packets: vec![UdpNoisePacketPlan {
                    kind: UdpNoisePayloadKind::Bytes(Box::from(*b"MKCP_NOISE")),
                    delay_ms: InclusiveRangeU64 { min: 0, max: 0 },
                    apply_to: UdpNoiseApplyTo::Both,
                }]
                .into_boxed_slice(),
                reset_secs: InclusiveRangeU64 { min: 0, max: 0 },
            }),
            ..OutboundDialConfig::default()
        };
        let platform = PlatformNetwork::default().with_outbound_dial(dial);
        let (socket, lease, udp_noise, peer_ip) = platform
            .connect_udp_with_lease(
                crate::PlatformNetworkPurpose::VlessMkcpUdp,
                peer_addr,
                None,
                Instant::now() + Duration::from_secs(5),
                &cancel,
                None,
            )
            .unwrap()
            .into_parts_with_udp_noise();
        let mkcp_udp = LeasedUdp {
            socket,
            authority: platform.network_authority().clone(),
            lease,
            udp_noise,
            peer_ip,
        };
        mkcp_udp.send(b"MKCP_DATA_1").await.unwrap();
        mkcp_udp.send(b"MKCP_DATA_2").await.unwrap();

        let mut buf = [0u8; 64];
        let (n1, _) = tokio::time::timeout(Duration::from_secs(1), peer.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n1], b"MKCP_NOISE");
        let (n2, _) = tokio::time::timeout(Duration::from_secs(1), peer.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n2], b"MKCP_DATA_1");
        let (n3, _) = tokio::time::timeout(Duration::from_secs(1), peer.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n3], b"MKCP_DATA_2");

        // Negative: without udpNoise configured, first packet is the application datagram directly.
        let plain_platform = PlatformNetwork::default();
        let (socket2, lease2, noise2, peer_ip2) = plain_platform
            .connect_udp_with_lease(
                crate::PlatformNetworkPurpose::VlessMkcpUdp,
                peer_addr,
                None,
                Instant::now() + Duration::from_secs(5),
                &cancel,
                None,
            )
            .unwrap()
            .into_parts_with_udp_noise();
        assert!(noise2.is_none());
        let mkcp_plain = LeasedUdp {
            socket: socket2,
            authority: plain_platform.network_authority().clone(),
            lease: lease2,
            udp_noise: noise2,
            peer_ip: peer_ip2,
        };
        mkcp_plain.send(b"MKCP_PLAIN").await.unwrap();
        let (n4, _) = tokio::time::timeout(Duration::from_secs(1), peer.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n4], b"MKCP_PLAIN");
    }
}
