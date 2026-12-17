// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Unit and end-to-end tests for WireGuard multi-IP failover:
//! - Active endpoint pinning during periodic DNS refreshes (anti-roaming).
//! - Rotation on local send route/family unreachable (direct UDP sockets and dual-stack).
//! - Rotation after 2 consecutive missed Handshake Initiations without response and locking
//!   onto the responding IP.
//! - `dial.detour` (`has_detour`) boundary and detour pump local-unreachable failover.
//! - Inner virtual TCP bounded multi-IP failover (RFC 8305 interleaved, capped at 4,
//!   fast TCP RST refusal and timeout deadline slicing) and inner UDP `has_ipv4`/`has_ipv6`
//!   family filtering preservation.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[cfg(feature = "experimental-vless-raw-async")]
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::allowed_ips::WgCidr;
use super::crypto::{WgSecretKey, wireguard_account_id};
use super::device::{WgDevice, WgEndpointDeviceConfig, WgOuterTransport, WgPeerSpec};
use super::protocol::{AmneziaWireConfig, InclusiveRange};
use super::stack::WgStackConfig;
#[cfg(feature = "experimental-vless-raw-async")]
use super::stack::WgVirtualStack;

fn v4_cidr(ip: &str, prefix: u8) -> (IpAddr, u8) {
    (
        IpAddr::V4(ip.parse::<Ipv4Addr>().expect("valid IPv4 test address")),
        prefix,
    )
}

#[cfg(all(feature = "experimental-vless-raw-async", feature = "udp-relay"))]
fn v6_cidr(ip: &str, prefix: u8) -> (IpAddr, u8) {
    (
        IpAddr::V6(ip.parse::<std::net::Ipv6Addr>().expect("valid IPv6 test address")),
        prefix,
    )
}

fn make_peer_spec(
    remote_pk: [u8; 32],
    endpoint: Option<SocketAddr>,
    cidrs: Vec<(IpAddr, u8)>,
    name: &str,
) -> WgPeerSpec {
    WgPeerSpec {
        remote_public: remote_pk,
        preshared_key: [0u8; 32],
        endpoint,
        allowed_ips: cidrs
            .into_iter()
            .map(|(ip, p)| WgCidr::from_ip_prefix(ip, p).expect("valid test CIDR"))
            .collect(),
        persistent_keepalive: InclusiveRange::single(0),
        reserved: [0, 0, 0],
        name: name.into(),
        account_id: wireguard_account_id(&remote_pk),
        enabled: true,
        not_before_unix_ms: None,
        expires_at_unix_ms: None,
    }
}

#[tokio::test]
async fn wireguard_peer_rotates_after_two_missed_initiations_and_locks_on_response() {
    let sk_a = WgSecretKey::generate().expect("generate initiator key");
    let pk_a = sk_a.public_key().expect("initiator public key");
    let sk_b = WgSecretKey::generate().expect("generate responder key");
    let pk_b = sk_b.public_key().expect("responder public key");

    let client_addr: SocketAddr = "198.51.100.1:41100".parse().expect("client addr");
    let dead_ep: SocketAddr = "198.51.100.10:51820".parse().expect("dead endpoint");
    let live_ep: SocketAddr = "198.51.100.20:51820".parse().expect("live endpoint");

    let (a_out_tx, mut a_out_rx) = tokio::sync::mpsc::channel::<(usize, SocketAddr, Vec<u8>)>(128);
    let (a_in_tx, a_in_rx) = tokio::sync::mpsc::channel::<(usize, SocketAddr, Vec<u8>)>(128);
    let (b_out_tx, mut b_out_rx) = tokio::sync::mpsc::channel::<(usize, SocketAddr, Vec<u8>)>(128);
    let (b_in_tx, b_in_rx) = tokio::sync::mpsc::channel::<(usize, SocketAddr, Vec<u8>)>(128);

    let sent_destinations: Arc<Mutex<Vec<SocketAddr>>> = Arc::new(Mutex::new(Vec::new()));
    let sent_c = Arc::clone(&sent_destinations);
    let router = tokio::spawn(async move {
        loop {
            tokio::select! {
                Some((_sock_idx, dst, pkt)) = a_out_rx.recv() => {
                    sent_c
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .push(dst);
                    if dst == live_ep && b_in_tx.send((0, client_addr, pkt)).await.is_err() {
                        break;
                    }
                }
                Some((_sock_idx, _dst, pkt)) = b_out_rx.recv() => {
                    if a_in_tx.send((0, live_ep, pkt)).await.is_err() {
                        break;
                    }
                }
                else => break,
            }
        }
    });

    let mut amnezia_fast = AmneziaWireConfig::default();
    amnezia_fast.rekey_timeout_secs = InclusiveRange::single(1);

    let cfg_a = WgEndpointDeviceConfig {
        tag: "wg-failover-init".into(),
        private_key: sk_a,
        stack: WgStackConfig {
            addresses: vec![v4_cidr("10.90.0.1", 24)],
            accept_inbound: false,
            ..WgStackConfig::default()
        },
        amnezia: amnezia_fast,
        peers: vec![make_peer_spec(
            pk_b,
            None,
            vec![v4_cidr("10.90.0.2", 32)],
            "peer-b",
        )],
        pre_handshake_filter: None,
        ntp_clock: None,
    };
    let cfg_b = WgEndpointDeviceConfig {
        tag: "wg-failover-resp".into(),
        private_key: sk_b,
        stack: WgStackConfig {
            addresses: vec![v4_cidr("10.90.0.2", 24)],
            accept_inbound: true,
            ..WgStackConfig::default()
        },
        amnezia: AmneziaWireConfig::default(),
        peers: vec![make_peer_spec(
            pk_a,
            None,
            vec![v4_cidr("10.90.0.1", 32)],
            "peer-a",
        )],
        pre_handshake_filter: None,
        ntp_clock: None,
    };

    let (dev_a, _acc_a) = WgDevice::spawn(
        cfg_a,
        WgOuterTransport::Channel {
            outbound_tx: a_out_tx,
            inbound_rx: a_in_rx,
            socket_local_addrs: vec![Some(client_addr)],
        },
    )
    .expect("spawn initiator device");
    let (dev_b, _acc_b) = WgDevice::spawn(
        cfg_b,
        WgOuterTransport::Channel {
            outbound_tx: b_out_tx,
            inbound_rx: b_in_rx,
            socket_local_addrs: vec![Some(live_ep)],
        },
    )
    .expect("spawn responder device");

    dev_a
        .handle
        .update_peer_endpoint_candidates(pk_b, vec![dead_ep, live_ep])
        .await;
    let initial = dev_a.handle.list_peers().await;
    assert_eq!(initial.len(), 1);
    assert_eq!(initial[0].endpoint, Some(dead_ep));
    assert_eq!(initial[0].endpoint_candidates, vec![dead_ep, live_ep]);

    dev_a.handle.initiate_handshakes().await;

    // Wait for 2 missed Handshake Initiations on dead_ep (rekey_timeout = 1s each),
    // automatic rotation to live_ep, and completion of the Noise handshake.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    loop {
        let snaps = dev_a.handle.list_peers().await;
        if let Some(peer) = snaps.first()
            && peer.has_active_session
            && peer.endpoint == Some(live_ep)
        {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for 2-miss rotation onto live_ep; snaps={snaps:?}, sent={:?}",
            sent_destinations
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // Verify exactly 2 Handshake Initiations went to dead_ep before switching to live_ep.
    {
        let history = sent_destinations
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let first_live_idx = history
            .iter()
            .position(|&addr| addr == live_ep)
            .expect("must have sent at least one packet to live_ep");
        let dead_before_live = history[..first_live_idx]
            .iter()
            .filter(|&&addr| addr == dead_ep)
            .count();
        assert_eq!(
            dead_before_live, 2,
            "expected exactly 2 missed initiations to dead_ep before rotating; history={history:?}"
        );
    }

    // Tunnel traffic now succeeds on live_ep.
    dev_a
        .handle
        .stack
        .ping(
            IpAddr::V4(Ipv4Addr::new(10, 90, 0, 2)),
            0x301,
            1,
            b"after-rotation".to_vec(),
            Duration::from_secs(12),
        )
        .await
        .expect("ICMP echo must succeed after rotating to live_ep");

    // Simulate a periodic DNS refresh returning [dead_ep, live_ep] (dead_ep still first):
    // active endpoint pinning MUST keep live_ep locked without roaming back to dead_ep.
    let dead_count_before_refresh = sent_destinations
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .iter()
        .filter(|&&addr| addr == dead_ep)
        .count();
    dev_a
        .handle
        .update_peer_endpoint_candidates(pk_b, vec![dead_ep, live_ep])
        .await;
    let after_refresh = dev_a.handle.list_peers().await;
    assert_eq!(
        after_refresh[0].endpoint,
        Some(live_ep),
        "active session must stay pinned to live_ep across DNS refresh"
    );
    dev_a
        .handle
        .stack
        .ping(
            IpAddr::V4(Ipv4Addr::new(10, 90, 0, 2)),
            0x301,
            2,
            b"still-pinned".to_vec(),
            Duration::from_secs(12),
        )
        .await
        .expect("ICMP echo must keep succeeding on pinned live_ep");
    let dead_count_after_refresh = sent_destinations
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .iter()
        .filter(|&&addr| addr == dead_ep)
        .count();
    assert_eq!(
        dead_count_after_refresh, dead_count_before_refresh,
        "pinned peer must not transmit back to dead_ep after DNS refresh"
    );

    dev_a.stop().await;
    dev_b.stop().await;
    router.abort();
    let _ = router.await;
}

#[tokio::test]
async fn wireguard_peer_rotates_immediately_on_local_unreachable_udp_family_mismatch() {
    let sk_a = WgSecretKey::generate().expect("generate initiator key");
    let pk_a = sk_a.public_key().expect("initiator public key");
    let sk_b = WgSecretKey::generate().expect("generate responder key");
    let pk_b = sk_b.public_key().expect("responder public key");

    let sock_a = Arc::new(
        tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind initiator IPv4 UDP socket"),
    );
    let sock_b = Arc::new(
        tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind responder IPv4 UDP socket"),
    );
    let addr_b = sock_b.local_addr().expect("responder local addr");
    let unreachable_v6: SocketAddr = "[2001:db8::1]:51820".parse().expect("test IPv6 candidate");

    let mut amnezia_long = AmneziaWireConfig::default();
    amnezia_long.rekey_timeout_secs = InclusiveRange::single(30);
    let cfg_a = WgEndpointDeviceConfig {
        tag: "wg-unreach-a".into(),
        private_key: sk_a,
        stack: WgStackConfig {
            addresses: vec![v4_cidr("10.91.0.1", 24)],
            accept_inbound: false,
            ..WgStackConfig::default()
        },
        // Use a long rekey timeout (30s) so this test can ONLY pass via immediate
        // local-unreachable rotation (never via timer expiry).
        amnezia: amnezia_long,
        peers: vec![make_peer_spec(
            pk_b,
            None,
            vec![v4_cidr("10.91.0.2", 32)],
            "peer-b",
        )],
        pre_handshake_filter: None,
        ntp_clock: None,
    };
    let cfg_b = WgEndpointDeviceConfig {
        tag: "wg-unreach-b".into(),
        private_key: sk_b,
        stack: WgStackConfig {
            addresses: vec![v4_cidr("10.91.0.2", 24)],
            accept_inbound: true,
            ..WgStackConfig::default()
        },
        amnezia: AmneziaWireConfig::default(),
        peers: vec![make_peer_spec(
            pk_a,
            None,
            vec![v4_cidr("10.91.0.1", 32)],
            "peer-a",
        )],
        pre_handshake_filter: None,
        ntp_clock: None,
    };

    let (dev_a, _acc_a) = WgDevice::spawn(
        cfg_a,
        WgOuterTransport::UdpSocketsWithMeta(vec![(sock_a, false)]),
    )
    .expect("spawn initiator device");
    let (dev_b, _acc_b) = WgDevice::spawn(
        cfg_b,
        WgOuterTransport::UdpSocketsWithMeta(vec![(sock_b, false)]),
    )
    .expect("spawn responder device");

    dev_a
        .handle
        .update_peer_endpoint_candidates(pk_b, vec![unreachable_v6, addr_b])
        .await;
    assert_eq!(dev_a.handle.list_peers().await[0].endpoint, Some(unreachable_v6));

    // Sending to unreachable_v6 over an IPv4-only socket must immediately trigger
    // OuterSendUnreachable -> rotate to addr_b -> complete handshake and echo ICMP.
    // Timeout (15s) stays well below the 30s rekey timer so this only passes via immediate rotation.
    dev_a
        .handle
        .stack
        .ping(
            IpAddr::V4(Ipv4Addr::new(10, 91, 0, 2)),
            0x302,
            1,
            b"local-unreach-failover".to_vec(),
            Duration::from_secs(15),
        )
        .await
        .expect("local-unreachable rotation must reach IPv4 peer without waiting for rekey timer");

    let snaps = dev_a.handle.list_peers().await;
    assert_eq!(snaps[0].endpoint, Some(addr_b));
    assert!(snaps[0].has_active_session);

    dev_a.stop().await;
    dev_b.stop().await;
}

#[tokio::test]
async fn wireguard_dual_stack_socket_selection_switches_family_when_rotating_v6_to_v4() {
    let v4_local: SocketAddr = "0.0.0.0:55101".parse().expect("v4 local");
    let v6_local: SocketAddr = "[::]:55102".parse().expect("v6 local");
    let client_v4_src: SocketAddr = "198.51.100.9:55101".parse().expect("client v4 src");
    let dead_v6: SocketAddr = "[2001:db8::99]:51820".parse().expect("dead v6 candidate");
    let live_v4: SocketAddr = "198.51.100.44:51820".parse().expect("live v4 candidate");

    let sk_a = WgSecretKey::generate().expect("sk_a");
    let pk_a = sk_a.public_key().expect("pk_a");
    let sk_b = WgSecretKey::generate().expect("sk_b");
    let pk_b = sk_b.public_key().expect("pk_b");

    let (a_out_tx, mut a_out_rx) = tokio::sync::mpsc::channel::<(usize, SocketAddr, Vec<u8>)>(128);
    let (a_in_tx, a_in_rx) = tokio::sync::mpsc::channel::<(usize, SocketAddr, Vec<u8>)>(128);
    let (b_out_tx, mut b_out_rx) = tokio::sync::mpsc::channel::<(usize, SocketAddr, Vec<u8>)>(128);
    let (b_in_tx, b_in_rx) = tokio::sync::mpsc::channel::<(usize, SocketAddr, Vec<u8>)>(128);

    let observed_tx: Arc<Mutex<Vec<(usize, SocketAddr)>>> = Arc::new(Mutex::new(Vec::new()));
    let observed_c = Arc::clone(&observed_tx);
    let v6_seen = Arc::new(tokio::sync::Notify::new());
    let v6_seen_c = Arc::clone(&v6_seen);

    let router = tokio::spawn(async move {
        loop {
            tokio::select! {
                Some((sock_idx, dst, pkt)) = a_out_rx.recv() => {
                    observed_c
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .push((sock_idx, dst));
                    if dst == dead_v6 {
                        v6_seen_c.notify_waiters();
                    } else if dst == live_v4 && b_in_tx.send((0, client_v4_src, pkt)).await.is_err() {
                        break;
                    }
                }
                Some((_sock_idx, _dst, pkt)) = b_out_rx.recv() => {
                    if a_in_tx.send((0, live_v4, pkt)).await.is_err() {
                        break;
                    }
                }
                else => break,
            }
        }
    });

    let mut amnezia_long = AmneziaWireConfig::default();
    amnezia_long.rekey_timeout_secs = InclusiveRange::single(30);
    let cfg_a = WgEndpointDeviceConfig {
        tag: "wg-dual-rot-a".into(),
        private_key: sk_a,
        stack: WgStackConfig {
            addresses: vec![v4_cidr("10.92.0.1", 24)],
            accept_inbound: false,
            ..WgStackConfig::default()
        },
        amnezia: amnezia_long,
        peers: vec![make_peer_spec(
            pk_b,
            None,
            vec![v4_cidr("10.92.0.2", 32)],
            "peer-b",
        )],
        pre_handshake_filter: None,
        ntp_clock: None,
    };
    let cfg_b = WgEndpointDeviceConfig {
        tag: "wg-dual-rot-b".into(),
        private_key: sk_b,
        stack: WgStackConfig {
            addresses: vec![v4_cidr("10.92.0.2", 24)],
            accept_inbound: true,
            ..WgStackConfig::default()
        },
        amnezia: AmneziaWireConfig::default(),
        peers: vec![make_peer_spec(
            pk_a,
            None,
            vec![v4_cidr("10.92.0.1", 32)],
            "peer-a",
        )],
        pre_handshake_filter: None,
        ntp_clock: None,
    };

    // Index 0 = IPv4 socket, Index 1 = IPv6 socket. Exercise multi-worker crypto pool (`workers = 4`)
    // so both `engine.rs` and `crypto_actor.rs` transport/promotion paths stay covered.
    let (dev_a, _acc_a) = WgDevice::spawn_with_options(
        cfg_a,
        WgOuterTransport::Channel {
            outbound_tx: a_out_tx,
            inbound_rx: a_in_rx,
            socket_local_addrs: vec![Some(v4_local), Some(v6_local)],
        },
        4,
        None,
    )
    .expect("spawn dual-socket initiator");
    let (dev_b, _acc_b) = WgDevice::spawn(
        cfg_b,
        WgOuterTransport::Channel {
            outbound_tx: b_out_tx,
            inbound_rx: b_in_rx,
            socket_local_addrs: vec![Some(live_v4)],
        },
    )
    .expect("spawn IPv4 responder");

    dev_a
        .handle
        .update_peer_endpoint_candidates(pk_b, vec![dead_v6, live_v4])
        .await;
    let wait_v6 = v6_seen.notified();
    tokio::pin!(wait_v6);
    dev_a.handle.initiate_handshakes().await;

    // Confirm initiation used IPv6 socket index 1 for dead_v6.
    tokio::time::timeout(Duration::from_secs(12), &mut wait_v6)
        .await
        .expect("initiation should be emitted toward dead_v6");
    {
        let tx = observed_tx
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        assert_eq!(
            tx.first().copied(),
            Some((1, dead_v6)),
            "initial IPv6 candidate must use IPv6 outer socket index 1; observed={tx:?}"
        );
    }

    // Report local unreachable on the IPv6 candidate -> must rotate to live_v4,
    // switch outbound socket selection to IPv4 socket index 0, and establish the tunnel.
    dev_a.handle.report_outer_send_unreachable(dead_v6).await;

    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    loop {
        let snaps = dev_a.handle.list_peers().await;
        if let Some(peer) = snaps.first()
            && peer.has_active_session
            && peer.endpoint == Some(live_v4)
        {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for IPv6->IPv4 socket rotation handshake; snaps={snaps:?}"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    dev_a
        .handle
        .stack
        .ping(
            IpAddr::V4(Ipv4Addr::new(10, 92, 0, 2)),
            0x303,
            1,
            b"v6-to-v4-switch".to_vec(),
            Duration::from_secs(12),
        )
        .await
        .expect("ICMP echo must succeed after IPv6->IPv4 outer socket rotation");

    {
        let tx = observed_tx
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        assert!(
            tx.iter().any(|&(idx, dst)| idx == 0 && dst == live_v4),
            "rotated IPv4 candidate must use IPv4 outer socket index 0; observed={tx:?}"
        );
        assert!(
            tx.iter().all(|&(idx, dst)| if dst.is_ipv6() { idx == 1 } else { idx == 0 }),
            "every outer packet must match its target address family socket; observed={tx:?}"
        );
    }

    dev_a.stop().await;
    dev_b.stop().await;
    router.abort();
    let _ = router.await;
}

#[cfg(feature = "experimental-vless-raw-async")]
#[tokio::test]
async fn wireguard_inner_tcp_failover_advances_immediately_on_tcp_rst() {
    use weneed_reality_server_flight::CancellationToken;
    use weneed_tun_tcp::smoltcp::phy::ChecksumCapabilities;
    use weneed_tun_tcp::smoltcp::wire::{
        IpProtocol, Ipv4Packet, Ipv4Repr, TcpControl, TcpPacket, TcpRepr,
    };

    let rst_target: SocketAddr = "10.93.0.10:8080".parse().expect("rst target");
    let live_target: SocketAddr = "10.93.0.20:8080".parse().expect("live target");

    let (client_egress_tx, mut client_egress_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(256);
    let (server_egress_tx, mut server_egress_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(256);

    let (client_stack, _client_acc) = WgVirtualStack::spawn(
        WgStackConfig {
            addresses: vec![v4_cidr("10.93.0.1", 24)],
            accept_inbound: false,
            ..WgStackConfig::default()
        },
        client_egress_tx,
    )
    .expect("spawn client virtual stack");
    let (server_stack, mut server_acc) = WgVirtualStack::spawn(
        WgStackConfig {
            addresses: vec![v4_cidr("10.93.0.20", 24)],
            accept_inbound: true,
            ..WgStackConfig::default()
        },
        server_egress_tx,
    )
    .expect("spawn server virtual stack");

    let client_h = client_stack.handle.clone();
    let server_h = server_stack.handle.clone();
    let rst_sent_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let rst_sent_c = Arc::clone(&rst_sent_count);

    let bridge = tokio::spawn(async move {
        let caps = ChecksumCapabilities::default();
        loop {
            tokio::select! {
                Some(pkt) = client_egress_rx.recv() => {
                    if let Ok(ip_pkt) = Ipv4Packet::new_checked(&pkt)
                        && ip_pkt.next_header() == IpProtocol::Tcp
                        && let Ok(tcp_pkt) = TcpPacket::new_checked(ip_pkt.payload())
                    {
                        let dst_ip = IpAddr::V4(ip_pkt.dst_addr());
                        let dst = SocketAddr::new(dst_ip, tcp_pkt.dst_port());
                        if dst == rst_target && tcp_pkt.syn() && !tcp_pkt.ack() {
                            let tcp_repr = TcpRepr {
                                src_port: tcp_pkt.dst_port(),
                                dst_port: tcp_pkt.src_port(),
                                control: TcpControl::Rst,
                                seq_number: weneed_tun_tcp::smoltcp::wire::TcpSeqNumber(0),
                                ack_number: Some(tcp_pkt.seq_number() + 1),
                                window_len: 0,
                                window_scale: None,
                                max_seg_size: None,
                                sack_permitted: false,
                                sack_ranges: [None, None, None],
                                timestamp: None,
                                payload: &[],
                            };
                            let ip_repr = Ipv4Repr {
                                src_addr: ip_pkt.dst_addr(),
                                dst_addr: ip_pkt.src_addr(),
                                next_header: IpProtocol::Tcp,
                                payload_len: tcp_repr.buffer_len(),
                                hop_limit: 64,
                            };
                            let mut reply = vec![0u8; ip_repr.buffer_len() + tcp_repr.buffer_len()];
                            let mut out_ip = Ipv4Packet::new_unchecked(&mut reply);
                            ip_repr.emit(&mut out_ip, &caps);
                            let mut out_tcp = TcpPacket::new_unchecked(out_ip.payload_mut());
                            tcp_repr.emit(
                                &mut out_tcp,
                                &ip_repr.src_addr.into(),
                                &ip_repr.dst_addr.into(),
                                &caps,
                            );
                            rst_sent_c.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
                            let _ = client_h.try_push_inbound_packet(1, reply);
                            continue;
                        }
                    }
                    let _ = server_h.try_push_inbound_packet(1, pkt);
                }
                Some(pkt) = server_egress_rx.recv() => {
                    let _ = client_h.try_push_inbound_packet(1, pkt);
                }
                else => break,
            }
        }
    });

    let echo = tokio::spawn(async move {
        let mut flow = server_acc.tcp.recv().await.expect("accept live TCP flow");
        assert_eq!(flow.destination, live_target);
        let mut buf = [0u8; 32];
        let n = flow.stream.read(&mut buf).await.expect("server read");
        flow.stream
            .write_all(&buf[..n])
            .await
            .expect("server write");
        flow.stream.shutdown().await.expect("server shutdown");
    });

    let cancel = CancellationToken::new();
    let deadline = std::time::Instant::now() + Duration::from_secs(15);
    let mut stream = super::endpoint_runtime::dial_inner_tcp_candidates(
        &client_stack.handle,
        &[rst_target, live_target],
        deadline,
        &cancel,
    )
    .await
    .expect("inner TCP failover must advance from TCP RST to live candidate");

    assert_eq!(stream.peer_addr(), live_target);
    assert!(
        rst_sent_count.load(std::sync::atomic::Ordering::Acquire) >= 1,
        "first candidate must have been probed and refused with TCP RST"
    );
    stream.write_all(b"rst-failover-ok").await.expect("client write");
    stream.shutdown().await.expect("client shutdown");
    let mut got = Vec::new();
    stream.read_to_end(&mut got).await.expect("client read");
    assert_eq!(got, b"rst-failover-ok");

    echo.await.expect("echo join");
    bridge.abort();
    let _ = bridge.await;
    client_stack.stop().await;
    server_stack.stop().await;
}

#[cfg(feature = "experimental-vless-raw-async")]
mod endpoint_runtime_failover_tests {
    use std::collections::HashMap;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    #[cfg(feature = "udp-relay")]
    use std::time::Instant;
    use std::time::Duration;

    #[cfg(feature = "udp-relay")]
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use weneed_config_adapter::parse_native_config_json;
    use weneed_reality_server_flight::CancellationToken;
    use weneed_routing_core::{DomainName, ResolveError, ResolveQuery, Resolver};
    #[cfg(feature = "udp-relay")]
    use weneed_routing_core::{Destination, Host, Network};

    #[cfg(feature = "udp-relay")]
    use super::v6_cidr;
    use super::{make_peer_spec, v4_cidr};
    use weneed_platform_net::connection_budget::StreamBudget;
    use crate::server_resolution::ServerResolutionBackend;
    use crate::stats_hooks::DynStatsCollector;
    use crate::vless_raw_state::RawCounters;
    #[cfg(feature = "udp-relay")]
    use crate::vless_raw_state::RawSessionFacts;
    use crate::wireguard::crypto::WgSecretKey;
    use crate::wireguard::device::{WgDevice, WgEndpointDeviceConfig, WgOuterTransport};
    use crate::wireguard::endpoint_runtime::WireguardEndpointRuntime;
    use crate::wireguard::protocol::AmneziaWireConfig;
    use crate::wireguard::stack::WgStackConfig;
    use crate::{PlatformNetwork, PolicyEnforcer};

    struct DynamicMultiIpResolver {
        records: Arc<Mutex<HashMap<String, Vec<IpAddr>>>>,
        query_count: Arc<AtomicUsize>,
    }

    impl Resolver for DynamicMultiIpResolver {
        fn lookup(
            &self,
            domain: &DomainName,
            query: ResolveQuery,
        ) -> Result<Vec<IpAddr>, ResolveError> {
            self.query_count.fetch_add(1, Ordering::AcqRel);
            let guard = self
                .records
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let Some(ips) = guard.get(domain.as_str()) else {
                return Err(ResolveError::EmptyResponse);
            };
            let filtered: Vec<IpAddr> = ips
                .iter()
                .copied()
                .filter(|ip| {
                    (ip.is_ipv4() && query.wants_ipv4()) || (ip.is_ipv6() && query.wants_ipv6())
                })
                .collect();
            if filtered.is_empty() {
                Err(ResolveError::EmptyResponse)
            } else {
                Ok(filtered)
            }
        }
    }

    fn encode_b64(bytes: &[u8; 32]) -> String {
        <base64ct::Base64 as base64ct::Encoding>::encode_string(bytes)
    }

    fn build_runtime(
        cfg_json: &serde_json::Value,
        platform: PlatformNetwork,
        resolver_map: Arc<Mutex<HashMap<String, Vec<IpAddr>>>>,
        query_count: Arc<AtomicUsize>,
    ) -> Arc<WireguardEndpointRuntime> {
        let plan = parse_native_config_json(&cfg_json.to_string()).expect("valid native WG config");
        let wg_plan = plan.endpoints()[0].wireguard().clone();
        let backend = ServerResolutionBackend::legacy(Arc::new(DynamicMultiIpResolver {
            records: resolver_map,
            query_count,
        }));
        let ntp = Arc::new(weneed_platform_net::ntp_clock::NtpClock::new(false));
        let policy = Arc::new(PolicyEnforcer::new(
            plan.connection_policy().clone(),
            Arc::clone(&ntp),
        ));
        let stats: DynStatsCollector = Arc::new(crate::stats_hooks::NoopStatsSink);
        Arc::new(WireguardEndpointRuntime::new(
            wg_plan,
            platform,
            #[cfg(target_os = "linux")]
            None,
            backend,
            policy,
            stats,
            ntp,
            StreamBudget::default(),
            Arc::new(RawCounters::default()),
        ))
    }

    #[tokio::test]
    async fn wireguard_runtime_pins_active_peer_endpoint_during_periodic_dns_refresh() {
        let sk_local = WgSecretKey::generate().expect("sk_local");
        let pk_local = sk_local.public_key().expect("pk_local");
        let sk_peer = WgSecretKey::generate().expect("sk_peer");
        let pk_peer = sk_peer.public_key().expect("pk_peer");

        let sock_b = Arc::new(
            tokio::net::UdpSocket::bind("127.0.0.1:0")
                .await
                .expect("bind responder UDP socket"),
        );
        let addr_b = sock_b.local_addr().expect("responder addr");

        let cfg_b = WgEndpointDeviceConfig {
            tag: "wg-pin-resp".into(),
            private_key: sk_peer,
            stack: WgStackConfig {
                addresses: vec![v4_cidr("10.94.0.2", 24)],
                accept_inbound: true,
                ..WgStackConfig::default()
            },
            amnezia: AmneziaWireConfig::default(),
            peers: vec![make_peer_spec(
                pk_local,
                None,
                vec![v4_cidr("10.94.0.1", 32)],
                "client",
            )],
            pre_handshake_filter: None,
            ntp_clock: None,
        };
        let (dev_b, _acc_b) = WgDevice::spawn(
            cfg_b,
            WgOuterTransport::UdpSocketsWithMeta(vec![(sock_b, false)]),
        )
        .expect("spawn responder");

        let cfg = serde_json::json!({
            "general": { "schema": { "major": 1, "minor": 0 } },
            "inbound": [{
                "tag": "s-in",
                "protocol": "socks",
                "listen": { "address": "127.0.0.1", "port": 18201 },
                "settings": { "udpRelay": false }
            }],
            "outbound": [{ "tag": "direct", "protocol": "direct" }],
            "endpoints": [{
                "tag": "wg-pin",
                "type": "wireguard",
                "dial": { "ipStrategy": "ipv4Only" },
                "settings": {
                    "privateKey": encode_b64(sk_local.as_bytes()),
                    "address": ["10.94.0.1/24"],
                    "endpointRefreshSecs": 1,
                    "peers": [{
                        "name": "peer-pin",
                        "publicKey": encode_b64(&pk_peer),
                        "endpoint": { "address": "wg-pin.example.test", "port": addr_b.port() },
                        "allowedIps": ["10.94.0.2/32"]
                    }]
                }
            }],
            "route": { "final": "wg-pin" }
        });

        let dns_map = Arc::new(Mutex::new(HashMap::from([(
            "wg-pin.example.test".to_owned(),
            vec![
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                IpAddr::V4(Ipv4Addr::new(198, 51, 100, 99)),
            ],
        )])));
        let query_count = Arc::new(AtomicUsize::new(0));
        let rt = build_runtime(
            &cfg,
            PlatformNetwork::default(),
            Arc::clone(&dns_map),
            Arc::clone(&query_count),
        );
        rt.start(None, CancellationToken::new())
            .await
            .expect("start wg-pin runtime");

        // Establish an active WireGuard session on 127.0.0.1.
        rt.ping(
            IpAddr::V4(Ipv4Addr::new(10, 94, 0, 2)),
            0x401,
            1,
            b"pin-establish".to_vec(),
            Duration::from_secs(15),
        )
        .await
        .expect("initial ping must establish active session");

        let before = rt.list_live_peers_for_test().await;
        assert_eq!(before[0].endpoint, Some(addr_b));
        assert!(before[0].has_active_session);

        // Reorder DNS so 4 other IPs lead and 127.0.0.1 moves to index 4 (beyond the 4-slot cap).
        {
            let mut guard = dns_map
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.insert(
                "wg-pin.example.test".to_owned(),
                vec![
                    IpAddr::V4(Ipv4Addr::new(198, 51, 100, 51)),
                    IpAddr::V4(Ipv4Addr::new(198, 51, 100, 52)),
                    IpAddr::V4(Ipv4Addr::new(198, 51, 100, 53)),
                    IpAddr::V4(Ipv4Addr::new(198, 51, 100, 54)),
                    IpAddr::V4(Ipv4Addr::LOCALHOST),
                ],
            );
        }

        let target_queries = query_count.load(Ordering::Acquire) + 2;
        let wait_deadline = tokio::time::Instant::now() + Duration::from_secs(15);
        while query_count.load(Ordering::Acquire) < target_queries {
            assert!(
                tokio::time::Instant::now() < wait_deadline,
                "timed out waiting for periodic DNS refreshes"
            );
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        // Synchronize with device actor via list_live_peers_for_test.
        let pinned = rt.list_live_peers_for_test().await;
        assert_eq!(
            pinned[0].endpoint,
            Some(addr_b),
            "active endpoint must remain pinned when still present in refreshed DNS set"
        );
        assert_eq!(pinned[0].endpoint_candidates.len(), 4);
        assert!(pinned[0].endpoint_candidates.contains(&addr_b));
        assert!(
            pinned[0]
                .endpoint_candidates
                .contains(&SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 51)), addr_b.port()))
        );

        rt.ping(
            IpAddr::V4(Ipv4Addr::new(10, 94, 0, 2)),
            0x401,
            2,
            b"still-pinned-after-refresh".to_vec(),
            Duration::from_secs(12),
        )
        .await
        .expect("pinned session must stay healthy after DNS refresh");

        // Now completely remove 127.0.0.1 from DNS -> runtime must update to the new IP.
        let replacement_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77));
        let replacement_ep = SocketAddr::new(replacement_ip, addr_b.port());
        {
            let mut guard = dns_map
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.insert("wg-pin.example.test".to_owned(), vec![replacement_ip]);
        }
        let switch_deadline = tokio::time::Instant::now() + Duration::from_secs(15);
        loop {
            let snaps = rt.list_live_peers_for_test().await;
            if snaps[0].endpoint == Some(replacement_ep) {
                break;
            }
            assert!(
                tokio::time::Instant::now() < switch_deadline,
                "timed out waiting for DNS removal switch to {replacement_ep}; got {snaps:?}"
            );
            tokio::time::sleep(Duration::from_millis(25)).await;
        }

        rt.stop_and_drain(Duration::from_secs(5)).await;
        dev_b.stop().await;
    }

    #[cfg(feature = "udp-relay")]
    #[tokio::test]
    async fn wireguard_runtime_detour_rotates_on_local_unreachable_and_skips_local_sockets() {
        use std::future::Future;
        use std::pin::Pin;

        use crate::dial_detour_hooks::{DetourBackend, DetourHub, PlatformNetworkDetourExt};
        use crate::native_socks_transport::NativeFuture;
        use weneed_platform_net::platform_network::{PlatformIoErrorKind, PlatformNetworkError};
        use crate::udp_hooks::{
            ProtocolUdpConnection, ProtocolUdpReader, ProtocolUdpWriter, UdpConnection,
            UdpDispatchError, UdpOpen, UdpReader, UdpWriter,
        };

        struct LocalUdpReader(Arc<tokio::net::UdpSocket>);
        impl ProtocolUdpReader for LocalUdpReader {
            fn recv(&mut self) -> NativeFuture<'_, Result<Vec<u8>, UdpDispatchError>> {
                let sock = Arc::clone(&self.0);
                Box::pin(async move {
                    let mut buf = vec![0u8; 65536];
                    let n = sock.recv(&mut buf).await.map_err(UdpDispatchError::from)?;
                    buf.truncate(n);
                    Ok(buf)
                })
            }
        }

        struct LocalUdpWriter(Arc<tokio::net::UdpSocket>);
        impl ProtocolUdpWriter for LocalUdpWriter {
            fn send<'a>(&'a mut self, payload: &'a [u8]) -> NativeFuture<'a, Result<(), UdpDispatchError>> {
                let sock = Arc::clone(&self.0);
                Box::pin(async move {
                    sock.send(payload).await.map_err(UdpDispatchError::from)?;
                    Ok(())
                })
            }

            fn close(&mut self) -> NativeFuture<'_, Result<(), UdpDispatchError>> {
                Box::pin(std::future::ready(Ok(())))
            }

            fn finish(&mut self) -> NativeFuture<'_, Result<(), UdpDispatchError>> {
                Box::pin(std::future::ready(Ok(())))
            }
        }

        struct LocalUdpConn(Arc<tokio::net::UdpSocket>);
        impl ProtocolUdpConnection for LocalUdpConn {
            fn lease(&self) -> Option<crate::PathLease> {
                None
            }

            #[cfg(feature = "transport-mkcp")]
            fn mkcp_peer_close(&self) -> Option<CancellationToken> {
                None
            }

            fn split_boxed(self: Box<Self>) -> (UdpReader, UdpWriter) {
                (
                    UdpReader::new(Box::new(LocalUdpReader(Arc::clone(&self.0)))),
                    UdpWriter::new(Box::new(LocalUdpWriter(self.0))),
                )
            }

            fn try_into_multi_target(
                self: Box<Self>,
            ) -> Result<
                crate::udp_hooks::MultiTargetUdpPair,
                Box<dyn ProtocolUdpConnection>,
            > {
                Err(self)
            }

            fn as_any(&self) -> &(dyn std::any::Any + Send) {
                self
            }

            fn into_any(self: Box<Self>) -> Box<dyn std::any::Any + Send> {
                self
            }
        }

        struct FailingSendUdpWriter;
        impl ProtocolUdpWriter for FailingSendUdpWriter {
            fn send<'a>(&'a mut self, _payload: &'a [u8]) -> NativeFuture<'a, Result<(), UdpDispatchError>> {
                Box::pin(std::future::ready(Err(UdpDispatchError::Io(
                    std::io::ErrorKind::HostUnreachable,
                ))))
            }

            fn close(&mut self) -> NativeFuture<'_, Result<(), UdpDispatchError>> {
                Box::pin(std::future::ready(Ok(())))
            }

            fn finish(&mut self) -> NativeFuture<'_, Result<(), UdpDispatchError>> {
                Box::pin(std::future::ready(Ok(())))
            }
        }

        struct PendingUdpReader;
        impl ProtocolUdpReader for PendingUdpReader {
            fn recv(&mut self) -> NativeFuture<'_, Result<Vec<u8>, UdpDispatchError>> {
                Box::pin(std::future::pending())
            }
        }

        struct FailingSendUdpConn;
        impl ProtocolUdpConnection for FailingSendUdpConn {
            fn lease(&self) -> Option<crate::PathLease> {
                None
            }

            #[cfg(feature = "transport-mkcp")]
            fn mkcp_peer_close(&self) -> Option<CancellationToken> {
                None
            }

            fn split_boxed(self: Box<Self>) -> (UdpReader, UdpWriter) {
                (
                    UdpReader::new(Box::new(PendingUdpReader)),
                    UdpWriter::new(Box::new(FailingSendUdpWriter)),
                )
            }

            fn try_into_multi_target(
                self: Box<Self>,
            ) -> Result<
                crate::udp_hooks::MultiTargetUdpPair,
                Box<dyn ProtocolUdpConnection>,
            > {
                Err(self)
            }

            fn as_any(&self) -> &(dyn std::any::Any + Send) {
                self
            }

            fn into_any(self: Box<Self>) -> Box<dyn std::any::Any + Send> {
                self
            }
        }

        struct MockWgDetour {
            live_target: SocketAddr,
            send_fail_target: SocketAddr,
            opened_targets: Arc<Mutex<Vec<Destination>>>,
        }

        impl DetourBackend for MockWgDetour {
            fn connect_tcp<'a>(
                &'a self,
                _outbound_index: usize,
                _target: SocketAddr,
                _deadline: Instant,
                _cancel: CancellationToken,
            ) -> Pin<
                Box<dyn Future<Output = Result<tokio::net::TcpStream, PlatformNetworkError>> + Send + 'a>,
            > {
                Box::pin(std::future::ready(Err(PlatformNetworkError::Connect {
                    kind: PlatformIoErrorKind::ConnectionRefused,
                })))
            }

            fn open_udp<'a>(
                &'a self,
                _outbound_index: usize,
                target: Destination,
                _deadline: Instant,
                _cancel: CancellationToken,
            ) -> Pin<Box<dyn Future<Output = Result<UdpOpen, PlatformNetworkError>> + Send + 'a>>
            {
                let live_target = self.live_target;
                let send_fail_target = self.send_fail_target;
                let opened = Arc::clone(&self.opened_targets);
                Box::pin(async move {
                    opened
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .push(target.clone());
                    let Host::Ip(ip) = target.host() else {
                        return Err(PlatformNetworkError::Connect {
                            kind: PlatformIoErrorKind::Other,
                        });
                    };
                    let addr = SocketAddr::new(*ip, target.port());
                    if addr == send_fail_target {
                        return Ok(UdpOpen {
                            outbound_index: 0,
                            connection: Some(UdpConnection::from_boxed(Box::new(
                                FailingSendUdpConn,
                            ))),
                            stream: None,
                            udp_timeout_secs_override: None,
                        });
                    }
                    if addr != live_target {
                        return Err(PlatformNetworkError::Connect {
                            kind: PlatformIoErrorKind::NetworkUnreachable,
                        });
                    }
                    let sock = tokio::net::UdpSocket::bind("127.0.0.1:0")
                        .await
                        .map_err(|err| PlatformNetworkError::Bind {
                            kind: PlatformIoErrorKind::from_io_error(&err),
                        })?;
                    sock.connect(live_target)
                        .await
                        .map_err(|err| PlatformNetworkError::Connect {
                            kind: PlatformIoErrorKind::from_io_error(&err),
                        })?;
                    Ok(UdpOpen {
                        outbound_index: 0,
                        connection: Some(UdpConnection::from_boxed(Box::new(LocalUdpConn(
                            Arc::new(sock),
                        )))),
                        stream: None,
                        udp_timeout_secs_override: None,
                    })
                })
            }
        }

        let sk_local = WgSecretKey::generate().expect("sk_local");
        let pk_local = sk_local.public_key().expect("pk_local");
        let sk_peer = WgSecretKey::generate().expect("sk_peer");
        let pk_peer = sk_peer.public_key().expect("pk_peer");

        let sock_b = Arc::new(
            tokio::net::UdpSocket::bind("127.0.0.1:0")
                .await
                .expect("bind responder UDP socket"),
        );
        let addr_b = sock_b.local_addr().expect("responder addr");
        let bad_v6_ip: IpAddr = "2001:db8::99".parse().expect("valid IPv6");
        let bad_v6_ep = SocketAddr::new(bad_v6_ip, addr_b.port());
        let bad_v4_send_ip: IpAddr = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 88));
        let bad_v4_send_ep = SocketAddr::new(bad_v4_send_ip, addr_b.port());

        let cfg_b = WgEndpointDeviceConfig {
            tag: "wg-detour-resp".into(),
            private_key: sk_peer,
            stack: WgStackConfig {
                addresses: vec![v4_cidr("10.95.0.2", 24)],
                accept_inbound: true,
                ..WgStackConfig::default()
            },
            amnezia: AmneziaWireConfig::default(),
            peers: vec![make_peer_spec(
                pk_local,
                None,
                vec![v4_cidr("10.95.0.1", 32)],
                "detour-client",
            )],
            pre_handshake_filter: None,
            ntp_clock: None,
        };
        let (dev_b, _acc_b) = WgDevice::spawn(
            cfg_b,
            WgOuterTransport::UdpSocketsWithMeta(vec![(sock_b, false)]),
        )
        .expect("spawn responder");

        let opened_targets = Arc::new(Mutex::new(Vec::new()));
        let mock_backend: Arc<dyn DetourBackend> = Arc::new(MockWgDetour {
            live_target: addr_b,
            send_fail_target: bad_v4_send_ep,
            opened_targets: Arc::clone(&opened_targets),
        });
        let hub = DetourHub::new();
        hub.install(&mock_backend);
        let platform = PlatformNetwork::default().with_detour_hub(Some(hub));

        let cfg = serde_json::json!({
            "general": { "schema": { "major": 1, "minor": 0 } },
            "inbound": [{
                "tag": "s-in",
                "protocol": "socks",
                "listen": { "address": "127.0.0.1", "port": 18202 },
                "settings": { "udpRelay": false }
            }],
            "outbound": [{ "tag": "mock-detour", "protocol": "direct" }],
            "endpoints": [{
                "tag": "wg-detour",
                "type": "wireguard",
                "dial": {
                    "detour": "mock-detour",
                    "ipStrategy": "preferIpv6"
                },
                "settings": {
                    "privateKey": encode_b64(sk_local.as_bytes()),
                    "address": ["10.95.0.1/24"],
                    "peers": [{
                        "name": "peer-detour",
                        "publicKey": encode_b64(&pk_peer),
                        "endpoint": { "address": "wg-detour.example.test", "port": addr_b.port() },
                        "allowedIps": ["10.95.0.2/32"]
                    }]
                }
            }],
            "route": { "final": "wg-detour" }
        });

        let dns_map = Arc::new(Mutex::new(HashMap::from([(
            "wg-detour.example.test".to_owned(),
            vec![bad_v4_send_ip, IpAddr::V4(Ipv4Addr::LOCALHOST), bad_v6_ip],
        )])));
        let query_count = Arc::new(AtomicUsize::new(0));
        let rt = build_runtime(&cfg, platform, dns_map, query_count);
        rt.start(None, CancellationToken::new())
            .await
            .expect("start detour WG runtime");

        assert!(
            rt.bound_outer_addrs_for_test().is_empty(),
            "has_detour endpoint must not bind direct host UDP sockets"
        );
        assert!(rt.has_v6_outer_socket());
        assert!(rt.allows_ipv4_peer_resolution());
        assert!(rt.allows_ipv6_peer_resolution());

        // PreferIpv6 interleaves [bad_v6_ep, bad_v4_send_ep, addr_b]:
        // - bad_v6_ep fails at detour.open_udp with NetworkUnreachable -> rotates to bad_v4_send_ep;
        // - bad_v4_send_ep fails at detour writer.send with HostUnreachable -> rotates to addr_b!
        let initial = rt.list_live_peers_for_test().await;
        assert_eq!(
            initial[0].endpoint_candidates,
            vec![bad_v6_ep, bad_v4_send_ep, addr_b]
        );

        rt.ping(
            IpAddr::V4(Ipv4Addr::new(10, 95, 0, 2)),
            0x402,
            1,
            b"detour-failover-ok".to_vec(),
            Duration::from_secs(15),
        )
        .await
        .expect("detour peer must fail over from unreachable IPv6 candidate to live IPv4");

        let final_snaps = rt.list_live_peers_for_test().await;
        assert_eq!(final_snaps[0].endpoint, Some(addr_b));
        assert!(final_snaps[0].has_active_session);

        let attempted = opened_targets
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        assert!(
            attempted.iter().any(|d| d.host() == &Host::Ip(bad_v6_ip)),
            "expected detour to attempt leading IPv6 candidate first; got {attempted:?}"
        );
        assert!(
            attempted.iter().any(|d| d.host() == &Host::Ip(bad_v4_send_ip)),
            "expected detour to attempt writer-send-failing IPv4 candidate second; got {attempted:?}"
        );
        assert!(
            attempted
                .iter()
                .any(|d| d.host() == &Host::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST))),
            "expected detour to fail over to live IPv4 candidate; got {attempted:?}"
        );

        rt.stop_and_drain(Duration::from_secs(5)).await;
        dev_b.stop().await;
    }

    #[cfg(feature = "udp-relay")]
    #[tokio::test]
    async fn wireguard_inner_tcp_bounded_multi_ip_failover_and_inner_udp_family_filtering() {
        use crate::native_socks_transport::{NativeSocksRead, NativeSocksWrite};

        // Distinct client static keypairs and tunnel IPs for rt_dual, rt_v4, and rt_v6
        // so consecutive runtimes register as independent peers on dev_live and never
        // collide on WireGuard's 20ms per-peer HANDSHAKE_INITIATION_RATE or TAI64N state.
        let sk_dual = WgSecretKey::generate().expect("sk_dual");
        let pk_dual = sk_dual.public_key().expect("pk_dual");
        let sk_v4 = WgSecretKey::generate().expect("sk_v4");
        let pk_v4 = sk_v4.public_key().expect("pk_v4");
        let sk_v6 = WgSecretKey::generate().expect("sk_v6");
        let pk_v6 = sk_v6.public_key().expect("pk_v6");
        let sk_dead = WgSecretKey::generate().expect("sk_dead");
        let pk_dead = sk_dead.public_key().expect("pk_dead");
        let sk_live = WgSecretKey::generate().expect("sk_live");
        let pk_live = sk_live.public_key().expect("pk_live");

        let sock_dead = Arc::new(
            tokio::net::UdpSocket::bind("127.0.0.1:0")
                .await
                .expect("bind dead peer UDP socket"),
        );
        let addr_dead = sock_dead.local_addr().expect("dead peer addr");
        let sock_live = Arc::new(
            tokio::net::UdpSocket::bind("127.0.0.1:0")
                .await
                .expect("bind live peer UDP socket"),
        );
        let addr_live = sock_live.local_addr().expect("live peer addr");

        // Dead peer drops unsolicited TCP SYNs (`accept_inbound: false`) so inner TCP
        // attempts against its subnets hit the per-attempt timeout slice and advance.
        let (dev_dead, _acc_dead) = WgDevice::spawn(
            WgEndpointDeviceConfig {
                tag: "wg-inner-dead".into(),
                private_key: sk_dead,
                stack: WgStackConfig {
                    addresses: vec![v4_cidr("10.96.1.2", 24), v6_cidr("fd96:1::2", 64)],
                    accept_inbound: false,
                    ..WgStackConfig::default()
                },
                amnezia: AmneziaWireConfig::default(),
                peers: vec![make_peer_spec(
                    pk_dual,
                    None,
                    vec![v4_cidr("10.96.0.1", 32), v6_cidr("fd96::1", 128)],
                    "client-dual",
                )],
                pre_handshake_filter: None,
                ntp_clock: None,
            },
            WgOuterTransport::UdpSocketsWithMeta(vec![(sock_dead, false)]),
        )
        .expect("spawn dead inner peer");

        // Live peer accepts both IPv4 and IPv6 TCP + UDP flows and echoes payloads.
        let (dev_live, mut acc_live) = WgDevice::spawn(
            WgEndpointDeviceConfig {
                tag: "wg-inner-live".into(),
                private_key: sk_live,
                stack: WgStackConfig {
                    addresses: vec![v4_cidr("10.96.2.2", 24), v6_cidr("fd96:2::2", 64)],
                    accept_inbound: true,
                    ..WgStackConfig::default()
                },
                amnezia: AmneziaWireConfig::default(),
                peers: vec![
                    make_peer_spec(
                        pk_dual,
                        None,
                        vec![v4_cidr("10.96.0.1", 32), v6_cidr("fd96::1", 128)],
                        "client-dual",
                    ),
                    make_peer_spec(
                        pk_v4,
                        None,
                        vec![v4_cidr("10.96.0.2", 32)],
                        "client-v4",
                    ),
                    make_peer_spec(
                        pk_v6,
                        None,
                        vec![v6_cidr("fd96::2", 128)],
                        "client-v6",
                    ),
                ],
                pre_handshake_filter: None,
                ntp_clock: None,
            },
            WgOuterTransport::UdpSocketsWithMeta(vec![(sock_live, false)]),
        )
        .expect("spawn live inner peer");

        let echo_task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    Some(mut flow) = acc_live.tcp.recv() => {
                        tokio::spawn(async move {
                            let mut buf = vec![0u8; 4096];
                            while let Ok(n) = flow.stream.read(&mut buf).await {
                                if n == 0 {
                                    break;
                                }
                                if flow.stream.write_all(&buf[..n]).await.is_err() {
                                    break;
                                }
                            }
                            let _ = flow.stream.shutdown().await;
                        });
                    }
                    Some(mut udp_flow) = acc_live.udp.recv() => {
                        tokio::spawn(async move {
                            while let Some(dgram) = udp_flow.inbound_rx.recv().await {
                                let mut rep = b"udp:".to_vec();
                                rep.extend_from_slice(&dgram.payload);
                                let _ = udp_flow.send_reply(dgram.dst, dgram.src, rep).await;
                            }
                        });
                    }
                    else => break,
                }
            }
        });

        let dual_cfg = serde_json::json!({
            "general": { "schema": { "major": 1, "minor": 0 } },
            "inbound": [{
                "tag": "s-in",
                "protocol": "socks",
                "listen": { "address": "127.0.0.1", "port": 18203 },
                "settings": { "udpRelay": false }
            }],
            "outbound": [{ "tag": "direct", "protocol": "direct" }],
            "endpoints": [{
                "tag": "wg-inner-dual",
                "type": "wireguard",
                "dial": { "ipStrategy": "ipv4Only" },
                "settings": {
                    "privateKey": encode_b64(sk_dual.as_bytes()),
                    "address": ["10.96.0.1/24", "fd96::1/64"],
                    "peers": [
                        {
                            "name": "peer-dead",
                            "publicKey": encode_b64(&pk_dead),
                            "endpoint": { "address": "127.0.0.1", "port": addr_dead.port() },
                            "allowedIps": ["10.96.1.0/24", "fd96:1::/64"]
                        },
                        {
                            "name": "peer-live",
                            "publicKey": encode_b64(&pk_live),
                            "endpoint": { "address": "127.0.0.1", "port": addr_live.port() },
                            "allowedIps": ["10.96.2.0/24", "fd96:2::/64"]
                        }
                    ]
                }
            }],
            "route": { "final": "wg-inner-dual" }
        });

        let dead_v6_1: IpAddr = "fd96:1::10".parse().expect("dead_v6_1");
        let dead_v6_2: IpAddr = "fd96:1::11".parse().expect("dead_v6_2");
        let dead_v4_1: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 96, 1, 10));
        let dead_v4_2: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 96, 1, 11));
        let live_v4: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 96, 2, 20));
        let live_v6: IpAddr = "fd96:2::20".parse().expect("live_v6");

        let dns_map = Arc::new(Mutex::new(HashMap::from([
            (
                "failover.inner.test".to_owned(),
                // Leading IPv6 family with 2 dead v6 + 1 live v4:
                // RFC 8305 interleaving MUST order [dead_v6_1, live_v4, dead_v6_2] so live_v4 is 2nd!
                vec![dead_v6_1, dead_v6_2, live_v4],
            ),
            (
                "capped.inner.test".to_owned(),
                // 4 dead interleaved candidates followed by live_v4 at slot 5:
                // cap at 4 MUST prevent dialing slot 5!
                vec![dead_v6_1, dead_v6_2, dead_v4_1, dead_v4_2, live_v4],
            ),
            (
                "udp-dual.inner.test".to_owned(),
                vec![live_v6, live_v4],
            ),
        ])));
        let query_count = Arc::new(AtomicUsize::new(0));
        let rt_dual = build_runtime(
            &dual_cfg,
            PlatformNetwork::default(),
            Arc::clone(&dns_map),
            Arc::clone(&query_count),
        );
        rt_dual
            .start(None, CancellationToken::new())
            .await
            .expect("start dual WG runtime");

        // Pre-warm handshake to peer-live so inner TCP connect timing only measures failover.
        rt_dual
            .ping(
                IpAddr::V4(Ipv4Addr::new(10, 96, 2, 2)),
                0x403,
                1,
                b"warmup".to_vec(),
                Duration::from_secs(15),
            )
            .await
            .expect("warm up live peer");

        // 1. Check RFC 8305 interleaving and 4-candidate cap in resolve_inner_target_candidates.
        let cancel = CancellationToken::new();
        let interleaved = rt_dual
            .resolve_inner_target_candidates(
                &Destination::new(
                    Network::Tcp,
                    Host::Domain(DomainName::new("failover.inner.test").expect("domain")),
                    8080,
                ),
                Instant::now() + Duration::from_secs(15),
                &cancel,
            )
            .await
            .expect("resolve failover.inner.test");
        assert_eq!(
            interleaved,
            vec![
                SocketAddr::new(dead_v6_1, 8080),
                SocketAddr::new(live_v4, 8080),
                SocketAddr::new(dead_v6_2, 8080),
            ],
            "inner TCP candidates must be RFC 8305 family-interleaved"
        );

        let capped = rt_dual
            .resolve_inner_target_candidates(
                &Destination::new(
                    Network::Tcp,
                    Host::Domain(DomainName::new("capped.inner.test").expect("domain")),
                    8080,
                ),
                Instant::now() + Duration::from_secs(15),
                &cancel,
            )
            .await
            .expect("resolve capped.inner.test");
        assert_eq!(
            capped,
            vec![
                SocketAddr::new(dead_v6_1, 8080),
                SocketAddr::new(dead_v4_1, 8080),
                SocketAddr::new(dead_v6_2, 8080),
                SocketAddr::new(dead_v4_2, 8080),
            ],
            "inner TCP candidates must be capped at 4 after RFC 8305 interleaving"
        );

        // 2. Live inner TCP connect_raw_tcp fails over from dead_v6_1 to live_v4 and carries data.
        let facts = Arc::new(RawSessionFacts::new());
        let counters = Arc::new(RawCounters::default());
        let target_ok = Destination::new(
            Network::Tcp,
            Host::Domain(DomainName::new("failover.inner.test").expect("domain")),
            8080,
        );
        let ready = rt_dual
            .connect_raw_tcp(
                &target_ok,
                Instant::now() + Duration::from_secs(6),
                &cancel,
                facts,
                &counters,
            )
            .await
            .expect("connect_raw_tcp must fail over from dead_v6_1 to live_v4");
        let crate::socks_raw_async_session::RawUploadReady::Vless(mut stream) = ready else {
            panic!("expected RawUploadReady::Vless from WireGuard connect_raw_tcp");
        };
        let payload = b"inner-tcp-failover-ok";
        let mut written = 0usize;
        while written < payload.len() {
            let n = stream
                .writer
                .write(&payload[written..])
                .await
                .expect("write inner tcp");
            assert!(n > 0, "inner tcp write returned zero bytes");
            written += n;
        }
        let mut echoed = vec![0u8; payload.len()];
        let mut read_total = 0usize;
        while read_total < payload.len() {
            let n = stream
                .reader
                .read(&mut echoed[read_total..])
                .await
                .expect("read inner tcp");
            assert!(n > 0, "unexpected EOF reading echoed inner tcp payload");
            read_total += n;
        }
        assert_eq!(echoed, payload);
        stream
            .writer
            .close_session()
            .await
            .expect("close inner tcp");

        // 3. 5-IP domain where only slot 5 is live MUST fail because cap is 4.
        let facts_cap = Arc::new(RawSessionFacts::new());
        let target_capped = Destination::new(
            Network::Tcp,
            Host::Domain(DomainName::new("capped.inner.test").expect("domain")),
            8080,
        );
        let cap_res = rt_dual
            .connect_raw_tcp(
                &target_capped,
                Instant::now() + Duration::from_millis(800),
                &cancel,
                facts_cap,
                &counters,
            )
            .await;
        assert!(
            cap_res.is_err(),
            "5th candidate beyond 4-candidate cap must not be dialed"
        );

        rt_dual.stop_and_drain(Duration::from_secs(5)).await;

        // 4. Inner UDP has_ipv4 / has_ipv6 filtering preservation on IPv4-only and IPv6-only endpoints.
        let v4_only_cfg = serde_json::json!({
            "general": { "schema": { "major": 1, "minor": 0 } },
            "inbound": [{
                "tag": "s-in",
                "protocol": "socks",
                "listen": { "address": "127.0.0.1", "port": 18204 },
                "settings": { "udpRelay": false }
            }],
            "outbound": [{ "tag": "direct", "protocol": "direct" }],
            "endpoints": [{
                "tag": "wg-inner-v4only",
                "type": "wireguard",
                "dial": { "ipStrategy": "ipv4Only" },
                "settings": {
                    "privateKey": encode_b64(sk_v4.as_bytes()),
                    "address": ["10.96.0.2/24"],
                    "peers": [{
                        "name": "peer-live",
                        "publicKey": encode_b64(&pk_live),
                        "endpoint": { "address": "127.0.0.1", "port": addr_live.port() },
                        "allowedIps": ["10.96.2.0/24", "fd96:2::/64"]
                    }]
                }
            }],
            "route": { "final": "wg-inner-v4only" }
        });
        let rt_v4 = build_runtime(
            &v4_only_cfg,
            PlatformNetwork::default(),
            Arc::clone(&dns_map),
            Arc::clone(&query_count),
        );
        rt_v4
            .start(None, CancellationToken::new())
            .await
            .expect("start v4-only WG runtime");

        // Explicit IPv6 target on IPv4-only tunnel must be rejected with DnsNoAddress.
        let v6_err = rt_v4
            .open_outbound_udp_with_mode(
                &Destination::new(Network::Udp, Host::Ip(live_v6), 5353),
                false,
                Instant::now() + Duration::from_secs(15),
                &cancel,
            )
            .await;
        assert!(
            matches!(
                v6_err,
                Err(crate::udp_hooks::UdpDispatchError::Dispatch(
                    crate::TcpDispatchError::DnsNoAddress
                ))
            ),
            "IPv4-only WG inner UDP must reject IPv6 target with DnsNoAddress"
        );

        // Dual-stack domain [live_v6, live_v4] must filter out live_v6 and send over live_v4.
        let udp_conn_v4 = rt_v4
            .open_outbound_udp_with_mode(
                &Destination::new(
                    Network::Udp,
                    Host::Domain(DomainName::new("udp-dual.inner.test").expect("domain")),
                    5353,
                ),
                false,
                Instant::now() + Duration::from_secs(15),
                &cancel,
            )
            .await
            .expect("IPv4-only WG inner UDP must filter dual-stack domain to IPv4");
        let (mut udp_r4, mut udp_w4) = udp_conn_v4.split();
        udp_w4.send(b"v4-udp-ok").await.expect("send inner udp4");
        let rep4 = tokio::time::timeout(Duration::from_secs(15), udp_r4.recv())
            .await
            .expect("recv inner udp4 timeout")
            .expect("recv inner udp4");
        assert_eq!(rep4, b"udp:v4-udp-ok");

        // Multi-target inner UDP writer (`WgMultiUdpWriter`) must also preserve `has_ipv4`/`has_ipv6`.
        let multi_v4 = rt_v4
            .open_outbound_udp_with_mode(
                &Destination::new(
                    Network::Udp,
                    Host::Domain(DomainName::new("udp-dual.inner.test").expect("domain")),
                    5353,
                ),
                true,
                Instant::now() + Duration::from_secs(15),
                &cancel,
            )
            .await
            .expect("open multi-target IPv4-only inner UDP");
        let (mut multi_r4, mut multi_w4) = multi_v4
            .try_into_multi_target()
            .ok()
            .expect("multi-target UDP split must succeed");
        let multi_v6_err = multi_w4
            .send_to(
                &Destination::new(Network::Udp, Host::Ip(live_v6), 5353),
                b"blocked-v6",
            )
            .await;
        assert!(
            matches!(
                multi_v6_err,
                Err(crate::udp_hooks::UdpDispatchError::Dispatch(
                    crate::TcpDispatchError::DnsNoAddress
                ))
            ),
            "multi-target IPv4-only WG inner UDP must reject IPv6 send_to with DnsNoAddress"
        );
        multi_w4
            .send_to(
                &Destination::new(
                    Network::Udp,
                    Host::Domain(DomainName::new("udp-dual.inner.test").expect("domain")),
                    5353,
                ),
                b"multi-v4-ok",
            )
            .await
            .expect("multi-target IPv4-only WG inner UDP domain send must succeed");
        let (_src4, mrep4) = tokio::time::timeout(Duration::from_secs(15), multi_r4.recv_with_addr())
            .await
            .expect("recv multi udp4 timeout")
            .expect("recv multi udp4");
        assert_eq!(mrep4, b"udp:multi-v4-ok");
        rt_v4.stop_and_drain(Duration::from_secs(5)).await;

        let v6_only_cfg = serde_json::json!({
            "general": { "schema": { "major": 1, "minor": 0 } },
            "inbound": [{
                "tag": "s-in",
                "protocol": "socks",
                "listen": { "address": "127.0.0.1", "port": 18205 },
                "settings": { "udpRelay": false }
            }],
            "outbound": [{ "tag": "direct", "protocol": "direct" }],
            "endpoints": [{
                "tag": "wg-inner-v6only",
                "type": "wireguard",
                "dial": { "ipStrategy": "ipv4Only" },
                "settings": {
                    "privateKey": encode_b64(sk_v6.as_bytes()),
                    "address": ["fd96::2/64"],
                    "peers": [{
                        "name": "peer-live",
                        "publicKey": encode_b64(&pk_live),
                        "endpoint": { "address": "127.0.0.1", "port": addr_live.port() },
                        "allowedIps": ["10.96.2.0/24", "fd96:2::/64"]
                    }]
                }
            }],
            "route": { "final": "wg-inner-v6only" }
        });
        let rt_v6 = build_runtime(
            &v6_only_cfg,
            PlatformNetwork::default(),
            Arc::clone(&dns_map),
            Arc::clone(&query_count),
        );
        rt_v6
            .start(None, CancellationToken::new())
            .await
            .expect("start v6-only WG runtime");

        let v4_err = rt_v6
            .open_outbound_udp_with_mode(
                &Destination::new(Network::Udp, Host::Ip(live_v4), 5353),
                false,
                Instant::now() + Duration::from_secs(15),
                &cancel,
            )
            .await;
        assert!(
            matches!(
                v4_err,
                Err(crate::udp_hooks::UdpDispatchError::Dispatch(
                    crate::TcpDispatchError::DnsNoAddress
                ))
            ),
            "IPv6-only WG inner UDP must reject IPv4 target with DnsNoAddress"
        );

        let udp_conn_v6 = rt_v6
            .open_outbound_udp_with_mode(
                &Destination::new(
                    Network::Udp,
                    Host::Domain(DomainName::new("udp-dual.inner.test").expect("domain")),
                    5353,
                ),
                false,
                Instant::now() + Duration::from_secs(15),
                &cancel,
            )
            .await
            .expect("IPv6-only WG inner UDP must filter dual-stack domain to IPv6");
        let (mut udp_r6, mut udp_w6) = udp_conn_v6.split();
        udp_w6.send(b"v6-udp-ok").await.expect("send inner udp6");
        let rep6 = tokio::time::timeout(Duration::from_secs(15), udp_r6.recv())
            .await
            .expect("recv inner udp6 timeout")
            .expect("recv inner udp6");
        assert_eq!(rep6, b"udp:v6-udp-ok");

        rt_v6.stop_and_drain(Duration::from_secs(5)).await;
        dev_dead.stop().await;
        dev_live.stop().await;
        echo_task.abort();
        let _ = echo_task.await;
    }
}
