// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Exercise re-establishment on a live device after the other end revokes its sessions.
use super::super::device::WgPeerSnapshot;
use super::{
    AmneziaWireConfig, InclusiveRange, WgCidr, WgDevice, WgDeviceHandle, WgEndpointDeviceConfig,
    WgOuterTransport, WgPeerSpec, WgSecretKey, WgStackConfig, key_pair, wireguard_account_id,
};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::time::{Instant, MissedTickBehavior};

pub(super) async fn bind() -> UdpSocket {
    UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind peer")
}

pub(super) fn spawn(
    socket: UdpSocket,
    address: u8,
    seed: u8,
    remote_public: [u8; 32],
    preshared_key: [u8; 32],
    endpoint: SocketAddr,
) -> WgDevice {
    let mut raw = [seed; 32];
    raw[0] |= 1;
    let private_key = WgSecretKey::from_raw_bytes(raw).expect("local key");
    let config = WgEndpointDeviceConfig {
        tag: "bob-cli".into(),
        private_key,
        stack: WgStackConfig {
            addresses: vec![(IpAddr::V4(Ipv4Addr::new(10, 12, 0, address)), 24)],
            mtu: 1420,
            tcp_relay: true,
            udp_relay: false,
            icmp_relay: false,
            max_flows: 64,
            ..Default::default()
        },
        amnezia: AmneziaWireConfig::default(),
        peers: vec![WgPeerSpec {
            remote_public,
            preshared_key,
            endpoint: Some(endpoint),
            allowed_ips: vec![
                WgCidr::from_ip_prefix(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0).expect("all IPv4"),
            ],
            persistent_keepalive: InclusiveRange::single(0),
            reserved: [0, 0, 0],
            name: "srv".into(),
            account_id: wireguard_account_id(&remote_public),
            enabled: true,
            not_before_unix_ms: None,
            expires_at_unix_ms: None,
        }],
        pre_handshake_filter: None,
        ntp_clock: None,
    };
    let (device, _) = WgDevice::spawn(config, WgOuterTransport::UdpSockets(vec![Arc::new(socket)]))
        .expect("spawn peer");
    device
}

pub(super) async fn after_kick(srv: &super::CoreInstance, client: &WgDeviceHandle, account: &str) {
    let bridge = srv.control().api_bridge().expect("management bridge");
    let accounts = bridge.handles().inbound_accounts.expect("account manager");
    let owner = accounts
        .peer_owner_for_test("wg-api")
        .expect("server device");
    reestablish(
        client,
        client.counters().handshakes_completed,
        account,
        async || owner.list_live_peers_for_test().await,
    )
    .await;
}

async fn reestablish(
    client: &WgDeviceHandle,
    before: u64,
    account: &str,
    server_peers: impl AsyncFn() -> Vec<WgPeerSnapshot>,
) {
    let mut last_state = None;
    let result = tokio::time::timeout(Duration::from_secs(3), async {
        let mut check = tokio::time::interval(Duration::from_millis(10));
        check.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let mut next_attempt = Instant::now();
        loop {
            check.tick().await;
            // A delayed initiation also increments the responder counter. The second
            // kick may already have discarded the server state needed for its reply.
            if client.counters().handshakes_completed > before {
                last_state = server_peers()
                    .await
                    .iter()
                    .find(|peer| peer.account_id.as_ref() == account)
                    .map(|peer| (peer.enabled, peer.has_active_session));
                if last_state == Some((true, true)) {
                    return;
                }
            }
            if Instant::now() >= next_attempt {
                client.initiate_handshakes().await;
                next_attempt = Instant::now() + Duration::from_millis(100);
            }
        }
    })
    .await;
    assert!(
        result.is_ok(),
        "no usable session after kick: before={before}, client={:?}, server (enabled, current)={last_state:?}",
        client.counters(),
    );
}

#[tokio::test]
async fn delayed_initiation_from_a_revoked_session_cannot_authorize_redial() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let client_socket = bind().await;
        let server_socket = bind().await;
        let server_addr = server_socket.local_addr().expect("server address");
        let client_addr = client_socket.local_addr().expect("client address");
        let (_, _, client_public) = key_pair(38);
        let (_, _, server_public) = key_pair(18);
        let account = wireguard_account_id(&client_public);
        let server = spawn(server_socket, 1, 18, client_public, [0x77; 32], client_addr);

        // Queue a real initiation before revocation. The client does not start processing
        // packets until the server has discarded the corresponding session state.
        server.handle.initiate_handshakes().await;
        let (size, source) = client_socket
            .peek_from(&mut [0; 2048])
            .await
            .expect("pending initiation");
        assert_eq!(source, server_addr);
        assert!(size > 0);
        assert!(server.handle.kick_account(&account).await);
        let client = spawn(
            client_socket,
            20,
            38,
            server_public,
            [0x77; 32],
            server_addr,
        );
        let mut check = tokio::time::interval(Duration::from_millis(10));
        check.set_missed_tick_behavior(MissedTickBehavior::Delay);
        while client.handle.counters().handshakes_completed == 0 {
            check.tick().await;
        }
        let server_active = async || {
            server
                .handle
                .list_peers()
                .await
                .iter()
                .any(|peer| peer.account_id == account && peer.has_active_session)
        };
        assert!(
            !server_active().await,
            "revoked server accepted a stale response"
        );
        reestablish(&client.handle, 0, &account, async || {
            server.handle.list_peers().await
        })
        .await;
        assert!(
            server_active().await,
            "redial allowed before the server had a current session"
        );
        client.stop().await;
        server.stop().await;
    })
    .await
    .expect("delayed initiation case must settle");
}
