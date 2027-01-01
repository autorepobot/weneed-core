// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Real TUN supervisor with a memory packet channel and held loopback endpoints.
use super::*;
use crate::{
    NetworkAuthority, NetworkPath, NetworkSourceSnapshot, PathId, PlatformPolicyError,
    PlatformSocketDescriptor, PlatformSocketPolicy, PlatformSocketRef,
};
use tokio::net::UdpSocket;

struct Leased;
impl PlatformSocketPolicy for Leased {
    fn requires_network_path(&self) -> bool {
        true
    }
    fn protect(
        &self,
        _: PlatformSocketDescriptor,
        _: PlatformSocketRef<'_>,
    ) -> Result<(), PlatformPolicyError> {
        Ok(())
    }
}
fn paths(sequence: u64, selected: u64, live: &[u64]) -> NetworkSourceSnapshot {
    NetworkSourceSnapshot {
        source_epoch: 1,
        accepted_sequence: sequence,
        resolver_view: 0,
        default_ipv4: Some(PathId(selected)),
        paths: live
            .iter()
            .map(|id| NetworkPath::new(PathId(*id), Some(Ipv4Addr::LOCALHOST.into())))
            .collect(),
    }
}
async fn exchange(
    core: &TunCore,
    app: &mut MemoryPacketIo,
    peer: &UdpSocket,
    salt: u8,
) -> (SocketAddr, bool) {
    let target = ipv4(peer.local_addr().expect("local endpoint"));
    let request = datagram(source(17), target, 23, salt);
    let prior = core.udp_snapshot();
    inject(app, &request).await;
    let mut bytes = [0; 32];
    let (n, from) = tokio::time::timeout(Duration::from_secs(15), peer.recv_from(&mut bytes))
        .await
        .unwrap_or_else(|_| panic!("missing outbound {salt} {:?}", core.udp_snapshot()))
        .expect("outbound UDP");
    assert_eq!(&bytes[..n], request.payload.as_slice());
    let sent = peer
        .send_to(&bytes[..n], from)
        .await
        .expect("physical echo");
    assert_eq!(sent, n);
    let handed = tokio::time::timeout(Duration::from_secs(15), async {
        let mut check = tokio::time::interval(Duration::from_millis(10));
        loop {
            if let Some(packet) = app.try_recv().expect("memory link") {
                let response = decode_udp_packet(&packet, MTU).expect("reply frame");
                assert_eq!(response.source, request.destination);
                assert_eq!(response.destination, request.source);
                assert_eq!(response.payload, request.payload);
                return true;
            }
            let now = core.udp_snapshot();
            if now.stale_replies > prior.stale_replies
                || now.failed_sessions > prior.failed_sessions
                || now.response_drops > prior.response_drops
            {
                return false;
            }
            check.tick().await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("reply {salt} never settled {:?}", core.udp_snapshot()));
    (from, handed)
}

async fn exercise(remove_primary: bool) {
    let owner = NetworkAuthority::from_snapshot(paths(1, 1, &[1, 2])).expect("two paths");
    let network = PlatformNetwork::new(Arc::new(Leased), PlatformNetworkCoverage::all())
        .with_network_authority(owner.clone());
    let mut config = direct_config();
    config["inbound"][0]["settings"]["udpNat"]["mapping"] = json!("endpointIndependent");
    let (device, mut app) = MemoryPacketIo::pair(MTU, 64).expect("memory TUN");
    let a = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("first peer");
    let b = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("second peer");
    let core = prepare(&config, network)
        .start(device, TunTcpConfig::default())
        .await
        .expect("memory core");
    let (one, warm) = exchange(&core, &mut app, &a, 1).await;
    assert!(warm, "initial TUN delivery {:?}", core.udp_snapshot());
    owner
        .apply_snapshot(paths(2, 2, &[1, 2]))
        .expect("retain first path");
    let (two, ok) = exchange(&core, &mut app, &b, 2).await;
    assert!(ok);
    assert_ne!(one, two, "both physical paths must be open");
    assert_eq!(core.udp_snapshot().tasks_started, 1);
    assert_eq!(owner.snapshot().active_leases, 2);
    let (from, handed) = if remove_primary {
        owner
            .apply_snapshot(paths(3, 2, &[2]))
            .expect("withdraw original");
        exchange(&core, &mut app, &b, 3).await
    } else {
        owner
            .apply_snapshot(paths(3, 1, &[1]))
            .expect("withdraw second");
        tokio::time::timeout(Duration::from_secs(15), async {
            while owner.snapshot().active_leases != 1 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("secondary lease returned");
        let blocked = datagram(
            source(17),
            ipv4(b.local_addr().expect("second peer")),
            11,
            9,
        );
        inject(&mut app, &blocked).await;
        wait(&core, |s| {
            s.failed_sessions > 0 || s.blocked_datagrams > 0 || s.sent_datagrams > 2
        })
        .await;
        exchange(&core, &mut app, &a, 4).await
    };
    // The record may keep the initial lease identifier, but the retired
    // transport must not stay registered until the surviving one also exits.
    let retired = tokio::time::timeout(Duration::from_secs(15), async {
        while owner.snapshot().active_leases != 1 {
            tokio::task::yield_now().await;
        }
    })
    .await;
    let active_before_close = owner.snapshot().active_leases;
    let end = core.udp_snapshot();
    let report = core.stop().await.expect("stop synthetic session");
    println!(
        "supervisor primary_removed={remove_primary} first={one} second={two} surviving={from} delivered={handed} snapshot={end:?} clean={}",
        report.cleanup_clean
    );
    assert!(report.cleanup_clean, "{report:?}");
    assert_eq!(owner.snapshot().active_leases, 0);
    assert!(
        retired.is_ok() && active_before_close == 1,
        "removed primary={remove_primary}, registered before close={active_before_close}"
    );
    assert_eq!(end.tasks_started, 1, "the surviving flow was torn down");
    assert_eq!(end.failed_sessions, 0);
    assert_eq!(end.sent_datagrams, 3);
    assert_eq!(end.received_datagrams, 3);
    assert_eq!(end.blocked_datagrams, u64::from(!remove_primary));
    assert_eq!(from, if remove_primary { two } else { one });
    assert!(handed, "healthy physical reply was not published");
    assert_eq!(end.stale_replies, 0);
}

#[tokio::test]
async fn primary_withdrawal_does_not_filter_the_other_physical_reply() {
    tokio::time::timeout(Duration::from_secs(60), exercise(true))
        .await
        .expect("primary removal");
}

#[tokio::test]
async fn repeating_a_withdrawn_secondary_target_does_not_fail_the_primary_session() {
    tokio::time::timeout(Duration::from_secs(60), exercise(false))
        .await
        .expect("secondary removal");
}
