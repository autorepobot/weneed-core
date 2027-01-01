// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! The first local DNS request can be dropped before resolver admission.
//! Drive its receive loop directly so another worker can own the last slot.
use super::*;
use crate::udp_hooks::destinations::Destinations;
use crate::wireguard::stack::accepted_wg_udp_flow;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::Poll;
use tokio::sync::Notify;
use weneed_config_adapter::{GeneralLimits, NativeRateLimitPlan, parse_native_config_json};
use weneed_dns::config_driven_dns::{
    ConfiguredNetworkOwner, prepare_dns_plan, spawn_configured_network_with_platform,
};
use weneed_platform_net::connection_budget::{CoreResourceBudgets, UdpDestKey};
use weneed_routing_core::AccountProtocol;

fn hosts() -> (TunDns, ConfiguredNetworkOwner) {
    // The listener is config data only. Only the hosts table is started.
    let plan = parse_native_config_json(
        r#"{
        "general":{"schema":{"major":1,"minor":0}},
        "inbound":[{"tag":"local","protocol":"socks",
            "listen":{"address":"127.0.0.1","port":10902},
            "settings":{"versions":["5"],"udpRelay":false}}],
        "outbound":[{"tag":"direct","protocol":"direct"}],"route":{"final":"direct"},
        "dns":{"ipStrategy":"ipv4Only","resolvers":[{"tag":"only","type":"hosts",
            "settings":{"entries":{"a.test":["127.0.0.17"]}}}],"final":"only"}
    }"#,
    )
    .expect("synthetic hosts plan");
    let dns = prepare_dns_plan(plan.dns()).expect("local resolver");
    let platform = crate::PlatformNetwork::default();
    let authority = platform.network_authority().clone();
    let parts = spawn_configured_network_with_platform(&dns, platform).expect("hosts owner");
    let service = TunDns::new(
        parts.resolver,
        authority,
        weneed_dns::tun_dns::TunDnsConfig::default(),
    )
    .expect("local DNS service");
    (service, parts.owner)
}

async fn check_query() {
    let (dns, owner) = hosts();
    let source = SocketAddr::from(([10, 11, 12, 2], 40017));
    let target = SocketAddr::from(([192, 0, 2, 1], 53));
    let (_, input) = mpsc::channel(1);
    let (reply, mut output) = mpsc::channel(1);
    let (_, sink) = accepted_wg_udp_flow(1, source, target, input, reply, Arc::<Notify>::default())
        .into_split();
    let rate = PolicyRateLimiter::new(NativeRateLimitPlan {
        upload_bytes_per_sec: 1,
        upload_burst_bytes: 1200,
        download_bytes_per_sec: 0,
        download_burst_bytes: 0,
    });
    let targets = Destinations::new(Some(CoreResourceBudgets::from_limits(GeneralLimits {
        max_udp_destinations_per_session: 1,
        ..Default::default()
    })));
    let grant = Dedicated::reserve(&targets, UdpDestKey::from_ip(target.ip(), target.port()))
        .expect("DNS target");
    let other = UdpDestKey::from_ip([192, 0, 2, 2].into(), 4301);
    let stop = CancellationToken::new();
    let query = b"\x01\x02\x01\0\0\x01\0\0\0\0\0\0\x01a\x04test\0\0\x01\0\x01";
    let (out, mut incoming) = mpsc::channel(1);
    let exchange = Exchange {
        source,
        target,
        replies: &sink,
        idle: None,
        stop: &stop,
        limiter: Some(&rate),
        alias: None,
        user: OwnedInboundUser::Account {
            protocol: AccountProtocol::Wireguard,
            account_id: "local".into(),
            name: "peer".into(),
        },
    };
    let refusals = AtomicUsize::new(0);
    let mut task = Box::pin(exchange.transfer(
        &dns,
        grant,
        DedicatedPacket::Incoming(vec![0; 1300]),
        &mut incoming,
        || {
            refusals.fetch_add(1, Ordering::Relaxed);
        },
    ));
    std::future::poll_fn(|cx| {
        assert!(task.as_mut().poll(cx).is_pending());
        Poll::Ready(())
    })
    .await;
    let sibling = targets
        .begin(other.clone())
        .expect("no charge for an oversized request");
    out.try_send(DedicatedPacket::Incoming(query.to_vec()))
        .expect("retry");
    std::future::poll_fn(|cx| {
        assert!(task.as_mut().poll(cx).is_pending());
        Poll::Ready(())
    })
    .await;
    assert_eq!(refusals.load(Ordering::Relaxed), 1);
    drop(sibling);
    out.try_send(DedicatedPacket::Incoming(query.to_vec()))
        .expect("admitted request");
    drop(out);
    let totals = task.await;
    owner.finish().expect("stop local resolver");
    assert!(targets.begin(other).is_none());
    let reply = output.try_recv().expect("one reply");
    assert_eq!((reply.from, reply.to), (target, source));
    assert!(reply.payload.starts_with(&query[..2]));
    assert!(
        reply
            .payload
            .windows(4)
            .any(|bytes| bytes == [127, 0, 0, 17])
    );
    assert_eq!(
        totals,
        (query.len() as u64, reply.payload.len() as u64, false)
    );
    assert_eq!(refusals.load(Ordering::Relaxed), 1);
    assert!(matches!(
        output.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    ));
}

#[tokio::test]
async fn only_an_admitted_local_query_commits_the_destination() {
    tokio::time::timeout(Duration::from_secs(60), check_query())
        .await
        .expect("hosts request deadline");
}
