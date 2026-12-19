// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use super::{PhysicalServer, RawEndpoint};
use crate::{PlatformNetwork, PlatformNetworkError};
use crate::dial_detour_hooks::PlatformNetworkDetourExt as _;
use weneed_reality_server_flight::CancellationToken;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use weneed_config_adapter::{AddressPlan, OutboundProtocolPlan, parse_native_config_json};
use weneed_platform_net::{
    PlatformAddressFamily, PlatformIoErrorKind, PlatformNetworkCoverage, PlatformPolicyError,
    PlatformSocketDescriptor, PlatformSocketKind, PlatformSocketPolicy, PlatformSocketRef,
};
use weneed_routing_core::{
    Destination, DomainName, FirstAddress, Host, Network, ResolveError, ResolveQuery, Resolver,
};

use crate::dial_detour_hooks::{DetourBackend, DetourHub};
use crate::server_resolution::{ServerEndpointResolver, ServerResolutionBackend};
use crate::shadowsocks_udp::{
    ServerUdpDecodeOutcome, decode_server_udp_packet, encode_server_udp_reply,
};
use crate::udp_hooks::{UdpConnection, UdpOpen};
use crate::vless_raw_native::types::{RawEndpointPrepareContext, WsDomainResolutionMode};
use crate::vless_raw_state::RawCounters;

struct StaticResolver(Vec<IpAddr>);
impl Resolver for StaticResolver {
    fn lookup(&self, _domain: &DomainName, _query: ResolveQuery) -> Result<Vec<IpAddr>, ResolveError> {
        Ok(self.0.clone())
    }
}

struct RejectV6UdpPolicy {
    attempts: Arc<Mutex<Vec<PlatformAddressFamily>>>,
}
impl PlatformSocketPolicy for RejectV6UdpPolicy {
    fn protect(
        &self,
        descriptor: PlatformSocketDescriptor,
        _socket: PlatformSocketRef<'_>,
    ) -> Result<(), PlatformPolicyError> {
        if descriptor.kind() == PlatformSocketKind::Udp {
            self.attempts
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(descriptor.family());
            if descriptor.family() == PlatformAddressFamily::Ipv6 {
                return Err(PlatformPolicyError::SourceAddressUnavailable);
            }
        }
        Ok(())
    }
}

struct DenyAllUdpPolicy {
    attempts: Arc<Mutex<usize>>,
}
impl PlatformSocketPolicy for DenyAllUdpPolicy {
    fn protect(
        &self,
        descriptor: PlatformSocketDescriptor,
        _socket: PlatformSocketRef<'_>,
    ) -> Result<(), PlatformPolicyError> {
        if descriptor.kind() == PlatformSocketKind::Udp {
            let mut count = self
                .attempts
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            *count += 1;
            return Err(PlatformPolicyError::Denied);
        }
        Ok(())
    }
}

fn prepare_ss_udp_endpoint(
    port: u16,
    platform: PlatformNetwork,
    backend: Option<ServerResolutionBackend>,
) -> RawEndpoint {
    let json = format!(
        r#"{{
            "general": {{"schema": {{"major": 1, "minor": 0}}}},
            "inbound": [{{
                "tag": "in-socks",
                "protocol": "socks",
                "listen": {{"address": "127.0.0.1", "port": 1080}},
                "settings": {{"udpRelay": false}}
            }}],
            "outbound": [{{
                "tag": "ss-udp",
                "protocol": "shadowsocks",
                "server": {{"address": "ss-udp.test", "port": {port}}},
                "settings": {{"method": "none", "password": "", "udpRelay": true}}
            }}],
            "route": {{"final": "ss-udp"}}
        }}"#
    );
    let parsed = parse_native_config_json(&json).expect("parse Shadowsocks UDP config");
    let outbound = &parsed.outbounds()[0];
    let OutboundProtocolPlan::Shadowsocks(_) = outbound.protocol() else {
        panic!("expected Shadowsocks outbound plan");
    };
    RawEndpoint::prepare(
        outbound,
        RawEndpointPrepareContext {
            platform,
            download_platform: None,
            client: None,
            counters: Arc::new(RawCounters::default()),
            resolution_backend: backend,
            selector: Arc::new(FirstAddress),
            ws_domain_mode: WsDomainResolutionMode::Scoped,
            quic_general: weneed_config_adapter::NativeQuicGeneralPlan::default(),
            quic_limits: weneed_config_adapter::GeneralQuicLimits::default(),
            resource_budgets: None,
            runtime: None,
        },
    )
    .expect("prepare Shadowsocks UDP endpoint")
}

#[tokio::test]
async fn shadowsocks_native_udp_direct_skips_unreachable_v6_and_connects_interleaved_v4() {
    let live_server = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind loopback SS UDP server");
    let port = live_server.local_addr().expect("live SS server addr").port();
    let v6_1: IpAddr = "2001:db8::1".parse().expect("valid v6");
    let v6_2: IpAddr = "2001:db8::2".parse().expect("valid v6");
    let v6_3: IpAddr = "2001:db8::3".parse().expect("valid v6");
    let live_v4: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let v4_2: IpAddr = "192.0.2.2".parse().expect("valid v4");

    let attempts = Arc::new(Mutex::new(Vec::new()));
    let platform = PlatformNetwork::new(
        Arc::new(RejectV6UdpPolicy {
            attempts: Arc::clone(&attempts),
        }),
        PlatformNetworkCoverage::all(),
    );
    let backend = ServerResolutionBackend::legacy(Arc::new(StaticResolver(vec![
        v6_1, v6_2, v6_3, live_v4, v4_2,
    ])));
    let ep = prepare_ss_udp_endpoint(port, platform, Some(backend));

    let dest = Destination::new(
        Network::Udp,
        Host::Ip(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 12))),
        53,
    );
    let cancel = CancellationToken::new();
    let mut ready = ep
        .open_shadowsocks_udp_session(
            &dest,
            Instant::now() + Duration::from_secs(5),
            &cancel,
            None,
        )
        .await
        .expect("direct SS native UDP should skip unreachable v6 and connect interleaved v4");

    ready
        .writer
        .send(b"direct-ss-udp-ping")
        .await
        .expect("send SS UDP datagram");
    let mut buf = [0u8; 256];
    let (n, peer) =
        tokio::time::timeout(Duration::from_secs(3), live_server.recv_from(&mut buf))
            .await
            .expect("live SS server recv before timeout")
            .expect("live SS server recv_from");
    let ServerUdpDecodeOutcome::SessionPacket { payload, .. } = decode_server_udp_packet(
        peer,
        &buf[..n],
        weneed_config_adapter::ShadowsocksMethod::None,
        &[],
        None,
        None,
        None,
        None,
        None,
        None,
        None,
    )
    .expect("decode SS UDP request")
    else {
        panic!("expected session packet");
    };
    assert_eq!(payload, b"direct-ss-udp-ping");

    let reply = encode_server_udp_reply(
        weneed_config_adapter::ShadowsocksMethod::None,
        &[],
        [0u8; 8],
        None,
        &dest,
        b"direct-ss-udp-pong",
        None,
    )
    .expect("encode SS UDP reply");
    live_server
        .send_to(&reply, peer)
        .await
        .expect("send SS UDP reply");
    let got = tokio::time::timeout(Duration::from_secs(3), ready.reader.recv())
        .await
        .expect("recv SS UDP reply before timeout")
        .expect("recv SS UDP reply");
    assert_eq!(got, b"direct-ss-udp-pong");

    let recorded = attempts
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    assert!(
        recorded.ends_with(&[PlatformAddressFamily::Ipv4]),
        "expected interleaved IPv4 candidate to win after IPv6 skip: {recorded:?}"
    );
    assert!(
        recorded.len() <= 2,
        "interleaving must advance directly from v6_1 to live_v4: {recorded:?}"
    );
}

#[tokio::test]
async fn shadowsocks_native_udp_direct_stops_on_hard_policy_denial() {
    let live_v4: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let v4_2: IpAddr = "192.0.2.2".parse().expect("valid v4");
    let dest = Destination::new(
        Network::Udp,
        Host::Ip(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 12))),
        53,
    );
    let cancel = CancellationToken::new();
    let denied_attempts = Arc::new(Mutex::new(0usize));
    let denied_platform = PlatformNetwork::new(
        Arc::new(DenyAllUdpPolicy {
            attempts: Arc::clone(&denied_attempts),
        }),
        PlatformNetworkCoverage::all(),
    );
    let denied_backend =
        ServerResolutionBackend::legacy(Arc::new(StaticResolver(vec![live_v4, v4_2])));
    let denied_ep = prepare_ss_udp_endpoint(8388, denied_platform, Some(denied_backend));
    let err = denied_ep
        .open_shadowsocks_udp_session(
            &dest,
            Instant::now() + Duration::from_secs(5),
            &cancel,
            None,
        )
        .await
        .err()
        .expect("hard policy Denied must fail without advancing");
    assert_eq!(
        err,
        crate::udp_hooks::UdpDispatchError::Platform(PlatformNetworkError::PolicyDenied {
            reason: PlatformPolicyError::Denied,
        })
    );
    assert_eq!(
        *denied_attempts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner),
        1,
        "hard policy denial must stop after first candidate"
    );
}

struct RecordingDetourBackend {
    unreachable_ip: Option<IpAddr>,
    opened: Arc<Mutex<Vec<Destination>>>,
}
impl DetourBackend for RecordingDetourBackend {
    fn connect_tcp<'a>(
        &'a self,
        _outbound_index: usize,
        _target: SocketAddr,
        _deadline: Instant,
        _cancel: CancellationToken,
    ) -> Pin<
        Box<
            dyn Future<Output = Result<tokio::net::TcpStream, PlatformNetworkError>>
                + Send
                + 'a,
        >,
    > {
        Box::pin(async { Err(PlatformNetworkError::PurposeKindMismatch) })
    }

    fn open_udp<'a>(
        &'a self,
        outbound_index: usize,
        target: Destination,
        _deadline: Instant,
        _cancel: CancellationToken,
    ) -> Pin<Box<dyn Future<Output = Result<UdpOpen, PlatformNetworkError>> + Send + 'a>> {
        Box::pin(async move {
            self.opened
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(target.clone());
            if let Some(bad_ip) = self.unreachable_ip
                && target.host() == &Host::Ip(bad_ip)
            {
                return Err(PlatformNetworkError::Connect {
                    kind: PlatformIoErrorKind::NetworkUnreachable,
                });
            }
            let (tx, rx) = mpsc::channel(4);
            Ok(UdpOpen {
                outbound_index,
                connection: Some(UdpConnection::from_channel(rx, tx)),
                stream: None,
                udp_timeout_secs_override: None,
            })
        })
    }
}

#[tokio::test]
async fn shadowsocks_native_udp_detour_handles_domain_resolver_failover() {
    let v6_1: IpAddr = "2001:db8::10".parse().expect("valid v6");
    let v6_2: IpAddr = "2001:db8::11".parse().expect("valid v6");
    let live_v4: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let v4_2: IpAddr = "192.0.2.20".parse().expect("valid v4");

    let opened_resolved = Arc::new(Mutex::new(Vec::new()));
    let hub1 = DetourHub::new();
    let backend1: Arc<dyn DetourBackend> = Arc::new(RecordingDetourBackend {
        unreachable_ip: Some(v6_1),
        opened: Arc::clone(&opened_resolved),
    });
    hub1.install(&backend1);
    let platform1 = PlatformNetwork::default()
        .with_detour_index(Some(0))
        .with_detour_hub(Some(Arc::clone(&hub1)));
    let dns_backend = ServerResolutionBackend::legacy(Arc::new(StaticResolver(vec![
        v6_1, v6_2, live_v4, v4_2,
    ])));
    let mut ep_resolved = prepare_ss_udp_endpoint(8388, platform1.clone(), Some(dns_backend.clone()));
    Arc::make_mut(&mut ep_resolved.dial).server = PhysicalServer::Endpoint(ServerEndpointResolver::new(
        AddressPlan::Domain("ss-detour.test".to_owned()),
        8388,
        None,
        None,
        false,
        true,
        None,
        Some(dns_backend),
        Arc::new(FirstAddress),
        platform1.network_authority().clone(),
    ));

    let dest = Destination::new(
        Network::Udp,
        Host::Ip(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 15))),
        53,
    );
    let cancel = CancellationToken::new();
    let mut ready = ep_resolved
        .open_shadowsocks_udp_session(
            &dest,
            Instant::now() + Duration::from_secs(5),
            &cancel,
            None,
        )
        .await
        .expect("detour+domainResolver SS UDP should skip unreachable v6 and open live v4");
    ready
        .writer
        .send(b"detour-resolved-echo")
        .await
        .expect("send over detour SS UDP");
    let echoed = tokio::time::timeout(Duration::from_secs(3), ready.reader.recv())
        .await
        .expect("recv detour SS UDP reply before timeout")
        .expect("recv detour SS UDP reply");
    assert_eq!(echoed, b"detour-resolved-echo");
    let opened = opened_resolved
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    assert_eq!(opened.len(), 2);
    assert_eq!(opened[0].host(), &Host::Ip(v6_1));
    assert_eq!(opened[1].host(), &Host::Ip(live_v4));
}

#[tokio::test]
async fn shadowsocks_native_udp_detour_preserves_domain_passthrough_without_resolver() {
    let live_v4: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let dest = Destination::new(
        Network::Udp,
        Host::Ip(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 15))),
        53,
    );
    let cancel = CancellationToken::new();
    let opened_passthrough = Arc::new(Mutex::new(Vec::new()));
    let hub2 = DetourHub::new();
    let backend2: Arc<dyn DetourBackend> = Arc::new(RecordingDetourBackend {
        unreachable_ip: None,
        opened: Arc::clone(&opened_passthrough),
    });
    hub2.install(&backend2);
    let platform2 = PlatformNetwork::default()
        .with_detour_index(Some(0))
        .with_detour_hub(Some(Arc::clone(&hub2)));
    let mut ep_passthrough = prepare_ss_udp_endpoint(
        8388,
        platform2.clone(),
        Some(ServerResolutionBackend::legacy(Arc::new(StaticResolver(vec![live_v4])))),
    );
    Arc::make_mut(&mut ep_passthrough.dial).server = PhysicalServer::Endpoint(ServerEndpointResolver::new(
        AddressPlan::Domain("ss-passthrough.test".to_owned()),
        8388,
        None,
        None,
        true,
        true,
        None,
        None,
        Arc::new(FirstAddress),
        platform2.network_authority().clone(),
    ));
    let mut ready_pt = ep_passthrough
        .open_shadowsocks_udp_session(
            &dest,
            Instant::now() + Duration::from_secs(5),
            &cancel,
            None,
        )
        .await
        .expect("detour without domainResolver must pass domain through cleanly");
    ready_pt
        .writer
        .send(b"detour-domain-passthrough")
        .await
        .expect("send over detour domain passthrough");
    let echoed_pt = tokio::time::timeout(Duration::from_secs(3), ready_pt.reader.recv())
        .await
        .expect("recv passthrough reply before timeout")
        .expect("recv passthrough reply");
    assert_eq!(echoed_pt, b"detour-domain-passthrough");
    let pt_opened = opened_passthrough
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    assert_eq!(pt_opened.len(), 1);
    assert_eq!(
        pt_opened[0].host(),
        &Host::Domain(DomainName::new("ss-passthrough.test").expect("valid domain"))
    );
}
