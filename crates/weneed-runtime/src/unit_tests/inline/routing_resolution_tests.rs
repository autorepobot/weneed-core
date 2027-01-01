// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::OnceLock;
use std::time::Duration;

use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use weneed_config_adapter::parse_native_config_json;
use weneed_routing_core::{FirstAddress, TcpFragmentMode};

use super::*;
use crate::config_driven_dns::{
    prepare_dns_plan_with_remote_and_quic, spawn_configured_network_with_platform,
};
use crate::{AllowAllSocketPolicy, PlatformNetwork, PlatformNetworkCoverage};

fn test_authority_and_platform() -> (NetworkAuthority, PlatformNetwork) {
    let authority = NetworkAuthority::from_snapshot(crate::NetworkSourceSnapshot {
        source_epoch: 1,
        accepted_sequence: 1,
        default_ipv4: Some(crate::PathId(1)),
        paths: vec![crate::NetworkPath::new(crate::PathId(1), None)],
        resolver_view: 1,
    })
    .unwrap();
    let platform = PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::all(),
    )
    .with_network_authority(authority.clone());
    (authority, platform)
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end reverse mapping enrichment and view isolation test"
)]
fn reverse_mapping_enriches_plan_scoped_non_destructively_and_isolates_views() {
    let cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [
            {"tag": "socks-in", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": 1080}, "settings": {"udpRelay": false}}
        ],
        "outbound": [
            {"tag": "proxy", "protocol": "socks", "server": {"address": "127.0.0.1", "port": 1088}},
            {"tag": "direct", "protocol": "direct"}
        ],
        "dns": {
            "reverseMapping": true,
            "resolvers": [
                {"tag": "h", "type": "hosts", "settings": {"entries": {"seed.test": "198.51.100.1"}}}
            ],
            "final": "h"
        },
        "route": {
            "rules": [
                {
                    "when": {
                        "all": [
                            {"domain": ["app.rev.test"]},
                            {"hasDomain": true},
                            {"inboundTargetType": ["ip"]},
                            {"dstIp": ["198.51.100.0/24"]}
                        ]
                    },
                    "action": {"type": "route", "outbound": "proxy"}
                }
            ],
            "final": "direct"
        }
    });
    let config = parse_native_config_json(&cfg.to_string()).unwrap();
    let prepared = prepare_dns_plan_with_remote_and_quic(config.dns(), config.quic()).unwrap();
    let (auth, platform) = test_authority_and_platform();
    let parts = spawn_configured_network_with_platform(&prepared, platform.clone()).unwrap();

    let digest = config.dns().unwrap().native().unwrap().resolver_identity_digest(0);
    let rm = parts.resolver.fake_ip_registry().unwrap().reverse_mapping().unwrap();
    let scope = auth.resolver_scope();
    let mapped_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77));
    let client_a = IpAddr::V4(Ipv4Addr::new(10, 9, 0, 2));
    let client_b = IpAddr::V4(Ipv4Addr::new(10, 9, 0, 3));

    rm.record(
        "app.rev.test",
        &[mapped_ip],
        Duration::from_secs(30),
        ReverseMappingView {
            capture_domain: Box::from("default"),
            client_ip: Some(client_a),
            resolver_scope: Some(scope),
            leaf_tag: Some(Box::from("h")),
            leaf_digest: digest,
            leaf_gen: 1,
        },
    );

    let slot = Arc::new(OnceLock::new());
    slot.set(parts.resolver.clone()).unwrap();
    let backend = ServerResolutionBackend::configured(slot);
    let (routes, _) = TcpDispatcher::from_native_plans(
        config.outbounds(),
        config.routing(),
        backend.scoped(Instant::now() + Duration::from_secs(5), &CancellationToken::new()),
        FirstAddress,
        &platform,
    )
    .unwrap();
    let planner = NativeRoutePlanner::new(routes, backend, auth, false);

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let cancel = CancellationToken::new();
        let dst = Destination::new(Network::Tcp, Host::Ip(mapped_ip), 443);

        // Same client IP matches reverse-mapped domain + hasDomain + inboundTargetType=="ip" + dstIp,
        // while preserving raw Host::Ip in `plan.target`.
        let plan_a = planner
            .plan_scoped(
                &dst,
                Instant::now() + Duration::from_secs(2),
                &cancel,
                Some(scope),
                IngressRequest {
                    source: Some(SocketAddr::new(client_a, 54321)),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(plan_a.outbound_index, 0); // proxy
        assert_eq!(plan_a.target, dst);

        // Different client IP view misses to `final` ("direct", index 1).
        let plan_b = planner
            .plan_scoped(
                &dst,
                Instant::now() + Duration::from_secs(2),
                &cancel,
                Some(scope),
                IngressRequest {
                    source: Some(SocketAddr::new(client_b, 54322)),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(plan_b.outbound_index, 1);

        // Multi-domain ambiguity on `client_a` causes lookup_unambiguous -> None (misses to `direct`).
        rm.record(
            "other.rev.test",
            &[mapped_ip],
            Duration::from_secs(30),
            ReverseMappingView {
                capture_domain: Box::from("default"),
                client_ip: Some(client_a),
                resolver_scope: Some(scope),
                leaf_tag: Some(Box::from("h")),
                leaf_digest: digest,
                leaf_gen: 1,
            },
        );
        let plan_ambiguous = planner
            .plan_scoped(
                &dst,
                Instant::now() + Duration::from_secs(2),
                &cancel,
                Some(scope),
                IngressRequest {
                    source: Some(SocketAddr::new(client_a, 54323)),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(plan_ambiguous.outbound_index, 1);
    });

    let _ = parts.owner.finish();
}

#[test]
fn local_time_is_pinned_before_the_first_async_route_step() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use weneed_protocols::native_socks_transport::{NativeFuture, TcpSniffSource};
    use weneed_routing_core::{CompiledTimeZone, LocalTimeZone, SniffResult};

    struct ChangeZone(Arc<LocalTimeZone>);

    impl TcpSniffSource for ChangeZone {
        fn sniff_initial_bytes<'a>(
            &'a mut self,
            _: u16,
            _: &'a SniffRulePlan,
            _: bool,
            _: bool,
            _: &'a CancellationToken,
        ) -> NativeFuture<'a, Result<Option<SniffResult>, TcpDispatchError>> {
            Box::pin(async move {
                self.0.publish(Arc::new(CompiledTimeZone::from_posix("UTC0").expect("UTC")));
                Ok(None)
            })
        }
    }

    let config = parse_native_config_json(&json!({
        "general":{"schema":{"major":1,"minor":0}},
        "inbound":[{"tag":"socket","protocol":"socks","listen":{"address":"127.0.0.1","port":1080},"settings":{"udpRelay":false}}],
        "outbound":[{"tag":"hit","protocol":"direct"},{"tag":"miss","protocol":"direct"}],
        "route":{"rules":[
            {"action":{"type":"sniff","protocols":["http"]}},
            {"when":{"timeWindow":[{"start":"09:00","end":"10:00"}]},
             "action":{"type":"route","outbound":"hit"}}
        ],"final":"miss"}
    }).to_string()).expect("time window plan");
    let rules = config.routing().and_then(weneed_config_adapter::RoutingPlan::native_rules)
        .expect("rules");
    let env = NativeRouteRule::find_shared_route_env(rules).expect("route environment");
    let slot = env.local_time().expect("local time was requested");
    slot.publish(Arc::new(CompiledTimeZone::from_posix("CST-8").expect("east")));
    let counter = Arc::new(AtomicUsize::new(0));
    let reads = Arc::clone(&counter);
    env.install_unix_ms_clock(move || {
        reads.fetch_add(1, Ordering::Relaxed);
        3_600_000
    });
    let mut source = ChangeZone(Arc::clone(slot));
    let cancel = CancellationToken::new();
    let ctx = RouteStepDriveCtx {
        backend: None,
        deadline: Instant::now() + Duration::from_secs(30),
        cancellation: &cancel,
        scope: None,
        has_high_trust_domain: false,
        ntp_clock: None,
    };
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("runtime");
    let (decision, _) = runtime.block_on(drive_native_route_steps_borrowed(
        rules, Some("miss"), Destination::new(Network::Tcp, Host::Ip(Ipv4Addr::LOCALHOST.into()), 80),
        Some(&mut source), &[], &IngressContext::default(), &ctx,
    )).expect("route with timezone change");
    assert!(matches!(decision, NativeStepOutcome::Outbound {tag, ..} if tag.as_ref() == "hit"));
    assert_eq!(counter.load(Ordering::Relaxed), 1);
    assert_eq!(slot.snapshot().expect("new zone").offset_secs_at(0), Some(0));
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end route step execution covering sniff, resolve, options, and ICMP guards"
)]
fn drive_native_route_steps_executes_sniff_resolve_options_and_icmp_guards() {
    let cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [
            {"tag": "tun-in", "protocol": "tun", "settings": {"address": ["198.18.0.1/30"], "dns": {"mode": "hijackOnly"}}}
        ],
        "outbound": [
            {"tag": "proxy", "protocol": "socks", "server": {"address": "127.0.0.1", "port": 1088}},
            {"tag": "direct", "protocol": "direct"}
        ],
        "dns": {
            "resolvers": [
                {"tag": "h", "type": "hosts", "settings": {"entries": {"step.http.example": "192.0.2.55"}}}
            ],
            "final": "h"
        },
        "route": {
            "rules": [
                {"when": {"network": ["tcp"]}, "auditTag": "a-sniff", "action": {"type": "sniff", "overrideDest": true, "protocols": ["http"], "timeoutMs": 500}},
                {"when": {"domain": ["step.http.example"]}, "action": {"type": "resolve", "resolver": "h", "overrideDest": true}},
                {"when": {"httpAttrs": {":method": "^GET$"}}, "auditTag": "a-opts", "action": {"type": "setOptions", "udpConnect": true, "tcpFragment": {"enabled": true, "mode": "tlsSni"}}},
                {"when": {"all": [{"dstIp": ["192.0.2.55/32"]}, {"domain": ["step.http.example"]}]}, "auditTag": "a-out", "action": {"type": "route", "outbound": "direct"}},
                {"when": {"any": [{"all": [{"network": ["udp"]}, {"dstPort": [53]}]}, {"all": [{"network": ["icmp"]}, {"dstIp": ["1.1.1.1/32"]}]}]}, "action": {"type": "hijackDns"}},
                {"when": {"network": ["icmp"]}, "auditTag": "a-reply", "action": {"type": "reject", "method": "reply"}}
            ],
            "final": "proxy"
        }
    });
    let config = parse_native_config_json(&cfg.to_string()).unwrap();
    let routing_plan = config.routing().unwrap();
    let rules = routing_plan.native_rules().unwrap();
    let final_out = routing_plan.final_outbound();
    let prepared = prepare_dns_plan_with_remote_and_quic(config.dns(), config.quic()).unwrap();
    let (auth, platform) = test_authority_and_platform();
    let parts = spawn_configured_network_with_platform(&prepared, platform).unwrap();
    let slot = Arc::new(OnceLock::new());
    slot.set(parts.resolver.clone()).unwrap();
    let backend = ServerResolutionBackend::configured(slot);

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let cancel = CancellationToken::new();
        let scope = Some(auth.resolver_scope());

        // 1. TCP HTTP stream -> sniff(overrideDest) -> resolve(hosts -> 192.0.2.55) -> setOptions(httpAttrs) -> route(direct)
        let raw_req = b"GET /health HTTP/1.1\r\nHost: step.http.example\r\n\r\nPING";
        let (mut client_io, server_io) = tokio::io::duplex(2048);
        tokio::spawn(async move {
            client_io.write_all(raw_req).await.unwrap();
            let _ = client_io.shutdown().await;
        });
        let init_dst = Destination::new(Network::Tcp, Host::Ip("93.184.216.34".parse().unwrap()), 80);
        let drive_ctx = RouteStepDriveCtx {
            backend: Some(&backend),
            deadline: Instant::now() + Duration::from_secs(2),
            cancellation: &cancel,
            scope,
            has_high_trust_domain: false,
            ntp_clock: None,
        };
        let (prefixed, out) = drive_native_route_steps(
            rules,
            final_out,
            init_dst,
            Some(server_io),
            &[],
            &IngressContext::default(),
            &drive_ctx,
        )
        .await
        .unwrap();

        match out {
            NativeStepOutcome::Outbound {
                tag,
                target,
                options,
                dial_addresses,
                audit_tags,
                ..
            } => {
                assert_eq!(tag.as_ref(), "direct");
                assert_eq!(
                    target.host(),
                    &Host::Domain(DomainName::new("step.http.example").unwrap())
                );
                assert_eq!(options.udp_connect, Some(true));
                assert!(matches!(
                    options.tcp_fragment.as_ref().unwrap().mode,
                    TcpFragmentMode::TlsSni { .. }
                ));
                assert_eq!(dial_addresses, vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 55))]);
                assert_eq!(
                    audit_tags.as_ref(),
                    &[Box::from("a-sniff"), Box::from("a-opts"), Box::from("a-out")]
                );
            }
            other => panic!("expected Outbound, got {other:?}"),
        }
        let mut replayed = Vec::new();
        prefixed.unwrap().read_to_end(&mut replayed).await.unwrap();
        assert_eq!(replayed, raw_req);

        // 2. UDP port 53 -> HijackDns accepted, whereas ICMP port 53 -> RouteRejected!
        let udp_dns = Destination::new(Network::Udp, Host::Ip("1.1.1.1".parse().unwrap()), 53);
        let (_, udp_out) = drive_native_route_steps::<tokio::io::DuplexStream>(
            rules,
            final_out,
            udp_dns,
            None,
            &[],
            &IngressContext::default(),
            &drive_ctx,
        )
        .await
        .unwrap();
        assert!(matches!(udp_out, NativeStepOutcome::HijackDns { .. }));

        let icmp_53 = Destination::new(Network::Udp, Host::Ip("1.1.1.1".parse().unwrap()), 53);
        let (_, icmp_out) = drive_native_route_steps::<tokio::io::DuplexStream>(
            rules,
            final_out,
            icmp_53,
            None,
            &[],
            &IngressContext {
                route_network: Some(RouteNetwork::Icmp),
                ..Default::default()
            },
            &drive_ctx,
        )
        .await
        .unwrap();
        assert!(matches!(
            icmp_out,
            NativeStepOutcome::Rejected {
                method: RejectMethod::Default,
                ..
            }
        ));

        // 3. ICMP 1.1.1.2 -> Reject(Reply) accepted!
        let icmp_0 = Destination::new(Network::Udp, Host::Ip("1.1.1.2".parse().unwrap()), 0);
        let (_, icmp_reply_out) = drive_native_route_steps::<tokio::io::DuplexStream>(
            rules,
            final_out,
            icmp_0,
            None,
            &[],
            &IngressContext {
                route_network: Some(RouteNetwork::Icmp),
                ..Default::default()
            },
            &drive_ctx,
        )
        .await
        .unwrap();
        assert_eq!(
            icmp_reply_out,
            NativeStepOutcome::Rejected {
                method: RejectMethod::Reply,
                audit_tags: Box::new([Box::from("a-reply")]),
            }
        );
    });

    let _ = parts.owner.finish();
}

#[test]
fn build_icmp_echo_reply_synthesizes_valid_v4_and_v6_packets() {
    // IPv4 ICMP Echo Request (20B header + 8B ICMP + 5B payload = 33B, odd payload tests RFC 1071 pad)
    let payload = b"hello";
    let total = 28 + payload.len();
    let mut req4 = vec![0u8; total];
    req4[0] = 0x45;
    req4[2..4].copy_from_slice(&(u16::try_from(total).unwrap()).to_be_bytes());
    req4[8] = 64;
    req4[9] = 1; // ICMP
    req4[12..16].copy_from_slice(&[198, 18, 0, 2]); // src
    req4[16..20].copy_from_slice(&[8, 8, 8, 8]); // dst
    req4[20] = 8; // Echo Request
    req4[24..26].copy_from_slice(&0x1234_u16.to_be_bytes());
    req4[26..28].copy_from_slice(&0x0001_u16.to_be_bytes());
    req4[28..].copy_from_slice(payload);

    let reply4 = build_icmp_echo_reply(&req4).unwrap();
    assert_eq!(&reply4[12..16], &[8, 8, 8, 8]);
    assert_eq!(&reply4[16..20], &[198, 18, 0, 2]);
    assert_eq!(reply4[20], 0); // Echo Reply
    assert_eq!(&reply4[28..], payload);

    let mut ip_chk = 0_u32;
    rfc1071_checksum_sum(&mut ip_chk, &reply4[..20]);
    assert_eq!(finish_rfc1071_checksum(ip_chk), [0, 0]);
    let mut icmp_chk = 0_u32;
    rfc1071_checksum_sum(&mut icmp_chk, &reply4[20..]);
    assert_eq!(finish_rfc1071_checksum(icmp_chk), [0, 0]);

    // IPv6 ICMPv6 Echo Request
    let src6 = Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 2).octets();
    let dst6 = Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888).octets();
    let plen = 8 + payload.len();
    let mut req6 = vec![0u8; 40 + plen];
    req6[0] = 0x60;
    req6[4..6].copy_from_slice(&(u16::try_from(plen).unwrap()).to_be_bytes());
    req6[6] = 58; // ICMPv6
    req6[7] = 64;
    req6[8..24].copy_from_slice(&src6);
    req6[24..40].copy_from_slice(&dst6);
    req6[40] = 128; // Echo Request
    req6[44..48].copy_from_slice(&[0xab, 0xcd, 0x00, 0x02]);
    req6[48..].copy_from_slice(payload);

    let reply6 = build_icmp_echo_reply(&req6).unwrap();
    assert_eq!(&reply6[8..24], &dst6);
    assert_eq!(&reply6[24..40], &src6);
    assert_eq!(reply6[40], 129); // Echo Reply
    let mut acc6 = 0_u32;
    rfc1071_checksum_sum(&mut acc6, &reply6[8..24]);
    rfc1071_checksum_sum(&mut acc6, &reply6[24..40]);
    rfc1071_checksum_sum(&mut acc6, &u32::try_from(plen).unwrap().to_be_bytes());
    rfc1071_checksum_sum(&mut acc6, &[0, 0, 0, 58]);
    rfc1071_checksum_sum(&mut acc6, &reply6[40..]);
    assert_eq!(finish_rfc1071_checksum(acc6), [0, 0]);
}

#[test]
fn udp_disable_domain_unmapping_keeps_fakeip_restored_domain_and_forwards_option() {
    let cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [
            {"tag": "socks-in", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": 1080}, "settings": {"udpRelay": true}}
        ],
        "outbound": [
            {"tag": "proxy", "protocol": "socks", "server": {"address": "127.0.0.1", "port": 1088}},
            {"tag": "direct", "protocol": "direct"}
        ],
        "dns": {
            "resolvers": [
                {"tag": "fake", "type": "fakeIp", "settings": {"ipv4Range": "198.18.0.0/24", "ttlSecs": 600}},
                {"tag": "h", "type": "hosts", "settings": {"entries": {"fake-udp.example": "203.0.113.42"}}}
            ],
            "final": "h"
        },
        "route": {
            "rules": [
                {
                    "when": {"all": [{"network": ["udp"]}, {"domain": ["fake-udp.example"]}]},
                    "action": {"type": "setOptions", "udpDisableDomainUnmapping": true}
                },
                {
                    "when": {"domain": ["fake-udp.example"]},
                    "action": {"type": "route", "outbound": "direct"}
                }
            ],
            "final": "proxy"
        }
    });
    let config = parse_native_config_json(&cfg.to_string()).unwrap();
    let prepared = prepare_dns_plan_with_remote_and_quic(config.dns(), config.quic()).unwrap();
    let (auth, platform) = test_authority_and_platform();
    let parts = spawn_configured_network_with_platform(&prepared, platform.clone()).unwrap();
    let fake_reg = parts.resolver.fake_ip_registry().expect("fakeip enabled");
    let fake_domain = DomainName::new("fake-udp.example").unwrap();
    let (fake_ips, _) = fake_reg
        .allocate(0, &fake_domain, ResolveQuery::IPV4, 600, Instant::now())
        .expect("allocate fakeip");
    let fake_ip = fake_ips[0];
    assert!(fake_reg.contains_fake_ip(fake_ip));

    let slot = Arc::new(OnceLock::new());
    slot.set(parts.resolver.clone()).unwrap();
    let backend = ServerResolutionBackend::configured(slot);
    let (routes, _) = TcpDispatcher::from_native_plans(
        config.outbounds(),
        config.routing(),
        backend.scoped(Instant::now() + Duration::from_secs(5), &CancellationToken::new()),
        FirstAddress,
        &platform,
    )
    .unwrap();
    let routes = Arc::new(routes.with_fake_ip_registry(Some(Arc::clone(fake_reg))));
    let planner = NativeRoutePlanner::new(routes, backend, auth, false);

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let cancel = CancellationToken::new();
        let fake_dst = Destination::new(Network::Udp, Host::Ip(fake_ip), 443);
        let plan = planner
            .plan_scoped(
                &fake_dst,
                Instant::now() + Duration::from_secs(2),
                &cancel,
                None,
                IngressRequest::default(),
            )
            .await
            .unwrap();
        assert_eq!(plan.outbound_index, 1); // direct
        assert_eq!(
            plan.target,
            Destination::new(
                Network::Udp,
                Host::Domain(DomainName::new("fake-udp.example").unwrap()),
                443,
            ),
            "must keep FakeIP-restored domain for dialing and never revert to 198.18.x.x"
        );
        assert_eq!(plan.options.udp_disable_domain_unmapping, Some(true));
        let direct_targets = plan.direct_targets.expect("direct targets resolved from restored domain");
        assert_eq!(
            direct_targets[0].address,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 42)), 443),
            "direct dial targets must resolve the restored domain rather than FakeIP"
        );
    });

    let _ = parts.owner.finish();
}

#[test]
fn source_rewritten_propagates_to_ingress_context_and_suppresses_local_process_match() {
    let cfg = serde_json::json!({
        "inbound": [
            {"tag": "socks-in", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": 1080}, "settings": {"udpRelay": false}}
        ],
        "outbound": [
            {"tag": "proxy", "protocol": "socks", "server": {"address": "127.0.0.1", "port": 1088}},
            {"tag": "direct", "protocol": "direct"}
        ],
        "route": {
            "findProcess": "always",
            "rules": [
                {
                    "when": {"not": {"processName": ["never-matched-proc.exe"]}},
                    "action": {"type": "route", "outbound": "direct"}
                }
            ],
            "final": "proxy"
        }
    });
    let config = parse_native_config_json(&cfg.to_string()).unwrap();
    let prepared = prepare_dns_plan_with_remote_and_quic(config.dns(), config.quic()).unwrap();
    let (auth, platform) = test_authority_and_platform();
    let parts = spawn_configured_network_with_platform(&prepared, platform.clone()).unwrap();
    let slot = Arc::new(OnceLock::new());
    slot.set(parts.resolver.clone()).unwrap();
    let backend = ServerResolutionBackend::configured(slot);
    let (routes, _) = TcpDispatcher::from_native_plans(
        config.outbounds(),
        config.routing(),
        backend.scoped(Instant::now() + Duration::from_secs(5), &CancellationToken::new()),
        FirstAddress,
        &platform,
    )
    .unwrap();
    let routes = Arc::new(routes);
    let planner = NativeRoutePlanner::new(routes, backend, auth, false);

    // Open a real local TCP socket so the OS process table can resolve the client socket when NOT rewritten.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let local_addr = listener.local_addr().unwrap();
    let _client = std::net::TcpStream::connect(local_addr).unwrap();
    let (_server, client_addr) = listener.accept().unwrap();

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let cancel = CancellationToken::new();
        let dst = Destination::new(
            Network::Tcp,
            Host::Ip(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))),
            443,
        );

        // Baseline: without source_rewritten, the real local TCP socket resolves our test process name,
        // so `not(processName: ["never-matched-proc.exe"])` evaluates to TRUE -> direct (outbound 1).
        let plan_direct = planner
            .plan_scoped(
                &dst,
                Instant::now() + Duration::from_secs(10),
                &cancel,
                None,
                IngressRequest {
                    source: Some(client_addr),
                    source_rewritten: false,
                    ..IngressRequest::default()
                },
            )
            .await
            .expect("plan_scoped without source_rewritten should resolve local process within deadline");
        assert_eq!(
            plan_direct.outbound_index, 1,
            "direct local socket without source_rewritten should resolve local process and match direct"
        );

        // When source_rewritten == true, local process lookup must be skipped (UNKNOWN),
        // so `not(processName)` evaluates to UNKNOWN and falls through to `proxy` (outbound 0).
        let plan_rewritten = planner
            .plan_scoped(
                &dst,
                Instant::now() + Duration::from_secs(10),
                &cancel,
                None,
                IngressRequest {
                    source: Some(client_addr),
                    source_rewritten: true,
                    ..IngressRequest::default()
                },
            )
            .await
            .expect("plan_scoped with source_rewritten=true should complete within deadline");
        assert_eq!(
            plan_rewritten.outbound_index, 0,
            "source_rewritten=true must suppress local process lookup so not(processName) stays UNKNOWN"
        );
    });

    let _ = parts.owner.finish();
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end localIp, localPort, and NTP-backed timeWindow routing test"
)]
fn local_ip_local_port_and_time_window_ntp_wiring() {
    use crate::proxy_protocol::InboundEndpointContext;
    use crate::socks_handshake::{PendingSocksConnect, SocksConnectHost};

    let cfg_json = serde_json::json!({
        "general": {
            "schema": {"major": 1, "minor": 0},
            "ntp": {"enabled": true}
        },
        "dns": {
            "resolvers": [{"tag": "h", "type": "hosts", "settings": {"entries": {"host.test": "127.0.0.1"}}}],
            "final": "h"
        },
        "inbound": [{
            "tag": "socks-in",
            "protocol": "socks",
            "listen": {"address": "127.0.0.1", "port": 18443},
            "settings": {"versions": ["5"], "udpRelay": false}
        }],
        "outbound": [
            {"tag": "direct", "protocol": "direct"},
            {"tag": "local-hit", "protocol": "direct"},
            {"tag": "window-hit", "protocol": "direct"}
        ],
        "route": {
            "rules": [
                {
                    "when": {"all": [{"localIp": ["127.0.0.1"]}, {"localPort": [18443]}]},
                    "action": {"type": "reject"}
                },
                {
                    "when": {"all": [{"localIp": ["127.0.0.1"]}, {"localPort": [18444]}]},
                    "action": {"type": "route", "outbound": "local-hit"}
                },
                {
                    "when": {"timeWindow": [{"start": "03:00", "end": "03:05", "timezone": "UTC"}]},
                    "action": {"type": "route", "outbound": "window-hit"}
                }
            ],
            "final": "direct"
        }
    });
    let plan = weneed_config_adapter::load_core_config_json(&cfg_json.to_string()).unwrap();
    let live_reload = crate::live_reload::LiveReloadRegistry::new(plan.trust()).unwrap();
    live_reload.set_ntp_enabled(true);
    let ntp_clock = live_reload.ntp_clock();

    // 2026-06-15T00:00:00Z = 1_781_481_600s
    let in_window_ms: i64 = (1_781_481_600 + 3 * 3600 + 2 * 60) * 1000;
    let out_window_ms: i64 = (1_781_481_600 + 15 * 3600 + 2 * 60) * 1000;

    let set_ntp = |target_ms: i64| {
        let offset = target_ms - weneed_platform_net::ntp_clock::system_now_unix_ms();
        ntp_clock.apply_sample(offset, target_ms, 3);
    };
    set_ntp(out_window_ms);

    let _live_scope = crate::live_reload::enter_prepare_scope(&live_reload);
    let dns_plan =
        crate::config_driven_dns::prepare_dns_plan_with_remote(plan.dns()).unwrap();
    let parts = crate::config_driven_dns::spawn_configured_network(&dns_plan).unwrap();
    let slot = Arc::new(std::sync::OnceLock::new());
    let _ = slot.set(parts.resolver.clone());
    let backend = ServerResolutionBackend::configured(slot);
    let platform = PlatformNetwork::new(
        Arc::new(crate::AllowAllSocketPolicy),
        crate::PlatformNetworkCoverage::all(),
    );
    let auth = platform.network_authority().clone();

    let (routes, _) = TcpDispatcher::from_native_plans(
        plan.outbounds(),
        plan.routing(),
        backend.scoped(Instant::now() + Duration::from_secs(5), &CancellationToken::new()),
        FirstAddress,
        &platform,
    )
    .unwrap();
    let routes = Arc::new(routes);
    let planner = NativeRoutePlanner::new(Arc::clone(&routes), backend.clone(), auth, false);

    let poll = Duration::from_millis(5);
    let hs = crate::SocksHandshakePolicy::new(Duration::from_secs(3), poll).unwrap();
    let sess = crate::SocksSessionPolicy::new(hs, Duration::from_secs(5), poll).unwrap();
    let listener_pol =
        crate::SocksListenerPolicy::new(8, 8, poll, Duration::from_secs(5), sess).unwrap();
    let core_pol = crate::CoreHostPolicy::new(8, listener_pol, poll, poll, Duration::from_secs(5))
        .unwrap()
        .with_config_limits(&plan);
    let bundle = crate::tcp_outbound::raw::prepare(
        &plan,
        backend.scoped(Instant::now() + Duration::from_secs(5), &CancellationToken::new()),
        FirstAddress,
        platform,
        core_pol,
        None,
        Some(backend),
    )
    .unwrap();

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let cancel = CancellationToken::new();
        let dst = Destination::new(
            Network::Tcp,
            Host::Ip(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))),
            443,
        );

        let hit_local = planner
            .plan_scoped(
                &dst,
                Instant::now() + Duration::from_secs(2),
                &cancel,
                None,
                IngressRequest {
                    local_addr: Some("127.0.0.1:18444".parse().unwrap()),
                    ..IngressRequest::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(hit_local.outbound_index, 1, "localIp+localPort must match local-hit");

        let miss_local = planner
            .plan_scoped(
                &dst,
                Instant::now() + Duration::from_secs(2),
                &cancel,
                None,
                IngressRequest {
                    local_addr: Some("127.0.0.1:19999".parse().unwrap()),
                    ..IngressRequest::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(miss_local.outbound_index, 0, "mismatched localPort must fall through to direct");

        let peer: SocketAddr = "127.0.0.1:50001".parse().unwrap();
        let pending_hit = PendingSocksConnect::new(
            SocksConnectHost::Ip(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))),
            443,
            Vec::new(),
        )
        .with_endpoint_context(InboundEndpointContext::direct_tcp(
            "127.0.0.1:18443".parse().unwrap(),
            peer,
        ));
        assert_eq!(
            bundle
                .dispatcher
                .precheck_static_route(&pending_hit, Some(peer), Instant::now() + Duration::from_secs(30), &cancel).await,
            Err(TcpDispatchError::RouteRejected),
            "RawDispatcher must pass socket_local() so localIp+localPort matches local-hit blackhole"
        );
        let pending_miss = PendingSocksConnect::new(
            SocksConnectHost::Ip(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))),
            443,
            Vec::new(),
        )
        .with_endpoint_context(InboundEndpointContext::direct_tcp(
            "127.0.0.1:19999".parse().unwrap(),
            peer,
        ));
        assert!(
            bundle
                .dispatcher
                .precheck_static_route(&pending_miss, Some(peer), Instant::now() + Duration::from_secs(30), &cancel).await
                .is_ok(),
            "RawDispatcher with non-matching localPort must not match local-hit"
        );

        set_ntp(in_window_ms);
        let hit_window = planner
            .plan_scoped(
                &dst,
                Instant::now() + Duration::from_secs(2),
                &cancel,
                None,
                IngressRequest {
                    local_addr: Some("127.0.0.1:19999".parse().unwrap()),
                    ..IngressRequest::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(
            hit_window.outbound_index, 2,
            "NTP shift into 03:02 UTC must match timeWindow rule window-hit"
        );

        set_ntp(out_window_ms);
        let miss_window = planner
            .plan_scoped(
                &dst,
                Instant::now() + Duration::from_secs(2),
                &cancel,
                None,
                IngressRequest {
                    local_addr: Some("127.0.0.1:19999".parse().unwrap()),
                    ..IngressRequest::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(
            miss_window.outbound_index, 0,
            "NTP shift to 15:02 UTC must exit timeWindow and return direct"
        );
    });

    let _ = parts.owner.finish();
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end reverse mapping scoping across inbound, user, and netns dimensions"
)]
fn reverse_mapping_plan_scoped_isolates_inbound_user_and_netns() {
    use weneed_dns::config_driven_dns::DnsIngress;
    use weneed_routing_core::{InboundProtocol, OwnedInboundUser};

    let cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [
            {"tag": "socks-a", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": 1081}, "settings": {"udpRelay": false}},
            {"tag": "socks-b", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": 1082}, "settings": {"udpRelay": false}}
        ],
        "outbound": [
            {"tag": "proxy", "protocol": "socks", "server": {"address": "127.0.0.1", "port": 1088}},
            {"tag": "direct", "protocol": "direct"}
        ],
        "dns": {
            "reverseMapping": true,
            "resolvers": [
                {"tag": "h", "type": "hosts", "settings": {"entries": {"scoped.rev.test": "198.51.100.78"}}}
            ],
            "final": "h"
        },
        "route": {
            "rules": [
                {
                    "when": {
                        "all": [
                            {"domain": ["scoped.rev.test"]},
                            {"inboundTargetType": ["ip"]},
                            {"dstIp": ["198.51.100.0/24"]}
                        ]
                    },
                    "action": {"type": "route", "outbound": "proxy"}
                }
            ],
            "final": "direct"
        }
    });
    let config = parse_native_config_json(&cfg.to_string()).unwrap();
    let prepared = prepare_dns_plan_with_remote_and_quic(config.dns(), config.quic()).unwrap();
    let (auth, platform) = test_authority_and_platform();
    let parts = spawn_configured_network_with_platform(&prepared, platform.clone()).unwrap();

    let scope = auth.resolver_scope();
    let mapped_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 78));
    let client_a = IpAddr::V4(Ipv4Addr::new(10, 19, 0, 2));
    let socks_a = Arc::new(InboundIdentity::new("socks-a", InboundProtocol::Socks));
    let socks_b = Arc::new(InboundIdentity::new("socks-b", InboundProtocol::Socks));

    let slot = Arc::new(OnceLock::new());
    slot.set(parts.resolver.clone()).unwrap();
    let backend = ServerResolutionBackend::configured(slot);
    let (routes, _) = TcpDispatcher::from_native_plans(
        config.outbounds(),
        config.routing(),
        backend.scoped(Instant::now() + Duration::from_secs(5), &CancellationToken::new()),
        FirstAddress,
        &platform,
    )
    .unwrap();
    let planner = NativeRoutePlanner::new(routes, backend, auth, false);

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let cancel = CancellationToken::new();

        // Capture `scoped.rev.test -> 198.51.100.78` via real external DNS lookup under
        // (inbound = socks-a, user = alice, capture_domain = netns:ns-a).
        let dns_ans = parts
            .resolver
            .lookup_frontend_with_context(
                &DomainName::new("scoped.rev.test").unwrap(),
                ResolveQuery::IPV4,
                Instant::now() + Duration::from_secs(2),
                &cancel,
                scope,
                Some(DnsIngress {
                    source: Some(SocketAddr::new(client_a, 44444)),
                    target_port: Some(53),
                    network: Network::Udp,
                    inbound: Some(Arc::clone(&socks_a)),
                    client_subnet: None,
                    dnssec_requested: false,
                    record: None,
                    source_rewritten: false,
                    process_owner: Arc::new(OnceLock::new()),
                    inbound_user: Some(OwnedInboundUser::Username(Box::from("alice"))),
                    inbound_route_id: None,
                    sniff_protocol: None,
                    capture_domain: Some(Box::from("netns:ns-a")),
                }),
                None,
            )
            .await
            .unwrap();
        assert_eq!(dns_ans.addresses, vec![mapped_ip]);

        let dst = Destination::new(Network::Tcp, Host::Ip(mapped_ip), 443);

        // Positive: identical (inbound, user, netns) matches reverse-mapped domain -> proxy (0).
        let same_view = planner
            .plan_scoped(
                &dst,
                Instant::now() + Duration::from_secs(2),
                &cancel,
                Some(scope),
                IngressRequest {
                    source: Some(SocketAddr::new(client_a, 54321)),
                    inbound: Some(Arc::clone(&socks_a)),
                    user: Some(weneed_routing_core::OwnedInboundUser::Username(Box::from(
                        "alice",
                    ))),
                    capture_domain: Some(Box::from("netns:ns-a")),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(same_view.outbound_index, 0);

        // Negative 1: cross-inbound (`socks-b`) must NOT see `socks-a`'s reverse mapping -> direct (1).
        let diff_inbound = planner
            .plan_scoped(
                &dst,
                Instant::now() + Duration::from_secs(2),
                &cancel,
                Some(scope),
                IngressRequest {
                    source: Some(SocketAddr::new(client_a, 54322)),
                    inbound: Some(Arc::clone(&socks_b)),
                    user: Some(weneed_routing_core::OwnedInboundUser::Username(Box::from(
                        "alice",
                    ))),
                    capture_domain: Some(Box::from("netns:ns-a")),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(diff_inbound.outbound_index, 1);

        // Negative 2: cross-user (`bob`) on same inbound + netns must NOT match -> direct (1).
        let diff_user = planner
            .plan_scoped(
                &dst,
                Instant::now() + Duration::from_secs(2),
                &cancel,
                Some(scope),
                IngressRequest {
                    source: Some(SocketAddr::new(client_a, 54323)),
                    inbound: Some(Arc::clone(&socks_a)),
                    user: Some(weneed_routing_core::OwnedInboundUser::Username(Box::from(
                        "bob",
                    ))),
                    capture_domain: Some(Box::from("netns:ns-a")),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(diff_user.outbound_index, 1);

        // Negative 3: cross-netns (`netns:ns-b`) on same inbound + user must NOT match -> direct (1).
        let diff_netns = planner
            .plan_scoped(
                &dst,
                Instant::now() + Duration::from_secs(2),
                &cancel,
                Some(scope),
                IngressRequest {
                    source: Some(SocketAddr::new(client_a, 54324)),
                    inbound: Some(Arc::clone(&socks_a)),
                    user: Some(weneed_routing_core::OwnedInboundUser::Username(Box::from(
                        "alice",
                    ))),
                    capture_domain: Some(Box::from("netns:ns-b")),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(diff_netns.outbound_index, 1);

        // Negative 4: missing user & netns must NOT cross-match scoped entry -> direct (1).
        let unscoped = planner
            .plan_scoped(
                &dst,
                Instant::now() + Duration::from_secs(2),
                &cancel,
                Some(scope),
                IngressRequest {
                    source: Some(SocketAddr::new(client_a, 54325)),
                    inbound: Some(Arc::clone(&socks_a)),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(unscoped.outbound_index, 1);
    });

    parts.owner.finish().unwrap();
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end httpAttrs, unknown target, audit EventBus, and reject drop semantics test"
)]
fn routing_inbound_semantics_http_attrs_unknown_target_audit_and_reject_drop() {
    use weneed_stream_transport::proxy_protocol::InboundEndpointContext;
    use weneed_protocols::socks_handshake::{PendingSocksConnect, SocksConnectHost};
    use weneed_routing_core::{HttpRequestAttrs, InboundIdentity, InboundProtocol};

    let cfg_json = serde_json::json!({
        "general": { "schema": { "major": 1, "minor": 0 } },
        "dns": {
            "resolvers": [
                { "tag": "local-dns", "type": "hosts", "settings": { "entries": { "example.test": ["203.0.113.10"] } } }
            ],
            "final": "local-dns"
        },
        "inbound": [
            { "tag": "http-in", "protocol": "http", "listen": { "address": "127.0.0.1", "port": 18080 } },
            { "tag": "direct-in", "protocol": "direct", "listen": { "address": "127.0.0.1", "port": 18081 } }
        ],
        "outbound": [
            { "tag": "direct", "protocol": "direct" },
            { "tag": "api-out", "protocol": "direct" }
        ],
        "route": {
            "rules": [
                {
                    "auditTag": "audit-http-attrs",
                    "when": {
                        "all": [
                            { "inbound": ["http-in"] },
                            { "httpAttrs": { ":method": "^POST$", "x-custom": "^secret-[0-9]+$" } }
                        ]
                    },
                    "action": { "type": "route", "outbound": "api-out" }
                },
                {
                    "auditTag": "audit-reject-default",
                    "when": { "dstPort": [8001] },
                    "action": { "type": "reject", "method": "default" }
                },
                {
                    "auditTag": "audit-reject-drop",
                    "when": { "dstPort": [8002] },
                    "action": { "type": "reject", "method": "drop" }
                },
                {
                    "auditTag": "audit-hijack-dns",
                    "when": { "dstPort": [5353] },
                    "action": { "type": "hijackDns" }
                },
                {
                    "when": { "dstPort": [8003] },
                    "action": { "type": "reject", "method": "default" }
                },
                {
                    "when": {
                        "all": [
                            { "inbound": ["direct-in"] },
                            { "inboundTargetType": ["ip"] }
                        ]
                    },
                    "action": { "type": "route", "outbound": "api-out" }
                },
                {
                    "when": {
                        "all": [
                            { "inbound": ["direct-in"] },
                            { "not": { "inboundTargetType": ["ip"] } }
                        ]
                    },
                    "action": { "type": "reject", "method": "default" }
                }
            ],
            "final": "direct"
        }
    });

    let plan = weneed_config_adapter::load_core_config_json(&cfg_json.to_string()).unwrap();
    let live_reload = crate::live_reload::LiveReloadRegistry::new(plan.trust()).unwrap();
    let _live_scope = crate::live_reload::enter_prepare_scope(&live_reload);
    let dns_plan = crate::config_driven_dns::prepare_dns_plan_with_remote(plan.dns()).unwrap();
    let parts = crate::config_driven_dns::spawn_configured_network(&dns_plan).unwrap();
    let slot = Arc::new(std::sync::OnceLock::new());
    let _ = slot.set(parts.resolver.clone());
    let backend = ServerResolutionBackend::configured(slot);
    let platform = PlatformNetwork::new(
        Arc::new(crate::AllowAllSocketPolicy),
        crate::PlatformNetworkCoverage::all(),
    );
    let auth = platform.network_authority().clone();

    let event_bus = Arc::new(crate::EventBus::new());
    let mut sub = event_bus.subscribe(None);

    let (routes, _) = TcpDispatcher::from_native_plans(
        plan.outbounds(),
        plan.routing(),
        backend.scoped(Instant::now() + Duration::from_secs(5), &CancellationToken::new()),
        FirstAddress,
        &platform,
    )
    .unwrap();
    let routes = Arc::new(routes.with_event_bus(Some(Arc::clone(&event_bus))));
    let planner = NativeRoutePlanner::new(Arc::clone(&routes), backend.clone(), auth, false);

    let poll = Duration::from_millis(5);
    let hs = crate::SocksHandshakePolicy::new(Duration::from_secs(3), poll).unwrap();
    let sess = crate::SocksSessionPolicy::new(hs, Duration::from_secs(5), poll).unwrap();
    let listener_pol =
        crate::SocksListenerPolicy::new(8, 8, poll, Duration::from_secs(5), sess).unwrap();
    let core_pol = crate::CoreHostPolicy::new(8, listener_pol, poll, poll, Duration::from_secs(5))
        .unwrap()
        .with_config_limits(&plan);
    let bundle = crate::tcp_outbound::raw::prepare(
        &plan,
        backend.scoped(Instant::now() + Duration::from_secs(5), &CancellationToken::new()),
        FirstAddress,
        platform,
        core_pol,
        None,
        Some(backend),
    )
    .unwrap();

    // 1. capture_http_attrs() must be true because route rules contain httpAttrs.
    assert!(bundle.dispatcher.capture_http_attrs());

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let cancel = CancellationToken::new();
        let http_id = Arc::new(InboundIdentity::new("http-in", InboundProtocol::Http));
        let direct_id = Arc::new(InboundIdentity::new("direct-in", InboundProtocol::Direct));
        let dst_80 = Destination::new(
            Network::Tcp,
            Host::Ip(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))),
            80,
        );

        // 2. httpAttrs matches directly without any sniff rule (positive).
        let attrs_match = HttpRequestAttrs::from_pairs([
            (":method".to_owned(), "POST".to_owned()),
            (":path".to_owned(), "/v1/upload".to_owned()),
            ("x-custom".to_owned(), "secret-42".to_owned()),
        ]);
        let hit = planner
            .plan_scoped(
                &dst_80,
                Instant::now() + Duration::from_secs(2),
                &cancel,
                None,
                IngressRequest {
                    inbound: Some(Arc::clone(&http_id)),
                    http_attrs: Some(attrs_match),
                    ..IngressRequest::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(hit.outbound_index, 1, "httpAttrs must match api-out without sniff");
        let ev = sub.try_next().expect("route audit event");
        match ev {
            crate::EventDelivery::Event(rec) => {
                assert_eq!(rec.kind, "audit");
                assert!(rec.data_json.contains("audit-http-attrs"));
            }
            crate::EventDelivery::Gap { .. } => panic!("expected audit event"),
        }

        // Negative: non-matching httpAttrs falls through to final ("direct", index 0).
        let attrs_miss = HttpRequestAttrs::from_pairs([
            (":method".to_owned(), "GET".to_owned()),
            ("x-custom".to_owned(), "other".to_owned()),
        ]);
        let miss = planner
            .plan_scoped(
                &dst_80,
                Instant::now() + Duration::from_secs(2),
                &cancel,
                None,
                IngressRequest {
                    inbound: Some(Arc::clone(&http_id)),
                    http_attrs: Some(attrs_miss),
                    ..IngressRequest::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(miss.outbound_index, 0);

        // 3. audit_tags EventBus emission on reject(default), reject(drop), and hijackDns.
        let dst_reject_def = Destination::new(
            Network::Tcp,
            Host::Ip(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))),
            8001,
        );
        let res_def = planner
            .plan_scoped(
                &dst_reject_def,
                Instant::now() + Duration::from_secs(2),
                &cancel,
                None,
                IngressRequest {
                    inbound: Some(Arc::clone(&http_id)),
                    ..IngressRequest::default()
                },
            )
            .await;
        assert_eq!(res_def.err(), Some(TcpDispatchError::RouteRejected));
        match sub.try_next().expect("reject(default) audit event") {
            crate::EventDelivery::Event(rec) => {
                assert_eq!(rec.kind, "audit");
                assert!(rec.data_json.contains("audit-reject-default"));
                assert!(rec.data_json.contains("\"outbound\":\"reject\""));
            }
            crate::EventDelivery::Gap { .. } => panic!("expected audit event for reject(default)"),
        }

        let dst_reject_drop = Destination::new(
            Network::Tcp,
            Host::Ip(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))),
            8002,
        );
        let res_drop = planner
            .plan_scoped(
                &dst_reject_drop,
                Instant::now() + Duration::from_secs(2),
                &cancel,
                None,
                IngressRequest {
                    inbound: Some(Arc::clone(&http_id)),
                    ..IngressRequest::default()
                },
            )
            .await;
        assert_eq!(res_drop.err(), Some(TcpDispatchError::RouteDropped));
        match sub.try_next().expect("reject(drop) audit event") {
            crate::EventDelivery::Event(rec) => {
                assert_eq!(rec.kind, "audit");
                assert!(rec.data_json.contains("audit-reject-drop"));
            }
            crate::EventDelivery::Gap { .. } => panic!("expected audit event for reject(drop)"),
        }

        let dst_dns = Destination::new(
            Network::Tcp,
            Host::Ip(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))),
            5353,
        );
        let res_dns = planner
            .plan_scoped(
                &dst_dns,
                Instant::now() + Duration::from_secs(2),
                &cancel,
                None,
                IngressRequest {
                    inbound: Some(Arc::clone(&http_id)),
                    ..IngressRequest::default()
                },
            )
            .await;
        assert_eq!(res_dns.err(), Some(TcpDispatchError::DnsIntercept));
        match sub.try_next().expect("hijackDns audit event") {
            crate::EventDelivery::Event(rec) => {
                assert_eq!(rec.kind, "audit");
                assert!(rec.data_json.contains("audit-hijack-dns"));
                assert!(rec.data_json.contains("\"outbound\":\"hijackDns\""));
            }
            crate::EventDelivery::Gap { .. } => panic!("expected audit event for hijackDns"),
        }

        // Negative: reject rule without auditTag must emit zero EventBus audit events.
        let dst_no_audit = Destination::new(
            Network::Tcp,
            Host::Ip(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))),
            8003,
        );
        let res_no_audit = planner
            .plan_scoped(
                &dst_no_audit,
                Instant::now() + Duration::from_secs(2),
                &cancel,
                None,
                IngressRequest {
                    inbound: Some(Arc::clone(&http_id)),
                    ..IngressRequest::default()
                },
            )
            .await;
        assert_eq!(res_no_audit.err(), Some(TcpDispatchError::RouteRejected));
        assert!(sub.try_next().is_none(), "rule without auditTag must emit no audit event");

        // 4. direct-in with unassigned_host -> inbound_target_unknown: true -> inboundTargetType == UNKNOWN.
        // Neither `inboundTargetType: ["ip"]` (api-out) nor `not(inboundTargetType: ["ip"])` (reject) matches!
        let unknown_res = planner
            .plan_scoped(
                &Destination::new(Network::Tcp, Host::Ip(IpAddr::V4(Ipv4Addr::UNSPECIFIED)), 80),
                Instant::now() + Duration::from_secs(2),
                &cancel,
                None,
                IngressRequest {
                    inbound: Some(Arc::clone(&direct_id)),
                    inbound_target_unknown: true,
                    ..IngressRequest::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(
            unknown_res.outbound_index, 0,
            "direct-in with inbound_target_unknown must evaluate inboundTargetType to UNKNOWN (skipping both positive and negated rules)"
        );

        // Negative: direct-in with concrete IP target (inbound_target_unknown: false) matches inboundTargetType: ["ip"].
        let known_res = planner
            .plan_scoped(
                &dst_80,
                Instant::now() + Duration::from_secs(2),
                &cancel,
                None,
                IngressRequest {
                    inbound: Some(Arc::clone(&direct_id)),
                    inbound_target_unknown: false,
                    ..IngressRequest::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(known_res.outbound_index, 1, "direct-in with known IP must match inboundTargetType: ip");

        // Also verify RawDispatcher::precheck_static_route forwards unassigned_host -> inbound_target_unknown.
        let peer: SocketAddr = "127.0.0.1:50009".parse().unwrap();
        let pending_unknown = PendingSocksConnect::for_direct_inbound(
            SocksConnectHost::Ip(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
            80,
            Vec::new(),
            Some(Arc::clone(&direct_id)),
            true,
        )
        .with_endpoint_context(InboundEndpointContext::direct_tcp(
            "127.0.0.1:18081".parse().unwrap(),
            peer,
        ));
        assert!(
            bundle
                .dispatcher
                .precheck_static_route(&pending_unknown, Some(peer), Instant::now() + Duration::from_secs(30), &cancel).await
                .is_ok(),
            "precheck_static_route with unassigned_host must not trip negated inboundTargetType reject rule"
        );
    });

    let _ = parts.owner.finish();
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end proxy netns DNS hijack and routing capture domain isolation test"
)]
fn proxy_netns_dns_hijack_and_routing_capture_domain_keys_match_and_isolate() {
    use weneed_config_adapter::InboundSocketOptions;
    use weneed_dns::config_driven_dns::DnsIngress;
    use weneed_protocols::native_socks_transport::build_tcp_dns_hijack_context;
    use weneed_protocols::socks_handshake::{PendingSocksConnect, SocksConnectHost};
    use weneed_routing_core::{InboundProtocol, OwnedInboundUser};
    use weneed_stream_transport::proxy_protocol::{InboundEndpointContext, format_netns_capture_domain};

    let cfg = json!({
        "general": { "schema": { "major": 1, "minor": 0 } },
        "inbound": [
            { "tag": "socks-ns", "protocol": "socks", "listen": { "address": "127.0.0.1", "port": 11088 } }
        ],
        "outbound": [
            { "tag": "proxy-hit", "protocol": "socks", "server": { "address": "127.0.0.1", "port": 1088 } },
            { "tag": "direct", "protocol": "direct" }
        ],
        "dns": {
            "reverseMapping": true,
            "resolvers": [
                {
                    "tag": "hosts-r",
                    "type": "hosts",
                    "settings": { "entries": { "corp.netns.test": "198.51.100.88" } }
                }
            ],
            "final": "hosts-r"
        },
        "route": {
            "rules": [
                {
                    "when": { "domain": ["corp.netns.test"] },
                    "action": { "type": "route", "outbound": "proxy-hit" }
                }
            ],
            "final": "direct"
        }
    });
    let config = parse_native_config_json(&cfg.to_string()).unwrap();
    let prepared = prepare_dns_plan_with_remote_and_quic(config.dns(), config.quic()).unwrap();
    let (auth, platform) = test_authority_and_platform();
    let parts = spawn_configured_network_with_platform(&prepared, platform.clone()).unwrap();
    let scope = auth.resolver_scope();
    let slot = Arc::new(OnceLock::new());
    slot.set(parts.resolver.clone()).unwrap();
    let backend = ServerResolutionBackend::configured(slot);
    let (routes, _) = TcpDispatcher::from_native_plans(
        config.outbounds(),
        config.routing(),
        backend.scoped(Instant::now() + Duration::from_secs(5), &CancellationToken::new()),
        FirstAddress,
        &platform,
    )
    .unwrap();
    let planner = NativeRoutePlanner::new(routes, backend, auth, false);

    let client_src: SocketAddr = "192.0.2.77:51111".parse().unwrap();
    let local_sock: SocketAddr = "127.0.0.1:11088".parse().unwrap();
    let opts_corp = InboundSocketOptions {
        netns: Some(Box::from("ns-corp")),
        ..InboundSocketOptions::default()
    };
    let ep_corp = InboundEndpointContext::direct_tcp(local_sock, client_src)
        .with_physical_socket_options(opts_corp);
    let opts_other = InboundSocketOptions {
        netns: Some(Box::from("ns-other")),
        ..InboundSocketOptions::default()
    };
    let ep_other = InboundEndpointContext::direct_tcp(local_sock, client_src)
        .with_physical_socket_options(opts_other);

    // Canonical format consistency across all three helpers (idempotent with/without prefix).
    assert_eq!(ep_corp.netns_capture_domain().as_deref(), Some("netns:ns-corp"));
    assert_eq!(format_netns_capture_domain("ns-corp").as_deref(), Some("netns:ns-corp"));
    assert_eq!(format_netns_capture_domain("netns:ns-corp").as_deref(), Some("netns:ns-corp"));
    assert_eq!(format_netns_capture_domain("   "), None);

    let inbound_id = Arc::new(InboundIdentity::new("socks-ns", InboundProtocol::Socks));
    let pending_dns = PendingSocksConnect::for_inbound(
        SocksConnectHost::Ip(IpAddr::V4(Ipv4Addr::new(198, 18, 0, 53))),
        53,
        Vec::new(),
        Some(Arc::clone(&inbound_id)),
        weneed_routing_core::InboundPrincipal::username(Some(Box::from("alice"))),
    )
    .with_endpoint_context(ep_corp.clone());
    let hijack_ctx = build_tcp_dns_hijack_context(&pending_dns, Some(client_src), None);
    assert_eq!(
        hijack_ctx.capture_domain.as_deref(),
        Some("netns:ns-corp"),
        "TCP DNS hijack context must normalize listen.socketOptions.netns to netns:{{ns}}"
    );
    assert_eq!(
        hijack_ctx.capture_domain,
        ep_corp.netns_capture_domain(),
        "DNS hijack capture_domain must match InboundEndpointContext::netns_capture_domain used by routing"
    );

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let cancel = CancellationToken::new();
        let mapped_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 88));
        let ans = parts
            .resolver
            .lookup_frontend_with_context(
                &DomainName::new("corp.netns.test").unwrap(),
                ResolveQuery::IPV4,
                Instant::now() + Duration::from_secs(2),
                &cancel,
                scope,
                Some(DnsIngress {
                    source: hijack_ctx.source,
                    target_port: hijack_ctx.target_port,
                    network: Network::Tcp,
                    inbound: Some(Arc::clone(&inbound_id)),
                    client_subnet: None,
                    dnssec_requested: false,
                    record: None,
                    source_rewritten: hijack_ctx.source_rewritten,
                    process_owner: Arc::new(OnceLock::new()),
                    inbound_user: hijack_ctx.inbound_user.clone(),
                    inbound_route_id: hijack_ctx.inbound_route_id,
                    sniff_protocol: hijack_ctx.sniff_protocol,
                    capture_domain: hijack_ctx.capture_domain.clone(),
                }),
                None,
            )
            .await
            .unwrap();
        assert_eq!(ans.addresses, vec![mapped_ip]);

        let dst = Destination::new(Network::Tcp, Host::Ip(mapped_ip), 443);

        // Positive: routing IngressRequest using ep_corp.netns_capture_domain() resolves reverseMapping -> proxy-hit (0).
        let matched = planner
            .plan_scoped(
                &dst,
                Instant::now() + Duration::from_secs(2),
                &cancel,
                Some(scope),
                IngressRequest {
                    source: Some(client_src),
                    inbound: Some(Arc::clone(&inbound_id)),
                    user: Some(weneed_routing_core::OwnedInboundUser::Username(Box::from(
                        "alice",
                    ))),
                    capture_domain: ep_corp.netns_capture_domain(),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(matched.outbound_index, 0);

        // Negative 1: routing from different netns (ns-other) does NOT match -> direct (1).
        let diff_ns = planner
            .plan_scoped(
                &dst,
                Instant::now() + Duration::from_secs(2),
                &cancel,
                Some(scope),
                IngressRequest {
                    source: Some(client_src),
                    inbound: Some(Arc::clone(&inbound_id)),
                    user: Some(weneed_routing_core::OwnedInboundUser::Username(Box::from(
                        "alice",
                    ))),
                    capture_domain: ep_other.netns_capture_domain(),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(diff_ns.outbound_index, 1);

        // Negative 2: routing without netns (None) does NOT match -> direct (1).
        let no_ns = planner
            .plan_scoped(
                &dst,
                Instant::now() + Duration::from_secs(2),
                &cancel,
                Some(scope),
                IngressRequest {
                    source: Some(client_src),
                    inbound: Some(Arc::clone(&inbound_id)),
                    user: Some(weneed_routing_core::OwnedInboundUser::Username(Box::from(
                        "alice",
                    ))),
                    capture_domain: None,
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(no_ns.outbound_index, 1);

        // Sanity check OwnedInboundUser populated by hijack_ctx matches alice.
        assert_eq!(
            hijack_ctx.inbound_user,
            Some(OwnedInboundUser::Username(Box::from("alice")))
        );
    });

    let _ = parts.owner.finish();
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end B-35 test verifying both EventBus auditTag and access log emission for non-ICMP reject(reply) and ICMP hijackDns"
)]
fn non_icmp_reject_reply_and_icmp_hijack_dns_emit_rejected_access_log_and_audit_tag() {
    use weneed_routing_core::ResolveError;

    struct NoopResolver;
    impl weneed_routing_core::Resolver for NoopResolver {
        fn lookup(
            &self,
            _domain: &DomainName,
            _query: ResolveQuery,
        ) -> Result<Vec<IpAddr>, ResolveError> {
            Ok(Vec::new())
        }
    }

    let tmp_log = std::env::temp_dir().join(format!(
        "weneed-b35-access-{}.log",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&tmp_log);
    let log_path_json = tmp_log.to_string_lossy().replace('\\', "\\\\");
    let json_cfg = format!(
        r#"{{
        "general": {{
            "schema": {{"major": 1, "minor": 0}},
            "log": {{
                "access": {{
                    "enabled": true,
                    "outputs": [{{"type": "file", "path": "{log_path_json}", "format": "json"}}]
                }}
            }}
        }},
        "inbound": [{{
            "tag": "in-s",
            "protocol": "socks",
            "listen": {{"address": "127.0.0.1", "port": 18985}},
            "settings": {{"versions": ["5"], "udpRelay": false}}
        }}],
        "outbound": [{{"tag": "direct", "protocol": "direct"}}],
        "route": {{
            "subRules": {{
                "reply_sub": [
                    {{"auditTag": "audit-reply-non-icmp", "action": {{"type": "reject", "method": "reply"}}}}
                ]
            }},
            "rules": [
                {{"when": {{"dstIp": ["192.0.2.10"]}}, "action": {{"type": "subRule", "target": "reply_sub"}}}},
                {{"when": {{"dstIp": ["192.0.2.11"]}}, "auditTag": "audit-hijack-icmp", "action": {{"type": "hijackDns"}}}}
            ],
            "final": "direct"
        }}
    }}"#
    );
    let cfg = parse_native_config_json(&json_cfg).unwrap();
    let log_runtime = crate::LogRuntime::new_prepared(cfg.log());
    log_runtime.activate().unwrap();
    let event_bus = Arc::new(crate::EventBus::new());
    let mut rx = event_bus.subscribe(None);
    let (auth, platform) = test_authority_and_platform();
    let backend = ServerResolutionBackend::legacy(Arc::new(NoopResolver));
    let (routes, _) = TcpDispatcher::from_native_plans(
        cfg.outbounds(),
        cfg.routing(),
        backend.scoped(Instant::now() + Duration::from_secs(5), &CancellationToken::new()),
        FirstAddress,
        &platform,
    )
    .unwrap();
    let routes = routes
        .with_log_runtime(Some(Arc::clone(&log_runtime)))
        .with_event_bus(Some(Arc::clone(&event_bus)));
    let planner = NativeRoutePlanner::new(routes, backend, auth.clone(), true);
    let cancel = CancellationToken::new();
    let scope = auth.resolver_scope();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();

    rt.block_on(async {
        // 1. Non-ICMP (TCP) hitting RejectMethod::Reply -> Err(RouteRejected) + auditTag logged!
        let tcp_dst = Destination::new(Network::Tcp, Host::Ip("192.0.2.10".parse().unwrap()), 443);
        let tcp_res = planner
            .plan_scoped(
                &tcp_dst,
                Instant::now() + Duration::from_secs(2),
                &cancel,
                Some(scope),
                IngressRequest {
                    route_network: Some(RouteNetwork::Tcp),
                    ..Default::default()
                },
            )
            .await;
        assert!(
            matches!(tcp_res, Err(TcpDispatchError::RouteRejected)),
            "non-ICMP reject(reply) must fail with RouteRejected"
        );

        // 2. ICMP hitting HijackDns -> Err(RouteRejected) + auditTag logged!
        let icmp_dst = Destination::new(Network::Udp, Host::Ip("192.0.2.11".parse().unwrap()), 53);
        let icmp_res = planner
            .plan_scoped(
                &icmp_dst,
                Instant::now() + Duration::from_secs(2),
                &cancel,
                Some(scope),
                IngressRequest {
                    route_network: Some(RouteNetwork::Icmp),
                    ..Default::default()
                },
            )
            .await;
        assert!(
            matches!(icmp_res, Err(TcpDispatchError::RouteRejected)),
            "ICMP hijackDns must fail with RouteRejected"
        );
    });

    // Verify both audit events were broadcast on EventBus AND written to access log.
    let mut events = Vec::new();
    while let Some(ev) = rx.try_next() {
        events.push(event_bus.format_delivery_json(&ev));
    }
    let joined_events = events.join("\n");
    assert!(
        joined_events.contains("audit-reply-non-icmp"),
        "missing auditTag event for non-ICMP reject(reply): {joined_events}"
    );
    assert!(
        joined_events.contains("audit-hijack-icmp"),
        "missing auditTag event for ICMP hijackDns: {joined_events}"
    );

    drop(planner);
    drop(log_runtime);
    let access_contents = std::fs::read_to_string(&tmp_log).unwrap_or_default();
    let _ = std::fs::remove_file(&tmp_log);
    assert!(
        access_contents.contains("audit-reply-non-icmp")
            && access_contents.contains("rejected"),
        "access log missing non-ICMP reject(reply) entry: {access_contents}"
    );
    assert!(
        access_contents.contains("audit-hijack-icmp")
            && access_contents.contains("rejected"),
        "access log missing ICMP hijackDns entry: {access_contents}"
    );
}
