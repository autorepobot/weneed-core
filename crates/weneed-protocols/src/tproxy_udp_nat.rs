#![forbid(unsafe_code)]
// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause


//! Cross-platform TPROXY UDP Adaptive NAT pool wiring and idle-timeout policy helpers.
//!
//! Shared between Linux `transparent_inbound` runtime and cross-platform unit tests so
//! EIM/ADM/APDM mapping, EIF/ADF/APDF filtering, `DATA_UNMAPPED` accounting, unlimited
//! destinations (`dest_limit == 0`), and outbound `udpIdleTimeoutSecs` tightening are verified
//! identically on every host OS.

#[cfg(feature = "udp-relay")]
use std::net::SocketAddr;
#[cfg(feature = "udp-relay")]
use std::sync::Arc;
#[cfg(feature = "udp-relay")]
use std::time::Duration;

#[cfg(feature = "udp-relay")]
use tokio::sync::mpsc;
#[cfg(feature = "udp-relay")]
use crate::adaptive_udp_nat_pool::{
    AdaptiveUdpNatConfig, AdaptiveUdpNatPool, AdaptiveUdpReply,
};
#[cfg(feature = "udp-relay")]
use weneed_reality_server_flight::CancellationToken;
#[cfg(feature = "udp-relay")]
use weneed_routing_core::InboundIdentity;

#[cfg(feature = "udp-relay")]
use crate::PolicyEnforcer;
#[cfg(feature = "udp-relay")]
use weneed_dns::tun_dns::SocketDnsHijack;
#[cfg(feature = "udp-relay")]
use crate::udp_hooks::UdpDispatcher;

/// Resolves the per-inbound TPROXY UDP NAT session cap from `settings.udpNat.maxSessions`.
///
/// An omitted or zero limit (`None`) means no per-inbound cap (governed by global
/// `general.limits.maxUdpSessions`); explicit positive values apply verbatim without a 4096 clamp.
#[must_use]
pub const fn effective_tproxy_udp_max_sessions(
    nat_plan: weneed_config_adapter::NativeTunUdpNatPlan,
) -> Option<usize> {
    nat_plan.max_sessions
}

/// Resolves TPROXY UDP idle timeout baseline (Level 4 inbound/global policy) and optional
/// explicit inbound override (`tproxy.settings.udpTimeoutSecs`, Level 3).
///
/// When `explicit_udp_timeout_secs` is `None`, `AdaptiveUdpNatPool` tightens `udp_idle_base`
/// against each matched outbound's `policy.udpIdleTimeoutSecs` via `minNonZero`.
#[cfg(feature = "udp-relay")]
#[allow(
    clippy::option_option,
    reason = "None=inherit and tighten with outbound policy, Some(None)=explicit unlimited (0s), Some(Some(d))=explicit finite timeout"
)]
#[must_use]
pub fn tproxy_udp_idle_policy(
    explicit_udp_timeout_secs: Option<u64>,
    policy_enforcer: &PolicyEnforcer,
    policy_profile: Option<&str>,
) -> (Option<Duration>, Option<Option<Duration>>) {
    let merged = policy_enforcer
        .plan()
        .merge_session_policy(policy_profile, None, None);
    let base = (merged.udp_idle_timeout_secs > 0)
        .then(|| Duration::from_secs(merged.udp_idle_timeout_secs));
    let explicit =
        explicit_udp_timeout_secs.map(|secs| (secs > 0).then(|| Duration::from_secs(secs)));
    (base, explicit)
}

/// Inputs for [`build_tproxy_udp_nat_pool`].
#[cfg(feature = "udp-relay")]
pub struct TproxyUdpNatPoolArgs {
    pub udp_dispatcher: Arc<dyn UdpDispatcher>,
    pub resource_budgets: Option<Arc<weneed_platform_net::connection_budget::CoreResourceBudgets>>,
    pub identity: Arc<InboundIdentity>,
    pub peer_addr: SocketAddr,
    pub local_addr: Option<SocketAddr>,
    pub nat_plan: weneed_config_adapter::NativeTunUdpNatPlan,
    pub establishment_timeout: Duration,
    pub session_permit: Option<weneed_platform_net::connection_budget::InboundUdpSessionPermit>,
    pub dns_hijack: Option<SocketDnsHijack>,
    pub rate_limiter: Option<Arc<crate::connection_policy::PolicyRateLimiter>>,
    pub udp_idle_base: Option<Duration>,
    #[allow(
        clippy::option_option,
        reason = "None=inherit and tighten with outbound policy, Some(None)=explicit unlimited (0s), Some(Some(d))=explicit finite timeout"
    )]
    pub explicit_udp_idle: Option<Option<Duration>>,
    pub cancel: CancellationToken,
}

/// Constructs an [`AdaptiveUdpNatPool`] wired with full TPROXY inbound identity, NAT policy,
/// resource budgets, rate limiter, DNS hijack, and 3-state idle-timeout policy.
#[cfg(feature = "udp-relay")]
#[must_use]
pub fn build_tproxy_udp_nat_pool(
    args: TproxyUdpNatPoolArgs,
) -> (Arc<AdaptiveUdpNatPool>, mpsc::Receiver<AdaptiveUdpReply>) {
    let TproxyUdpNatPoolArgs {
        udp_dispatcher,
        resource_budgets,
        identity,
        peer_addr,
        local_addr,
        nat_plan,
        establishment_timeout,
        session_permit,
        dns_hijack,
        rate_limiter,
        udp_idle_base,
        explicit_udp_idle,
        cancel,
    } = args;
    let hijack = dns_hijack.or_else(|| udp_dispatcher.dns_hijack());
    AdaptiveUdpNatPool::new(
        AdaptiveUdpNatConfig::new(
            udp_dispatcher,
            resource_budgets,
            Some(identity),
            Some(peer_addr),
            None,
            weneed_routing_core::InboundPrincipal::default(),
            nat_plan,
            cancel,
        )
        .with_local_addr(local_addr)
        .with_source_rewritten(false)
        .with_establishment_timeout(establishment_timeout)
        .with_session_permit(session_permit)
        .with_dns_hijack(hijack)
        .with_rate_limiter(rate_limiter)
        .with_udp_idle_policy(udp_idle_base, explicit_udp_idle),
    )
}

#[cfg(test)]
mod tests {
    use super::effective_tproxy_udp_max_sessions;
    use weneed_config_adapter::NativeTunUdpNatPlan;

    #[test]
    fn tproxy_udp_nat_max_sessions_zero_is_unlimited_and_not_clamped_to_4096() {
        let zero = NativeTunUdpNatPlan {
            max_sessions: None,
            ..NativeTunUdpNatPlan::default()
        };
        assert_eq!(effective_tproxy_udp_max_sessions(zero), None);

        let large = NativeTunUdpNatPlan {
            max_sessions: Some(8192),
            ..NativeTunUdpNatPlan::default()
        };
        assert_eq!(effective_tproxy_udp_max_sessions(large), Some(8192));

        let small = NativeTunUdpNatPlan {
            max_sessions: Some(64),
            ..NativeTunUdpNatPlan::default()
        };
        assert_eq!(effective_tproxy_udp_max_sessions(small), Some(64));
    }

    #[cfg(feature = "udp-relay")]
    #[tokio::test]
    #[allow(
        clippy::too_many_lines,
        reason = "end-to-end TPROXY UDP AdaptiveUdpNatPool test verifies EIM/EIF DATA_UNMAPPED, >64 unlimited destinations, APDF filtering, and outbound idle tightening"
    )]
    async fn tproxy_adaptive_nat_pool_supports_eim_eif_data_unmapped_unlimited_dests_and_outbound_idle_tightening()
    {
        use super::{TproxyUdpNatPoolArgs, build_tproxy_udp_nat_pool, tproxy_udp_idle_policy};
        use crate::PolicyEnforcer;
        use weneed_platform_net::connection_budget::CoreResourceBudgets;
        use crate::native_socks_transport::NativeFuture;
        use crate::udp_hooks::{UdpDispatcher, UdpDispatchError, UdpOpen};
        use std::net::{IpAddr, Ipv4Addr, SocketAddr};
        use std::sync::Arc;
        use std::time::Duration;
        use tokio::net::UdpSocket;
        use weneed_config_adapter::{
            GeneralLimits, NativeTunUdpNatPlan, NativeTunUdpNatPolicy, parse_native_config_json,
        };
        use weneed_platform_net::NtpClock;
        use crate::udp_hooks::{
            BoundServerDirectUdpSocket, ServerDirectUdpBindRequest, ServerUdpOutboundKind,
            ServerUdpRoutePlan, ServerUdpRouteRequest, UdpRouteBucket,
        };
        use weneed_reality_server_flight::CancellationToken;
        use weneed_routing_core::{Destination, Host, InboundIdentity, InboundProtocol, Network};

        struct TproxyTestDispatcher {
            outbound_idle_secs: Option<u64>,
        }

        impl UdpDispatcher for TproxyTestDispatcher {
            fn open_destination<'a>(
                &'a self,
                _req: crate::udp_hooks::UdpDestinationOpenRequest<'a>,
                _cancel: &'a CancellationToken,
            ) -> NativeFuture<'a, Result<UdpOpen, UdpDispatchError>> {
                Box::pin(async { Err(UdpDispatchError::Unsupported) })
            }

            fn tighten_udp_idle_with_outbound(
                &self,
                base: Option<Duration>,
                _outbound_index: usize,
            ) -> Option<Duration> {
                match (base, self.outbound_idle_secs.map(Duration::from_secs)) {
                    (Some(a), Some(b)) if !b.is_zero() => Some(a.min(b)),
                    (None, Some(b)) if !b.is_zero() => Some(b),
                    (other, _) => other,
                }
            }

            fn plan_server_udp_route<'a>(
                &'a self,
                request: ServerUdpRouteRequest,
                _cancel: &'a CancellationToken,
            ) -> NativeFuture<'a, Result<Option<ServerUdpRoutePlan>, UdpDispatchError>> {
                Box::pin(async move {
                    let Host::Ip(ip) = request.logical.host() else {
                        return Err(UdpDispatchError::Unsupported);
                    };
                    let real_remote = SocketAddr::new(*ip, request.logical.port());
                    Ok(Some(ServerUdpRoutePlan {
                        bucket: UdpRouteBucket {
                            outbound_index: 0,
                            mapping: request.base_mapping,
                            filtering: request.base_filtering,
                        },
                        effective_target: request.logical,
                        outbound_kind: ServerUdpOutboundKind::Direct {
                            real_remote,
                            resolved_bind_opt: None,
                            route_network_selection: None,
                            route_udp_noise: None,
                            udp_connect: false,
                        },
                        resolver_scope: request.scope,
                        udp_timeout_secs_override: None,
                        udp_disable_domain_unmapping: false,
                    }))
                })
            }

            fn bind_server_direct_udp_socket<'a>(
                &'a self,
                _request: ServerDirectUdpBindRequest,
                _cancel: &'a CancellationToken,
            ) -> NativeFuture<'a, Result<BoundServerDirectUdpSocket, UdpDispatchError>> {
                Box::pin(async move {
                    let sock = UdpSocket::bind("127.0.0.1:0").await?;
                    Ok(BoundServerDirectUdpSocket {
                        socket: Arc::new(sock),
                        lease: None,
                        permit: None,
                        authority: None,
                        egress_filter: None,
                        udp_noise: None,
                    })
                })
            }
        }

        let cfg = serde_json::json!({
            "general": {
                "schema": {"major": 1, "minor": 0},
                "connectionPolicy": {"udpIdleTimeoutSecs": 120}
            },
            "inbound": [{
                "tag": "in-s",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": 10895},
                "settings": {"versions": ["5"], "udpRelay": false}
            }],
            "outbound": [{"tag": "d", "protocol": "direct"}],
            "route": {"final": "d"}
        });
        let parsed = parse_native_config_json(&cfg.to_string()).unwrap();
        let enforcer = PolicyEnforcer::new(
            parsed.connection_policy().clone(),
            Arc::new(NtpClock::new(false)),
        );

        // 1. Omitted tproxy.settings.udpTimeoutSecs -> tightens base 120s with outbound 15s -> 15s!
        let (base_idle, explicit_none) = tproxy_udp_idle_policy(None, &enforcer, None);
        assert_eq!(base_idle, Some(Duration::from_secs(120)));
        assert_eq!(explicit_none, None);

        // Explicit 45s overrides outbound tightening; explicit 0s means unlimited (Some(None)).
        assert_eq!(
            tproxy_udp_idle_policy(Some(45), &enforcer, None).1,
            Some(Some(Duration::from_secs(45)))
        );
        assert_eq!(
            tproxy_udp_idle_policy(Some(0), &enforcer, None).1,
            Some(None)
        );

        // 2. EIM + EIF: shared single outbound socket + DATA_UNMAPPED unsolicited reply + >64 destinations
        //    when max_udp_destinations_per_session == 0 (unlimited).
        let peer1 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer2 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer1_addr = peer1.local_addr().unwrap();
        let peer2_addr = peer2.local_addr().unwrap();

        let limits = GeneralLimits {
            max_udp_destinations_per_session: 0,
            ..GeneralLimits::default()
        };
        let budgets = CoreResourceBudgets::from_limits(limits);
        let disp: Arc<dyn UdpDispatcher> = Arc::new(TproxyTestDispatcher {
            outbound_idle_secs: Some(15),
        });
        let identity = Arc::new(InboundIdentity::new("tp-udp", InboundProtocol::Tproxy));
        let cancel = CancellationToken::new();
        let (pool, mut reply_rx) = build_tproxy_udp_nat_pool(TproxyUdpNatPoolArgs {
            udp_dispatcher: disp,
            resource_budgets: Some(budgets),
            identity,
            peer_addr: "127.0.0.1:40000".parse().unwrap(),
            local_addr: None,
            nat_plan: NativeTunUdpNatPlan {
                mapping: NativeTunUdpNatPolicy::EndpointIndependent,
                filtering: NativeTunUdpNatPolicy::EndpointIndependent,
                max_sessions: None,
            },
            establishment_timeout: Duration::from_secs(2),
            session_permit: None,
            dns_hijack: None,
            rate_limiter: None,
            udp_idle_base: base_idle,
            explicit_udp_idle: explicit_none,
            cancel: cancel.clone(),
        });

        let dest1 = Destination::new(Network::Udp, Host::Ip(peer1_addr.ip()), peer1_addr.port());
        let outcome = pool.send_to(dest1, b"hello-eim".to_vec()).await.unwrap();
        assert!(!outcome.blocked);
        // Outbound policy tightened idle timeout from 120s -> 15s!
        assert_eq!(pool.effective_session_idle(), Some(Duration::from_secs(15)));

        let mut recv_buf = [0u8; 64];
        let (n, mapped_src) =
            tokio::time::timeout(Duration::from_secs(2), peer1.recv_from(&mut recv_buf))
                .await
                .unwrap()
                .unwrap();
        assert_eq!(&recv_buf[..n], b"hello-eim");

        // Unsolicited peer2 (never sent to) sends back to mapped_src -> EIF delivers DATA_UNMAPPED reply!
        peer2.send_to(b"unsolicited-eif", mapped_src).await.unwrap();
        let reply = tokio::time::timeout(Duration::from_secs(2), reply_rx.recv())
            .await
            .unwrap()
            .expect("DATA_UNMAPPED reply delivered");
        assert_eq!(reply.payload, b"unsolicited-eif");
        assert_eq!(
            reply.source,
            Destination::new(Network::Udp, Host::Ip(peer2_addr.ip()), peer2_addr.port())
        );
        assert_eq!(pool.stats_snapshot().unmapped_replies, 1);

        // Unlimited destinations (`dest_limit == 0`) accepts >64 distinct destinations without truncation!
        for i in 0u16..70 {
            let d = Destination::new(
                Network::Udp,
                Host::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST)),
                30_000 + i,
            );
            let out = pool.send_to(d, vec![1, 2]).await.unwrap();
            assert!(!out.blocked, "destination #{i} should not be capped at 64");
        }
        assert_eq!(
            pool.active_direct_sockets(),
            1,
            "EIM shares 1 primary outbound socket across all 71 destinations"
        );
        pool.close().await;

        // 3. Negative (APDF): unsolicited packet from peer2 is filtered out and counted in filtered_drops.
        let (pool_apdf, mut reply_rx_apdf) = build_tproxy_udp_nat_pool(TproxyUdpNatPoolArgs {
            udp_dispatcher: Arc::new(TproxyTestDispatcher {
                outbound_idle_secs: Some(15),
            }),
            resource_budgets: None,
            identity: Arc::new(InboundIdentity::new("tp-apdf", InboundProtocol::Tproxy)),
            peer_addr: "127.0.0.1:40001".parse().unwrap(),
            local_addr: None,
            nat_plan: NativeTunUdpNatPlan {
                mapping: NativeTunUdpNatPolicy::EndpointIndependent,
                filtering: NativeTunUdpNatPolicy::AddressAndPortDependent,
                max_sessions: None,
            },
            establishment_timeout: Duration::from_secs(2),
            session_permit: None,
            dns_hijack: None,
            rate_limiter: None,
            udp_idle_base: base_idle,
            explicit_udp_idle: Some(Some(Duration::from_secs(45))),
            cancel: cancel.clone(),
        });
        let dest1_b = Destination::new(Network::Udp, Host::Ip(peer1_addr.ip()), peer1_addr.port());
        pool_apdf
            .send_to(dest1_b, b"probe-apdf".to_vec())
            .await
            .unwrap();
        // Explicit 45s inbound timeout was NOT tightened to 15s by outbound policy.
        assert_eq!(
            pool_apdf.effective_session_idle(),
            Some(Duration::from_secs(45))
        );
        let (_, mapped_src_apdf) =
            tokio::time::timeout(Duration::from_secs(2), peer1.recv_from(&mut recv_buf))
                .await
                .unwrap()
                .unwrap();
        peer2
            .send_to(b"blocked-unsolicited", mapped_src_apdf)
            .await
            .unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(120), reply_rx_apdf.recv())
                .await
                .is_err(),
            "APDF must filter unsolicited peer2 packet"
        );
        assert!(pool_apdf.stats_snapshot().filtered_drops >= 1);
        pool_apdf.close().await;
    }
}
