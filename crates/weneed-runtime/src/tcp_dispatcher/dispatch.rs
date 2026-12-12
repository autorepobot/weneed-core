// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::{AddressSelector, Destination, Host, IngressContext, Resolver};

use crate::{PendingSocksConnect, PlatformNetworkPurpose};

use super::{
    EstablishedTcpSession, PreparedTcpOutboundKind, RoutedTcpTarget, TcpDispatchError,
    TcpDispatchOutcome, TcpDispatcher, TcpDispatcherReport, address_attempt_deadline,
    canonical_socket, check_dispatch_lifetime, classify_platform_error,
    destination, retryable_address_failure,
};

impl<R, S> TcpDispatcher<R, S>
where
    R: Resolver,
    S: AddressSelector,
{
    /// Route and establish one authenticated SOCKS destination.
    ///
    /// Blackhole performs no DNS or socket operation. Freedom reuses the
    /// existing typed outbound preparation and makes exactly one platform
    /// connect after any required configured resolution.
    ///
    /// # Errors
    ///
    /// Returns a stable redacted route, DNS, deadline, cancellation, platform,
    /// or internal category.
    pub fn dispatch(
        &self,
        pending: PendingSocksConnect,
        deadline: Instant,
        cancellation: &CancellationToken,
    ) -> Result<TcpDispatchOutcome, TcpDispatchError> {
        self.dispatch_from(pending, deadline, cancellation, None)
    }

    pub(crate) fn dispatch_from(
        &self,
        pending: PendingSocksConnect,
        deadline: Instant,
        cancellation: &CancellationToken,
        socks_peer: Option<SocketAddr>,
    ) -> Result<TcpDispatchOutcome, TcpDispatchError> {
        self.counters.record_dispatch();
        let result = (|| {
            check_dispatch_lifetime(deadline, cancellation)?;
            let permit = self.streams.reserve().map_err(|_| TcpDispatchError::LogicalStreamLimit)?;
            let outcome = self.dispatch_inner(pending, deadline, cancellation, socks_peer)?;
            let outcome = match outcome {
                TcpDispatchOutcome::Established(session) => {
                    TcpDispatchOutcome::Established(session.with_stream_permit(permit))
                }
                TcpDispatchOutcome::Blocked => TcpDispatchOutcome::Blocked,
            };
            Ok(outcome)
        })();
        match &result {
            Ok(TcpDispatchOutcome::Blocked) => {
                self.counters.record_blocked();
            }
            Ok(TcpDispatchOutcome::Established(_)) => {
                self.counters.record_established();
            }
            Err(_) => {
                self.counters.record_failure();
            }
        }
        result
    }

    /// Snapshot only this dispatcher's counters.
    #[must_use]
    pub fn report(&self) -> TcpDispatcherReport {
        self.counters.snapshot()
    }

    fn dispatch_inner(
        &self,
        pending: PendingSocksConnect,
        deadline: Instant,
        cancellation: &CancellationToken,
        socks_peer: Option<SocketAddr>,
    ) -> Result<TcpDispatchOutcome, TcpDispatchError> {
        let dispatch_started = Instant::now();
        let target = destination(pending.host().clone(), pending.port())?;
        let user_identity = DispatchUserIdentity::from_pending(&pending);
        let ingress = IngressContext {
            source: socks_peer,
            local_addr: pending
                .endpoint_context()
                .map(crate::proxy_protocol::InboundEndpointContext::socket_local),
            source_rewritten: pending
                .endpoint_context()
                .is_some_and(crate::proxy_protocol::InboundEndpointContext::is_source_rewritten),
            inbound: pending.inbound().map(Arc::as_ref),
            user: pending.routing_user(),
            route_id: pending.route_id(),
            dscp: pending.dscp(),
            ..IngressContext::default()
        };
        let scope_before_routing = self.platform.network_authority().resolver_scope();
        let prepare_us = dispatch_started.elapsed().as_micros();
        let route_started = Instant::now();
        let routed =
            match self.route_target_with_resolver(&target, &self.resolver, cancellation, &ingress) {
                Err(TcpDispatchError::RouteRejected) => return Ok(TcpDispatchOutcome::Blocked),
                result => result?,
            };
        let routing_us = route_started.elapsed().as_micros();
        let (_, _, initial_payload) = pending.into_parts();
        let deadline = self.outbound_connect_deadline(routed.outbound_index, deadline);
        let outbound = self
            .outbounds
            .get(routed.outbound_index)
            .ok_or(TcpDispatchError::UnknownOutbound)?;
        let stats_user = user_identity.stats_user();
        if let Some(stats) = &self.stats
            && stats.is_enabled()
        {
            let dispatch_ip = (!stats.needs_session_guard())
                .then(|| socks_peer.map(|peer| peer.ip()))
                .flatten();
            stats.record_dispatch(
                user_identity.inbound_tag.as_deref(),
                Some(outbound.tag.as_ref()),
                stats_user,
                dispatch_ip,
            );
        }
        let stats_ctx = DispatchStatsCtx {
            inbound_tag: user_identity.inbound_tag.as_deref(),
            outbound_tag: &outbound.tag,
            socks_peer,
            target: &routed.target,
            matched_asn: routed.matched_asn.as_deref(),
            stats_user,
            prepare_us,
            routing_us,
        };
        match &outbound.kind {
            PreparedTcpOutboundKind::Blackhole | PreparedTcpOutboundKind::Group => {
                Ok(TcpDispatchOutcome::Blocked)
            }
            PreparedTcpOutboundKind::Trojan => Err(TcpDispatchError::TrojanEndpointUnavailable),
            PreparedTcpOutboundKind::Vless => Err(TcpDispatchError::VlessEndpointUnavailable),
            PreparedTcpOutboundKind::Vmess => Err(TcpDispatchError::VmessEndpointUnavailable),
            PreparedTcpOutboundKind::Proxy => Err(TcpDispatchError::UnknownOutbound),
            PreparedTcpOutboundKind::Freedom { .. } => self.dispatch_freedom_outbound(
                &routed,
                initial_payload,
                deadline,
                cancellation,
                scope_before_routing,
                &stats_ctx,
            ),
        }
    }

    fn dispatch_freedom_outbound(
        &self,
        routed: &RoutedTcpTarget,
        initial_payload: Vec<u8>,
        deadline: Instant,
        cancellation: &CancellationToken,
        scope_before_routing: crate::ResolverScope,
        stats_ctx: &DispatchStatsCtx<'_>,
    ) -> Result<TcpDispatchOutcome, TcpDispatchError> {
        check_dispatch_lifetime(deadline, cancellation)?;
        let dns_started = Instant::now();
        let target_is_domain = matches!(routed.target.host(), Host::Domain(_));
        let candidates = match self.direct_targets_with_resolver_and_delay(
            routed,
            &self.resolver,
            cancellation,
            true,
        ) {
            Err((TcpDispatchError::RouteRejected, delay)) => {
                if !delay.is_zero() {
                    Self::sleep_sync_egress_reject_delay(
                        delay,
                        deadline,
                        cancellation,
                        self.connect_poll_interval,
                    )?;
                }
                return Ok(TcpDispatchOutcome::Blocked);
            }
            Err((err, _)) => return Err(err),
            Ok(list) => list.ok_or(TcpDispatchError::Internal)?,
        };
        let dns_us = target_is_domain.then(|| dns_started.elapsed().as_micros());
        let dial_started = Instant::now();
        let scope = (!routed.dial_addresses.is_empty()).then_some(scope_before_routing);
        let count = candidates.len();
        for (index, candidate) in candidates.into_iter().enumerate() {
            check_dispatch_lifetime(deadline, cancellation)?;
            let reservation = self
                .platform
                .reserve_outbound_socket()
                .map_err(TcpDispatchError::Platform)?;
            let connected = self
                .platform
                .connect_tcp_with_lease_scoped(
                    PlatformNetworkPurpose::FreedomTcp,
                    candidate.address,
                    candidate.source,
                    address_attempt_deadline(deadline, count - index),
                    self.connect_poll_interval,
                    cancellation,
                    scope,
                )
                .map_err(classify_platform_error);
            let (stream, lease) = match connected {
                Ok(connection) => connection,
                Err(error) if index + 1 < count && retryable_address_failure(error) => continue,
                Err(error) => return Err(error),
            };
            if candidate.verify_connected_peer
                && stream.peer_addr().ok().map(canonical_socket)
                    != Some(canonical_socket(candidate.address))
            {
                return Err(TcpDispatchError::RouteRejected);
            }
            let dial_us = dial_started.elapsed().as_micros();
            let (guard, kick) = open_active_dispatch_stats(
                self.stats.as_ref(),
                stats_ctx,
                dns_us,
                dial_us,
                "direct (0us)",
            );
            return EstablishedTcpSession::freedom(stream, initial_payload, lease, reservation).map(
                |session| {
                    TcpDispatchOutcome::Established(
                        session
                            .with_group_cancel(routed.group_cancel.clone())
                            .with_selected_outbound(routed.outbound_index)
                            .with_active_stats(guard, kick),
                    )
                },
            );
        }
        Err(TcpDispatchError::Internal)
    }
}

struct DispatchUserIdentity {
    inbound_tag: Option<Box<str>>,
    inbound_protocol: Option<weneed_routing_core::InboundProtocol>,
    socks_username: Option<Box<str>>,
    anytls: Option<(Box<str>, Box<str>)>,
    trojan: Option<(Box<str>, Box<str>)>,
    vless: Option<([u8; 16], Box<str>)>,
    vmess_account: Option<([u8; 16], Box<str>)>,
    shadowsocks: Option<(Box<str>, Box<str>)>,
    tuic: Option<([u8; 16], Box<str>)>,
    wireguard: Option<(Box<str>, Box<str>)>,
}

impl DispatchUserIdentity {
    fn from_pending(pending: &PendingSocksConnect) -> Self {
        Self {
            inbound_tag: pending.inbound().map(|id| id.tag().into()),
            inbound_protocol: pending.inbound().map(|id| id.protocol()),
            socks_username: pending.authenticated_username().map(Into::into),
            anytls: pending
                .anytls_user()
                .map(|(account_id, name)| (Box::from(account_id), Box::from(name))),
            trojan: pending
                .trojan_user()
                .map(|(account_id, name)| (Box::from(account_id), Box::from(name))),
            vless: pending
                .vless_user()
                .map(|(uuid, name)| (uuid, Box::from(name))),
            vmess_account: pending
                .vmess_user()
                .map(|(uuid, name)| (uuid, Box::from(name))),
            shadowsocks: pending
                .shadowsocks_user()
                .map(|(account_id, name)| (Box::from(account_id), Box::from(name))),
            tuic: pending
                .tuic_user()
                .map(|(uuid, name)| (uuid, Box::from(name))),
            wireguard: pending
                .wireguard_user()
                .map(|(account_id, name)| (Box::from(account_id), Box::from(name))),
        }
    }

    fn stats_user(&self) -> Option<crate::stats_runtime::StatsUserRef<'_>> {
        self.anytls
            .as_ref()
            .map(|(account_id, name)| {
                let name_opt = (!name.is_empty()).then_some(name.as_ref());
                if self.inbound_protocol == Some(weneed_routing_core::InboundProtocol::Hysteria2) {
                    crate::stats_runtime::StatsUserRef::Hysteria2 {
                        account_id: account_id.as_ref(),
                        name: name_opt,
                    }
                } else {
                    crate::stats_runtime::StatsUserRef::AnyTls {
                        account_id: account_id.as_ref(),
                        name: name_opt,
                    }
                }
            })
            .or_else(|| {
                self.trojan.as_ref().map(|(account_id, name)| {
                    crate::stats_runtime::StatsUserRef::Trojan {
                        account_id: account_id.as_ref(),
                        name: (!name.is_empty()).then_some(name.as_ref()),
                    }
                })
            })
            .or_else(|| {
                self.vless
                    .as_ref()
                    .map(|(uuid, name)| crate::stats_runtime::StatsUserRef::Vless {
                        uuid: *uuid,
                        name: (!name.is_empty()).then_some(name.as_ref()),
                    })
            })
            .or_else(|| {
                self.vmess_account
                    .as_ref()
                    .map(|(uuid, name)| crate::stats_runtime::StatsUserRef::Vmess {
                        uuid: *uuid,
                        name: (!name.is_empty()).then_some(name.as_ref()),
                    })
                    .or_else(|| {
                        self.shadowsocks.as_ref().map(|(account_id, name)| {
                            crate::stats_runtime::StatsUserRef::Shadowsocks {
                                account_id: account_id.as_ref(),
                                name: (!name.is_empty()).then_some(name.as_ref()),
                            }
                        })
                    })
            })
            .or_else(|| {
                self.tuic
                    .as_ref()
                    .map(|(uuid, name)| crate::stats_runtime::StatsUserRef::Tuic {
                        uuid: *uuid,
                        name: (!name.is_empty()).then_some(name.as_ref()),
                    })
            })
            .or_else(|| {
                self.wireguard.as_ref().map(|(account_id, name)| {
                    crate::stats_runtime::StatsUserRef::Wireguard {
                        account_id: account_id.as_ref(),
                        name: (!name.is_empty()).then_some(name.as_ref()),
                    }
                })
            })
            .or_else(|| {
                self.socks_username.as_deref().map(|username| {
                    crate::stats_runtime::stats_user_for_inbound(self.inbound_protocol, username)
                })
            })
    }
}

struct DispatchStatsCtx<'a> {
    inbound_tag: Option<&'a str>,
    outbound_tag: &'a str,
    socks_peer: Option<SocketAddr>,
    target: &'a Destination,
    matched_asn: Option<&'a str>,
    stats_user: Option<crate::stats_runtime::StatsUserRef<'a>>,
    prepare_us: u128,
    routing_us: u128,
}

fn open_active_dispatch_stats(
    stats: Option<&Arc<crate::stats_runtime::StatsCollector>>,
    ctx: &DispatchStatsCtx<'_>,
    dns_us: Option<u128>,
    dial_us: u128,
    handshake_detail: &str,
) -> (
    Option<crate::stats_runtime::ActiveConnectionGuard>,
    Option<CancellationToken>,
) {
    let Some(stats) = stats else {
        return (None, None);
    };
    if !stats.needs_session_guard() {
        return (None, None);
    }
    let kick = stats
        .connections_tracking_enabled()
        .then(CancellationToken::new);
    let mut meta = crate::stats_runtime::NewConnectionMetadata {
        inbound_tag: ctx.inbound_tag.map(Box::from),
        outbound_tag: Some(Box::from(ctx.outbound_tag)),
        network: "tcp",
        source: ctx.socks_peer,
        target: crate::stats_runtime::format_destination(ctx.target).into_boxed_str(),
        account_id: None,
        account_name: None,
        matched_asn: ctx.matched_asn.map(Box::from),
    };
    if let Some(user) = ctx.stats_user {
        meta = meta.with_user(user);
    }
    let guard = stats.open_connection_with_cancel(meta, kick.clone());
    if let Some(ref g) = guard {
        g.note_stage("prepare", &format!("{}us", ctx.prepare_us));
        g.note_stage(
            "routing",
            &format!("outbound={} ({}us)", ctx.outbound_tag, ctx.routing_us),
        );
        if let Some(dns_us) = dns_us {
            g.note_stage("dns", &format!("{dns_us}us"));
        }
        g.note_stage("dial", &format!("{dial_us}us"));
        g.note_stage("handshake", handshake_detail);
    }
    (guard, kick)
}

impl<R, S> crate::socks_session::SocksSessionDispatcher for TcpDispatcher<R, S>
where
    R: Resolver + Send + Sync,
    S: AddressSelector + Send + Sync,
{
    fn cancellation_bound(&self) -> Option<Duration> {
        self.cancellation_bound()
    }

    fn dispatch_socks(
        &self,
        pending: PendingSocksConnect,
        deadline: Instant,
        cancellation: &CancellationToken,
    ) -> Result<TcpDispatchOutcome, TcpDispatchError> {
        self.dispatch(pending, deadline, cancellation)
    }

    fn dispatch_socks_from(
        &self,
        pending: PendingSocksConnect,
        deadline: Instant,
        cancellation: &CancellationToken,
        source: Option<SocketAddr>,
    ) -> Result<TcpDispatchOutcome, TcpDispatchError> {
        self.dispatch_from(pending, deadline, cancellation, source)
    }

    fn ntp_clock(&self) -> Option<Arc<crate::ntp_sync::NtpClock>> {
        self.policy_enforcer()
            .map(|enforcer| Arc::clone(enforcer.clock()))
    }

    fn inbound_handshake_timeout(&self, inbound_tag: Option<&str>) -> Option<Duration> {
        let enforcer = self.policy_enforcer()?;
        let (inbound_policy, security_secs) = self.inbound_policy_meta(inbound_tag);
        Some(
            enforcer
                .plan()
                .inbound_handshake_timeout(inbound_policy, security_secs),
        )
    }

    fn admit_socks_policy(
        &self,
        inbound_tag: Option<&str>,
        account: Option<(&str, &weneed_config_adapter::NativeAccountControl)>,
        client_ip: Option<IpAddr>,
    ) -> Result<Option<crate::AdmittedPolicySession>, crate::PolicyRejectReason> {
        let Some(enforcer) = self.policy_enforcer() else {
            return Ok(None);
        };
        let (inbound_policy, _) = self.inbound_policy_meta(inbound_tag);
        let admitted = enforcer.admit_session(
            inbound_tag.unwrap_or(""),
            inbound_policy,
            account,
            client_ip,
        )?;
        if !crate::connection_policy::check_ip_limit_client_ip(client_ip, Some(&admitted)) {
            return Err(crate::PolicyRejectReason::IpLimitExceeded);
        }
        Ok(Some(admitted))
    }

    fn effective_stream_timeouts(
        &self,
        inbound_tag: Option<&str>,
        user_policy: Option<&str>,
        selected_outbound: Option<usize>,
    ) -> Option<crate::connection_policy::EffectiveStreamTimeouts> {
        let enforcer = self.policy_enforcer()?;
        let (inbound_policy, _) = self.inbound_policy_meta(inbound_tag);
        let outbound_policy = self.outbound_policy_name(selected_outbound);
        let merged = enforcer.merge_session_policy(inbound_policy, user_policy, outbound_policy);
        Some(crate::connection_policy::EffectiveStreamTimeouts::from_merged(merged))
    }

    fn bind_wait_timeout(&self, inbound_tag: Option<&str>, user_policy: Option<&str>) -> Duration {
        let Some(enforcer) = self.policy_enforcer() else {
            return Duration::from_secs(60);
        };
        let (inbound_policy, _) = self.inbound_policy_meta(inbound_tag);
        let secs = enforcer
            .plan()
            .inbound_values(inbound_policy, user_policy)
            .bind_wait_timeout_secs;
        Duration::from_secs(secs)
    }
}
