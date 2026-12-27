// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::BTreeMap;
use std::collections::HashSet;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::Ordering;
use std::sync::{Arc, OnceLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use http::Uri;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection};
use tokio::sync::watch;
use weneed_config_adapter::{
    CoreConfigPlan, DirectDialSources, DomainStrategyPlan, NativeBindSourceMode,
    NativeHealthCheckPlan, NativeOutboundGroupKind, NativeTrustPlan, OutboundProtocolPlan,
    SendThroughAddressPlan,
};
use weneed_platform_net::ActiveTunSubnets;
use weneed_platform_net::netns_runtime::tun_excluded_ifnames;
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::{Destination, DnsQueryOptions, Host, Network};
use weneed_routing_core::{
    DnsResolverId, DomainName, EgressFilter, NetworkSelectionStrategy, ResolveQuery, Resolver,
    RouteNetwork,
};

use crate::live_reload::{LiveReloadRegistry, build_trust_root_store};
#[cfg(target_os = "linux")]
use crate::platform_network::LinuxOutboundDialConfig;
use crate::platform_network::{OutboundDialConfig, PlatformNetwork, PlatformNetworkError, PlatformNetworkPurpose};
use crate::raw_native::{OpenPurpose, RawNativeEndpoint, StreamOpenError, StreamRequest};
use crate::server_resolution::ServerResolutionBackend;
use crate::socks_raw_async_session::LeafStream;

use super::probe_io::{ProbeStream, run_http_probe};
use super::{GroupSlot, OutboundGroupRegistry};

const HEALTH_LOOP_MAX_SLEEP_MS: u64 = 1000;

#[cfg(test)]
#[path = "../unit_tests/health_tun_subnets.rs"]
mod health_tun_subnets;

#[derive(Clone)]
pub(crate) struct DirectProbeLeaf {
    platform: PlatformNetwork,
    source: Option<IpAddr>,
    dial_sources: DirectDialSources,
    domain_strategy: DomainStrategyPlan,
    domain_resolver: Option<DnsResolverId>,
    connect_timeout: Duration,
    egress_filter: Option<Arc<EgressFilter>>,
    netns: Option<Box<str>>,
    prepare_error: Option<&'static str>,
}

/// Prepared leaf outbound target descriptor used by `HealthCheckManager`.
#[derive(Clone)]
pub(crate) enum HealthCheckLeaf {
    Direct(Box<DirectProbeLeaf>),
    Raw(Box<RawNativeEndpoint>),
    Unsupported,
}

/// Default debounce window after an OS network topology change before triggering
/// active-group health-check re-probes (1-2 seconds).
const NETWORK_CHANGE_DEBOUNCE: Duration = Duration::from_millis(1500);

/// Prepared health check engine owned by `PreparedCorePlan` until `start` spawns `HealthCheckManager`.
pub(crate) struct PreparedHealthCheck {
    pub(crate) registry: Arc<OutboundGroupRegistry>,
    io_owner: Option<watch::Receiver<Option<tokio::runtime::Handle>>>,
    pub(crate) leaves: Box<[HealthCheckLeaf]>,
    pub(crate) user_agent: Box<str>,
    pub(crate) trust: NativeTrustPlan,
    pub(crate) live_reload: Option<Arc<LiveReloadRegistry>>,
    pub(crate) fallback_resolver: Option<Arc<dyn Resolver + Send + Sync>>,
    pub(crate) resolution_backend: Option<ServerResolutionBackend>,
    pub(crate) dns_slot: Option<Arc<OnceLock<crate::ConfiguredDnsResolver>>>,
    pub(crate) active_tun_subnets: ActiveTunSubnets,
    pub(crate) network_authority: crate::NetworkAuthority,
    pub(crate) network_change_debounce: Duration,
}

#[cfg(target_os = "linux")]
fn resolve_direct_linux_netns(
    config: &CoreConfigPlan,
    spec: &str,
) -> Result<Arc<crate::tcp_outbound::raw::LinuxNetnsHandle>, &'static str> {
    crate::tcp_outbound::raw::resolve_linux_netns_for_config(config, spec)
        .map_err(|_| "Linux network namespace open failed")
}

/// Returns `true` when explicit outbound dial options suppress TUN-inherited
/// `autoDetectInterface` and FreeBSD `escapeRoutingTable`.
#[must_use]
pub(crate) fn dial_suppresses_tun_auto_detect(
    dial: &weneed_config_adapter::OutboundDialOptions,
) -> bool {
    dial.bind_interface
        .as_deref()
        .is_some_and(|iface| !iface.is_empty())
        || dial.bind_v4.is_some()
        || dial.bind_v6.is_some()
        || dial
            .bind_source_mode
            .is_some_and(|mode| mode != NativeBindSourceMode::None)
        || dial.routing_table.is_some()
        || dial.network_selection.as_ref().is_some_and(|ns| {
            ns.strategy != NetworkSelectionStrategy::Default
                || ns.types.as_deref().is_some_and(|t| !t.is_empty())
                || ns.fallback_types.as_deref().is_some_and(|t| !t.is_empty())
        })
        || dial.detour.is_some()
        || dial.detour_index.is_some()
        || dial.routing_mark > 0
        || dial
            .protect_path
            .as_deref()
            .is_some_and(|path| !path.is_empty())
}

pub(crate) fn build_internal_escape_platform(
    config: &CoreConfigPlan,
    base: &PlatformNetwork,
) -> PlatformNetwork {
    build_escape_platform(config, base, None).unwrap_or_else(|_| {
        base.clone().with_active_tun_subnets(base.tun_subnets_for(config))
    })
}

#[cfg_attr(
    not(target_os = "linux"),
    allow(
        clippy::unnecessary_wraps,
        reason = "Linux targets resolve configured netns fallibly; keep cross-platform Result signature consistent"
    )
)]
pub(crate) fn build_escape_platform(
    config: &CoreConfigPlan,
    base: &PlatformNetwork,
    dial_override: Option<&weneed_config_adapter::OutboundDialOptions>,
) -> Result<PlatformNetwork, &'static str> {
    let dial = dial_override.unwrap_or_else(|| config.default_outbound_escape());
    let matching_tun = config
        .tuns()
        .iter()
        .find(|tun| tun.netns() == dial.netns.as_deref());
    let tun_auto_detect = matching_tun.is_some_and(|tun| tun.route().auto_detect_interface());
    let tun_escape_fib = matching_tun
        .filter(|tun| tun.route().auto_detect_interface())
        .and_then(|tun| {
            tun.freebsd()
                .map(|fb| i32::try_from(fb.escape_routing_table).unwrap_or(i32::MAX))
                .or(if cfg!(target_os = "freebsd") {
                    Some(1)
                } else {
                    None
                })
        });
    let excluded_ifnames = tun_excluded_ifnames(config.tuns(), dial.netns.as_deref());
    let suppressed = dial_suppresses_tun_auto_detect(dial);
    let inherit_tun_auto_detect = !suppressed && matching_tun.is_some();
    let auto_detect_interface = dial
        .auto_detect_interface
        .unwrap_or(inherit_tun_auto_detect && tun_auto_detect);
    let protect_path = dial
        .protect_path
        .as_deref()
        .filter(|p| !p.is_empty())
        .map(Box::from);
    let inherited_escape_fib = !suppressed
        && dial.routing_table.is_none()
        && dial.auto_detect_interface != Some(false)
        && auto_detect_interface
        && tun_escape_fib.is_some();
    let routing_table = dial
        .routing_table
        .or(if inherited_escape_fib { tun_escape_fib } else { None });
    let routing_table_inherited_escape =
        routing_table.is_some() && !dial.explicit_routing_table;
    let generic_cfg = OutboundDialConfig::from_adapter_options(
        dial,
        routing_table,
        routing_table_inherited_escape,
        protect_path.clone(),
        auto_detect_interface,
        Arc::clone(&excluded_ifnames),
    );
    let platform = base.clone()
        .with_outbound_dial(generic_cfg)
        .with_active_tun_subnets(base.tun_subnets_for(config));
    #[cfg(target_os = "linux")]
    let platform = {
        let netns = dial
            .netns
            .as_deref()
            .map(|spec| resolve_direct_linux_netns(config, spec))
            .transpose()?;
        let tun_auto_redirect_output_mark = config
            .tuns()
            .iter()
            .filter(|tun| tun.netns() == dial.netns.as_deref() && tun.auto_redirect().enabled)
            .map(|tun| tun.auto_redirect().output_mark)
            .next();
        let routing_mark = if dial.routing_mark != 0 {
            dial.routing_mark
        } else {
            tun_auto_redirect_output_mark.unwrap_or(0)
        };
        let cfg = LinuxOutboundDialConfig {
            bind_interface: dial.bind_interface.as_deref().map(Box::from),
            routing_mark,
            netns,
            auto_detect_interface,
            override_android_vpn: dial.override_android_vpn.unwrap_or(false),
            excluded_ifnames,
            extra_excluded_ifname: crate::tcp_outbound::raw::current_linux_external_excluded_ifname(),
            protect_path,
        };
        platform
            .with_linux_dial(cfg)
            .with_linux_netns_name(dial.netns.as_deref().map(Box::from))
    };
    Ok(platform)
}

fn build_health_check_leaf(
    config: &CoreConfigPlan,
    platform: &PlatformNetwork,
    raw_endpoints: &BTreeMap<usize, RawNativeEndpoint>,
    index: usize,
    outbound: &weneed_config_adapter::OutboundHandlerPlan,
) -> HealthCheckLeaf {
    if let OutboundProtocolPlan::Freedom(plan) = outbound.protocol() {
        let source = outbound.send_through().and_then(|st| match st.address() {
            SendThroughAddressPlan::Ip(ip) => Some(*ip),
            _ => None,
        });
        let dial = outbound.dial_options();
        let (direct_platform, prepare_error) = match build_escape_platform(config, platform, Some(dial))
        {
            Ok(p) => (p, None),
            Err(err) => (platform.clone(), Some(err)),
        };
        let connect_timeout = config
            .connection_policy()
            .outbound_connect_timeout(outbound.policy(), outbound.connect_timeout_secs());
        return HealthCheckLeaf::Direct(Box::new(DirectProbeLeaf {
            platform: direct_platform,
            source,
            dial_sources: plan.dial_sources(),
            domain_strategy: plan.domain_strategy(),
            domain_resolver: plan.domain_resolver(),
            connect_timeout,
            egress_filter: outbound.egress_filter().cloned(),
            netns: dial.netns.as_deref().map(Box::from),
            prepare_error,
        }));
    }
    if outbound.group().is_none() && outbound.protocol().relay_capabilities().tcp {
        return raw_endpoints
            .get(&index)
            .cloned()
            .map_or(HealthCheckLeaf::Unsupported, |ep| {
                HealthCheckLeaf::Raw(Box::new(ep))
            });
    }
    HealthCheckLeaf::Unsupported
}

pub(crate) struct HealthCheckConfigInputs<'a> {
    pub(crate) registry: Arc<OutboundGroupRegistry>,
    pub(crate) platform: &'a PlatformNetwork,
    pub(crate) live_reload: Option<Arc<LiveReloadRegistry>>,
    pub(crate) raw_endpoints: &'a BTreeMap<usize, RawNativeEndpoint>,
    pub(crate) resolution_backend: Option<ServerResolutionBackend>,
    pub(crate) fallback_resolver: Option<Arc<dyn Resolver + Send + Sync>>,
    pub(crate) dns_slot: Option<Arc<OnceLock<crate::ConfiguredDnsResolver>>>,
}

impl PreparedHealthCheck {
    pub(crate) fn from_config(
        config: &CoreConfigPlan,
        inputs: HealthCheckConfigInputs<'_>,
    ) -> Self {
        let HealthCheckConfigInputs {
            registry,
            platform,
            live_reload,
            raw_endpoints,
            resolution_backend,
            fallback_resolver,
            dns_slot,
        } = inputs;
        let active_tun_subnets = platform.tun_subnets_for(config);
        let platform = platform.clone().with_active_tun_subnets(active_tun_subnets.clone());
        let leaves = config
            .outbounds()
            .iter()
            .enumerate()
            .map(|(index, outbound)| {
                build_health_check_leaf(
                    config,
                    &platform,
                    raw_endpoints,
                    index,
                    outbound,
                )
            })
            .collect();
        let network_authority = platform.network_authority().clone();
        Self {
            registry,
            leaves,
            io_owner: None,
            user_agent: config.user_agent().into(),
            trust: config.trust().clone(),
            live_reload,
            fallback_resolver,
            resolution_backend,
            dns_slot,
            active_tun_subnets,
            network_authority,
            network_change_debounce: NETWORK_CHANGE_DEBOUNCE,
        }
    }

    pub(crate) fn with_io_owner(
        mut self,
        owner: watch::Receiver<Option<tokio::runtime::Handle>>,
    ) -> Self {
        self.io_owner = Some(owner);
        self
    }

    #[cfg(test)]
    pub(crate) fn with_network_change_debounce(mut self, debounce: Duration) -> Self {
        self.network_change_debounce = debounce;
        self
    }
}

/// Active background manager probing `urlTest`, `fallback`, and `loadBalance` group members.
pub(crate) struct HealthCheckManager {
    stop: CancellationToken,
    abort: CancellationToken,
    join: Option<JoinHandle<()>>,
}

impl HealthCheckManager {
    pub(crate) fn start(
        prepared: PreparedHealthCheck,
        parent_cancel: CancellationToken,
    ) -> io::Result<Self> {
        let stop = CancellationToken::new();
        let worker_stop = stop.clone();
        let abort = CancellationToken::new();
        let worker_abort = abort.clone();
        let wake_rx = prepared.registry.wake_tx.subscribe();
        let (started_tx, started_rx) = std::sync::mpsc::sync_channel::<Result<(), io::Error>>(1);
        let join = thread::Builder::new()
            .name("weneed-hc".to_owned())
            .spawn(move || {
                let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
                    .enable_io()
                    .enable_time()
                    .build()
                else {
                    let _ = started_tx.send(Err(io::Error::other("health check tokio runtime init failed")));
                    return;
                };
                if started_tx.send(Ok(())).is_err() {
                    return;
                }
                runtime.block_on(async {
                    tokio::select! {
                        biased;
                        () = worker_abort.cancelled() => {}
                        () = run_health_check_loop(prepared, worker_stop, parent_cancel, wake_rx) => {}
                    }
                });
                runtime.shutdown_timeout(Duration::from_secs(2));
            })
            .map_err(io::Error::other)?;
        match started_rx.recv() {
            Ok(Ok(())) => Ok(Self {
                stop,
                abort,
                join: Some(join),
            }),
            Ok(Err(err)) => {
                let _ = join.join();
                Err(err)
            }
            Err(_) => {
                let _ = join.join();
                Err(io::Error::other("health check thread terminated before ready"))
            }
        }
    }

    /// Signalling must never block an I/O owner that is running one of our probes.
    pub(crate) fn cancel(&self) {
        self.stop.cancel();
    }

    pub(crate) fn finish(mut self) -> thread::Result<()> {
        self.cancel();
        self.join.take().map_or(Ok(()), JoinHandle::join)
    }
}

impl Drop for HealthCheckManager {
    fn drop(&mut self) {
        if let Some(join) = self.join.take() {
            // Startup or owner unwind can drop us inside the very runtime that runs
            // the probes. Drop the scheduling future and its JoinSet there instead
            // of waiting on another poll of that runtime. Normal finish drains it.
            self.stop.cancel();
            self.abort.cancel();
            if join.join().is_err() {
                eprintln!("health check worker panicked during rollback");
            }
        }
    }
}

pub(super) struct GroupSchedule {
    pub(super) slot: Arc<GroupSlot>,
    pub(super) hc: NativeHealthCheckPlan,
    pub(super) parsed_url: ParsedProbeUrl,
    pub(super) interval_started_at: Instant,
    pub(super) initial_run: bool,
}

#[derive(Clone)]
pub(super) struct ParsedProbeUrl {
    pub(super) https: bool,
    pub(super) host: String,
    pub(super) port: u16,
    pub(super) path_and_query: String,
    pub(super) host_header: String,
}

fn parse_nonzero_ascii_port(port_str: &str) -> Option<u16> {
    if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    port_str.parse::<u16>().ok().filter(|&port| port != 0)
}

fn parse_probe_authority(auth: &http::uri::Authority, default_port: u16) -> Option<(String, u16)> {
    let raw = auth.as_str();
    if raw.is_empty() || raw.contains('@') || auth.host().is_empty() {
        return None;
    }
    if let Some(after_open) = raw.strip_prefix('[') {
        let (ip_text, tail) = after_open.split_once(']')?;
        ip_text.parse::<std::net::Ipv6Addr>().ok()?;
        let port = if tail.is_empty() {
            default_port
        } else {
            parse_nonzero_ascii_port(tail.strip_prefix(':')?)?
        };
        return Some((ip_text.to_owned(), port));
    }
    if raw.contains(['[', ']']) {
        return None;
    }
    if let Some((host, port_str)) = raw.split_once(':') {
        if host.is_empty() {
            return None;
        }
        let port = parse_nonzero_ascii_port(port_str)?;
        return Some((host.to_owned(), port));
    }
    Some((raw.to_owned(), default_port))
}

pub(super) fn parse_probe_url(raw: &str) -> Option<ParsedProbeUrl> {
    if raw.is_empty() || raw.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return None;
    }
    let uri: Uri = raw.parse().ok()?;
    let scheme = uri.scheme_str()?;
    let https = if scheme.eq_ignore_ascii_case("https") {
        true
    } else if scheme.eq_ignore_ascii_case("http") {
        false
    } else {
        return None;
    };
    let default_port = if https { 443 } else { 80 };
    let auth = uri.authority()?;
    let (host, port) = parse_probe_authority(auth, default_port)?;
    let path_and_query = uri
        .path_and_query()
        .map_or_else(|| "/".to_owned(), |pq| { let s = pq.as_str(); if s.starts_with('/') { s.to_owned() } else { format!("/{s}") } });
    let host_header = auth.as_str().to_owned();
    Some(ParsedProbeUrl {
        https,
        host,
        port,
        path_and_query,
        host_header,
    })
}

fn build_group_schedules(registry: &OutboundGroupRegistry, now: Instant) -> Vec<GroupSchedule> {
    registry
        .slots
        .iter()
        .flatten()
        .filter_map(|slot| {
            let hc = slot.plan.health_check()?.clone();
            let parsed_url = parse_probe_url(&hc.url)?;
            Some(GroupSchedule {
                slot: Arc::clone(slot),
                hc,
                parsed_url,
                interval_started_at: now,
                initial_run: true,
            })
        })
        .collect()
}

async fn run_due_group_probes(
    prepared: &Arc<PreparedHealthCheck>,
    schedules: &mut [GroupSchedule],
    forced: bool,
    wake_from_net: bool,
    stop: &CancellationToken,
    parent_cancel: &CancellationToken,
) -> bool {
    let now = Instant::now();
    for sched in schedules {
        if stop.is_cancelled() || parent_cancel.is_cancelled() {
            return false;
        }
        // OS network changes wake active (non-idle) groups after debounce
        // without disturbing idle-paused groups; explicit manual/unhealthy wakes still force all,
        // and new traffic on an idle-paused group wakes that group immediately.
        // Check `last_traffic_at` and transition `idle_paused` under a single lock so concurrent
        // incoming traffic cannot race with the pause transition.
        let (should_run, skip_for_idle) = {
            let mut st = sched
                .slot
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let wake_due = std::mem::replace(&mut st.idle_wake_due, false);
            if !forced
                && !wake_from_net
                && !wake_due
                && !sched.initial_run
                && remaining_interval(sched, now) > Duration::ZERO
            {
                (false, false)
            } else {
                let idle_skip = sched.hc.idle_timeout_secs > 0
                    && !sched.initial_run
                    && !forced
                    && !wake_due
                    && now.saturating_duration_since(st.last_traffic_at)
                        > Duration::from_secs(sched.hc.idle_timeout_secs);
                if idle_skip {
                    st.idle_paused = true;
                    (false, true)
                } else {
                    st.idle_paused = false;
                    (true, false)
                }
            }
        };
        if !should_run {
            if skip_for_idle {
                sched.initial_run = false;
                sched.interval_started_at = Instant::now();
            }
            continue;
        }
        sched.initial_run = false;
        sched.interval_started_at = Instant::now();
        probe_group(prepared, sched, stop, parent_cancel).await;
    }
    true
}

pub(super) async fn run_health_check_loop(
    prepared: PreparedHealthCheck,
    stop: CancellationToken,
    parent_cancel: CancellationToken,
    mut wake_rx: watch::Receiver<u64>,
) {
    let mut schedules = build_group_schedules(&prepared.registry, Instant::now());
    if schedules.is_empty() {
        return;
    }

    let prepared = Arc::new(prepared);
    let mut last_wake = *wake_rx.borrow();
    let mut net_rx = prepared.network_authority.subscribe_network_changes();
    let _ = net_rx.borrow_and_update();
    let mut net_channel_closed = false;
    let mut pending_net_debounce_until: Option<Instant> = None;
    let mut net_change_due = false;
    loop {
        if stop.is_cancelled() || parent_cancel.is_cancelled() {
            return;
        }
        let wake_bumped = *wake_rx.borrow() != last_wake;
        if wake_bumped {
            last_wake = *wake_rx.borrow();
        }
        let forced = prepared
            .registry
            .force_all_wake
            .swap(false, Ordering::AcqRel);
        let wake_from_net = std::mem::take(&mut net_change_due);
        if !run_due_group_probes(
            &prepared,
            &mut schedules,
            forced,
            wake_from_net,
            &stop,
            &parent_cancel,
        )
        .await
        {
            return;
        }

        let now = Instant::now();
        let sleep_for = schedules
            .iter()
            .map(|schedule| remaining_interval(schedule, now))
            .min()
            .unwrap_or_else(|| Duration::from_millis(HEALTH_LOOP_MAX_SLEEP_MS))
            .min(Duration::from_millis(HEALTH_LOOP_MAX_SLEEP_MS));
        let debounce_sleep = async {
            if let Some(when) = pending_net_debounce_until {
                tokio::time::sleep_until(when.into()).await;
            } else {
                std::future::pending::<()>().await;
            }
        };
        let net_change_wait = async {
            if net_channel_closed {
                std::future::pending::<Result<(), watch::error::RecvError>>().await
            } else {
                net_rx.changed().await
            }
        };
        tokio::select! {
            biased;
            () = stop.cancelled() => return,
            () = parent_cancel.cancelled() => return,
            res = wake_rx.changed() => {
                if res.is_err() {
                    return;
                }
            }
            res = net_change_wait => {
                match res {
                    Ok(()) => {
                        let _ = net_rx.borrow_and_update();
                        pending_net_debounce_until =
                            Some(Instant::now() + prepared.network_change_debounce);
                    }
                    Err(_) => {
                        net_channel_closed = true;
                    }
                }
            }
            () = debounce_sleep => {
                pending_net_debounce_until = None;
                net_change_due = true;
            }
            () = tokio::time::sleep(sleep_for) => {}
        }
    }
}

fn remaining_interval(schedule: &GroupSchedule, now: Instant) -> Duration {
    interval_remaining(
        Duration::from_secs(schedule.hc.interval_secs),
        schedule.interval_started_at,
        now,
    )
}

fn interval_remaining(interval: Duration, started_at: Instant, now: Instant) -> Duration {
    interval.saturating_sub(now.saturating_duration_since(started_at))
}

#[test]
fn health_interval_uses_elapsed_time_without_deadline_overflow() {
    let started = Instant::now();
    let one_second = started
        .checked_add(Duration::from_secs(1))
        .expect("one-second test instant must be representable");
    assert_eq!(
        interval_remaining(Duration::MAX, started, one_second),
        Duration::MAX.saturating_sub(Duration::from_secs(1))
    );
    assert_eq!(
        interval_remaining(Duration::from_secs(2), started, one_second),
        Duration::from_secs(1)
    );
    assert_eq!(
        interval_remaining(Duration::from_secs(1), started, one_second),
        Duration::ZERO
    );
}

struct CancelOnDrop(CancellationToken);

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        self.0.cancel();
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ProbeOutcome {
    Skipped,
    Failed,
    Measured(u64),
}

impl ProbeOutcome {
    fn merge(self, other: Self) -> Self {
        // A measured leaf wins. A local limit on a sibling cannot hide a
        // completed failure. An entirely skipped group keeps its prior state.
        match (self, other) {
            (Self::Measured(a), Self::Measured(b)) => Self::Measured(a.min(b)),
            (Self::Measured(rtt), _) | (_, Self::Measured(rtt)) => Self::Measured(rtt),
            (Self::Failed, _) | (_, Self::Failed) => Self::Failed,
            _ => Self::Skipped,
        }
    }

    fn recordable(self) -> Option<Result<u64, ()>> {
        match self {
            Self::Skipped => None,
            Self::Failed => Some(Err(())),
            Self::Measured(rtt) => Some(Ok(rtt)),
        }
    }
}

#[test]
fn quic_memory_probe_skips_local_limits_without_erasing_remote_results() {
    use ProbeOutcome::{Failed, Measured, Skipped};
    for cause in [
        PlatformNetworkError::QuicMemoryLimit,
        PlatformNetworkError::OutboundSocketLimit,
        PlatformNetworkError::NetworkAdmission(crate::NetworkAdmissionError::StaleCandidate),
        PlatformNetworkError::NetworkAdmission(crate::NetworkAdmissionError::Stopped),
        PlatformNetworkError::Bind {
            kind: crate::PlatformIoErrorKind::AddressNotAvailable,
        },
    ] {
        assert!(local_probe_rejection(&io::Error::other(cause)));
    }
    assert!(!local_probe_rejection(&io::Error::other(
        PlatformNetworkError::Connect {
            kind: crate::PlatformIoErrorKind::ConnectionRefused,
        }
    )));
    assert!(!local_probe_rejection(&io::Error::other(
        "proxy dial failed"
    )));
    assert!(local_probe_rejection(&probe_dial_error(
        StreamOpenError::RelayDisabled
    )));
    assert!(local_probe_rejection(&io::Error::other(
        PlatformNetworkError::Cancelled
    )));
    assert!(!local_probe_rejection(&io::Error::new(
        io::ErrorKind::PermissionDenied,
        "remote proxy refused authentication",
    )));
    assert!(!local_probe_rejection(&io::Error::other(
        PlatformNetworkError::DeadlineExceeded
    )));
    assert_eq!(Skipped.merge(Skipped).recordable(), None);
    assert_eq!(Failed.merge(Skipped).recordable(), Some(Err(())));
    assert_eq!(Skipped.merge(Failed), Failed);
    assert_eq!(Measured(15).merge(Skipped).merge(Failed).merge(Measured(9)).recordable(), Some(Ok(9)));
}

#[derive(Debug)]
struct LocalProbeRejection(&'static str);

impl std::fmt::Display for LocalProbeRejection {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.0)
    }
}

impl std::error::Error for LocalProbeRejection {}

fn local_platform_rejection(cause: PlatformNetworkError) -> bool {
    cause.is_local_limit()
        || matches!(
            cause,
            PlatformNetworkError::PolicyDenied { .. }
                | PlatformNetworkError::NetworkAdmission(_)
                | PlatformNetworkError::Cancelled
                | PlatformNetworkError::SourceFamilyMismatch
                | PlatformNetworkError::SourceSelectionConflict
                | PlatformNetworkError::Bind { .. }
                | PlatformNetworkError::Create { .. }
        )
}

pub(super) fn local_probe_rejection(error: &io::Error) -> bool {
    // A remote HTTP rejection or failed authentication can also be reported as
    // PermissionDenied. Only known local causes leave health unchanged.
    error.get_ref().is_some_and(|cause| {
        cause.is::<LocalProbeRejection>()
            || cause
                .downcast_ref::<PlatformNetworkError>()
                .is_some_and(|e| local_platform_rejection(*e))
    })
}

#[test]
fn probe_url_rejects_invalid_ports_and_preserves_default_ports() {
    let http = parse_probe_url("http://example.com/generate_204").expect("default HTTP port");
    assert_eq!(http.port, 80);
    let https = parse_probe_url("https://example.com/generate_204").expect("default HTTPS port");
    assert_eq!(https.port, 443);
    assert!(parse_probe_url("http://example.com:0/generate_204").is_none());
    assert!(parse_probe_url("http://example.com:65536/generate_204").is_none());
}

// The scheduler starts before native I/O. The first probe can populate a
// shared pool, so its drivers must live on the runtime that drains that pool.
// A failed startup closes the channel. Never fall back to the probe thread.
async fn wait_for_io_owner(
    mut ready: watch::Receiver<Option<tokio::runtime::Handle>>,
    stop: &CancellationToken,
    parent_cancel: &CancellationToken,
) -> Option<tokio::runtime::Handle> {
    tokio::select! {
        biased;
        () = stop.cancelled() => None,
        () = parent_cancel.cancelled() => None,
        result = ready.wait_for(Option::is_some) => result.ok()?.clone(),
    }
}

#[tokio::test]
async fn probe_start_waits_for_io_and_cancels_without_an_owner() {
    use std::task::Poll;

    for trigger in ["ready", "manager", "parent", "rollback"] {
        let stop = CancellationToken::new();
        let parent = CancellationToken::new();
        let (publish, ready) = watch::channel(None);
        let owner = wait_for_io_owner(ready, &stop, &parent);
        tokio::pin!(owner);
        std::future::poll_fn(|cx| {
            assert!(owner.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        }).await;
        let runtime = tokio::runtime::Handle::try_current().expect("test runtime");
        match trigger {
            "ready" => publish.send(Some(runtime.clone())).expect("publish I/O"),
            "manager" => stop.cancel(),
            "parent" => parent.cancel(),
            "rollback" => drop(publish),
            _ => panic!("unknown trigger"),
        }
        let selected = tokio::time::timeout(Duration::from_secs(30), owner)
            .await.expect("startup decision");
        assert_eq!(selected.map(|h| h.id()), (trigger == "ready").then(|| runtime.id()));
    }
}

#[allow(
    clippy::too_many_lines,
    reason = "concurrently probes all resolved leaves per group member including nested loadBalance/fallback targets"
)]
pub(super) async fn probe_group(
    prepared: &Arc<PreparedHealthCheck>,
    sched: &GroupSchedule,
    stop: &CancellationToken,
    parent_cancel: &CancellationToken,
) {
    let owner = if let Some(ready) = &prepared.io_owner {
        let Some(handle) = wait_for_io_owner(ready.clone(), stop, parent_cancel).await else {
            return;
        };
        Some(handle)
    } else {
        None
    };
    let probe_cancel = CancellationToken::new();
    let mut tasks = tokio::task::JoinSet::new();
    let member_indices = sched.slot.plan.member_indices().to_vec();
    for (pos, member_idx) in member_indices.into_iter().enumerate() {
        let Some(&cap) = sched.slot.member_caps.get(pos) else {
            continue;
        };
        if !cap.tcp {
            // Non-TCP member (`tcpRelay: false`, e.g. pure-UDP or pure-ICMP): skip TCP HTTP health probing.
            continue;
        }
        let leaf_indices = resolve_probe_leaf_indices(&prepared.registry, member_idx);
        let probe_leaves: Vec<HealthCheckLeaf> = leaf_indices
            .into_iter()
            .filter(|&leaf_idx| {
                prepared
                    .registry
                    .outbounds
                    .get(leaf_idx)
                    .is_some_and(|meta| meta.caps.tcp)
            })
            .filter_map(|leaf_idx| prepared.leaves.get(leaf_idx).cloned())
            .collect();
        if probe_leaves.is_empty() {
            continue;
        }
        let prep = Arc::clone(prepared);
        let url = sched.parsed_url.clone();
        let hc = sched.hc.clone();
        let g_tag = sched.slot.tag.clone();
        let p_cancel = probe_cancel.clone();
        let s_tok = stop.clone();
        let parent_tok = parent_cancel.clone();
        let probe = async move {
            let combined = CancellationToken::new();
            let _cancel_on_drop = CancelOnDrop(combined.clone());
            let outcome = if let [leaf] = probe_leaves.as_slice() {
                tokio::select! {
                    biased;
                    () = s_tok.cancelled() => { combined.cancel(); ProbeOutcome::Skipped }
                    () = parent_tok.cancelled() => { combined.cancel(); ProbeOutcome::Skipped }
                    () = p_cancel.cancelled() => { combined.cancel(); ProbeOutcome::Skipped }
                    res = execute_leaf_probe(&prep, leaf, &url, &hc, &combined) => res,
                }
            } else {
                // Nested loadBalance with multiple healthy/eligible members: probe all
                // eligible leaves concurrently and treat the member healthy if any leaf passes.
                let mut sub = tokio::task::JoinSet::new();
                for leaf in probe_leaves {
                    let prep_c = Arc::clone(&prep);
                    let url_c = url.clone();
                    let hc_c = hc.clone();
                    let comb_c = combined.clone();
                    sub.spawn(async move {
                        execute_leaf_probe(&prep_c, &leaf, &url_c, &hc_c, &comb_c).await
                    });
                }
                let mut combined_result = ProbeOutcome::Skipped;
                loop {
                    tokio::select! {
                        biased;
                        () = s_tok.cancelled() => {
                            combined.cancel();
                            sub.abort_all();
                            while sub.join_next().await.is_some() {}
                            combined_result = ProbeOutcome::Skipped;
                            break;
                        }
                        () = parent_tok.cancelled() => {
                            combined.cancel();
                            sub.abort_all();
                            while sub.join_next().await.is_some() {}
                            combined_result = ProbeOutcome::Skipped;
                            break;
                        }
                        () = p_cancel.cancelled() => {
                            combined.cancel();
                            sub.abort_all();
                            while sub.join_next().await.is_some() {}
                            combined_result = ProbeOutcome::Skipped;
                            break;
                        }
                        res = sub.join_next() => match res {
                            Some(Ok(result)) => combined_result = combined_result.merge(result),
                            Some(Err(_)) => combined_result = combined_result.merge(ProbeOutcome::Failed),
                            None => break,
                        }
                    }
                }
                combined_result
            };
            (g_tag, pos, outcome)
        };
        if let Some(handle) = &owner {
            tasks.spawn_on(probe, handle);
        } else {
            tasks.spawn(probe);
        }
    }
    loop {
        tokio::select! {
            biased;
            () = stop.cancelled() => {
                probe_cancel.cancel();
                while tasks.join_next().await.is_some() {}
                return;
            }
            () = parent_cancel.cancelled() => {
                probe_cancel.cancel();
                while tasks.join_next().await.is_some() {}
                return;
            }
            res = tasks.join_next() => match res {
                Some(Ok((g_tag, pos, outcome))) => {
                    if let Some(result) = outcome.recordable() {
                        prepared.registry.record_probe_result(&g_tag, pos, result);
                    }
                }
                Some(Err(_)) => {}
                None => return,
            }
        }
    }
}

pub(super) fn resolve_probe_leaf_indices(
    registry: &OutboundGroupRegistry,
    start_idx: usize,
) -> Vec<usize> {
    let mut out = Vec::new();
    let mut visited = HashSet::new();
    collect_probe_leaf_indices(registry, start_idx, &mut visited, &mut out);
    out
}

fn collect_probe_leaf_indices(
    registry: &OutboundGroupRegistry,
    cur: usize,
    visited: &mut HashSet<usize>,
    out: &mut Vec<usize>,
) {
    if !visited.insert(cur) {
        return;
    }
    let Some(meta) = registry.outbounds.get(cur) else {
        return;
    };
    if !meta.is_group {
        if meta.caps.tcp && !out.contains(&cur) {
            out.push(cur);
        }
        return;
    }
    let Some(slot) = registry.slots.get(cur).and_then(Option::as_ref) else {
        return;
    };
    let next_targets: Vec<usize> = {
        let st = slot
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match slot.plan.kind() {
            NativeOutboundGroupKind::Selector => slot
                .plan
                .member_indices()
                .get(st.active_pos)
                .copied()
                .into_iter()
                .collect(),
            NativeOutboundGroupKind::UrlTest | NativeOutboundGroupKind::Fallback => {
                if st.using_fallback
                    && let Some(fb_idx) = slot.plan.fallback_outbound_index()
                {
                    vec![fb_idx]
                } else {
                    slot.plan
                        .member_indices()
                        .get(st.active_pos)
                        .copied()
                        .into_iter()
                        .collect()
                }
            }
            NativeOutboundGroupKind::LoadBalance => {
                let mut healthy_tcp: Vec<usize> = (0..slot.plan.members().len())
                    .filter(|&pos| slot.is_member_eligible_l4(pos, RouteNetwork::Tcp, &st.health))
                    .filter_map(|pos| slot.plan.member_indices().get(pos).copied())
                    .collect();
                if healthy_tcp.is_empty() {
                    if let Some(fb_idx) = slot.plan.fallback_outbound_index() {
                        healthy_tcp.push(fb_idx);
                    } else {
                        healthy_tcp.extend(
                            (0..slot.plan.members().len())
                                .filter(|&pos| slot.member_supports_l4(pos, RouteNetwork::Tcp))
                                .filter_map(|pos| slot.plan.member_indices().get(pos).copied()),
                        );
                    }
                }
                healthy_tcp
            }
        }
    };
    for next_idx in next_targets {
        collect_probe_leaf_indices(registry, next_idx, visited, out);
    }
}

async fn execute_leaf_probe(
    prepared: &PreparedHealthCheck,
    leaf: &HealthCheckLeaf,
    url: &ParsedProbeUrl,
    hc: &NativeHealthCheckPlan,
    cancel: &CancellationToken,
) -> ProbeOutcome {
    let timeout = Duration::from_secs(hc.timeout_secs);
    let started = Instant::now();
    let deadline = crate::deadline::deadline_at_or_latest(started, timeout);
    let result = async {
        let stream = Box::pin(connect_leaf_probe_stream(
            prepared, leaf, url, deadline, cancel,
        ))
        .await?;
        Box::pin(run_http_probe(
            stream,
            url,
            hc,
            &prepared.user_agent,
            started,
            deadline,
            cancel,
        ))
        .await
    }
    .await;
    #[cfg(test)]
    if let Err(error) = &result
        && !cancel.is_cancelled()
        && !local_probe_rejection(error)
    {
        eprintln!(
            "outbound health check failed after {:?}, kind={:?}, transport={:?}",
            started.elapsed(),
            error.kind(),
            error.get_ref().and_then(|cause| cause.downcast_ref::<crate::VlessRawFailure>()),
        );
    }
    match result {
        _ if cancel.is_cancelled() => ProbeOutcome::Skipped,
        Ok(delay) => ProbeOutcome::Measured(delay),
        Err(error) if local_probe_rejection(&error) => ProbeOutcome::Skipped,
        Err(_) => ProbeOutcome::Failed,
    }
}

pub(super) fn build_probe_tls_config(prepared: &PreparedHealthCheck) -> io::Result<Arc<ClientConfig>> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let cfg = if let Some(reg) = &prepared.live_reload {
        let builder =
            ClientConfig::builder_with_details(Arc::clone(&provider), reg.time_provider())
                .with_safe_default_protocol_versions()
                .map_err(io::Error::other)?;
        let verifier = reg
            .default_trust_verifier(&provider)
            .map_err(|_| io::Error::other("default trust verifier init failed"))?;
        builder
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth()
    } else {
        let builder = ClientConfig::builder_with_provider(Arc::clone(&provider))
            .with_safe_default_protocol_versions()
            .map_err(io::Error::other)?;
        let roots = build_trust_root_store(&prepared.trust)
            .map_err(|_| io::Error::other("trust roots init failed"))?;
        builder
            .with_root_certificates(roots)
            .with_no_client_auth()
    };
    Ok(Arc::new(cfg))
}

fn direct_probe_addr_blocked(
    prepared: &PreparedHealthCheck,
    netns: Option<&str>,
    egress_filter: Option<&Arc<EgressFilter>>,
    addr: SocketAddr,
    max_egress_delay: &mut Duration,
) -> bool {
    let is_self = prepared.active_tun_subnets.is_self_loop(netns, addr.ip());
    let (egress_dec, egress_delay) = egress_filter.map_or(
        (weneed_routing_core::EgressDecision::Allow, Duration::ZERO),
        |filter| {
            weneed_config_adapter::InboundAccessControl::evaluate_egress_tcp(
                filter,
                addr.ip(),
                addr.port(),
            )
        },
    );
    if is_self || egress_dec != weneed_routing_core::EgressDecision::Allow {
        if egress_dec == weneed_routing_core::EgressDecision::Denied {
            *max_egress_delay = (*max_egress_delay).max(egress_delay);
        }
        return true;
    }
    false
}

async fn connect_direct_probe_stream(
    prepared: &PreparedHealthCheck,
    direct: &DirectProbeLeaf,
    url: &ParsedProbeUrl,
    tls_cfg: Option<(Arc<ClientConfig>, ServerName<'static>)>,
    deadline: Instant,
    cancel: &CancellationToken,
) -> io::Result<ProbeStream> {
    if let Some(err) = direct.prepare_error {
        return Err(io::Error::other(LocalProbeRejection(err)));
    }
    let addrs = resolve_direct_probe_addrs(
        prepared,
        &url.host,
        url.port,
        direct.domain_strategy,
        direct.domain_resolver,
        deadline,
        cancel,
    )
    .await?;
    let (_wake_tx, wake_rx) = watch::channel(false);
    let mut attempted_failure = None;
    let mut skipped = None;
    let mut max_egress_delay = Duration::ZERO;
    let mut blocked = |addr| {
        direct_probe_addr_blocked(
            prepared,
            direct.netns.as_deref(),
            direct.egress_filter.as_ref(),
            addr,
            &mut max_egress_delay,
        )
    };
    for addr in addrs {
        if blocked(addr) {
            skipped = Some(io::Error::new(
                io::ErrorKind::PermissionDenied,
                LocalProbeRejection("direct probe blocked by egressFilter or self-TUN guard"),
            ));
            continue;
        }
        let src = direct.dial_sources.for_address(addr.ip()).or(direct.source);
        let attempt_deadline =
            crate::deadline::constrain_deadline(deadline, Instant::now(), direct.connect_timeout);
        match direct
            .platform
            .connect_tcp_tokio(
                PlatformNetworkPurpose::FreedomTcp,
                addr,
                src,
                attempt_deadline,
                cancel,
                wake_rx.clone(),
            )
            .await
        {
            Ok(tcp) => {
                if tcp.peer_addr().is_ok_and(&mut blocked) {
                    skipped = Some(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        LocalProbeRejection(
                            "direct probe connected peer blocked by egressFilter or self-TUN guard",
                        ),
                    ));
                    continue;
                }
                if let Some((cfg, sni)) = tls_cfg {
                    let conn = ClientConnection::new(cfg, sni).map_err(io::Error::other)?;
                    let mut s = ProbeStream::DirectTls {
                        io: tcp,
                        tls: Box::new(conn),
                    };
                    s.complete_tls_handshake(deadline, cancel).await?;
                    return Ok(s);
                }
                return Ok(ProbeStream::Direct(tcp));
            }
            Err(err) if local_platform_rejection(err) => skipped = Some(io::Error::other(err)),
            Err(err) => attempted_failure = Some(io::Error::other(err)),
        }
    }
    if !max_egress_delay.is_zero() {
        let until = crate::deadline::constrain_deadline(deadline, Instant::now(), max_egress_delay);
        tokio::select! {
            biased;
            () = cancel.cancelled() => {}
            () = tokio::time::sleep_until(until.into()) => {}
        }
    }
    // Local denial of another candidate must not erase an actual failed attempt.
    Err(attempted_failure
        .or(skipped)
        .unwrap_or_else(|| io::Error::other("no resolved addresses")))
}

fn probe_dial_error(error: StreamOpenError) -> io::Error {
    match error {
        StreamOpenError::Transport(failure) => match failure.kind {
            crate::VlessRawFailureKind::Platform(cause) if local_platform_rejection(cause) => {
                io::Error::other(cause)
            }
            crate::VlessRawFailureKind::Cancelled => io::Error::other(PlatformNetworkError::Cancelled),
            _ => io::Error::other(failure),
        },
        StreamOpenError::RelayDisabled | StreamOpenError::UnsupportedPurpose => {
            io::Error::new(io::ErrorKind::Unsupported, LocalProbeRejection("outbound cannot be probed"))
        }
    }
}

async fn connect_raw_probe_stream(
    endpoint: &RawNativeEndpoint,
    url: &ParsedProbeUrl,
    tls_cfg: Option<(Arc<ClientConfig>, ServerName<'static>)>,
    deadline: Instant,
    cancel: &CancellationToken,
) -> io::Result<ProbeStream> {
    let host = if let Ok(ip) = url.host.parse::<IpAddr>() {
        Host::Ip(ip)
    } else {
        let dom = DomainName::new(url.host.clone()).map_err(io::Error::other)?;
        Host::Domain(dom)
    };
    let dest = Destination::new(Network::Tcp, host, url.port);
    let ready = endpoint
        .open_stream(StreamRequest {
            target: &dest,
            deadline,
            cancel,
            purpose: OpenPurpose::Probe,
        })
        .await
        .map_err(probe_dial_error)?;
    let carrier = LeafStream::try_from(ready)?;
    if let Some((cfg, sni)) = tls_cfg {
        let conn = ClientConnection::new(cfg, sni).map_err(io::Error::other)?;
        let mut s = ProbeStream::CarrierTls {
            io: carrier,
            tls: Box::new(conn),
        };
        s.complete_tls_handshake(deadline, cancel).await?;
        Ok(s)
    } else {
        Ok(ProbeStream::Carrier(carrier))
    }
}

pub(super) async fn connect_leaf_probe_stream(
    prepared: &PreparedHealthCheck,
    leaf: &HealthCheckLeaf,
    url: &ParsedProbeUrl,
    deadline: Instant,
    cancel: &CancellationToken,
) -> io::Result<ProbeStream> {
    let tls_cfg = if url.https {
        Some((
            build_probe_tls_config(prepared)?,
            ServerName::try_from(url.host.clone()).map_err(io::Error::other)?,
        ))
    } else {
        None
    };

    match leaf {
        HealthCheckLeaf::Unsupported => Err(probe_dial_error(StreamOpenError::UnsupportedPurpose)),
        HealthCheckLeaf::Direct(direct) => {
            connect_direct_probe_stream(prepared, direct, url, tls_cfg, deadline, cancel).await
        }
        HealthCheckLeaf::Raw(endpoint) => {
            connect_raw_probe_stream(endpoint, url, tls_cfg, deadline, cancel).await
        }
    }
}

pub(super) fn resolve_query_for_strategy(strategy: DomainStrategyPlan) -> ResolveQuery {
    match strategy {
        DomainStrategyPlan::UseIpv4 | DomainStrategyPlan::ForceIpv4 => ResolveQuery::IPV4,
        DomainStrategyPlan::UseIpv6 | DomainStrategyPlan::ForceIpv6 => ResolveQuery::IPV6,
        DomainStrategyPlan::AsIs
        | DomainStrategyPlan::UseIp
        | DomainStrategyPlan::UseIpv4ThenIpv6
        | DomainStrategyPlan::UseIpv6ThenIpv4
        | DomainStrategyPlan::ForceIp
        | DomainStrategyPlan::ForceIpv4ThenIpv6
        | DomainStrategyPlan::ForceIpv6ThenIpv4 => ResolveQuery::BOTH,
    }
}

pub(super) fn shape_addrs_for_strategy(
    ips: impl IntoIterator<Item = IpAddr>,
    port: u16,
    strategy: DomainStrategyPlan,
) -> Vec<SocketAddr> {
    let mut out: Vec<SocketAddr> = ips
        .into_iter()
        .map(|ip| SocketAddr::new(ip.to_canonical(), port))
        .filter(|addr| match strategy {
            DomainStrategyPlan::UseIpv4 | DomainStrategyPlan::ForceIpv4 => addr.is_ipv4(),
            DomainStrategyPlan::UseIpv6 | DomainStrategyPlan::ForceIpv6 => addr.is_ipv6(),
            DomainStrategyPlan::AsIs
            | DomainStrategyPlan::UseIp
            | DomainStrategyPlan::UseIpv4ThenIpv6
            | DomainStrategyPlan::UseIpv6ThenIpv4
            | DomainStrategyPlan::ForceIp
            | DomainStrategyPlan::ForceIpv4ThenIpv6
            | DomainStrategyPlan::ForceIpv6ThenIpv4 => true,
        })
        .collect();
    match strategy {
        DomainStrategyPlan::UseIpv4ThenIpv6 | DomainStrategyPlan::ForceIpv4ThenIpv6 => {
            out.sort_by_key(|a| u8::from(a.is_ipv6()));
        }
        DomainStrategyPlan::UseIpv6ThenIpv4 | DomainStrategyPlan::ForceIpv6ThenIpv4 => {
            out.sort_by_key(|a| u8::from(a.is_ipv4()));
        }
        _ => {}
    }
    out
}

pub(super) async fn resolve_direct_probe_addrs(
    prepared: &PreparedHealthCheck,
    host: &str,
    port: u16,
    domain_strategy: DomainStrategyPlan,
    domain_resolver: Option<DnsResolverId>,
    deadline: Instant,
    cancel: &CancellationToken,
) -> io::Result<Vec<SocketAddr>> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        let addrs = shape_addrs_for_strategy([ip], port, domain_strategy);
        if addrs.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                "literal probe IP disallowed by direct domainStrategy",
            ));
        }
        return Ok(addrs);
    }
    let dom = DomainName::new(host.to_owned()).map_err(io::Error::other)?;
    let query = resolve_query_for_strategy(domain_strategy);
    let _ = (deadline, cancel);
    if let Some(backend) = &prepared.resolution_backend
        && backend.is_configured()
    {
        let backend = backend.clone();
        let dom_c = dom.clone();
        let can = cancel.clone();
        let ips = tokio::task::spawn_blocking(move || {
            backend.lookup_with_query_options(
                &dom_c,
                query,
                domain_resolver,
                DnsQueryOptions::default(),
                deadline,
                &can,
                None,
            )
        })
        .await
        .map_err(io::Error::other)?
        .map_err(|err| io::Error::other(format!("core DNS resolution failed: {err:?}")))?;
        let addrs = shape_addrs_for_strategy(ips, port, domain_strategy);
        if addrs.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                "core DNS returned no allowed addresses",
            ));
        }
        return Ok(addrs);
    }
    if let Some(slot) = &prepared.dns_slot
        && let Some(dns) = slot.get().cloned()
    {
        let dom_c = dom.clone();
        let ips = tokio::task::spawn_blocking(move || match domain_resolver {
            Some(id) => dns.lookup_named(id, &dom_c, query),
            None => dns.lookup(&dom_c, query),
        })
        .await
        .map_err(io::Error::other)?
        .map_err(|err| io::Error::other(format!("core DNS slot resolution failed: {err:?}")))?;
        let addrs = shape_addrs_for_strategy(ips, port, domain_strategy);
        if addrs.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                "core DNS returned no allowed addresses",
            ));
        }
        return Ok(addrs);
    }
    if let Some(resolver) = &prepared.fallback_resolver {
        let r = Arc::clone(resolver);
        let d = dom.clone();
        let ips = tokio::task::spawn_blocking(move || match domain_resolver {
            Some(id) => r.lookup_named(id, &d, query),
            None => r.lookup(&d, query),
        })
        .await
        .map_err(io::Error::other)?
        .map_err(|err| io::Error::other(format!("fallback resolver failed: {err:?}")))?;
        let addrs = shape_addrs_for_strategy(ips, port, domain_strategy);
        if addrs.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                "fallback resolver returned no allowed addresses",
            ));
        }
        return Ok(addrs);
    }
    let raw = tokio::net::lookup_host((host, port)).await?;
    let addrs = shape_addrs_for_strategy(raw.map(|a| a.ip()), port, domain_strategy);
    if addrs.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            "system lookup returned no allowed addresses",
        ));
    }
    Ok(addrs)
}

#[cfg(test)]
#[path = "../unit_tests/probe_origin_form_target_tests.rs"]
mod probe_origin_form_target_tests;
