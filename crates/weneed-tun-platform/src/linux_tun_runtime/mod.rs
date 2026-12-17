#![forbid(unsafe_code)]
// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause


//! Safe Linux system-TUN lifecycle runtime (`IFF_TUN | IFF_NO_PI`, dual-stack IPv4/IPv6,
//! `weneed`/`smoltcp` stacks, policy routing, live `ruleSets` sync, `filter`, `autoRedirect`).

use std::collections::BTreeSet;
use std::fs::File;
use std::io::{self, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::{AsFd, AsRawFd, RawFd};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread::JoinHandle;
use std::time::Duration;

use weneed_config_adapter::{
    CoreConfigPlan, NativeLogLevel, NativeSystemProxyPlan, NativeTunFilterPlan,
    NativeTunFilterRange, NativeTunPlan, TunRouteRuleSetSource,
};
#[cfg(not(target_os = "android"))]
use weneed_network_source::linux::{
    IFF_NO_PI, IFF_TUN, detect_default_ipv4_interface, detect_default_ipv6_interface,
    dup_fd_cloexec, inspect_tun_fd, open_tun_device, query_linux_interfaces, set_fd_nonblocking,
    set_if_mtu,
};
use weneed_reality_server_flight::CancellationToken;
use weneed_tun_tcp::{TunInterfaceAddresses, TunTcpConfig};

use crate::netns_runtime::{
    LinuxNetnsHandle, LinuxNetnsMap, enter_linux_external_excluded_ifname_scope,
    enter_linux_netns_map_scope,
};
use crate::tun_core::{
    ResolvedTunPacProxy, TunDeviceRuntimeOverrides, TunDeviceRuntimeSpec, TunLoopbackPacServer,
    build_tun_http_proxy_pac_script, resolve_tun_http_proxy_and_pac,
};
use crate::tun_dns::TunDnsConfig;
use crate::tun_hooks::{
    PreparedSystemTunCore, StartedSystemTunCore, SystemTunCoreHost, SystemTunPrepareError,
    SystemTunStartError,
};
use crate::tun_udp::TunUdpConfig;
use crate::unix_tun_helpers::{
    ComputedUnixRoutes, FakeIpRanges, FdPacketIo, UnixRouteComputeError, build_tun_tcp_config,
    build_tun_udp_config, check_fake_ip_v4_overlap, check_fake_ip_v6_overlap,
    collect_fake_ip_ranges, compute_unix_tun_routes, route_rule_set_versions, tun_dns_config_for,
    warn_if_tun_unclean,
};
use crate::PlatformNetwork;

const ROUTE_SYNC_POLL_SLICE: Duration = Duration::from_millis(250);

/// Host options controlling Linux system TUN lifecycle.
#[derive(Clone, Debug, Default)]
pub struct LinuxSystemTunOptions {
    _private: (),
}

impl LinuxSystemTunOptions {
    #[must_use]
    pub const fn new() -> Self {
        Self { _private: () }
    }
}

pub struct PreparedLinuxSystemTunOutput<M> {
    pub prepared: PreparedLinuxSystemTun<M>,
    pub local_addrs: Box<[SocketAddr]>,
    pub api_addrs: Box<[SocketAddr]>,
    pub acme_addrs: Box<[SocketAddr]>,
    pub host_meta: M,
    pub event_bus: Arc<crate::EventBus>,
    pub resource_budgets: Arc<crate::connection_budget::CoreResourceBudgets>,
    pub configured_limits: weneed_config_adapter::GeneralLimits,
    pub log_runtime: Arc<crate::LogRuntime>,
    pub live_reload: Arc<crate::live_reload::LiveReloadRegistry>,
    pub system_proxy: Option<NativeSystemProxyPlan>,
    pub state_plan: Option<weneed_config_adapter::NativeStatePlan>,
}

type LazyLinuxTunBuilder<M> = Box<
    dyn FnOnce(
            PlatformNetwork,
            Option<(TunInterfaceAddresses, u16)>,
        ) -> Result<Box<dyn PreparedSystemTunCore<M>>, String>
        + Send,
>;

struct PreparedLinuxTunDevice {
    tun: NativeTunPlan,
    tun_netns: Option<Arc<LinuxNetnsHandle>>,
    tcp_config: TunTcpConfig,
    udp_config: TunUdpConfig,
    dns_config: TunDnsConfig,
}

pub struct PreparedLinuxSystemTun<M> {
    devices: Vec<PreparedLinuxTunDevice>,
    platform: PlatformNetwork,
    netns_map: LinuxNetnsMap,
    extra_excluded_ifname: Arc<OnceLock<Box<str>>>,
    fake_ip_ranges: FakeIpRanges,
    pac_proxy: Option<ResolvedTunPacProxy>,
    builder: LazyLinuxTunBuilder<M>,
}

pub struct StartedLinuxSystemTun<M> {
    pub owner: LinuxSystemTunOwner,
    pub bound_listener_addrs: Box<[SocketAddr]>,
    pub bound_api_addrs: Box<[SocketAddr]>,
    pub host_meta: M,
    pub log_runtime: Arc<crate::LogRuntime>,
}

#[derive(Clone)]
struct RollbackCommand {
    netns: Option<Arc<LinuxNetnsHandle>>,
    program: &'static str,
    args: Vec<String>,
}

struct LiveRouteState {
    netns: Option<Arc<LinuxNetnsHandle>>,
    ifname: String,
    table_str: String,
    routes: ComputedUnixRoutes,
}

#[cfg(not(target_os = "android"))]
struct LinuxGnomeProxyRestore {
    prev_mode: Option<String>,
    prev_autoconfig_url: Option<String>,
}

#[cfg(not(target_os = "android"))]
impl LinuxGnomeProxyRestore {
    fn read_gsetting(key: &str) -> Option<String> {
        let out = Command::new("gsettings")
            .args(["get", "org.gnome.system.proxy", key])
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        Some(String::from_utf8_lossy(&out.stdout).trim().to_owned())
    }

    fn set_gsetting(key: &str, value: &str) -> bool {
        Command::new("gsettings")
            .args(["set", "org.gnome.system.proxy", key, value])
            .output()
            .is_ok_and(|out| out.status.success())
    }

    fn apply_pac_best_effort(pac_url: &str) -> Option<Self> {
        let prev_mode = Self::read_gsetting("mode");
        let prev_autoconfig_url = Self::read_gsetting("autoconfig-url");
        if prev_mode.is_none() && prev_autoconfig_url.is_none() {
            return None;
        }
        if !Self::set_gsetting("autoconfig-url", pac_url) || !Self::set_gsetting("mode", "auto") {
            let restore = Self {
                prev_mode,
                prev_autoconfig_url,
            };
            restore.restore();
            return None;
        }
        Some(Self {
            prev_mode,
            prev_autoconfig_url,
        })
    }

    fn restore(self) {
        if let Some(prev) = self.prev_mode {
            let trimmed = prev.trim().trim_matches('\'');
            let _ = Self::set_gsetting("mode", trimmed);
        }
        if let Some(prev) = self.prev_autoconfig_url {
            let trimmed = prev.trim().trim_matches('\'');
            let _ = Self::set_gsetting("autoconfig-url", trimmed);
        }
    }
}

pub struct LinuxSystemTunOwner {
    runtime: Option<tokio::runtime::Runtime>,
    core: Option<Box<dyn StartedSystemTunCore>>,
    route_sync_stop: Arc<AtomicBool>,
    route_sync_threads: Vec<JoinHandle<()>>,
    live_routes: Vec<Arc<Mutex<LiveRouteState>>>,
    hold_files: Vec<File>,
    netns_map: LinuxNetnsMap,
    pac_server: Option<TunLoopbackPacServer>,
    #[cfg(not(target_os = "android"))]
    pac_restore: Option<LinuxGnomeProxyRestore>,
    rollback_cmds: Vec<RollbackCommand>,
}

fn route_err_static(err: &UnixRouteComputeError) -> &'static str {
    match err {
        UnixRouteComputeError::Static(msg) => msg,
        UnixRouteComputeError::Dynamic(_) => "Linux TUN route ruleSet resolution failed",
        UnixRouteComputeError::PublishedDnsEncroached { .. } => {
            "Linux TUN route excludeRuleSets overlaps published TUN DNS server"
        }
    }
}

/// Validates and prepares Linux system-TUN core runtime components prior to opening `/dev/net/tun`.
///
/// # Errors
///
/// Returns [`SystemTunPrepareError`] if the TUN configuration, netns setup, routes, DNS settings, or host dry-run fails.
#[allow(
    clippy::too_many_lines,
    reason = "validates multi-TUN Linux configuration, netns, routes, and host dry-run in one transaction"
)]
pub fn prepare_linux_tun_core_parts<M, E>(
    config: CoreConfigPlan,
    platform: PlatformNetwork,
    _options: &LinuxSystemTunOptions,
    host: Arc<dyn SystemTunCoreHost<M, E>>,
) -> Result<PreparedLinuxSystemTunOutput<M>, SystemTunPrepareError<E>>
where
    M: Send + Sync + 'static,
    E: std::fmt::Display + 'static,
{
    let tuns = config.tuns();
    if tuns.is_empty() || tuns.len() > 16 {
        return Err(SystemTunPrepareError::Platform(
            "Linux TUN requires between 1 and 16 TUN inbounds",
        ));
    }

    let netns_map = LinuxNetnsMap::from_config(&config).map_err(|_| {
        SystemTunPrepareError::NetworkNamespace("Linux network namespace preparation failed")
    })?;
    let fake_ip_ranges = collect_fake_ip_ranges(&config);
    let has_dns = config.dns().is_some();

    let mut seen_fds = BTreeSet::new();
    let mut seen_ifnames = BTreeSet::new();
    let mut seen_auto_tables = BTreeSet::new();
    let mut seen_auto_rules = BTreeSet::new();
    let mut devices = Vec::with_capacity(tuns.len());

    for (dev_idx, tun) in tuns.iter().enumerate() {
        validate_linux_tun_capabilities(tun).map_err(SystemTunPrepareError::Platform)?;
        if let Some(fd) = tun.file_descriptor()
            && !seen_fds.insert(fd)
        {
            return Err(SystemTunPrepareError::Platform(
                "Linux TUN fileDescriptor cannot be reused across multiple TUN inbounds",
            ));
        }
        let ns_key = tun.netns().map(str::to_owned);
        if let Some(ifname) = tun.interface_name()
            && !seen_ifnames.insert((ns_key.clone(), ifname.to_owned()))
        {
            return Err(SystemTunPrepareError::Platform(
                "Linux TUN interfaceName must be unique within the same network namespace",
            ));
        }
        if tun.route().auto_route() {
            let table_idx = effective_linux_table_index_at(tun, dev_idx);
            if !seen_auto_tables.insert((ns_key.clone(), table_idx)) {
                return Err(SystemTunPrepareError::Platform(
                    "Linux TUN route.tableIndex must be unique across autoRoute TUN inbounds in the same netns",
                ));
            }
            if !tun.auto_redirect().enabled {
                let rule_idx = effective_linux_rule_index_at(tun, dev_idx);
                if !seen_auto_rules.insert((ns_key, rule_idx)) {
                    return Err(SystemTunPrepareError::Platform(
                        "Linux TUN route.ruleIndex must be unique across autoRoute TUN inbounds in the same netns",
                    ));
                }
            }
        }
        for &(ip4, plen4) in tun.ipv4_addresses() {
            check_fake_ip_v4_overlap(ip4, plen4, &fake_ip_ranges.v4)
                .map_err(SystemTunPrepareError::Platform)?;
        }
        for &(ip6, plen6) in tun.ipv6_addresses() {
            check_fake_ip_v6_overlap(ip6, plen6, &fake_ip_ranges.v6)
                .map_err(SystemTunPrepareError::Platform)?;
        }
        let _ = compute_unix_tun_routes(
            tun,
            tun.ipv4_addresses().first().copied(),
            tun.ipv6_addresses().first().copied(),
            true,
        )
        .map_err(|err| SystemTunPrepareError::Platform(route_err_static(&err)))?;

        let tcp_config = build_tun_tcp_config(tun).map_err(SystemTunPrepareError::Platform)?;
        let mut udp_config = build_tun_udp_config(tun).map_err(SystemTunPrepareError::Platform)?;
        if tun.udp_nat_max_sessions_unlimited() {
            udp_config.max_sessions = 0;
        } else if let Some(max) = tun.udp_nat().and_then(|nat| nat.max_sessions) {
            udp_config.max_sessions = max;
        }
        if tun.udp_enabled() && udp_config.validate().is_err() {
            return Err(SystemTunPrepareError::Platform(
                "TUN UDP idleTimeout or udpNat.maxSessions is outside supported limits",
            ));
        }
        let dns_config = tun_dns_config_for(tun);
        if has_dns && dns_config.validate().is_err() {
            return Err(SystemTunPrepareError::Platform(
                "TUN DNS interception address or limit is invalid",
            ));
        }
        let tun_netns = match tun.netns() {
            Some(spec) => Some(netns_map.resolve(spec).map_err(|_| {
                SystemTunPrepareError::NetworkNamespace("TUN Linux netns unavailable")
            })?),
            None => None,
        };
        devices.push(PreparedLinuxTunDevice {
            tun: tun.clone(),
            tun_netns,
            tcp_config,
            udp_config,
            dns_config,
        });
    }

    let primary_dns_config = devices[0].dns_config.clone();
    let extra_excluded_ifname = Arc::new(OnceLock::new());

    let config = Arc::new(config);
    let dry_run = {
        let _netns_scope = enter_linux_netns_map_scope(&netns_map);
        let _excluded_scope = enter_linux_external_excluded_ifname_scope(&extra_excluded_ifname);
        host.prepare_dry_run(&config, platform.clone())
    }
    .map_err(SystemTunPrepareError::Host)?;
    let dry_run = if has_dns {
        dry_run
            .with_dns_config(primary_dns_config.clone())
            .map_err(|_| SystemTunPrepareError::Platform("TUN DNS frontend setup failed"))?
    } else {
        dry_run
    };
    let meta = dry_run.planned_meta();
    let local_addrs = meta.local_addrs;
    let api_addrs = meta.api_addrs;
    let acme_addrs = meta.acme_addrs;
    let host_meta = meta.host_meta;
    let event_bus = meta.event_bus;
    let resource_budgets = meta.resource_budgets;
    let configured_limits = config.limits();
    let log_runtime = meta.log_runtime;
    let live_reload = meta.live_reload;
    let (system_proxy, pac_proxy) = resolve_tun_http_proxy_and_pac(&config);
    let state_plan = config.state().cloned();
    let builder_meta = dry_run.planned_meta().host_meta;
    drop(dry_run);

    let builder_netns = netns_map.clone();
    let builder_excluded = Arc::clone(&extra_excluded_ifname);
    let builder_bus = Arc::clone(&event_bus);
    let builder_budgets = Arc::clone(&resource_budgets);
    let builder: LazyLinuxTunBuilder<M> = Box::new(move |runtime_platform, runtime_geometry| {
        let _netns_scope = enter_linux_netns_map_scope(&builder_netns);
        let _excluded_scope = enter_linux_external_excluded_ifname_scope(&builder_excluded);
        let mut prepared = host
            .prepare_live(
                &config,
                runtime_platform,
                None,
                &builder_bus,
                &builder_budgets,
                &builder_meta,
            )
            .map_err(|e| format!("{e}"))?;
        if let Some((addrs, mtu)) = runtime_geometry {
            prepared = prepared.with_runtime_tun_geometry(addrs, mtu);
        }
        if has_dns {
            prepared = prepared
                .with_dns_config(primary_dns_config)
                .map_err(|_| format!("{}", host.dns_setup_error("TUN DNS frontend setup failed")))?;
        }
        Ok(prepared)
    });

    Ok(PreparedLinuxSystemTunOutput {
        prepared: PreparedLinuxSystemTun {
            devices,
            platform,
            netns_map,
            extra_excluded_ifname,
            fake_ip_ranges,
            pac_proxy,
            builder,
        },
        local_addrs,
        api_addrs,
        acme_addrs,
        host_meta,
        event_bus,
        resource_budgets,
        configured_limits,
        log_runtime,
        live_reload,
        system_proxy,
        state_plan,
    })
}

fn validate_linux_tun_capabilities(tun: &NativeTunPlan) -> Result<(), &'static str> {
    if tun.ipv4_addresses().len() + tun.ipv6_addresses().len() > 8 {
        return Err("Linux TUN accepts at most 8 address prefixes per TUN inbound");
    }
    if tun.ipv4_addresses().is_empty()
        && tun.ipv6_addresses().is_empty()
        && !tun.external_device()
        && tun.file_descriptor().is_none()
    {
        return Err("Linux TUN requires at least one IPv4 or IPv6 address");
    }
    if !tun.ipv6_addresses().is_empty() && tun.mtu() < 1280 {
        return Err("Linux TUN with IPv6 requires mtu >= 1280");
    }
    let filter = tun.filter();
    if !filter.include_packages.is_empty()
        || !filter.exclude_packages.is_empty()
        || !filter.include_android_users.is_empty()
    {
        return Err("Android package/user filters are unsupported on Linux TUN");
    }
    if (!filter.include_mac_addresses.is_empty()
        || !filter.exclude_mac_addresses.is_empty()
        || filter.exclude_mptcp)
        && !tun.auto_redirect().enabled
    {
        return Err("Linux TUN MAC filters and excludeMptcp require autoRedirect.enabled true");
    }
    if tun.auto_redirect().enabled && !tun.route().auto_route() {
        return Err("Linux TUN autoRedirect requires route.autoRoute true");
    }
    let creates_device = !tun.external_device() && tun.file_descriptor().is_none();
    if tun
        .interface_name()
        .is_some_and(|name| !valid_linux_tun_name(name, creates_device))
    {
        return Err("invalid Linux TUN interfaceName");
    }
    Ok(())
}

fn valid_linux_tun_name(name: &str, creates_device: bool) -> bool {
    // Linux dev_valid_name() uses byte-level whitespace rules.
    const INVALID: &[u8] = b"\0/: \t\n\x0b\x0c\r\xa0";

    !name.is_empty()
        && name.len() <= 15
        && !matches!(name, "." | "..")
        && !name.as_bytes().iter().any(|b| INVALID.contains(b))
        && (!creates_device
            || name.split_once('%').is_none_or(|(_, suffix)| {
                suffix.starts_with('d') && !suffix.contains('%')
            }))
}

mod lifecycle;
mod netlink_cli;
use netlink_cli::{effective_linux_rule_index_at, effective_linux_table_index_at};

#[cfg(test)]
mod tests {
    use super::netlink_cli::{build_auto_redirect_nft_script, has_default_capture_for_family};
    use super::*;
    use weneed_config_adapter::{
        NativeTunAutoRedirectPlan, TunHostPlatform, parse_native_config_json_for_platform,
    };

    #[test]
    fn linux_tun_interface_name_follows_kernel_byte_rules() {
        for name in [
            "",
            ".",
            "..",
            "a\0b",
            "office tunnel",
            "tun/0",
            "tun:0",
            "tun\t0",
            "tun\n0",
            "tun\x0b0",
            "tun\x0c0",
            "tun\r0",
            "tun你",
            "1234567890123456",
        ] {
            assert!(!valid_linux_tun_name(name, true), "{name:?}");
        }
        for name in [
            "office-tunnel",
            "office_tunnel",
            "tuné",
            "tun%d",
            "tun%dtail",
            "123456789012345",
        ] {
            assert!(valid_linux_tun_name(name, true), "{name:?}");
        }
    }

    #[test]
    fn linux_tun_name_templates_are_checked_only_when_creating_devices() {
        for name in ["tun%", "tun%s", "tun%02d", "tun%%", "tun%d%d"] {
            assert!(!valid_linux_tun_name(name, true), "{name:?}");
            assert!(valid_linux_tun_name(name, false), "{name:?}");
        }
    }

    #[test]
    fn linux_tun_dualstack_stacks_filter_auto_redirect_and_rule_sets_matrix() {
        for cfg in [
            serde_json::json!({
                "general": {"schema": {"major": 1, "minor": 0}},
                "inbound": [{
                    "tag": "t-dual",
                    "protocol": "tun",
                    "settings": {
                        "interfaceName": "wntest0",
                        "address": ["172.19.0.1/30", "fd00:19::1/126"],
                        "mtu": 1400,
                        "stack": "weneed",
                        "route": {
                            "autoRoute": true,
                            "excludeAddresses": ["10.0.0.0/8", "2001:db8:dead::/48"],
                            "loopbackAddresses": ["10.7.0.1", "fd00:7::1"]
                        }
                    }
                }],
                "outbound": [{"tag": "d", "protocol": "direct"}],
                "route": {"final": "d"}
            }),
            serde_json::json!({
                "general": {"schema": {"major": 1, "minor": 0}},
                "inbound": [{
                    "tag": "t-smol",
                    "protocol": "tun",
                    "settings": {
                        "address": ["172.19.0.1/30", "fd00:19::1/126"],
                        "stack": "smoltcp"
                    }
                }],
                "outbound": [{"tag": "d", "protocol": "direct"}],
                "route": {"final": "d"}
            }),
            serde_json::json!({
                "general": {"schema": {"major": 1, "minor": 0}},
                "inbound": [{
                    "tag": "t-ar",
                    "protocol": "tun",
                    "settings": {
                        "address": ["172.19.0.1/30", "fd00:19::1/126"],
                        "route": {"autoRoute": true},
                        "filter": {
                            "excludeUids": ["1000-1005"],
                            "excludeDstPorts": [5353],
                            "excludeMptcp": true
                        },
                        "autoRedirect": {"enabled": true}
                    }
                }],
                "outbound": [{"tag": "d", "protocol": "direct"}],
                "route": {"final": "d"}
            }),
            serde_json::json!({
                "general": {"schema": {"major": 1, "minor": 0}},
                "inbound": [{"tag": "t-ext", "protocol": "tun", "settings": {"interfaceName": "wnext0", "externalDevice": true}}],
                "outbound": [{"tag": "d", "protocol": "direct"}],
                "route": {"final": "d"}
            }),
            serde_json::json!({
                "general": {"schema": {"major": 1, "minor": 0}},
                "inbound": [{"tag": "t-fd", "protocol": "tun", "settings": {"fileDescriptor": 3}}],
                "outbound": [{"tag": "d", "protocol": "direct"}],
                "route": {"final": "d"}
            }),
        ] {
            let plan = parse_native_config_json_for_platform(
                &cfg.to_string(),
                None,
                TunHostPlatform::Linux,
            )
            .expect("valid Linux TUN config");
            let prep = prepare_linux_tun_core_parts(
                plan,
                PlatformNetwork::default(),
                &LinuxSystemTunOptions::new(),
                Arc::new(crate::tun_hooks::mock_host::MockSystemTunHost),
            );
            assert!(prep.is_ok(), "unexpected error for {cfg}: {:?}", prep.err());
        }

        let fk4_overlap = serde_json::json!({
            "general":{"schema":{"major":1,"minor":0}},
            "dns":{"resolvers":[{"tag":"fk","type":"fakeIp","settings":{"ipv4Range":"198.18.0.0/16"}},{"tag":"h","type":"hosts","settings":{"entries":{"a.test":["127.0.0.1"]}}}],"rules":[{"when":{"domainSuffix":["fake"]},"action":{"type":"route","resolver":"fk"}}],"final":"h"},
            "inbound":[{"tag":"t","protocol":"tun","settings":{"address":["198.18.0.1/30"]}}],
            "outbound":[{"tag":"d","protocol":"direct"}],
            "route":{"final":"d"}
        });
        assert!(parse_native_config_json_for_platform(&fk4_overlap.to_string(), None, TunHostPlatform::Linux).is_err());

        let fk6_overlap = serde_json::json!({
            "general":{"schema":{"major":1,"minor":0}},
            "dns":{"resolvers":[{"tag":"fk","type":"fakeIp","settings":{"ipv6Range":"fc00:18::/64"}},{"tag":"h","type":"hosts","settings":{"entries":{"a.test":["127.0.0.1"]}}}],"rules":[{"when":{"domainSuffix":["fake"]},"action":{"type":"route","resolver":"fk"}}],"final":"h"},
            "inbound":[{"tag":"t","protocol":"tun","settings":{"address":["fc00:18::1/64"]}}],
            "outbound":[{"tag":"d","protocol":"direct"}],
            "route":{"final":"d"}
        });
        assert!(parse_native_config_json_for_platform(&fk6_overlap.to_string(), None, TunHostPlatform::Linux).is_err());

        assert!(check_fake_ip_v4_overlap(Ipv4Addr::new(198, 18, 0, 1), 30, &[(Ipv4Addr::new(198, 18, 0, 0), 16)]).is_err());
        assert!(check_fake_ip_v6_overlap("fc00:18::1".parse().unwrap(), 64, &[("fc00:18::".parse().unwrap(), 64)]).is_err());

        let ar_script = build_auto_redirect_nft_script(
            "weneed_tun_demo",
            "wntun0",
            &NativeTunFilterPlan {
                exclude_uids: Box::new([NativeTunFilterRange { start: 1000, end: 1005 }]),
                exclude_dst_ports: Box::new([NativeTunFilterRange { start: 5353, end: 5353 }]),
                exclude_mptcp: true,
                ..NativeTunFilterPlan::default()
            },
            &NativeTunAutoRedirectPlan {
                enabled: true,
                ..NativeTunAutoRedirectPlan::default()
            },
        );
        assert!(ar_script.contains("table inet weneed_tun_demo"));
        assert!(ar_script.contains("meta skuid 1000-1005 return"));
        assert!(ar_script.contains("tcp dport 5353 return"));
        assert!(ar_script.contains("udp dport 5353 return"));
        assert!(ar_script.contains("meta mark 8228 return"));
        assert!(!ar_script.contains("meta mark set 8228"));
        assert!(ar_script.contains("meta mark set 8229"));
        assert!(ar_script.contains("meta mark set 8227"));
    }

    #[test]
    fn linux_multi_tun_multi_cidr_strict_route_unlimited_udp_and_match_domains_prepare_cleanly() {
        let cfg = serde_json::json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "dns": {
                "resolvers": [{"tag": "local", "type": "hosts", "settings": {"entries": {"a.test": ["127.0.0.1"]}}}],
                "final": "local"
            },
            "inbound": [
                {
                    "tag": "t-multi-1",
                    "protocol": "tun",
                    "settings": {
                        "interfaceName": "wntest1",
                        "address": [
                            "172.19.0.1/30",
                            "172.19.0.5/30",
                            "fd00:19::1/126",
                            "fd00:19::5/126"
                        ],
                        "mtu": 1400,
                        "stack": "weneed",
                        "dns": {"mode": "systemAndHijack"},
                        "udpTimeoutSecs": 0,
                        "udpNat": {
                            "mapping": "endpointIndependent",
                            "filtering": "endpointIndependent",
                            "maxSessions": 0
                        },
                        "route": {
                            "autoRoute": true,
                            "autoDetectInterface": false,
                            "strictRoute": true
                        },
                        "platform": {
                            "httpProxy": {
                                "enabled": true,
                                "address": "127.0.0.1",
                                "port": 8888,
                                "matchDomains": ["corp.example", ".internal.test"],
                                "bypassDomains": ["localhost", "direct.corp.example"]
                            }
                        }
                    }
                },
                {
                    "tag": "t-multi-2",
                    "protocol": "tun",
                    "settings": {
                        "interfaceName": "wntest2",
                        "address": ["172.19.1.1/30"],
                        "mtu": 1400,
                        "stack": "smoltcp",
                        "dns": {"mode": "disabled"},
                        "route": {
                            "autoRoute": true,
                            "autoDetectInterface": false,
                            "strictRoute": true
                        }
                    }
                }
            ],
            "outbound": [{"tag": "d", "protocol": "direct"}],
            "route": {"final": "d"}
        });
        let plan = parse_native_config_json_for_platform(
            &cfg.to_string(),
            None,
            TunHostPlatform::Linux,
        )
        .expect("valid Linux multi-TUN config");
        let prep = prepare_linux_tun_core_parts(
            plan,
            PlatformNetwork::default(),
            &LinuxSystemTunOptions::new(),
            Arc::new(crate::tun_hooks::mock_host::MockSystemTunHost),
        )
        .expect("prepare_linux_tun_core_parts should succeed");
        assert!(prep.system_proxy.is_none(), "matchDomains must suppress global system proxy");
        assert!(prep.prepared.pac_proxy.is_some());
        assert_eq!(prep.prepared.devices.len(), 2);
        assert_eq!(prep.prepared.devices[0].udp_config.idle_timeout, Duration::ZERO);
        assert_eq!(prep.prepared.devices[0].udp_config.max_sessions, 0);
        assert_eq!(effective_linux_table_index_at(&prep.prepared.devices[0].tun, 0), 2022);
        assert_eq!(effective_linux_table_index_at(&prep.prepared.devices[1].tun, 1), 2023);
        assert_eq!(effective_linux_rule_index_at(&prep.prepared.devices[0].tun, 0), 9000);
        assert_eq!(effective_linux_rule_index_at(&prep.prepared.devices[1].tun, 1), 9010);
        assert!(has_default_capture_for_family(&prep.prepared.devices[0].tun, false));
        assert!(has_default_capture_for_family(&prep.prepared.devices[1].tun, true));
    }
}
