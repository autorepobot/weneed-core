// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Windows self-built Wintun lifecycle owner driven by Native JSON `tun` plans.
//!
//! Preparation (`--check` / `prepare()`) is strictly read-only and metadata-only:
//! it never loads `wintun.dll`, never creates a Wintun adapter, and never mutates
//! addresses, routes, DNS, firewall, or registry state.

use std::collections::HashSet;
use std::fmt::Write as _;
use std::fs;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use weneed_config_adapter::{
    CoreConfigPlan, NativeLogLevel, NativeSystemProxyPlan, NativeTunDnsMode, NativeTunPlan,
    NativeWfpBlockLeakRule, TunRouteRuleSetSource, WfpBlockLeakProtocol,
};
use weneed_reality_server_flight::CancellationToken;
use weneed_tun_tcp::TunTcpConfig;
use weneed_windows_tun::{
    AdapterGuid, AdapterHold, AdapterIdentity, CreateOptions, CreationReceipt, Session,
    adapter_snapshot, verify_adapter_closed,
    wfp::{
        WfpIpPrefix, WfpIpv4Prefix, WfpIpv6Prefix, WfpLeakRule, WfpLeakRuleKind,
        WfpReflectPermit, WfpSession, WfpTunSpec, expand_specs,
    },
};

use crate::tun_core::TunDeviceRuntimeSpec;
use crate::tun_dns::TunDnsConfig;
use crate::tun_hooks::{
    PreparedSystemTunCore, StartedSystemTunCore, SystemTunCoreHost, SystemTunPrepareError,
    SystemTunStartError,
};
use crate::tun_udp::TunUdpConfig;
use crate::tun_windows::{WindowsInterfacePolicy, WindowsPacketIo};
use crate::{NetworkChangeSource, PlatformNetwork, WindowsNetworkSource};

const EMBEDDED_HELPER_PS1: &str = include_str!("../../../weneed-runtime/examples/windows-tun-network.ps1");
const WINTUN_RING_CAPACITY: u32 = 0x0040_0000;
const MAX_WINDOWS_TUN_DEVICES: usize = 16;
const POWERSHELL_EXE: &str = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe";
const HELPER_TIMEOUT: Duration = Duration::from_secs(40);
const ROUTE_SYNC_POLL_SLICE: Duration = Duration::from_millis(50);

/// Explicit host options enabling Windows self-built Wintun lifecycle management.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct WindowsSystemTunOptions {
    wintun_dll_path: Option<PathBuf>,
    helper_script_path: Option<PathBuf>,
    state_root: Option<PathBuf>,
    config_dir: Option<PathBuf>,
}

impl WindowsSystemTunOptions {
    /// Construct default options using standard `wintun.dll` discovery.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            wintun_dll_path: None,
            helper_script_path: None,
            state_root: None,
            config_dir: None,
        }
    }

    /// Override the explicit path to signed `wintun.dll`.
    #[must_use]
    pub fn with_wintun_dll_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.wintun_dll_path = Some(path.into());
        self
    }

    /// Override the path to the transacted `windows-tun-network.ps1` helper.
    #[must_use]
    pub fn with_helper_script_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.helper_script_path = Some(path.into());
        self
    }

    /// Override the base directory used to hold per-run transaction journals.
    #[must_use]
    pub fn with_state_root(mut self, path: impl Into<PathBuf>) -> Self {
        self.state_root = Some(path.into());
        self
    }

    /// Supply the configuration file directory as a secondary DLL search location.
    #[must_use]
    pub fn with_config_dir(mut self, path: impl Into<PathBuf>) -> Self {
        self.config_dir = Some(path.into());
        self
    }
}

pub struct PreparedWindowsSystemTunOutput<M> {
    pub prepared: PreparedWindowsSystemTun<M>,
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

type LazyTunBuilder<M> = Box<
    dyn FnOnce(
            PlatformNetwork,
            Option<Arc<dyn NetworkChangeSource>>,
        ) -> Result<Box<dyn PreparedSystemTunCore<M>>, String>
        + Send,
>;

struct PreparedWindowsTunDevice {
    tun: NativeTunPlan,
    dns_servers: Vec<String>,
    udp_config: TunUdpConfig,
    tcp_config: TunTcpConfig,
    dns_config: TunDnsConfig,
    wfp_rules: Vec<WfpLeakRule>,
}

pub struct PreparedWindowsSystemTun<M> {
    devices: Vec<PreparedWindowsTunDevice>,
    platform: PlatformNetwork,
    wintun_dll_path: PathBuf,
    helper_script_path: Option<PathBuf>,
    state_root: Option<PathBuf>,
    pac_proxy: Option<(NativeSystemProxyPlan, Vec<String>, Vec<String>)>,
    builder: LazyTunBuilder<M>,
}

pub struct StartedWindowsSystemTun<M> {
    pub owner: WindowsSystemTunOwner,
    pub bound_listener_addrs: Box<[SocketAddr]>,
    pub bound_api_addrs: Box<[SocketAddr]>,
    pub host_meta: M,
    pub log_runtime: Arc<crate::LogRuntime>,
}

struct OwnedAdapter {
    hold: AdapterHold,
    created: CreationReceipt,
}

struct AppliedTxnOp {
    seq: u64,
    created: CreationReceipt,
    action: &'static str,
    parameters_json: String,
    before_path: PathBuf,
    receipt_path: PathBuf,
}

struct TxnJournal {
    helper_script: PathBuf,
    txn_dir: PathBuf,
    lock_path: PathBuf,
    next_seq: u64,
    base_ops: Vec<AppliedTxnOp>,
    per_tun_route_ops: Vec<Option<AppliedTxnOp>>,
    per_tun_routes: Vec<Vec<String>>,
}

struct WindowsPacProxyRestore {
    reg_key: String,
    prev_auto_config_url: Option<String>,
    prev_proxy_enable: Option<String>,
}

impl WindowsPacProxyRestore {
    fn reg_cmd() -> Command {
        #[cfg_attr(
            not(windows),
            allow(unused_mut, reason = "Windows sets CREATE_NO_WINDOW via CommandExt::creation_flags")
        )]
        let mut cmd = Command::new("reg");
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(0x0800_0000);
        }
        cmd
    }

    fn query_value(reg_key: &str, name: &str) -> io::Result<Option<String>> {
        let output = Self::reg_cmd()
            .args(["query", reg_key, "/v", name])
            .output()?;
        if !output.status.success() {
            return Ok(None);
        }
        let stdout = String::from_utf8_lossy(&output.stdout);
        for line in stdout.lines() {
            let trimmed = line.trim();
            let Some(rest) = trimmed.strip_prefix(name) else {
                continue;
            };
            let rest = rest.trim_start();
            let mut parts = rest.splitn(2, char::is_whitespace);
            let _typ = parts.next();
            if let Some(val) = parts.next() {
                return Ok(Some(val.trim().to_owned()));
            }
        }
        Ok(None)
    }

    fn apply_pac(url: &str) -> io::Result<Self> {
        let reg_key = crate::system_proxy::WindowsRegistryProxyBackend::for_process_default()
            .reg_key()
            .to_owned();
        let prev_auto_config_url = Self::query_value(&reg_key, "AutoConfigURL")?;
        let prev_proxy_enable = Self::query_value(&reg_key, "ProxyEnable")?;
        let set_pac = Self::reg_cmd()
            .args(["add", &reg_key, "/v", "AutoConfigURL", "/t", "REG_SZ", "/d", url, "/f"])
            .output()?;
        if !set_pac.status.success() {
            return Err(io::Error::other(format!(
                "failed to set Windows PAC AutoConfigURL: {}",
                String::from_utf8_lossy(&set_pac.stderr).trim()
            )));
        }
        let set_enable = Self::reg_cmd()
            .args(["add", &reg_key, "/v", "ProxyEnable", "/t", "REG_DWORD", "/d", "0", "/f"])
            .output()?;
        if !set_enable.status.success() {
            let restore = Self {
                reg_key,
                prev_auto_config_url,
                prev_proxy_enable,
            };
            let _ = restore.restore();
            return Err(io::Error::other(format!(
                "failed to configure Windows ProxyEnable for PAC: {}",
                String::from_utf8_lossy(&set_enable.stderr).trim()
            )));
        }
        Ok(Self {
            reg_key,
            prev_auto_config_url,
            prev_proxy_enable,
        })
    }

    fn value_absent(listing: &[u8], name: &str) -> bool {
        let text = String::from_utf8_lossy(listing);
        text.lines()
            .any(|line| line.starts_with("HKEY_CURRENT_USER"))
            && !text.lines().any(|line| {
                line.split_whitespace()
                    .next()
                    .is_some_and(|field| field.eq_ignore_ascii_case(name))
            })
    }

    fn restore_value(reg_key: &str, name: &str, typ: &str, prev: Option<&str>) -> io::Result<()> {
        if let Some(val) = prev {
            let parsed = if typ == "REG_DWORD" {
                if let Some(hex) = val.strip_prefix("0x").or_else(|| val.strip_prefix("0X")) {
                    u32::from_str_radix(hex, 16)
                        .unwrap_or(0)
                        .to_string()
                } else {
                    val.to_owned()
                }
            } else {
                val.to_owned()
            };
            let out = Self::reg_cmd()
                .args(["add", reg_key, "/v", name, "/t", typ, "/d", &parsed, "/f"])
                .output()?;
            if !out.status.success() {
                return Err(io::Error::other(
                    String::from_utf8_lossy(&out.stderr).trim().to_owned(),
                ));
            }
        } else {
            let out = Self::reg_cmd()
                .args(["delete", reg_key, "/v", name, "/f"])
                .output()?;
            if !out.status.success() {
                let stderr = String::from_utf8_lossy(&out.stderr);
                // Check the named value in a successful registry listing.
                // A failed query cannot prove absence, regardless of locale.
                let listing = Self::reg_cmd().args(["query", reg_key]).output()?;
                if !listing.status.success() || !Self::value_absent(&listing.stdout, name) {
                    return Err(io::Error::other(stderr.trim().to_owned()));
                }
            }
        }
        Ok(())
    }

    fn restore(self) -> io::Result<()> {
        let r1 = Self::restore_value(
            &self.reg_key,
            "AutoConfigURL",
            "REG_SZ",
            self.prev_auto_config_url.as_deref(),
        );
        let r2 = Self::restore_value(
            &self.reg_key,
            "ProxyEnable",
            "REG_DWORD",
            self.prev_proxy_enable.as_deref(),
        );
        r1.and(r2)
    }
}

pub struct WindowsSystemTunOwner {
    route_sync_stop: Arc<AtomicBool>,
    route_sync_thread: Option<JoinHandle<()>>,
    wfp_session: Option<WfpSession>,
    runtime: Option<tokio::runtime::Runtime>,
    core: Option<Box<dyn StartedSystemTunCore>>,
    adapters: Vec<OwnedAdapter>,
    before_adapters: Vec<AdapterIdentity>,
    journal: Arc<Mutex<TxnJournal>>,
    pac_server: Option<crate::tun_core::TunLoopbackPacServer>,
    pac_restore: Option<WindowsPacProxyRestore>,
    remove_txn_dir: PathBuf,
}

/// Converts parsed `wfpBlockLeak` rules into Windows IPv4/IPv6 WFP filter specifications.
///
/// # Errors
///
/// Currently infallible; returns `Ok` with canonicalized WFP leak rules.
pub fn convert_windows_wfp_rules(
    rules: &[NativeWfpBlockLeakRule],
) -> Result<Vec<WfpLeakRule>, &'static str> {
    let mut out = Vec::with_capacity(rules.len());
    for rule in rules {
        let prefix = rule.cidr.map(|prefix| match prefix.network() {
            IpAddr::V4(v4) => WfpIpPrefix::V4(
                WfpIpv4Prefix {
                    addr: v4,
                    prefix_len: prefix.prefix_len(),
                }
                .canonical(),
            ),
            IpAddr::V6(v6) => WfpIpPrefix::V6(
                WfpIpv6Prefix {
                    addr: v6,
                    prefix_len: prefix.prefix_len(),
                }
                .canonical(),
            ),
        });
        let kind = match rule.protocol {
            WfpBlockLeakProtocol::Dns => WfpLeakRuleKind::Dns,
            WfpBlockLeakProtocol::WinDnsClient => WfpLeakRuleKind::WinDnsClient,
            WfpBlockLeakProtocol::MisconfigTun => WfpLeakRuleKind::MisconfigTun,
            WfpBlockLeakProtocol::All => WfpLeakRuleKind::All,
            WfpBlockLeakProtocol::AllExceptLan => WfpLeakRuleKind::AllExceptLan,
            WfpBlockLeakProtocol::Icmp => WfpLeakRuleKind::Icmp,
            WfpBlockLeakProtocol::Tcp => WfpLeakRuleKind::Tcp {
                ports: rule.port_range,
            },
            WfpBlockLeakProtocol::Udp => WfpLeakRuleKind::Udp {
                ports: rule.port_range,
            },
            WfpBlockLeakProtocol::TcpAndUdp => WfpLeakRuleKind::TcpAndUdp {
                ports: rule.port_range,
            },
        };
        out.push(WfpLeakRule { kind, prefix });
    }
    Ok(out)
}

/// Validates and prepares Windows self-built Wintun runtime components without OS side effects.
///
/// # Errors
///
/// Returns [`SystemTunPrepareError`] if TUN validation, asset discovery, adapter enumeration, or
/// host dry-run preparation fails.
#[allow(
    clippy::too_many_lines,
    reason = "validation, dry-run preparation, and multi-TUN boundary checks belong together"
)]
pub fn prepare_windows_tun_core_parts<M, E>(
    config: CoreConfigPlan,
    platform: PlatformNetwork,
    options: &WindowsSystemTunOptions,
    host: Arc<dyn SystemTunCoreHost<M, E>>,
) -> Result<PreparedWindowsSystemTunOutput<M>, SystemTunPrepareError<E>>
where
    M: Send + Sync + 'static,
    E: std::fmt::Display + 'static,
{
    let tuns = config.tuns();
    if tuns.is_empty() || tuns.len() > MAX_WINDOWS_TUN_DEVICES {
        return Err(SystemTunPrepareError::Platform(
            "Windows system TUN requires between 1 and 16 TUN inbounds",
        ));
    }

    let has_dns = config.dns().is_some();
    let mut seen_names: HashSet<String> = HashSet::new();
    let mut seen_subnets_v4: Vec<(u32, u8)> = Vec::with_capacity(tuns.len());
    let mut seen_subnets_v6: Vec<(u128, u8)> = Vec::with_capacity(tuns.len());
    let mut prepared_devices = Vec::with_capacity(tuns.len());

    for tun in tuns {
        let (tcp_config, wfp_rules) =
            validate_windows_tun_capabilities(tun).map_err(SystemTunPrepareError::Platform)?;
        if let Some(custom_name) = tun.interface_name()
            && !seen_names.insert(custom_name.to_ascii_lowercase())
        {
            return Err(SystemTunPrepareError::Platform(
                "Windows Wintun interfaceName must be unique across TUN inbounds",
            ));
        }
        for &(iface_ip, iface_plen) in tun.ipv4_addresses() {
            let net = (u32::from(iface_ip) & prefix_mask(iface_plen), iface_plen);
            for &(prev_net, prev_len) in &seen_subnets_v4 {
                let common_mask = prefix_mask(prev_len.min(net.1));
                if (prev_net & common_mask) == (net.0 & common_mask) {
                    return Err(SystemTunPrepareError::Platform(
                        "Windows Wintun IPv4 interface subnets must not overlap across TUN inbounds",
                    ));
                }
            }
            seen_subnets_v4.push(net);
        }
        for &(iface_ip6, iface_plen6) in tun.ipv6_addresses() {
            let net6 = (
                u128::from_be_bytes(iface_ip6.octets()) & ipv6_prefix_mask(iface_plen6),
                iface_plen6,
            );
            for &(prev_net, prev_len) in &seen_subnets_v6 {
                let common_mask = ipv6_prefix_mask(prev_len.min(net6.1));
                if (prev_net & common_mask) == (net6.0 & common_mask) {
                    return Err(SystemTunPrepareError::Platform(
                        "Windows Wintun IPv6 interface subnets must not overlap across TUN inbounds",
                    ));
                }
            }
            seen_subnets_v6.push(net6);
        }

        let dns_servers = collect_windows_dns_servers(tun);
        let mut udp_config = TunUdpConfig::default();
        if let Some(secs) = tun.udp_timeout_secs() {
            udp_config.idle_timeout = Duration::from_secs(secs);
        }
        if tun.udp_nat_max_sessions_unlimited() {
            udp_config.max_sessions = 0;
        } else if let Some(max) = tun.udp_nat().and_then(|nat| nat.max_sessions) {
            udp_config.max_sessions = max;
        }
        if tun.udp_enabled() && udp_config.validate().is_err() {
            return Err(SystemTunPrepareError::Platform(
                "TUN UDP limits are outside supported Windows TUN bounds",
            ));
        }
        let dns_config = tun_dns_config_for(tun);
        if has_dns && dns_config.validate().is_err() {
            return Err(SystemTunPrepareError::Platform(
                "TUN DNS interception address or limit is invalid",
            ));
        }

        prepared_devices.push(PreparedWindowsTunDevice {
            tun: tun.clone(),
            dns_servers,
            udp_config,
            tcp_config,
            dns_config,
            wfp_rules,
        });
    }

    let wintun_dll_path =
        resolve_wintun_dll(options).map_err(SystemTunPrepareError::Platform)?;
    let helper_script_path =
        resolve_helper_script(options).map_err(SystemTunPrepareError::Platform)?;

    if tuns.iter().any(|tun| tun.route().auto_detect_interface()) {
        adapter_snapshot().map_err(|_| {
            SystemTunPrepareError::Platform("read-only Windows adapter enumeration failed")
        })?;
    }

    let primary_dns_config = prepared_devices
        .first()
        .ok_or(SystemTunPrepareError::Platform(
            "Windows system TUN requires at least one prepared TUN inbound",
        ))?
        .dns_config
        .clone();

    let config = Arc::new(config);
    // Dry-run preparation: exercises DNS, outbounds, rule sets, certs, TLS trust,
    // API server, and socket budgets with zero OS device or socket side effects.
    let mut dry_run = host
        .prepare_dry_run(&config, platform.clone())
        .map_err(SystemTunPrepareError::Host)?;
    if has_dns {
        dry_run = dry_run
            .with_dns_config(primary_dns_config.clone())
            .map_err(|_| SystemTunPrepareError::Platform("TUN DNS frontend configuration failed"))?;
    }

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
    let (system_proxy, pac_proxy) = crate::tun_core::resolve_tun_http_proxy_and_pac(&config);
    let state_plan = config.state().cloned();
    let builder_meta = dry_run.planned_meta().host_meta;
    drop(dry_run);

    let builder_bus = Arc::clone(&event_bus);
    let builder_budgets = Arc::clone(&resource_budgets);
    let builder: LazyTunBuilder<M> = Box::new(move |runtime_platform, observed_source| {
        let mut prepared = host
            .prepare_live(
                &config,
                runtime_platform,
                observed_source,
                &builder_bus,
                &builder_budgets,
                &builder_meta,
            )
            .map_err(|e| format!("{e}"))?;
        if has_dns {
            prepared = prepared
                .with_dns_config(primary_dns_config)
                .map_err(|_| format!("{}", host.dns_setup_error("TUN DNS frontend setup failed")))?;
        }
        Ok(prepared)
    });

    Ok(PreparedWindowsSystemTunOutput {
        prepared: PreparedWindowsSystemTun {
            devices: prepared_devices,
            platform,
            wintun_dll_path,
            helper_script_path,
            state_root: options.state_root.clone(),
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

fn validate_windows_tun_capabilities(
    tun: &NativeTunPlan,
) -> Result<(TunTcpConfig, Vec<WfpLeakRule>), &'static str> {
    if tun.external_device() {
        return Err("Windows Wintun does not support externalDevice");
    }
    if tun.file_descriptor().is_some() {
        return Err("Windows Wintun does not support fileDescriptor");
    }
    let ipv4_addrs = tun.ipv4_addresses();
    let ipv6_addrs = tun.ipv6_addresses();
    let total_addrs = ipv4_addrs.len().saturating_add(ipv6_addrs.len());
    if !(1..=8).contains(&total_addrs) {
        return Err("Windows Wintun requires between 1 and 8 IPv4/IPv6 interface addresses");
    }
    for &(_, iface_plen) in ipv4_addrs {
        if !(1..=32).contains(&iface_plen) {
            return Err("Windows TUN IPv4 prefix length must be within 1..=32");
        }
    }
    for &(_, iface_plen6) in ipv6_addrs {
        if !(1..=128).contains(&iface_plen6) {
            return Err("Windows TUN IPv6 prefix length must be within 1..=128");
        }
        if tun.mtu() < 1280 {
            return Err("Windows Wintun requires MTU >= 1280 when IPv6 is configured");
        }
    }
    if let Some(custom_name) = tun.interface_name() {
        let probe_opts = CreateOptions {
            name: custom_name.to_owned(),
            guid: AdapterGuid([1; 16]),
            mtu: usize::from(tun.mtu()),
            ring_capacity: WINTUN_RING_CAPACITY,
        };
        if probe_opts.validate_named().is_err() {
            return Err("Windows Wintun interfaceName or MTU is invalid");
        }
    }

    let mut loopback_ipv4 = Vec::new();
    let mut loopback_ipv6 = Vec::new();
    for &ip in tun.route().loopback_addresses() {
        match ip {
            IpAddr::V4(v4) => loopback_ipv4.push(v4),
            IpAddr::V6(v6) => loopback_ipv6.push(v6),
        }
    }
    let tcp_config = TunTcpConfig {
        loopback_ipv4,
        loopback_ipv6,
        ..TunTcpConfig::default()
    };
    if tcp_config.validate(usize::from(tun.mtu())).is_err() {
        return Err("TUN TCP limits or route.loopbackAddresses are invalid for Windows Wintun");
    }

    let mut wfp_rules = convert_windows_wfp_rules(tun.wfp_block_leak())?;
    if tun.route().auto_route()
        && tun.route().strict_route()
        && !wfp_rules
            .iter()
            .any(|r| r.kind == WfpLeakRuleKind::MisconfigTun && r.prefix.is_none())
    {
        wfp_rules.push(WfpLeakRule {
            kind: WfpLeakRuleKind::MisconfigTun,
            prefix: None,
        });
    }

    compute_windows_tun_routes_for_prepare(tun).map_err(|err| match err {
        TunRouteComputeError::Static(msg) => msg,
        TunRouteComputeError::PublishedDnsEncroached { .. } => {
            "Windows TUN excludeRuleSets overlaps published TUN DNS server"
        }
        TunRouteComputeError::Dynamic(_) => "Windows TUN route rule set could not be materialized",
    })?;

    Ok((tcp_config, wfp_rules))
}

fn collect_windows_dns_servers(tun: &NativeTunPlan) -> Vec<String> {
    if !matches!(
        tun.dns_mode(),
        NativeTunDnsMode::Native | NativeTunDnsMode::SystemAndHijack
    ) {
        return Vec::new();
    }
    tun.published_dns_ips()
        .iter()
        .map(std::string::ToString::to_string)
        .collect()
}

fn tun_dns_config_for(tun: &NativeTunPlan) -> TunDnsConfig {
    let mut cfg = TunDnsConfig::default();
    if let Some(IpAddr::V4(v4)) = tun
        .virtual_dns_ips()
        .iter()
        .chain(tun.external_dns_ips())
        .find(|ip| ip.is_ipv4())
    {
        cfg.destination = *v4;
    }
    cfg
}

fn resolve_wintun_dll(options: &WindowsSystemTunOptions) -> Result<PathBuf, &'static str> {
    if let Some(explicit) = options.wintun_dll_path.as_ref() {
        return validate_existing_file(explicit, "specified wintun.dll file does not exist");
    }
    if let Some(env_val) = std::env::var_os("WENEED_WINTUN_DLL")
        && !env_val.is_empty()
    {
        return validate_existing_file(
            Path::new(&env_val),
            "WENEED_WINTUN_DLL points to a missing or invalid file",
        );
    }
    if let Ok(exe_path) = std::env::current_exe()
        && let Some(exe_dir) = exe_path.parent()
    {
        let candidate = exe_dir.join("wintun.dll");
        if candidate.is_file() {
            return std::path::absolute(&candidate)
                .map_err(|_| "failed to resolve wintun.dll path");
        }
    }
    if let Some(config_dir) = options.config_dir.as_ref() {
        let candidate = config_dir.join("wintun.dll");
        if candidate.is_file() {
            return std::path::absolute(&candidate)
                .map_err(|_| "failed to resolve wintun.dll path");
        }
    }
    Err("wintun.dll not found; pass --wintun-dll or place wintun.dll next to the executable")
}

fn resolve_helper_script(
    options: &WindowsSystemTunOptions,
) -> Result<Option<PathBuf>, &'static str> {
    match options.helper_script_path.as_ref() {
        Some(path) => {
            validate_existing_file(path, "specified windows-tun-network.ps1 helper does not exist")
                .map(Some)
        }
        None => Ok(None),
    }
}

fn validate_existing_file(path: &Path, err_msg: &'static str) -> Result<PathBuf, &'static str> {
    let abs = std::path::absolute(path).map_err(|_| err_msg)?;
    let meta = fs::metadata(&abs).map_err(|_| err_msg)?;
    if !meta.is_file() {
        return Err(err_msg);
    }
    Ok(abs)
}

fn route_rule_set_versions(tun: &NativeTunPlan) -> Vec<u64> {
    tun.route()
        .include_rule_set_sources()
        .iter()
        .chain(tun.route().exclude_rule_set_sources())
        .map(TunRouteRuleSetSource::version)
        .collect()
}

fn publish_tun_route_warning(
    log_runtime: &Arc<crate::LogRuntime>,
    event_bus: &Arc<crate::EventBus>,
    inbound_tag: &str,
    message: &str,
) {
    log_runtime.emit_runtime(NativeLogLevel::Error, "network.tun", message);
    let payload = format!(
        "{{\"component\":\"tun\",\"inbound\":{},\"reason\":{}}}",
        format_json_string(inbound_tag),
        format_json_string(message),
    );
    let _ = event_bus.publish("warning", payload);
}

mod lifecycle;
mod routes;
use routes::{format_json_string, ipv6_prefix_mask, prefix_mask};
pub use routes::{
    ComputedWindowsRoutes, TunRouteComputeError,
    compute_windows_tun_ipv4_routes_materialized,
    compute_windows_tun_routes_for_prepare,
    compute_windows_tun_routes_materialized,
    json_top_level_bool,
};
#[cfg(any(test, feature = "test-support"))]
pub use routes::compute_windows_tun_ipv4_routes;

#[cfg(test)]
mod tests {
    use super::*;
    use weneed_config_adapter::{TunHostPlatform, parse_native_config_json_for_platform};

    struct TempDirGuard(PathBuf);
    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn windows_multi_cidr_strict_route_and_match_domains_prepare_cleanly() {
        let cfg = serde_json::json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "tun-win-gap",
                "protocol": "tun",
                "settings": {
                    "address": [
                        "172.19.0.1/30",
                        "172.19.1.1/30",
                        "fd00:19::1/126",
                        "fd00:20::1/126"
                    ],
                    "stack": "weneed",
                    "udpTimeoutSecs": 0,
                    "udpNat": {"mapping": "endpointIndependent", "filtering": "endpointIndependent", "maxSessions": 0},
                    "route": {"autoRoute": true, "strictRoute": true, "autoDetectInterface": false},
                    "dns": {"mode": "systemAndHijack", "addresses": ["172.19.0.2", "fd00:19::2"]},
                    "platform": {
                        "httpProxy": {
                            "enabled": true,
                            "address": "127.0.0.1",
                            "port": 18080,
                            "matchDomains": ["corp.internal", ".example.org"],
                            "bypassDomains": ["localhost"]
                        }
                    }
                }
            }],
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "route": {"final": "direct"}
        });
        let plan = parse_native_config_json_for_platform(
            &cfg.to_string(),
            None,
            TunHostPlatform::Windows,
        )
        .expect("parse windows multi-cidr strictRoute");
        let tun = plan.tun().expect("tun plan");

        let routes = compute_windows_tun_routes_materialized(tun).expect("compute routes");
        assert!(routes.prefixes.contains(&"0.0.0.0/1".to_owned()));
        assert!(routes.prefixes.contains(&"0.0.0.0/2".to_owned()));
        assert!(routes.prefixes.contains(&"192.0.0.0/2".to_owned()));
        assert!(routes.prefixes.contains(&"::/2".to_owned()));
        assert!(routes.prefixes.contains(&"c000::/2".to_owned()));

        let (_tcp_cfg, wfp_rules) = validate_windows_tun_capabilities(tun).expect("caps");
        assert!(
            wfp_rules
                .iter()
                .any(|r| r.kind == WfpLeakRuleKind::MisconfigTun && r.prefix.is_none()),
            "strictRoute must synthesize MisconfigTun rule"
        );

        let temp_dir = std::env::temp_dir().join(format!("weneed-win-test-{}", std::process::id()));
        fs::create_dir_all(&temp_dir).unwrap();
        let _guard = TempDirGuard(temp_dir.clone());
        let dummy_dll = temp_dir.join("wintun.dll");
        let dummy_ps1 = temp_dir.join("windows-tun-network.ps1");
        fs::write(&dummy_dll, b"dummy").unwrap();
        fs::write(&dummy_ps1, b"# dummy").unwrap();

        let prep = prepare_windows_tun_core_parts(
            plan,
            PlatformNetwork::default(),
            &WindowsSystemTunOptions::new()
                .with_wintun_dll_path(&dummy_dll)
                .with_helper_script_path(&dummy_ps1),
            Arc::new(crate::tun_hooks::mock_host::MockSystemTunHost),
        )
        .expect("prepare windows multi-cidr with matchDomains");
        assert!(
            prep.system_proxy.is_none(),
            "matchDomains TUN httpProxy must use PAC rather than global system_proxy"
        );
        assert!(prep.prepared.pac_proxy.is_some());
    }
}

#[test]
fn pac_restore_requires_evidence_of_absence_after_delete_failure() {
    let listing = b"HKEY_CURRENT_USER\\Software\\Proxy\r\n    ProxyEnable    REG_DWORD    0x0\r\n";
    assert!(WindowsPacProxyRestore::value_absent(
        listing,
        "AutoConfigURL"
    ));
    assert!(!WindowsPacProxyRestore::value_absent(
        listing,
        "proxyenable"
    ));
    assert!(!WindowsPacProxyRestore::value_absent(b"", "ProxyEnable"));
}
