#![forbid(unsafe_code)]
// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause


//! Safe FreeBSD `/dev/tun` multi-FIB multi-TUN runtime
//! (`PiHeaderFlavor::FreeBsd`, multi-CIDR aliases, strict blackhole routes, 4-step teardown).

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{self, Write};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::fs::MetadataExt;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use weneed_config_adapter::{CoreConfigPlan, NativeSystemProxyPlan, NativeTunPlan};
use weneed_network_source::freebsd::{
    FreeBsdFibSysctls, IFF_LOOPBACK, detect_default_freebsd_gateway,
    detect_default_freebsd_interface, dup_fd_cloexec, get_freebsd_interface_mtu,
    get_interface_fib, open_freebsd_tun, query_freebsd_fib_sysctls, query_freebsd_interfaces,
    query_freebsd_tun_ifname, set_fd_nonblocking, validate_freebsd_tun_name,
};
use weneed_reality_server_flight::CancellationToken;
use weneed_tun_tcp::{PacketIo, PiFramedPacketIo, PiHeaderFlavor, TunInterfaceAddresses};

use crate::freebsd_fib_planner::{
    FreeBsdDirectRoute, FreeBsdEscapeFibInspection, FreeBsdFibPlan, FreeBsdHostFibState,
    FreeBsdPlannedCommand, FreeBsdTeardownPhase, build_freebsd_fib_plan, direct_route_cidr,
    parse_freebsd_netstat_fib_routes, verify_freebsd_resolvconf_applied,
};
use crate::tun_core::{
    ResolvedTunPacProxy, TunDeviceRuntimeOverrides, TunDeviceRuntimeSpec, TunLoopbackPacServer,
    build_tun_http_proxy_pac_script, resolve_tun_http_proxy_and_pac,
};
use crate::tun_device_verify::{
    ObservedTunInterface, TunDuplicateDeviceTracker, verify_and_readback_existing_tun_interface,
    verify_fd_ifname,
};
use crate::tun_hooks::{
    PreparedSystemTunCore, StartedSystemTunCore, SystemTunCoreHost, SystemTunPrepareError,
    SystemTunStartError,
};
use crate::tun_udp::TunUdpConfig;
use crate::unix_tun_helpers::{
    FakeIpRanges, FdPacketIo, build_tun_tcp_config, build_tun_udp_config, check_fake_ip_v4_overlap,
    check_fake_ip_v6_overlap, collect_fake_ip_ranges, tun_dns_config_for, warn_if_tun_unclean,
};
use crate::PlatformNetwork;

/// Host options controlling FreeBSD system TUN lifecycle.
#[derive(Clone, Debug, Default)]
pub struct FreeBsdSystemTunOptions {
    _private: (),
}

impl FreeBsdSystemTunOptions {
    #[must_use]
    pub const fn new() -> Self {
        Self { _private: () }
    }
}

pub struct PreparedFreeBsdSystemTunOutput<M> {
    pub prepared: PreparedFreeBsdSystemTun<M>,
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

type LazyFreeBsdTunBuilder<M> = Box<
    dyn FnOnce(
            PlatformNetwork,
            Option<(TunInterfaceAddresses, u16)>,
        ) -> Result<Box<dyn PreparedSystemTunCore<M>>, String>
        + Send,
>;

struct PreparedFreeBsdTunDevice {
    tun: NativeTunPlan,
    udp_config: TunUdpConfig,
    tcp_config: weneed_tun_tcp::TunTcpConfig,
    dns_config: crate::tun_dns::TunDnsConfig,
}

pub struct PreparedFreeBsdSystemTun<M> {
    devices: Vec<PreparedFreeBsdTunDevice>,
    platform: PlatformNetwork,
    fake_ip_ranges: FakeIpRanges,
    pac_proxy: Option<ResolvedTunPacProxy>,
    builder: LazyFreeBsdTunBuilder<M>,
}

pub type StartedFreeBsdSystemTun<M> = crate::tun_hooks::StartedSystemTun<M, FreeBsdSystemTunOwner>;

pub struct FreeBsdSystemTunOwner {
    runtime: Option<tokio::runtime::Runtime>,
    core: Option<Box<dyn StartedSystemTunCore>>,
    /// Retained while phases 1..3 of teardown run so `/dev/tunN` stays open during capture-route deletion.
    hold_files: Vec<File>,
    pac_server: Option<TunLoopbackPacServer>,
    teardown_steps: Vec<FreeBsdPlannedCommand>,
}

/// Appends `"alias"` to the 2nd+ `inet` and 2nd+ `inet6` (excluding `-ifdisabled`)
/// `/sbin/ifconfig` setup commands for `ifname` so FreeBSD retains multi-CIDR addresses.
fn with_freebsd_ifconfig_aliases(
    ifname: &str,
    commands: Vec<(String, Vec<String>, Option<String>)>,
) -> Vec<(String, Vec<String>, Option<String>)> {
    let mut seen_v4 = false;
    let mut seen_v6 = false;
    commands
        .into_iter()
        .map(|(prog, mut args, stdin)| {
            if prog == "/sbin/ifconfig" && args.first().map(String::as_str) == Some(ifname) {
                match args.get(1).map(String::as_str) {
                    Some("inet") => {
                        if seen_v4 {
                            args.push("alias".to_owned());
                        } else {
                            seen_v4 = true;
                        }
                    }
                    Some("inet6")
                        if args.get(2).map(String::as_str) != Some("-ifdisabled") =>
                    {
                        if seen_v6 {
                            args.push("alias".to_owned());
                        } else {
                            seen_v6 = true;
                        }
                    }
                    _ => {}
                }
            }
            (prog, args, stdin)
        })
        .collect()
}

/// Appends `-blackhole` `/1` routes on `capture_fib` for any disabled IP family
/// when `autoRoute` and `strictRoute` are enabled, plus matching teardown steps.
#[cfg(test)]
fn append_freebsd_strict_route_commands(
    tun: &NativeTunPlan,
    capture_fib: u32,
    setup_commands: &mut Vec<(String, Vec<String>, Option<String>)>,
    teardown_steps: &mut Vec<FreeBsdPlannedCommand>,
) {
    append_freebsd_strict_route_commands_for_families(
        tun,
        !tun.ipv4_addresses().is_empty(),
        !tun.ipv6_addresses().is_empty(),
        capture_fib,
        setup_commands,
        teardown_steps,
    );
}

fn append_freebsd_strict_route_commands_for_families(
    tun: &NativeTunPlan,
    has_v4: bool,
    has_v6: bool,
    capture_fib: u32,
    setup_commands: &mut Vec<(String, Vec<String>, Option<String>)>,
    teardown_steps: &mut Vec<FreeBsdPlannedCommand>,
) {
    if !(tun.route().auto_route() && tun.route().strict_route()) {
        return;
    }
    let fib_str = capture_fib.to_string();
    if !has_v4 {
        for prefix in ["0.0.0.0/1", "128.0.0.0/1"] {
            setup_commands.push((
                "/usr/sbin/setfib".to_owned(),
                vec![
                    fib_str.clone(),
                    "/sbin/route".to_owned(),
                    "-q".to_owned(),
                    "add".to_owned(),
                    "-net".to_owned(),
                    prefix.to_owned(),
                    "127.0.0.1".to_owned(),
                    "-blackhole".to_owned(),
                ],
                None,
            ));
            teardown_steps.push(FreeBsdPlannedCommand {
                phase: FreeBsdTeardownPhase::DeleteCaptureRoutesWhileTunOpen,
                program: "/usr/sbin/setfib".to_owned(),
                args: vec![
                    fib_str.clone(),
                    "/sbin/route".to_owned(),
                    "-q".to_owned(),
                    "delete".to_owned(),
                    "-net".to_owned(),
                    prefix.to_owned(),
                ],
                stdin: None,
            });
        }
    }
    if !has_v6 {
        for prefix in ["::/1", "8000::/1"] {
            setup_commands.push((
                "/usr/sbin/setfib".to_owned(),
                vec![
                    fib_str.clone(),
                    "/sbin/route".to_owned(),
                    "-q".to_owned(),
                    "add".to_owned(),
                    "-inet6".to_owned(),
                    "-net".to_owned(),
                    prefix.to_owned(),
                    "::1".to_owned(),
                    "-blackhole".to_owned(),
                ],
                None,
            ));
            teardown_steps.push(FreeBsdPlannedCommand {
                phase: FreeBsdTeardownPhase::DeleteCaptureRoutesWhileTunOpen,
                program: "/usr/sbin/setfib".to_owned(),
                args: vec![
                    fib_str.clone(),
                    "/sbin/route".to_owned(),
                    "-q".to_owned(),
                    "delete".to_owned(),
                    "-inet6".to_owned(),
                    "-net".to_owned(),
                    prefix.to_owned(),
                ],
                stdin: None,
            });
        }
    }
}

static EXTERNAL_DEVICE_FDS: OnceLock<Mutex<BTreeMap<String, File>>> = OnceLock::new();

fn external_fd_registry() -> &'static Mutex<BTreeMap<String, File>> {
    EXTERNAL_DEVICE_FDS.get_or_init(|| Mutex::new(BTreeMap::new()))
}

/// Validates and prepares FreeBSD system-TUN core runtime components prior to opening `tun` devices.
///
/// # Errors
///
/// Returns [`SystemTunPrepareError`] if the TUN configuration, FIB plan, DNS settings, or host dry-run fails.
#[allow(
    clippy::too_many_lines,
    reason = "validates multi-TUN FreeBSD configuration, FIB plan, addresses, and host dry-run in one transaction"
)]
pub fn prepare_freebsd_tun_core_parts<M, E>(
    config: CoreConfigPlan,
    platform: PlatformNetwork,
    _options: &FreeBsdSystemTunOptions,
    host: Arc<dyn SystemTunCoreHost<M, E>>,
) -> Result<PreparedFreeBsdSystemTunOutput<M>, SystemTunPrepareError<E>>
where
    M: Send + Sync + 'static,
    E: std::fmt::Display + 'static,
{
    let tuns = config.tuns();
    if tuns.is_empty() || tuns.len() > 16 {
        return Err(SystemTunPrepareError::Platform(
            "FreeBSD TUN requires between 1 and 16 TUN inbounds",
        ));
    }
    weneed_config_adapter::TunHostPlatform::FreeBsd
        .validate_tun_domain(tuns)
        .map_err(SystemTunPrepareError::Platform)?;

    let fake_ip_ranges = collect_fake_ip_ranges(&config);
    let has_dns = config.dns().is_some();
    let mut seen_fds = BTreeSet::new();
    let mut seen_ifnames = BTreeSet::new();
    let mut devices = Vec::with_capacity(tuns.len());

    #[cfg(target_os = "freebsd")]
    let sysctls = query_freebsd_fib_sysctls().ok();
    #[cfg(target_os = "freebsd")]
    let tun_names = tuns
        .iter()
        .filter_map(|tun| tun.interface_name().map(str::to_owned))
        .collect();

    for (dev_idx, tun) in tuns.iter().enumerate() {
        if tun.ipv4_addresses().len() + tun.ipv6_addresses().len() > 8 {
            return Err(SystemTunPrepareError::Platform(
                "FreeBSD TUN accepts at most 8 address prefixes per TUN inbound",
            ));
        }
        // A supplied FD or an external-device registry hit can refer to a renamed interface.
        // On a registry miss, open_freebsd_tun still validates the /dev/tun<N> name.
        if !tun.external_device() && tun.file_descriptor().is_none() {
            validate_freebsd_tun_name(tun.interface_name())
                .map_err(SystemTunPrepareError::Platform)?;
        }
        if let Some(fd) = tun.file_descriptor()
            && !seen_fds.insert(fd)
        {
            return Err(SystemTunPrepareError::Platform(
                "FreeBSD TUN fileDescriptor cannot be reused across multiple TUN inbounds",
            ));
        }
        if let Some(ifname) = tun.interface_name()
            && !seen_ifnames.insert(ifname.to_owned())
        {
            return Err(SystemTunPrepareError::Platform(
                "FreeBSD TUN interfaceName must be unique across TUN inbounds",
            ));
        }

        for &(ip4, plen4) in tun.ipv4_addresses() {
            check_fake_ip_v4_overlap(ip4, plen4, &fake_ip_ranges.v4)
                .map_err(SystemTunPrepareError::Platform)?;
        }
        for &(ip6, plen6) in tun.ipv6_addresses() {
            check_fake_ip_v6_overlap(ip6, plen6, &fake_ip_ranges.v6)
                .map_err(SystemTunPrepareError::Platform)?;
        }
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

        let fallback_ifname = format!("tun{dev_idx}");
        let dry_ifname = tun.interface_name().unwrap_or(fallback_ifname.as_str());
        #[cfg(target_os = "freebsd")]
        let dry_state = sysctls.map_or_default(|s| {
            observe_freebsd_host_fib_state(tun, tun.interface_name(), &tun_names, s, None, None)
        });
        #[cfg(not(target_os = "freebsd"))]
        let dry_state = FreeBsdHostFibState {
            escape_v4_gateway: Some("192.0.2.1".to_owned()),
            ..FreeBsdHostFibState::default()
        };
        let _ = build_freebsd_fib_plan(tun, dry_ifname, &dry_state)
            .map_err(SystemTunPrepareError::Platform)?;

        devices.push(PreparedFreeBsdTunDevice {
            tun: tun.clone(),
            udp_config,
            tcp_config,
            dns_config,
        });
    }

    let config = Arc::new(config);
    let primary_dns_config = devices[0].dns_config.clone();
    let mut dry_run = host
        .prepare_dry_run(&config, platform.clone())
        .map_err(SystemTunPrepareError::Host)?;
    if has_dns {
        dry_run = dry_run
            .with_dns_config(primary_dns_config.clone())
            .map_err(|_| SystemTunPrepareError::Platform("TUN DNS frontend setup failed"))?;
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
    let (system_proxy, pac_proxy) = resolve_tun_http_proxy_and_pac(&config);
    let state_plan = config.state().cloned();
    let builder_meta = dry_run.planned_meta().host_meta;
    drop(dry_run);

    let builder_bus = Arc::clone(&event_bus);
    let builder_budgets = Arc::clone(&resource_budgets);
    let builder: LazyFreeBsdTunBuilder<M> = Box::new(move |runtime_platform, runtime_geometry| {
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

    Ok(PreparedFreeBsdSystemTunOutput {
        prepared: PreparedFreeBsdSystemTun {
            devices,
            platform,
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

#[cfg(target_os = "freebsd")]
fn inspect_freebsd_escape_fib(escape_fib: u32) -> FreeBsdEscapeFibInspection {
    let fib_s = escape_fib.to_string();
    let Ok(out) = Command::new("/usr/bin/netstat")
        .args(["-rn", "-F", &fib_s])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
    else {
        return FreeBsdEscapeFibInspection {
            foreign_conflicts: Vec::new(),
            has_loopback_v4: true,
            has_loopback_v6: true,
        };
    };
    if !out.status.success() {
        return FreeBsdEscapeFibInspection {
            foreign_conflicts: Vec::new(),
            has_loopback_v4: true,
            has_loopback_v6: true,
        };
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    parse_freebsd_netstat_fib_routes(&stdout)
}

#[cfg(target_os = "freebsd")]
fn observe_freebsd_host_fib_state(
    tun: &NativeTunPlan,
    ifname: Option<&str>,
    tun_names: &BTreeSet<String>,
    sysctls: FreeBsdFibSysctls,
    effective_v4: Option<Vec<(Ipv4Addr, u8)>>,
    effective_v6: Option<Vec<(Ipv6Addr, u8)>>,
) -> FreeBsdHostFibState {
    let escape_fib = tun.freebsd().map_or(1, |fb| fb.escape_routing_table);
    let existing_if_fib = ifname.and_then(|name| get_interface_fib(name).ok());
    let gw_source_fib = if tun.freebsd().is_some_and(|fb| {
        fb.escape_mode == weneed_config_adapter::NativeTunFreeBsdEscapeMode::ReadOnly
    }) {
        escape_fib
    } else {
        sysctls.my_fibnum
    };
    let escape_v4_iface = detect_default_freebsd_interface(Some(gw_source_fib), false)
        .ok()
        .flatten();
    let escape_v6_iface = detect_default_freebsd_interface(Some(gw_source_fib), true)
        .ok()
        .flatten();
    let physical_egress_nic_fib = escape_v4_iface
        .as_deref()
        .filter(|name| Some(*name) != ifname)
        .or_else(|| {
            escape_v6_iface
                .as_deref()
                .filter(|name| Some(*name) != ifname)
        })
        .and_then(|name| get_interface_fib(name).ok());
    let inspection = inspect_freebsd_escape_fib(escape_fib);
    let mut mirror_direct_routes = Vec::new();
    if let Ok(ifaces) = query_freebsd_interfaces() {
        for iface in ifaces {
            if !iface.is_up()
                || (iface.flags & IFF_LOOPBACK) != 0
                || tun_names.contains(&iface.name)
            {
                continue;
            }
            for addr in &iface.addresses {
                if let Some((cidr, is_ipv6)) = direct_route_cidr(addr.addr, addr.prefix_len) {
                    let candidate = FreeBsdDirectRoute {
                        cidr,
                        is_ipv6,
                        ifname: iface.name.clone(),
                    };
                    if !mirror_direct_routes.contains(&candidate) {
                        mirror_direct_routes.push(candidate);
                    }
                }
            }
        }
    }
    FreeBsdHostFibState {
        host_fibs: sysctls.net_fibs,
        bind_all_fibs: sysctls.bind_all_fibs,
        my_fibnum: sysctls.my_fibnum,
        capture_fib: sysctls.my_fibnum,
        existing_interface_fib: existing_if_fib,
        physical_egress_nic_fib,
        inbound_listener_fibs: Vec::new(),
        escape_v4_gateway: detect_default_freebsd_gateway(Some(gw_source_fib), false)
            .ok()
            .flatten(),
        escape_v6_gateway: detect_default_freebsd_gateway(Some(gw_source_fib), true)
            .ok()
            .flatten(),
        escape_v4_iface,
        escape_v6_iface,
        escape_fib_foreign_conflicts: inspection.foreign_conflicts,
        mirror_direct_routes,
        escape_fib_has_loopback_v4: inspection.has_loopback_v4,
        escape_fib_has_loopback_v6: inspection.has_loopback_v6,
        effective_ipv4_addresses: effective_v4,
        effective_ipv6_addresses: effective_v6,
    }
}

fn run_freebsd_cmd(program: &str, args: &[String], stdin_data: Option<&str>) -> io::Result<()> {
    let mut cmd = Command::new(program);
    cmd.args(args);
    if stdin_data.is_some() {
        cmd.stdin(Stdio::piped());
    }
    let mut child = cmd.stdout(Stdio::piped()).stderr(Stdio::piped()).spawn()?;
    if let Some(data) = stdin_data
        && let Some(mut pipe) = child.stdin.take()
    {
        pipe.write_all(data.as_bytes())?;
    }
    let out = child.wait_with_output()?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        return Err(io::Error::other(format!(
            "{program} {} failed ({:?}): {}",
            args.join(" "),
            out.status.code(),
            err.trim()
        )));
    }
    Ok(())
}

type FreeBsdStartParts<M> = (
    tokio::runtime::Runtime,
    Box<dyn StartedSystemTunCore>,
    Box<[SocketAddr]>,
    Box<[SocketAddr]>,
    M,
    Arc<crate::LogRuntime>,
);

impl<M: Send + 'static> PreparedFreeBsdSystemTun<M> {
    /// Opens the prepared FreeBSD `tun` devices, applies FIB routes/PAC, and starts the core.
    ///
    /// # Errors
    ///
    /// Returns the cancellation or I/O cause and, if ownership was acquired,
    /// the outcome of the synchronous rollback attempt.
    #[allow(
        clippy::too_many_lines,
        reason = "transacted FreeBSD TUN startup keeps rollback steps paired with every OS mutation"
    )]
    pub fn start(
        self,
        cancellation: &CancellationToken,
    ) -> Result<StartedFreeBsdSystemTun<M>, crate::tun_hooks::SystemTunStartFailure> {
        if cancellation.is_cancelled() {
            return Err(SystemTunStartError::Cancelled.into());
        }
        let Self {
            devices,
            platform,
            fake_ip_ranges,
            pac_proxy,
            builder,
        } = self;

        let mut owner = FreeBsdSystemTunOwner {
            runtime: None,
            core: None,
            hold_files: Vec::new(),
            pac_server: None,
            teardown_steps: Vec::new(),
        };

        let start_res: io::Result<FreeBsdStartParts<M>> = (|| {
            let sysctls = query_freebsd_fib_sysctls()?;
            let mut specs = Vec::with_capacity(devices.len());
            let mut attach_escape_fib: Option<u32> = None;
            let mut dup_tracker = TunDuplicateDeviceTracker::default();
            let mut tun_names = BTreeSet::new();
            for dev in &devices {
                if let Some(name) = dev.tun.interface_name() {
                    tun_names.insert(name.to_owned());
                } else if let Some(fd) = dev.tun.file_descriptor() {
                    let fd = RawFd::try_from(fd).map_err(|_| {
                        io::Error::new(io::ErrorKind::InvalidInput, "FreeBSD FD overflow")
                    })?;
                    tun_names.insert(query_freebsd_tun_ifname(fd)?);
                }
            }

            for dev in devices {
                if cancellation.is_cancelled() {
                    return Err(io::Error::new(
                        io::ErrorKind::Interrupted,
                        "startup cancelled",
                    ));
                }
                let tun = dev.tun;
                let (tun_file, actual_ifname, actual_v4, actual_v6, actual_mtu, is_self_built, pi_flavor) =
                    if let Some(raw_u32) = tun.file_descriptor() {
                        let raw_fd = RawFd::try_from(raw_u32).map_err(|_| {
                            io::Error::new(io::ErrorKind::InvalidInput, "FreeBSD FD overflow")
                        })?;
                        let dup = dup_fd_cloexec(raw_fd, 3)?;
                        set_fd_nonblocking(dup.as_raw_fd(), true)?;
                        let kernel_ifname = query_freebsd_tun_ifname(dup.as_raw_fd())?;
                        verify_fd_ifname("FreeBSD", tun.interface_name(), &kernel_ifname)?;
                        let ifaces = query_freebsd_interfaces()?;
                        let mtu_opt = get_freebsd_interface_mtu(&kernel_ifname).ok();
                        let observed = ifaces.iter().find(|i| i.name == kernel_ifname).map(|i| {
                            ObservedTunInterface {
                                name: i.name.as_str(),
                                is_up: i.is_up(),
                                mtu: mtu_opt,
                                addresses: i
                                    .addresses
                                    .iter()
                                    .map(|a| (a.addr, a.prefix_len))
                                    .collect(),
                            }
                        });
                        let (v4, v6, mtu) = verify_and_readback_existing_tun_interface(
                            "FreeBSD",
                            observed.as_ref(),
                            &kernel_ifname,
                            &tun,
                            &fake_ip_ranges.v4,
                            &fake_ip_ranges.v6,
                            true,
                        )?;
                        (
                            File::from(dup),
                            kernel_ifname,
                            v4,
                            v6,
                            mtu,
                            false,
                            PiHeaderFlavor::AutoDetect,
                        )
                    } else if tun.external_device() {
                        let ifname = tun.interface_name().ok_or_else(|| {
                            io::Error::new(
                                io::ErrorKind::InvalidInput,
                                "externalDevice TUN requires interfaceName",
                            )
                        })?;
                        let file = {
                            let mut reg = external_fd_registry()
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                            if let Some(existing) = reg.get(ifname) {
                                let cloned = existing.try_clone()?;
                                set_fd_nonblocking(cloned.as_raw_fd(), true)?;
                                cloned
                            } else {
                                let (fd, assigned) = open_freebsd_tun(Some(ifname))?;
                                let file = File::from(fd);
                                reg.insert(assigned, file.try_clone()?);
                                file
                            }
                        };
                        let kernel_ifname = query_freebsd_tun_ifname(file.as_raw_fd())?;
                        verify_fd_ifname("FreeBSD", Some(ifname), &kernel_ifname)?;
                        let ifaces = query_freebsd_interfaces()?;
                        let mtu_opt = get_freebsd_interface_mtu(&kernel_ifname).ok();
                        let observed = ifaces.iter().find(|i| i.name == kernel_ifname).map(|i| {
                            ObservedTunInterface {
                                name: i.name.as_str(),
                                is_up: i.is_up(),
                                mtu: mtu_opt,
                                addresses: i
                                    .addresses
                                    .iter()
                                    .map(|a| (a.addr, a.prefix_len))
                                    .collect(),
                            }
                        });
                        let (v4, v6, mtu) = verify_and_readback_existing_tun_interface(
                            "FreeBSD",
                            observed.as_ref(),
                            &kernel_ifname,
                            &tun,
                            &fake_ip_ranges.v4,
                            &fake_ip_ranges.v6,
                            true,
                        )?;
                        (
                            file,
                            kernel_ifname,
                            v4,
                            v6,
                            mtu,
                            false,
                            PiHeaderFlavor::FreeBsd,
                        )
                    } else {
                        let (fd, assigned) = open_freebsd_tun(tun.interface_name())?;
                        (
                            File::from(fd),
                            assigned,
                            tun.ipv4_addresses().to_vec(),
                            tun.ipv6_addresses().to_vec(),
                            tun.mtu(),
                            true,
                            PiHeaderFlavor::FreeBsd,
                        )
                    };

                let dev_ino = tun_file.metadata().ok().map(|m| (m.dev(), m.ino()));
                dup_tracker.register("FreeBSD", None, &actual_ifname, dev_ino)?;
                tun_names.insert(actual_ifname.clone());
                owner.hold_files.push(tun_file.try_clone()?);

                let escape_fib = tun.freebsd().map_or(1, |fb| fb.escape_routing_table);
                let host_state = observe_freebsd_host_fib_state(
                    &tun,
                    Some(actual_ifname.as_str()),
                    &tun_names,
                    sysctls,
                    Some(actual_v4.clone()),
                    Some(actual_v6.clone()),
                );
                let capture_fib = host_state.capture_fib;
                let capture_fib_str = capture_fib.to_string();
                let fib_plan: FreeBsdFibPlan =
                    build_freebsd_fib_plan(&tun, &actual_ifname, &host_state)
                        .map_err(|msg| io::Error::new(io::ErrorKind::InvalidInput, msg))?;
                for warning in &fib_plan.warnings {
                    crate::log_runtime::emit_global_runtime_warn("tun.freebsd", warning);
                    eprintln!("WARN [freebsd-tun] {warning}");
                }

                let mut setup_commands =
                    with_freebsd_ifconfig_aliases(&actual_ifname, fib_plan.setup_commands);
                let mut dev_teardown = fib_plan.teardown_steps.clone();
                append_freebsd_strict_route_commands_for_families(
                    &tun,
                    !actual_v4.is_empty(),
                    !actual_v6.is_empty(),
                    capture_fib,
                    &mut setup_commands,
                    &mut dev_teardown,
                );
                owner.teardown_steps.extend(dev_teardown);

                for (prog, args, stdin) in &setup_commands {
                    // Only pre-clean stale capture-FIB routes; NEVER forcibly delete pre-existing
                    // routes on `escapeRoutingTable` (foreign routes are rejected by conflict scan).
                    if prog == "/usr/sbin/setfib"
                        && args.len() >= 5
                        && args[0] == capture_fib_str
                        && args[1] == "/sbin/route"
                        && args[2] == "-q"
                        && args[3] == "add"
                    {
                        let delete_tail: Option<Vec<&str>> = if args[4] == "default" {
                            Some(vec!["default"])
                        } else if args.len() >= 6 && args[4] == "-inet6" && args[5] == "default" {
                            Some(vec!["-inet6", "default"])
                        } else if args.len() >= 6 && args[4] == "-host" && args[5] == "127.0.0.1" {
                            Some(vec!["-host", "127.0.0.1"])
                        } else if args.len() >= 7
                            && args[4] == "-inet6"
                            && args[5] == "-host"
                            && args[6] == "::1"
                        {
                            Some(vec!["-inet6", "-host", "::1"])
                        } else if args.len() >= 6
                            && args[4] == "-net"
                            && (args[5] == "0.0.0.0/1" || args[5] == "128.0.0.0/1")
                        {
                            Some(vec!["-net", args[5].as_str()])
                        } else if args.len() >= 7
                            && args[4] == "-inet6"
                            && args[5] == "-net"
                            && (args[6] == "::/1" || args[6] == "8000::/1")
                        {
                            Some(vec!["-inet6", "-net", args[6].as_str()])
                        } else {
                            None
                        };
                        if let Some(tail) = delete_tail {
                            let mut del_args = vec![
                                args[0].clone(),
                                "/sbin/route".to_owned(),
                                "-q".to_owned(),
                                "delete".to_owned(),
                            ];
                            del_args.extend(tail.into_iter().map(str::to_owned));
                            let _ = run_freebsd_cmd(prog, &del_args, None);
                        }
                    }
                    run_freebsd_cmd(prog, args, stdin.as_deref())?;
                    if prog == "/sbin/resolvconf" {
                        let resolv_conf = std::fs::read_to_string("/etc/resolv.conf").ok();
                        let unbound_fwd =
                            std::fs::read_to_string("/var/unbound/forward.conf").ok();
                        verify_freebsd_resolvconf_applied(
                            tun.published_dns_ips(),
                            resolv_conf.as_deref(),
                            unbound_fwd.as_deref(),
                        )
                        .map_err(io::Error::other)?;
                    }
                }
                if is_self_built {
                    let ifaces = query_freebsd_interfaces()?;
                    if !ifaces
                        .iter()
                        .any(|i| i.name == actual_ifname && i.is_up())
                    {
                        return Err(io::Error::new(
                            io::ErrorKind::NotConnected,
                            format!(
                                "FreeBSD TUN interface {actual_ifname} is not UP after ifconfig"
                            ),
                        ));
                    }
                }

                if attach_escape_fib.is_none()
                    && tun.route().auto_detect_interface()
                    && platform.outbound_dial().and_then(|d| d.routing_table).is_none()
                {
                    attach_escape_fib = Some(escape_fib);
                }

                let raw_io = FdPacketIo::new(tun_file, usize::from(actual_mtu), "FreeBSD TUN");
                let boxed_io: Box<dyn PacketIo> = if pi_flavor == PiHeaderFlavor::None {
                    Box::new(raw_io)
                } else {
                    Box::new(PiFramedPacketIo::new(raw_io, pi_flavor))
                };
                specs.push((
                    TunDeviceRuntimeSpec {
                        io: boxed_io,
                        tun,
                        tcp_config: dev.tcp_config,
                        udp_config: dev.udp_config,
                        dns_config: dev.dns_config,
                    },
                    TunDeviceRuntimeOverrides {
                        runtime_ipv4_addresses: Some(actual_v4),
                        runtime_ipv6_addresses: Some(actual_v6),
                        runtime_mtu: Some(actual_mtu),
                    },
                ));
            }

            if let Some((proxy_plan, match_domains, bypass_domains)) = pac_proxy {
                let pac_script = build_tun_http_proxy_pac_script(
                    proxy_plan.endpoint(),
                    &match_domains,
                    &bypass_domains,
                );
                owner.pac_server = Some(TunLoopbackPacServer::start(pac_script)?);
            }

            let runtime_platform = if let Some(escape_fib) = attach_escape_fib {
                let mut dial = platform.outbound_dial().cloned().unwrap_or_default();
                dial.routing_table = Some(i32::try_from(escape_fib).unwrap_or(i32::MAX));
                dial.routing_table_inherited_escape = true;
                platform.with_outbound_dial(dial)
            } else {
                platform
            };
            let prepared_tun = builder(runtime_platform, None).map_err(io::Error::other)?;
            let live_meta = prepared_tun.planned_meta();
            let host_meta = live_meta.host_meta;
            let log_runtime = live_meta.log_runtime;

            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .thread_name("weneed-freebsd-tun")
                .build()?;
            let core = rt.block_on(prepared_tun.start_multi_tun_with_overrides(specs))?;
            let bound_listener_addrs = core.listener_addrs().to_vec().into_boxed_slice();
            let bound_api_addrs = core.api_listener_addrs().to_vec().into_boxed_slice();
            Ok((
                rt,
                core,
                bound_listener_addrs,
                bound_api_addrs,
                host_meta,
                log_runtime,
            ))
        })();

        match start_res {
            Ok((
                rt,
                core,
                bound_listener_addrs,
                bound_api_addrs,
                host_meta,
                log_runtime,
            )) => {
                owner.runtime = Some(rt);
                owner.core = Some(core);
                Ok(StartedFreeBsdSystemTun {
                    owner,
                    bound_listener_addrs,
                    bound_api_addrs,
                    host_meta,
                    log_runtime,
                })
            }
            Err(error) => {
                let cancelled = cancellation.is_cancelled();
                if error.kind() != io::ErrorKind::Interrupted || !cancelled {
                    crate::log_runtime::emit_global_runtime_warn(
                        "tun.freebsd",
                        &format!("FreeBSD TUN startup failed: {error}"),
                    );
                }
                Err(crate::tun_hooks::SystemTunStartFailure::roll_back_io(
                    &error,
                    cancelled,
                    || owner.shutdown(),
                ))
            }
        }
    }
}

impl FreeBsdSystemTunOwner {
    pub fn is_finished(&self) -> bool {
        self.core.as_ref().is_some_and(|c| c.is_finished())
    }

    pub fn request_stop(&self) {
        if let Some(core) = &self.core {
            core.request_stop();
        }
    }

    fn execute_4_step_teardown(&mut self) -> bool {
        let mut clean = true;
        if let Some(mut pac) = self.pac_server.take() {
            pac.shutdown();
        }
        let steps = std::mem::take(&mut self.teardown_steps);
        // Phases 1..=3 run BEFORE closing hold_files (/dev/tunN stays open while deleting capture routes).
        for phase in [
            FreeBsdTeardownPhase::RemoveDns,
            FreeBsdTeardownPhase::DeleteCaptureRoutesWhileTunOpen,
            FreeBsdTeardownPhase::DeleteOwnedEscapeRoutes,
        ] {
            for step in steps.iter().filter(|s| s.phase == phase) {
                if let Err(err) = run_freebsd_cmd(&step.program, &step.args, step.stdin.as_deref())
                {
                    eprintln!("WARN [freebsd-tun] teardown {:?} failed: {err}", step.phase);
                    clean = false;
                }
            }
        }
        // Phase 4: Close TUN fds first, then destroy interfaces if self-built.
        self.hold_files.clear();
        for step in steps
            .iter()
            .filter(|s| s.phase == FreeBsdTeardownPhase::CloseFdAndDestroyInterface)
        {
            if let Err(err) = run_freebsd_cmd(&step.program, &step.args, step.stdin.as_deref()) {
                eprintln!("WARN [freebsd-tun] destroy failed: {err}");
                clean = false;
            }
        }
        clean
    }

    /// Stops the running FreeBSD TUN core and executes the 4-step route/DNS/interface teardown.
    ///
    /// # Errors
    ///
    /// Returns [`crate::tun_hooks::SystemTunShutdownError`] if TUN teardown or network rollback was incomplete.
    pub fn shutdown(mut self) -> Result<(), crate::tun_hooks::SystemTunShutdownError> {
        let mut clean = true;
        if let (Some(rt), Some(core)) = (self.runtime.take(), self.core.take()) {
            match rt.block_on(core.stop()) {
                Ok(report) => clean &= warn_if_tun_unclean("freebsd-tun", &report),
                Err(err) => {
                    eprintln!("WARN [freebsd-tun] TunCore stop error: {err}");
                    clean = false;
                }
            }
            rt.shutdown_timeout(Duration::from_secs(2));
        }
        clean &= self.execute_4_step_teardown();
        if clean {
            Ok(())
        } else {
            Err(crate::tun_hooks::SystemTunShutdownError)
        }
    }
}

impl Drop for FreeBsdSystemTunOwner {
    fn drop(&mut self) {
        if let Some(core) = &self.core {
            core.request_stop();
        }
        if let (Some(rt), Some(core)) = (self.runtime.take(), self.core.take()) {
            let _ = rt.block_on(core.stop());
            rt.shutdown_timeout(Duration::from_secs(2));
        }
        let _ = self.execute_4_step_teardown();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use weneed_config_adapter::{TunHostPlatform, parse_native_config_json_for_platform};

    #[test]
    fn freebsd_tun_preflight_checks_only_managed_device_names() {
        let prepare = |mut settings: serde_json::Value| {
            settings["platform"] = serde_json::json!({
                "freebsd": {"escapeRoutingTable": 0}
            });
            let cfg = serde_json::json!({
                "general": {"schema": {"major": 1, "minor": 0}},
                "inbound": [{"tag": "fb", "protocol": "tun", "settings": settings}],
                "outbound": [{"tag": "d", "protocol": "direct"}],
                "route": {"final": "d"}
            });
            let plan = parse_native_config_json_for_platform(
                &cfg.to_string(),
                None,
                TunHostPlatform::FreeBsd,
            )
            .unwrap();
            prepare_freebsd_tun_core_parts(
                plan,
                PlatformNetwork::default(),
                &FreeBsdSystemTunOptions::new(),
                Arc::new(crate::tun_hooks::mock_host::MockSystemTunHost),
            )
        };
        let managed = |name: &str| {
            serde_json::json!({
                "address": ["172.19.0.1/30"],
                "interfaceName": name
            })
        };
        assert!(matches!(
            prepare(managed("office tunnel")),
            Err(SystemTunPrepareError::Platform(
                "FreeBSD TUN interfaceName must be tun<N>"
            ))
        ));
        prepare(managed("tun12")).expect("prepare managed TUN with a valid name");
        assert!(
            prepare(serde_json::json!({"interfaceName": "weneed0", "fileDescriptor": 7})).is_ok()
        );
        // Preflight does not check the registry. A cold open still needs a device-node name.
        assert!(
            prepare(serde_json::json!({"interfaceName": "weneed0", "externalDevice": true}))
                .is_ok()
        );
        assert!(validate_freebsd_tun_name(Some("weneed0")).is_err());
    }

    #[test]
    fn freebsd_multi_tun_aliases_strict_route_and_unlimited_udp_prepare_cleanly() {
        let cfg = serde_json::json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "dns": {
                "resolvers": [{"tag": "local", "type": "hosts", "settings": {"entries": {"a.test": ["127.0.0.1"]}}}],
                "final": "local"
            },
            "inbound": [
                {
                    "tag": "fb-1",
                    "protocol": "tun",
                    "settings": {
                        "interfaceName": "tun10",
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
                            "autoDetectInterface": false
                        },
                        "platform": {
                            "freebsd": {
                                "escapeRoutingTable": 0
                            },
                            "httpProxy": {
                                "enabled": true,
                                "address": "127.0.0.1",
                                "port": 8888,
                                "matchDomains": ["corp.example"]
                            }
                        }
                    }
                },
                {
                    "tag": "fb-2",
                    "protocol": "tun",
                    "settings": {
                        "interfaceName": "tun11",
                        "address": ["172.20.0.1/30"],
                        "mtu": 1400,
                        "stack": "smoltcp",
                        "dns": {"mode": "disabled"},
                        "route": {
                            "autoRoute": false,
                            "autoDetectInterface": false
                        },
                        "platform": {
                            "freebsd": {
                                "escapeRoutingTable": 0
                            }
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
            TunHostPlatform::FreeBsd,
        )
        .expect("valid FreeBSD multi-TUN config");
        let prep = prepare_freebsd_tun_core_parts(
            plan,
            PlatformNetwork::default(),
            &FreeBsdSystemTunOptions::new(),
            Arc::new(crate::tun_hooks::mock_host::MockSystemTunHost),
        )
        .expect("prepare_freebsd_tun_core_parts should succeed");
        assert!(prep.system_proxy.is_none());
        assert!(prep.prepared.pac_proxy.is_some());
        assert_eq!(prep.prepared.devices.len(), 2);
        assert!(prep.prepared.devices[0].tun.route().auto_route());
        assert!(!prep.prepared.devices[1].tun.route().auto_route());
        assert_eq!(prep.prepared.devices[0].udp_config.idle_timeout, Duration::ZERO);
        assert_eq!(prep.prepared.devices[0].udp_config.max_sessions, 0);

        let fib_plan = build_freebsd_fib_plan(
            &prep.prepared.devices[0].tun,
            "tun10",
            &FreeBsdHostFibState {
                escape_v4_gateway: Some("192.0.2.1".to_owned()),
                ..FreeBsdHostFibState::default()
            },
        )
        .unwrap();
        let aliased = with_freebsd_ifconfig_aliases("tun10", fib_plan.setup_commands);
        let inet_cmds: Vec<_> = aliased
            .iter()
            .filter(|(p, a, _)| p == "/sbin/ifconfig" && a.get(1).map(String::as_str) == Some("inet"))
            .collect();
        assert_eq!(inet_cmds.len(), 2);
        assert_ne!(inet_cmds[0].1.last().map(String::as_str), Some("alias"));
        assert_eq!(inet_cmds[1].1.last().map(String::as_str), Some("alias"));

        let inet6_addr_cmds: Vec<_> = aliased
            .iter()
            .filter(|(p, a, _)| {
                p == "/sbin/ifconfig"
                    && a.get(1).map(String::as_str) == Some("inet6")
                    && a.get(2).map(String::as_str) != Some("-ifdisabled")
            })
            .collect();
        assert_eq!(inet6_addr_cmds.len(), 2);
        assert_ne!(inet6_addr_cmds[0].1.last().map(String::as_str), Some("alias"));
        assert_eq!(inet6_addr_cmds[1].1.last().map(String::as_str), Some("alias"));

        let strict_linux_cfg = serde_json::json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "strict-v4-only",
                "protocol": "tun",
                "settings": {
                    "interfaceName": "tun12",
                    "address": ["172.21.0.1/30"],
                    "mtu": 1400,
                    "stack": "weneed",
                    "route": {
                        "autoRoute": true,
                        "autoDetectInterface": false,
                        "strictRoute": true
                    }
                }
            }],
            "outbound": [{"tag": "d", "protocol": "direct"}],
            "route": {"final": "d"}
        });
        let strict_plan = parse_native_config_json_for_platform(
            &strict_linux_cfg.to_string(),
            None,
            TunHostPlatform::Linux,
        )
        .unwrap();
        let mut strict_setup = Vec::new();
        let mut strict_teardown = Vec::new();
        append_freebsd_strict_route_commands(
            strict_plan.tun().unwrap(),
            0,
            &mut strict_setup,
            &mut strict_teardown,
        );
        assert_eq!(strict_setup.len(), 2);
        assert!(strict_setup.iter().all(|(_, a, _)| a.contains(&"-blackhole".to_owned())));
        assert_eq!(strict_teardown.len(), 2);
    }
}
