#![forbid(unsafe_code)]
// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause


//! Safe macOS Darwin `utun` & embedded iOS `PacketFlow` lifecycle runtime
//! (`PiHeaderFlavor::Darwin`, multi-TUN, multi-CIDR `ifconfig` aliases, `/sbin/route`, `scutil`).

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::fs::File;
use std::io::{self, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::fs::MetadataExt;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use weneed_config_adapter::{
    CoreConfigPlan, NativeSystemProxyPlan, NativeTunDnsMode, NativeTunPlan,
};
use weneed_network_source::darwin::{
    detect_default_darwin_interface, dup_fd_cloexec, get_darwin_interface_mtu, open_utun_device,
    query_darwin_interfaces, query_utun_ifname, set_fd_nonblocking,
};
use weneed_reality_server_flight::CancellationToken;
use weneed_tun_tcp::ios_packet_flow::{
    IosPacketFlowHandoff, PacketFlowAttachResult, record_ios_packet_flow_runtime_handoff,
    take_or_attach_ios_packet_flow,
};
use weneed_tun_tcp::{
    PacketIo, PiFramedPacketIo, PiHeaderFlavor, TunInterfaceAddresses,
    choose_point_to_point_peer_ipv4,
};

use crate::tun_core::{
    ResolvedTunPacProxy, TunDeviceRuntimeOverrides, TunDeviceRuntimeSpec, TunLoopbackPacServer,
    build_tun_http_proxy_pac_script, resolve_tun_http_proxy_and_pac,
};
use crate::tun_device_verify::{
    ObservedTunInterface, TunDuplicateDeviceTracker, resolve_darwin_fd_pi_flavor,
    verify_and_readback_existing_tun_interface, verify_fd_ifname,
};
use crate::tun_hooks::{
    PreparedSystemTunCore, StartedSystemTunCore, SystemTunCoreHost, SystemTunPrepareError,
    SystemTunStartError,
};
use crate::tun_udp::TunUdpConfig;
use crate::unix_tun_helpers::{
    FakeIpRanges, FdPacketIo, build_tun_tcp_config, build_tun_udp_config, check_fake_ip_v4_overlap,
    check_fake_ip_v6_overlap, collect_fake_ip_ranges, compute_unix_tun_routes, tun_dns_config_for,
    warn_if_tun_unclean,
};
use crate::PlatformNetwork;

/// Host options controlling macOS `utun` system lifecycle.
#[derive(Clone, Debug, Default)]
pub struct DarwinSystemTunOptions {
    _private: (),
}

impl DarwinSystemTunOptions {
    #[must_use]
    pub const fn new() -> Self {
        Self { _private: () }
    }
}

pub struct PreparedDarwinSystemTunOutput<M> {
    pub prepared: PreparedDarwinSystemTun<M>,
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

type LazyDarwinTunBuilder<M> = Box<
    dyn FnOnce(
            PlatformNetwork,
            Option<(TunInterfaceAddresses, u16)>,
        ) -> Result<Box<dyn PreparedSystemTunCore<M>>, String>
        + Send,
>;

struct PreparedDarwinTunDevice {
    tun: NativeTunPlan,
    managed_unit: Option<u16>,
    udp_config: TunUdpConfig,
    tcp_config: weneed_tun_tcp::TunTcpConfig,
    dns_config: crate::tun_dns::TunDnsConfig,
}

pub struct PreparedDarwinSystemTun<M> {
    devices: Vec<PreparedDarwinTunDevice>,
    platform: PlatformNetwork,
    fake_ip_ranges: FakeIpRanges,
    pac_proxy: Option<ResolvedTunPacProxy>,
    builder: LazyDarwinTunBuilder<M>,
}

pub type StartedDarwinSystemTun<M> = crate::tun_hooks::StartedSystemTun<M, DarwinSystemTunOwner>;

struct DarwinRollbackCmd {
    program: &'static str,
    args: Vec<String>,
    stdin: Option<String>,
}

pub struct DarwinSystemTunOwner {
    runtime: Option<tokio::runtime::Runtime>,
    core: Option<Box<dyn StartedSystemTunCore>>,
    pac_server: Option<TunLoopbackPacServer>,
    rollback_cmds: Vec<DarwinRollbackCmd>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
struct PlannedDarwinRoutes {
    v4_if: Vec<String>,
    v6_if: Vec<String>,
    v4_reject: Vec<String>,
    v6_reject: Vec<String>,
}

fn darwin_dns_mode_str(mode: NativeTunDnsMode) -> &'static str {
    match mode {
        NativeTunDnsMode::Disabled => "disabled",
        NativeTunDnsMode::Native => "native",
        NativeTunDnsMode::SystemAndHijack => "systemAndHijack",
        NativeTunDnsMode::HijackOnly => "hijackOnly",
    }
}

/// Attaches the embedded iOS `PacketFlow` channel, reconciles host vs config
/// interface prefixes, and records the atomic `IosPacketFlowHandoff`.
pub(crate) fn resolve_ios_packet_flow_device(
    tun: &NativeTunPlan,
) -> io::Result<PacketFlowAttachResult> {
    if !tun.is_ios_embedded_packet_flow() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "resolve_ios_packet_flow_device requires an embedded iOS PacketFlow TUN plan",
        ));
    }
    tun.validate_ios_packet_flow()
        .map_err(|msg| io::Error::new(io::ErrorKind::InvalidInput, msg))?;

    let (flow_io, host_v4, host_v6) = take_or_attach_ios_packet_flow(tun.tag())?;
    let cfg_v4 = tun.ipv4_addresses();
    let cfg_v6 = tun.ipv6_addresses();
    let (resolved_v4, resolved_v6) = if (cfg_v4.is_empty() && cfg_v6.is_empty())
        || (cfg_v4 == host_v4.as_slice() && cfg_v6 == host_v6.as_slice())
    {
        (host_v4, host_v6)
    } else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "iOS PacketFlow host interface addresses do not match configured TUN address list",
        ));
    };

    let total_prefixes = resolved_v4.len() + resolved_v6.len();
    if total_prefixes == 0 {
        return Err(io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            "iOS PacketFlow interface has no resolved IPv4 or IPv6 address",
        ));
    }
    if total_prefixes > 8 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "iOS PacketFlow interface exceeds 8-prefix limit",
        ));
    }
    let flow_mtu = u16::try_from(flow_io.mtu())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "PacketFlow MTU overflows u16"))?;
    if tun.mtu_explicit() && flow_mtu != tun.mtu() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "iOS PacketFlow host MTU {flow_mtu} disagrees with configured MTU {}",
                tun.mtu()
            ),
        ));
    }
    if !resolved_v6.is_empty() && flow_mtu < 1280 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "iOS PacketFlow with IPv6 requires MTU >= 1280",
        ));
    }

    let dns_host_routes = tun
        .published_dns_ips()
        .iter()
        .map(|ip| match ip {
            IpAddr::V4(v4) => format!("{v4}/32"),
            IpAddr::V6(v6) => format!("{v6}/128"),
        })
        .collect();
    let handoff = IosPacketFlowHandoff {
        tag: tun.tag().to_owned(),
        ipv4_addresses: resolved_v4.clone(),
        ipv6_addresses: resolved_v6.clone(),
        mtu: flow_mtu,
        dns_mode: darwin_dns_mode_str(tun.dns_mode()).to_owned(),
        published_dns_ips: tun.published_dns_ips().to_vec(),
        dns_host_routes,
        http_proxy_endpoint: tun.platform_http_proxy().map(NativeSystemProxyPlan::endpoint),
        http_proxy_match_domains: tun
            .platform_http_proxy_match_domains()
            .unwrap_or(&[])
            .to_vec(),
        http_proxy_bypass_domains: tun
            .platform_http_proxy_bypass_domains()
            .unwrap_or(&[])
            .to_vec(),
    };
    record_ios_packet_flow_runtime_handoff(tun.tag(), handoff)?;
    Ok((flow_io, resolved_v4, resolved_v6))
}

fn plan_darwin_routes(
    tun: &NativeTunPlan,
    v4_addrs: &[(Ipv4Addr, u8)],
    v6_addrs: &[(Ipv6Addr, u8)],
    allow_unloaded_live: bool,
) -> io::Result<PlannedDarwinRoutes> {
    let base = compute_unix_tun_routes(
        tun,
        v4_addrs.first().copied(),
        v6_addrs.first().copied(),
        allow_unloaded_live,
    )
    .map_err(|err| io::Error::other(err.to_string()))?;

    let mut out = PlannedDarwinRoutes::default();
    let strict = tun.route().auto_route() && tun.route().strict_route();
    for cidr in base.v4 {
        let is_lower_half = cidr == "0.0.0.0/1";
        let is_upper_half = cidr == "128.0.0.0/1";
        out.v4_if.push(cidr);
        if strict {
            if is_lower_half {
                out.v4_if.push("0.0.0.0/2".to_owned());
                out.v4_if.push("64.0.0.0/2".to_owned());
            } else if is_upper_half {
                out.v4_if.push("128.0.0.0/2".to_owned());
                out.v4_if.push("192.0.0.0/2".to_owned());
            }
        }
    }
    for cidr in base.v6 {
        let is_lower_half = cidr == "::/1";
        let is_upper_half = cidr == "8000::/1";
        out.v6_if.push(cidr);
        if strict {
            if is_lower_half {
                out.v6_if.push("::/2".to_owned());
                out.v6_if.push("4000::/2".to_owned());
            } else if is_upper_half {
                out.v6_if.push("8000::/2".to_owned());
                out.v6_if.push("c000::/2".to_owned());
            }
        }
    }
    if strict {
        if v4_addrs.is_empty() {
            out.v4_reject.push("0.0.0.0/1".to_owned());
            out.v4_reject.push("128.0.0.0/1".to_owned());
        }
        if v6_addrs.is_empty() {
            out.v6_reject.push("::/1".to_owned());
            out.v6_reject.push("8000::/1".to_owned());
        }
    }
    Ok(out)
}

fn build_darwin_scutil_dns_script(
    ifname: &str,
    dns_ips: &[IpAddr],
    match_domains: &[String],
) -> String {
    let mut script = format!(
        "d.init\nd.add ServerAddresses * {}\n",
        dns_ips
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(" ")
    );
    if !match_domains.is_empty() {
        let _ = writeln!(
            script,
            "d.add SupplementalMatchDomains * {}",
            match_domains.join(" ")
        );
    }
    let _ = writeln!(script, "set State:/Network/Service/weneed-{ifname}/DNS\nquit");
    script
}

fn build_darwin_scutil_proxies_script(
    ifname: &str,
    pac_url: &str,
    bypass_domains: &[String],
) -> String {
    let mut script = format!(
        "d.init\nd.add ProxyAutoConfigEnable # 1\nd.add ProxyAutoConfigURLString {pac_url}\n"
    );
    if !bypass_domains.is_empty() {
        let _ = writeln!(
            script,
            "d.add ExceptionsList * {}",
            bypass_domains.join(" ")
        );
    }
    let _ = writeln!(script, "set State:/Network/Service/weneed-{ifname}/Proxies\nquit");
    script
}

/// Validates and prepares Darwin system-TUN core runtime components prior to opening `utun` devices.
///
/// # Errors
///
/// Returns [`SystemTunPrepareError`] if the TUN configuration, routes, DNS settings, or host dry-run fails.
#[allow(
    clippy::too_many_lines,
    reason = "validates multi-TUN Darwin configuration, addresses, routes, and host dry-run in one transaction"
)]
pub fn prepare_darwin_tun_core_parts<M, E>(
    config: CoreConfigPlan,
    platform: PlatformNetwork,
    _options: &DarwinSystemTunOptions,
    host: Arc<dyn SystemTunCoreHost<M, E>>,
) -> Result<PreparedDarwinSystemTunOutput<M>, SystemTunPrepareError<E>>
where
    M: Send + Sync + 'static,
    E: std::fmt::Display + 'static,
{
    let tuns = config.tuns();
    if tuns.is_empty() || tuns.len() > 16 {
        return Err(SystemTunPrepareError::Platform(
            "Darwin TUN requires between 1 and 16 TUN inbounds",
        ));
    }
    weneed_config_adapter::TunHostPlatform::MacOs
        .validate_tun_domain(tuns)
        .map_err(SystemTunPrepareError::Platform)?;

    let fake_ip_ranges = collect_fake_ip_ranges(&config);
    let has_dns = config.dns().is_some();
    let mut seen_fds = BTreeSet::new();
    let mut seen_ifnames = BTreeSet::new();
    let mut devices = Vec::with_capacity(tuns.len());

    for tun in tuns {
        if tun.external_device() {
            return Err(SystemTunPrepareError::Platform(
                "Darwin TUN does not support externalDevice",
            ));
        }
        if tun.ipv4_addresses().len() + tun.ipv6_addresses().len() > 8 {
            return Err(SystemTunPrepareError::Platform(
                "Darwin TUN accepts at most 8 address prefixes per TUN inbound",
            ));
        }
        if tun.is_ios_embedded_packet_flow() {
            tun.validate_ios_packet_flow()
                .map_err(SystemTunPrepareError::Platform)?;
        } else if tun.ipv4_addresses().is_empty()
            && tun.ipv6_addresses().is_empty()
            && tun.file_descriptor().is_none()
        {
            return Err(SystemTunPrepareError::Platform(
                "Darwin TUN requires at least one IPv4 or IPv6 address",
            ));
        }
        if let Some(fd) = tun.file_descriptor()
            && !seen_fds.insert(fd)
        {
            return Err(SystemTunPrepareError::Platform(
                "Darwin TUN fileDescriptor cannot be reused across multiple TUN inbounds",
            ));
        }
        let managed_unit = tun.darwin_managed_unit().map_err(SystemTunPrepareError::Platform)?;
        if let Some(ifname) = tun.interface_name()
            && !seen_ifnames.insert(ifname.to_owned())
        {
            return Err(SystemTunPrepareError::Platform(
                "Darwin TUN interfaceName must be unique across TUN inbounds",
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
        if !tun.is_ios_embedded_packet_flow() {
            let _ = compute_unix_tun_routes(
                tun,
                tun.ipv4_addresses().first().copied(),
                tun.ipv6_addresses().first().copied(),
                true,
            )
            .map_err(|_| SystemTunPrepareError::Platform("Darwin TUN routes could not be planned"))?;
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
        devices.push(PreparedDarwinTunDevice {
            tun: tun.clone(),
            managed_unit,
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
    let builder: LazyDarwinTunBuilder<M> = Box::new(move |runtime_platform, runtime_geometry| {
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

    Ok(PreparedDarwinSystemTunOutput {
        prepared: PreparedDarwinSystemTun {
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

fn run_darwin_cmd(program: &str, args: &[&str], stdin_data: Option<&str>) -> io::Result<()> {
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

type DarwinStartParts<M> = (
    tokio::runtime::Runtime,
    Box<dyn StartedSystemTunCore>,
    Box<[SocketAddr]>,
    Box<[SocketAddr]>,
    M,
    Arc<crate::LogRuntime>,
);

impl<M: Send + 'static> PreparedDarwinSystemTun<M> {
    /// Opens the prepared Darwin `utun` / `PacketFlow` devices, applies routes/DNS/PAC, and starts the core.
    ///
    /// # Errors
    ///
    /// Returns the cancellation or I/O cause and, if ownership was acquired,
    /// the outcome of the synchronous rollback attempt.
    #[allow(
        clippy::too_many_lines,
        reason = "transacted Darwin utun startup keeps rollback commands paired with every OS mutation"
    )]
    pub fn start(
        self,
        cancellation: &CancellationToken,
    ) -> Result<StartedDarwinSystemTun<M>, crate::tun_hooks::SystemTunStartFailure> {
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

        let mut owner = DarwinSystemTunOwner {
            runtime: None,
            core: None,
            pac_server: None,
            rollback_cmds: Vec::new(),
        };

        let start_res: io::Result<DarwinStartParts<M>> = (|| {
            let mut specs = Vec::with_capacity(devices.len());
            let mut primary_scutil_ifname: Option<String> = None;
            let mut dup_tracker = TunDuplicateDeviceTracker::default();

            for (dev_idx, dev) in devices.into_iter().enumerate() {
                if cancellation.is_cancelled() {
                    return Err(io::Error::new(
                        io::ErrorKind::Interrupted,
                        "startup cancelled",
                    ));
                }
                let tun = dev.tun;
                if tun.is_ios_embedded_packet_flow() {
                    let (flow_io, resolved_v4, resolved_v6) =
                        resolve_ios_packet_flow_device(&tun)?;
                    let flow_mtu = u16::try_from(flow_io.mtu()).map_err(|_| {
                        io::Error::new(io::ErrorKind::InvalidInput, "PacketFlow MTU overflows u16")
                    })?;
                    specs.push((
                        TunDeviceRuntimeSpec {
                            io: Box::new(flow_io),
                            tun,
                            tcp_config: dev.tcp_config,
                            udp_config: dev.udp_config,
                            dns_config: dev.dns_config,
                        },
                        TunDeviceRuntimeOverrides {
                            runtime_ipv4_addresses: Some(resolved_v4),
                            runtime_ipv6_addresses: Some(resolved_v6),
                            runtime_mtu: Some(flow_mtu),
                        },
                    ));
                    continue;
                }

                let (fd, actual_ifname, actual_v4, actual_v6, actual_mtu, is_self_built, pi_flavor) =
                    if let Some(raw_u32) = tun.file_descriptor() {
                        let raw_fd = RawFd::try_from(raw_u32).map_err(|_| {
                            io::Error::new(io::ErrorKind::InvalidInput, "Darwin FD overflow")
                        })?;
                        let dup_fd = dup_fd_cloexec(raw_fd, 3)?;
                        set_fd_nonblocking(dup_fd.as_raw_fd(), true)?;
                        let detected_utun = query_utun_ifname(dup_fd.as_raw_fd())?;
                        let flavor = resolve_darwin_fd_pi_flavor(
                            tun.darwin().and_then(|d| d.packet_information),
                            detected_utun.as_deref(),
                        );
                        if let Some(kernel_ifname) = detected_utun {
                            verify_fd_ifname("Darwin", tun.interface_name(), &kernel_ifname)?;
                            let ifaces = query_darwin_interfaces()?;
                            let observed = ifaces.iter().find(|i| i.name == kernel_ifname).map(|i| {
                                ObservedTunInterface {
                                    name: i.name.as_str(),
                                    is_up: i.is_up(),
                                    mtu: get_darwin_interface_mtu(&kernel_ifname).ok(),
                                    addresses: i
                                        .addresses
                                        .iter()
                                        .map(|a| (a.addr, a.prefix_len))
                                        .collect(),
                                }
                            });
                            let (v4, v6, mtu) = verify_and_readback_existing_tun_interface(
                                "Darwin",
                                observed.as_ref(),
                                &kernel_ifname,
                                &tun,
                                &fake_ip_ranges.v4,
                                &fake_ip_ranges.v6,
                                false,
                            )?;
                            (dup_fd, kernel_ifname, v4, v6, mtu, false, flavor)
                        } else if cfg!(target_os = "ios") {
                            if tun.ipv4_addresses().is_empty() && tun.ipv6_addresses().is_empty() {
                                return Err(io::Error::new(
                                    io::ErrorKind::InvalidInput,
                                    "iOS non-utun fileDescriptor requires explicit TUN address",
                                ));
                            }
                            let fallback_name = format!("utun-fd-{dev_idx}");
                            let ifname = tun
                                .interface_name()
                                .unwrap_or(fallback_name.as_str())
                                .to_owned();
                            (
                                dup_fd,
                                ifname,
                                tun.ipv4_addresses().to_vec(),
                                tun.ipv6_addresses().to_vec(),
                                tun.mtu(),
                                false,
                                flavor,
                            )
                        } else {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidInput,
                                "Darwin TUN fileDescriptor is not a kernel utun socket (UTUN_OPT_IFNAME failed)",
                            ));
                        }
                    } else {
                        let (fd, assigned) = open_utun_device(dev.managed_unit.map(u32::from))?;
                        (
                            fd,
                            assigned,
                            tun.ipv4_addresses().to_vec(),
                            tun.ipv6_addresses().to_vec(),
                            tun.mtu(),
                            true,
                            PiHeaderFlavor::Darwin,
                        )
                    };

                if tun.route().auto_detect_interface() {
                    let want_v4 = !actual_v4.is_empty();
                    let want_v6 = !actual_v6.is_empty();
                    if want_v4 && detect_default_darwin_interface(false)?.is_none() {
                        return Err(io::Error::new(
                            io::ErrorKind::NotFound,
                            "autoDetectInterface enabled on Darwin but no default IPv4 route exists",
                        ));
                    }
                    if want_v6 && detect_default_darwin_interface(true)?.is_none() && !want_v4 {
                        return Err(io::Error::new(
                            io::ErrorKind::NotFound,
                            "autoDetectInterface enabled on Darwin but no default route exists",
                        ));
                    }
                }

                if primary_scutil_ifname.is_none() {
                    primary_scutil_ifname = Some(actual_ifname.clone());
                }

                let tun_file = File::from(fd);
                let dev_ino = tun_file.metadata().ok().map(|m| (m.dev(), m.ino()));
                dup_tracker.register("Darwin", None, &actual_ifname, dev_ino)?;
                if is_self_built {
                    for (addr_idx, &(ip4, plen4)) in actual_v4.iter().enumerate() {
                        let peer = choose_point_to_point_peer_ipv4(
                            ip4,
                            plen4,
                            &dev.tcp_config.loopback_ipv4,
                        )
                        .unwrap_or(ip4);
                        let mask = if plen4 == 0 {
                            Ipv4Addr::UNSPECIFIED
                        } else {
                            Ipv4Addr::from(!0_u32 << (32 - u32::from(plen4)))
                        };
                        let ip4_s = ip4.to_string();
                        let peer_s = peer.to_string();
                        let mask_s = mask.to_string();
                        if addr_idx == 0 {
                            run_darwin_cmd(
                                "/sbin/ifconfig",
                                &[&actual_ifname, "inet", &ip4_s, &peer_s, "netmask", &mask_s, "up"],
                                None,
                            )?;
                        } else {
                            run_darwin_cmd(
                                "/sbin/ifconfig",
                                &[
                                    &actual_ifname,
                                    "inet",
                                    &ip4_s,
                                    &peer_s,
                                    "netmask",
                                    &mask_s,
                                    "alias",
                                ],
                                None,
                            )?;
                        }
                    }
                    for (addr_idx, &(ip6, plen6)) in actual_v6.iter().enumerate() {
                        let ip6_s = ip6.to_string();
                        let plen6_s = plen6.to_string();
                        if addr_idx == 0 {
                            run_darwin_cmd(
                                "/sbin/ifconfig",
                                &[&actual_ifname, "inet6", &ip6_s, "prefixlen", &plen6_s, "up"],
                                None,
                            )?;
                        } else {
                            run_darwin_cmd(
                                "/sbin/ifconfig",
                                &[
                                    &actual_ifname,
                                    "inet6",
                                    &ip6_s,
                                    "prefixlen",
                                    &plen6_s,
                                    "alias",
                                ],
                                None,
                            )?;
                        }
                    }
                    let mtu_s = actual_mtu.to_string();
                    run_darwin_cmd(
                        "/sbin/ifconfig",
                        &[&actual_ifname, "mtu", &mtu_s, "up"],
                        None,
                    )?;
                    let ifaces = query_darwin_interfaces()?;
                    if !ifaces
                        .iter()
                        .any(|i| i.name == actual_ifname && i.is_up())
                    {
                        return Err(io::Error::new(
                            io::ErrorKind::NotConnected,
                            format!("Darwin TUN interface {actual_ifname} is not UP after ifconfig"),
                        ));
                    }
                }

                if tun.route().auto_route() {
                    let planned = plan_darwin_routes(&tun, &actual_v4, &actual_v6, false)?;
                    for cidr in &planned.v4_if {
                        run_darwin_cmd(
                            "/sbin/route",
                            &["-n", "add", "-inet", cidr, "-interface", &actual_ifname],
                            None,
                        )?;
                        owner.rollback_cmds.push(DarwinRollbackCmd {
                            program: "/sbin/route",
                            args: vec![
                                "-n".to_owned(),
                                "delete".to_owned(),
                                "-inet".to_owned(),
                                cidr.clone(),
                            ],
                            stdin: None,
                        });
                    }
                    for cidr in &planned.v6_if {
                        run_darwin_cmd(
                            "/sbin/route",
                            &["-n", "add", "-inet6", cidr, "-interface", &actual_ifname],
                            None,
                        )?;
                        owner.rollback_cmds.push(DarwinRollbackCmd {
                            program: "/sbin/route",
                            args: vec![
                                "-n".to_owned(),
                                "delete".to_owned(),
                                "-inet6".to_owned(),
                                cidr.clone(),
                            ],
                            stdin: None,
                        });
                    }
                    for cidr in &planned.v4_reject {
                        run_darwin_cmd(
                            "/sbin/route",
                            &["-n", "add", "-inet", cidr, "127.0.0.1", "-reject"],
                            None,
                        )?;
                        owner.rollback_cmds.push(DarwinRollbackCmd {
                            program: "/sbin/route",
                            args: vec![
                                "-n".to_owned(),
                                "delete".to_owned(),
                                "-inet".to_owned(),
                                cidr.clone(),
                            ],
                            stdin: None,
                        });
                    }
                    for cidr in &planned.v6_reject {
                        run_darwin_cmd(
                            "/sbin/route",
                            &["-n", "add", "-inet6", cidr, "::1", "-reject"],
                            None,
                        )?;
                        owner.rollback_cmds.push(DarwinRollbackCmd {
                            program: "/sbin/route",
                            args: vec![
                                "-n".to_owned(),
                                "delete".to_owned(),
                                "-inet6".to_owned(),
                                cidr.clone(),
                            ],
                            stdin: None,
                        });
                    }
                }

                if matches!(
                    tun.dns_mode(),
                    NativeTunDnsMode::Native | NativeTunDnsMode::SystemAndHijack
                ) && !tun.published_dns_ips().is_empty()
                {
                    let match_domains = if tun.route().auto_route() {
                        &[]
                    } else {
                        tun.platform_http_proxy_match_domains().unwrap_or(&[])
                    };
                    let script = build_darwin_scutil_dns_script(
                        &actual_ifname,
                        tun.published_dns_ips(),
                        match_domains,
                    );
                    run_darwin_cmd("/usr/sbin/scutil", &[], Some(&script))?;
                    owner.rollback_cmds.push(DarwinRollbackCmd {
                        program: "/usr/sbin/scutil",
                        args: Vec::new(),
                        stdin: Some(format!(
                            "remove State:/Network/Service/weneed-{actual_ifname}/DNS\nquit\n"
                        )),
                    });
                }

                let raw_io = FdPacketIo::new(tun_file, usize::from(actual_mtu), "Darwin utun");
                let boxed_io: Box<dyn PacketIo> = match pi_flavor {
                    PiHeaderFlavor::None => Box::new(raw_io),
                    _ => Box::new(PiFramedPacketIo::new(raw_io, pi_flavor)),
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
                let pac_server = TunLoopbackPacServer::start(pac_script)?;
                let pac_url = pac_server.url().to_owned();
                owner.pac_server = Some(pac_server);
                if let Some(ref svc_ifname) = primary_scutil_ifname {
                    let script = build_darwin_scutil_proxies_script(
                        svc_ifname,
                        &pac_url,
                        &bypass_domains,
                    );
                    run_darwin_cmd("/usr/sbin/scutil", &[], Some(&script))?;
                    owner.rollback_cmds.push(DarwinRollbackCmd {
                        program: "/usr/sbin/scutil",
                        args: Vec::new(),
                        stdin: Some(format!(
                            "remove State:/Network/Service/weneed-{svc_ifname}/Proxies\nquit\n"
                        )),
                    });
                }
            }

            let prepared_tun = builder(platform, None).map_err(io::Error::other)?;
            let live_meta = prepared_tun.planned_meta();
            let host_meta = live_meta.host_meta;
            let log_runtime = live_meta.log_runtime;

            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .thread_name("weneed-darwin-tun")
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
                Ok(StartedDarwinSystemTun {
                    owner,
                    bound_listener_addrs,
                    bound_api_addrs,
                    host_meta,
                    log_runtime,
                })
            }
            Err(error) => Err(crate::tun_hooks::SystemTunStartFailure::roll_back_io(
                &error,
                cancellation.is_cancelled(),
                || owner.shutdown(),
            )),
        }
    }
}

impl DarwinSystemTunOwner {
    pub fn is_finished(&self) -> bool {
        self.core.as_ref().is_some_and(|c| c.is_finished())
    }

    pub fn request_stop(&self) {
        if let Some(core) = &self.core {
            core.request_stop();
        }
    }

    /// Stops the running macOS TUN core and rolls back routes/DNS/PAC state.
    ///
    /// # Errors
    ///
    /// Returns [`crate::tun_hooks::SystemTunShutdownError`] if TUN teardown or network rollback was incomplete.
    pub fn shutdown(mut self) -> Result<(), crate::tun_hooks::SystemTunShutdownError> {
        let mut clean = true;
        if let (Some(rt), Some(core)) = (self.runtime.take(), self.core.take()) {
            match rt.block_on(core.stop()) {
                Ok(report) => clean &= warn_if_tun_unclean("darwin-tun", &report),
                Err(err) => {
                    eprintln!("WARN [darwin-tun] TunCore stop error: {err}");
                    clean = false;
                }
            }
            rt.shutdown_timeout(Duration::from_secs(2));
        }
        if let Some(mut pac) = self.pac_server.take() {
            pac.shutdown();
        }
        for cmd in self.rollback_cmds.drain(..).rev() {
            let args: Vec<&str> = cmd.args.iter().map(String::as_str).collect();
            if let Err(err) = run_darwin_cmd(cmd.program, &args, cmd.stdin.as_deref()) {
                eprintln!("WARN [darwin-tun] rollback failed: {err}");
                clean = false;
            }
        }
        if clean {
            Ok(())
        } else {
            Err(crate::tun_hooks::SystemTunShutdownError)
        }
    }
}

impl Drop for DarwinSystemTunOwner {
    fn drop(&mut self) {
        if let Some(core) = &self.core {
            core.request_stop();
        }
        if let (Some(rt), Some(core)) = (self.runtime.take(), self.core.take()) {
            let _ = rt.block_on(core.stop());
            rt.shutdown_timeout(Duration::from_secs(2));
        }
        if let Some(mut pac) = self.pac_server.take() {
            pac.shutdown();
        }
        for cmd in self.rollback_cmds.drain(..).rev() {
            let args: Vec<&str> = cmd.args.iter().map(String::as_str).collect();
            let _ = run_darwin_cmd(cmd.program, &args, cmd.stdin.as_deref());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use weneed_config_adapter::{TunHostPlatform, parse_native_config_json_for_platform};
    use weneed_tun_tcp::ios_packet_flow::{
        close_ios_packet_flow, get_ios_packet_flow_handoff_json, register_ios_packet_flow,
    };

    #[test]
    fn darwin_multi_tun_multi_cidr_strict_route_and_match_domains_plan_cleanly() {
        let cfg = serde_json::json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "dns": {
                "resolvers": [{"tag": "local", "type": "hosts", "settings": {"entries": {"a.test": ["127.0.0.1"]}}}],
                "final": "local"
            },
            "inbound": [
                {
                    "tag": "darwin-1",
                    "protocol": "tun",
                    "settings": {
                        "interfaceName": "utun10",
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
                            "filtering": "addressDependent",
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
                                "matchDomains": ["corp.example", "internal.test"],
                                "bypassDomains": ["localhost", "direct.corp.example"]
                            }
                        }
                    }
                },
                {
                    "tag": "darwin-2",
                    "protocol": "tun",
                    "settings": {
                        "interfaceName": "utun11",
                        "address": ["172.20.0.1/30"],
                        "mtu": 1400,
                        "stack": "smoltcp",
                        "dns": {"mode": "disabled"},
                        "route": {
                            "autoRoute": false,
                            "autoDetectInterface": false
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
            TunHostPlatform::MacOs,
        )
        .expect("valid Darwin multi-TUN config");
        let prep = prepare_darwin_tun_core_parts(
            plan,
            PlatformNetwork::default(),
            &DarwinSystemTunOptions::new(),
            Arc::new(crate::tun_hooks::mock_host::MockSystemTunHost),
        )
        .expect("prepare_darwin_tun_core_parts should succeed");
        assert!(prep.system_proxy.is_none());
        assert!(prep.prepared.pac_proxy.is_some());
        assert_eq!(prep.prepared.devices.len(), 2);
        assert!(prep.prepared.devices[0].tun.route().auto_route());
        assert!(!prep.prepared.devices[1].tun.route().auto_route());

        let mut candidate = cfg;
        let range_error = "Darwin TUN interfaceName unit must be in 0..=32767";
        let name_error = "Darwin TUN interfaceName must be canonical utun<N>";
        for (ifname, expected) in [
            ("utun0", None),
            ("utun010", Some(name_error)),
            ("utun+10", Some(name_error)),
            ("utun32767", None),
            ("utun32768", Some(range_error)),
            ("utun4294967295", Some(range_error)),
        ] {
            candidate["inbound"][1]["settings"]["interfaceName"] = serde_json::json!(ifname);
            let plan = parse_native_config_json_for_platform(
                &candidate.to_string(),
                None,
                TunHostPlatform::MacOs,
            )
            .expect("distinct configured names parse");
            let result = prepare_darwin_tun_core_parts(
                plan,
                PlatformNetwork::default(),
                &DarwinSystemTunOptions::new(),
                Arc::new(crate::tun_hooks::mock_host::MockSystemTunHost),
            );
            assert!(match result {
                Ok(_) => expected.is_none(),
                Err(SystemTunPrepareError::Platform(msg)) => expected == Some(msg),
                Err(_) => false,
            });
        }

        let d0_routes = plan_darwin_routes(
            &prep.prepared.devices[0].tun,
            prep.prepared.devices[0].tun.ipv4_addresses(),
            prep.prepared.devices[0].tun.ipv6_addresses(),
            true,
        )
        .expect("strict dual-stack route plan");
        assert!(d0_routes.v4_if.contains(&"0.0.0.0/2".to_owned()));
        assert!(d0_routes.v4_if.contains(&"192.0.0.0/2".to_owned()));
        assert!(d0_routes.v6_if.contains(&"::/2".to_owned()));
        assert!(d0_routes.v6_if.contains(&"c000::/2".to_owned()));
        assert_eq!(d0_routes.v4_reject, [] as [String; 0]);
        assert_eq!(d0_routes.v6_reject, [] as [String; 0]);

        let d1_routes = plan_darwin_routes(
            &prep.prepared.devices[1].tun,
            prep.prepared.devices[1].tun.ipv4_addresses(),
            prep.prepared.devices[1].tun.ipv6_addresses(),
            true,
        )
        .expect("manual device route plan");
        assert_eq!(d1_routes, PlannedDarwinRoutes::default());

        let proxy_scutil = build_darwin_scutil_proxies_script(
            "utun10",
            "http://127.0.0.1:18080/proxy.pac",
            &["localhost".to_owned(), "direct.corp.example".to_owned()],
        );
        assert!(proxy_scutil.contains("ProxyAutoConfigEnable # 1"));
        assert!(proxy_scutil.contains("ProxyAutoConfigURLString http://127.0.0.1:18080/proxy.pac"));
        assert!(proxy_scutil.contains("ExceptionsList * localhost direct.corp.example"));

        let dns_scutil = build_darwin_scutil_dns_script(
            "utun10",
            &["198.18.0.2".parse().unwrap()],
            &["corp.example".to_owned()],
        );
        assert!(dns_scutil.contains("SupplementalMatchDomains * corp.example"));
    }

    #[test]
    fn darwin_strict_ipv4_owner_rejects_both_ipv6_halves() {
        let cfg = serde_json::json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "v4-only",
                "protocol": "tun",
                "settings": {
                    "interfaceName": "utun11",
                    "address": ["172.20.0.1/30"],
                    "stack": "smoltcp",
                    "dns": {"mode": "disabled"},
                    "route": {"autoRoute": true, "autoDetectInterface": false, "strictRoute": true}
                }
            }],
            "outbound": [{"tag": "d", "protocol": "direct"}],
            "route": {"final": "d"}
        });
        let plan = parse_native_config_json_for_platform(
            &cfg.to_string(),
            None,
            TunHostPlatform::MacOs,
        )
        .expect("single strict IPv4 device");
        let tun = plan.tun().expect("IPv4 route owner");
        let routes = plan_darwin_routes(tun, tun.ipv4_addresses(), tun.ipv6_addresses(), true)
            .expect("strict IPv4 route plan");
        assert_eq!(routes.v4_reject, [] as [String; 0]);
        assert_eq!(routes.v6_if, [] as [String; 0]);
        assert_eq!(routes.v6_reject, ["::/1", "8000::/1"]);
    }

    #[test]
    fn resolve_ios_packet_flow_device_reconciles_interface_addresses() {
        let host_v4 = vec![(Ipv4Addr::new(172, 19, 0, 1), 30)];
        let host_v6 = vec![("fd00:19::1".parse::<Ipv6Addr>().unwrap(), 126)];

        // 1. Config omits `address`: adopts host addresses and writes handoff.
        let tag_adopt = "ios-pf-adopt-runtime-test";
        close_ios_packet_flow(tag_adopt);
        register_ios_packet_flow(tag_adopt, 1400, host_v4.clone(), host_v6.clone()).unwrap();
        let cfg_adopt = serde_json::json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "dns": {
                "resolvers": [{"tag": "local", "type": "hosts", "settings": {"entries": {"example.test": ["127.0.0.1"]}}}],
                "final": "local"
            },
            "inbound": [{
                "tag": tag_adopt,
                "protocol": "tun",
                "settings": {
                    "mtu": 1400,
                    "stack": "weneed",
                    "dns": {"mode": "native", "addresses": ["172.19.0.2", "fd00:19::2"]},
                    "platform": {
                        "httpProxy": {
                            "enabled": true,
                            "address": "127.0.0.1",
                            "port": 8080,
                            "matchDomains": ["ios.example"]
                        }
                    }
                }
            }],
            "outbound": [{"tag": "d", "protocol": "direct"}],
            "route": {"final": "d"}
        });
        let plan_adopt = parse_native_config_json_for_platform(
            &cfg_adopt.to_string(),
            None,
            TunHostPlatform::Ios,
        )
        .unwrap();
        let (io_adopt, out_v4, out_v6) =
            resolve_ios_packet_flow_device(plan_adopt.tun().unwrap()).unwrap();
        assert_eq!(io_adopt.mtu(), 1400);
        assert_eq!(out_v4, host_v4);
        assert_eq!(out_v6, host_v6);
        let json = get_ios_packet_flow_handoff_json(tag_adopt).unwrap();
        assert!(json.contains("172.19.0.1/30"));
        assert!(json.contains("fd00:19::1/126"));
        assert!(json.contains("ios.example"));
        drop(io_adopt);
        close_ios_packet_flow(tag_adopt);

        // 2. Explicit match succeeds.
        let tag_match = "ios-pf-match-runtime-test";
        close_ios_packet_flow(tag_match);
        register_ios_packet_flow(tag_match, 1500, host_v4.clone(), Vec::new()).unwrap();
        let cfg_match = serde_json::json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": tag_match,
                "protocol": "tun",
                "settings": {"address": ["172.19.0.1/30"], "mtu": 1500}
            }],
            "outbound": [{"tag": "d", "protocol": "direct"}],
            "route": {"final": "d"}
        });
        let plan_match = parse_native_config_json_for_platform(
            &cfg_match.to_string(),
            None,
            TunHostPlatform::Ios,
        )
        .unwrap();
        let (io_match, m_v4, m_v6) =
            resolve_ios_packet_flow_device(plan_match.tun().unwrap()).unwrap();
        assert_eq!(m_v4, host_v4);
        assert_eq!(m_v6, [] as [(Ipv6Addr, u8); 0]);
        drop(io_match);
        close_ios_packet_flow(tag_match);

        // 3. Explicit mismatch is rejected.
        let tag_mismatch = "ios-pf-mismatch-runtime-test";
        close_ios_packet_flow(tag_mismatch);
        register_ios_packet_flow(tag_mismatch, 1500, host_v4, Vec::new()).unwrap();
        let cfg_mismatch = serde_json::json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": tag_mismatch,
                "protocol": "tun",
                "settings": {"address": ["172.19.9.1/30"], "mtu": 1500}
            }],
            "outbound": [{"tag": "d", "protocol": "direct"}],
            "route": {"final": "d"}
        });
        let plan_mismatch = parse_native_config_json_for_platform(
            &cfg_mismatch.to_string(),
            None,
            TunHostPlatform::Ios,
        )
        .unwrap();
        let err = resolve_ios_packet_flow_device(plan_mismatch.tun().unwrap())
            .err()
            .expect("mismatched PacketFlow address must fail");
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        close_ios_packet_flow(tag_mismatch);

        // 4. Empty host addresses with omitted config addresses are rejected.
        let tag_empty = "ios-pf-empty-runtime-test";
        close_ios_packet_flow(tag_empty);
        register_ios_packet_flow(tag_empty, 1500, Vec::new(), Vec::new()).unwrap();
        let cfg_empty = serde_json::json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{"tag": tag_empty, "protocol": "tun", "settings": {"mtu": 1500}}],
            "outbound": [{"tag": "d", "protocol": "direct"}],
            "route": {"final": "d"}
        });
        let plan_empty = parse_native_config_json_for_platform(
            &cfg_empty.to_string(),
            None,
            TunHostPlatform::Ios,
        )
        .unwrap();
        let err_empty = resolve_ios_packet_flow_device(plan_empty.tun().unwrap())
            .err()
            .expect("empty PacketFlow address must fail");
        assert_eq!(err_empty.kind(), io::ErrorKind::AddrNotAvailable);
        close_ios_packet_flow(tag_empty);
    }
}
