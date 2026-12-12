#![forbid(unsafe_code)]
// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause


//! Safe Android VPN TUN runtime (`fileDescriptor` from `VpnService.Builder.establish()` + `protectPath`,
//! multi-TUN, multi-CIDR, unlimited `udpNat` / `udpTimeoutSecs`, `httpProxy` PAC & handoff metadata).

use std::collections::BTreeSet;
use std::fs::File;
use std::io;
#[cfg(test)]
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::net::SocketAddr;
use std::os::fd::{AsRawFd, RawFd};
use std::sync::Arc;
use std::time::Duration;

use weneed_config_adapter::{CoreConfigPlan, NativeSystemProxyPlan, NativeTunPlan};
use weneed_network_source::linux::{dup_fd_cloexec, set_fd_nonblocking};
use weneed_reality_server_flight::CancellationToken;
use weneed_tun_tcp::{PiFramedPacketIo, PiHeaderFlavor, TunInterfaceAddresses};

use crate::tun_core::{
    ResolvedTunPacProxy, TunDeviceRuntimeSpec, TunLoopbackPacServer,
    build_tun_http_proxy_pac_script, resolve_tun_http_proxy_and_pac,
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

/// Host options controlling Android `VpnService` TUN startup.
#[derive(Clone, Debug, Default)]
pub struct AndroidSystemTunOptions {
    _private: (),
}

impl AndroidSystemTunOptions {
    #[must_use]
    pub const fn new() -> Self {
        Self { _private: () }
    }
}

/// Host handoff metadata for configuring Android `VpnService.Builder`
/// (multi-CIDR addresses, `/32`/`/128` DNS host routes, package/user filters, and `httpProxy` PAC).
#[cfg(test)]
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct AndroidVpnHandoffMetadata {
    pub tag: String,
    pub ipv4_addresses: Vec<(Ipv4Addr, u8)>,
    pub ipv6_addresses: Vec<(Ipv6Addr, u8)>,
    pub mtu: u16,
    pub strict_route: bool,
    pub published_dns_ips: Vec<IpAddr>,
    pub dns_host_routes: Vec<String>,
    pub include_packages: Vec<String>,
    pub exclude_packages: Vec<String>,
    pub include_android_users: Vec<u32>,
    pub http_proxy_endpoint: Option<SocketAddr>,
    pub http_proxy_match_domains: Vec<String>,
    pub http_proxy_bypass_domains: Vec<String>,
    pub http_proxy_pac_script: Option<String>,
}

/// Builds the Android `VpnService.Builder` handoff metadata for a validated TUN inbound.
#[cfg(test)]
#[must_use]
pub(crate) fn build_android_vpn_handoff_metadata(tun: &NativeTunPlan) -> AndroidVpnHandoffMetadata {
    let filter = tun.filter();
    let dns_host_routes = tun
        .published_dns_ips()
        .iter()
        .map(|ip| match ip {
            IpAddr::V4(v4) => format!("{v4}/32"),
            IpAddr::V6(v6) => format!("{v6}/128"),
        })
        .collect();
    let match_domains = tun
        .platform_http_proxy_match_domains()
        .unwrap_or(&[])
        .to_vec();
    let bypass_domains = tun
        .platform_http_proxy_bypass_domains()
        .unwrap_or(&[])
        .to_vec();
    let http_proxy_endpoint = tun.platform_http_proxy().map(NativeSystemProxyPlan::endpoint);
    let http_proxy_pac_script = http_proxy_endpoint.map(|endpoint| {
        build_tun_http_proxy_pac_script(endpoint, &match_domains, &bypass_domains)
    });

    AndroidVpnHandoffMetadata {
        tag: tun.tag().to_owned(),
        ipv4_addresses: tun.ipv4_addresses().to_vec(),
        ipv6_addresses: tun.ipv6_addresses().to_vec(),
        mtu: tun.mtu(),
        strict_route: tun.route().strict_route(),
        published_dns_ips: tun.published_dns_ips().to_vec(),
        dns_host_routes,
        include_packages: filter
            .include_packages
            .iter()
            .map(ToString::to_string)
            .collect(),
        exclude_packages: filter
            .exclude_packages
            .iter()
            .map(ToString::to_string)
            .collect(),
        include_android_users: filter.include_android_users.to_vec(),
        http_proxy_endpoint,
        http_proxy_match_domains: match_domains,
        http_proxy_bypass_domains: bypass_domains,
        http_proxy_pac_script,
    }
}

pub struct PreparedAndroidSystemTunOutput<M> {
    pub prepared: PreparedAndroidSystemTun<M>,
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

type LazyAndroidTunBuilder<M> = Box<
    dyn FnOnce(
            PlatformNetwork,
            Option<(TunInterfaceAddresses, u16)>,
        ) -> Result<Box<dyn PreparedSystemTunCore<M>>, String>
        + Send,
>;

struct PreparedAndroidTunDevice {
    tun: NativeTunPlan,
    udp_config: TunUdpConfig,
    tcp_config: weneed_tun_tcp::TunTcpConfig,
    dns_config: crate::tun_dns::TunDnsConfig,
}

pub struct PreparedAndroidSystemTun<M> {
    devices: Vec<PreparedAndroidTunDevice>,
    platform: PlatformNetwork,
    pac_proxy: Option<ResolvedTunPacProxy>,
    builder: LazyAndroidTunBuilder<M>,
}

pub struct StartedAndroidSystemTun<M> {
    pub owner: AndroidSystemTunOwner,
    pub bound_listener_addrs: Box<[SocketAddr]>,
    pub bound_api_addrs: Box<[SocketAddr]>,
    pub host_meta: M,
    pub log_runtime: Arc<crate::LogRuntime>,
}

pub struct AndroidSystemTunOwner {
    runtime: Option<tokio::runtime::Runtime>,
    core: Option<Box<dyn StartedSystemTunCore>>,
    pac_server: Option<TunLoopbackPacServer>,
}

/// Validates and prepares Android `VpnService` TUN runtime components without mutating OS state.
///
/// # Errors
///
/// Returns [`SystemTunPrepareError`] if TUN validation, FD checks, overlap checks, or host
/// dry-run preparation fails.
#[allow(
    clippy::too_many_lines,
    reason = "validation, FakeIP overlap checks, and dry-run preparation belong together"
)]
pub fn prepare_android_tun_core_parts<M, E>(
    config: CoreConfigPlan,
    platform: PlatformNetwork,
    _options: &AndroidSystemTunOptions,
    host: Arc<dyn SystemTunCoreHost<M, E>>,
) -> Result<PreparedAndroidSystemTunOutput<M>, SystemTunPrepareError<E>>
where
    M: Send + Sync + 'static,
    E: std::fmt::Display + 'static,
{
    let tuns = config.tuns();
    if tuns.is_empty() || tuns.len() > 16 {
        return Err(SystemTunPrepareError::Platform(
            "Android TUN requires between 1 and 16 TUN inbounds",
        ));
    }

    let FakeIpRanges { v4: fk_v4, v6: fk_v6 } = collect_fake_ip_ranges(&config);
    let has_dns = config.dns().is_some();
    let mut seen_fds = BTreeSet::new();
    let mut devices = Vec::with_capacity(tuns.len());

    for tun in tuns {
        let Some(fd) = tun.file_descriptor() else {
            return Err(SystemTunPrepareError::Platform(
                "Android TUN requires fileDescriptor from VpnService.Builder.establish()",
            ));
        };
        if !seen_fds.insert(fd) {
            return Err(SystemTunPrepareError::Platform(
                "Android TUN fileDescriptor cannot be reused across multiple TUN inbounds",
            ));
        }
        if tun.external_device() {
            return Err(SystemTunPrepareError::Platform(
                "Android TUN does not support externalDevice",
            ));
        }
        if tun.ipv4_addresses().len() + tun.ipv6_addresses().len() > 8 {
            return Err(SystemTunPrepareError::Platform(
                "Android TUN accepts at most 8 address prefixes per TUN inbound",
            ));
        }
        for &(ip4, plen4) in tun.ipv4_addresses() {
            check_fake_ip_v4_overlap(ip4, plen4, &fk_v4).map_err(SystemTunPrepareError::Platform)?;
        }
        for &(ip6, plen6) in tun.ipv6_addresses() {
            check_fake_ip_v6_overlap(ip6, plen6, &fk_v6).map_err(SystemTunPrepareError::Platform)?;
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
        devices.push(PreparedAndroidTunDevice {
            tun: tun.clone(),
            udp_config,
            tcp_config,
            dns_config,
        });
    }

    let config = Arc::new(config);
    let primary_dns_config = devices
        .first()
        .ok_or(SystemTunPrepareError::Platform(
            "Android TUN requires at least one prepared TUN inbound",
        ))?
        .dns_config
        .clone();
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
    let builder: LazyAndroidTunBuilder<M> = Box::new(move |runtime_platform, runtime_geometry| {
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

    Ok(PreparedAndroidSystemTunOutput {
        prepared: PreparedAndroidSystemTun {
            devices,
            platform,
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

type StartAndroidTunParts<M> = (
    tokio::runtime::Runtime,
    Box<dyn StartedSystemTunCore>,
    Box<[SocketAddr]>,
    Box<[SocketAddr]>,
    M,
    Arc<crate::LogRuntime>,
);

impl<M: Send + 'static> PreparedAndroidSystemTun<M> {
    /// Starts the prepared Android TUN runtime on the caller-supplied `VpnService` file descriptors.
    ///
    /// # Errors
    ///
    /// Returns [`SystemTunStartError::Cancelled`] if `cancellation` fires during startup, or
    /// [`SystemTunStartError::Io`] if duplicating/configuring FDs or starting the runtime fails.
    #[allow(
        clippy::too_many_lines,
        reason = "transacted Android TUN startup pairs FD setup, PAC server, and runtime rollback"
    )]
    pub fn start(
        self,
        cancellation: &CancellationToken,
    ) -> Result<StartedAndroidSystemTun<M>, SystemTunStartError> {
        if cancellation.is_cancelled() {
            return Err(SystemTunStartError::Cancelled);
        }
        let Self {
            devices,
            platform,
            pac_proxy,
            builder,
        } = self;

        let mut owner = AndroidSystemTunOwner {
            runtime: None,
            core: None,
            pac_server: None,
        };
        let start_res: io::Result<StartAndroidTunParts<M>> = (|| {
            let mut specs = Vec::with_capacity(devices.len());
            for dev in devices {
                if cancellation.is_cancelled() {
                    return Err(io::Error::new(
                        io::ErrorKind::Interrupted,
                        "startup cancelled",
                    ));
                }
                let tun = dev.tun;
                let raw_u32 = tun.file_descriptor().ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "Android TUN missing fileDescriptor",
                    )
                })?;
                let raw_fd = RawFd::try_from(raw_u32).map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "Android TUN fileDescriptor overflows RawFd",
                    )
                })?;
                let dup_fd = dup_fd_cloexec(raw_fd, 3)?;
                set_fd_nonblocking(dup_fd.as_raw_fd(), true)?;
                let tun_file = File::from(dup_fd);
                let mtu = tun.mtu();
                let raw_io = FdPacketIo::new(tun_file, usize::from(mtu), "Android TUN");
                let framed = PiFramedPacketIo::new(raw_io, PiHeaderFlavor::AutoDetect);
                specs.push(TunDeviceRuntimeSpec {
                    io: Box::new(framed),
                    tun,
                    tcp_config: dev.tcp_config,
                    udp_config: dev.udp_config,
                    dns_config: dev.dns_config,
                });
            }

            if let Some((proxy_plan, match_domains, bypass_domains)) = pac_proxy {
                let pac_script = build_tun_http_proxy_pac_script(
                    proxy_plan.endpoint(),
                    &match_domains,
                    &bypass_domains,
                );
                owner.pac_server = Some(TunLoopbackPacServer::start(pac_script)?);
            }

            let prepared_tun = builder(platform, None).map_err(io::Error::other)?;
            let live_meta = prepared_tun.planned_meta();
            let host_meta = live_meta.host_meta;
            let log_runtime = live_meta.log_runtime;

            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .thread_name("weneed-android-tun")
                .build()?;
            let core = rt.block_on(prepared_tun.start_multi_tun(specs))?;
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
                Ok(StartedAndroidSystemTun {
                    owner,
                    bound_listener_addrs,
                    bound_api_addrs,
                    host_meta,
                    log_runtime,
                })
            }
            Err(error) => {
                let kind = if error.kind() == io::ErrorKind::Interrupted
                    && cancellation.is_cancelled()
                {
                    let _ = owner.shutdown();
                    return Err(SystemTunStartError::Cancelled);
                } else {
                    error.kind()
                };
                let _ = owner.shutdown();
                Err(SystemTunStartError::Io { kind })
            }
        }
    }
}

impl AndroidSystemTunOwner {
    #[must_use]
    pub fn is_finished(&self) -> bool {
        self.core.as_ref().is_some_and(|c| c.is_finished())
    }

    pub fn request_stop(&self) {
        if let Some(core) = &self.core {
            core.request_stop();
        }
    }

    /// Stops the running Android TUN core and loopback PAC server.
    ///
    /// # Errors
    ///
    /// Returns [`crate::tun_hooks::SystemTunShutdownError`] if TUN core teardown reports an error or incomplete cleanup.
    pub fn shutdown(mut self) -> Result<(), crate::tun_hooks::SystemTunShutdownError> {
        let mut clean = true;
        if let (Some(rt), Some(core)) = (self.runtime.take(), self.core.take()) {
            match rt.block_on(core.stop()) {
                Ok(report) => clean &= warn_if_tun_unclean("android-tun", &report),
                Err(err) => {
                    eprintln!("WARN [android-tun] TunCore stop error: {err}");
                    clean = false;
                }
            }
            rt.shutdown_timeout(Duration::from_secs(2));
        }
        if let Some(mut pac) = self.pac_server.take() {
            pac.shutdown();
        }
        if clean {
            Ok(())
        } else {
            Err(crate::tun_hooks::SystemTunShutdownError)
        }
    }
}

impl Drop for AndroidSystemTunOwner {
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
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use weneed_config_adapter::{TunHostPlatform, parse_native_config_json_for_platform};

    #[test]
    fn android_multi_tun_multi_cidr_handoff_and_unlimited_udp_prepare_cleanly() {
        let cfg = serde_json::json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "dns": {
                "resolvers": [{"tag": "local", "type": "hosts", "settings": {"entries": {"a.test": ["127.0.0.1"]}}}],
                "final": "local"
            },
            "inbound": [
                {
                    "tag": "android-1",
                    "protocol": "tun",
                    "settings": {
                        "fileDescriptor": 3,
                        "address": [
                            "172.19.0.1/30",
                            "172.19.0.5/30",
                            "fd00:19::1/126",
                            "fd00:19::5/126"
                        ],
                        "mtu": 1400,
                        "stack": "weneed",
                        "dns": {"mode": "native"},
                        "udpTimeoutSecs": 0,
                        "udpNat": {
                            "mapping": "endpointIndependent",
                            "filtering": "endpointIndependent",
                            "maxSessions": 0
                        },
                        "filter": {
                            "excludePackages": ["com.example.bypass"]
                        },
                        "platform": {
                            "httpProxy": {
                                "enabled": true,
                                "address": "127.0.0.1",
                                "port": 8888,
                                "matchDomains": ["corp.example"],
                                "bypassDomains": ["direct.corp.example"]
                            }
                        }
                    }
                },
                {
                    "tag": "android-2",
                    "protocol": "tun",
                    "settings": {
                        "fileDescriptor": 4,
                        "address": ["172.20.0.1/30"],
                        "mtu": 1400,
                        "stack": "smoltcp"
                    }
                }
            ],
            "outbound": [{"tag": "d", "protocol": "direct"}],
            "route": {"final": "d"}
        });

        let plan = parse_native_config_json_for_platform(
            &cfg.to_string(),
            None,
            TunHostPlatform::Android,
        )
        .expect("valid Android multi-TUN config");
        let prep = prepare_android_tun_core_parts(
            plan,
            PlatformNetwork::default(),
            &AndroidSystemTunOptions::new(),
            Arc::new(crate::tun_hooks::mock_host::MockSystemTunHost),
        )
        .expect("prepare_android_tun_core_parts should succeed");
        assert!(prep.system_proxy.is_none());
        assert!(prep.prepared.pac_proxy.is_some());
        assert_eq!(prep.prepared.devices.len(), 2);
        assert_eq!(prep.prepared.devices[0].udp_config.idle_timeout, Duration::ZERO);
        assert_eq!(prep.prepared.devices[0].udp_config.max_sessions, 0);

        let handoff = build_android_vpn_handoff_metadata(&prep.prepared.devices[0].tun);
        assert_eq!(handoff.ipv4_addresses.len(), 2);
        assert_eq!(handoff.ipv6_addresses.len(), 2);
        assert!(!handoff.strict_route);
        assert_eq!(handoff.exclude_packages, vec!["com.example.bypass".to_owned()]);
        assert_eq!(handoff.include_android_users, [] as [u32; 0]);
        assert!(handoff.dns_host_routes.contains(&"172.19.0.2/32".to_owned()));
        assert!(handoff.dns_host_routes.contains(&"fd00:19::2/128".to_owned()));
        assert_eq!(handoff.http_proxy_match_domains, vec!["corp.example".to_owned()]);
        assert_eq!(
            handoff.http_proxy_bypass_domains,
            vec!["direct.corp.example".to_owned()]
        );
        let pac = handoff
            .http_proxy_pac_script
            .as_deref()
            .expect("PAC script expected");
        assert!(pac.contains("corp.example"));
        assert!(pac.contains("direct.corp.example"));
    }

    #[test]
    fn android_multi_tun_rejects_duplicate_file_descriptors() {
        let cfg = serde_json::json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [
                {
                    "tag": "android-dup-1",
                    "protocol": "tun",
                    "settings": {"fileDescriptor": 7, "address": ["172.19.0.1/30"], "mtu": 1400}
                },
                {
                    "tag": "android-dup-2",
                    "protocol": "tun",
                    "settings": {"fileDescriptor": 7, "address": ["172.20.0.1/30"], "mtu": 1400}
                }
            ],
            "outbound": [{"tag": "d", "protocol": "direct"}],
            "route": {"final": "d"}
        });
        let plan = parse_native_config_json_for_platform(
            &cfg.to_string(),
            None,
            TunHostPlatform::Android,
        )
        .unwrap();
        let err = prepare_android_tun_core_parts(
            plan,
            PlatformNetwork::default(),
            &AndroidSystemTunOptions::new(),
            Arc::new(crate::tun_hooks::mock_host::MockSystemTunHost),
        )
        .err()
        .expect("duplicate Android FD must fail");
        assert!(matches!(err, SystemTunPrepareError::Platform(_)));
    }
}
