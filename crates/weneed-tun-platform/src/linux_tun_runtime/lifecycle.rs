// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

#[cfg(not(target_os = "android"))]
use std::time::Instant;

#[cfg(not(target_os = "android"))]
use super::netlink_cli::{
    LinuxPolicyRouteCtx, apply_linux_auto_redirect, apply_linux_policy_rules,
    delete_linux_route, effective_linux_rule_index_at, effective_linux_table_index_at, in_tun_netns,
    inspect_existing_tun_interface, install_linux_strict_default_reject_routes, run_cmd_in_netns,
    run_ip_in_netns,
};
#[cfg(not(target_os = "android"))]
use super::{
    Arc, AsFd, AsRawFd, AtomicBool, BTreeSet, ComputedUnixRoutes, FdPacketIo, File, IFF_NO_PI,
    IFF_TUN, Ipv4Addr, Ipv6Addr, LinuxGnomeProxyRestore, LinuxNetnsHandle, LiveRouteState, Mutex,
    NativeLogLevel, NativeTunPlan, ROUTE_SYNC_POLL_SLICE, RawFd, SocketAddr,
    TunDeviceRuntimeOverrides, TunDeviceRuntimeSpec, TunLoopbackPacServer, TunRouteRuleSetSource,
    build_tun_http_proxy_pac_script, compute_unix_tun_routes, detect_default_ipv4_interface,
    detect_default_ipv6_interface, dup_fd_cloexec, inspect_tun_fd, open_tun_device,
    route_rule_set_versions, set_fd_nonblocking, set_if_mtu,
};
use super::{
    CancellationToken, Duration, LinuxSystemTunOwner, Ordering, PreparedLinuxSystemTun,
    StartedLinuxSystemTun, SystemTunStartError, io, warn_if_tun_unclean,
};

#[cfg(not(target_os = "android"))]
struct OpenedLinuxDevice {
    dev_idx: usize,
    tun: NativeTunPlan,
    tun_netns: Option<Arc<LinuxNetnsHandle>>,
    actual_ifname: String,
    actual_v4: Vec<(Ipv4Addr, u8)>,
    actual_v6: Vec<(Ipv6Addr, u8)>,
}

#[cfg(not(target_os = "android"))]
type LinuxStartParts<M> = (
    Box<[SocketAddr]>,
    Box<[SocketAddr]>,
    M,
    Arc<crate::LogRuntime>,
);

impl<M: Send + 'static> PreparedLinuxSystemTun<M> {
    /// Opens the prepared Linux TUN devices, applies routes/policy/PAC, and starts the core.
    ///
    /// # Errors
    ///
    /// Returns the cancellation or I/O cause and, if ownership was acquired,
    /// the outcome of the synchronous rollback attempt.
    pub fn start(
        self,
        cancellation: &CancellationToken,
    ) -> Result<StartedLinuxSystemTun<M>, crate::tun_hooks::SystemTunStartFailure> {
        if cancellation.is_cancelled() {
            return Err(SystemTunStartError::Cancelled.into());
        }
        #[cfg(target_os = "android")]
        {
            let _ = self;
            return Err(SystemTunStartError::Io {
                kind: io::ErrorKind::Unsupported,
            }
            .into());
        }
        #[cfg(not(target_os = "android"))]
        self.start_linux(cancellation)
    }

    #[cfg(not(target_os = "android"))]
    #[allow(
        clippy::too_many_lines,
        reason = "transacted Linux TUN startup keeps netns and rollback commands paired with every OS mutation"
    )]
    fn start_linux(
        self,
        cancellation: &CancellationToken,
    ) -> Result<StartedLinuxSystemTun<M>, crate::tun_hooks::SystemTunStartFailure> {
        let Self {
            devices,
            platform,
            netns_map,
            extra_excluded_ifname,
            fake_ip_ranges,
            pac_proxy,
            builder,
        } = self;

        if let Err(error) = netns_map.materialize_all() {
            return Err(SystemTunStartError::Io {
                kind: error.kind(),
            }
            .into());
        }

        let route_sync_stop = Arc::new(AtomicBool::new(false));
        let mut owner = LinuxSystemTunOwner {
            runtime: None,
            core: None,
            route_sync_stop: Arc::clone(&route_sync_stop),
            route_sync_threads: Vec::new(),
            live_routes: Vec::new(),
            hold_files: Vec::new(),
            netns_map,
            pac_server: None,
            pac_restore: None,
            rollback_cmds: Vec::new(),
        };

        let start_res: io::Result<LinuxStartParts<M>> = (|| {
            use crate::netns_runtime::LinuxTunExclusions;
            use std::os::unix::fs::{FileTypeExt, MetadataExt};
            // Recheck the final namespace handles before opening the first
            // device. On failure the owner releases newly acquired holders.
            owner
                .netns_map
                .validate_tun_domains(devices.iter().map(|device| &device.tun))
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
            let mut dup_tracker = crate::tun_device_verify::linux::LinuxTunDeviceTracker::new(
                devices.iter().map(|device| device.tun.netns()),
            );
            let mut opened = Vec::with_capacity(devices.len());
            let mut specs = Vec::with_capacity(devices.len());
            let mut exclusions = LinuxTunExclusions::default();

            for (dev_idx, dev) in devices.into_iter().enumerate() {
                if cancellation.is_cancelled() {
                    return Err(io::Error::new(
                        io::ErrorKind::Interrupted,
                        "startup cancelled",
                    ));
                }
                let tun = dev.tun;
                let tun_netns = dev.tun_netns;
                let detect_defaults = |has_v4: bool, has_v6: bool| -> io::Result<_> {
                    if !tun.route().auto_detect_interface() {
                        return Ok((None, None));
                    }
                    let want_v4 = has_v4 || tun.external_device();
                    let want_v6 = has_v6 || tun.external_device();
                    let v4_default = if want_v4 {
                        in_tun_netns(tun_netns.as_deref(), detect_default_ipv4_interface)?
                    } else {
                        None
                    };
                    let v6_default = if want_v6 {
                        in_tun_netns(tun_netns.as_deref(), detect_default_ipv6_interface)?
                    } else {
                        None
                    };
                    if has_v4 && !has_v6 && v4_default.is_none() {
                        return Err(io::Error::new(
                            io::ErrorKind::NotFound,
                            "autoDetectInterface is enabled but no Linux default IPv4 route exists",
                        ));
                    }
                    if has_v6 && !has_v4 && v6_default.is_none() {
                        return Err(io::Error::new(
                            io::ErrorKind::NotFound,
                            "autoDetectInterface is enabled but no Linux default IPv6 route exists",
                        ));
                    }
                    if v4_default.is_none() && v6_default.is_none() {
                        return Err(io::Error::new(
                            io::ErrorKind::NotFound,
                            "autoDetectInterface is enabled but no Linux default route exists",
                        ));
                    }
                    Ok((
                        v4_default.map(|d| d.interface.name),
                        v6_default.map(|d| d.interface.name),
                    ))
                };
                let prechecked = if tun.file_descriptor().is_some() {
                    None
                } else {
                    Some(detect_defaults(
                        !tun.ipv4_addresses().is_empty(),
                        !tun.ipv6_addresses().is_empty(),
                    )?)
                };

                let (fd, actual_ifname, actual_v4, actual_v6, actual_mtu, is_self_built) =
                    if let Some(raw_u32) = tun.file_descriptor() {
                        let raw_fd = RawFd::try_from(raw_u32).map_err(|_| {
                            io::Error::new(
                                io::ErrorKind::InvalidInput,
                                "Linux TUN fileDescriptor overflows RawFd",
                            )
                        })?;
                        let dup_fd = dup_fd_cloexec(raw_fd, 3)?;
                        let fd_info = inspect_tun_fd(dup_fd.as_fd())?;
                        if (fd_info.flags & IFF_TUN) == 0 || (fd_info.flags & IFF_NO_PI) == 0 {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidInput,
                                "Linux TUN fileDescriptor must use IFF_TUN | IFF_NO_PI",
                            ));
                        }
                        crate::tun_device_verify::verify_fd_ifname(
                            "Linux",
                            tun.interface_name(),
                            &fd_info.name,
                        )?;
                        let (v4, v6, mtu, _) = inspect_existing_tun_interface(
                            tun_netns.as_deref(),
                            &fd_info.name,
                            &tun,
                            &fake_ip_ranges,
                        )?;
                        (dup_fd, fd_info.name, v4, v6, mtu, false)
                    } else if tun.external_device() {
                        let ifname = tun.interface_name().ok_or_else(|| {
                            io::Error::new(
                                io::ErrorKind::InvalidInput,
                                "externalDevice requires interfaceName on Linux",
                            )
                        })?;
                        let (v4, v6, mtu, index) = inspect_existing_tun_interface(
                            tun_netns.as_deref(),
                            ifname,
                            &tun,
                            &fake_ip_ranges,
                        )?;
                        let attached_fd = {
                            let ifname_owned = ifname.to_owned();
                            in_tun_netns(tun_netns.as_deref(), move || {
                                use weneed_network_source::linux::if_name_to_index;
                                let check_index = || {
                                    if if_name_to_index(&ifname_owned)? != index {
                                        return Err(io::Error::new(
                                            io::ErrorKind::NotFound,
                                            "external Linux TUN interface changed during attach",
                                        ));
                                    }
                                    Ok(())
                                };
                                check_index()?;
                                let (fd, _) = match open_tun_device(Some(&ifname_owned), false) {
                                    Err(e) if e.raw_os_error() == Some(libc::EINVAL) => {
                                        check_index()?;
                                        open_tun_device(Some(&ifname_owned), true)?
                                    }
                                    result => result?,
                                };
                                check_index()?;
                                Ok(fd)
                            })?
                        };
                        (attached_fd, ifname.to_owned(), v4, v6, mtu, false)
                    } else {
                        let requested = tun.interface_name().map(str::to_owned);
                        let (fd, assigned_name) = in_tun_netns(tun_netns.as_deref(), move || {
                            open_tun_device(requested.as_deref(), false)
                        })?;
                        let v4 = tun.ipv4_addresses().to_vec();
                        let v6 = tun.ipv6_addresses().to_vec();
                        let mtu = tun.mtu();
                        (fd, assigned_name, v4, v6, mtu, true)
                    };

                // An inherited FD can supply both address families through kernel readback.
                let (precheck_v4_iface, precheck_v6_iface) = match prechecked {
                    Some(routes) => routes,
                    None => detect_defaults(!actual_v4.is_empty(), !actual_v6.is_empty())?,
                };
                if precheck_v4_iface.as_deref() == Some(actual_ifname.as_str())
                    || precheck_v6_iface.as_deref() == Some(actual_ifname.as_str())
                {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "TUN interface matches detected default route interface",
                    ));
                }

                let tun_file = File::from(fd);
                // Linux `/dev/net/tun` is a single shared `S_IFCHR` char device (10:200), so every
                // distinct `open("/dev/net/tun")` shares `(st_dev, st_ino)`; rely on kernel
                // `actual_ifname` (`TUNGETIFF`) for char-device TUN FDs and only track `(dev, ino)`
                // for non-char-device descriptors.
                let meta = tun_file.metadata()?;
                let dev_ino = (!meta.file_type().is_char_device()).then(|| (meta.dev(), meta.ino()));
                dup_tracker.register(&actual_ifname, dev_ino, || {
                    LinuxNetnsHandle::opened_tun_namespace(tun_netns.as_deref())
                })?;
                if tun.file_descriptor().is_some() {
                    set_fd_nonblocking(tun_file.as_raw_fd(), true)?;
                }
                let hold_raw = dup_fd_cloexec(tun_file.as_raw_fd(), 3)?;
                owner.hold_files.push(File::from(hold_raw));
                exclusions.register(tun_netns.as_ref(), &actual_ifname);

                if is_self_built {
                    for &(ip4, plen4) in &actual_v4 {
                        let cidr4 = format!("{ip4}/{plen4}");
                        run_ip_in_netns(
                            tun_netns.as_deref(),
                            &["-4", "addr", "replace", &cidr4, "dev", &actual_ifname],
                        )?;
                    }
                    let mtu_ifname = actual_ifname.clone();
                    let mtu_val = u32::from(actual_mtu);
                    in_tun_netns(tun_netns.as_deref(), move || {
                        set_if_mtu(&mtu_ifname, mtu_val)
                    })?;
                    run_ip_in_netns(
                        tun_netns.as_deref(),
                        &["link", "set", "dev", &actual_ifname, "up"],
                    )?;
                    // Bring link UP before adding IPv6 with nodad so the kernel retains every address immediately.
                    for &(ip6, plen6) in &actual_v6 {
                        let cidr6 = format!("{ip6}/{plen6}");
                        run_ip_in_netns(
                            tun_netns.as_deref(),
                            &[
                                "-6",
                                "addr",
                                "replace",
                                &cidr6,
                                "dev",
                                &actual_ifname,
                                "nodad",
                            ],
                        )?;
                    }
                }

                let backend = FdPacketIo::new(tun_file, usize::from(actual_mtu), "Linux TUN");
                specs.push((
                    TunDeviceRuntimeSpec {
                        io: Box::new(backend),
                        tun: tun.clone(),
                        tcp_config: dev.tcp_config,
                        udp_config: dev.udp_config,
                        dns_config: dev.dns_config,
                    },
                    TunDeviceRuntimeOverrides {
                        runtime_ipv4_addresses: Some(actual_v4.clone()),
                        runtime_ipv6_addresses: Some(actual_v6.clone()),
                        runtime_mtu: Some(actual_mtu),
                    },
                ));
                opened.push(OpenedLinuxDevice {
                    dev_idx,
                    tun,
                    tun_netns,
                    actual_ifname,
                    actual_v4,
                    actual_v6,
                });
            }

            let _ = extra_excluded_ifname.set(exclusions);
            let prepared_tun = builder(platform, None).map_err(io::Error::other)?;
            let live_meta = prepared_tun.planned_meta();
            let host_meta = live_meta.host_meta;
            let log_runtime = live_meta.log_runtime;
            let event_bus = live_meta.event_bus;

            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .thread_name("weneed-linux-tun")
                .build()?;
            let core = rt.block_on(prepared_tun.start_multi_tun_with_overrides(specs))?;
            let bound_listener_addrs = core.listener_addrs().to_vec().into_boxed_slice();
            let bound_api_addrs = core.api_listener_addrs().to_vec().into_boxed_slice();
            owner.runtime = Some(rt);
            owner.core = Some(core);

            for item in opened {
                let tun = item.tun;
                let tun_netns = item.tun_netns;
                let actual_ifname = item.actual_ifname;
                let actual_v4 = item.actual_v4;
                let actual_v6 = item.actual_v6;

                if tun.route().auto_route() {
                    let initial_versions = route_rule_set_versions(&tun);
                    let primary_v4 = actual_v4.first().copied();
                    let primary_v6 = actual_v6.first().copied();
                    let routes = compute_unix_tun_routes(&tun, primary_v4, primary_v6, false)
                        .map_err(|err| {
                            io::Error::new(io::ErrorKind::InvalidInput, err.to_string())
                        })?;
                    let table_str =
                        effective_linux_table_index_at(&tun, item.dev_idx).to_string();
                    let state = register_live_routes(
                        &mut owner.live_routes,
                        LiveRouteState {
                            netns: tun_netns.clone(),
                            ifname: actual_ifname.clone(),
                            table_str: table_str.clone(),
                            v4: BTreeSet::new(),
                            v6: BTreeSet::new(),
                        },
                        |state| state.apply_routes(routes),
                    )?;
                    let has_v4 = !actual_v4.is_empty();
                    let has_v6 = !actual_v6.is_empty();
                    if tun.route().strict_route() {
                        install_linux_strict_default_reject_routes(
                            tun_netns.as_deref(),
                            tun_netns.as_ref(),
                            &table_str,
                            &tun,
                            has_v4,
                            has_v6,
                            &mut owner.rollback_cmds,
                        )?;
                    }

                    let rule_idx = effective_linux_rule_index_at(&tun, item.dev_idx);
                    let policy_ctx = LinuxPolicyRouteCtx {
                        netns_ref: tun_netns.as_deref(),
                        netns: tun_netns.as_ref(),
                        table_str: &table_str,
                        rule_idx,
                        has_v4,
                        has_v6,
                    };
                    if tun.auto_redirect().enabled {
                        apply_linux_auto_redirect(
                            policy_ctx,
                            &actual_ifname,
                            &tun,
                            &mut owner.rollback_cmds,
                        )?;
                    } else {
                        apply_linux_policy_rules(policy_ctx, &tun, &mut owner.rollback_cmds)?;
                    }

                    if tun
                        .route()
                        .include_rule_set_sources()
                        .iter()
                        .chain(tun.route().exclude_rule_set_sources())
                        .any(TunRouteRuleSetSource::is_live)
                    {
                        let sync_tun = tun.clone();
                        let sync_stop = Arc::clone(&route_sync_stop);
                        let sync_log = Arc::clone(&log_runtime);
                        let sync_bus = Arc::clone(&event_bus);
                        let handle = std::thread::Builder::new()
                            .name(format!("weneed-linux-tun-routes-{}", item.dev_idx))
                            .spawn(move || {
                                run_linux_live_route_sync_loop(LinuxLiveRouteSyncArgs {
                                    tun: sync_tun,
                                    actual_v4: primary_v4,
                                    actual_v6: primary_v6,
                                    live_state: state,
                                    log_runtime: sync_log,
                                    event_bus: sync_bus,
                                    last_versions: initial_versions,
                                    stop_flag: sync_stop,
                                });
                            })?;
                        owner.route_sync_threads.push(handle);
                    }
                }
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
                owner.pac_restore = LinuxGnomeProxyRestore::apply_pac_best_effort(&pac_url);
            }

            Ok((bound_listener_addrs, bound_api_addrs, host_meta, log_runtime))
        })();

        match start_res {
            Ok((bound_listener_addrs, bound_api_addrs, host_meta, log_runtime)) => {
                Ok(StartedLinuxSystemTun {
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

#[cfg(not(target_os = "android"))]
fn register_live_routes(
    registry: &mut Vec<Arc<Mutex<LiveRouteState>>>,
    state: LiveRouteState,
    apply: impl FnOnce(&mut LiveRouteState) -> io::Result<()>,
) -> io::Result<Arc<Mutex<LiveRouteState>>> {
    let state = Arc::new(Mutex::new(state));
    registry.push(Arc::clone(&state));
    apply(
        &mut state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner),
    )?;
    Ok(state)
}

#[cfg(not(target_os = "android"))]
impl LiveRouteState {
    fn apply_routes(&mut self, routes: ComputedUnixRoutes) -> io::Result<()> {
        self.apply_routes_with(routes, apply_route_diff)
    }

    fn apply_routes_with(
        &mut self,
        routes: ComputedUnixRoutes,
        mut apply: impl FnMut(
            Option<&LinuxNetnsHandle>,
            &str,
            &str,
            &str,
            &mut BTreeSet<String>,
            Vec<String>,
        ) -> io::Result<()>,
    ) -> io::Result<()> {
        for (family, current, desired) in [
            ("-4", &mut self.v4, routes.v4),
            ("-6", &mut self.v6, routes.v6),
        ] {
            apply(
                self.netns.as_deref(),
                &self.ifname,
                &self.table_str,
                family,
                current,
                desired,
            )?;
        }
        Ok(())
    }

    fn cleanup_routes(&self) -> bool {
        self.cleanup_routes_with(|family, cidr| {
            delete_linux_route(
                self.netns.as_deref(),
                family,
                cidr,
                &self.ifname,
                &self.table_str,
            )
        })
    }

    fn cleanup_routes_with(&self, mut delete: impl FnMut(&str, &str) -> io::Result<()>) -> bool {
        let mut clean = true;
        for (family, label, routes) in [("-4", "IPv4", &self.v4), ("-6", "IPv6", &self.v6)] {
            for cidr in routes {
                if let Err(err) = delete(family, cidr) {
                    eprintln!("WARN [linux-tun] {label} route delete `{cidr}` failed: {err}");
                    clean = false;
                }
            }
        }
        clean
    }
}

#[cfg(not(target_os = "android"))]
fn apply_route_diff(
    netns: Option<&LinuxNetnsHandle>,
    ifname: &str,
    table_str: &str,
    family_flag: &str,
    current: &mut BTreeSet<String>,
    desired: Vec<String>,
) -> io::Result<()> {
    reconcile_route_family(
        current,
        desired,
        |cidr| {
            run_ip_in_netns(
                netns,
                &[family_flag, "route", "replace", cidr, "dev", ifname, "table", table_str],
            )
        },
        |cidr| delete_linux_route(netns, family_flag, cidr, ifname, table_str),
    )
}

/// Keep ownership records aligned with each completed kernel operation, including
/// partial progress on an error. The caller may retry the remaining difference.
#[cfg(not(target_os = "android"))]
fn reconcile_route_family(
    current: &mut BTreeSet<String>,
    desired: Vec<String>,
    mut add: impl FnMut(&str) -> io::Result<()>,
    mut delete: impl FnMut(&str) -> io::Result<()>,
) -> io::Result<()> {
    let desired: BTreeSet<String> = desired.into_iter().collect();
    let stale: Vec<String> = current.difference(&desired).cloned().collect();
    for cidr in desired {
        if !current.contains(&cidr) {
            add(&cidr)?;
            current.insert(cidr);
        }
    }
    for cidr in stale {
        delete(&cidr)?;
        current.remove(&cidr);
    }
    Ok(())
}

#[cfg(all(test, not(target_os = "android")))]
mod route_state_tests {
    use super::*;

    #[test]
    fn route_family_retains_completed_additions_on_error() {
        let first = "192.0.2.0/25".to_owned();
        let second = "192.0.2.128/25".to_owned();
        let desired = vec![first.clone(), second.clone()];
        let mut current = BTreeSet::new();

        let result = reconcile_route_family(
            &mut current,
            desired.clone(),
            |cidr| {
                if cidr == second.as_str() {
                    return Err(io::Error::other("test addition failed"));
                }
                Ok(())
            },
            |_| Ok(()),
        );
        assert!(result.is_err());
        assert_eq!(current, BTreeSet::from([first.clone()]));

        let mut added = Vec::new();
        reconcile_route_family(
            &mut current,
            desired,
            |cidr| {
                added.push(cidr.to_owned());
                Ok(())
            },
            |_| Ok(()),
        )
        .expect("retry remaining additions");
        assert_eq!(added, vec![second.clone()]);
        assert_eq!(current, BTreeSet::from([first, second]));
    }

    #[test]
    fn route_family_retains_only_unfinished_deletions_on_error() {
        let first = "192.0.2.0/25".to_owned();
        let second = "192.0.2.128/25".to_owned();
        let replacement = "198.51.100.0/24".to_owned();
        let desired = vec![replacement.clone()];
        let mut current = BTreeSet::from([first, second.clone()]);

        let result = reconcile_route_family(
            &mut current,
            desired.clone(),
            |_| Ok(()),
            |cidr| {
                if cidr == second.as_str() {
                    return Err(io::Error::other("test deletion failed"));
                }
                Ok(())
            },
        );
        assert!(result.is_err());
        assert_eq!(
            current,
            BTreeSet::from([second.clone(), replacement.clone()])
        );

        let mut deleted = Vec::new();
        let mut added = Vec::new();
        reconcile_route_family(
            &mut current,
            desired,
            |cidr| {
                added.push(cidr.to_owned());
                Ok(())
            },
            |cidr| {
                deleted.push(cidr.to_owned());
                Ok(())
            },
        )
        .expect("retry remaining deletions");
        assert_eq!(added, [] as [String; 0]);
        assert_eq!(deleted, vec![second]);
        assert_eq!(current, BTreeSet::from([replacement]));
    }
}

#[cfg(all(test, not(target_os = "android")))]
mod route_lifecycle_tests {
    use super::*;

    fn empty_state() -> LiveRouteState {
        LiveRouteState {
            netns: None,
            ifname: "test-tun".to_owned(),
            table_str: "2022".to_owned(),
            v4: BTreeSet::new(),
            v6: BTreeSet::new(),
        }
    }

    fn desired_routes() -> ComputedUnixRoutes {
        ComputedUnixRoutes {
            v4: vec!["192.0.2.0/24".to_owned()],
            v6: vec!["2001:db8::/64".to_owned()],
        }
    }

    #[test]
    fn startup_update_and_cleanup_share_registered_state() {
        let mut registry = Vec::new();
        let state = register_live_routes(&mut registry, empty_state(), |state| {
            state.apply_routes_with(desired_routes(), |_, _, _, _, current, desired| {
                reconcile_route_family(current, desired, |_| Ok(()), |_| Ok(()))
            })
        })
        .expect("register and apply both families");
        assert_eq!(registry.len(), 1);
        assert!(Arc::ptr_eq(&state, &registry[0]));

        let now = Instant::now();
        let mut progress = LinuxRouteSyncProgress::new(vec![1], now);
        let updated = ComputedUnixRoutes {
            v4: vec!["198.51.100.0/24".to_owned()],
            v6: vec!["2001:db8:1::/64".to_owned()],
        };
        let result = state
            .lock()
            .expect("shared route state")
            .apply_routes_with(updated, |_, _, _, _, current, desired| {
                reconcile_route_family(current, desired, |_| Ok(()), |_| Ok(()))
            });
        progress
            .finish_application(vec![2], result, now)
            .expect("commit updated route state");
        assert!(!progress.needs_sync(&[2]));

        let guard = registry[0].lock().expect("registered route state");
        let mut visited = Vec::new();
        assert!(guard.cleanup_routes_with(|family, cidr| {
            visited.push((family.to_owned(), cidr.to_owned()));
            Ok(())
        }));
        assert_eq!(
            visited,
            vec![
                ("-4".to_owned(), "198.51.100.0/24".to_owned()),
                ("-6".to_owned(), "2001:db8:1::/64".to_owned()),
            ]
        );
    }

    #[test]
    fn startup_failure_keeps_registered_state_for_cleanup() {
        let mut registry = Vec::new();
        let result = register_live_routes(&mut registry, empty_state(), |state| {
            state.apply_routes_with(desired_routes(), |_, _, _, family, current, desired| {
                if family == "-6" {
                    return Err(io::Error::other("test operation failed"));
                }
                reconcile_route_family(current, desired, |_| Ok(()), |_| Ok(()))
            })
        });
        assert!(result.is_err());
        assert_eq!(registry.len(), 1);

        let guard = registry[0].lock().expect("registered partial state");
        let mut visited = Vec::new();
        assert!(guard.cleanup_routes_with(|family, cidr| {
            visited.push((family.to_owned(), cidr.to_owned()));
            Ok(())
        }));
        assert_eq!(visited, vec![("-4".to_owned(), "192.0.2.0/24".to_owned())]);
    }

    #[test]
    fn failed_second_family_and_failed_first_cleanup_retain_both_causes() {
        use crate::tun_hooks::{SystemTunRollbackOutcome, SystemTunShutdownError, SystemTunStartFailure};

        let mut registry = Vec::new();
        let failed = register_live_routes(&mut registry, empty_state(), |state| {
            state.apply_routes_with(desired_routes(), |_, _, _, family, current, desired| {
                if family == "-6" {
                    return Err(io::ErrorKind::AddrNotAvailable.into());
                }
                reconcile_route_family(current, desired, |_| Ok(()), |_| Ok(()))
            })
        });
        let cause = failed.err().expect("second family must fail");
        let mut deletions = Vec::new();
        let error = SystemTunStartFailure::roll_back(cause.kind(), false, || {
            let state = registry[0].lock().expect("partially applied state");
            if state.cleanup_routes_with(|family, cidr| {
                deletions.push((family.to_owned(), cidr.to_owned()));
                Err(io::ErrorKind::PermissionDenied.into())
            }) {
                Ok(())
            } else {
                Err(SystemTunShutdownError)
            }
        });
        assert_eq!(deletions, vec![("-4".to_owned(), "192.0.2.0/24".to_owned())]);
        assert_eq!(
            error.cause,
            SystemTunStartError::Io {
                kind: io::ErrorKind::AddrNotAvailable,
            }
        );
        assert_eq!(
            error.rollback.expect("rollback receipt").outcome,
            SystemTunRollbackOutcome::Incomplete
        );
    }

    #[test]
    fn route_cleanup_visits_both_families_after_error() {
        let mut state = empty_state();
        state
            .apply_routes_with(desired_routes(), |_, _, _, _, current, desired| {
                reconcile_route_family(current, desired, |_| Ok(()), |_| Ok(()))
            })
            .expect("record routes");

        let mut visited = Vec::new();
        assert!(!state.cleanup_routes_with(|family, cidr| {
            visited.push((family.to_owned(), cidr.to_owned()));
            if family == "-4" {
                Err(io::Error::other("test cleanup failed"))
            } else {
                Ok(())
            }
        }));
        assert_eq!(visited.len(), 2);
        assert_eq!(visited[1].0, "-6");
    }

    #[test]
    fn route_sync_progress_commits_only_completed_updates() {
        let now = Instant::now();
        let mut progress = LinuxRouteSyncProgress::new(vec![1], now);
        assert!(progress.ready(now));
        assert!(!progress.needs_sync(&[1]));
        assert!(progress.needs_sync(&[2]));

        assert!(
            progress
                .finish_application(vec![2], Err(io::Error::other("test update failed")), now)
                .is_err()
        );
        assert!(progress.needs_sync(&[1]));
        assert!(progress.needs_sync(&[2]));
        assert!(!progress.ready(now + Duration::from_millis(999)));

        let retry_time = now + Duration::from_secs(1);
        assert!(progress.ready(retry_time));
        progress
            .finish_application(vec![2], Ok(()), retry_time)
            .expect("successful update");
        assert!(!progress.needs_sync(&[2]));
        assert!(progress.needs_sync(&[3]));
    }

    #[test]
    fn deferred_calculation_does_not_advance_applied_version() {
        let now = Instant::now();
        let mut progress = LinuxRouteSyncProgress::new(vec![1], now);
        progress.defer(now);
        assert!(!progress.ready(now + Duration::from_millis(999)));
        assert!(progress.ready(now + Duration::from_secs(1)));
        assert!(!progress.needs_sync(&[1]));
        assert!(progress.needs_sync(&[2]));
    }
}

#[cfg(not(target_os = "android"))]
struct LinuxLiveRouteSyncArgs {
    tun: NativeTunPlan,
    actual_v4: Option<(Ipv4Addr, u8)>,
    actual_v6: Option<(Ipv6Addr, u8)>,
    live_state: Arc<Mutex<LiveRouteState>>,
    log_runtime: Arc<crate::LogRuntime>,
    event_bus: Arc<crate::EventBus>,
    last_versions: Vec<u64>,
    stop_flag: Arc<AtomicBool>,
}

#[cfg(not(target_os = "android"))]
struct LinuxRouteSyncProgress {
    last_versions: Option<Vec<u64>>,
    retry_after: Instant,
}

#[cfg(not(target_os = "android"))]
impl LinuxRouteSyncProgress {
    fn new(last_versions: Vec<u64>, now: Instant) -> Self {
        Self {
            last_versions: Some(last_versions),
            retry_after: now,
        }
    }

    fn ready(&self, now: Instant) -> bool {
        now >= self.retry_after
    }

    fn needs_sync(&self, next: &[u64]) -> bool {
        self.last_versions.as_deref() != Some(next)
    }

    fn defer(&mut self, now: Instant) {
        self.retry_after = now + Duration::from_secs(1);
    }

    fn finish_application(
        &mut self,
        next: Vec<u64>,
        result: io::Result<()>,
        now: Instant,
    ) -> io::Result<()> {
        // Partial progress may invalidate even the last successful version.
        self.last_versions = result.is_ok().then_some(next);
        if result.is_err() {
            self.defer(now);
        }
        result
    }
}

#[cfg(not(target_os = "android"))]
fn run_linux_live_route_sync_loop(args: LinuxLiveRouteSyncArgs) {
    let LinuxLiveRouteSyncArgs {
        tun,
        actual_v4,
        actual_v6,
        live_state,
        log_runtime,
        event_bus,
        last_versions,
        stop_flag,
    } = args;
    let mut progress = LinuxRouteSyncProgress::new(last_versions, Instant::now());
    while !stop_flag.load(Ordering::Acquire) {
        std::thread::sleep(ROUTE_SYNC_POLL_SLICE);
        if stop_flag.load(Ordering::Acquire) {
            break;
        }
        if !progress.ready(Instant::now()) {
            continue;
        }
        let next_versions = route_rule_set_versions(&tun);
        if !progress.needs_sync(&next_versions) {
            continue;
        }

        let new_routes = match compute_unix_tun_routes(&tun, actual_v4, actual_v6, false) {
            Ok(routes) => routes,
            Err(err) => {
                progress.defer(Instant::now());
                let msg = err.to_string();
                log_runtime.emit_runtime(NativeLogLevel::Error, "network.tun", &msg);
                let _ = event_bus.publish(
                    "warning",
                    format!("{{\"component\":\"tun\",\"reason\":{msg:?}}}"),
                );
                continue;
            }
        };

        let mut guard = live_state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Err(err) = progress.finish_application(
            next_versions,
            guard.apply_routes(new_routes),
            Instant::now(),
        ) {
            eprintln!("WARN [linux-tun] failed to update routes: {err}");
        }
    }
}

impl LinuxSystemTunOwner {
    #[must_use]
    pub fn is_finished(&self) -> bool {
        self.core.as_ref().is_some_and(|c| c.is_finished())
    }

    pub fn request_stop(&self) {
        self.route_sync_stop.store(true, Ordering::Release);
        if let Some(core) = &self.core {
            core.request_stop();
        }
    }

    fn rollback_network_state(&mut self) -> bool {
        let mut clean = true;
        #[cfg(not(target_os = "android"))]
        {
            if let Some(restore) = self.pac_restore.take() {
                restore.restore();
            }
            if let Some(mut pac) = self.pac_server.take() {
                pac.shutdown();
            }
            for cmd in self.rollback_cmds.drain(..).rev() {
                let refs: Vec<&str> = cmd.args.iter().map(String::as_str).collect();
                if let Err(err) = run_cmd_in_netns(cmd.netns.as_deref(), cmd.program, &refs, None)
                {
                    eprintln!("WARN [linux-tun] rollback `{} {}` failed: {err}", cmd.program, refs.join(" "));
                    clean = false;
                }
            }
            for live in self.live_routes.drain(..).rev() {
                let guard = live
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                clean &= guard.cleanup_routes();
            }
        }
        clean
    }

    /// Stops the running Linux TUN core, rolls back routes/PAC state, and cleans up netns holders.
    ///
    /// # Errors
    ///
    /// Returns [`crate::tun_hooks::SystemTunShutdownError`] if TUN teardown or network rollback was incomplete.
    pub fn shutdown(mut self) -> Result<(), crate::tun_hooks::SystemTunShutdownError> {
        let mut clean = true;
        self.route_sync_stop.store(true, Ordering::Release);
        for handle in self.route_sync_threads.drain(..) {
            if let Err(err) = handle.join() {
                eprintln!("WARN [linux-tun] live route sync thread panicked: {err:?}");
                clean = false;
            }
        }
        if let (Some(rt), Some(core)) = (self.runtime.take(), self.core.take()) {
            match rt.block_on(core.stop()) {
                Ok(report) => clean &= warn_if_tun_unclean("linux-tun", &report),
                Err(err) => {
                    eprintln!("WARN [linux-tun] TunCore stop error: {err}");
                    clean = false;
                }
            }
            rt.shutdown_timeout(Duration::from_secs(2));
        }
        clean &= self.rollback_network_state();
        self.hold_files.clear();
        self.netns_map.cleanup_all();
        if clean {
            Ok(())
        } else {
            Err(crate::tun_hooks::SystemTunShutdownError)
        }
    }
}

impl Drop for LinuxSystemTunOwner {
    fn drop(&mut self) {
        self.route_sync_stop.store(true, Ordering::Release);
        for handle in self.route_sync_threads.drain(..) {
            let _ = handle.join();
        }
        if let Some(core) = &self.core {
            core.request_stop();
        }
        if let (Some(rt), Some(core)) = (self.runtime.take(), self.core.take()) {
            let _ = rt.block_on(core.stop());
            rt.shutdown_timeout(Duration::from_secs(2));
        }
        let _ = self.rollback_network_state();
        self.hold_files.clear();
        self.netns_map.cleanup_all();
    }
}
