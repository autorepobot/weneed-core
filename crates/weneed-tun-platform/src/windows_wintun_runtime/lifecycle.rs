// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use super::routes::{format_json_string, format_json_string_array, format_undo_context_json};

type StartWindowsTunParts<M> = (
    Box<[SocketAddr]>,
    Box<[SocketAddr]>,
    M,
    Arc<crate::LogRuntime>,
);

impl<M: Send + 'static> PreparedWindowsSystemTun<M> {
    /// Starts the prepared Windows Wintun adapters, routes, DNS, WFP filters, and runtime.
    ///
    /// # Errors
    ///
    /// Returns [`SystemTunStartError::Cancelled`] if `cancellation` fires during startup, or
    /// [`SystemTunStartError::Io`] if any adapter, routing, DNS, WFP, or runtime step fails.
    #[allow(
        clippy::too_many_lines,
        reason = "transacted Wintun startup keeps rollback state next to every mutation"
    )]
    pub fn start(
        self,
        cancellation: &CancellationToken,
    ) -> Result<StartedWindowsSystemTun<M>, SystemTunStartError> {
        if cancellation.is_cancelled() {
            return Err(SystemTunStartError::Cancelled);
        }
        let Self {
            devices,
            platform,
            wintun_dll_path,
            helper_script_path,
            state_root,
            pac_proxy,
            builder,
        } = self;

        let before_adapters: Vec<AdapterIdentity> = adapter_snapshot()
            .map_err(|error| SystemTunStartError::Io { kind: error.kind() })?
            .into_iter()
            .filter(|item| !item.name.starts_with("WeneedTcp-"))
            .collect();
        let run_guid = random_v4_guid()
            .map_err(|error| SystemTunStartError::Io { kind: error.kind() })?;

        let txn_root = state_root.unwrap_or_else(std::env::temp_dir);
        let txn_dir = txn_root.join(format!("weneed-tun-{run_guid}"));
        fs::create_dir_all(&txn_dir)
            .map_err(|error| SystemTunStartError::Io { kind: error.kind() })?;
        let helper_script = if let Some(path) = helper_script_path {
            path
        } else {
            let target = txn_dir.join("windows-tun-network.ps1");
            if let Err(error) = fs::write(&target, EMBEDDED_HELPER_PS1) {
                let _ = fs::remove_dir_all(&txn_dir);
                return Err(SystemTunStartError::Io { kind: error.kind() });
            }
            target
        };
        let lock_path = txn_dir.join("network.guard");
        let dev_count = devices.len();
        let journal = Arc::new(Mutex::new(TxnJournal {
            helper_script,
            txn_dir: txn_dir.clone(),
            lock_path,
            next_seq: 1,
            base_ops: Vec::new(),
            per_tun_route_ops: std::iter::repeat_with(|| None).take(dev_count).collect(),
            per_tun_routes: vec![Vec::new(); dev_count],
        }));

        let route_sync_stop = Arc::new(AtomicBool::new(false));
        let mut owner = WindowsSystemTunOwner {
            route_sync_stop: Arc::clone(&route_sync_stop),
            route_sync_thread: None,
            wfp_session: None,
            runtime: None,
            core: None,
            adapters: Vec::with_capacity(dev_count),
            before_adapters,
            journal: Arc::clone(&journal),
            pac_server: None,
            pac_restore: None,
            remove_txn_dir: txn_dir.clone(),
        };

        let start_res: io::Result<StartWindowsTunParts<M>> = (|| {
            let mut live_sessions = Vec::with_capacity(dev_count);
            let mut all_if_indices = Vec::with_capacity(dev_count);
            let mut all_tun_luids = Vec::with_capacity(dev_count);
            let mut reflect_permits = Vec::with_capacity(dev_count);

            for dev in &devices {
                if cancellation.is_cancelled() {
                    return Err(io::Error::new(
                        io::ErrorKind::Interrupted,
                        "startup cancelled",
                    ));
                }
                let guid = random_v4_guid()?;
                let session = match dev.tun.interface_name() {
                    Some(custom_name) => Session::create_named(
                        &wintun_dll_path,
                        CreateOptions {
                            name: custom_name.to_owned(),
                            guid,
                            mtu: usize::from(dev.tun.mtu()),
                            ring_capacity: WINTUN_RING_CAPACITY,
                        },
                    )?,
                    None => Session::create(
                        &wintun_dll_path,
                        CreateOptions {
                            name: format!("WeneedTcp-{guid}"),
                            guid,
                            mtu: usize::from(dev.tun.mtu()),
                            ring_capacity: WINTUN_RING_CAPACITY,
                        },
                    )?,
                };
                let created = session.receipt().clone();
                let hold = match session.hold_adapter() {
                    Ok(hold) => hold,
                    Err(error) => {
                        drop(session);
                        let _ = verify_adapter_closed(&created, &owner.before_adapters);
                        return Err(error);
                    }
                };
                owner.adapters.push(OwnedAdapter {
                    hold,
                    created: created.clone(),
                });
                live_sessions.push(session);
                all_if_indices.push(created.interface_index);
                all_tun_luids.push(created.luid);

                let peer_ips = dev.tcp_config.loopback_ipv4.clone();
                let peer_ips_v6 = dev.tcp_config.loopback_ipv6.clone();
                if !peer_ips.is_empty() || !peer_ips_v6.is_empty() {
                    reflect_permits.push(WfpReflectPermit {
                        tun_luid: created.luid,
                        peer_ips,
                        peer_ips_v6,
                    });
                }

                journal
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .apply_addresses(
                        &created,
                        dev.tun.ipv4_addresses(),
                        dev.tun.ipv6_addresses(),
                        usize::from(dev.tun.mtu()),
                    )?;
            }

            let any_auto_detect = devices
                .iter()
                .any(|dev| dev.tun.route().auto_detect_interface());
            let (runtime_platform, observed_source): (
                PlatformNetwork,
                Option<Arc<dyn NetworkChangeSource>>,
            ) = if any_auto_detect {
                let source: Arc<dyn NetworkChangeSource> =
                    WindowsNetworkSource::follow_system_ipv4_excluding(&all_if_indices)
                        .map_err(|error| io::Error::other(format!("{error}")))?;
                let iface_policy =
                    WindowsInterfacePolicy::follow_system_ipv4_excluding(&all_if_indices)?;
                let bound_platform =
                    prepare_outbound_socket_budget_platform(platform, Arc::new(iface_policy));
                (bound_platform, Some(source))
            } else {
                (platform, None)
            };

            let prepared_tun = builder(runtime_platform, observed_source)
                .map_err(io::Error::other)?;
            let live_meta = prepared_tun.planned_meta();
            let host_meta = live_meta.host_meta;
            let log_runtime = live_meta.log_runtime;
            let event_bus = live_meta.event_bus;

            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .thread_name("weneed-windows-tun")
                .build()?;

            let specs: Vec<TunDeviceRuntimeSpec> = devices
                .iter()
                .zip(live_sessions)
                .map(|(dev, session)| TunDeviceRuntimeSpec {
                    io: Box::new(WindowsPacketIo::new(session)),
                    tun: dev.tun.clone(),
                    tcp_config: dev.tcp_config.clone(),
                    udp_config: dev.udp_config.clone(),
                    dns_config: dev.dns_config.clone(),
                })
                .collect();
            let core = rt.block_on(prepared_tun.start_multi_tun(specs))?;
            let bound_listener_addrs = core.listener_addrs().to_vec().into_boxed_slice();
            let bound_api_addrs = core.api_listener_addrs().to_vec().into_boxed_slice();
            owner.runtime = Some(rt);
            owner.core = Some(core);

            let mut wfp_specs = Vec::new();
            let mut sync_targets = Vec::new();

            for (idx, (dev, owned_adapter)) in devices.iter().zip(owner.adapters.iter()).enumerate() {
                if cancellation.is_cancelled() {
                    return Err(io::Error::new(
                        io::ErrorKind::Interrupted,
                        "startup cancelled",
                    ));
                }
                let initial_versions = route_rule_set_versions(&dev.tun);
                let routes = match compute_windows_tun_routes_materialized(&dev.tun) {
                    Ok(routes) => routes,
                    Err(err) => {
                        let msg = err.to_string();
                        publish_tun_route_warning(&log_runtime, &event_bus, dev.tun.tag(), &msg);
                        return Err(io::Error::other(msg));
                    }
                };
                if dev.tun.route().auto_route() && !routes.prefixes.is_empty() {
                    journal
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .apply_routes(idx, &owned_adapter.created, &routes.prefixes)?;
                } else if let Some(slot) = journal
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .per_tun_routes
                    .get_mut(idx)
                {
                    slot.clone_from(&routes.prefixes);
                }

                if !dev.dns_servers.is_empty() {
                    if cancellation.is_cancelled() {
                        return Err(io::Error::new(
                            io::ErrorKind::Interrupted,
                            "startup cancelled",
                        ));
                    }
                    journal
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .apply_dns(&owned_adapter.created, &dev.dns_servers)?;
                }

                if !dev.wfp_rules.is_empty() {
                    wfp_specs.push(WfpTunSpec {
                        rules: dev.wfp_rules.clone(),
                        has_ipv4_routes: dev.tun.route().auto_route() && routes.has_v4,
                        has_ipv6_routes: dev.tun.route().auto_route() && routes.has_v6,
                    });
                }

                let has_live = dev.tun.route().auto_route()
                    && (dev
                        .tun
                        .route()
                        .include_rule_set_sources()
                        .iter()
                        .any(TunRouteRuleSetSource::is_live)
                        || dev
                            .tun
                            .route()
                            .exclude_rule_set_sources()
                            .iter()
                            .any(TunRouteRuleSetSource::is_live));
                if has_live {
                    sync_targets.push(LiveRouteSyncTarget {
                        idx,
                        tun: dev.tun.clone(),
                        created: owned_adapter.created.clone(),
                        last_versions: initial_versions,
                    });
                }
            }

            let has_leak_filters = !wfp_specs.is_empty() && !expand_specs(&wfp_specs).is_empty();
            let has_reflect_permits = !reflect_permits.is_empty();
            if has_leak_filters || has_reflect_permits {
                if cancellation.is_cancelled() {
                    return Err(io::Error::new(
                        io::ErrorKind::Interrupted,
                        "startup cancelled",
                    ));
                }
                let exe_path = std::env::current_exe()?;
                let wfp_guid = random_v4_guid()?;
                let session = WfpSession::open_with_reflect(
                    &exe_path,
                    wfp_guid,
                    &wfp_specs,
                    &all_tun_luids,
                    &reflect_permits,
                )?;
                if has_leak_filters {
                let receipt_json = format!(
                        "{{\"sublayer_guid\":{},\"filter_count\":{}}}",
                        format_json_string(&wfp_guid.to_string()),
                        session.filter_count(),
                    );
                    fs::write(txn_dir.join("wfp-receipt.json"), receipt_json)?;
                }
                owner.wfp_session = Some(session);
            }

            if let Some((proxy_plan, match_domains, bypass_domains)) = pac_proxy {
                let pac_script = crate::tun_core::build_tun_http_proxy_pac_script(
                    proxy_plan.endpoint(),
                    &match_domains,
                    &bypass_domains,
                );
                let pac_server = crate::tun_core::TunLoopbackPacServer::start(pac_script)?;
                let pac_url = pac_server.url().to_owned();
                let pac_restore = WindowsPacProxyRestore::apply_pac(&pac_url)?;
                owner.pac_server = Some(pac_server);
                owner.pac_restore = Some(pac_restore);
            }

            if !sync_targets.is_empty() {
                let sync_journal = Arc::clone(&journal);
                let sync_log = Arc::clone(&log_runtime);
                let sync_bus = Arc::clone(&event_bus);
                let sync_stop = Arc::clone(&route_sync_stop);
                let sync_cancel = cancellation.clone();
                let handle = std::thread::Builder::new()
                    .name("weneed-tun-route-sync".to_owned())
                    .spawn(move || {
                        run_live_route_sync_loop(
                            sync_targets,
                            &sync_journal,
                            &sync_log,
                            &sync_bus,
                            &sync_stop,
                            &sync_cancel,
                        );
                    })?;
                owner.route_sync_thread = Some(handle);
            }

            Ok((bound_listener_addrs, bound_api_addrs, host_meta, log_runtime))
        })();

        match start_res {
            Ok((bound_listener_addrs, bound_api_addrs, host_meta, log_runtime)) => {
                Ok(StartedWindowsSystemTun {
                    owner,
                    bound_listener_addrs,
                    bound_api_addrs,
                    host_meta,
                    log_runtime,
                })
            }
            Err(error) => {
                eprintln!("error: windows TUN start failed: {error}");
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

struct LiveRouteSyncTarget {
    idx: usize,
    tun: NativeTunPlan,
    created: CreationReceipt,
    last_versions: Vec<u64>,
}

fn run_live_route_sync_loop(
    mut targets: Vec<LiveRouteSyncTarget>,
    journal: &Arc<Mutex<TxnJournal>>,
    log_runtime: &Arc<crate::LogRuntime>,
    event_bus: &Arc<crate::EventBus>,
    stop_flag: &Arc<AtomicBool>,
    cancellation: &CancellationToken,
) {
    while !stop_flag.load(Ordering::Acquire) && !cancellation.is_cancelled() {
        for _ in 0..2 {
            if stop_flag.load(Ordering::Acquire) || cancellation.is_cancelled() {
                return;
            }
            std::thread::sleep(ROUTE_SYNC_POLL_SLICE);
        }
        for target in &mut targets {
            let next_versions = route_rule_set_versions(&target.tun);
            if next_versions == target.last_versions {
                continue;
            }
            target.last_versions = next_versions;

            let new_routes = match compute_windows_tun_routes_materialized(&target.tun) {
                Ok(routes) => routes.prefixes,
                Err(err) => {
                    let msg = err.to_string();
                    publish_tun_route_warning(log_runtime, event_bus, target.tun.tag(), &msg);
                    continue;
                }
            };

            let mut guard = journal
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if guard
                .per_tun_routes
                .get(target.idx)
                .is_some_and(|existing| *existing == new_routes)
            {
                continue;
            }
            let old_routes = guard
                .per_tun_routes
                .get(target.idx)
                .cloned()
                .unwrap_or_default();
            let old_op = guard
                .per_tun_route_ops
                .get_mut(target.idx)
                .and_then(Option::take);
            if let Some(op) = old_op.as_ref()
                && let Err(err) = guard.restore_one(op)
            {
                let msg = format!(
                    "failed to remove previous TUN routes for '{}': {err}",
                    target.tun.tag()
                );
                publish_tun_route_warning(log_runtime, event_bus, target.tun.tag(), &msg);
                if let Some(slot) = guard.per_tun_route_ops.get_mut(target.idx) {
                    *slot = old_op;
                }
                continue;
            }
            if new_routes.is_empty() {
                if let Some(slot) = guard.per_tun_routes.get_mut(target.idx) {
                    slot.clear();
                }
                continue;
            }
            if let Err(err) = guard.apply_routes(target.idx, &target.created, &new_routes) {
                let msg = format!(
                    "failed to apply updated TUN routes for '{}': {err}",
                    target.tun.tag()
                );
                publish_tun_route_warning(log_runtime, event_bus, target.tun.tag(), &msg);
                if let Some(failed_op) = guard
                    .per_tun_route_ops
                    .get_mut(target.idx)
                    .and_then(Option::take)
                {
                    let _ = guard.restore_one(&failed_op);
                }
                if old_routes.is_empty() {
                    if let Some(slot) = guard.per_tun_routes.get_mut(target.idx) {
                        slot.clear();
                    }
                } else {
                    let _ = guard.apply_routes(target.idx, &target.created, &old_routes);
                }
            }
        }
    }
}

fn prepare_outbound_socket_budget_platform(
    platform: PlatformNetwork,
    policy: Arc<WindowsInterfacePolicy>,
) -> PlatformNetwork {
    platform.with_socket_policy(policy)
}

impl WindowsSystemTunOwner {
    pub fn is_finished(&self) -> bool {
        self.core.as_ref().is_some_and(|c| c.is_finished())
    }

    pub fn request_stop(&self) {
        self.route_sync_stop.store(true, Ordering::Release);
        if let Some(core) = &self.core {
            core.request_stop();
        }
    }

    /// Shuts down the Windows TUN runtime, restores routes/DNS/PAC state, and verifies adapter removal.
    ///
    /// # Errors
    ///
    /// Returns [`crate::tun_hooks::SystemTunShutdownError`] if any cleanup, rollback, or adapter-closure verification step failed.
    pub fn shutdown(mut self) -> Result<(), crate::tun_hooks::SystemTunShutdownError> {
        let mut clean = true;
        if let Some(pac_restore) = self.pac_restore.take()
            && let Err(err) = pac_restore.restore()
        {
            eprintln!("error: windows TUN PAC registry restore failed: {err}");
            clean = false;
        }
        drop(self.pac_server.take());
        self.route_sync_stop.store(true, Ordering::Release);
        if let Some(handle) = self.route_sync_thread.take()
            && let Err(err) = handle.join()
        {
            eprintln!("error: weneed-tun-route-sync thread panicked: {err:?}");
            clean = false;
        }

        drop(self.wfp_session.take());

        if let (Some(rt), Some(core)) = (self.runtime.take(), self.core.take()) {
            match rt.block_on(core.stop()) {
                Ok(report) => {
                    if !report.cleanup_clean {
                        eprintln!(
                            "error: windows TUN core cleanup incomplete: shutdown_bound_exceeded={}, network_active_leases={}, packet_error={:?}, registry_entries={}, raw_io={}, active={}, tasks_started={}, tasks_finished={}, tasks_joined={}",
                            report.shutdown_bound_exceeded,
                            report.network_active_leases,
                            report.packet_error,
                            report.registry_entries,
                            report.raw_io,
                            report.snapshot.active,
                            report.snapshot.tasks_started,
                            report.snapshot.tasks_finished,
                            report.snapshot.tasks_joined,
                        );
                        clean = false;
                    }
                }
                Err(err) => {
                    eprintln!("error: windows TUN core.stop() failed: {err}");
                    clean = false;
                }
            }
            rt.shutdown_timeout(Duration::from_secs(2));
        }

        {
            let mut journal = self
                .journal
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let route_ops: Vec<AppliedTxnOp> = journal
                .per_tun_route_ops
                .iter_mut()
                .filter_map(Option::take)
                .collect();
            for op in route_ops.iter().rev() {
                if let Err(err) = journal.restore_one(op) {
                    eprintln!(
                        "error: windows TUN journal restore_one failed for action={} seq={}: {err}",
                        op.action, op.seq
                    );
                    clean = false;
                }
            }
            for op in journal.base_ops.iter().rev() {
                if let Err(err) = journal.restore_one(op) {
                    eprintln!(
                        "error: windows TUN journal restore_one failed for action={} seq={}: {err}",
                        op.action, op.seq
                    );
                    clean = false;
                }
            }
        }

        let receipts: Vec<CreationReceipt> = self
            .adapters
            .drain(..)
            .map(|owned| {
                drop(owned.hold);
                owned.created
            })
            .collect();
        for created in &receipts {
            if !verify_owned_adapter_closed(created, &self.before_adapters) {
                clean = false;
            }
        }
        if clean {
            let _ = fs::remove_dir_all(&self.remove_txn_dir);
            Ok(())
        } else {
            Err(crate::tun_hooks::SystemTunShutdownError)
        }
    }
}

#[derive(Clone, Copy)]
struct HelperInvocation<'a> {
    action: &'a str,
    receipt_path: &'a Path,
    before_path: Option<&'a Path>,
    undo_context_path: Option<&'a Path>,
    allow_missing_adapter: bool,
    extra_args: &'a [&'a str],
}

impl TxnJournal {
    fn alloc_seq(&mut self) -> u64 {
        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        seq
    }

    fn apply_addresses(
        &mut self,
        created: &CreationReceipt,
        ipv4_addrs: &[(Ipv4Addr, u8)],
        ipv6_addrs: &[(Ipv6Addr, u8)],
        mtu: usize,
    ) -> io::Result<()> {
        if let &[(address, prefix_len)] = ipv4_addrs
            && ipv6_addrs.is_empty()
        {
            return self.apply_address(created, address, prefix_len, mtu);
        }
        let seq = self.alloc_seq();
        let before_path = self.txn_dir.join(format!("{seq:08}-before.json"));
        let receipt_path = self.txn_dir.join(format!("{seq:08}-receipt.json"));
        let mtu_str = mtu.to_string();
        let mut addrs_json = String::from("[");
        let mut first = true;
        for &(ip4, plen4) in ipv4_addrs {
            if !first {
                addrs_json.push(',');
            }
            first = false;
            let _ = write!(
                addrs_json,
                "{{\"address\":{},\"prefix_length\":{plen4}}}",
                format_json_string(&ip4.to_string())
            );
        }
        for &(ip6, plen6) in ipv6_addrs {
            if !first {
                addrs_json.push(',');
            }
            first = false;
            let _ = write!(
                addrs_json,
                "{{\"address\":{},\"prefix_length\":{plen6}}}",
                format_json_string(&ip6.to_string())
            );
        }
        addrs_json.push(']');
        let params_json = format!("{{\"addresses\":{addrs_json},\"mtu\":{mtu}}}");
        self.base_ops.push(AppliedTxnOp {
            seq,
            created: created.clone(),
            action: "apply-address",
            parameters_json: params_json,
            before_path: before_path.clone(),
            receipt_path: receipt_path.clone(),
        });
        self.run_helper(
            created,
            HelperInvocation {
                action: "apply-address",
                receipt_path: &receipt_path,
                before_path: Some(&before_path),
                undo_context_path: None,
                allow_missing_adapter: false,
                extra_args: &["-AddressesJson", &addrs_json, "-Mtu", &mtu_str],
            },
        )
    }

    fn apply_address(
        &mut self,
        created: &CreationReceipt,
        address: Ipv4Addr,
        prefix_len: u8,
        mtu: usize,
    ) -> io::Result<()> {
        let seq = self.alloc_seq();
        let before_path = self.txn_dir.join(format!("{seq:08}-before.json"));
        let receipt_path = self.txn_dir.join(format!("{seq:08}-receipt.json"));
        let addr_str = address.to_string();
        let plen_str = prefix_len.to_string();
        let mtu_str = mtu.to_string();
        let params_json = format!(
            "{{\"address\":{},\"prefix_length\":{prefix_len},\"mtu\":{mtu}}}",
            format_json_string(&addr_str)
        );
        self.base_ops.push(AppliedTxnOp {
            seq,
            created: created.clone(),
            action: "apply-address",
            parameters_json: params_json,
            before_path: before_path.clone(),
            receipt_path: receipt_path.clone(),
        });
        self.run_helper(
            created,
            HelperInvocation {
                action: "apply-address",
                receipt_path: &receipt_path,
                before_path: Some(&before_path),
                undo_context_path: None,
                allow_missing_adapter: false,
                extra_args: &[
                    "-Address",
                    &addr_str,
                    "-PrefixLength",
                    &plen_str,
                    "-Mtu",
                    &mtu_str,
                ],
            },
        )
    }

    fn apply_routes(
        &mut self,
        tun_idx: usize,
        created: &CreationReceipt,
        routes: &[String],
    ) -> io::Result<()> {
        let seq = self.alloc_seq();
        let before_path = self.txn_dir.join(format!("{seq:08}-before.json"));
        let receipt_path = self.txn_dir.join(format!("{seq:08}-receipt.json"));
        let routes_json = format_json_string_array(routes);
        let params_json = format!("{{\"destination_prefixes\":{routes_json}}}");
        if let Some(op_slot) = self.per_tun_route_ops.get_mut(tun_idx) {
            *op_slot = Some(AppliedTxnOp {
                seq,
                created: created.clone(),
                action: "apply-routes",
                parameters_json: params_json,
                before_path: before_path.clone(),
                receipt_path: receipt_path.clone(),
            });
        }
        if let Some(route_slot) = self.per_tun_routes.get_mut(tun_idx) {
            *route_slot = routes.to_vec();
        }
        self.run_helper(
            created,
            HelperInvocation {
                action: "apply-routes",
                receipt_path: &receipt_path,
                before_path: Some(&before_path),
                undo_context_path: None,
                allow_missing_adapter: false,
                extra_args: &["-RoutesJson", &routes_json],
            },
        )
    }

    fn apply_dns(&mut self, created: &CreationReceipt, servers: &[String]) -> io::Result<()> {
        let seq = self.alloc_seq();
        let before_path = self.txn_dir.join(format!("{seq:08}-before.json"));
        let receipt_path = self.txn_dir.join(format!("{seq:08}-receipt.json"));
        let dns_json = format_json_string_array(servers);
        let params_json = format!("{{\"servers\":{dns_json}}}");
        self.base_ops.push(AppliedTxnOp {
            seq,
            created: created.clone(),
            action: "apply-dns",
            parameters_json: params_json,
            before_path: before_path.clone(),
            receipt_path: receipt_path.clone(),
        });
        self.run_helper(
            created,
            HelperInvocation {
                action: "apply-dns",
                receipt_path: &receipt_path,
                before_path: Some(&before_path),
                undo_context_path: None,
                allow_missing_adapter: false,
                extra_args: &["-DnsServersJson", &dns_json],
            },
        )
    }

    fn restore_one(&self, op: &AppliedTxnOp) -> io::Result<()> {
        let undo_path = self.txn_dir.join(format!("{:08}-undo.json", op.seq));
        let restore_receipt = self
            .txn_dir
            .join(format!("{:08}-restore-receipt.json", op.seq));
        let undo_json = format_undo_context_json(
            &op.created,
            op.action,
            &op.parameters_json,
            &op.before_path,
            &op.receipt_path,
        );
        fs::write(&undo_path, undo_json)?;
        self.run_helper(
            &op.created,
            HelperInvocation {
                action: "restore-operation",
                receipt_path: &restore_receipt,
                before_path: None,
                undo_context_path: Some(&undo_path),
                allow_missing_adapter: true,
                extra_args: &[],
            },
        )
    }

    fn run_helper(
        &self,
        created: &CreationReceipt,
        spec: HelperInvocation<'_>,
    ) -> io::Result<()> {
        let HelperInvocation {
            action,
            receipt_path,
            before_path,
            undo_context_path,
            allow_missing_adapter,
            extra_args,
        } = spec;
        let index_str = created.interface_index.to_string();
        let guid_str = created.guid.to_string();
        let mut cmd = Command::new(POWERSHELL_EXE);
        cmd.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .arg("-NoLogo")
            .arg("-NoProfile")
            .arg("-ExecutionPolicy")
            .arg("Bypass")
            .arg("-File")
            .arg(&self.helper_script)
            .arg("-Action")
            .arg(action)
            .arg("-ReceiptPath")
            .arg(receipt_path)
            .arg("-InterfaceIndex")
            .arg(&index_str)
            .arg("-InterfaceGuid")
            .arg(&guid_str)
            .arg("-InterfaceName")
            .arg(&created.name)
            .arg("-LockPath")
            .arg(&self.lock_path);
        if let Some(before) = before_path {
            cmd.arg("-BeforePath").arg(before);
        }
        if let Some(undo) = undo_context_path {
            cmd.arg("-UndoContextPath").arg(undo);
        }
        if allow_missing_adapter {
            cmd.arg("-AllowMissingAdapter");
        }
        cmd.args(extra_args);

        let mut child = cmd.spawn()?;
        let deadline = Instant::now() + HELPER_TIMEOUT;
        let status = loop {
            if let Some(status) = child.try_wait()? {
                break status;
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("Windows TUN helper {action} timed out"),
                ));
            }
            std::thread::sleep(Duration::from_millis(25));
        };
        let receipt_ok = fs::read_to_string(receipt_path)
            .ok()
            .and_then(|text| json_top_level_bool(&text, "success"))
            == Some(true);
        if !status.success() || !receipt_ok {
            return Err(io::Error::other(format!(
                "Windows TUN helper {action} failed (exit={:?}, receipt_ok={receipt_ok})",
                status.code()
            )));
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum CloseDisposition {
    Clean,
    OwnedClosedWithHostDrift,
    Failed,
}

fn classify_close_verification(closed: &weneed_windows_tun::CloseVerification) -> CloseDisposition {
    if closed.stable {
        CloseDisposition::Clean
    } else if closed.owned_adapter_absent_confirmed() {
        CloseDisposition::OwnedClosedWithHostDrift
    } else {
        CloseDisposition::Failed
    }
}

fn verify_owned_adapter_closed(
    created: &CreationReceipt,
    before_adapters: &[AdapterIdentity],
) -> bool {
    let mut closed = verify_adapter_closed(created, before_adapters);
    let mut disposition = classify_close_verification(&closed);
    if disposition == CloseDisposition::Failed {
        closed = verify_adapter_closed(created, before_adapters);
        disposition = classify_close_verification(&closed);
    }
    match disposition {
        CloseDisposition::Clean => true,
        CloseDisposition::OwnedClosedWithHostDrift => {
            eprintln!(
                "warning: windows TUN adapter '{}' closed cleanly, but unrelated host adapter identities changed during close verification: verification_error={:?}, last_observation={:?}",
                created.name,
                closed.verification_error,
                closed.observations.last(),
            );
            true
        }
        CloseDisposition::Failed => {
            eprintln!(
                "error: windows TUN verify_adapter_closed failed for '{}': verification_error={:?}, last_observation={:?}",
                created.name,
                closed.verification_error,
                closed.observations.last(),
            );
            false
        }
    }
}

fn random_v4_guid() -> io::Result<AdapterGuid> {
    let mut bytes = [0u8; 16];
    aws_lc_rs::rand::fill(&mut bytes)
        .map_err(|_| io::Error::other("CSPRNG failure generating adapter GUID"))?;
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    if bytes == [0; 16] {
        bytes[0] = 1;
    }
    Ok(AdapterGuid(bytes))
}

#[cfg(test)]
mod close_verification_tests {
    use super::*;
    use weneed_windows_tun::{CloseObservation, CloseVerification};

    fn obs(
        absent: Option<bool>,
        preserved: Option<bool>,
        error: Option<&str>,
    ) -> CloseObservation {
        CloseObservation {
            elapsed: Duration::from_millis(25),
            owned_adapter_absent: absent,
            preexisting_adapter_identities_preserved: preserved,
            error_kind: error.map(|_| io::ErrorKind::Other),
            raw_os_error: None,
            error: error.map(str::to_owned),
        }
    }

    #[test]
    fn classify_close_verification_clean() {
        let closed = CloseVerification {
            stable: true,
            owned_adapter_absent: true,
            preexisting_adapter_identities_preserved: true,
            verification_error: None,
            observations: vec![
                obs(Some(true), Some(true), None),
                obs(Some(true), Some(true), None),
            ],
        };
        assert_eq!(classify_close_verification(&closed), CloseDisposition::Clean);
    }

    #[test]
    fn classify_close_verification_owned_closed_with_host_drift() {
        let closed = CloseVerification {
            stable: false,
            owned_adapter_absent: false,
            preexisting_adapter_identities_preserved: false,
            verification_error: Some(
                "adapter close did not reach two consecutive complete matching snapshots".into(),
            ),
            observations: vec![
                obs(Some(true), Some(false), None),
                obs(Some(true), Some(false), None),
            ],
        };
        assert_eq!(
            classify_close_verification(&closed),
            CloseDisposition::OwnedClosedWithHostDrift
        );
    }

    #[test]
    fn classify_close_verification_failed_on_presence_error_or_insufficient_observations() {
        let still_present = CloseVerification {
            stable: false,
            owned_adapter_absent: false,
            preexisting_adapter_identities_preserved: false,
            verification_error: Some("adapter still present".into()),
            observations: vec![
                obs(Some(false), Some(true), None),
                obs(Some(false), Some(true), None),
            ],
        };
        assert_eq!(
            classify_close_verification(&still_present),
            CloseDisposition::Failed
        );

        let trailing_error = CloseVerification {
            stable: false,
            owned_adapter_absent: false,
            preexisting_adapter_identities_preserved: false,
            verification_error: Some("snapshot failed".into()),
            observations: vec![
                obs(Some(true), Some(false), None),
                obs(Some(true), Some(false), None),
                obs(None, None, Some("snapshot failed")),
            ],
        };
        assert_eq!(
            classify_close_verification(&trailing_error),
            CloseDisposition::Failed
        );

        let single_observation = CloseVerification {
            stable: false,
            owned_adapter_absent: false,
            preexisting_adapter_identities_preserved: false,
            verification_error: Some("only one snapshot".into()),
            observations: vec![obs(Some(true), Some(false), None)],
        };
        assert_eq!(
            classify_close_verification(&single_observation),
            CloseDisposition::Failed
        );
    }
}
