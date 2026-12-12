// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Persistent, file-controlled Windows TUN instance and exact recovery transaction.
#[allow(clippy::wildcard_imports, reason = "submodule inherits shared Windows TUN lifecycle types and helpers from parent example module")]
use super::*;
use std::collections::BTreeSet;
use std::process::Command;
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use weneed_runtime::WindowsNetworkSource;
use weneed_runtime::tun_core::{TunCore, TunCoreReport, TunFlowRecord, TunUdpConfig};
use weneed_tun_tcp::DropDiagnosticsConfig;
use weneed_windows_tun::{
    AdapterHold, AdapterIdentity, atomic_replace, close_recovered_adapter, current_process_start,
    process_matches,
};
mod causal;
mod config;
mod control;
mod journal;
mod process;
use causal::{CausalExportState, summary_json as causal_summary_json};
use config::{
    ServiceConfig, adapters_json, atomic_json, configured_dns_owner_json, create_json,
    dispatcher_json, drops_json, identity_json, invoke_helper, nanos, native_resources_json,
    network_monitor_json, now_nanos, parse_service, platform_json, read_json, request_id,
    stack_json, tasks_json, udp_json, validate_approval, write_state,
};
use control::{Control, OwnerGuard, status_client, stop_client};
use journal::{Journal, adapter_receipt, fault, recover_all};

fn save(directory: &Path, name: &str, value: &Value) -> Result<(), Box<dyn Error>> {
    fs::create_dir_all(directory)?;
    create_json(&directory.join(name), value)
}

fn report_json(
    report: &TunCoreReport,
    associations: &Value,
    completed: &[TunFlowRecord],
    platform: Option<weneed_runtime::PlatformNetworkReport>,
    authority: &NetworkAuthority,
    config_directory: &Path,
) -> Value {
    let flow_records = completed
        .iter()
        .chain(report.records.iter())
        .map(flow_record_json)
        .collect::<Vec<_>>();
    let udp_records = report.udp.records.iter().map(|record| {
        json!({"id":record.id,"source":record.source.to_string(),"destination":record.destination.to_string(),"logical_domain":record.logical_domain,"outbound_index":record.outbound_index,"network_lease_id":record.network_lease_id,"blocked":record.blocked,"sent_datagrams":record.sent_datagrams,"received_datagrams":record.received_datagrams,"sent_bytes":record.sent_bytes,"received_bytes":record.received_bytes,"end":format!("{:?}",record.end)})
    }).collect::<Vec<_>>();
    #[cfg(feature = "transport-grpc")]
    let grpc = config::grpc_json(report.grpc);
    #[cfg(not(feature = "transport-grpc"))]
    let grpc = Value::Null;
    #[cfg(feature = "transport-anytls")]
    let anytls_pool = config::anytls_pool_json(&report.anytls_pool);
    #[cfg(not(feature = "transport-anytls"))]
    let anytls_pool = Value::Null;
    json!({
        "snapshot_stage":"after_core_join",
        "cleanup_clean":report.cleanup_clean,
        "drain_timed_out":report.drain_timed_out,
        "shutdown_bound_exceeded":report.shutdown_bound_exceeded,
        "shutdown_duration_ms":report.shutdown_duration.as_millis(),
        "packet_error":report.packet_error.map(|value|format!("{value:?}")),
        "configured_dns_joined":report.configured_dns_joined,
        "network_active_leases":report.network_active_leases,
        "network_causal":causal_summary_json(&authority.network_causal_summary()),
        "network_causal_export":read_json(&config_directory.join("NETWORK_CAUSAL_EXPORT.json")).ok(),
        "tasks":tasks_json(report.snapshot),
        "native_resources":native_resources_json(report.native_resources),
        "raw_io":report.raw_io,
        "registry_entries":report.registry_entries,
        "dispatcher":dispatcher_json(report.dispatcher),
        "configured_dns_owner":configured_dns_owner_json(report.configured_dns_owner.as_ref()),
        "grpc":grpc,
        "anytls_pool":anytls_pool,
        "udp":udp_json(Some(report.udp.snapshot)),
        "stack":stack_json(report.stack.as_ref().map(|stack|stack.snapshot)),
        "drop_diagnostics":report.stack.as_ref().map(|stack|drops_json(&stack.drop_diagnostics)),
        "dns":dns_snapshot_json(report.dns),
        "dns_associations":associations,
        "dns_associations_snapshot_stage":"before_core_join",
        "flow_records":flow_records,
        "udp_records":udp_records,
        "network_monitor":network_monitor_json(report.network_monitor.clone(), true),
        "network_authority":format!("{:#?}",authority.snapshot()),
        "network_authority_scope":config::network_authority_scope_json(&authority.snapshot()),
        "platform":platform.map(platform_json),
        "debug":format!("{report:#?}")
    })
}

pub(super) fn prepare_observed(
    settings: &Settings,
    created: &CreationReceipt,
) -> Result<(PreparedTunCore, PlatformNetwork, Value), Box<dyn Error>> {
    let (source, interface_policy, egress) = match settings.mode {
        EgressMode::FixedIpv4 => {
            let source = WindowsNetworkSource::fixed_ipv4(settings.interface, settings.local)?;
            let identity = source
                .fixed_identity()
                .ok_or("fixed source did not return an interface identity")?;
            let policy = WindowsInterfacePolicy::fixed_ipv4(
                identity.clone(),
                settings.local,
                created.interface_index,
            )?;
            let egress = json!({
                "mode":"fixed_ipv4",
                "configured_interface_index":settings.interface,
                "configured_local_ipv4":settings.local.to_string(),
                "interface_index":identity.interface_index,
                "luid":identity.luid,
                "guid":identity.guid,
                "incarnation":identity.incarnation,
                "source_epoch":identity.source_epoch,
                "observation":"startup_pin; current generation is in network_authority"
            });
            (source, policy, egress)
        }
        EgressMode::FollowSystemIpv4 => {
            let source = WindowsNetworkSource::follow_system_ipv4(created.interface_index)?;
            let selected = source
                .selected_path()
                .ok_or("FollowSystem default path absent")?;
            let identity = selected
                .interface_identity()
                .cloned()
                .ok_or("FollowSystem path lacks actual interface identity")?;
            let policy = WindowsInterfacePolicy::follow_system_ipv4(created.interface_index)?;
            let egress = json!({
                "mode":"follow_system_ipv4",
                "configured_interface_index":null,
                "configured_local_ipv4":null,
                "tun_interface_index":created.interface_index,
                "initial_selection":{
                    "interface_index":identity.interface_index,
                    "luid":identity.luid,
                    "guid":identity.guid,
                    "incarnation":identity.incarnation,
                    "source_epoch":identity.source_epoch,
                    "local_ipv4":selected.local_address,
                },
                "observation":"latest trusted default for new admission; valid old bindings retained; current knowledge is in network_authority"
            });
            (source, policy, egress)
        }
    };
    let network = PlatformNetwork::new(Arc::new(interface_policy), PlatformNetworkCoverage::all());
    let prepared = PreparedTunCore::prepare_observed(
        &parse_native_config_json(&settings.config.to_string())?,
        NoDns,
        FirstAddress,
        network.clone(),
        policy()?,
        None,
        source,
    )?;
    Ok((
        if let Some(dns) = &settings.dns {
            prepared.with_dns_config(dns.clone())?
        } else {
            prepared
        },
        network,
        egress,
    ))
}
fn verify_private_directory(
    config: &ServiceConfig,
    initialize: bool,
) -> Result<Value, Box<dyn Error>> {
    let mut command = Command::new(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe");
    command.args([
        "-NoLogo",
        "-NoProfile",
        "-NonInteractive",
        "-ExecutionPolicy",
        "Bypass",
        "-Command",
        include_str!("permissions.ps1"),
    ]);
    command.env("WENEED_TUN_CONTROL_DIRECTORY", &config.directory);
    command.env(
        "WENEED_TUN_CONTROL_INITIALIZE",
        if initialize { "1" } else { "0" },
    );
    let output = process::run(&mut command, Duration::from_secs(30))?;
    if output.timed_out || !output.status.success() {
        return Err(format!(
            "private control storage validation failed: {}",
            String::from_utf8_lossy(&output.stderr)
        )
        .into());
    }
    Ok(serde_json::from_slice(&output.stdout)?)
}

#[allow(
    clippy::too_many_lines,
    reason = "Startup, Core join, recovery, and control completion share one owner lifetime"
)]
fn run_service(settings: &Settings, value: &Value) -> Result<(), Box<dyn Error>> {
    validate_approval(value)?;
    let config = parse_service(value)?;
    if config.directory.join("state.json").exists() {
        let previous = read_json(&config.directory.join("state.json"))?;
        if previous.get("instance_id").and_then(Value::as_str) == Some(&config.instance_id)
            && previous.get("generation").and_then(Value::as_u64) == Some(config.generation)
            && previous.get("phase").and_then(Value::as_str) == Some("stopped")
        {
            println!(
                "instance generation already stopped; use a fresh control directory for a new generation"
            );
            return Ok(());
        }
        return Err(
            "control_directory already contains another generation; use a fresh directory".into(),
        );
    }
    let acl = verify_private_directory(&config, true)?;
    let _owner = OwnerGuard::acquire(&config)?;
    atomic_json(&config.directory.join("ACL_RECEIPT.json"), &acl)?;
    let before = adapter_snapshot()?;
    if settings.mode == EgressMode::FixedIpv4
        && !before
            .iter()
            .any(|item| item.interface_index == settings.interface)
    {
        return Err("approved outbound interface absent".into());
    }
    atomic_json(&config.directory.join("RUN_INPUT.json"), value)?;
    atomic_json(
        &config.directory.join("ADAPTERS_BEFORE.json"),
        &adapters_json(&before),
    )?;
    write_state(&config, "starting", None, None, None)?;
    let control = match Control::new(&config) {
        Ok(control) => control,
        Err(error) => {
            let recovery = recover_all(&config, settings, None, None)?;
            let clean = recovery.get("success").and_then(Value::as_bool) == Some(true);
            write_state(
                &config,
                if clean { "stopped" } else { "recovery_pending" },
                None,
                None,
                Some(&error.to_string()),
            )?;
            return Err(error);
        }
    };
    let mut stop_request = None;
    let mut session = None;
    let mut adapter_hold = None;
    let mut core = None;
    let mut causal_export = None;
    let mut platform_observer = None;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let mut result = (|| -> Result<(), Box<dyn Error>> {
        if let Some(request) = control.take()? {
            stop_request = Some(request);
            return Err("stop requested before adapter creation".into());
        }
        let mut journal = Journal::new(&config.directory.join("journal"))?;
        save(
            &config.directory.join("journal"),
            "00000000-create-intent.json",
            &json!({"instance_id":config.instance_id,"generation":config.generation,"guid":settings.options.guid.to_string(),"intent_at_unix_nanos":now_nanos()}),
        )?;
        let created_session = Session::create(&settings.dll, settings.options.clone())?;
        let created = created_session.receipt().clone();
        adapter_hold = Some(created_session.hold_adapter()?);
        session = Some(created_session);
        fault(&config, "adapter")?;
        save(
            &config.directory.join("journal"),
            "00000000-create-result.json",
            &receipt(&created),
        )?;
        atomic_json(
            &config.directory.join("ADAPTER_HOLD.json"),
            &json!({"retained_creation_handle":true,"identity":receipt(&created)}),
        )?;
        let baseline = invoke_helper(
            &config,
            &created,
            "query",
            &json!({}),
            &config.directory.join("NETWORK_BASELINE.json"),
            false,
        )?;
        if baseline.get("state").is_none() {
            return Err("created adapter network baseline is absent".into());
        }
        write_state(&config, "starting", Some(&created), None, None)?;
        if let Some(request) = control.take()? {
            stop_request = Some(request);
            return Err("stop requested during startup".into());
        }
        journal.apply(
            &config,
            &created,
            "apply-address",
            json!({"address":config.address.to_string()}),
        )?;
        write_state(&config, "starting", Some(&created), None, None)?;
        if let Some(request) = control.take()? {
            stop_request = Some(request);
            return Err("stop requested during startup".into());
        }
        if !config.routes.is_empty() {
            journal.apply(
                &config,
                &created,
                "apply-routes",
                json!({"destination_prefixes":config.routes}),
            )?;
            if let Some(request) = control.take()? {
                stop_request = Some(request);
                return Err("stop requested during startup".into());
            }
        }
        if !config.dns_servers.is_empty() {
            journal.apply(&config,&created,"apply-dns",json!({"servers":config.dns_servers.iter().map(ToString::to_string).collect::<Vec<_>>() }))?;
        }
        fault(&config, "network")?;
        let (prepared, network_observer, egress) = prepare_observed(settings, &created)?;
        atomic_json(&config.directory.join("FIXED_EGRESS.json"), &egress)?;
        atomic_json(&config.directory.join("EGRESS_MODE.json"), &egress)?;
        platform_observer = Some(network_observer.clone());
        let started_core = runtime.block_on(async {
            let backend = WindowsPacketIo::new(
                session
                    .take()
                    .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "session missing"))?,
            );
            prepared
                .start_with_udp(backend, config.tcp.clone(), TunUdpConfig::default())
                .await
        })?;
        core = Some(started_core);
        let core_ref = core.as_ref().unwrap();
        causal_export = Some(CausalExportState::new(&config)?);
        causal_export
            .as_mut()
            .unwrap()
            .export(&config, &core_ref.network_authority())?;
        write_state(&config, "running", Some(&created), Some(core_ref), None)?;
        let network = network_observer.report();
        atomic_json(
            &config.directory.join("READY.json"),
            &json!({"instance_id":config.instance_id,"generation":config.generation,"tun":receipt(&created),"fixed_egress":egress.clone(),"egress_mode":egress,"control_channel":"atomic request/response files","platform":{"sockets_created":network.sockets_created(),"sockets_protected":network.sockets_protected(),"sockets_bound":network.sockets_bound()}}),
        )?;
        fault(&config, "ready")?;
        runtime.block_on(async {
            loop {
                if let Some(request) = control.take()? {
                    stop_request = Some(request);
                    break;
                }
                if core_ref.is_finished() {
                    break;
                }
                write_state(&config, "running", Some(&created), Some(core_ref), None)?;
                causal_export
                    .as_mut()
                    .unwrap()
                    .export(&config, &core_ref.network_authority())?;
                atomic_json(
                    &config.directory.join("DROPS.json"),
                    &drops_json(&core_ref.drop_diagnostics()),
                )?;
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
            Ok::<(), Box<dyn Error>>(())
        })?;
        write_state(&config, "stopping", Some(&created), Some(core_ref), None)?;
        Ok(())
    })();
    if let Some(running_core) = core.take() {
        let associations = dns_associations_json(running_core.dns_report());
        let completed = running_core.drain_records();
        let authority = running_core.network_authority();
        match runtime.block_on(running_core.stop()) {
            Ok(report) => {
                let clean = report.cleanup_clean;
                let export_error = causal_export
                    .as_mut()
                    .and_then(|export| export.export(&config, &authority).err());
                let mut final_report = report_json(
                    &report,
                    &associations,
                    &completed,
                    platform_observer.as_ref().map(PlatformNetwork::report),
                    &authority,
                    &config.directory,
                );
                final_report["fixed_egress"] =
                    read_json(&config.directory.join("FIXED_EGRESS.json")).unwrap_or(Value::Null);
                final_report["egress_mode"] =
                    read_json(&config.directory.join("EGRESS_MODE.json")).unwrap_or(Value::Null);
                final_report["network_causal_export_error"] = export_error
                    .as_ref()
                    .map_or(Value::Null, |error| json!(error.to_string()));
                if let Some(error) = export_error
                    && result.is_ok()
                {
                    result = Err(error);
                }
                let write_error = atomic_json(
                    &config.directory.join("DROPS.json"),
                    &final_report["drop_diagnostics"],
                )
                .and_then(|()| {
                    atomic_json(&config.directory.join("CORE_REPORT.json"), &final_report)
                })
                .err();
                if let Some(error) = write_error {
                    if result.is_ok() {
                        result = Err(error);
                    }
                } else if !clean && result.is_ok() {
                    result = Err("Core cleanup was not clean".into());
                }
            }
            Err(error) => {
                if result.is_ok() {
                    result = Err(error.into());
                }
            }
        }
    }
    let failure = result.err();
    loop {
        let recovery = match recover_all(&config, settings, session.as_mut(), adapter_hold.as_mut())
        {
            Ok(value) => value,
            Err(error) => {
                json!({"success":false,"pending":[error.to_string()],"adapter_handle_retained":adapter_hold.as_ref().is_some_and(AdapterHold::is_open)})
            }
        };
        let clean = recovery.get("success").and_then(Value::as_bool) == Some(true);
        let outcome = if clean { "stopped" } else { "recovery_pending" };
        let detail = if clean {
            failure
                .as_ref()
                .map_or_else(|| "normal stop".to_owned(), ToString::to_string)
        } else {
            recovery.to_string()
        };
        if let Err(error) = write_state(
            &config,
            outcome,
            adapter_receipt(&config).ok().as_ref(),
            None,
            (failure.is_some() || !clean).then_some(detail.as_str()),
        ) {
            if clean {
                return Err(error);
            }
            eprintln!("pending recovery state publication failed: {error}");
        }
        if let Some(request) = stop_request.take()
            && let Err(error) = control.complete(&request, outcome, &detail)
        {
            if clean {
                return Err(error);
            }
            eprintln!("pending recovery reply publication failed: {error}");
        }
        control.finish_remaining(outcome, &detail);
        if clean {
            break;
        }
        if !adapter_hold.as_ref().is_some_and(AdapterHold::is_open) {
            return Err(format!("recovery pending: {recovery}").into());
        }
        // Keep the creation handle while later configuration is preserved.
        // A scoped stop request retries the now-quiescent network recovery.
        loop {
            match control.take() {
                Ok(Some(request)) => {
                    stop_request = Some(request);
                    break;
                }
                Ok(None) => {}
                Err(error) => eprintln!("pending recovery control read failed: {error}"),
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }
    if let Some(error) = failure {
        return Err(error);
    }
    Ok(())
}

fn recover_service(settings: &Settings, value: &Value) -> Result<(), Box<dyn Error>> {
    validate_approval(value)?;
    let config = parse_service(value)?;
    let acl = verify_private_directory(&config, false)?;
    let _recovery = OwnerGuard::recovery(&config)?;
    atomic_json(
        &config
            .directory
            .join(format!("ACL_REVIEW-{}.json", request_id())),
        &acl,
    )?;
    fault(&config, "recovery-lock")?;
    let state = read_json(&config.directory.join("state.json"))?;
    if state.get("instance_id").and_then(Value::as_str) != Some(&config.instance_id)
        || state.get("generation").and_then(Value::as_u64) != Some(config.generation)
    {
        return Err("recovery instance or generation differs".into());
    }
    let owner_path = config.directory.join("owner.lock");
    let old_owner = if owner_path.exists() {
        Some(read_json(&owner_path)?)
    } else {
        None
    };
    if let Some(owner) = &old_owner {
        if owner.get("instance_id").and_then(Value::as_str) != Some(&config.instance_id)
            || owner.get("generation").and_then(Value::as_u64) != Some(config.generation)
        {
            return Err("owner record belongs to another recovery scope".into());
        }
        let pid = u32::try_from(
            owner
                .get("pid")
                .and_then(Value::as_u64)
                .ok_or("owner PID absent")?,
        )?;
        let started = UNIX_EPOCH
            + Duration::from_nanos(
                owner
                    .get("process_start_unix_nanos")
                    .and_then(Value::as_u64)
                    .ok_or("owner start identity absent")?,
            );
        if process_matches(pid, started)? {
            return Err("the exact runtime owner is alive; its stop control owns recovery".into());
        }
    }
    write_state(
        &config,
        "recovery_pending",
        adapter_receipt(&config).ok().as_ref(),
        None,
        Some("independent recovery in progress"),
    )?;
    let recovery = recover_all(&config, settings, None, None)?;
    if recovery.get("success").and_then(Value::as_bool) != Some(true) {
        write_state(
            &config,
            "recovery_pending",
            adapter_receipt(&config).ok().as_ref(),
            None,
            Some(&recovery.to_string()),
        )?;
        return Err(format!("recovery pending: {recovery}").into());
    }
    write_state(
        &config,
        "stopped",
        adapter_receipt(&config).ok().as_ref(),
        None,
        None,
    )?;
    if let Some(previous) = old_owner {
        if read_json(&owner_path)? != previous {
            return Err("owner record changed during recovery".into());
        }
        fs::remove_file(owner_path)?;
    }
    println!("independent recovery completed; retry is idempotent");
    Ok(())
}

pub fn validate(value: &Value) -> Result<(), Box<dyn Error>> {
    if value.get("control_directory").is_some() {
        parse_service(value)?;
    }
    Ok(())
}
#[cfg(test)]
fn test_config(directory: &Path, generation: u64) -> ServiceConfig {
    ServiceConfig {
        directory: directory.to_owned(),
        instance_id: "test-instance".into(),
        generation,
        address: Ipv4Addr::new(198, 18, 240, 1),
        routes: Vec::new(),
        dns_servers: Vec::new(),
        helper: PathBuf::from("C:/fixture-network.ps1"),
        tcp: TunTcpConfig::default(),
        approval: json!({}),
    }
}
pub fn main(settings: &Settings, value: &Value, action: &str) -> Result<(), Box<dyn Error>> {
    match action {
        "--run" => run_service(settings, value),
        "--recover" => recover_service(settings, value),
        _ => Err("unsupported lifecycle action".into()),
    }
}
pub fn status(directory: &Path) -> Result<(), Box<dyn Error>> {
    status_client(directory)
}
pub fn stop(directory: &Path) -> Result<(), Box<dyn Error>> {
    stop_client(directory)
}
