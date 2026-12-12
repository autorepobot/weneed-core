// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

#[allow(clippy::wildcard_imports, reason = "submodule inherits shared Windows TUN lifecycle types and helpers from parent example module")]
use super::*;
use std::io::BufRead;
use std::time::{SystemTime, UNIX_EPOCH};
use weneed_tun_tcp::DropDiagnosticsExport;

pub const CONTROL_SCHEMA: &str = "weneed-windows-tun-lifecycle-v1";
#[derive(Clone, Debug)]
pub struct ServiceConfig {
    pub directory: PathBuf,
    pub instance_id: String,
    pub generation: u64,
    pub address: Ipv4Addr,
    pub routes: Vec<String>,
    pub dns_servers: Vec<Ipv4Addr>,
    pub helper: PathBuf,
    pub tcp: TunTcpConfig,
    pub approval: Value,
}
pub fn nanos(time: SystemTime) -> u64 {
    u64::try_from(
        time.duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos(),
    )
    .unwrap_or(u64::MAX)
}
pub fn now_nanos() -> u64 {
    nanos(SystemTime::now())
}
pub fn request_id() -> String {
    format!("{}-{}", std::process::id(), now_nanos())
}
fn absolute(value: &Value, name: &str) -> Result<PathBuf, Box<dyn Error>> {
    let path = PathBuf::from(text(value, name)?);
    if !path.is_absolute() {
        return Err(format!("{name} must be absolute").into());
    }
    Ok(path)
}
#[allow(
    clippy::too_many_lines,
    reason = "Configuration identity, bounded routes, DNS, and diagnostic limits share one validation contract"
)]
pub fn parse_service(value: &Value) -> Result<ServiceConfig, Box<dyn Error>> {
    let directory = absolute(value, "control_directory")?;
    let instance_id = text(value, "instance_id")?.to_owned();
    if instance_id.is_empty()
        || instance_id.len() > 64
        || !instance_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
        return Err("invalid instance_id".into());
    }
    let generation = value
        .get("generation")
        .and_then(Value::as_u64)
        .ok_or("missing generation")?;
    if generation == 0 {
        return Err("generation must be positive".into());
    }
    let address = value
        .get("tun_address")
        .and_then(Value::as_str)
        .unwrap_or("198.18.240.1")
        .parse::<Ipv4Addr>()?;
    if address.is_unspecified() || address.is_multicast() || address.is_broadcast() {
        return Err("invalid TUN address".into());
    }
    let mut routes = BTreeSet::new();
    if let Some(values) = value.get("routes") {
        for route in values.as_array().ok_or("routes must be an array")? {
            let route = route.as_str().ok_or("route must be a string")?;
            let (ip, prefix) = route.split_once('/').ok_or("route must be IPv4/prefix")?;
            let ip = ip.parse::<Ipv4Addr>()?;
            let prefix = prefix.parse::<u8>()?;
            if prefix > 32 || ip.is_unspecified() || ip.is_multicast() || ip.is_broadcast() {
                return Err("invalid route".into());
            }
            routes.insert(format!("{ip}/{prefix}"));
        }
    }
    if routes.len() > 64 {
        return Err("at most 64 routes".into());
    }
    let mut dns_servers = Vec::new();
    if let Some(values) = value.get("dns_servers") {
        for server in values.as_array().ok_or("dns_servers must be an array")? {
            let ip = server
                .as_str()
                .ok_or("DNS server must be a string")?
                .parse::<Ipv4Addr>()?;
            if ip.is_unspecified() || ip.is_multicast() || ip.is_broadcast() {
                return Err("invalid DNS server".into());
            }
            dns_servers.push(ip);
        }
    }
    if dns_servers.len() > 8 {
        return Err("at most eight DNS servers".into());
    }
    let helper = match value.get("network_helper") {
        Some(_) => absolute(value, "network_helper")?,
        None => absolute(value, "wintun_dll")?
            .parent()
            .ok_or("DLL parent absent")?
            .join("windows-tun-network.ps1"),
    };
    if !helper.is_file() {
        return Err("network_helper must be an existing regular file".into());
    }
    let mut header = String::new();
    std::io::BufReader::new(fs::File::open(&helper)?).read_line(&mut header)?;
    if header.trim_start_matches('\u{feff}').trim() != "# weneed-tun-network-transaction-v2" {
        return Err(
            "network_helper must support transaction v2; use the current packaged helper".into(),
        );
    }
    let mut diagnostics = DropDiagnosticsConfig {
        instance_id: generation,
        ..DropDiagnosticsConfig::default()
    };
    if let Some(drop) = value.get("drop_diagnostics") {
        for (name, target) in [
            ("max_samples", &mut diagnostics.max_samples),
            (
                "max_bytes_per_sample",
                &mut diagnostics.max_bytes_per_sample,
            ),
            (
                "max_total_sample_bytes",
                &mut diagnostics.max_total_sample_bytes,
            ),
            ("export_limit", &mut diagnostics.export_limit),
        ] {
            if let Some(number) = drop.get(name) {
                *target = usize::try_from(number.as_u64().ok_or("invalid diagnostic limit")?)?;
            }
        }
    }
    let tcp = TunTcpConfig {
        drop_diagnostics: diagnostics,
        ..TunTcpConfig::default()
    };
    tcp.validate(1500)?;
    Ok(ServiceConfig {
        directory,
        instance_id,
        generation,
        address,
        routes: routes.into_iter().collect(),
        dns_servers,
        helper,
        tcp,
        approval: value.clone(),
    })
}
pub fn validate_approval(value: &Value) -> Result<(), Box<dyn Error>> {
    if value
        .get("network_change_approved")
        .and_then(Value::as_bool)
        != Some(true)
        || text(value, "approval_reference")?.is_empty()
    {
        return Err("persistent run requires recorded explicit network approval".into());
    }
    Ok(())
}
pub fn atomic_json(path: &Path, value: &Value) -> Result<(), Box<dyn Error>> {
    publish_json(path, value, false)
}
pub fn create_json(path: &Path, value: &Value) -> Result<(), Box<dyn Error>> {
    publish_json(path, value, true)
}
fn publish_json(path: &Path, value: &Value, create: bool) -> Result<(), Box<dyn Error>> {
    let temp = path.with_extension(format!("tmp-{}-{}", std::process::id(), now_nanos()));
    {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp)?;
        file.write_all(serde_json::to_string_pretty(value)?.as_bytes())?;
        file.sync_all()?;
    }
    let published = if create {
        weneed_windows_tun::atomic_create(path, &temp)
    } else {
        atomic_replace(path, &temp)
    };
    published.map_err(|error| {
        io::Error::new(
            error.kind(),
            format!(
                "atomic publish {} -> {}: {error}",
                temp.display(),
                path.display()
            ),
        )
    })?;
    Ok(())
}
pub fn read_json(path: &Path) -> Result<Value, Box<dyn Error>> {
    Ok(serde_json::from_slice(&fs::read(path)?)?)
}
pub fn adapters_json(items: &[AdapterIdentity]) -> Value {
    json!(items.iter().map(|item|json!({"name":item.name,"guid":item.guid.to_string(),"luid":item.luid,"interface_index":item.interface_index})).collect::<Vec<_>>())
}
pub fn identity_json(value: &Value) -> Result<AdapterIdentity, Box<dyn Error>> {
    Ok(AdapterIdentity {
        name: text(value, "name")?.to_owned(),
        guid: AdapterGuid::parse(text(value, "guid")?)?,
        luid: value
            .get("luid")
            .and_then(Value::as_u64)
            .ok_or("LUID absent")?,
        interface_index: u32::try_from(
            value
                .get("interface_index")
                .and_then(Value::as_u64)
                .ok_or("index absent")?,
        )?,
    })
}
pub fn drops_json(export: &DropDiagnosticsExport) -> Value {
    let reasons = export
        .by_reason
        .iter()
        .map(|(reason, count)| (format!("{reason:?}"), json!(count)))
        .collect::<serde_json::Map<_, _>>();
    json!({"instance_id":export.instance_id,"total_events":export.total_events,"by_reason":reasons,"samples_saved":export.samples_saved,"samples_not_saved":export.samples_not_saved,"samples_truncated":export.samples_truncated,"sample_bytes_retained":export.sample_bytes_retained,"config":{"max_samples":export.config.max_samples,"max_bytes_per_sample":export.config.max_bytes_per_sample,"max_total_sample_bytes":export.config.max_total_sample_bytes,"export_limit":export.config.export_limit},"export_omitted":export.export_omitted,"samples":export.samples.iter().map(|sample|json!({"instance_id":sample.instance_id,"sequence":sample.sequence,"ingress":format!("{:?}",sample.ingress),"reason":format!("{:?}",sample.reason),"packet_len":sample.packet_len,"protocol":sample.protocol,"source":sample.source.map(|v|v.to_string()),"destination":sample.destination.map(|v|v.to_string()),"source_port":sample.source_port,"destination_port":sample.destination_port,"packet_prefix":sample.packet_prefix,"truncated":sample.truncated})).collect::<Vec<_>>()})
}
pub fn stack_json(snapshot: Option<weneed_tun_tcp::TunTcpSnapshot>) -> Value {
    let Some(value) = snapshot else {
        return Value::Null;
    };
    json!({
        "packets_received":value.packets_received,
        "packets_sent":value.packets_sent,
        "invalid_packets":value.invalid_packets,
        "unsupported_packets":value.unsupported_packets,
        "udp_invalid":value.udp_invalid,
        "udp_fragments":value.udp_fragments,
        "udp_ingress_dropped":value.udp_ingress_dropped,
        "udp_output_dropped":value.udp_output_dropped,
        "packets_discarded_on_stop":value.packets_discarded_on_stop,
        "udp_discarded_on_stop":value.udp_discarded_on_stop,
        "drop_events":value.drop_events,
        "drop_samples_saved":value.drop_samples_saved,
        "drop_samples_not_saved":value.drop_samples_not_saved,
        "drop_samples_truncated":value.drop_samples_truncated,
        "active_flows":value.active_flows,
        "queued_packets":value.queued_packets,
        "actor_alive":value.actor_alive,
        "backend_closed":value.backend_closed
    })
}

pub fn udp_json(snapshot: Option<weneed_runtime::tun_core::TunUdpSnapshot>) -> Value {
    let Some(value) = snapshot else {
        return Value::Null;
    };
    json!({
        "active_sessions":value.active_sessions,
        "active_sockets":value.active_sockets,
        "admitted_datagrams":value.admitted_datagrams,
        "sent_datagrams":value.sent_datagrams,
        "received_datagrams":value.received_datagrams,
        "blocked_datagrams":value.blocked_datagrams,
        "failed_sessions":value.failed_sessions,
        "capacity_drops":value.capacity_drops,
        "response_drops":value.response_drops,
        "stale_replies":value.stale_replies,
        "oversized_responses":value.oversized_responses,
        "idle_expirations":value.idle_expirations,
        "records_dropped":value.records_dropped,
        "tasks_started":value.tasks_started,
        "tasks_finished":value.tasks_finished,
        "tasks_joined":value.tasks_joined,
        "task_panics":value.task_panics,
        "queued_datagrams":value.queued_datagrams,
        "queued_bytes":value.queued_bytes
    })
}

pub fn platform_json(value: weneed_runtime::PlatformNetworkReport) -> Value {
    json!({
        "sockets_created":value.sockets_created(),
        "sockets_protected":value.sockets_protected(),
        "sockets_bound":value.sockets_bound(),
        "connects_started":value.connects_started(),
        "connects_completed":value.connects_completed(),
        "failures":value.failures()
    })
}

pub fn tasks_json(value: weneed_runtime::tun_core::TunCoreSnapshot) -> Value {
    json!({"started":value.tasks_started,"finished":value.tasks_finished,"joined":value.tasks_joined,
        "active":value.active,"panics":value.task_panics,"blocked":value.blocked,"failed":value.failed,
        "records_dropped":value.records_dropped})
}

pub fn native_resources_json(value: weneed_runtime::tun_core::TunNativeResources) -> Value {
    json!({"establishment_attempts":value.establishment_attempts,"pending_reads":value.pending_reads,
        "pending_writes":value.pending_writes,"pending_shutdowns":value.pending_shutdowns,
        "reality_handshakes":value.reality_handshakes,"tls_handshakes":value.tls_handshakes,
        "request_buffer_bytes":value.request_buffer_bytes,"response_buffer_bytes":value.response_buffer_bytes})
}

pub fn network_monitor_json(
    value: Option<weneed_runtime::NetworkMonitorStatus>,
    after_join: bool,
) -> Value {
    value.map_or(Value::Null, |value| json!({"notifications":value.notifications,
        "initial_notifications":value.initial_notifications,"non_initial_notifications":value.non_initial_notifications,
        "coalesced_notifications":value.coalesced_notifications,"overflows":value.overflows,
        "confirmed_binding_revocations":value.confirmed_binding_revocations,
        "confirmed_binding_losses":value.confirmed_binding_losses,
        "last_binding_revocation_error":value.last_binding_revocation_error.map(|error|format!("{error:?}")),
        "collections":value.collections,"publications":value.publications,"failures":value.failures,
        "last_sequence":value.last_sequence,"last_error":value.last_error.map(|error|format!("{error:?}")),
        "stopped":value.stopped,"worker_joined":value.worker_joined,"worker_panicked":value.worker_panicked,
        "pending_registrations":if after_join {Some(value.pending_registrations)}else{None},
        "pending_registrations_observation":if after_join {"after_source_stop_and_callback_drain"}else{"unavailable_live"}}))
}

pub(super) fn network_authority_scope_json(
    value: &weneed_runtime::NetworkAuthoritySnapshot,
) -> Value {
    json!({"source_epoch":value.source_epoch,"accepted_sequence":value.accepted_sequence,
        "selection_version":value.selection_version,"path_version":value.path_version,
        "resolver_version":value.resolver_version,"active_leases":value.active_leases,
        "stopped":value.stopped,"selected_path":value.selected_path.as_ref().map(super::causal::path_json),
        "paths":value.paths.iter().map(super::causal::path_json).collect::<Vec<_>>()})
}

#[cfg(feature = "transport-anytls")]
pub(super) fn anytls_pool_json(pools: &[weneed_runtime::tun_core::AnyTlsPoolSnapshot]) -> Value {
    json!(pools.iter().map(|pool| {
        let sessions = pool.sessions.iter().map(|session| json!({
            "session_id":session.session_id,"lease_id":session.lease_id,"stream_id":session.stream_id,
            "active_streams":session.active_streams,"accepting_new":session.accepting_new,"closing":session.closing,
            "scope":session.scope.map(|scope| json!({"selection_version":scope.selection_version(),
                "path_version":scope.path_version(),"resolver_version":scope.resolver_version()})),
        })).collect::<Vec<_>>();
        json!({"outbound_index":pool.outbound_index,"physical_started":pool.physical_started,
            "physical_io_joined":pool.physical_io_joined,"task_panics":pool.task_panics,
            "task_cancellations":pool.task_cancellations,"idle_worker_running":pool.idle_worker_running,
            "sessions":sessions})
    }).collect::<Vec<_>>())
}

pub fn configured_dns_owner_json(
    value: Option<&weneed_runtime::tun_core::ConfiguredNetworkOwnerSnapshot>,
) -> Value {
    value.map_or(Value::Null, |value| {
        let report = &value.report;
        json!({"queued_commands":value.queued_commands,"queue_capacity":value.queue_capacity,
            "cancelled":value.cancelled,"worker_running":value.worker_running,"worker_finished":value.worker_finished,
            "worker_joined":value.worker_joined,"worker_panicked":value.worker_panicked,
            "answer_cache_retained_entries":value.answer_cache_retained_entries,
            "bootstrap_cache_retained_entries":value.bootstrap_cache_retained_entries,
            "bootstrap_last_endpoint_sets":value.bootstrap_last_endpoint_sets,
            "cache_retention_scope":"Central owner caches; includes lazy-expired entries; excludes transient in-flight Arc snapshots",
            "commands_admitted":report.commands_admitted(),"commands_rejected":report.commands_rejected(),
            "lookups_succeeded":report.lookups_succeeded(),"lookups_failed":report.lookups_failed(),
            "cache_hits":report.cache_hits(),"cache_inserts":report.cache_inserts(),
            "udp_queries":report.udp_queries(),"tcp_fallbacks":report.tcp_fallbacks(),
            "cancelled_commands":report.cancelled(),"timeouts":report.timeouts(),"queue_saturation":report.queue_saturation()})
    })
}

pub fn dispatcher_json(value: weneed_runtime::TcpDispatcherReport) -> Value {
    json!({"dispatched":value.dispatched(),"blocked":value.blocked(),"established":value.established(),"failed":value.failed()})
}

#[cfg(feature = "transport-grpc")]
pub fn grpc_json(value: Option<weneed_runtime::GrpcClientSnapshot>) -> Value {
    value.map_or(Value::Null, |value| json!({"parent_task_panics":value.parent_task_panics,
        "pending_stream_reservations":value.pending_stream_reservations,
        "buffered_wire_and_data_bytes":value.buffered_wire_and_data_bytes,
        "buffered_wire_and_data_bytes_peak":value.buffered_wire_and_data_bytes_peak,
        "parent_tasks_started":value.parent_tasks_started,"parent_tasks_finished":value.parent_tasks_finished,
        "parent_tasks_joined":value.parent_tasks_joined,"physical_connections":value.physical_connections,
        "physical_connections_peak":value.physical_connections_peak,"h2_connections_created":value.h2_connections_created,
        "streams_opened":value.streams_opened,"active_streams":value.active_streams,"active_streams_peak":value.active_streams_peak,
        "pending_admission":value.pending_admission,"connection_errors":value.connection_errors,
        "pings_sent":value.pings_sent,"pings_acknowledged":value.pings_acknowledged,
        "read_progress_frames":value.read_progress_frames,"keepalive_health_timeouts":value.keepalive_health_timeouts,
        "retained_probe_checks":value.retained_probe_checks}))
}

pub fn state_value(
    config: &ServiceConfig,
    phase: &str,
    created: Option<&CreationReceipt>,
    core: Option<&TunCore>,
    error: Option<&str>,
) -> Value {
    let final_report = if core.is_none() {
        read_json(&config.directory.join("CORE_REPORT.json")).ok()
    } else {
        None
    };
    let terminal = |name: &str| {
        final_report
            .as_ref()
            .and_then(|report| report.get(name))
            .cloned()
            .unwrap_or(Value::Null)
    };
    #[cfg(feature = "transport-grpc")]
    let grpc = core.map_or_else(|| terminal("grpc"), |core| grpc_json(core.grpc_snapshot()));
    #[cfg(not(feature = "transport-grpc"))]
    let grpc = terminal("grpc");
    #[cfg(feature = "transport-anytls")]
    let anytls_pool = core.map_or_else(
        || terminal("anytls_pool"),
        |core| anytls_pool_json(&core.anytls_pool_snapshot()),
    );
    #[cfg(not(feature = "transport-anytls"))]
    let anytls_pool = Value::Null;
    json!({
        "schema":CONTROL_SCHEMA,
        "phase":phase,
        "instance_id":config.instance_id,
        "generation":config.generation,
        "pid":std::process::id(),
        "process_start_unix_nanos":nanos(current_process_start().unwrap_or(UNIX_EPOCH)),
        "recorded_at_unix_nanos":now_nanos(),
        "tun":created.map(receipt),
        "error":error,
        "snapshot_stage":if core.is_some(){"live"}else if final_report.is_some(){"after_core_join"}else{"unavailable"},
        "core_finished":core.map(TunCore::is_finished).or_else(||final_report.as_ref().map(|_|true)),
        "tasks":core.map_or_else(||terminal("tasks"), |core|tasks_json(core.snapshot())),
        "native_resources":core.map_or_else(||terminal("native_resources"), |core|native_resources_json(core.native_resources_snapshot())),
        "raw_io":core.map_or_else(||terminal("raw_io"), |core|json!(core.raw_io_count())),
        "registry_entries":core.map_or_else(||terminal("registry_entries"), |core|json!(core.live_registry_entries())),
        "dispatcher":core.map_or_else(||terminal("dispatcher"), |core|dispatcher_json(core.dispatcher_snapshot())),
        "configured_dns_owner":core.map_or_else(||terminal("configured_dns_owner"), |core|configured_dns_owner_json(core.configured_dns_owner_snapshot().as_ref())),
        "network_monitor":core.map_or_else(||terminal("network_monitor"), |core|network_monitor_json(core.network_monitor_snapshot(), false)),
        "grpc":grpc,
        "anytls_pool":anytls_pool,
        "dns":core.map_or_else(||terminal("dns"),|core|dns_snapshot_json(core.dns_snapshot())),
        "dns_associations":core.map_or_else(||terminal("dns_associations"),|core|dns_associations_json(core.dns_report())),
        "dns_associations_snapshot_stage":if core.is_some(){json!("live")}else{terminal("dns_associations_snapshot_stage")},
        "platform":core.map_or_else(||terminal("platform"),|core|platform_json(core.platform_report())),
        "network_authority":core.map_or_else(||terminal("network_authority"),|core|json!(format!("{:#?}",core.network_authority().snapshot()))),
        "network_authority_scope":core.map_or_else(||terminal("network_authority_scope"),|core|network_authority_scope_json(&core.network_authority().snapshot())),
        "network_causal":core.map_or_else(||terminal("network_causal"),|core|super::causal::summary_json(&core.network_authority().network_causal_summary())),
        "network_causal_export":read_json(&config.directory.join("NETWORK_CAUSAL_EXPORT.json")).ok().or_else(||Some(terminal("network_causal_export"))),
        "fixed_egress":read_json(&config.directory.join("FIXED_EGRESS.json")).ok().unwrap_or_else(||terminal("fixed_egress")),
        "egress_mode":read_json(&config.directory.join("EGRESS_MODE.json")).ok().or_else(||read_json(&config.directory.join("FIXED_EGRESS.json")).ok()).unwrap_or_else(||terminal("fixed_egress")),
        "stack":core.map_or_else(||terminal("stack"),|core|stack_json(Some(core.stack_snapshot()))),
        "udp":core.map_or_else(||terminal("udp"),|core|udp_json(Some(core.udp_snapshot()))),
        "drop_diagnostics":core.map_or_else(||terminal("drop_diagnostics"),|core|drops_json(&core.drop_diagnostics())),
        "network_recovery":read_json(&config.directory.join("RECOVERY_STATUS.json")).ok()
    })
}
pub fn write_state(
    config: &ServiceConfig,
    phase: &str,
    created: Option<&CreationReceipt>,
    core: Option<&TunCore>,
    error: Option<&str>,
) -> Result<(), Box<dyn Error>> {
    atomic_json(
        &config.directory.join("state.json"),
        &state_value(config, phase, created, core, error),
    )
}

pub fn helper_args(
    config: &ServiceConfig,
    created: &CreationReceipt,
    action: &str,
    parameters: &Value,
    receipt: &Path,
    allow_missing: bool,
) -> Result<Vec<String>, Box<dyn Error>> {
    let mut args = vec![
        "-NoLogo".into(),
        "-NoProfile".into(),
        "-ExecutionPolicy".into(),
        "Bypass".into(),
        "-File".into(),
        config.helper.to_string_lossy().into_owned(),
        "-Action".into(),
        action.into(),
        "-ReceiptPath".into(),
        receipt.to_string_lossy().into_owned(),
        "-InterfaceIndex".into(),
        created.interface_index.to_string(),
        "-InterfaceGuid".into(),
        created.guid.to_string(),
        "-InterfaceName".into(),
        created.name.clone(),
        "-LockPath".into(),
        config
            .directory
            .join("network.guard")
            .to_string_lossy()
            .into_owned(),
    ];
    if let Some(before) = parameters.get("before_path").and_then(Value::as_str) {
        args.extend(["-BeforePath".into(), before.into()]);
    }
    if let Some(point) = config
        .approval
        .get("test_fault")
        .and_then(|fault| fault.get("helper_exit_after"))
        .and_then(Value::as_str)
    {
        args.extend(["-FaultAfter".into(), point.into()]);
    }
    if allow_missing {
        args.push("-AllowMissingAdapter".into());
    }
    match action {
        "apply-address" | "remove-address" => args.extend([
            "-Address".into(),
            parameters
                .get("address")
                .and_then(Value::as_str)
                .ok_or("address absent")?
                .into(),
            "-PrefixLength".into(),
            "32".into(),
            "-Mtu".into(),
            "1500".into(),
        ]),
        "apply-routes" | "remove-routes" => args.extend([
            "-RoutesJson".into(),
            serde_json::to_string(
                parameters
                    .get("destination_prefixes")
                    .ok_or("route list absent")?,
            )?,
        ]),
        "add-route" | "remove-route" => args.extend([
            "-DestinationPrefix".into(),
            parameters
                .get("destination_prefix")
                .and_then(Value::as_str)
                .ok_or("route absent")?
                .into(),
            "-NextHop".into(),
            "0.0.0.0".into(),
            "-RouteMetric".into(),
            "1".into(),
        ]),
        "apply-dns" => args.extend([
            "-DnsServersJson".into(),
            serde_json::to_string(parameters.get("servers").ok_or("DNS list absent")?)?,
        ]),
        "restore-dns" => args.extend([
            "-ExpectedDnsServersJson".into(),
            serde_json::to_string(parameters.get("expected").ok_or("expected DNS absent")?)?,
            "-OriginalDnsServersJson".into(),
            serde_json::to_string(parameters.get("original").ok_or("original DNS absent")?)?,
        ]),
        "restore-operation" => args.extend([
            "-UndoContextPath".into(),
            parameters
                .get("context_path")
                .and_then(Value::as_str)
                .ok_or("undo context path absent")?
                .into(),
        ]),
        "query" => {}
        _ => return Err("unsupported network helper action".into()),
    }
    Ok(args)
}
pub fn invoke_helper(
    config: &ServiceConfig,
    created: &CreationReceipt,
    action: &str,
    parameters: &Value,
    receipt: &Path,
    allow_missing: bool,
) -> Result<Value, Box<dyn Error>> {
    let args = helper_args(config, created, action, parameters, receipt, allow_missing)?;
    let mut command = Command::new(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe");
    command.args(&args);
    let output = process::run(&mut command, Duration::from_secs(40))?;
    atomic_json(
        &receipt.with_extension("process.json"),
        &json!({
            "pid":output.pid,"arguments":args,"exit_code":output.status.code(),"timed_out":output.timed_out,
            "stdout":String::from_utf8_lossy(&output.stdout),"stderr":String::from_utf8_lossy(&output.stderr),
            "discarded_stdout":output.discarded_stdout,"discarded_stderr":output.discarded_stderr
        }),
    )?;
    let recorded = read_json(receipt)
        .unwrap_or_else(|error| json!({"success":false,"receipt_read_error":error.to_string()}));
    if output.timed_out
        || !output.status.success()
        || recorded.get("success").and_then(Value::as_bool) != Some(true)
    {
        return Err(format!(
            "network helper {action} failed: {}; stdout={} stderr={}",
            recorded
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("unknown"),
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
        .into());
    }
    Ok(recorded)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn helper_version_is_checked_before_creating_control_storage() {
        let directory = std::env::current_dir().unwrap().join(format!(
            ".lifecycle-helper-{}-{}",
            std::process::id(),
            now_nanos()
        ));
        fs::create_dir(&directory).unwrap();
        let helper = directory.join("windows-tun-network.ps1");
        let control = directory.join("control");
        let value = json!({"control_directory":control,"instance_id":"helper-version","generation":1,"network_helper":helper});
        fs::write(&helper, "[CmdletBinding()]\n").unwrap();
        assert!(parse_service(&value).is_err());
        assert!(!control.exists());
        fs::write(&helper, "# weneed-tun-network-transaction-v2\n").unwrap();
        assert!(parse_service(&value).is_ok());
        assert!(!control.exists());
        fs::remove_file(helper).unwrap();
        fs::remove_dir(directory).unwrap();
    }

    #[test]
    fn terminal_state_uses_joined_report_and_marks_missing_observations() {
        let directory = std::env::current_dir().unwrap().join(format!(
            ".lifecycle-state-{}-{}",
            std::process::id(),
            now_nanos()
        ));
        fs::create_dir(&directory).unwrap();
        let config = test_config(&directory, 2);
        atomic_json(
            &directory.join("state.json"),
            &json!({"stack":{"actor_alive":true},"udp":{"active_sessions":4}}),
        )
        .unwrap();
        let report = json!({"stack":{"actor_alive":false,"backend_closed":true,"active_flows":0},"udp":{"active_sessions":0,"active_sockets":0},"dns":{"associations":0},"drop_diagnostics":{"total_events":1},
            "fixed_egress":{"mode":"fixed_ipv4","configured_interface_index":7,"configured_local_ipv4":"192.0.2.41","luid":19,"guid":"fixture-guid","incarnation":3,"source_epoch":4},
            "tasks":{"started":3,"finished":3,"joined":3,"active":0,"records_dropped":0},"native_resources":{"pending_reads":0},
            "configured_dns_owner":{"worker_joined":true,"queued_commands":0},"network_monitor":{"worker_joined":true,"pending_registrations":0},
            "grpc":{"parent_tasks_joined":1,"physical_connections":0},"raw_io":0,"dispatcher":{"dispatched":3}});
        atomic_json(&directory.join("CORE_REPORT.json"), &report).unwrap();
        let state = state_value(&config, "stopped", None, None, None);
        assert_eq!(state["snapshot_stage"], "after_core_join");
        assert_eq!(state["core_finished"], true);
        assert_eq!(state["stack"], report["stack"]);
        assert_eq!(state["udp"], report["udp"]);
        assert_eq!(state["fixed_egress"], report["fixed_egress"]);
        assert_eq!(state["egress_mode"], report["fixed_egress"]);
        assert_eq!(state["drop_diagnostics"]["total_events"], 1);
        for key in [
            "tasks",
            "native_resources",
            "configured_dns_owner",
            "network_monitor",
            "grpc",
            "raw_io",
            "dispatcher",
        ] {
            assert_eq!(state[key], report[key]);
        }
        fs::remove_file(directory.join("CORE_REPORT.json")).unwrap();
        let unknown = state_value(&config, "stopped", None, None, None);
        assert_eq!(unknown["snapshot_stage"], "unavailable");
        assert!(unknown["stack"].is_null());
        assert!(unknown["udp"].is_null());
        assert!(unknown["core_finished"].is_null());
        assert!(unknown["tasks"].is_null());
        assert!(unknown["configured_dns_owner"].is_null());
        assert!(unknown["fixed_egress"].is_null());
        fs::remove_file(directory.join("state.json")).unwrap();
        fs::remove_dir(directory).unwrap();
    }

    #[test]
    fn live_monitor_registration_count_is_explicitly_unknown_until_join() {
        let monitor = weneed_runtime::NetworkMonitorStatus {
            pending_registrations: 4,
            notifications: 12,
            confirmed_binding_revocations: 2,
            last_binding_revocation_error: Some(weneed_runtime::NetworkAdmissionError::InvalidSource),
            ..Default::default()
        };
        let live = network_monitor_json(Some(monitor.clone()), false);
        assert_eq!(live["notifications"], 12);
        assert_eq!(live["confirmed_binding_revocations"], 2);
        assert_eq!(live["last_binding_revocation_error"], "InvalidSource");
        assert!(live["pending_registrations"].is_null());
        assert_eq!(
            live["pending_registrations_observation"],
            "unavailable_live"
        );
        let terminal = network_monitor_json(Some(monitor), true);
        assert_eq!(terminal["pending_registrations"], 4);
        assert_eq!(
            terminal["pending_registrations_observation"],
            "after_source_stop_and_callback_drain"
        );
    }
}
