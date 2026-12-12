// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Explicitly gated device runner. No arguments / --check never create a device.
#[cfg(all(windows, feature = "tun-tcp"))]
mod runner {
    use serde_json::{Value, json};
    use std::error::Error;
    use std::fs::{self, OpenOptions};
    use std::io::{self, Write};
    use std::net::{IpAddr, Ipv4Addr};
    use std::path::{Path, PathBuf};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;
    use weneed_config_adapter::parse_native_config_json;
    use weneed_routing_core::{DomainName, FirstAddress, ResolveError, ResolveQuery, Resolver};
    use weneed_runtime::tun_core::{
        PreparedTunCore, TunDnsConfig, TunDnsReport, TunDnsSnapshot, TunFlowOutcome, TunFlowRecord,
        TunTcpConfig,
    };
    use weneed_runtime::tun_windows::{WindowsInterfacePolicy, WindowsPacketIo};
    use weneed_runtime::{
        AllowAllSocketPolicy, CoreHostPolicy, GrpcCorePolicy, NetworkAuthority, NetworkPath,
        NetworkSourceSnapshot, PathId, PlatformNetwork, PlatformNetworkCoverage,
        SocksHandshakePolicy, SocksListenerPolicy, SocksSessionPolicy,
    };
    use weneed_tun_tcp::PacketIo;
    use weneed_windows_tun::{
        AdapterGuid, CreateOptions, CreationReceipt, Session, adapter_snapshot,
        verify_adapter_closed,
    };

    #[path = "../windows_tun_lifecycle/service.rs"]
    mod service;

    #[derive(Default)]
    struct UdpPacketTrace {
        records: Vec<Value>,
        dropped: usize,
        tcp_dns_records: Vec<Value>,
        tcp_dns_dropped: usize,
    }

    struct TracedPacketIo {
        inner: WindowsPacketIo,
        trace: Arc<Mutex<UdpPacketTrace>>,
    }

    impl TracedPacketIo {
        fn observe(&self, direction: &str, packet: &[u8]) {
            // A bounded diagnostic copy made only after actual backend success.
            // Product validation and owned-buffer dispatch stay in the actor.
            if packet.len() < 28 || packet[0] >> 4 != 4 {
                return;
            }
            let header = usize::from(packet[0] & 15) * 4;
            if header < 20 || header + 8 > packet.len() {
                return;
            }
            let source = Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]);
            let destination = Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]);
            let source_port = u16::from_be_bytes([packet[header], packet[header + 1]]);
            let destination_port = u16::from_be_bytes([packet[header + 2], packet[header + 3]]);
            if packet[9] == 6 && (source_port == 53 || destination_port == 53) {
                let mut trace = self
                    .trace
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if trace.tcp_dns_records.len() < 512 {
                    trace.tcp_dns_records.push(json!({
                        "direction":direction,"source":format!("{source}:{source_port}"),
                        "destination":format!("{destination}:{destination_port}"),"packet":packet,
                    }));
                } else {
                    trace.tcp_dns_dropped += 1;
                }
                return;
            }
            if packet[9] != 17 {
                return;
            }
            let udp_len = usize::from(u16::from_be_bytes([packet[header + 4], packet[header + 5]]));
            if udp_len < 8 || header + udp_len > packet.len() {
                return;
            }
            let mut trace = self
                .trace
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if trace.records.len() >= 512 {
                trace.dropped += 1;
                return;
            }
            trace.records.push(json!({
                "direction":direction,"source":format!("{source}:{source_port}"),
                "destination":format!("{destination}:{destination_port}"),"ipv4_bytes":packet.len(),
                "udp_bytes":udp_len,"payload":packet[header + 8..header + udp_len]
            }));
        }
    }

    impl PacketIo for TracedPacketIo {
        fn mtu(&self) -> usize {
            self.inner.mtu()
        }
        fn try_recv(&mut self) -> io::Result<Option<Vec<u8>>> {
            let packet = self.inner.try_recv()?;
            if let Some(packet) = &packet {
                self.observe("application_to_core", packet);
            }
            Ok(packet)
        }
        fn try_send(&mut self, packet: &[u8]) -> io::Result<()> {
            self.inner.try_send(packet)?;
            self.observe("core_to_application", packet);
            Ok(())
        }
        fn close(&mut self) {
            self.inner.close();
        }
    }

    struct NoDns;
    impl Resolver for NoDns {
        fn lookup(&self, _: &DomainName, _: ResolveQuery) -> Result<Vec<IpAddr>, ResolveError> {
            Err(ResolveError::failed(
                "runner fallback DNS disabled; use core_config.dns",
            ))
        }
    }

    fn parse_grpc_max_connections(value: Option<&str>) -> Result<usize, Box<dyn Error>> {
        let raw = value.unwrap_or("2");
        if raw.is_empty() || !raw.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err("WENEED_GRPC_MAX_CONNECTIONS must contain only decimal digits".into());
        }
        let parsed = raw.parse::<usize>()?;
        if !(1..=16).contains(&parsed) {
            return Err("WENEED_GRPC_MAX_CONNECTIONS must be within 1..=16".into());
        }
        Ok(parsed)
    }

    fn grpc_max_connections_from_env() -> Result<usize, Box<dyn Error>> {
        match std::env::var("WENEED_GRPC_MAX_CONNECTIONS") {
            Ok(value) => parse_grpc_max_connections(Some(value.as_str())),
            Err(std::env::VarError::NotPresent) => parse_grpc_max_connections(None),
            Err(std::env::VarError::NotUnicode(_)) => {
                Err("WENEED_GRPC_MAX_CONNECTIONS must be valid Unicode".into())
            }
        }
    }

    fn policy() -> Result<CoreHostPolicy, Box<dyn Error>> {
        let tick = Duration::from_millis(5);
        let handshake = SocksHandshakePolicy::new(Duration::from_secs(5), tick)?;
        let session = SocksSessionPolicy::new(handshake, Duration::from_secs(10), tick)?;
        let listener = SocksListenerPolicy::new(16, 16, tick, Duration::from_secs(3), session)?;
        let grpc = GrpcCorePolicy {
            max_connections: grpc_max_connections_from_env()?,
            ..GrpcCorePolicy::strict()
        };
        Ok(CoreHostPolicy::new(1, listener, tick, tick, Duration::from_secs(5))?.with_grpc(grpc))
    }

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    enum EgressMode {
        FixedIpv4,
        FollowSystemIpv4,
    }

    struct Settings {
        dll: PathBuf,
        output: PathBuf,
        options: CreateOptions,
        mode: EgressMode,
        interface: u32,
        local: Ipv4Addr,
        config: Value,
        dns: Option<TunDnsConfig>,
    }
    fn text<'a>(value: &'a Value, name: &str) -> Result<&'a str, Box<dyn Error>> {
        value
            .get(name)
            .and_then(Value::as_str)
            .ok_or_else(|| format!("missing string {name}").into())
    }
    fn settings(value: &Value) -> Result<Settings, Box<dyn Error>> {
        let guid = AdapterGuid::parse(text(value, "guid")?)?;
        let options = CreateOptions {
            name: format!("WeneedTcp-{guid}"),
            guid,
            mtu: 1500,
            ring_capacity: 0x20000,
        };
        options.validate()?;
        let mode = match value.get("outbound_mode") {
            None => EgressMode::FixedIpv4,
            Some(Value::String(mode)) if mode == "fixed_ipv4" => EgressMode::FixedIpv4,
            Some(Value::String(mode)) if mode == "follow_system_ipv4" => {
                EgressMode::FollowSystemIpv4
            }
            _ => return Err("outbound_mode must be fixed_ipv4 or follow_system_ipv4".into()),
        };
        let (interface, local) = match mode {
            EgressMode::FixedIpv4 => {
                let interface = u32::try_from(
                    value
                        .get("outbound_interface_index")
                        .and_then(Value::as_u64)
                        .ok_or("missing outbound_interface_index")?,
                )?;
                if interface == 0 || interface > 0x00ff_ffff {
                    return Err("invalid outbound interface".into());
                }
                let local = text(value, "outbound_local_ipv4")?.parse::<Ipv4Addr>()?;
                if local.is_unspecified() || local.is_multicast() || local.is_broadcast() {
                    return Err("explicit unicast local IPv4 required".into());
                }
                (interface, local)
            }
            EgressMode::FollowSystemIpv4 => {
                if value.get("outbound_interface_index").is_some()
                    || value.get("outbound_local_ipv4").is_some()
                {
                    return Err(
                        "follow_system_ipv4 rejects fixed interface/source fields; remove outbound_interface_index and outbound_local_ipv4"
                            .into(),
                    );
                }
                (0, Ipv4Addr::UNSPECIFIED)
            }
        };
        let dll = PathBuf::from(text(value, "wintun_dll")?);
        let output = PathBuf::from(text(value, "evidence_directory")?);
        if !dll.is_absolute() || !output.is_absolute() {
            return Err("absolute DLL/evidence paths required".into());
        }
        let config = value
            .get("core_config")
            .ok_or("missing core_config")?
            .clone();
        parse_native_config_json(&config.to_string())?;
        let dns = value
            .get("dns_frontend")
            .map(|dns| {
                if !dns.is_object() {
                    return Err("dns_frontend must be an object".into());
                }
                let mut result = TunDnsConfig::default();
                if let Some(destination) = dns.get("destination").and_then(Value::as_str) {
                    result.destination = destination.parse::<Ipv4Addr>()?;
                }
                for (name, target) in [
                    ("max_requests", &mut result.max_requests),
                    ("max_tcp_connections", &mut result.max_tcp_connections),
                    ("association_capacity", &mut result.association_capacity),
                ] {
                    if let Some(value) = dns.get(name) {
                        *target = usize::try_from(value.as_u64().ok_or("invalid DNS limit")?)?;
                    }
                }
                if let Some(value) = dns.get("request_timeout_ms") {
                    result.request_timeout =
                        Duration::from_millis(value.as_u64().ok_or("invalid DNS timeout")?);
                }
                if let Some(value) = dns.get("tcp_idle_timeout_ms") {
                    result.tcp_idle_timeout =
                        Duration::from_millis(value.as_u64().ok_or("invalid DNS idle timeout")?);
                }
                Ok::<_, Box<dyn Error>>(result)
            })
            .transpose()?;
        Ok(Settings {
            dll,
            output,
            options,
            mode,
            interface,
            local,
            config,
            dns,
        })
    }

    fn authority(settings: &Settings) -> Result<NetworkAuthority, Box<dyn Error>> {
        if settings.mode == EgressMode::FollowSystemIpv4 {
            return Ok(NetworkAuthority::default());
        }
        let local = settings.local;
        let interface = settings.interface;
        Ok(NetworkAuthority::from_snapshot(NetworkSourceSnapshot {
            source_epoch: 1,
            accepted_sequence: 1,
            default_ipv4: Some(PathId(u64::from(interface))),
            paths: vec![NetworkPath::new(
                PathId(u64::from(interface)),
                Some(local.into()),
            )],
            resolver_view: 1,
        })?)
    }
    fn prepare(
        settings: &Settings,
        platform: PlatformNetwork,
    ) -> Result<PreparedTunCore, Box<dyn Error>> {
        let prepared = PreparedTunCore::prepare(
            &parse_native_config_json(&settings.config.to_string())?,
            NoDns,
            FirstAddress,
            platform,
            policy()?,
            None,
        )?;
        Ok(if let Some(dns) = &settings.dns {
            prepared.with_dns_config(dns.clone())?
        } else {
            prepared
        })
    }
    fn save(directory: &Path, name: &str, value: &Value) -> Result<(), Box<dyn Error>> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(directory.join(name))?;
        file.write_all(serde_json::to_string_pretty(value)?.as_bytes())?;
        file.sync_all()?;
        Ok(())
    }
    fn receipt(value: &CreationReceipt) -> Value {
        json!({"name":value.name,"guid":value.guid.to_string(),"luid":value.luid,"interface_index":value.interface_index,"mtu":value.mtu,"ring_capacity":value.ring_capacity})
    }

    fn flow_record_json(record: &TunFlowRecord) -> Value {
        let outcome = match &record.outcome {
            TunFlowOutcome::Blocked => json!({"kind":"blocked"}),
            TunFlowOutcome::DnsServed => json!({"kind":"dns_served"}),
            TunFlowOutcome::DispatchFailed(error) => {
                json!({"kind":"dispatch_failed","error":format!("{error:?}")})
            }
            TunFlowOutcome::Relayed(report) => {
                #[cfg(feature = "transport-ws")]
                let ws_closure = report.io.ws_closure.as_ref().map(|closure| json!({
                    "local_close":closure.local_close.is_some(),"peer_close":closure.peer_close.is_some(),
                    "protocol_closed":closure.protocol_closed_at.is_some(),"retired":closure.retired_at.is_some(),
                    "first_failure":closure.first_failure.as_ref().map(|failure|format!("{failure:?}")),
                    "retirement_error":closure.retirement_error.as_ref().map(|error|format!("{error:?}")),
                }));
                #[cfg(not(feature = "transport-ws"))]
                let ws_closure: Option<Value> = None;
                json!({
                    "kind":"relayed","result":format!("{:?}",report.result),
                    "uplink_app_bytes_committed":report.counters.uplink.committed_bytes,
                    "downlink_app_bytes_committed":report.counters.downlink.committed_bytes,
                    "request_header_accepted_bytes":report.io.request_header_accepted_bytes,
                    "response_header_bytes":report.io.response_header_bytes,
                    "grpc_parent_generation":report.io.grpc_parent_generation,
                    "grpc_stream_id":report.io.grpc_send.as_ref().map(|send|send.stream_id),
                    "grpc_request_end":matches!(report.upload_end,Some(weneed_runtime::VlessRawUploadEnd::GrpcRequestEndStream{..})),
                    "grpc_completion":report.io.grpc_response_completion.as_ref().map(|result|format!("{result:?}")),
                    "ws_closure":ws_closure,
                    "upload_end":format!("{:?}",report.upload_end),
                    "first_failure":format!("{:?}",report.io.first_failure),
                    "close_error":format!("{:?}",report.close_error),
                    "byte_qualification":"Local native relay commitment; peer/app SHA256 proves end-to-end delivery"
                })
            }
        };
        json!({"id":record.id,"source":record.source.to_string(),
            "destination":record.destination.to_string(),"outbound_index":record.outbound_index,
            "network_lease_id":record.network_lease_id,"logical_domain":record.logical_domain,
            "protocol_session_id":record.protocol_session_id,
            "outcome":outcome})
    }
    fn dns_snapshot_json(value: Option<TunDnsSnapshot>) -> Value {
        value.map_or(Value::Null, |s| json!({
            "queries":s.queries,"responses":s.responses,"malformed":s.malformed,
            "refused":s.refused,"failed":s.failed,"cancelled":s.cancelled,
            "timed_out":s.timed_out,"nxdomain":s.nxdomain,"nodata":s.nodata,"badvers":s.badvers,
            "truncated":s.truncated,"upstream":s.upstream,"cache":s.cache,"hosts":s.hosts,"policy":s.policy,
            "active_requests":s.active_requests,"active_tcp_connections":s.active_tcp_connections,
            "tcp_connections":s.tcp_connections,"peak_requests":s.peak_requests,
            "capacity_drops":s.capacity_drops,"stale_drops":s.stale_drops,
            "associations":s.associations,"expired":s.expired,"identity_hits":s.identity_hits,
            "identity_misses":s.identity_misses,"ambiguous":s.ambiguous,"zero_ttl":s.zero_ttl,
        }))
    }
    fn dns_associations_json(value: Option<TunDnsReport>) -> Value {
        value.map_or(Value::Null, |report| {
            json!(report.records.iter().map(|record| json!({
            "client":record.client.to_string(),"address":record.address.to_string(),
            "query":record.query,"cnames":record.cnames,"scope":format!("{:?}",record.scope),
            "remaining_ttl":record.remaining_ttl,"source":record.source,
            "server":record.server.map(|server|server.to_string()),
        })).collect::<Vec<_>>())
        })
    }
    fn input() -> io::Result<String> {
        let mut text = String::new();
        io::stdin().read_line(&mut text)?;
        Ok(text.trim().to_owned())
    }

    #[allow(
        clippy::too_many_lines,
        reason = "Keep the single approved create, ownership receipt and recovery transaction in one reviewable scope"
    )]
    fn run(settings: &Settings, approval: &Value) -> Result<(), Box<dyn Error>> {
        if approval
            .get("network_change_approved")
            .and_then(Value::as_bool)
            != Some(true)
            || text(approval, "approval_reference")?.is_empty()
        {
            return Err("--run-receipt requires a recorded explicit user approval reference; the file itself does not grant approval".into());
        }
        let before = adapter_snapshot()?;
        if settings.mode == EgressMode::FixedIpv4
            && !before
                .iter()
                .any(|item| item.interface_index == settings.interface)
        {
            return Err("approved outbound interface absent".into());
        }
        fs::create_dir(&settings.output)?; // exclusive evidence directory, never overwrite
        save(&settings.output, "RUN_INPUT.json", approval)?;
        let private = settings.output.join("private");
        fs::create_dir(&private)?; // inherits the host-selected evidence parent's restrictions
        save(&private, "ADAPTERS_BEFORE.json", &json!(before.iter().map(|item| json!({"name":item.name,"guid":item.guid.to_string(),"luid":item.luid,"interface_index":item.interface_index})).collect::<Vec<_>>()))?;
        let mut session = match Session::create(&settings.dll, settings.options.clone()) {
            Ok(session) => session,
            Err(error) => {
                let after = adapter_snapshot();
                let preserved = after
                    .as_ref()
                    .is_ok_and(|after| before.iter().all(|item| after.contains(item)));
                save(
                    &settings.output,
                    "START_FAILURE.json",
                    &json!({"error":error.to_string(),"create_receipt":null,"preexisting_adapter_identities_preserved":preserved,"network_recovery":"No adapter handle escaped create; native close is best effort and shared driver effects require independent host review."}),
                )?;
                return Err(error.into());
            }
        };
        let created = session.receipt().clone();
        if let Err(error) = save(&settings.output, "CREATE_RECEIPT.json", &receipt(&created)) {
            session.close();
            let verification = verify_adapter_closed(&created, &before);
            let recovery = json!({"owned_create_receipt":receipt(&created),"error":error.to_string(),"owned_handle_close_requested":true,"owned_adapter_absent":verification.owned_adapter_absent,"receipt_write_failed":true,"close_verification":format!("{verification:#?}")});
            if let Err(recovery_error) = save(&settings.output, "STOP_RECEIPT.json", &recovery) {
                eprintln!(
                    "Create receipt and recovery receipt could not be persisted: {error}; {recovery_error}. Owned session close was requested; independent host verification remains required."
                );
            }
            return Err(error);
        }
        println!(
            "Created owned adapter; receipt saved. Configure ONLY the approved address and /32 route externally, then enter READY. Any other input closes the owned adapter."
        );
        let stage = (|| -> Result<Value, Box<dyn Error>> {
            if input()? != "READY" {
                drop(session);
                return Err("host setup not acknowledged".into());
            }
            let (prepared, network_observer, egress) =
                service::prepare_observed(settings, &created)?;
            save(&settings.output, "FIXED_EGRESS.json", &egress)?;
            save(&settings.output, "EGRESS_MODE.json", &egress)?;
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?;
            runtime.block_on(async {
                let packet_trace = Arc::new(Mutex::new(UdpPacketTrace::default()));
                let packet_backend = TracedPacketIo { inner: WindowsPacketIo::new(session), trace: Arc::clone(&packet_trace) };
                let core = prepared.start(packet_backend, TunTcpConfig::default()).await?;
                println!("TUN TCP/UDP started. Run the approved application cases, then enter STOP (or EOF) to drain and close.");
                let mut snapshot_count = 0usize;
                let command = loop {
                    let command = tokio::task::spawn_blocking(input).await??;
                    if command != "SNAPSHOT" || snapshot_count == 64 {
                        break command;
                    }
                    snapshot_count += 1;
                    let platform = network_observer.report();
                    let udp = core.udp_snapshot();
                    let observed = json!({"sequence":snapshot_count,
                        "dns":dns_snapshot_json(core.dns_snapshot()),
                        "dns_associations":dns_associations_json(core.dns_report()),
                        "platform":{"sockets_created":platform.sockets_created(),
                            "sockets_protected":platform.sockets_protected(),"sockets_bound":platform.sockets_bound(),
                            "connects_started":platform.connects_started(),"connects_completed":platform.connects_completed(),
                            "failures":platform.failures()},
                        "udp":{"active_sessions":udp.active_sessions,"active_sockets":udp.active_sockets,
                            "sent_datagrams":udp.sent_datagrams,"received_datagrams":udp.received_datagrams,
                            "blocked_datagrams":udp.blocked_datagrams,"failed_sessions":udp.failed_sessions}});
                    if let Err(error) = save(&settings.output, &format!("SNAPSHOT_{snapshot_count:02}.json"), &observed) {
                        eprintln!("Snapshot write failed; stopping the owned Core: {error}");
                        break "SNAPSHOT_WRITE_FAILED".to_owned();
                    }
                };
                let records = core.drain_records();
                let dns_before_stop = dns_snapshot_json(core.dns_snapshot());
                let associations = dns_associations_json(core.dns_report());
                let report = core.stop().await?;
                let trace = packet_trace.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                save(&private, "UDP_PACKETS.json", &json!({"record_limit":512,
                    "dropped_records":trace.dropped,"records":trace.records,
                    "qualification":"Successful Wintun backend transfer, distinct from remote delivery; application response and peer records supply end-to-end proof"}))?;
                save(&private, "TCP_DNS_PACKETS.json", &json!({"record_limit":512,
                    "dropped_records":trace.tcp_dns_dropped,"records":trace.tcp_dns_records,
                    "qualification":"Successful Wintun backend transfer; raw application DNS frames independently prove response semantics"}))?;
                let flow_records: Vec<_> = records.iter().chain(report.records.iter()).map(flow_record_json).collect();
                let tcp = report.stack.as_ref().map(|stack| json!({
                    "packets_received":stack.snapshot.packets_received,"packets_sent":stack.snapshot.packets_sent,
                    "invalid_packets":stack.snapshot.invalid_packets,"unsupported_packets":stack.snapshot.unsupported_packets,
                    "refused_flows":stack.snapshot.refused_flows,"accepted_flows":stack.snapshot.accepted_flows,
                    "active_flows":stack.snapshot.active_flows,"peak_flows":stack.snapshot.peak_flows,
                    "queued_packets":stack.snapshot.queued_packets,"packet_queue_peak":stack.snapshot.packet_queue_peak,
                    "packets_discarded_on_stop":stack.snapshot.packets_discarded_on_stop,
                    "udp_received":stack.snapshot.udp_received,"udp_sent":stack.snapshot.udp_sent,
                    "udp_invalid":stack.snapshot.udp_invalid,"udp_fragments":stack.snapshot.udp_fragments,
                    "udp_ingress_dropped":stack.snapshot.udp_ingress_dropped,"udp_output_dropped":stack.snapshot.udp_output_dropped,
                    "udp_queued_ingress":stack.snapshot.udp_queued_ingress,"udp_queued_output":stack.snapshot.udp_queued_output,
                    "udp_discarded_on_stop":stack.snapshot.udp_discarded_on_stop,
                    "actor_alive":stack.snapshot.actor_alive,"backend_closed":stack.snapshot.backend_closed,
                    "exit_error":format!("{:?}",stack.exit_error)
                }));
                let physical = network_observer.report();
                let udp = &report.udp.snapshot;
                let udp_records: Vec<_> = report.udp.records.iter().map(|record| json!({
                    "id":record.id,"source":record.source.to_string(),
                    "destination":record.destination.to_string(),"outbound_index":record.outbound_index,
                    "logical_domain":record.logical_domain,
                    "network_lease_id":record.network_lease_id,
                    "blocked":record.blocked,"sent_datagrams":record.sent_datagrams,
                    "received_datagrams":record.received_datagrams,"sent_bytes":record.sent_bytes,
                    "received_bytes":record.received_bytes,"end":format!("{:?}",record.end)
                })).collect();
                Ok::<_, Box<dyn Error>>(json!({
                    "stop_command":command,"cleanup_clean":report.cleanup_clean,
                    "fixed_egress":egress.clone(),
                    "egress_mode":egress,
                    "dns_before_stop":dns_before_stop,"dns_after_stop":dns_snapshot_json(report.dns),
                    "dns_associations":associations,
                    "configured_dns":format!("{:?}",report.configured_dns),
                    "configured_dns_counters":report.configured_dns.as_ref().map(|s|json!({
                        "commands_admitted":s.commands_admitted(),"commands_rejected":s.commands_rejected(),
                        "lookups_succeeded":s.lookups_succeeded(),"lookups_failed":s.lookups_failed(),
                        "cache_hits":s.cache_hits(),"cache_inserts":s.cache_inserts(),
                        "udp_queries":s.udp_queries(),"tcp_fallbacks":s.tcp_fallbacks(),
                        "server_attempts":s.server_attempts(),"timeouts":s.timeouts(),
                        "cancelled":s.cancelled(),"queue_saturation":s.queue_saturation(),
                    })),
                    "configured_dns_joined":report.configured_dns_joined,
                    "report":format!("{report:#?}"),"completed_flow_records":format!("{records:#?}"),
                    "flow_records":flow_records,"tcp_actor":tcp,
                    "udp_actor":{"active_sessions":udp.active_sessions,"active_sockets":udp.active_sockets,
                        "peak_sessions":udp.peak_sessions,"owner_panicked":report.udp.owner_panicked,
                        "drain_timed_out":report.udp.drain_timed_out,
                        "tasks_started":udp.tasks_started,"tasks_finished":udp.tasks_finished,
                        "tasks_joined":udp.tasks_joined,"task_panics":udp.task_panics,
                        "admitted_datagrams":udp.admitted_datagrams,"sent_datagrams":udp.sent_datagrams,
                        "received_datagrams":udp.received_datagrams,"blocked_datagrams":udp.blocked_datagrams,
                        "capacity_drops":udp.capacity_drops,"response_drops":udp.response_drops,
                        "stale_replies":udp.stale_replies,"oversized_responses":udp.oversized_responses,
                        "idle_expirations":udp.idle_expirations,"failed_sessions":udp.failed_sessions,
                        "queued_datagrams":udp.queued_datagrams,"queued_bytes":udp.queued_bytes,
                        "peak_queued_datagrams":udp.peak_queued_datagrams,"peak_queued_bytes":udp.peak_queued_bytes,
                        "records_dropped":udp.records_dropped},"udp_records":udp_records,
                    "tasks":{"started":report.snapshot.tasks_started,"finished":report.snapshot.tasks_finished,
                        "joined":report.snapshot.tasks_joined,"active":report.snapshot.active,"panics":report.snapshot.task_panics,
                        "records_dropped":report.snapshot.records_dropped},
                    "dispatcher":{"dispatched":report.dispatcher.dispatched(),"established":report.dispatcher.established(),
                        "blocked":report.dispatcher.blocked(),"failed":report.dispatcher.failed()},
                    "registry_entries":report.registry_entries,"raw_io":report.raw_io,
                    "network_active_leases":report.network_active_leases,
                    "platform_connects_started":physical.connects_started(),"platform_connects_completed":physical.connects_completed(),
                    "platform":{"sockets_created":physical.sockets_created(),"sockets_protected":physical.sockets_protected(),
                        "sockets_bound":physical.sockets_bound(),"connects_started":physical.connects_started(),
                        "connects_completed":physical.connects_completed(),"failures":physical.failures()},
                    "platform_report":format!("{physical:#?}")
                }))
            })
        })();
        let verification = verify_adapter_closed(&created, &before);
        let stage_clean = stage
            .as_ref()
            .is_ok_and(|value| value.get("cleanup_clean").and_then(Value::as_bool) == Some(true));
        let stage_value = match stage {
            Ok(value) => value,
            Err(error) => json!({"error":error.to_string()}),
        };
        save(
            &settings.output,
            "STOP_RECEIPT.json",
            &json!({"owned_create_receipt":receipt(&created),"stage":stage_value,"owned_adapter_absent":verification.owned_adapter_absent,
                "preexisting_adapter_identities_preserved":verification.preexisting_adapter_identities_preserved,
                "verification_error":verification.verification_error,"close_verification":format!("{verification:#?}"),
                "process_dependency_dll_pinned":true,"routes_addresses_dns_metrics_firewall_proxy":"not changed by this executable; host must independently verify approved external setup/restore"}),
        )?;
        if !stage_clean || !verification.stable {
            return Err("run or adapter restoration incomplete; inspect STOP_RECEIPT.json; no broad cleanup attempted".into());
        }
        Ok(())
    }

    pub fn main() -> Result<(), Box<dyn Error>> {
        let args: Vec<String> = std::env::args().skip(1).collect();
        match args.first().map(String::as_str) {
            None | Some("-h" | "--help") => {
                println!(
                    "Weneed Core Windows TUN runner\n\nUsage:\n  weneed-windows-tun --check|--run-receipt|--run|--recover <config.json>\n  weneed-windows-tun --status|--stop <control-directory>\n  weneed-windows-tun --help|--version"
                );
                return Ok(());
            }
            Some("-V" | "--version") => {
                println!("Weneed Core {} (Windows TUN)", env!("CARGO_PKG_VERSION"));
                return Ok(());
            }
            _ => {}
        }
        if args.len() != 2 {
            return Err("expected one command and one config or control directory".into());
        }
        if args[0] == "--status" || args[0] == "--stop" {
            let directory = PathBuf::from(&args[1]);
            if !directory.is_absolute() {
                return Err("control directory must be absolute".into());
            }
            return if args[0] == "--status" {
                service::status(&directory)
            } else {
                service::stop(&directory)
            };
        }
        if !["--check", "--run-receipt", "--run", "--recover"].contains(&args[0].as_str()) {
            return Err("unsupported command".into());
        }
        let value: Value = serde_json::from_slice(&fs::read(&args[1])?)?;
        let settings = settings(&value)?;
        let platform = PlatformNetwork::new(
            Arc::new(AllowAllSocketPolicy),
            PlatformNetworkCoverage::all(),
        )
        .with_network_authority(authority(&settings)?);
        let _prepared = prepare(&settings, platform)?;
        service::validate(&value)?;
        match args[0].as_str() {
            "--check" => {
                println!(
                    "configuration validated; zero DLL loads, device operations, host changes, or socket connections"
                );
                Ok(())
            }
            "--run-receipt" => run(&settings, &value),
            _ => service::main(&settings, &value, &args[0]),
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        fn check_config(root: &Path) -> Value {
            json!({
                "guid":"cfb12ea1-a0bf-41db-a391-74dbba315d68",
                "wintun_dll":root.join("absent-wintun.dll"),
                "evidence_directory":root.join("absent-evidence"),
                "outbound_interface_index":0x00ff_fffe_u32,
                "outbound_local_ipv4":"192.0.2.41",
                "network_change_approved":false,
                "core_config":{
                    "general":{"schema":{"major":1,"minor":0}},
                    "inbound":[{
                        "tag":"tun-in",
                        "protocol":"tun",
                        "settings":{
                            "address":["172.30.26.1/24"],
                            "mtu":1500,
                            "stack":"weneed",
                            "route":{"autoRoute":false},
                            "dns":{"mode":"disabled"},
                            "icmp":{"forwarding":false}
                        }
                    }],
                    "outbound":[{"tag":"direct","protocol":"direct"}],
                    "route":{"final":"direct"}
                }
            })
        }

        #[test]
        fn flow_record_json_exports_optional_protocol_identity_separately_from_lease() {
            let mut record = TunFlowRecord {
                id: 7,
                source: "192.0.2.41:50000".parse().unwrap(),
                destination: "198.51.100.11:443".parse().unwrap(),
                logical_domain: None,
                outbound_index: Some(2),
                protocol_session_id: None,
                network_lease_id: Some(91),
                outcome: TunFlowOutcome::Blocked,
            };
            let absent = flow_record_json(&record);
            assert_eq!(absent["protocol_session_id"], Value::Null);
            assert_eq!(absent["network_lease_id"], json!(91));
            record.protocol_session_id = Some("anytls-4-2".into());
            let present = flow_record_json(&record);
            assert_eq!(present["protocol_session_id"], json!("anytls-4-2"));
            assert_eq!(present["network_lease_id"], json!(91));
            assert_eq!(present["outbound_index"], json!(2));
        }

        #[test]
        fn pure_check_keeps_explicit_source_without_probing_interface_or_materializing_paths() {
            let root = std::env::temp_dir().join(format!(
                "weneed-pure-fixed-check-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            assert!(!root.exists());
            let value = check_config(&root);
            let parsed = settings(&value).unwrap();
            assert_eq!(parsed.interface, 0x00ff_fffe);
            assert_eq!(parsed.local, Ipv4Addr::new(192, 0, 2, 41));
            let platform = PlatformNetwork::new(
                Arc::new(AllowAllSocketPolicy),
                PlatformNetworkCoverage::all(),
            )
            .with_network_authority(authority(&parsed).unwrap());
            let _prepared = prepare(&parsed, platform).unwrap();
            service::validate(&value).unwrap();
            assert!(!root.exists());
        }

        #[test]
        fn explicit_source_and_interface_syntax_fail_before_runtime_admission() {
            let root = std::env::temp_dir().join("weneed-config-syntax-only");
            for source in ["0.0.0.0", "224.0.0.1", "255.255.255.255", "::1", "bad"] {
                let mut value = check_config(&root);
                value["outbound_local_ipv4"] = json!(source);
                assert!(settings(&value).is_err(), "accepted {source}");
            }
            for index in [
                json!(0),
                json!(0x0100_0000_u32),
                json!(-1),
                json!(1.5),
                json!("1"),
            ] {
                let mut value = check_config(&root);
                value["outbound_interface_index"] = index.clone();
                assert!(settings(&value).is_err(), "accepted {index}");
            }
            for field in ["outbound_local_ipv4", "outbound_interface_index"] {
                let mut value = check_config(&root);
                value.as_object_mut().unwrap().remove(field);
                assert!(settings(&value).is_err(), "defaulted absent {field}");
            }
        }

        #[test]
        fn grpc_capacity_override_is_bounded_and_defaults_to_two() {
            assert_eq!(parse_grpc_max_connections(None).unwrap(), 2);
            assert_eq!(parse_grpc_max_connections(Some("1")).unwrap(), 1);
            assert_eq!(parse_grpc_max_connections(Some("4")).unwrap(), 4);
            assert_eq!(parse_grpc_max_connections(Some("16")).unwrap(), 16);
            for invalid in ["", "0", "17", "two", "+4", " 4", "4 ", "1.5"] {
                assert!(
                    parse_grpc_max_connections(Some(invalid)).is_err(),
                    "accepted {invalid:?}"
                );
            }
            assert_eq!(policy().unwrap().grpc().max_connections, 2);
        }

        #[test]
        fn follow_check_is_pure_and_rejects_fixed_fields_or_implicit_fallback() {
            let root = std::env::temp_dir().join(format!(
                "weneed-pure-follow-check-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            assert!(!root.exists());
            let mut value = check_config(&root);
            let object = value.as_object_mut().unwrap();
            object.remove("outbound_interface_index");
            object.remove("outbound_local_ipv4");
            object.insert("outbound_mode".into(), json!("follow_system_ipv4"));
            let parsed = settings(&value).unwrap();
            assert_eq!(parsed.mode, EgressMode::FollowSystemIpv4);
            let platform = PlatformNetwork::new(
                Arc::new(AllowAllSocketPolicy),
                PlatformNetworkCoverage::all(),
            )
            .with_network_authority(authority(&parsed).unwrap());
            let _prepared = prepare(&parsed, platform).unwrap();
            service::validate(&value).unwrap();
            assert!(!root.exists());
            for field in ["outbound_interface_index", "outbound_local_ipv4"] {
                let mut conflict = value.clone();
                conflict[field] = json!(null);
                assert!(
                    settings(&conflict).is_err(),
                    "accepted fixed {field} in FollowSystem"
                );
            }
            for invalid in [json!("fixed"), json!("follow"), json!(true), json!(null)] {
                let mut fallback = value.clone();
                fallback["outbound_mode"] = invalid;
                assert!(
                    settings(&fallback).is_err(),
                    "accepted invalid outbound_mode"
                );
            }
            let mut legacy = check_config(&root);
            legacy.as_object_mut().unwrap().remove("outbound_mode");
            assert_eq!(settings(&legacy).unwrap().mode, EgressMode::FixedIpv4);
            let mut explicit_fixed = legacy.clone();
            explicit_fixed["outbound_mode"] = json!("fixed_ipv4");
            assert_eq!(
                settings(&explicit_fixed).unwrap().mode,
                EgressMode::FixedIpv4
            );
        }
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    #[cfg(all(windows, feature = "tun-tcp"))]
    {
        runner::main()
    }
    #[cfg(not(all(windows, feature = "tun-tcp")))]
    {
        Err("windows_tun_tcp requires Windows and --features tun-tcp".into())
    }
}
