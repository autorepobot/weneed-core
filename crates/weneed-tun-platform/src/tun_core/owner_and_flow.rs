// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::task::JoinSet;
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::InboundIdentity;
use weneed_tun_tcp::{AcceptedTcpFlow, TunTcpHandle};

use crate::native_socks_relay::AsyncPolicyMonitor;
use crate::native_socks_transport::{NativeDispatch, NativeFrontendReport};
use crate::socks_raw_async_session::{
    AsyncRawSocksSessionReport, AsyncRawSocksSessionTermination, RawUploadReady,
};
use crate::tun_dns::TunDns;
use crate::tun_hooks::TunRuntimeOwnerServices;
use crate::{
    CoreHostPolicy, NetworkAuthority, NetworkMonitor, PendingSocksConnect, SocksConnectHost,
    TcpDispatchError,
};

use super::{
    ActiveIcmpChannel, ActiveTunDevice, ActiveUdpChannel, CoreStop, FlowOwner, TunCoreReport,
    TunCoreState, TunFlowOutcome, TunFlowRecord, TunNativeResources, TunOwnerDispatchBundle,
    joined, upload_identity,
};

/// Sole packet/flow supervisor loop driving TUN TCP/UDP/ICMP/DNS channels and coordinating
/// bounded teardown with runtime-owned auxiliary services.
#[allow(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "One supervisor consumes all uniquely owned lifecycle resources"
)]
pub async fn run_owner(
    bundle: TunOwnerDispatchBundle,
    authority: NetworkAuthority,
    policy: CoreHostPolicy,
    mut monitor: Option<NetworkMonitor>,
    stacks: Vec<TunTcpHandle>,
    tcp_receivers: Vec<(usize, tokio::sync::mpsc::Receiver<AcceptedTcpFlow>)>,
    stop_request: CoreStop,
    state: Arc<Mutex<TunCoreState>>,
    udp_channels: Vec<ActiveUdpChannel>,
    icmp_channels: Vec<ActiveIcmpChannel>,
    udp_state: crate::tun_udp::SharedState,
    active_devices: Vec<ActiveTunDevice>,
    mut services: Box<dyn TunRuntimeOwnerServices>,
) -> TunCoreReport {
    let stop = stop_request.cancellation.clone();
    let bundle = Arc::new(bundle);
    let mut flows = JoinSet::new();
    let mut dns_flows = JoinSet::new();
    let mut dns_owner_failed = false;
    let mut udp_owner = JoinSet::new();
    let mut udp_owner_panicked = false;
    let mut icmp_workers = JoinSet::new();
    for ch in udp_channels {
        let Some(udp_dispatcher) = bundle.udp_for(ch.device_index) else {
            udp_owner_panicked = true;
            stop_request.request();
            break;
        };
        udp_owner.spawn(crate::tun_udp::run_with_dns_inbound_and_nat(
            crate::tun_udp::TunUdpSupervisorArgs {
                port: ch.port,
                dispatcher: udp_dispatcher.clone(),
                authority: authority.clone(),
                config: ch.config,
                mtu: ch.mtu,
                establishment_timeout: policy.listener().session().establishment_timeout(),
                shutdown_timeout: policy.shutdown_timeout(),
                stop: stop.clone(),
                state: udp_state.clone(),
                dns: ch.dns,
                inbound: ch.inbound,
                nat: ch.nat,
                resource_budgets: Some(Arc::clone(&bundle.resource_budgets)),
            },
        ));
    }
    for ch in icmp_channels {
        let Some(disp_ref) = bundle.udp_for(ch.device_index) else {
            continue;
        };
        let disp = Arc::clone(disp_ref);
        let child_stop = stop.clone();
        icmp_workers.spawn(async move {
            let mut port = ch.port;
            let reply_sender = port.outgoing.clone();
            let mut in_flight = JoinSet::new();
            let timeout = ch.timeout.max(Duration::from_millis(1));
            loop {
                tokio::select! {
                    biased;
                    () = child_stop.cancelled() => break,
                    _ = in_flight.join_next(), if !in_flight.is_empty() => {},
                    req = port.incoming.recv() => {
                        let Some(req) = req else { break; };
                        if in_flight.len() >= 128 {
                            continue;
                        }
                        let d = Arc::clone(&disp);
                        let sender = reply_sender.clone();
                        let inbound = ch.inbound.clone();
                        let req_stop = child_stop.clone();
                        in_flight.spawn(async move {
                            let call = crate::tun_udp_outbound::TunIcmpEchoRequest {
                                source: Some(SocketAddr::new(req.source, 0)),
                                inbound,
                                principal: weneed_routing_core::InboundPrincipal::default(),
                                dst_ip: req.destination,
                                identifier: req.identifier,
                                sequence: req.sequence,
                                payload: req.payload.clone(),
                                timeout,
                                explicit_outbound: None,
                                dscp: req.dscp,
                            };
                            if let Ok(Some(reply_payload)) =
                                d.forward_icmp_echo(call, &req_stop).await
                            {
                                let _ = sender.send_reply(&req, &reply_payload).await;
                            }
                        });
                    }
                }
            }
            in_flight.abort_all();
            while in_flight.join_next().await.is_some() {}
        });
    }
    let mut tcp_forwarders = JoinSet::new();
    let mut incoming = if tcp_receivers.is_empty() {
        None
    } else {
        let (tx, rx) = tokio::sync::mpsc::channel(tcp_receivers.len() * 16);
        for (dev_idx, mut dev_rx) in tcp_receivers {
            let fwd_tx = tx.clone();
            let fwd_stop = stop.clone();
            tcp_forwarders.spawn(async move {
                loop {
                    tokio::select! {
                        biased;
                        () = fwd_stop.cancelled() => break,
                        flow = dev_rx.recv() => match flow {
                            Some(flow) => {
                                if fwd_tx.send((dev_idx, flow)).await.is_err() {
                                    break;
                                }
                            }
                            None => break,
                        }
                    }
                }
            });
        }
        Some(rx)
    };
    let mut next_registry_id: usize = 1;
    let has_dns_ingress = services.has_dns_ingress();
    loop {
        tokio::select! { biased;
            () = stop.cancelled() => break,
            // Completion wakes the owner. Joining the DNS worker determines success.
            () = services.wait_dns_ingress_finished(), if has_dns_ingress => break,
            result = udp_owner.join_next(), if !udp_owner.is_empty() => {
                udp_owner_panicked |= result.is_none_or(|result| result.is_err());
                if udp_owner.is_empty() {
                    break;
                }
            },
            result = icmp_workers.join_next(), if !icmp_workers.is_empty() => {
                udp_owner_panicked |= result.is_some_and(|result| result.is_err());
            },
            result = flows.join_next(), if !flows.is_empty() => if let Some(result) = result { joined(result, &state); },
            result = dns_flows.join_next(), if !dns_flows.is_empty() => {
                dns_owner_failed |= result.is_some_and(|result| result.is_err());
            },
            flow = async {
                if let Some(rx) = incoming.as_mut() {
                    rx.recv().await
                } else {
                    std::future::pending().await
                }
            },
                if incoming.is_some() && flows.len() < policy.listener().max_active_sessions() => {
                let Some((dev_idx, flow)) = flow else { break; };
                let dev_dns = active_devices.get(dev_idx).and_then(|d| d.dns.as_ref());
                let dev_inbound = active_devices.get(dev_idx).and_then(|d| d.inbound.clone());
                if let Some(dns) = dev_dns.filter(|dns| dns.intercepts(flow.destination)) {
                    if dns_flows.len() >= dns.max_tcp_connections() {
                        flow.abort.abort();
                        dns.capacity_drop();
                        continue;
                    }
                    let dns = dns.clone();
                    let stop = stop.clone();
                    dns_flows.spawn(async move {
                        let mut flow = flow;
                        let mut guard = DnsFlowOwner { abort: flow.abort.clone(), complete: false };
                        let result = dns
                            .serve_tcp_with_destination_and_context(
                                Some(flow.destination),
                                crate::tun_dns::DnsHijackContext {
                                    source: Some(flow.source),
                                    target_port: Some(flow.destination.port()),
                                    sniff_protocol: Some(weneed_routing_core::SniffProtocol::Dns),
                                    ..crate::tun_dns::DnsHijackContext::default()
                                },
                                &mut flow.io,
                                &stop,
                                None,
                            )
                            .await;
                        guard.complete = result.is_ok();
                    });
                    continue;
                }
                let Some(id) = next_registry_id.checked_add(1).map(|next| {
                    let current = next_registry_id;
                    next_registry_id = next;
                    current
                }) else {
                    flow.abort.abort();
                    continue;
                };
                bundle.registry.insert(id);
                { let mut state = state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                  state.snapshot.active += 1; state.snapshot.tasks_started += 1; }
                let guard = FlowOwner { id, registry: bundle.registry.clone(), state: state.clone(), abort: flow.abort.clone(), complete: false };
                let bundle = bundle.clone(); let stop = stop.clone(); let dns = dev_dns.cloned();
                flows.spawn(async move {
                    let mut guard = guard;
                    let record = Box::pin(run_flow(
                        flow,
                        &RunFlowCtx {
                            device_index: dev_idx,
                            registry_id: id,
                            bundle: &bundle,
                            policy,
                            stop: &stop,
                            dns: dns.as_ref(),
                        },
                        dev_inbound,
                    ))
                    .await;
                    guard.complete = true;
                    record
                });
            }
        }
    }
    let shutdown_started = Instant::now();
    stop_request.request();
    services
        .cancel_auxiliary_with_deadline(shutdown_started.checked_add(policy.shutdown_timeout()));
    if let Some(monitor) = monitor.as_mut() {
        monitor.stop();
    }
    tcp_forwarders.abort_all();
    while tcp_forwarders.join_next().await.is_some() {}
    icmp_workers.abort_all();
    while icmp_workers.join_next().await.is_some() {}
    if let Some(incoming) = incoming.as_mut() {
        incoming.close();
    }
    drop(incoming);
    let dns_drain_timed_out = tokio::time::timeout(policy.shutdown_timeout(), async {
        while let Some(result) = dns_flows.join_next().await {
            dns_owner_failed |= result.is_err();
        }
    })
    .await
    .is_err();
    if dns_drain_timed_out {
        dns_flows.abort_all();
        while let Some(result) = dns_flows.join_next().await {
            dns_owner_failed |= result.is_err();
        }
    }
    let udp_drain = async {
        while let Some(result) = udp_owner.join_next().await {
            udp_owner_panicked |= result.is_err();
        }
    };
    let udp_drain_timed_out = tokio::time::timeout(policy.shutdown_timeout(), udp_drain)
        .await
        .is_err();
    if udp_drain_timed_out {
        udp_owner.abort_all();
        while let Some(result) = udp_owner.join_next().await {
            udp_owner_panicked |= result.is_err();
        }
    }
    let udp = crate::tun_udp::report(&udp_state, udp_owner_panicked, udp_drain_timed_out);
    let mut stack_reports = Vec::with_capacity(stacks.len());
    for s in stacks {
        stack_reports.push(s.stop().await);
    }
    let all_stacks_clean = stack_reports.iter().all(|r| {
        r.as_ref().is_ok_and(|report| {
            !report.snapshot.actor_alive
                && report.snapshot.backend_closed
                && report.snapshot.active_flows == 0
                && report.snapshot.queued_packets == 0
        })
    });
    let packet_error = stack_reports
        .iter()
        .find_map(|result| match result {
            Ok(report) => report.exit_error,
            Err(error) => Some(error.kind()),
        })
        .or_else(|| stack_reports.is_empty().then_some(io::ErrorKind::Other));
    let packet = stack_reports.into_iter().next().and_then(Result::ok);
    let drain = async {
        while let Some(result) = flows.join_next().await {
            joined(result, &state);
        }
    };
    let drain_timed_out = tokio::time::timeout(policy.shutdown_timeout(), drain)
        .await
        .is_err();
    if drain_timed_out {
        flows.abort_all();
        while let Some(result) = flows.join_next().await {
            joined(result, &state);
        }
    }
    let aux = services
        .finish_auxiliary(shutdown_started, policy)
        .await;
    for dev in &active_devices {
        if let Some(dns) = dev.dns.as_ref() {
            dns.clear();
        }
    }
    let dns_clean = active_devices
        .iter()
        .all(|dev| dev.dns.as_ref().is_none_or(TunDns::clean));
    let dns_report = active_devices
        .first()
        .and_then(|dev| dev.dns.as_ref().map(TunDns::snapshot));
    let (snapshot, records) = {
        let mut state = state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        (state.snapshot, state.records.drain(..).collect())
    };
    let network_monitor = monitor.as_ref().map(NetworkMonitor::status);
    let shutdown_duration = shutdown_started.elapsed();
    let shutdown_bound_exceeded = shutdown_duration > policy.shutdown_timeout();
    let network_active_leases = authority.snapshot().active_leases;
    let cleanup_clean = !shutdown_bound_exceeded
        && !dns_owner_failed
        && !dns_drain_timed_out
        && aux.configured_dns_joined
        && aux
            .configured_dns
            .as_ref()
            .and_then(weneed_dns::ConfiguredNetworkReport::quic_drain)
            .is_none_or(|q| q.clean)
        && aux.dns_ingress_clean
        && dns_clean
        && udp.clean()
        && network_active_leases == 0
        && !drain_timed_out
        && aux.cohosted_clean
        && packet_error.is_none()
        && aux.registry_entries == 0
        && aux.raw_io == 0
        && snapshot.task_panics == 0
        && aux.native_resources == TunNativeResources::default()
        && snapshot.active == 0
        && snapshot.tasks_started == snapshot.tasks_finished
        && snapshot.tasks_started == snapshot.tasks_joined
        && all_stacks_clean
        && network_monitor.as_ref().is_none_or(|s| {
            s.stopped && s.worker_joined && !s.worker_panicked && s.pending_registrations == 0
        });
    #[cfg(feature = "transport-xhttp")]
    let cleanup_clean = cleanup_clean && aux.xhttp_tcp_clean;
    #[cfg(feature = "transport-grpc")]
    let cleanup_clean = cleanup_clean
        && aux.grpc.is_none_or(|s| {
            s.physical_connections == 0
                && s.active_streams == 0
                && s.pending_admission == 0
                && s.pending_stream_reservations == 0
                && s.buffered_wire_and_data_bytes == 0
                && s.parent_task_panics == 0
                && s.parent_tasks_started == s.parent_tasks_finished
                && s.parent_tasks_started == s.parent_tasks_joined
        });
    #[cfg(feature = "transport-anytls")]
    let cleanup_clean = cleanup_clean
        && aux.anytls_pool.iter().all(|pool| {
            pool.sessions.is_empty()
                && !pool.idle_worker_running
                && pool.physical_started == pool.physical_io_joined
                && pool.task_panics == 0
                && pool.task_cancellations == 0
        });
    #[cfg(feature = "transport-mkcp")]
    let cleanup_clean = cleanup_clean && aux.mkcp.is_none_or(crate::mkcp::MkcpClientSnapshot::clean);
    #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
    let cleanup_clean =
        cleanup_clean && aux.quic.is_none_or(crate::vless_quic::QuicTransportSnapshot::clean);
    TunCoreReport {
        dns: dns_report,
        configured_dns: aux.configured_dns,
        configured_dns_joined: aux.configured_dns_joined,
        dns_ingress_clean: aux.dns_ingress_clean,
        configured_dns_owner: aux.configured_dns_owner,
        udp,
        network_active_leases,
        snapshot,
        records,
        dispatcher: aux.dispatcher,
        registry_entries: aux.registry_entries,
        raw_io: aux.raw_io,
        native_resources: aux.native_resources,
        stack: packet,
        packet_error,
        network_monitor,
        #[cfg(feature = "transport-grpc")]
        grpc: aux.grpc,
        #[cfg(feature = "transport-mkcp")]
        mkcp: aux.mkcp,
        #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
        quic: aux.quic,
        #[cfg(feature = "transport-anytls")]
        anytls_pool: aux.anytls_pool,
        drain_timed_out,
        shutdown_duration,
        shutdown_bound_exceeded,
        cleanup_clean,
    }
}

struct DuplexSniffSource<'a> {
    io: &'a mut tokio::io::DuplexStream,
    prefix: &'a mut Vec<u8>,
}

impl weneed_protocols::native_socks_transport::TcpSniffSource for DuplexSniffSource<'_> {
    fn sniff_initial_bytes<'a>(
        &'a mut self,
        dst_port: u16,
        plan: &'a weneed_routing_core::SniffRulePlan,
        capture_http_attrs: bool,
        already_sniffed: bool,
        cancellation: &'a CancellationToken,
    ) -> weneed_protocols::native_socks_transport::NativeFuture<
        'a,
        Result<Option<weneed_routing_core::SniffResult>, TcpDispatchError>,
    > {
        Box::pin(async move {
            let (bytes, res) = weneed_protocols::sniffer::sniff_tcp_stream_ref(
                self.io,
                dst_port,
                plan,
                capture_http_attrs,
                already_sniffed,
                cancellation,
            )
            .await;
            if !bytes.is_empty() {
                self.prefix.extend_from_slice(&bytes);
            }
            if cancellation.is_cancelled() {
                return Err(TcpDispatchError::Cancelled);
            }
            Ok(res)
        })
    }
}

#[derive(Clone, Copy)]
struct RunFlowCtx<'a> {
    device_index: usize,
    registry_id: usize,
    bundle: &'a TunOwnerDispatchBundle,
    policy: CoreHostPolicy,
    stop: &'a CancellationToken,
    dns: Option<&'a TunDns>,
}

#[allow(
    clippy::too_many_lines,
    reason = "single flow owner drives sniff, dispatch, relay, and controlled close in one task"
)]
async fn run_flow(
    mut flow: AcceptedTcpFlow,
    ctx: &RunFlowCtx<'_>,
    inbound: Option<Arc<InboundIdentity>>,
) -> TunFlowRecord {
    let RunFlowCtx {
        device_index,
        registry_id,
        bundle,
        policy,
        stop,
        dns,
    } = *ctx;
    let id = registry_id;
    let Some(facts) = bundle.registry.get(id) else {
        flow.abort.abort();
        return TunFlowRecord {
            id: flow.id,
            source: flow.source,
            destination: flow.destination,
            logical_domain: None,
            outbound_index: None,
            protocol_session_id: None,
            network_lease_id: None,
            outcome: TunFlowOutcome::DispatchFailed(TcpDispatchError::Cancelled),
        };
    };
    let identity = dns.and_then(|dns| dns.identity(flow.source.ip(), flow.destination.ip()));
    let logical_domain = identity
        .as_ref()
        .map(|identity| identity.domain.as_str().to_owned());
    let is_fake_ip = dns.is_some_and(|dns| dns.contains_fake_ip(flow.destination.ip()));
    let pending = PendingSocksConnect::new(
        identity.as_ref().map_or_else(
            || SocksConnectHost::Ip(flow.destination.ip().to_canonical()),
            |identity| SocksConnectHost::Domain(identity.domain.as_str().as_bytes().into()),
        ),
        flow.destination.port(),
        Vec::new(),
    )
    .with_inbound(inbound)
    .with_inbound_domain(false)
    .with_high_trust_domain(is_fake_ip || identity.is_some())
    .with_dscp(flow.dscp);
    let admitted = Instant::now();
    let (flow_id, source, destination) = (flow.id, flow.source, flow.destination);
    let deadline = admitted
        .checked_add(policy.listener().session().establishment_timeout())
        .map(|deadline| {
            identity
                .as_ref()
                .map_or(deadline, |identity| deadline.min(identity.valid_until))
        });
    let abort = flow.abort.clone();
    let work = async {
        let Ok(_stream_permit) = bundle.streams.reserve() else {
            flow.abort.abort();
            return (TunFlowOutcome::DispatchFailed(TcpDispatchError::LogicalStreamLimit), None, None);
        };

        let mut sniff_prefix = Vec::new();
        let dispatched = match deadline {
            Some(deadline) => {
                let mut sniff_source = DuplexSniffSource {
                    io: &mut flow.io,
                    prefix: &mut sniff_prefix,
                };
                bundle
                    .dispatcher_for(device_index)
                    .dispatch_tcp(weneed_protocols::native_socks_transport::TcpDispatchRequest {
                        pending: &pending,
                        session_id: Some(id),
                        deadline,
                        cancel: &facts.cancellation,
                        scope: identity.as_ref().map(|identity| identity.scope),
                        source: Some(source),
                        sniff_source: Some(&mut sniff_source),
                        report_route_drop: true,
                    })
                    .await
            }
            None => Err(TcpDispatchError::DeadlineExceeded),
        };
        match dispatched {
            Ok(NativeDispatch::Blocked) => {
                flow.abort.abort();
                (TunFlowOutcome::Blocked, None, None)
            }
            Err(TcpDispatchError::RouteDropped) => {
                flow.abort.silent_drop();
                (TunFlowOutcome::Blocked, None, None)
            }
            Err(TcpDispatchError::DnsIntercept) => {
                let Some(dns) = dns else {
                    flow.abort.abort();
                    return (
                        TunFlowOutcome::DispatchFailed(TcpDispatchError::DnsIntercept),
                        None,
                        None,
                    );
                };
                let served = if sniff_prefix.is_empty() {
                    dns.serve_tcp(source, Some(destination.port()), &mut flow.io, stop, None)
                        .await
                } else {
                    let mut prefixed = weneed_protocols::prefixed_io::PrefixedIo {
                        io: &mut flow.io,
                        prefix: sniff_prefix.into(),
                    };
                    dns.serve_tcp(
                        source,
                        Some(destination.port()),
                        &mut prefixed,
                        stop,
                        None,
                    )
                    .await
                };
                match served {
                    Ok(()) => (TunFlowOutcome::DnsServed, None, None),
                    Err(error) => {
                        flow.abort.abort();
                        (
                            TunFlowOutcome::DispatchFailed(TcpDispatchError::SessionPreparation {
                                kind: error.kind(),
                            }),
                            None,
                            None,
                        )
                    }
                }
            }
            Err(error) => {
                flow.abort.abort();
                (TunFlowOutcome::DispatchFailed(error), None, None)
            }
            Ok(NativeDispatch::UploadReady(mut ready)) => {
                let (network_lease_id, protocol_session_id) = upload_identity(&ready);
                let mut report = AsyncRawSocksSessionReport::new_report();
                let mut group_cancels = Vec::new();
                let mut selected_outbound = None;
                let mut admitted_policy = None;
                let mut stream_timeouts = None;
                loop {
                    match ready {
                        RawUploadReady::GroupCancelled {
                            inner,
                            group_cancel,
                        } => {
                            group_cancels.push(group_cancel);
                            ready = *inner;
                        }
                        RawUploadReady::WithOutbound {
                            inner,
                            outbound_index,
                        } => {
                            selected_outbound = Some(outbound_index);
                            ready = *inner;
                        }
                        RawUploadReady::PolicyGuarded {
                            inner,
                            admitted,
                            timeouts,
                        } => {
                            if admitted.is_some() {
                                admitted_policy = admitted;
                            }
                            if timeouts.is_some() {
                                stream_timeouts = timeouts;
                            }
                            ready = *inner;
                        }
                        other => {
                            ready = other;
                            break;
                        }
                    }
                }
                let inbound_tag = pending.inbound().map(|id| id.tag());
                if admitted_policy.is_none()
                    && let Ok(Some(admitted)) = bundle
                        .dispatcher_for(device_index)
                        .admit_socks_policy(inbound_tag, None, Some(source.ip()))
                {
                    admitted_policy = Some(admitted);
                }
                if stream_timeouts.is_none() {
                    stream_timeouts = bundle
                        .dispatcher_for(device_index)
                        .effective_stream_timeouts(inbound_tag, None, selected_outbound);
                }
                let policy_monitor = (admitted_policy.is_some() || stream_timeouts.is_some())
                    .then(|| Arc::new(AsyncPolicyMonitor::new(admitted_policy, stream_timeouts)));
                let result: Result<
                    crate::AsyncRawSocksSessionTermination,
                    crate::AsyncSocksSessionError,
                > = if group_cancels.iter().any(crate::GroupCancellation::is_cancelled) {
                    Err(crate::SocksSessionError::RelayAborted.into())
                } else {
                    let (mut reader, mut writer) = tokio::io::split(&mut flow.io);
                    let leaf_report = &mut report;
                    let cancellation = &facts.cancellation;
                    let policy_ref = policy_monitor.as_ref();
                    let leaf = async move {
                        Box::pin(ready.serve_leaf_split_dyn(
                            &mut reader,
                            &mut writer,
                            SocketAddr::from(([0, 0, 0, 0], 0)),
                            sniff_prefix,
                            weneed_protocols::socks_handshake::SocksReplyVersion::V5,
                            true,
                            Instant::now(),
                            admitted,
                            cancellation,
                            &(),
                            leaf_report,
                            policy_ref,
                        ))
                        .await
                        .map_err(Into::into)
                    };
                    if group_cancels.is_empty() {
                        leaf.await
                    } else {
                        let wait_cancels = async {
                            if let [single] = group_cancels.as_slice() {
                                single.cancelled().await;
                            } else {
                                let mut futs: Vec<_> = group_cancels
                                    .iter()
                                    .map(|g| Box::pin(g.cancelled()))
                                    .collect();
                                std::future::poll_fn(|cx| {
                                    for fut in &mut futs {
                                        if fut.as_mut().poll(cx).is_ready() {
                                            return std::task::Poll::Ready(());
                                        }
                                    }
                                    std::task::Poll::Pending
                                })
                                .await;
                            }
                        };
                        tokio::select! {
                            biased;
                            () = wait_cancels => Err(crate::SocksSessionError::RelayAborted.into()),
                            res = leaf => res,
                        }
                    }
                };
                report.set_result(result);
                report.finalize_io(facts.snapshot());
                report.finish_session_time(admitted.elapsed());
                if report.result.is_err()
                    || report.result == Ok(AsyncRawSocksSessionTermination::Cancelled)
                {
                    flow.abort.abort();
                }
                (
                    TunFlowOutcome::Relayed(Box::new(report)),
                    network_lease_id,
                    protocol_session_id,
                )
            }
        }
    };
    // A peer RST is distinct from duplex read EOF (TCP FIN). Cancellation wakes
    // protocol owners and still permits their ordinary bounded close path.
    tokio::pin!(work);
    let (outcome, network_lease_id, protocol_session_id) = tokio::select! { biased;
        () = stop.cancelled() => { facts.cancel_from_tun_stop(); work.await },
        () = abort.aborted() => { facts.cancellation.cancel(); work.await },
        outcome = &mut work => outcome,
    };
    TunFlowRecord {
        id: flow_id,
        source,
        destination,
        logical_domain,
        outbound_index: facts.selected_outbound.get().copied(),
        protocol_session_id,
        network_lease_id,
        outcome,
    }
}

struct DnsFlowOwner {
    abort: weneed_tun_tcp::FlowAbort,
    complete: bool,
}
impl Drop for DnsFlowOwner {
    fn drop(&mut self) {
        if !self.complete {
            self.abort.abort();
        }
    }
}
