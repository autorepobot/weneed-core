// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Per-QUIC-connection Portal session state machine: Stream 0 `AuthFrame`
//! verification (supporting both `AuthFrame + FIN` and pipelined `AuthFrame + Request`),
//! pre-auth DATAGRAM discard, post-auth stream window raise, path-migration ACL
//! revalidation, and 30-bit `FlowId` exhaustion drain.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::task::JoinSet;
use weneed_config_adapter::{InboundAccessControl, NativeAccountControl};
use weneed_nowhere_wire::auth::{AUTH_FRAME_LEN, AuthRole, AuthTransport};
use weneed_nowhere_wire::quic_frames::{FlowId, QuicStreamInitiator};
use weneed_platform_net::connection_budget::{ConnectionBudget, InboundSessionPermit};
use weneed_reality_server_flight::CancellationToken;
use weneed_stream_transport::proxy_protocol::InboundEndpointContext;
use weneed_tls_certs::tls_client_auth::{ClientCertificateAdmission, bind_mtls_cancellation};

use super::super::flow::{Flow, FlowOwner};
use super::super::portal::Portal;
use super::receipts::{FlowReceipt, QuicFlowReports};
#[cfg(feature = "udp-relay")]
use super::{channel::Channel, routes::Table};
use super::transport;
use crate::connection_policy::AdmittedPolicySession;
use crate::inbound::InboundServices;
use crate::native_socks_transport::NativeFrontendReport as _;
use crate::socks_raw_async_session::AsyncRawSocksSessionReport;
use crate::stats_hooks::NewConnectionMetadata;
use crate::vless_raw_state::IngressDrainLease;

const CLOSE_CODE_OK: u32 = 0;
const CLOSE_CODE_REJECTED: u32 = 1;
const FLOW_EXHAUSTION_DRAIN_GRACE: Duration = Duration::from_secs(5);

type BiStream = (quinn::SendStream, quinn::RecvStream);

pub(super) struct SessionLaunch {
    pub initial_peer_addr: SocketAddr,
    pub local_addr: SocketAddr,
    pub acl: Option<Arc<InboundAccessControl>>,
    pub post_auth_stream_limit: u32,
    pub portal: Arc<Portal>,
    pub services: Arc<InboundServices>,
    pub reports: Option<Arc<dyn QuicFlowReports>>,
    pub listener_budget: Arc<ConnectionBudget>,
    pub accept_stop: CancellationToken,
    pub opening: IngressDrainLease,
    pub stop: CancellationToken,
}

enum StreamStart {
    Authentication,
    Request(IngressDrainLease),
}

struct ParentSession {
    portal: Arc<Portal>,
    services: Arc<InboundServices>,
    reports: Option<Arc<dyn QuicFlowReports>>,
    conn: quinn::Connection,
    local_addr: SocketAddr,
    acl: Option<Arc<InboundAccessControl>>,
    client_admission: ClientCertificateAdmission,
    admitted_policy: Option<Arc<AdmittedPolicySession>>,
    session_permit: Mutex<InboundSessionPermit>,
    #[cfg(feature = "udp-relay")]
    table: Option<Arc<Table>>,
    accept_stop: CancellationToken,
    cancel: CancellationToken,
}

async fn discard_datagrams(conn: &quinn::Connection) {
    while conn.read_datagram().await.is_ok() {}
}

pub(super) async fn serve_nowhere_quic_connection(
    connecting: quinn::Connecting,
    launch: SessionLaunch,
) {
    let SessionLaunch {
        initial_peer_addr,
        local_addr,
        acl,
        post_auth_stream_limit,
        portal,
        services,
        reports,
        listener_budget,
        accept_stop,
        opening,
        stop,
    } = launch;

    let Some(handshake_deadline) = Instant::now().checked_add(portal.plan.quic_handshake_timeout())
    else {
        return;
    };
    let conn = tokio::select! {
        biased;
        () = stop.cancelled() => return,
        res = tokio::time::timeout_at(handshake_deadline.into(), connecting) => {
            let Ok(Ok(conn)) = res else { return };
            conn
        }
    };

    let admitted_ip = conn.remote_address().ip().to_canonical();
    let Some(session_permit) = services
        .resource_budgets
        .admit_outer_inbound(&listener_budget, Some(admitted_ip))
    else {
        conn.close(CLOSE_CODE_OK.into(), b"");
        return;
    };

    #[cfg(feature = "udp-relay")]
    let table = portal.plan.udp_relay().then(|| {
        let initial_mtu = portal
            .plan
            .quic()
            .map_or(1200, |q| q.initial_packet_size_bytes);
        Table::new(
            portal.plan.effective_udp_queue_bytes(),
            false,
            portal.plan.morph().enabled,
            initial_mtu,
        )
    });

    let pump_conn = conn.clone();
    #[cfg(feature = "udp-relay")]
    let pump_table = table.clone();
    let datagram_pump = async move {
        #[cfg(feature = "udp-relay")]
        if let Some(ref active_table) = pump_table {
            active_table.receive(&pump_conn).await;
            return;
        }
        discard_datagrams(&pump_conn).await;
    };
    tokio::pin!(datagram_pump);

    let auth_outcome = tokio::select! {
        biased;
        () = stop.cancelled() => return,
        () = &mut datagram_pump => return,
        res = tokio::time::timeout_at(
            handshake_deadline.into(),
            authenticate_stream_zero(&portal, &conn, local_addr, acl.as_deref()),
        ) => res.ok().flatten(),
    };

    let Some((stream_zero, client_admission, role)) = auth_outcome else {
        conn.close(CLOSE_CODE_REJECTED.into(), b"");
        return;
    };

    let peer_ip = conn.remote_address().ip().to_canonical();
    let Ok(admitted_mux) = services.tcp_dispatcher.admit_mux_carrier_policy(
        Some(&portal.tag),
        Some((portal.plan.account_id(), &NativeAccountControl::default())),
        Some(peer_ip),
    ) else {
        conn.close(CLOSE_CODE_OK.into(), b"");
        return;
    };
    let admitted_policy = admitted_mux.map(Arc::new);

    let stats_kick = CancellationToken::new();
    let active_stats_conn = services.stats.open_connection_with_cancel(
        NewConnectionMetadata {
            inbound_tag: Some(portal.tag.clone()),
            outbound_tag: None,
            network: "nowhere-quic",
            source: Some(initial_peer_addr),
            target: "nowhere-session".into(),
            account_id: Some(portal.plan.account_id().into()),
            account_name: (!portal.plan.name().is_empty()).then(|| portal.plan.name().into()),
            matched_asn: None,
        },
        Some(stats_kick.clone()),
    );

    if role == AuthRole::Egress {
        let Some(pool) = services
            .nowhere_egress_registry
            .pool_for_inbound_tag(&portal.tag)
        else {
            conn.close(CLOSE_CODE_REJECTED.into(), b"");
            return;
        };
        let _registration = (session_permit, opening);
        pool.serve_registered_quic_session(
            conn,
            stream_zero,
            client_admission,
            admitted_policy,
            #[cfg(feature = "udp-relay")]
            table,
            handshake_deadline,
            &stop,
            &stats_kick,
            datagram_pump,
        )
        .await;
        return;
    }

    #[cfg(feature = "udp-relay")]
    if let Some(ref active_table) = table {
        active_table.mark_authenticated();
    }
    conn.set_max_concurrent_bi_streams(quinn::VarInt::from_u32(post_auth_stream_limit));

    let (mtls_stop, _mtls_guard) = bind_mtls_cancellation(&stop, &client_admission);
    let policy_watch = admitted_policy.as_ref().map(|p| p.watch());

    let parent = Arc::new(ParentSession {
        portal,
        services,
        reports,
        conn,
        local_addr,
        acl,
        client_admission,
        admitted_policy,
        session_permit: Mutex::new(session_permit),
        #[cfg(feature = "udp-relay")]
        table,
        accept_stop,
        cancel: CancellationToken::new(),
    });

    // The connection still owns its physical limits and credentials. Only
    // a request can hold the generation open after Portal authentication.
    if let Some(physical) = &active_stats_conn {
        physical.delegate_drain_to_requests();
    }
    drop(opening);
    let mut streams = JoinSet::new();
    if !parent.start_stream(stream_zero, StreamStart::Authentication, &mut streams) {
        parent.conn.close(CLOSE_CODE_REJECTED.into(), b"");
        return;
    }
    let mut exhausted = false;

    loop {
        tokio::select! {
            biased;
            () = mtls_stop.cancelled() => break,
            () = stats_kick.cancelled() => break,
            () = async {
                match &policy_watch {
                    Some(watch) => watch.wait_cancelled_or_expired().await,
                    None => std::future::pending::<()>().await,
                }
            } => break,
            () = &mut datagram_pump => break,
            _ = streams.join_next(), if !streams.is_empty() => {}
            incoming = parent.conn.accept_bi() => {
                let Ok(stream) = incoming else { break };
                if parent.revalidate_current_peer().is_none() {
                    parent.conn.close(CLOSE_CODE_REJECTED.into(), b"");
                    break;
                }
                let Some(request) = parent.admit_request() else {
                    // Drop this unopened stream only. The parent and older
                    // streams must remain usable until their owner stops.
                    continue;
                };
                if !parent.start_stream(stream, StreamStart::Request(request), &mut streams) {
                    exhausted = true;
                    break;
                }
            }
        }
    }

    if exhausted {
        let grace = tokio::time::sleep(FLOW_EXHAUSTION_DRAIN_GRACE);
        tokio::pin!(grace);
        while !streams.is_empty() {
            tokio::select! {
                biased;
                () = mtls_stop.cancelled() => break,
                () = stats_kick.cancelled() => break,
                () = &mut grace => break,
                () = &mut datagram_pump => break,
                _ = streams.join_next() => {}
            }
        }
    }

    parent.cancel.cancel();
    #[cfg(feature = "udp-relay")]
    if let Some(ref active_table) = parent.table {
        active_table.close();
    }
    parent.conn.close(CLOSE_CODE_OK.into(), b"");
    while streams.join_next().await.is_some() {}
}

async fn authenticate_stream_zero(
    portal: &Portal,
    conn: &quinn::Connection,
    local_addr: SocketAddr,
    acl: Option<&InboundAccessControl>,
) -> Option<(BiStream, ClientCertificateAdmission, AuthRole)> {
    let peer_ip = conn.remote_address().ip().to_canonical();
    if acl.is_some_and(|a| !a.allows(peer_ip)) {
        return None;
    }
    let (exporter, sni) = transport::export_quic_authentication(conn).ok()?;
    if portal.reject_unknown_sni
        && !crate::tls_bridge::sni_or_local_ip_matches_cert(
            &portal.tls,
            sni.as_deref(),
            Some(local_addr.ip()),
        )
    {
        return None;
    }
    let admission = portal
        .tls
        .client_admission(transport::peer_certificates(conn).as_deref())
        .ok()?;
    if !admission.allows_request() {
        return None;
    }
    let (write, mut read) = conn.accept_bi().await.ok()?;
    if u64::from(read.id()) != 0 {
        return None;
    }
    let mut tag = [0u8; AUTH_FRAME_LEN];
    read.read_exact(&mut tag).await.ok()?;
    let role = portal
        .auth_keys
        .authenticate_frame(
            &tag,
            AuthTransport::Quic,
            &exporter,
            portal.plan.allows_egress_registration(),
        )
        .ok()?;
    Some(((write, read), admission, role))
}

impl ParentSession {
    fn revalidate_current_peer(&self) -> Option<SocketAddr> {
        if !self.client_admission.allows_request() {
            return None;
        }
        let raw = self.conn.remote_address();
        let peer = SocketAddr::new(raw.ip().to_canonical(), raw.port());
        let mut permit = self
            .session_permit
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        crate::connection_policy::revalidate_quic_path_migration(
            peer.ip(),
            self.acl.as_deref(),
            Some(&mut permit),
            self.admitted_policy.as_deref(),
            false,
            |_| false,
        )
        .ok()
        .map(|()| peer)
    }

    fn admit_request(&self) -> Option<IngressDrainLease> {
        // Avoid transient activity from arrivals after the fence. The
        // registry checks again after publishing a concurrent arrival.
        if self.accept_stop.is_cancelled() {
            return None;
        }
        self.services.registry.admit_ingress(&self.accept_stop)
    }

    fn start_stream(
        self: &Arc<Self>,
        stream: BiStream,
        start: StreamStart,
        streams: &mut JoinSet<()>,
    ) -> bool {
        let raw_id = u64::from(stream.1.id());
        let Ok(flow_id) = FlowId::from_quic_stream_id(raw_id, QuicStreamInitiator::Client) else {
            return false;
        };
        let parent = Arc::clone(self);
        streams.spawn(async move {
            parent.handle_stream(stream, flow_id, start).await;
        });
        true
    }

    async fn handle_stream(
        &self,
        (mut write, mut read): BiStream,
        #[cfg(feature = "udp-relay")] flow_id: FlowId,
        #[cfg(not(feature = "udp-relay"))] _flow_id: FlowId,
        start: StreamStart,
    ) {
        let now = Instant::now();
        let Some(deadline) = now.checked_add(self.services.establishment_timeout) else {
            return;
        };

        let (first_byte, request) = if let StreamStart::Request(request) = start {
            (None, request)
        } else {
            // Stream zero is authentication only until a business byte
            // arrives. A pipelined request crosses the same admission fence.
            let mut byte = [0u8; 1];
            let outcome = tokio::select! {
                biased;
                () = self.cancel.cancelled() => return,
                res = tokio::time::timeout_at(deadline.into(), read.read(&mut byte)) => res,
            };
            match outcome {
                Ok(Ok(Some(1))) => {
                    let Some(request) = self.admit_request() else {
                        return;
                    };
                    (Some(byte[0]), request)
                }
                Ok(Ok(None)) => {
                    if write.finish().is_err() {
                        // Stream zero closed before finish ACK.
                    }
                    return;
                }
                _ => return,
            }
        };

        let Some(peer_addr) = self.revalidate_current_peer() else {
            return;
        };
        let endpoint =
            InboundEndpointContext::direct_udp_or_detour(self.local_addr, peer_addr);
        #[cfg(feature = "udp-relay")]
        let channel = self
            .table
            .as_ref()
            .map(|table| Channel::new(&self.conn, table, flow_id, &write));
        let receipt = FlowReceipt::begin(&self.services.registry, self.reports.as_deref());
        let flow = Flow {
            owner: FlowOwner::Portal(&self.portal),
            services: &self.services,
            endpoint,
            streams: &self.services.resource_budgets.streams,
            observer: &receipt.registration,
            cancel: &self.cancel,
            admitted_at: now,
            deadline,
        };
        let mut report = AsyncRawSocksSessionReport::new_report();
        let confirmation = write.stopped();
        let completion = flow
            .run(
                read,
                write,
                first_byte,
                None,
                #[cfg(feature = "udp-relay")]
                channel,
                &mut report,
            )
            .await;
        // Neither a rejection nor a stream error terminates its siblings.
        receipt.finish(completion.outcome, report, now, peer_addr);
        if completion.submitted {
            // FIN submission completes the business report immediately. Protect
            // queued bytes separately, including a retirement that starts later.
            super::delivery::protect(request, confirmation, &self.cancel, &self.conn)
                .await
                .diagnose(&self.services.log_runtime);
        }
    }
}
