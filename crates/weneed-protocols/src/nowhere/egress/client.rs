// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Outbound-dialing `nowhereEgress` client supervisor managing either the TLS 1.3
//! Hydra standby pool or the persistent QUIC v1 reverse session (`Stream 0`
//! registration + server-initiated `1, 5, 9, ... <= 4_294_967_289` Flows),
//! integrated with [`crate::reverse::ReversePoolHandle`].

use std::any::Any;
#[cfg(feature = "quic")]
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(feature = "quic")]
use std::time::{Duration, Instant};

use tokio::sync::watch;
#[cfg(feature = "quic")]
use tokio::task::JoinSet;
use weneed_config_adapter::NativeNowhereEgressInboundPlan;
#[cfg(feature = "quic")]
use weneed_nowhere_wire::quic_frames::{
    FlowId, MAX_SERVER_BIDI_STREAM_ID, QuicFrameError, QuicStreamInitiator,
};
#[cfg(feature = "quic")]
use weneed_quic_transport::runtime::STOP_BUDGET;
use weneed_reality_server_flight::CancellationToken;
#[cfg(feature = "quic")]
use weneed_stream_transport::proxy_protocol::InboundEndpointContext;

use super::hydra::{HydraLaunch, run_tls_hydra};
use super::registry::EgressDispatchContext;
#[cfg(feature = "quic")]
use super::super::flow::{Flow, FlowOwner};
#[cfg(all(feature = "quic", feature = "udp-relay"))]
use super::super::quic::Channel;
#[cfg(feature = "quic")]
use super::super::quic::{QuicEgressClient, QuicSession};
use super::super::vector::TlsVectorCarrier;
use crate::NetworkAuthority;
#[cfg(feature = "quic")]
use crate::native_socks_transport::NativeFrontendReport as _;
use crate::reverse::{
    CloseBudget, PoolActivity, PoolLease, ReverseIoRuntime, ReversePoolDigest, ReversePoolHandle,
    ReverseShutdown,
};
#[cfg(feature = "quic")]
use crate::socks_raw_async_session::AsyncRawSocksSessionReport;
use crate::vless_raw_state::RawCounters;

#[cfg(feature = "quic")]
const CLOSE_CODE_OK: u32 = 0;
#[cfg(feature = "quic")]
const CLOSE_CODE_REJECTED: u32 = 1;
#[cfg(feature = "quic")]
const MIN_QUIC_REGISTRATION_BUDGET: Duration = Duration::from_secs(10);
#[cfg(feature = "quic")]
const FLOW_EXHAUSTION_DRAIN_GRACE: Duration = Duration::from_secs(5);

#[derive(Clone)]
pub(super) enum EgressCarrierClient {
    Tls(Arc<TlsVectorCarrier>),
    #[cfg(feature = "quic")]
    Quic(Arc<QuicEgressClient>),
}

pub(super) struct EgressGeneration {
    pub plan: NativeNowhereEgressInboundPlan,
    pub carrier: EgressCarrierClient,
    pub dispatch_ctx: Arc<EgressDispatchContext>,
    pub activity: PoolActivity,
}

impl EgressGeneration {
    // The dispatch context and ownership lease come from the same watch value.
    pub(super) fn claim(&self) -> Option<(Arc<EgressDispatchContext>, PoolLease)> {
        self.activity.claim().map(|lease| (Arc::clone(&self.dispatch_ctx), lease))
    }
}

struct SupervisorInner {
    digest: ReversePoolDigest,
    pool_authority: NetworkAuthority,
    gen_tx: watch::Sender<Arc<EgressGeneration>>,
    #[cfg(feature = "quic")]
    active_quic: std::sync::Mutex<Option<Arc<QuicEgressClient>>>,
    counters: Arc<RawCounters>,
    io_runtime: Arc<ReverseIoRuntime>,
    started: AtomicBool,
    shutdown: CancellationToken,
}

/// Active `inbound[].protocol = "nowhereEgress"` supervisor owned by [`crate::reverse::ActiveReversePools`].
#[derive(Clone)]
pub struct NowhereEgressSupervisor(Arc<SupervisorInner>, PoolActivity);

impl NowhereEgressSupervisor {
    pub(super) fn new(
        digest: ReversePoolDigest,
        pool_authority: NetworkAuthority,
        initial_gen: Arc<EgressGeneration>,
        io_runtime: Arc<ReverseIoRuntime>,
    ) -> Self {
        let activity = initial_gen.activity.clone();
        let (gen_tx, _gen_rx) = watch::channel(initial_gen);
        Self(Arc::new(SupervisorInner {
            digest,
            pool_authority,
            gen_tx,
            #[cfg(feature = "quic")]
            active_quic: std::sync::Mutex::new(None),
            counters: Arc::new(RawCounters::default()),
            io_runtime,
            started: AtomicBool::new(false),
            shutdown: CancellationToken::new(),
        }), activity)
    }

    pub(super) fn successor(&self) -> Self {
        Self(Arc::clone(&self.0), self.1.successor())
    }

    pub(super) fn flow_activity(&self) -> PoolActivity {
        self.1.clone()
    }

    #[must_use]
    pub fn digest(&self) -> &ReversePoolDigest {
        &self.0.digest
    }

    #[must_use]
    pub(super) fn pool_authority(&self) -> NetworkAuthority {
        self.0.pool_authority.clone()
    }

    /// Publishes a newly committed generation snapshot strictly during
    /// [`crate::reverse::ReverseCommitAction::commit`].
    pub(super) fn commit_generation(
        &self,
        next: Arc<EgressGeneration>,
    ) -> Arc<EgressGeneration> {
        self.0.gen_tx.send_replace(next)
    }

    pub(super) fn start_supervisor(&self) {
        if self.0.started.swap(true, Ordering::AcqRel) {
            return;
        }
        let initial_carrier = self.0.gen_tx.borrow().carrier.clone();
        let gen_rx = self.0.gen_tx.subscribe();
        match initial_carrier {
            EgressCarrierClient::Tls(_) => {
                let launch = HydraLaunch {
                    gen_rx,
                    counters: Arc::clone(&self.0.counters),
                    shutdown: self.0.shutdown.clone(),
                };
                self.0.io_runtime.spawn_tracked(run_tls_hydra(launch));
            }
            #[cfg(feature = "quic")]
            EgressCarrierClient::Quic(_) => {
                let inner = Arc::clone(&self.0);
                self.0
                    .io_runtime
                    .spawn_tracked(run_quic_egress_supervisor(inner, gen_rx));
            }
        }
    }
}

impl ReversePoolHandle for NowhereEgressSupervisor {
    fn activity(&self) -> Option<&PoolActivity> {
        Some(&self.1)
    }

    fn kind_label(&self) -> &'static str {
        "nowhereEgress"
    }

    fn digest(&self) -> ReversePoolDigest {
        self.0.digest
    }

    fn begin_shutdown(&self) {
        self.0.shutdown.cancel();
        #[cfg(feature = "quic")]
        {
            let deadline = Instant::now() + STOP_BUDGET;
            let active = self
                .0
                .active_quic
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone();
            if let Some(ref client) = active {
                client.request_stop(deadline);
            }
            if let EgressCarrierClient::Quic(ref quic_client) = self.0.gen_tx.borrow().carrier
                && !active
                    .as_ref()
                    .is_some_and(|a| Arc::ptr_eq(a, quic_client))
            {
                quic_client.request_stop(deadline);
            }
        }
    }

    fn finish_shutdown(&self, budget: CloseBudget) -> ReverseShutdown {
        self.begin_shutdown();
        #[cfg(feature = "quic")]
        {
            let active = self
                .0
                .active_quic
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone();
            let latest = match self.0.gen_tx.borrow().carrier {
                EgressCarrierClient::Quic(ref quic_client) => Some(Arc::clone(quic_client)),
                EgressCarrierClient::Tls(_) => None,
            };
            let deadline = Instant::now() + budget.remaining().min(STOP_BUDGET);
            if let Some(client) = active {
                let same_as_latest = latest
                    .as_ref()
                    .is_some_and(|l| Arc::ptr_eq(l, &client));
                self.0.io_runtime.spawn_tracked(async move {
                    client.shutdown(deadline).await;
                });
                if !same_as_latest && let Some(latest_client) = latest {
                    self.0.io_runtime.spawn_tracked(async move {
                        latest_client.shutdown(deadline).await;
                    });
                }
            } else if let Some(latest_client) = latest {
                self.0.io_runtime.spawn_tracked(async move {
                    latest_client.shutdown(deadline).await;
                });
            }
        }
        self.0.io_runtime.shutdown(budget)
    }

    fn as_any(&self) -> &(dyn Any + Send + Sync) {
        self
    }
}

#[cfg(feature = "quic")]
async fn run_quic_egress_supervisor(
    inner: Arc<SupervisorInner>,
    mut gen_rx: watch::Receiver<Arc<EgressGeneration>>,
) {
    let shutdown = inner.shutdown.clone();
    let mut live_client: Option<Arc<QuicEgressClient>> = None;

    while !shutdown.is_cancelled() {
        let current = gen_rx.borrow_and_update().clone();
        let EgressCarrierClient::Quic(ref next_client) = current.carrier else {
            break;
        };
        if let Some(prev) = live_client.take()
            && !Arc::ptr_eq(&prev, next_client)
        {
            {
                let mut guard = inner
                    .active_quic
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                *guard = None;
            }
            prev.shutdown(Instant::now() + STOP_BUDGET).await;
            if shutdown.is_cancelled() {
                break;
            }
        }

        let client = Arc::clone(next_client);
        {
            let mut guard = inner
                .active_quic
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            *guard = Some(Arc::clone(&client));
        }
        live_client = Some(Arc::clone(&client));

        let reg_budget = client.handshake_timeout().max(MIN_QUIC_REGISTRATION_BUDGET);
        let deadline = Instant::now() + reg_budget;

        let Ok(session) = client.connect_fresh(deadline, &shutdown).await else {
            if wait_cooldown_watching(&mut gen_rx, &shutdown).await {
                break;
            }
            continue;
        };

        let exhausted = serve_quic_egress_connection(&session, &gen_rx, &shutdown).await;
        if shutdown.is_cancelled() {
            break;
        }
        let switched_client = matches!(
            gen_rx.borrow().carrier,
            EgressCarrierClient::Quic(ref latest) if !Arc::ptr_eq(latest, &client)
        );
        if switched_client {
            {
                let mut guard = inner
                    .active_quic
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                *guard = None;
            }
            live_client = None;
            client.shutdown(Instant::now() + STOP_BUDGET).await;
            if shutdown.is_cancelled() {
                break;
            }
        }
        if !exhausted && wait_cooldown_watching(&mut gen_rx, &shutdown).await {
            break;
        }
    }

    let remaining = live_client.take();
    {
        let mut guard = inner
            .active_quic
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard = None;
    }
    if let Some(client) = remaining {
        client.shutdown(Instant::now() + STOP_BUDGET).await;
    }
}

#[cfg(feature = "quic")]
async fn wait_cooldown_watching(
    gen_rx: &mut watch::Receiver<Arc<EgressGeneration>>,
    shutdown: &CancellationToken,
) -> bool {
    let started = tokio::time::Instant::now();
    let mut deadline =
        started + Duration::from_secs(gen_rx.borrow().plan.reconnect_interval_secs());
    loop {
        tokio::select! {
            biased;
            () = shutdown.cancelled() => return true,
            () = tokio::time::sleep_until(deadline) => return false,
            Ok(()) = gen_rx.changed() => {
                let updated = Duration::from_secs(
                    gen_rx.borrow_and_update().plan.reconnect_interval_secs(),
                );
                let candidate = started + updated;
                if candidate < deadline {
                    deadline = candidate;
                }
            }
        }
    }
}

#[cfg(feature = "quic")]
async fn serve_quic_egress_connection(
    session: &Arc<QuicSession>,
    gen_rx: &watch::Receiver<Arc<EgressGeneration>>,
    shutdown: &CancellationToken,
) -> bool {
    let conn = session.connection();
    let conn_cancel = CancellationToken::new();
    let mut streams = JoinSet::new();
    let mut close_code = CLOSE_CODE_OK;
    let mut exhausted = false;

    loop {
        tokio::select! {
            biased;
            () = shutdown.cancelled() => break,
            () = session.lease().cancelled() => break,
            _ = conn.closed() => break,
            _ = streams.join_next(), if !streams.is_empty() => {}
            illegal_uni = conn.accept_uni() => {
                if illegal_uni.is_ok() {
                    close_code = CLOSE_CODE_REJECTED;
                }
                break;
            }
            incoming = conn.accept_bi() => {
                let Ok((write, read)) = incoming else { break };
                let raw_id = u64::from(read.id());
                match FlowId::from_quic_stream_id(raw_id, QuicStreamInitiator::Server) {
                    Ok(flow_id) => {
                        spawn_quic_egress_flow(
                            &mut streams,
                            session,
                            gen_rx,
                            &conn_cancel,
                            flow_id,
                            write,
                            read,
                        );
                        if raw_id >= MAX_SERVER_BIDI_STREAM_ID {
                            exhausted = true;
                            break;
                        }
                    }
                    Err(QuicFrameError::FlowIdExhausted(_)) => {
                        exhausted = true;
                        break;
                    }
                    Err(_) => {
                        close_code = CLOSE_CODE_REJECTED;
                        break;
                    }
                }
            }
        }
    }

    if exhausted {
        let grace_deadline = Instant::now() + FLOW_EXHAUSTION_DRAIN_GRACE;
        while !streams.is_empty() {
            tokio::select! {
                biased;
                () = shutdown.cancelled() => break,
                () = session.lease().cancelled() => break,
                () = tokio::time::sleep_until(grace_deadline.into()) => break,
                _ = streams.join_next() => {}
            }
        }
    }

    conn_cancel.cancel();
    session.retire_now(close_code);
    while streams.join_next().await.is_some() {}
    exhausted
}

#[cfg(feature = "quic")]
fn spawn_quic_egress_flow(
    streams: &mut JoinSet<()>,
    session: &Arc<QuicSession>,
    gen_rx: &watch::Receiver<Arc<EgressGeneration>>,
    conn_cancel: &CancellationToken,
    #[cfg(feature = "udp-relay")] flow_id: FlowId,
    #[cfg(not(feature = "udp-relay"))] _flow_id: FlowId,
    write: quinn::SendStream,
    read: quinn::RecvStream,
) {
    // Reserve before spawning so even an unpolled stream prevents retirement.
    let Some((dispatch_ctx, lease)) = gen_rx.borrow().claim() else {
        return;
    };
    #[cfg(feature = "udp-relay")]
    let channel = session
        .routes()
        .map(|table| Channel::new(session.connection(), table, flow_id, &write));
    let cancel = conn_cancel.clone();
    let peer_addr = session.connection().remote_address();
    let local_ip = session
        .connection()
        .local_ip()
        .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));
    let local_addr = SocketAddr::new(local_ip, 0);

    streams.spawn(async move {
        let _lease = lease;
        let now = Instant::now();
        let Some(deadline) = now.checked_add(dispatch_ctx.services.establishment_timeout) else {
            return;
        };
        let endpoint = InboundEndpointContext::direct_udp_or_detour(local_addr, peer_addr);
        let registration = dispatch_ctx.services.registry.register();
        let flow = Flow {
            owner: FlowOwner::Egress(&dispatch_ctx),
            services: &dispatch_ctx.services,
            endpoint,
            streams: &dispatch_ctx.services.resource_budgets.streams,
            observer: &registration,
            cancel: &cancel,
            admitted_at: now,
            deadline,
        };
        let mut report = AsyncRawSocksSessionReport::new_report();
        if flow
            .run(
                read,
                write,
                None,
                None,
                #[cfg(feature = "udp-relay")]
                channel,
                &mut report,
            )
            .await
            .outcome
            .is_err()
        {
            // This reverse task holds its own lease and publishes no Portal receipt.
            // An individual failure does not stop other streams on the connection.
        }
    });
}
