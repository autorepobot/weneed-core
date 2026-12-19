// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Pooled Nowhere (`NW3`) Vector QUIC v1 session selection, atomic
//! `maxOpenStreams` concurrent slot pre-reservation, stream opening,
//! and 30-bit `FlowId` exhaustion bounded drain.

use std::io;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use weneed_config_adapter::{NativeNowhereOutboundPlan, NowhereCarrier, OutboundHandlerPlan};
use weneed_nowhere_wire::auth::{AuthKeys, AuthRole};
use weneed_nowhere_wire::morph::MorphKeys;
use weneed_nowhere_wire::quic_frames::{FlowId, QuicStreamInitiator};
use weneed_quic_transport::runtime::{
    SessionOwners, SessionPool, StreamLease, Tasks as SessionTasks,
};
use weneed_reality_server_flight::CancellationToken;
use weneed_tls_certs::raw_tls_config::ClientTlsSessionGuard;

use super::super::address::{encode_tcp_request, expect_setup_ready};
use super::super::stream;
use super::super::vector::{Attempt, AttemptKind, Open};
#[cfg(feature = "udp-relay")]
use super::{datagram, routes::Table};
use super::establish::{Peer, PeerRoleParams, cancelled_failure, platform_failure};
use super::transport;
use crate::vless_raw_native::{
    RawEndpointPrepareContext, VlessRawPrepareError as PrepareError,
};
use crate::vless_raw_state::{
    VlessRawFailure as Failure, VlessRawFailureKind as Kind, VlessRawPhase as Phase,
};
use crate::{PathLease, PlatformNetworkError, ResolverScope};

const FLOW_EXHAUSTION_DRAIN_GRACE: Duration = Duration::from_secs(5);

pub(in crate::nowhere) struct Client {
    pool: Arc<SessionPool<Session>>,
    peer: Arc<Peer>,
}

pub(in crate::nowhere) struct QuicEgressClient {
    pool: Arc<SessionPool<Session>>,
    peer: Arc<Peer>,
}

pub(in crate::nowhere) struct Session {
    conn: quinn::Connection,
    lease: PathLease,
    scope: Option<ResolverScope>,
    tls: ClientTlsSessionGuard,
    active_flows: AtomicU32,
    retired: AtomicBool,
    release: CancellationToken,
    #[cfg(feature = "udp-relay")]
    routes: Option<Arc<Table>>,
    tasks: Arc<SessionTasks>,
}

impl Session {
    pub(super) fn new(
        conn: quinn::Connection,
        lease: PathLease,
        scope: Option<ResolverScope>,
        tls: ClientTlsSessionGuard,
        release: CancellationToken,
        #[cfg(feature = "udp-relay")] routes: Option<Arc<Table>>,
        tasks: Arc<SessionTasks>,
    ) -> Arc<Self> {
        Arc::new(Self {
            conn,
            lease,
            scope,
            tls,
            active_flows: AtomicU32::new(0),
            retired: AtomicBool::new(false),
            release,
            #[cfg(feature = "udp-relay")]
            routes,
            tasks,
        })
    }

    #[must_use]
    pub(in crate::nowhere) const fn connection(&self) -> &quinn::Connection {
        &self.conn
    }

    #[must_use]
    pub(in crate::nowhere) const fn lease(&self) -> &PathLease {
        &self.lease
    }

    #[cfg(feature = "udp-relay")]
    #[must_use]
    pub(in crate::nowhere) const fn routes(&self) -> Option<&Arc<Table>> {
        self.routes.as_ref()
    }

    pub(in crate::nowhere) fn retire_now(&self, close_code: u32) {
        self.retired.store(true, Ordering::Release);
        #[cfg(feature = "udp-relay")]
        if let Some(ref table) = self.routes {
            table.close();
        }
        self.conn.close(close_code.into(), b"");
        self.release.cancel();
    }

    fn available(&self) -> bool {
        !self.retired.load(Ordering::Acquire)
            && !self.lease.is_cancelled()
            && self.conn.close_reason().is_none()
            && !self.tls.is_stale()
    }

    fn try_reserve_flow(self: &Arc<Self>, max_open: u32) -> Option<FlowSlotGuard> {
        loop {
            let cur = self.active_flows.load(Ordering::Acquire);
            if (max_open > 0 && cur >= max_open) || cur == u32::MAX {
                return None;
            }
            if self
                .active_flows
                .compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                return Some(FlowSlotGuard {
                    session: Arc::clone(self),
                });
            }
        }
    }

    fn exhaust(&self, tasks: &Arc<SessionTasks>) {
        if !self.retired.swap(true, Ordering::AcqRel) {
            let release = self.release.clone();
            tasks.spawn(async move {
                tokio::time::sleep(FLOW_EXHAUSTION_DRAIN_GRACE).await;
                release.cancel();
            });
        }
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        self.release.cancel();
    }
}

struct FlowSlotGuard {
    session: Arc<Session>,
}

impl FlowSlotGuard {
    fn new_for_fresh_session(session: Arc<Session>) -> Self {
        session.active_flows.fetch_add(1, Ordering::AcqRel);
        Self { session }
    }
}

impl Drop for FlowSlotGuard {
    fn drop(&mut self) {
        self.session.active_flows.fetch_sub(1, Ordering::AcqRel);
    }
}

pub(super) struct ActiveFlowGuard {
    _slot: FlowSlotGuard,
    _lease: StreamLease<Session>,
}

impl ActiveFlowGuard {
    fn new(slot: FlowSlotGuard, lease: StreamLease<Session>) -> Arc<Self> {
        Arc::new(Self {
            _slot: slot,
            _lease: lease,
        })
    }
}

impl QuicEgressClient {
    pub(in crate::nowhere) fn prepare(
        outbound: &OutboundHandlerPlan,
        plan: &NativeNowhereOutboundPlan,
        ctx: &RawEndpointPrepareContext<'_>,
        auth_keys: AuthKeys,
        morph_keys: MorphKeys,
        global_max_streams_per_conn: u32,
    ) -> Result<Arc<Self>, PrepareError> {
        let pool = SessionPool::new();
        let node_max = plan
            .quic()
            .map_or(256, |cfg| if cfg.max_open_streams == 0 { 256 } else { cfg.max_open_streams });
        let max_incoming_bidi_streams =
            transport::effective_stream_limit(node_max, global_max_streams_per_conn);
        let peer = Peer::prepare_with_role(
            outbound,
            plan,
            ctx,
            auth_keys,
            morph_keys,
            PeerRoleParams {
                role: AuthRole::Egress,
                max_incoming_bidi_streams,
                stop: pool.stop_signal().clone(),
            },
        )?;
        Ok(Arc::new(Self { pool, peer }))
    }

    #[must_use]
    pub(in crate::nowhere) fn handshake_timeout(&self) -> Duration {
        self.peer.handshake_timeout()
    }

    pub(in crate::nowhere) async fn connect_fresh(
        &self,
        deadline: Instant,
        cancel: &CancellationToken,
    ) -> Result<Arc<Session>, Failure> {
        let cancel_c = cancel.clone();
        let peer = Arc::clone(&self.peer);
        self.pool
            .acquire(
                deadline,
                cancel,
                |sessions| {
                    sessions.retain(|s| s.available());
                    None
                },
                move |drivers, resources| async move {
                    peer.establish(deadline, &cancel_c, None, drivers, resources)
                        .await
                },
            )
            .await
    }

    pub(in crate::nowhere) fn request_stop(&self, deadline: Instant) {
        self.pool.request_stop(deadline);
    }

    pub(in crate::nowhere) async fn shutdown(&self, deadline: Instant) {
        self.pool.shutdown(deadline).await;
    }
}

impl Client {
    pub(in crate::nowhere) fn prepare(
        outbound: &OutboundHandlerPlan,
        plan: &NativeNowhereOutboundPlan,
        ctx: &RawEndpointPrepareContext<'_>,
        auth_keys: AuthKeys,
        morph_keys: MorphKeys,
    ) -> Result<Arc<Self>, PrepareError> {
        let pool = SessionPool::new();
        let peer = Peer::prepare_with_role(
            outbound,
            plan,
            ctx,
            auth_keys,
            morph_keys,
            PeerRoleParams {
                role: AuthRole::Vector,
                max_incoming_bidi_streams: 0,
                stop: pool.stop_signal().clone(),
            },
        )?;
        Ok(Arc::new(Self { pool, peer }))
    }

    pub(in crate::nowhere) fn register(&self, owners: &mut SessionOwners) -> Result<(), PrepareError> {
        owners
            .register(&self.pool)
            .map_err(|_| PrepareError::Configuration("Nowhere QUIC pool already registered"))
    }

    async fn acquire_session(
        &self,
        attempt: &Attempt<'_>,
    ) -> Result<(Arc<Session>, Arc<ActiveFlowGuard>), Failure> {
        let deadline = attempt.deadline;
        let scope = attempt.scope;
        let cancel = attempt.cancel.clone();
        let peer = Arc::clone(&self.peer);
        let max_open = self.peer.max_open_streams();

        // Pre-reserve the per-connection `maxOpenStreams` slot atomically while holding
        // the pool lock (for reused sessions) or before publishing a newly established
        // session, so concurrent pending requests cannot over-subscribe a connection.
        // If `pool.acquire` fails or is cancelled mid-flight, dropping `reservation_slot`
        // automatically refunds `active_flows`.
        let reservation_slot: Arc<Mutex<Option<FlowSlotGuard>>> = Arc::new(Mutex::new(None));
        let slot_for_select = Arc::clone(&reservation_slot);
        let slot_for_connect = Arc::clone(&reservation_slot);

        let session = self
            .pool
            .acquire(
                deadline,
                attempt.cancel,
                |sessions| {
                    sessions.retain(|s| {
                        s.available()
                            && s.scope == scope
                            && self
                                .peer
                                .platform()
                                .network_authority()
                                .admit_follow_default(&s.lease)
                                .is_ok()
                    });
                    let mut candidates: Vec<Arc<Session>> = sessions
                        .iter()
                        .filter(|s| {
                            max_open == 0 || s.active_flows.load(Ordering::Acquire) < max_open
                        })
                        .cloned()
                        .collect();
                    candidates.sort_by_key(|s| s.active_flows.load(Ordering::Acquire));
                    for candidate in candidates {
                        if let Some(guard) = candidate.try_reserve_flow(max_open) {
                            *slot_for_select
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(guard);
                            return Some(candidate);
                        }
                    }
                    None
                },
                move |drivers, resources| async move {
                    let (session, io) = peer
                        .establish(deadline, &cancel, scope, drivers, resources)
                        .await?;
                    let guard = FlowSlotGuard::new_for_fresh_session(Arc::clone(&session));
                    *slot_for_connect
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(guard);
                    Ok::<_, Failure>((session, io))
                },
            )
            .await?;

        let slot_guard = reservation_slot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
            .ok_or_else(|| Failure::new(Phase::Connect, Kind::Internal))?;
        let flow_guard =
            ActiveFlowGuard::new(slot_guard, self.pool.retain_stream(Arc::clone(&session)));
        Ok((session, flow_guard))
    }

    pub(in crate::nowhere) async fn open(&self, attempt: &Attempt<'_>) -> Result<Open, Failure> {
        let request_bytes = match attempt.kind {
            AttemptKind::Tcp(target) => {
                encode_tcp_request(target).map_err(|e| Failure::io(Phase::RequestHeader, &e))?
            }
            #[cfg(feature = "udp-relay")]
            AttemptKind::Udp => super::super::address::encode_udp_request(),
        };

        for retry in 0..2u8 {
            let (session, flow_guard) = self.acquire_session(attempt).await?;
            let flow_fut = self.open_on_session(&session, flow_guard, attempt, &request_bytes);
            let outcome = tokio::select! {
                biased;
                () = self.pool.stop_signal().cancelled() => Err(cancelled_failure()),
                () = session.lease.cancelled() => Err(cancelled_failure()),
                res = flow_fut => res,
            };
            match outcome {
                Err(err) if retry == 0 && err.kind == Kind::ProtocolVersion => {}
                other => return other,
            }
        }
        Err(Failure::new(Phase::Connect, Kind::ProtocolVersion))
    }

    async fn open_on_session(
        &self,
        session: &Arc<Session>,
        flow_guard: Arc<ActiveFlowGuard>,
        attempt: &Attempt<'_>,
        request_bytes: &[u8],
    ) -> Result<Open, Failure> {
        let (mut writer, mut reader) = session
            .conn
            .open_bi()
            .await
            .map_err(|e| Failure::io(Phase::Connect, &e.into()))?;
        let raw_flow_id =
            FlowId::from_quic_stream_id(u64::from(writer.id()), QuicStreamInitiator::Client);
        #[cfg(not(feature = "udp-relay"))]
        if raw_flow_id.is_err() {
            session.exhaust(&session.tasks);
            return Err(Failure::new(Phase::Connect, Kind::ProtocolVersion));
        }
        #[cfg(feature = "udp-relay")]
        let Ok(flow_id) = raw_flow_id else {
            session.exhaust(&session.tasks);
            return Err(Failure::new(Phase::Connect, Kind::ProtocolVersion));
        };

        #[cfg(feature = "udp-relay")]
        let udp_route = if matches!(attempt.kind, AttemptKind::Udp) {
            if session.conn.max_datagram_size().is_none() {
                return Err(Failure::new(Phase::RequestHeader, Kind::RelayDisabled));
            }
            let table = session
                .routes
                .as_ref()
                .ok_or_else(|| Failure::new(Phase::RequestHeader, Kind::RelayDisabled))?;
            Some(
                table
                    .reserve(flow_id)
                    .ok_or_else(|| Failure::new(Phase::RequestHeader, Kind::Internal))?,
            )
        } else {
            None
        };

        writer
            .write_all(request_bytes)
            .await
            .map_err(|e| Failure::io(Phase::RequestHeader, &io::Error::from(e)))?;
        expect_setup_ready(&mut reader)
            .await
            .map_err(|e| Failure::io(Phase::ResponseHeader, &e))?;
        self.peer
            .platform()
            .network_authority()
            .with_establishment_admission(Some(&session.lease), attempt.scope, || ())
            .map_err(|e| platform_failure(PlatformNetworkError::NetworkAdmission(e)))?;

        #[cfg(feature = "udp-relay")]
        if let Some(route) = udp_route {
            let pair = datagram::client_pair(
                route,
                &session.conn,
                reader,
                writer,
                &session.tasks,
                flow_guard,
            )
            .map_err(|e| Failure::io(Phase::ResponseHeader, &e))?;
            return Ok(Open::Udp(pair, session.lease.clone()));
        }

        Ok(Open::Tcp(Box::new(stream::ready(
            reader,
            writer,
            Some(session.lease.id()),
            NowhereCarrier::Quic,
            flow_guard,
        ))))
    }

    #[cfg(all(test, feature = "udp-relay"))]
    pub(in crate::nowhere) async fn active_connection_stats(&self) -> Option<quinn::ConnectionStats> {
        let cancel = CancellationToken::new();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(1);
        self.pool
            .acquire(
                deadline,
                &cancel,
                |sessions| sessions.iter().find(|s| s.available()).cloned(),
                |_drivers, _resources| async {
                    Err::<(Arc<Session>, _), Failure>(cancelled_failure())
                },
            )
            .await
            .ok()
            .map(|session| session.conn.stats())
    }
}
