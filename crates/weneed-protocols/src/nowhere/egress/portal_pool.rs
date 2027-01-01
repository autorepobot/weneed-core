// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Portal-side indexed unified FIFO Egress registration pool across TLS 1.3 standbys and
//! QUIC v1 persistent sessions, `maxPendingTls` (`BUSY` / `ACCEPTED`) admission,
//! prompt RAII removal on standby/session termination, active post-claim mTLS & policy
//! revocation, and server-initiated QUIC streams (`1, 5, 9, ... <= 4_294_967_289`).

use std::any::Any;
use std::collections::{HashMap, VecDeque};
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{Notify, oneshot};
use weneed_config_adapter::{NativeNowhereEgressOutboundPlan, NowhereCarrier};
#[cfg(feature = "quic")]
use weneed_nowhere_wire::quic_frames::{
    FlowId, MAX_SERVER_BIDI_STREAM_ID, QuicFrameError, QuicStreamInitiator,
};
use weneed_nowhere_wire::wire::RegistrationResult;
use weneed_platform_net::connection_budget::InboundSessionPermit;
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::Destination;
use weneed_tls_certs::tls_client_auth::{
    ClientCertificateAdmission, MtlsMonitorGuard, bind_mtls_cancellation,
};

use super::super::address::{encode_tcp_request, expect_setup_ready};
use super::super::stream;
use crate::connection_policy::AdmittedPolicySession;
use crate::raw_server_async_session::select_establishment;
use crate::reverse::{
    CloseBudget, PoolActivity, PoolLease, ReverseIoRuntime, ReversePoolDigest, ReversePoolHandle,
    ReverseShutdown,
};
use crate::socks_raw_async_session::RawUploadReady;
#[cfg(feature = "udp-relay")]
use crate::udp_hooks::MultiTargetUdpPair;
use crate::vless_raw_state::{
    LiveGuard, RawCounters, RawSessionFacts, StandbyIo, VlessRawFailure as Failure,
    VlessRawFailureKind as Kind, VlessRawPhase as Phase, VlessRawSecurity,
};

#[cfg(feature = "quic")]
const CLOSE_CODE_OK: u32 = 0;
#[cfg(feature = "quic")]
const CLOSE_CODE_REJECTED: u32 = 1;
#[cfg(feature = "quic")]
const FLOW_EXHAUSTION_DRAIN_GRACE: Duration = Duration::from_secs(5);

type BoxedAsyncRead = Pin<Box<dyn AsyncRead + Unpin + Send>>;
type BoxedAsyncWrite = Pin<Box<dyn AsyncWrite + Unpin + Send>>;

#[derive(Clone, Copy)]
pub(super) struct PortalPoolConfig {
    pub max_pending_tls: usize,
    pub tls_standby_ttl: Duration,
}

impl PortalPoolConfig {
    pub(super) fn from_plan(plan: &NativeNowhereEgressOutboundPlan) -> Self {
        Self {
            max_pending_tls: usize::try_from(plan.max_pending_tls()).unwrap_or(128),
            tls_standby_ttl: Duration::from_secs(plan.tls_standby_ttl_secs()),
        }
    }
}

const STANDBY_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(2);

struct TlsCarrierLifetime {
    _outer_permit: Option<InboundSessionPermit>,
    _admitted_policy: Option<AdmittedPolicySession>,
    _mtls_guard: MtlsMonitorGuard,
    _io_guard: LiveGuard,
    _lease: PoolLease,
    done: CancellationToken,
}

impl Drop for TlsCarrierLifetime {
    fn drop(&mut self) {
        self.done.cancel();
    }
}

struct ClaimedTlsCarrier {
    read: BoxedAsyncRead,
    write: BoxedAsyncWrite,
    abort: CancellationToken,
    mtls_cancel: CancellationToken,
    policy_watch: Option<crate::connection_policy::AdmittedPolicyWatch>,
    outer_permit: Option<InboundSessionPermit>,
    admitted_policy: Option<AdmittedPolicySession>,
    mtls_guard: MtlsMonitorGuard,
}

impl ClaimedTlsCarrier {
    fn into_parts(
        self,
        pool: &PortalEgressPool,
        io_guard: LiveGuard,
        lease: PoolLease,
    ) -> (
        BoxedAsyncRead,
        BoxedAsyncWrite,
        CancellationToken,
        Arc<TlsCarrierLifetime>,
    ) {
        let lifetime_done = CancellationToken::new();
        pool.spawn_claimed_revocation_watcher(
            self.mtls_cancel,
            self.policy_watch,
            self.abort.clone(),
            lifetime_done.clone(),
        );
        let lifetime = Arc::new(TlsCarrierLifetime {
            _outer_permit: self.outer_permit,
            _admitted_policy: self.admitted_policy,
            _mtls_guard: self.mtls_guard,
            _io_guard: io_guard,
            _lease: lease,
            done: lifetime_done,
        });
        (self.read, self.write, self.abort, lifetime)
    }
}

type TlsIoReservation = Arc<Mutex<StandbyIo>>;

struct TlsStandbyHandle {
    expires_at: Instant,
    alive: Arc<AtomicBool>,
    io_guard: TlsIoReservation,
    claim_tx: oneshot::Sender<oneshot::Sender<ClaimedTlsCarrier>>,
}

struct PendingTlsSlotGuard {
    counter: Arc<AtomicUsize>,
}

impl Drop for PendingTlsSlotGuard {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::AcqRel);
    }
}

#[cfg(feature = "quic")]
pub(in crate::nowhere) struct QuicEgressCarrier {
    conn: quinn::Connection,
    alive: AtomicBool,
    active_flows: AtomicUsize,
    flow_done_notify: Notify,
    exhausted_notify: Notify,
    cancel: CancellationToken,
    #[cfg(feature = "udp-relay")]
    routes: Option<Arc<super::super::quic::routes::Table>>,
    #[cfg(feature = "udp-relay")]
    io_runtime: Arc<ReverseIoRuntime>,
}

#[cfg(feature = "quic")]
impl QuicEgressCarrier {
    fn is_available(&self) -> bool {
        self.alive.load(Ordering::Acquire)
            && !self.cancel.is_cancelled()
            && self.conn.close_reason().is_none()
    }

    fn mark_exhausted(&self) {
        if self.alive.swap(false, Ordering::AcqRel) {
            self.exhausted_notify.notify_waiters();
        }
    }
}

#[cfg(feature = "quic")]
struct QuicFlowGuard {
    carrier: Arc<QuicEgressCarrier>,
    _io_guard: LiveGuard,
    _lease: PoolLease,
}

#[cfg(feature = "quic")]
impl QuicFlowGuard {
    fn acquire(carrier: Arc<QuicEgressCarrier>, io_guard: LiveGuard, lease: PoolLease) -> Arc<Self> {
        carrier.active_flows.fetch_add(1, Ordering::AcqRel);
        Arc::new(Self {
            carrier,
            _io_guard: io_guard,
            _lease: lease,
        })
    }
}

#[cfg(feature = "quic")]
impl Drop for QuicFlowGuard {
    fn drop(&mut self) {
        if self.carrier.active_flows.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.carrier.flow_done_notify.notify_waiters();
        }
    }
}

enum FifoEntry {
    Tls(TlsStandbyHandle),
    #[cfg(feature = "quic")]
    Quic(Arc<QuicEgressCarrier>),
}

enum FifoCandidate {
    Tls(TlsStandbyHandle),
    #[cfg(feature = "quic")]
    Quic(Arc<QuicEgressCarrier>),
}

enum SelectedCarrier {
    Tls(Box<ClaimedTlsCarrier>, PoolLease),
    #[cfg(feature = "quic")]
    Quic(Arc<QuicEgressCarrier>, PoolLease),
}

#[derive(Default)]
struct IndexedFifo {
    next_id: u64,
    order: VecDeque<u64>,
    entries: HashMap<u64, FifoEntry>,
    active_io_counters: Option<Arc<RawCounters>>,
    in_flight_tls_guards: HashMap<u64, TlsIoReservation>,
}

impl IndexedFifo {
    fn allocate_in_flight_tls_guard(
        &mut self,
        fallback_counters: &Arc<RawCounters>,
    ) -> (u64, TlsIoReservation) {
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1);
        let target = self
            .active_io_counters
            .as_ref()
            .unwrap_or(fallback_counters);
        let guard = Arc::new(Mutex::new(StandbyIo::registering(target)));
        self.in_flight_tls_guards.insert(id, Arc::clone(&guard));
        (id, guard)
    }

    fn take_in_flight_tls_guard(&mut self, id: u64) {
        self.in_flight_tls_guards.remove(&id);
    }

    fn insert(&mut self, entry: FifoEntry) -> u64 {
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1);
        self.entries.insert(id, entry);
        self.order.push_back(id);
        id
    }

    fn remove(&mut self, id: u64) -> Option<FifoEntry> {
        let removed = self.entries.remove(&id);
        if removed.is_some() {
            self.order.retain(|&candidate| candidate != id);
        }
        removed
    }

    fn pop_next_selectable(&mut self, now: Instant) -> Option<FifoCandidate> {
        while let Some(id) = self.order.pop_front() {
            let Some(entry) = self.entries.remove(&id) else {
                continue;
            };
            match entry {
                FifoEntry::Tls(tls) => {
                    if tls.alive.load(Ordering::Acquire) && now < tls.expires_at {
                        // A claim represents real work before the waiter is notified.
                        tls.io_guard
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .claim();
                        return Some(FifoCandidate::Tls(tls));
                    }
                }
                #[cfg(feature = "quic")]
                FifoEntry::Quic(quic) => {
                    if quic.is_available() {
                        self.entries.insert(id, FifoEntry::Quic(Arc::clone(&quic)));
                        self.order.push_back(id);
                        return Some(FifoCandidate::Quic(quic));
                    }
                }
            }
        }
        None
    }

    fn rehome_tls_io_guards(&mut self, counters: &Arc<RawCounters>) {
        self.active_io_counters = Some(Arc::clone(counters));
        for entry in self.entries.values() {
            match entry {
                FifoEntry::Tls(tls) => {
                    tls.io_guard
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .transfer(counters);
                }
                #[cfg(feature = "quic")]
                FifoEntry::Quic(_) => {}
            }
        }
        for guard in self.in_flight_tls_guards.values() {
            guard.lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .transfer(counters);
        }
    }

    fn clear(&mut self) -> HashMap<u64, FifoEntry> {
        self.order.clear();
        std::mem::take(&mut self.entries)
    }
}

struct InFlightTlsIoGuard {
    pool: PortalEgressPool,
    id: Option<u64>,
}

impl InFlightTlsIoGuard {
    fn new(pool: PortalEgressPool, id: u64) -> Self {
        Self { pool, id: Some(id) }
    }

    fn disarm(&mut self) {
        self.id = None;
    }
}

impl Drop for InFlightTlsIoGuard {
    fn drop(&mut self) {
        if let Some(id) = self.id.take() {
            self.pool.lock_fifo().take_in_flight_tls_guard(id);
        }
    }
}

struct FifoEntryGuard {
    pool: PortalEgressPool,
    id: Option<u64>,
}

impl FifoEntryGuard {
    fn new(pool: PortalEgressPool, id: u64) -> Self {
        Self {
            pool,
            id: Some(id),
        }
    }

    fn disarm(&mut self) {
        self.id = None;
    }
}

impl Drop for FifoEntryGuard {
    fn drop(&mut self) {
        if let Some(id) = self.id.take() {
            let removed = self.pool.lock_fifo().remove(id);
            drop(removed);
        }
    }
}

struct PoolInner {
    digest: ReversePoolDigest,
    config: Mutex<PortalPoolConfig>,
    pending_tls: Arc<AtomicUsize>,
    fifo: Mutex<IndexedFifo>,
    available_notify: Notify,
    io_runtime: Arc<ReverseIoRuntime>,
    shutdown: CancellationToken,
}

/// Shared unified FIFO pool backing a `nowhereEgress` Portal outbound across hot-reloads.
#[derive(Clone)]
pub struct PortalEgressPool(Arc<PoolInner>, PoolActivity);

impl PortalEgressPool {
    pub(super) fn new(
        digest: ReversePoolDigest,
        config: PortalPoolConfig,
        io_runtime: Arc<ReverseIoRuntime>,
    ) -> Self {
        Self(Arc::new(PoolInner {
            digest,
            config: Mutex::new(config),
            pending_tls: Arc::new(AtomicUsize::new(0)),
            fifo: Mutex::new(IndexedFifo::default()),
            available_notify: Notify::new(),
            io_runtime,
            shutdown: CancellationToken::new(),
        }), PoolActivity::default())
    }

    pub(super) fn successor(&self) -> Self {
        Self(Arc::clone(&self.0), self.1.successor())
    }

    #[must_use]
    pub fn digest(&self) -> &ReversePoolDigest {
        &self.0.digest
    }

    pub(in crate::nowhere) fn io_runtime(&self) -> &Arc<ReverseIoRuntime> {
        &self.0.io_runtime
    }

    fn lock_fifo(&self) -> std::sync::MutexGuard<'_, IndexedFifo> {
        self.0
            .fifo
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn snapshot_config(&self) -> PortalPoolConfig {
        *self
            .0
            .config
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Commits updated generation metadata and re-homes idle standby I/O counters strictly
    /// during [`crate::reverse::ReverseCommitAction::commit`] (`mark_adopted`).
    pub(super) fn commit_generation_metadata(
        &self,
        next_config: PortalPoolConfig,
        next_io_counters: &Arc<RawCounters>,
    ) {
        *self
            .0
            .config
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = next_config;
        self.lock_fifo().rehome_tls_io_guards(next_io_counters);
    }

    #[cfg(test)]
    #[must_use]
    pub(in crate::nowhere) fn fifo_len(&self) -> usize {
        let fifo = self.lock_fifo();
        fifo.entries.len().max(fifo.order.len())
    }

    #[cfg(test)]
    #[must_use]
    pub(in crate::nowhere) fn pending_tls_count(&self) -> usize {
        self.0.pending_tls.load(Ordering::Acquire)
    }

    #[cfg(test)]
    pub(in crate::nowhere) fn set_test_standby_ttl(&self, ttl: Duration) {
        self.0
            .config
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .tls_standby_ttl = ttl;
    }

    fn try_acquire_pending_tls(&self, limit: usize) -> Option<PendingTlsSlotGuard> {
        if self.0.shutdown.is_cancelled() {
            return None;
        }
        loop {
            let cur = self.0.pending_tls.load(Ordering::Acquire);
            if cur >= limit {
                return None;
            }
            if self
                .0
                .pending_tls
                .compare_exchange(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                return Some(PendingTlsSlotGuard {
                    counter: Arc::clone(&self.0.pending_tls),
                });
            }
        }
    }

    fn spawn_claimed_revocation_watcher(
        &self,
        mtls_cancel: CancellationToken,
        policy_watch: Option<crate::connection_policy::AdmittedPolicyWatch>,
        carrier_abort: CancellationToken,
        lifetime_done: CancellationToken,
    ) {
        self.0.io_runtime.spawn_tracked(async move {
            tokio::select! {
                biased;
                () = lifetime_done.cancelled() => {}
                () = mtls_cancel.cancelled() => {
                    carrier_abort.cancel();
                }
                () = async {
                    match &policy_watch {
                        Some(w) => w.wait_cancelled_or_expired().await,
                        None => std::future::pending::<()>().await,
                    }
                } => {
                    carrier_abort.cancel();
                }
            }
        });
    }

    /// Registers an authenticated TLS 1.3 Egress connection into the indexed FIFO standby pool,
    /// enforcing `maxPendingTls` (`BUSY` when full), retaining `outer_permit` for the socket's
    /// physical lifetime, and removing the FIFO entry promptly on claim, expiry, or disconnect.
    #[allow(
        clippy::too_many_arguments,
        reason = "Captures authenticated TLS stream, mTLS admission, policy session, physical outer permit, and deadline"
    )]
    pub(in crate::nowhere) async fn register_tls_standby<IO>(
        &self,
        mut stream: IO,
        admission: ClientCertificateAdmission,
        admitted_policy: Option<AdmittedPolicySession>,
        outer_permit: Option<InboundSessionPermit>,
        io_counters: &Arc<RawCounters>,
        handshake_deadline: Instant,
        listener_cancel: &CancellationToken,
    ) -> io::Result<bool>
    where
        IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let cfg = self.snapshot_config();
        let Some(pending_slot) = self.try_acquire_pending_tls(cfg.max_pending_tls) else {
            select_establishment(
                async {
                    stream.write_u8(RegistrationResult::Busy.encode()).await?;
                    stream.flush().await?;
                    stream.shutdown().await
                },
                Some(handshake_deadline),
                listener_cancel,
            )
            .await?;
            return Ok(false);
        };

        let pool = self.clone();
        let standby_ttl = cfg.tls_standby_ttl;
        let (in_flight_id, io_guard_slot) = self
            .lock_fifo()
            .allocate_in_flight_tls_guard(io_counters);
        let mut in_flight_guard = InFlightTlsIoGuard::new(pool.clone(), in_flight_id);
        self.0.io_runtime.spawn_tracked(async move {
            let (mtls_cancel, mtls_guard) = bind_mtls_cancellation(&pool.0.shutdown, &admission);
            let accepted_res = select_establishment(
                async {
                    stream
                        .write_u8(RegistrationResult::Accepted.encode())
                        .await?;
                    stream.flush().await
                },
                Some(handshake_deadline),
                &mtls_cancel,
            )
            .await;
            if accepted_res.is_err() {
                return;
            }

            let expires_at = Instant::now() + standby_ttl;
            let alive = Arc::new(AtomicBool::new(true));
            let (claim_tx, mut claim_rx) =
                oneshot::channel::<oneshot::Sender<ClaimedTlsCarrier>>();
            let entry_id = {
                let mut fifo = pool.lock_fifo();
                fifo.take_in_flight_tls_guard(in_flight_id);
                in_flight_guard.disarm();
                if pool.0.shutdown.is_cancelled() {
                    return;
                }
                // The registration flush has completed. The FIFO lock also
                // serializes claims and generation ownership transfers.
                io_guard_slot
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .park();
                fifo.insert(FifoEntry::Tls(TlsStandbyHandle {
                    expires_at,
                    alive: Arc::clone(&alive),
                    io_guard: io_guard_slot,
                    claim_tx,
                }))
            };
            let mut fifo_guard = FifoEntryGuard::new(pool.clone(), entry_id);
            pool.0.available_notify.notify_one();

            let policy_watch = admitted_policy
                .as_ref()
                .map(AdmittedPolicySession::watch);
            let mut probe = [0u8; 1];
            tokio::select! {
                biased;
                claimed = &mut claim_rx => {
                    fifo_guard.disarm();
                    if let Ok(reply_tx) = claimed {
                        drop(pending_slot);
                        let carrier_abort = CancellationToken::new();
                        let (read, write) = tokio::io::split(stream);
                        let carrier = ClaimedTlsCarrier {
                            read: Box::pin(read),
                            write: Box::pin(write),
                            abort: carrier_abort,
                            mtls_cancel,
                            policy_watch,
                            outer_permit,
                            admitted_policy,
                            mtls_guard,
                        };
                        if reply_tx.send(carrier).is_err() {
                            // Claiming task cancelled before receiving carrier.
                        }
                    } else {
                        alive.store(false, Ordering::Release);
                    }
                }
                () = mtls_cancel.cancelled() => {
                    alive.store(false, Ordering::Release);
                    drop(fifo_guard);
                    drop(claim_rx);
                    drop(pending_slot);
                    drop(tokio::time::timeout(STANDBY_SHUTDOWN_TIMEOUT, stream.shutdown()).await);
                }
                () = async {
                    match &policy_watch {
                        Some(w) => w.wait_cancelled_or_expired().await,
                        None => std::future::pending::<()>().await,
                    }
                } => {
                    alive.store(false, Ordering::Release);
                    drop(fifo_guard);
                    drop(claim_rx);
                    drop(pending_slot);
                    drop(tokio::time::timeout(STANDBY_SHUTDOWN_TIMEOUT, stream.shutdown()).await);
                }
                () = tokio::time::sleep_until(expires_at.into()) => {
                    alive.store(false, Ordering::Release);
                    drop(fifo_guard);
                    drop(claim_rx);
                    drop(pending_slot);
                    drop(tokio::time::timeout(STANDBY_SHUTDOWN_TIMEOUT, stream.shutdown()).await);
                }
                _ = stream.read(&mut probe) => {
                    alive.store(false, Ordering::Release);
                }
            }
        });
        Ok(true)
    }

    /// Completes QUIC Stream 0 Egress registration (`AuthFrame + FIN` -> `Accepted + FIN`),
    /// inserts the persistent QUIC carrier into the indexed FIFO with prompt RAII removal on
    /// exit, rejects any Egress-initiated business stream, and supervises `FlowId` exhaustion drain.
    #[cfg(feature = "quic")]
    #[allow(
        clippy::too_many_arguments,
        reason = "Captures authenticated QUIC Stream 0, connection, policy, and datagram pump from session launch"
    )]
    pub(in crate::nowhere) async fn serve_registered_quic_session<F>(
        &self,
        conn: quinn::Connection,
        (mut send0, mut recv0): (quinn::SendStream, quinn::RecvStream),
        admission: ClientCertificateAdmission,
        admitted_policy: Option<Arc<AdmittedPolicySession>>,
        #[cfg(feature = "udp-relay")] table: Option<Arc<super::super::quic::routes::Table>>,
        handshake_deadline: Instant,
        listener_stop: &CancellationToken,
        stats_kick: &CancellationToken,
        datagram_pump: F,
    ) where
        F: std::future::Future<Output = ()>,
    {
        let mut extra = [0u8; 1];
        let fin_check = tokio::select! {
            biased;
            () = listener_stop.cancelled() => return,
            () = self.0.shutdown.cancelled() => return,
            res = tokio::time::timeout_at(handshake_deadline.into(), recv0.read(&mut extra)) => res,
        };
        if !matches!(fin_check, Ok(Ok(None))) {
            conn.close(CLOSE_CODE_REJECTED.into(), b"");
            return;
        }

        let accept_sent = tokio::select! {
            biased;
            () = listener_stop.cancelled() => return,
            () = self.0.shutdown.cancelled() => return,
            res = tokio::time::timeout_at(handshake_deadline.into(), async {
                send0
                    .write_all(&[RegistrationResult::Accepted.encode()])
                    .await
                    .ok()?;
                send0.finish().ok()
            }) => res.ok().flatten(),
        };
        if accept_sent.is_none() {
            conn.close(CLOSE_CODE_REJECTED.into(), b"");
            return;
        }

        #[cfg(feature = "udp-relay")]
        if let Some(ref active_table) = table {
            active_table.mark_authenticated();
        }

        let carrier = Arc::new(QuicEgressCarrier {
            conn: conn.clone(),
            alive: AtomicBool::new(true),
            active_flows: AtomicUsize::new(0),
            flow_done_notify: Notify::new(),
            exhausted_notify: Notify::new(),
            cancel: CancellationToken::new(),
            #[cfg(feature = "udp-relay")]
            routes: table.clone(),
            #[cfg(feature = "udp-relay")]
            io_runtime: Arc::clone(&self.0.io_runtime),
        });

        let entry_id = {
            let mut fifo = self.lock_fifo();
            if self.0.shutdown.is_cancelled() {
                conn.close(CLOSE_CODE_OK.into(), b"");
                return;
            }
            fifo.insert(FifoEntry::Quic(Arc::clone(&carrier)))
        };
        let mut fifo_guard = FifoEntryGuard::new(self.clone(), entry_id);
        self.0.available_notify.notify_waiters();

        let (mtls_stop, _mtls_guard) = bind_mtls_cancellation(listener_stop, &admission);
        let policy_watch = admitted_policy.as_ref().map(|p| p.watch());
        tokio::pin!(datagram_pump);

        let mut close_code = CLOSE_CODE_OK;
        let mut drain_exhausted = false;

        tokio::select! {
            biased;
            () = self.0.shutdown.cancelled() => {}
            () = mtls_stop.cancelled() => {}
            () = stats_kick.cancelled() => {}
            () = async {
                match &policy_watch {
                    Some(w) => w.wait_cancelled_or_expired().await,
                    None => std::future::pending::<()>().await,
                }
            } => {}
            () = &mut datagram_pump => {}
            () = carrier.exhausted_notify.notified() => {
                drain_exhausted = true;
            }
            illegal_bi = conn.accept_bi() => {
                if illegal_bi.is_ok() {
                    close_code = CLOSE_CODE_REJECTED;
                }
            }
            illegal_uni = conn.accept_uni() => {
                if illegal_uni.is_ok() {
                    close_code = CLOSE_CODE_REJECTED;
                }
            }
        }

        carrier.alive.store(false, Ordering::Release);
        drop(fifo_guard.id.take().and_then(|id| self.lock_fifo().remove(id)));

        if drain_exhausted {
            let drain_deadline = Instant::now() + FLOW_EXHAUSTION_DRAIN_GRACE;
            while carrier.active_flows.load(Ordering::Acquire) > 0 {
                let notified = carrier.flow_done_notify.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                if carrier.active_flows.load(Ordering::Acquire) == 0 {
                    break;
                }
                tokio::select! {
                    biased;
                    () = self.0.shutdown.cancelled() => break,
                    () = mtls_stop.cancelled() => break,
                    () = &mut datagram_pump => break,
                    () = tokio::time::sleep_until(drain_deadline.into()) => break,
                    () = notified => {}
                }
            }
        }

        carrier.cancel.cancel();
        #[cfg(feature = "udp-relay")]
        if let Some(ref active_table) = table {
            active_table.close();
        }
        conn.close(close_code.into(), b"");
    }

    async fn select_carrier(
        &self,
        deadline: Instant,
        cancel: &CancellationToken,
    ) -> Result<SelectedCarrier, Failure> {
        if Instant::now() >= deadline {
            return Err(Failure::new(Phase::Connect, Kind::Deadline));
        }

        // Acquire before removing a FIFO entry. Cancellation or an unsuccessful
        // setup drops the same lease that protects both halves on success.
        let lease = self.1.claim().ok_or_else(|| Failure::new(Phase::Connect, Kind::Cancelled))?;
        loop {
            if cancel.is_cancelled() || self.0.shutdown.is_cancelled() {
                return Err(Failure::new(Phase::Connect, Kind::Cancelled));
            }
            let notified = self.0.available_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();

            let candidate = self.lock_fifo().pop_next_selectable(Instant::now());
            match candidate {
                Some(FifoCandidate::Tls(tls)) => {
                    let (reply_tx, reply_rx) = oneshot::channel();
                    if tls.claim_tx.send(reply_tx).is_err() {
                        continue;
                    }
                    let claimed = tokio::select! {
                        biased;
                        () = cancel.cancelled() => {
                            return Err(Failure::new(Phase::Connect, Kind::Cancelled));
                        }
                        () = self.0.shutdown.cancelled() => {
                            return Err(Failure::new(Phase::Connect, Kind::Cancelled));
                        }
                        () = tokio::time::sleep_until(deadline.into()) => {
                            return Err(Failure::new(Phase::Connect, Kind::Deadline));
                        }
                        res = reply_rx => match res {
                            Ok(carrier) => carrier,
                            Err(_) => continue,
                        },
                    };
                    return Ok(SelectedCarrier::Tls(Box::new(claimed), lease));
                }
                #[cfg(feature = "quic")]
                Some(FifoCandidate::Quic(quic)) => {
                    return Ok(SelectedCarrier::Quic(quic, lease));
                }
                None => {
                    tokio::select! {
                        biased;
                        () = cancel.cancelled() => {
                            return Err(Failure::new(Phase::Connect, Kind::Cancelled));
                        }
                        () = self.0.shutdown.cancelled() => {
                            return Err(Failure::new(Phase::Connect, Kind::Cancelled));
                        }
                        () = tokio::time::sleep_until(deadline.into()) => {
                            return Err(Failure::new(Phase::Connect, Kind::Deadline));
                        }
                        () = notified => {}
                    }
                }
            }
        }
    }

    pub(super) async fn open_tcp_flow(
        &self,
        target: &Destination,
        deadline: Instant,
        cancel: &CancellationToken,
        facts: &Arc<RawSessionFacts>,
        io_counters: &RawCounters,
    ) -> Result<RawUploadReady, Failure> {
        let _attempt_guard = LiveGuard::new(&io_counters.attempts);
        facts.update(|state| state.security = Some(VlessRawSecurity::Tls));
        let request_bytes =
            encode_tcp_request(target).map_err(|e| Failure::io(Phase::RequestHeader, &e))?;

        let open_fut = async {
            match self.select_carrier(deadline, cancel).await? {
                SelectedCarrier::Tls(claimed, lease) => {
                    let (mut read, mut write, abort, lifetime) =
                        claimed.into_parts(self, LiveGuard::new(&io_counters.io), lease);
                    write
                        .write_all(&request_bytes)
                        .await
                        .map_err(|e| Failure::io(Phase::RequestHeader, &e))?;
                    write
                        .flush()
                        .await
                        .map_err(|e| Failure::io(Phase::RequestHeader, &e))?;
                    expect_setup_ready(&mut read)
                        .await
                        .map_err(|e| Failure::io(Phase::ResponseHeader, &e))?;
                    Ok(stream::ready_with_abort(
                        read,
                        write,
                        None,
                        NowhereCarrier::Tls,
                        lifetime,
                        abort,
                    ))
                }
                #[cfg(feature = "quic")]
                SelectedCarrier::Quic(carrier, lease) => {
                    let flow_guard =
                        QuicFlowGuard::acquire(Arc::clone(&carrier), LiveGuard::new(&io_counters.io), lease);
                    let (mut writer, mut reader) = carrier
                        .conn
                        .open_bi()
                        .await
                        .map_err(|e| Failure::io(Phase::Connect, &e.into()))?;
                    let raw_id = u64::from(writer.id());
                    match FlowId::from_quic_stream_id(raw_id, QuicStreamInitiator::Server) {
                        Ok(_) => {
                            if raw_id >= MAX_SERVER_BIDI_STREAM_ID {
                                carrier.mark_exhausted();
                            }
                        }
                        Err(QuicFrameError::FlowIdExhausted(_)) => {
                            carrier.mark_exhausted();
                            return Err(Failure::new(Phase::Connect, Kind::ProtocolVersion));
                        }
                        Err(_) => {
                            return Err(Failure::new(Phase::Connect, Kind::ProtocolVersion));
                        }
                    }
                    writer
                        .write_all(&request_bytes)
                        .await
                        .map_err(|e| Failure::io(Phase::RequestHeader, &io::Error::from(e)))?;
                    expect_setup_ready(&mut reader)
                        .await
                        .map_err(|e| Failure::io(Phase::ResponseHeader, &e))?;
                    Ok(stream::ready(
                        reader,
                        writer,
                        None,
                        NowhereCarrier::Quic,
                        flow_guard,
                    ))
                }
            }
        };

        tokio::select! {
            biased;
            () = cancel.cancelled() => Err(Failure::new(Phase::Connect, Kind::Cancelled)),
            () = self.0.shutdown.cancelled() => Err(Failure::new(Phase::Connect, Kind::Cancelled)),
            () = tokio::time::sleep_until(deadline.into()) => {
                Err(Failure::new(Phase::Connect, Kind::Deadline))
            }
            res = open_fut => res,
        }
    }

    #[cfg(feature = "udp-relay")]
    pub(super) async fn open_udp_pair(
        &self,
        deadline: Instant,
        cancel: &CancellationToken,
        io_counters: &RawCounters,
    ) -> Result<MultiTargetUdpPair, Failure> {
        let _attempt_guard = LiveGuard::new(&io_counters.attempts);
        let request_bytes = super::super::address::encode_udp_request();

        let open_fut = async {
            match self.select_carrier(deadline, cancel).await? {
                SelectedCarrier::Tls(claimed, lease) => {
                    let (mut read, mut write, abort, lifetime) =
                        claimed.into_parts(self, LiveGuard::new(&io_counters.io), lease);
                    write
                        .write_all(&request_bytes)
                        .await
                        .map_err(|e| Failure::io(Phase::RequestHeader, &e))?;
                    write
                        .flush()
                        .await
                        .map_err(|e| Failure::io(Phase::RequestHeader, &e))?;
                    expect_setup_ready(&mut read)
                        .await
                        .map_err(|e| Failure::io(Phase::ResponseHeader, &e))?;
                    Ok((
                        Box::new(super::super::uot_io::ClientUotReader::with_abort(
                            read,
                            Arc::clone(&lifetime),
                            abort.clone(),
                        )) as Box<dyn crate::udp_hooks::ProtocolMultiTargetUdpReader>,
                        Box::new(super::super::uot_io::ClientUotWriter::with_abort(
                            write, lifetime, abort,
                        )) as Box<dyn crate::udp_hooks::ProtocolMultiTargetUdpWriter>,
                    ))
                }
                #[cfg(feature = "quic")]
                SelectedCarrier::Quic(carrier, lease) => {
                    if carrier.conn.max_datagram_size().is_none() {
                        return Err(Failure::new(Phase::RequestHeader, Kind::RelayDisabled));
                    }
                    let table = carrier
                        .routes
                        .as_ref()
                        .ok_or_else(|| Failure::new(Phase::RequestHeader, Kind::RelayDisabled))?;
                    let flow_guard =
                        QuicFlowGuard::acquire(Arc::clone(&carrier), LiveGuard::new(&io_counters.io), lease);
                    let (mut writer, mut reader) = carrier
                        .conn
                        .open_bi()
                        .await
                        .map_err(|e| Failure::io(Phase::Connect, &e.into()))?;
                    let raw_id = u64::from(writer.id());
                    let flow_id =
                        match FlowId::from_quic_stream_id(raw_id, QuicStreamInitiator::Server) {
                            Ok(fid) => {
                                if raw_id >= MAX_SERVER_BIDI_STREAM_ID {
                                    carrier.mark_exhausted();
                                }
                                fid
                            }
                            Err(QuicFrameError::FlowIdExhausted(_)) => {
                                carrier.mark_exhausted();
                                return Err(Failure::new(Phase::Connect, Kind::ProtocolVersion));
                            }
                            Err(_) => {
                                return Err(Failure::new(Phase::Connect, Kind::ProtocolVersion));
                            }
                        };
                    let route = table
                        .reserve(flow_id)
                        .ok_or_else(|| Failure::new(Phase::RequestHeader, Kind::Internal))?;
                    writer
                        .write_all(&request_bytes)
                        .await
                        .map_err(|e| Failure::io(Phase::RequestHeader, &io::Error::from(e)))?;
                    expect_setup_ready(&mut reader)
                        .await
                        .map_err(|e| Failure::io(Phase::ResponseHeader, &e))?;
                    let io_rt = Arc::clone(&carrier.io_runtime);
                    super::super::quic::datagram::pair_with_spawner(
                        route,
                        &carrier.conn,
                        reader,
                        writer,
                        &carrier.cancel,
                        move |fut| io_rt.spawn_tracked(fut),
                        flow_guard,
                    )
                    .map_err(|e| Failure::io(Phase::ResponseHeader, &e))
                }
            }
        };

        tokio::select! {
            biased;
            () = cancel.cancelled() => Err(Failure::new(Phase::Connect, Kind::Cancelled)),
            () = self.0.shutdown.cancelled() => Err(Failure::new(Phase::Connect, Kind::Cancelled)),
            () = tokio::time::sleep_until(deadline.into()) => {
                Err(Failure::new(Phase::Connect, Kind::Deadline))
            }
            res = open_fut => res,
        }
    }
}

impl ReversePoolHandle for PortalEgressPool {
    fn activity(&self) -> Option<&PoolActivity> {
        Some(&self.1)
    }

    fn kind_label(&self) -> &'static str {
        "nowhereEgress"
    }

    fn digest(&self) -> ReversePoolDigest {
        self.0.digest
    }

    fn portal_io_runtime(&self) -> Option<Arc<ReverseIoRuntime>> {
        Some(Arc::clone(&self.0.io_runtime))
    }

    fn begin_shutdown(&self) {
        self.0.shutdown.cancel();
        let drained = self.lock_fifo().clear();
        drop(drained);
        self.0.available_notify.notify_waiters();
    }

    fn finish_shutdown(&self, budget: CloseBudget) -> ReverseShutdown {
        self.begin_shutdown();
        self.0.io_runtime.shutdown(budget)
    }

    fn as_any(&self) -> &(dyn Any + Send + Sync) {
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicU64;

    #[tokio::test]
    async fn cancelled_carrier_selection_releases_an_inherited_pool() {
        use crate::reverse::{ActiveReversePools, ReverseTransaction};

        let runtime = ReverseIoRuntime::new("await-carrier").expect("new runtime");
        let portal = PortalEgressPool::new(
            [0x39; 32],
            PortalPoolConfig {
                max_pending_tls: 1,
                tls_standby_ttl: Duration::from_secs(60),
            },
            runtime,
        );
        let stop = CancellationToken::new();
        let mut pending = Box::pin(portal.select_carrier(
            Instant::now() + Duration::from_secs(60),
            &stop,
        ));
        tokio::select! {
            biased;
            _ = &mut pending => panic!("a pool without a carrier cannot complete a claim"),
            () = std::future::ready(()) => {}
        }
        let adopted = ActiveReversePools::default();
        let mut transaction = ReverseTransaction::default();
        transaction.stage_fresh_pool(portal.successor());
        adopted.commit_transaction(transaction, None).expect("register new owner");
        assert!(adopted.has_inherited_work());
        assert!(!adopted.try_finish_reload(true));
        stop.cancel();
        let Err(rejected) = pending.await else {
            panic!("cancelled selection returned a carrier");
        };
        assert_eq!(rejected.phase, Phase::Connect);
        assert_eq!(rejected.kind, Kind::Cancelled);
        assert!(!adopted.has_work());
        assert!(adopted.try_finish_reload(false));
        let report = tokio::task::spawn_blocking(move || adopted.retire(0, Duration::from_secs(30)))
            .await
            .expect("retire after cancellation");
        assert!(report.clean() && !report.deferred, "{report:?}");
    }

    #[test]
    fn claiming_a_migrated_standby_protects_io_before_notifying_the_worker() {
        let previous = Arc::new(RawCounters::default());
        let current = Arc::new(RawCounters::default());
        let mut fifo = IndexedFifo::default();
        let (id, io_guard) = fifo.allocate_in_flight_tls_guard(&previous);
        assert!(previous.has_non_standby_io());
        fifo.take_in_flight_tls_guard(id);
        io_guard.lock().expect("registration guard").park();
        let (claim_tx, mut receiver) = oneshot::channel();
        let now = Instant::now();
        fifo.insert(FifoEntry::Tls(TlsStandbyHandle {
            expires_at: now + Duration::from_secs(60),
            alive: Arc::new(AtomicBool::new(true)),
            io_guard,
            claim_tx,
        }));
        assert!(!previous.has_non_standby_io());
        fifo.rehome_tls_io_guards(&current);
        assert_eq!(previous.io.values().0, 0);
        assert_eq!(current.io.values().0, 1);
        assert!(!current.has_non_standby_io());
        let claim = fifo.pop_next_selectable(now).expect("queued standby");
        assert!(current.has_non_standby_io());
        assert!(matches!(receiver.try_recv(), Err(oneshot::error::TryRecvError::Empty)));
        drop(claim);
        assert_eq!(current.io.values().0, 0);
        assert!(!current.has_non_standby_io());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cancelled_tls_standby_claim_spawns_zero_leaked_revocation_watchers() {
        let io_runtime = ReverseIoRuntime::new("portal-pool-claim-cancel-test")
            .expect("create ReverseIoRuntime");
        let pool = PortalEgressPool::new(
            [0x5a; 32],
            PortalPoolConfig {
                max_pending_tls: 4,
                tls_standby_ttl: Duration::from_secs(60),
            },
            Arc::clone(&io_runtime),
        );
        let counters = Arc::new(RawCounters::default());
        let cancel = CancellationToken::new();
        let auth_gen = Arc::new(AtomicU64::new(1));
        let (watch_tx, _watch_rx) = tokio::sync::watch::channel(1_u64);
        let make_admission = || {
            ClientCertificateAdmission::from_watch_for_test(
                1,
                Arc::clone(&auth_gen),
                watch_tx.clone(),
                false,
                None,
                None,
                None,
            )
        };

        // Register two standbys with monitored mTLS admission: first will have its reply_rx
        // dropped mid-claim; second will be claimed cleanly and dropped before `into_parts()`.
        // Neither may leak a tracked revocation watcher task.
        let (server1, mut client1) = tokio::io::duplex(256);
        let detached1 = pool
            .register_tls_standby(
                server1,
                make_admission(),
                None,
                None,
                &counters,
                Instant::now() + Duration::from_secs(5),
                &cancel,
            )
            .await
            .expect("register standby 1");
        assert!(detached1);
        assert_eq!(
            client1.read_u8().await.expect("read ack 1"),
            RegistrationResult::Accepted.encode()
        );

        let (server2, mut client2) = tokio::io::duplex(256);
        let detached2 = pool
            .register_tls_standby(
                server2,
                make_admission(),
                None,
                None,
                &counters,
                Instant::now() + Duration::from_secs(5),
                &cancel,
            )
            .await
            .expect("register standby 2");
        assert!(detached2);
        assert_eq!(
            client2.read_u8().await.expect("read ack 2"),
            RegistrationResult::Accepted.encode()
        );

        let wait_ready = Instant::now() + Duration::from_secs(2);
        while pool.fifo_len() < 2 && Instant::now() < wait_ready {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(pool.fifo_len(), 2);
        assert_eq!(pool.pending_tls_count(), 2);

        // Case 1: pop standby 1 and drop reply_rx immediately so standby's reply_tx.send fails.
        let Some(FifoCandidate::Tls(tls1)) = pool.lock_fifo().pop_next_selectable(Instant::now())
        else {
            panic!("expected standby 1 in FIFO");
        };
        let (claim_reply_sender, claim_reply_receiver) = oneshot::channel();
        drop(claim_reply_receiver);
        assert!(tls1.claim_tx.send(claim_reply_sender).is_ok());

        // Case 2: claim standby 2 through select_carrier and drop ClaimedTlsCarrier before into_parts().
        let selected2 = pool
            .select_carrier(Instant::now() + Duration::from_secs(2), &cancel)
            .await
            .expect("claim standby 2");
        drop(selected2);

        // Both standby tasks must finish with ZERO wedged revocation watchers even BEFORE
        // `pool.finish_shutdown()` cancels `pool.0.shutdown`.
        let io_check = Arc::clone(&io_runtime);
        let idle = tokio::task::spawn_blocking(move || io_check.wait_idle_sync(Duration::from_secs(2)))
            .await
            .expect("join wait_idle_sync");
        assert!(
            idle,
            "cancelled or dropped ClaimedTlsCarrier must not leak any tracked revocation watcher task"
        );
        assert_eq!(pool.pending_tls_count(), 0);

        let shutdown = tokio::task::spawn_blocking(move || {
            pool.finish_shutdown(CloseBudget {
                start: Instant::now(),
                limit: Duration::from_secs(2),
                trigger: crate::reverse::DrainTrigger::Shutdown {
                    shutdown_drain_secs: 1,
                },
            })
        })
        .await
        .expect("join finish_shutdown");
        assert!(shutdown.clean(), "expected clean shutdown: {shutdown:?}");
    }

    struct GatedFlushIo {
        inner: tokio::io::DuplexStream,
        on_flush_entered: Option<oneshot::Sender<()>>,
        release_flush: oneshot::Receiver<()>,
        released: bool,
    }

    impl AsyncRead for GatedFlushIo {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for GatedFlushIo {
        fn poll_write(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<io::Result<usize>> {
            std::pin::Pin::new(&mut self.inner).poll_write(cx, buf)
        }

        fn poll_flush(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            if !self.released {
                if let Some(entered) = self.on_flush_entered.take() {
                    let _ = entered.send(());
                }
                match std::pin::Pin::new(&mut self.release_flush).poll(cx) {
                    std::task::Poll::Ready(_) => self.released = true,
                    std::task::Poll::Pending => return std::task::Poll::Pending,
                }
            }
            std::pin::Pin::new(&mut self.inner).poll_flush(cx)
        }

        fn poll_shutdown(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn in_flight_tls_standby_rehomes_io_guard_across_generation_commit_before_fifo_insert() {
        let io_runtime = ReverseIoRuntime::new("portal-pool-rehome-inflight-test")
            .expect("create ReverseIoRuntime");
        let cfg = PortalPoolConfig {
            max_pending_tls: 4,
            tls_standby_ttl: Duration::from_secs(60),
        };
        let pool = PortalEgressPool::new([0x6b; 32], cfg, Arc::clone(&io_runtime));
        let gen1_counters = Arc::new(RawCounters::default());
        let gen2_counters = Arc::new(RawCounters::default());
        let cancel = CancellationToken::new();
        let auth_gen = Arc::new(AtomicU64::new(1));
        let (watch_tx, _watch_rx) = tokio::sync::watch::channel(1_u64);
        let make_admission = || {
            ClientCertificateAdmission::from_watch_for_test(
                1,
                Arc::clone(&auth_gen),
                watch_tx.clone(),
                false,
                None,
                None,
                None,
            )
        };

        let (server1, mut client1) = tokio::io::duplex(256);
        let (entered_tx, entered_rx) = oneshot::channel();
        let (release_tx, release_rx) = oneshot::channel();
        let gated = GatedFlushIo {
            inner: server1,
            on_flush_entered: Some(entered_tx),
            release_flush: release_rx,
            released: false,
        };
        let detached1 = pool
            .register_tls_standby(
                gated,
                make_admission(),
                None,
                None,
                &gen1_counters,
                Instant::now() + Duration::from_secs(5),
                &cancel,
            )
            .await
            .expect("register in-flight standby 1");
        assert!(detached1);

        // Wait until standby 1 is actively flushing `Accepted` and NOT yet inserted into FIFO.
        tokio::time::timeout(Duration::from_secs(2), entered_rx)
            .await
            .expect("standby 1 flush entered timeout")
            .expect("standby 1 flush entered");
        assert_eq!(pool.fifo_len(), 0);
        assert_eq!(gen1_counters.io.values().0, 1);
        assert_eq!(gen2_counters.io.values().0, 0);

        // Hot-reload adopts the pool into gen2 while standby 1 is still in flight.
        pool.commit_generation_metadata(cfg, &gen2_counters);
        assert_eq!(
            gen1_counters.io.values().0,
            0,
            "gen1 raw_io must drop to 0 immediately when in-flight standby is re-homed to gen2"
        );
        assert_eq!(gen2_counters.io.values().0, 1);
        assert!(gen2_counters.has_non_standby_io(), "registration is still flushing");

        // A late standby arriving via a retiring gen1 listener after commit also binds to gen2.
        let (server2, mut client2) = tokio::io::duplex(256);
        let detached2 = pool
            .register_tls_standby(
                server2,
                make_admission(),
                None,
                None,
                &gen1_counters,
                Instant::now() + Duration::from_secs(5),
                &cancel,
            )
            .await
            .expect("register post-commit standby 2");
        assert!(detached2);
        assert_eq!(
            client2.read_u8().await.expect("read ack 2"),
            RegistrationResult::Accepted.encode()
        );
        assert_eq!(gen1_counters.io.values().0, 0);
        assert_eq!(gen2_counters.io.values().0, 2);

        // Release standby 1 flush so it completes FIFO insertion.
        let _ = release_tx.send(());
        assert_eq!(
            client1.read_u8().await.expect("read ack 1"),
            RegistrationResult::Accepted.encode()
        );
        let wait_ready = Instant::now() + Duration::from_secs(2);
        while pool.fifo_len() < 2 && Instant::now() < wait_ready {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(pool.fifo_len(), 2);
        assert_eq!(gen1_counters.io.values().0, 0);
        assert_eq!(gen2_counters.io.values().0, 2);
        assert!(!gen2_counters.has_non_standby_io(), "both sockets are unclaimed");

        let shutdown = tokio::task::spawn_blocking(move || {
            pool.finish_shutdown(CloseBudget {
                start: Instant::now(),
                limit: Duration::from_secs(2),
                trigger: crate::reverse::DrainTrigger::Shutdown {
                    shutdown_drain_secs: 1,
                },
            })
        })
        .await
        .expect("join finish_shutdown");
        assert!(shutdown.clean(), "expected clean shutdown: {shutdown:?}");
        assert_eq!(gen1_counters.io.values().0, 0);
        assert_eq!(gen2_counters.io.values().0, 0);
    }
}
