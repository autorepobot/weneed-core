// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::{HashMap, HashSet};
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::sync::{Notify, mpsc, watch};
use weneed_config_adapter::{CoreConfigPlan, NativeVlessReverseOutboundPlan, OutboundProtocolPlan};
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::Destination;
use weneed_vision_core::RawBypassCapability;

use crate::socks_raw_async_session::RawUploadReady;
#[cfg(feature = "udp-relay")]
use crate::udp_hooks::{UdpConnection, UdpDispatchError};
use crate::vless_encryption_server_async::{
    DecryptedAccept, EncryptedServerHalves, send_encrypted_response,
};
use crate::vless_raw_state::RawSessionFacts;
use crate::{AcceptedVlessInbound, TcpDispatchError, VlessBodyMode};

use super::super::ledger::{
    DrainTrigger, WorkerPoolLedger, effective_drain_timeout, portal_pool_digest,
};
use super::super::wire::{
    CONTROL_HEARTBEAT_INTERVAL, CONTROL_SESSION_ID, ControlState, MUX_OPT_DATA,
    MuxFrame, MuxNet, MuxSourcePair, MuxStatus, MuxTarget, encode_control_message,
};
use super::handoff::ActiveReversePools;
use super::substreams::{ControlFrames, Opened, Substreams};
use super::runtime::{CloseBudget, DrainSignal, ReverseIoRuntime, ReverseShutdown};
#[cfg(feature = "udp-relay")]
use super::streams::{ReverseUdpReader, ReverseUdpWriter};
use super::streams::{
    BoxedReadHalf, BoxedWriteHalf, ReverseStreamReader, ReverseStreamWriter,
    ReverseUploadReady, WRITER_CMD_CAP, WorkerReadHalf, WorkerWriteHalf, WriteLoopExit,
    reverse_pair_payload_cap,
};

mod session;
#[cfg(test)]
mod pressure_tests;
pub(crate) use session::PortalSession;
use session::WorkerFuture;

#[cfg(feature = "udp-relay")]
struct ReverseUdpReaderAdapter(ReverseUdpReader);

#[cfg(feature = "udp-relay")]
impl crate::udp_hooks::ProtocolUdpReader for ReverseUdpReaderAdapter {
    fn recv(
        &mut self,
    ) -> crate::native_socks_transport::NativeFuture<'_, Result<Vec<u8>, UdpDispatchError>> {
        Box::pin(async move { self.0.recv().await.map_err(Into::into) })
    }
}

#[cfg(feature = "udp-relay")]
struct ReverseUdpWriterAdapter(ReverseUdpWriter);

#[cfg(feature = "udp-relay")]
impl crate::udp_hooks::ProtocolUdpWriter for ReverseUdpWriterAdapter {
    fn send<'a>(
        &'a mut self,
        payload: &'a [u8],
    ) -> crate::native_socks_transport::NativeFuture<'a, Result<(), UdpDispatchError>> {
        Box::pin(async move { self.0.send(payload).await.map_err(Into::into) })
    }

    fn close(
        &mut self,
    ) -> crate::native_socks_transport::NativeFuture<'_, Result<(), UdpDispatchError>> {
        self.0.close();
        Box::pin(std::future::ready(Ok(())))
    }

    fn finish(
        &mut self,
    ) -> crate::native_socks_transport::NativeFuture<'_, Result<(), UdpDispatchError>> {
        self.close()
    }
}

pub(super) struct PortalWorkerHandle {
    pub(super) id: u64,
    pub(super) user_id: [u8; 16],
    pub(super) cancel: CancellationToken,
    pub(super) writer_tx: mpsc::Sender<MuxFrame>,
    pub(super) substreams: Arc<Substreams>,
    control: Mutex<Option<ControlFrames>>,
    pub(super) drain_enqueued: Arc<AtomicBool>,
    pub(super) drain_deadline_tx: watch::Sender<Option<Instant>>,
}

pub(super) struct PortalPoolInner {
    pub(super) tag: Box<str>,
    pub(super) inbound_tag: Box<str>,
    pub(super) user_keys: HashSet<[u8; 16]>,
    pub(super) digest: [u8; 32],
    pub(super) drain_timeout_secs: u64,
    pub(super) max_workers: usize,
    pub(super) io_runtime: Arc<ReverseIoRuntime>,
    pub(super) ledger: Arc<Mutex<WorkerPoolLedger>>,
    pub(super) workers: Mutex<HashMap<u64, Arc<PortalWorkerHandle>>>,
    pub(super) active_notify: Notify,
    pub(super) drain_notify: Arc<DrainSignal>,
    pub(super) shutdown_flag: AtomicBool,
}

#[derive(Clone)]
pub struct PortalPool(pub(super) Arc<PortalPoolInner>);

impl PortalPool {
    pub(super) fn new(
        tag: &str,
        plan: &NativeVlessReverseOutboundPlan,
        io_runtime: Arc<ReverseIoRuntime>,
    ) -> Self {
        let max_workers = usize::try_from(plan.max_workers()).unwrap_or(32);
        Self(Arc::new(PortalPoolInner {
            tag: tag.into(),
            inbound_tag: plan.inbound_tag().into(),
            user_keys: plan.user_keys().iter().copied().collect(),
            digest: portal_pool_digest(tag, plan),
            drain_timeout_secs: plan.drain_timeout_secs(),
            max_workers,
            io_runtime,
            ledger: Arc::new(Mutex::new(WorkerPoolLedger::new(
                max_workers,
                usize::try_from(plan.max_draining_workers()).unwrap_or(8),
            ))),
            workers: Mutex::new(HashMap::new()),
            active_notify: Notify::new(),
            drain_notify: Arc::new(DrainSignal::default()),
            shutdown_flag: AtomicBool::new(false),
        }))
    }

    pub(super) fn matches_inbound_user(&self, inbound_tag: &str, user_id: &[u8; 16]) -> bool {
        self.0.inbound_tag.as_ref() == inbound_tag && self.0.user_keys.contains(user_id)
    }

    pub(super) fn kick_user(&self, user_id: &[u8; 16]) {
        let matching: Vec<Arc<PortalWorkerHandle>> = self
            .0
            .workers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .values()
            .filter(|w| &w.user_id == user_id)
            .cloned()
            .collect();
        for w in matching {
            w.cancel.cancel();
        }
    }

    #[cfg(test)]
    pub(super) fn accept_worker(
        &self,
        user_id: [u8; 16],
        read_half: WorkerReadHalf,
        write_half: WorkerWriteHalf,
        admitted_policy: Option<crate::connection_policy::AdmittedPolicySession>,
        inbound_cancel: CancellationToken,
    ) {
        let work=self.prepare_worker(user_id,read_half,write_half,admitted_policy,inbound_cancel);
        self.0.io_runtime.spawn_tracked(work);
    }

    fn prepare_worker(
        &self,
        user_id: [u8; 16],
        read_half: WorkerReadHalf,
        mut write_half: WorkerWriteHalf,
        admitted_policy: Option<crate::connection_policy::AdmittedPolicySession>,
        inbound_cancel: CancellationToken,
    ) -> WorkerFuture {
        if self.0.shutdown_flag.load(Ordering::Acquire) {
            drop(admitted_policy);
            return Box::pin(async move {
                write_half
                    .shutdown_bounded(WorkerWriteHalf::GRACEFUL_SHUTDOWN_BOUND)
                    .await;
            });
        }
        if admitted_policy
            .as_ref()
            .is_some_and(crate::connection_policy::AdmittedPolicySession::is_expired_or_cancelled)
        {
            drop(admitted_policy);
            return Box::pin(async move {
                write_half
                    .shutdown_bounded(WorkerWriteHalf::GRACEFUL_SHUTDOWN_BOUND)
                    .await;
            });
        }
        let worker_cancel = CancellationToken::new();
        let (writer_tx, writer_rx) = mpsc::channel::<MuxFrame>(WRITER_CMD_CAP);
        let drain_enqueued = Arc::new(AtomicBool::new(false));
        let (drain_deadline_tx, mut drain_deadline_rx) = watch::channel(None);
        let control = match ControlFrames::initialize(&writer_tx) {
            Ok(control) => control,
            Err(error) => {
                weneed_platform_net::log_runtime::emit_global_runtime_warn(
                    "vlessReverse", &format!("reverse control channel setup failed: {error}"),
                );
                return Box::pin(async move {
                    write_half
                        .shutdown_bounded(WorkerWriteHalf::GRACEFUL_SHUTDOWN_BOUND)
                        .await;
                });
            }
        };
        let (worker_id, substreams) = {
            let mut ledger = self
                .0
                .ledger
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if self.0.shutdown_flag.load(Ordering::Acquire) {
                return Box::pin(async move {
                    write_half
                        .shutdown_bounded(WorkerWriteHalf::GRACEFUL_SHUTDOWN_BOUND)
                        .await;
                });
            }
            let Some(id) = ledger.try_register_active(self.0.max_workers) else {
                drop(ledger);
                drop(admitted_policy);
                eprintln!(
                    "WARN [vlessReverse] portal `{}` rejected arriving worker: active workers reached maxWorkers ({})",
                    self.0.tag, self.0.max_workers
                );
                return Box::pin(async move {
                    write_half
                        .shutdown_bounded(WorkerWriteHalf::GRACEFUL_SHUTDOWN_BOUND)
                        .await;
                });
            };
            let pair_payload_cap = reverse_pair_payload_cap(write_half.carrier_write_budget());
            let substreams = Arc::new(Substreams::new(
                id,
                Arc::clone(&self.0.ledger),
                Arc::clone(&self.0.drain_notify),
                pair_payload_cap,
            ));
            let handle = Arc::new(PortalWorkerHandle {
                id,
                user_id,
                cancel: worker_cancel.clone(),
                writer_tx: writer_tx.clone(),
                substreams: Arc::clone(&substreams),
                control: Mutex::new(Some(control)),
                drain_enqueued: Arc::clone(&drain_enqueued),
                drain_deadline_tx,
            });
            // Publish into `workers` while holding `ledger` so concurrent
            // `open_substream` callers never observe `id` in `ledger` before it
            // exists in `workers` (and mistakenly evict the new worker).
            self.0
                .workers
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .insert(id, handle);
            (id, substreams)
        };
        let registration = session::Registration {
            pool: self.clone(),
            id: worker_id,
            cancel: worker_cancel.clone(),
            streams: Arc::clone(&substreams),
        };
        self.0.active_notify.notify_waiters();
        let pool = self.clone();
        Box::pin(async move {
            let policy_guard = admitted_policy;
            let policy_watch = policy_guard
                .as_ref()
                .map(crate::connection_policy::AdmittedPolicySession::watch);
            let tunnel_io = async {
                let read_task = Self::run_portal_worker_read(
                    read_half,
                    Arc::clone(&substreams),
                    writer_tx,
                    (worker_cancel.clone(), inbound_cancel.clone()),
                );
                let write_task = run_portal_worker_write(
                    worker_id,
                    Arc::clone(&pool.0.ledger),
                    Arc::clone(&pool.0.drain_notify),
                    drain_enqueued,
                    write_half,
                    writer_rx,
                    worker_cancel.clone(),
                    inbound_cancel,
                );
                tokio::join!(read_task, write_task);
            };
            tokio::pin!(tunnel_io);
            tokio::select! {
                biased;
                () = &mut tunnel_io => {}
                () = async {
                    match &policy_watch {
                        Some(w) => w.wait_cancelled_or_expired().await,
                        None => std::future::pending().await,
                    }
                } => {
                    worker_cancel.cancel();
                    tunnel_io.await;
                }
                () = wait_drain_deadline(&mut drain_deadline_rx) => {
                    eprintln!(
                        "WARN [vlessReverse] portal `{}` worker {} exceeded drainTimeoutSecs ({}s); forcing close",
                        pool.0.tag, worker_id, pool.0.drain_timeout_secs
                    );
                    worker_cancel.cancel();
                    tunnel_io.await;
                }
            }
            drop(registration);
        })
    }

    async fn run_portal_worker_read(
        mut read_half: WorkerReadHalf,
        read_substreams: Arc<Substreams>,
        writer_tx: mpsc::Sender<MuxFrame>,
        (read_cancel, inbound_cancel): (CancellationToken, CancellationToken),
    ) {
        loop {
            let frame = tokio::select! {
                biased;
                () = read_cancel.cancelled() => break,
                () = inbound_cancel.cancelled() => break,
                res = read_half.read_mux_frame() => match res {
                    Ok(f) => f,
                    Err(_) => break,
                }
            };
            match frame.status {
                MuxStatus::New => {
                    if frame.session_id != CONTROL_SESSION_ID
                        && !frame.target.as_ref().is_some_and(MuxTarget::is_reverse_control)
                        && read_substreams.sender(frame.session_id).is_none()
                    {
                        // Never queue an error END for a live ID. The slot
                        // may take time to obtain, so recheck at publication.
                        let slot = tokio::select! {
                            biased;
                            () = read_cancel.cancelled() => break,
                            () = inbound_cancel.cancelled() => break,
                            result = writer_tx.reserve() => match result {
                                Ok(slot) => slot,
                                Err(_) => break,
                            },
                        };
                        read_substreams.reject_unknown(frame.session_id, slot);
                    }
                }
                MuxStatus::Keep => {
                    if frame.session_id != CONTROL_SESSION_ID
                        && let Some(payload) = frame.payload
                        && let Some(tx) = read_substreams.sender(frame.session_id)
                    {
                        let sent = tokio::select! {
                            biased;
                            () = read_cancel.cancelled() => break,
                            () = inbound_cancel.cancelled() => break,
                            result = tx.send(payload) => result,
                        };
                        if sent.is_err() {
                            read_substreams.finish(frame.session_id, true);
                        }
                    }
                }
                MuxStatus::End => {
                    read_substreams.finish(frame.session_id, false);
                    if frame.session_id == CONTROL_SESSION_ID {
                        break;
                    }
                }
                MuxStatus::KeepAlive => {}
            }
        }
        read_cancel.cancel();
    }

    pub(super) async fn open_substream(
        &self,
        target: &Destination,
        source: Option<SocketAddr>,
        local: Option<SocketAddr>,
        deadline: Instant,
        cancel: &CancellationToken,
    ) -> Result<Opened, TcpDispatchError> {
        let net = match target.network() {
            weneed_routing_core::Network::Tcp => MuxNet::Tcp,
            weneed_routing_core::Network::Udp => MuxNet::Udp,
        };
        let mux_target = MuxTarget::from_destination(target);
        let endpoints = MuxSourcePair::paired(source, local, net).or_else(|| {
            let any_v4 = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);
            MuxSourcePair::paired(Some(any_v4), Some(any_v4), net)
        });

        loop {
            if cancel.is_cancelled() || self.0.shutdown_flag.load(Ordering::Acquire) {
                return Err(TcpDispatchError::Cancelled);
            }
            if Instant::now() >= deadline {
                return Err(TcpDispatchError::DeadlineExceeded);
            }

            let notified = self.0.active_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.0.shutdown_flag.load(Ordering::Acquire) {
                return Err(TcpDispatchError::Cancelled);
            }
            let preferred = self.0.ledger.lock().unwrap_or_else(std::sync::PoisonError::into_inner).preferred_worker();
            let Some(worker_id) = preferred else {
                if self.0.shutdown_flag.load(Ordering::Acquire) {
                    return Err(TcpDispatchError::Cancelled);
                }
                tokio::select! {
                    biased;
                    () = cancel.cancelled() => return Err(TcpDispatchError::Cancelled),
                    () = tokio::time::sleep_until(deadline.into()) => return Err(TcpDispatchError::DeadlineExceeded),
                    () = &mut notified => continue,
                }
            };

            let worker = self
                .0
                .workers
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .get(&worker_id)
                .cloned();
            let Some(worker) = worker else {
                self.0
                    .ledger
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .remove_worker(worker_id);
                continue;
            };

            let slots = tokio::select! {
                biased;
                () = cancel.cancelled() => return Err(TcpDispatchError::Cancelled),
                () = worker.cancel.cancelled() => None,
                () = tokio::time::sleep_until(deadline.into()) => return Err(TcpDispatchError::DeadlineExceeded),
                () = &mut notified => continue,
                slots = worker.substreams.reserve(&worker.writer_tx) => slots,
            };
            let Some(slots) = slots else {
                worker.cancel.cancel();
                self.0.ledger.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
                    .remove_worker(worker_id);
                self.0.active_notify.notify_waiters();
                continue;
            };
            let (opened, hit_limit) = {
                let mut ledger = self.0.ledger.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                if self.0.shutdown_flag.load(Ordering::Acquire) || cancel.is_cancelled() {
                    return Err(TcpDispatchError::Cancelled);
                }
                if worker.cancel.is_cancelled() || worker.writer_tx.is_closed() {
                    ledger.remove_worker(worker_id);
                    worker.cancel.cancel();
                    self.0.active_notify.notify_waiters();
                    continue;
                }
                let Some((sid, hit_limit)) = ledger.claim(worker_id) else { continue };
                let opened = worker.substreams.publish(slots, MuxFrame {
                    session_id: sid,
                    status: MuxStatus::New,
                    opt: 0,
                    target: Some(mux_target.clone()),
                    endpoints: endpoints.clone(),
                    payload: None,
                });
                (opened, hit_limit)
            };

            if hit_limit {
                self.transition_worker_to_drain(&worker);
            }

            return Ok(opened);
        }
    }

    pub(super) fn transition_worker_to_drain(&self, worker: &Arc<PortalWorkerHandle>) {
        let Some(control) = worker.control.lock().unwrap_or_else(std::sync::PoisonError::into_inner).take() else {
            return;
        };
        let (evicted, started_at) = {
            let mut ledger = self
                .0
                .ledger
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let evicted = if self.0.shutdown_flag.load(Ordering::Acquire) {
                Vec::new()
            } else {
                ledger.begin_drain(worker.id).evicted_oldest
            };
            let started_at = ledger
                .drain_started_at(worker.id)
                .unwrap_or_else(Instant::now);
            (evicted, started_at)
        };
        control.send();
        worker.drain_enqueued.store(true, Ordering::Release);
        self.0.active_notify.notify_waiters();
        let runtime_budget =
            effective_drain_timeout(self.0.drain_timeout_secs, DrainTrigger::Runtime);
        if !runtime_budget.is_zero() && let Some(deadline) = started_at.checked_add(runtime_budget) {
            worker.drain_deadline_tx.send_replace(Some(deadline));
        }
        self.0.drain_notify.notify_waiters();
        for vid in evicted {
            if let Some(victim) = self
                .0
                .workers
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .remove(&vid)
            {
                victim.cancel.cancel();
            }
        }
    }

    pub(super) fn begin_shutdown(&self) {
        self.0.shutdown_flag.store(true, Ordering::Release);
        self.0.active_notify.notify_waiters();
        self.0.ledger.lock().unwrap_or_else(std::sync::PoisonError::into_inner).retire_all();
        let all_workers: Vec<Arc<PortalWorkerHandle>> = self
            .0
            .workers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .values()
            .cloned()
            .collect();
        for w in &all_workers {
            self.transition_worker_to_drain(w);
        }
    }

    pub(super) fn finish_shutdown(&self, budget: CloseBudget) -> ReverseShutdown {
        self.0.drain_notify.wait(&self.0.ledger, self.0.drain_timeout_secs, budget);
        let remaining: Vec<Arc<PortalWorkerHandle>> = self
            .0
            .workers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .values()
            .cloned()
            .collect();
        for w in remaining {
            w.cancel.cancel();
        }
        self.0.active_notify.notify_waiters();
        self.0.io_runtime.shutdown(budget)
    }
}

async fn wait_drain_deadline(rx: &mut watch::Receiver<Option<Instant>>) {
    loop {
        let current = *rx.borrow_and_update();
        if let Some(deadline) = current {
            tokio::select! {
                biased;
                () = tokio::time::sleep_until(deadline.into()) => return,
                res = rx.changed() => {
                    if res.is_err() {
                        std::future::pending::<()>().await;
                    }
                }
            }
        } else if rx.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
    }
}

#[allow(
    clippy::too_many_arguments,
    reason = "portal worker writer task owns channel, ledger drain state, and dual cancellation tokens"
)]
async fn run_portal_worker_write(
    worker_id: u64,
    ledger: Arc<Mutex<WorkerPoolLedger>>,
    drain_notify: Arc<DrainSignal>,
    drain_enqueued: Arc<AtomicBool>,
    write_half: WorkerWriteHalf,
    writer_rx: mpsc::Receiver<MuxFrame>,
    write_cancel: CancellationToken,
    inbound_cancel: CancellationToken,
) {
    run_portal_worker_write_with_interval(
        worker_id,
        ledger,
        drain_notify,
        drain_enqueued,
        write_half,
        writer_rx,
        write_cancel,
        inbound_cancel,
        CONTROL_HEARTBEAT_INTERVAL,
    )
    .await;
}

enum PortalWriteStep {
    Completed(bool),
    IoFailed,
    Cancelled,
}

async fn send_portal_frame_or_cancel(
    write_half: &mut WorkerWriteHalf,
    frame: MuxFrame,
    write_cancel: &CancellationToken,
    inbound_cancel: &CancellationToken,
) -> PortalWriteStep {
    let is_ctrl_end = frame.session_id == CONTROL_SESSION_ID && frame.status == MuxStatus::End;
    tokio::select! {
        biased;
        () = write_cancel.cancelled() => PortalWriteStep::Cancelled,
        () = inbound_cancel.cancelled() => PortalWriteStep::Cancelled,
        res = write_half.send_mux_frame(frame) => match res {
            Ok(()) => PortalWriteStep::Completed(is_ctrl_end),
            Err(_) => PortalWriteStep::IoFailed,
        },
    }
}

async fn send_portal_coalesced_or_cancel(
    write_half: &mut WorkerWriteHalf,
    frame: MuxFrame,
    writer_rx: &mut mpsc::Receiver<MuxFrame>,
    pending_frame: &mut Option<MuxFrame>,
    allow_coalesce: bool,
    write_cancel: &CancellationToken,
    inbound_cancel: &CancellationToken,
) -> PortalWriteStep {
    tokio::select! {
        biased;
        () = write_cancel.cancelled() => PortalWriteStep::Cancelled,
        () = inbound_cancel.cancelled() => PortalWriteStep::Cancelled,
        res = write_half.send_mux_frames_coalesced(
            frame,
            writer_rx,
            pending_frame,
            allow_coalesce,
        ) => match res {
            Ok(saw_ctrl_end) => PortalWriteStep::Completed(saw_ctrl_end),
            Err(_) => PortalWriteStep::IoFailed,
        },
    }
}

#[allow(
    clippy::too_many_arguments,
    reason = "parameterized heartbeat interval enables deterministic unit tests without sleeping 10s"
)]
async fn run_portal_worker_write_with_interval(
    worker_id: u64,
    ledger: Arc<Mutex<WorkerPoolLedger>>,
    drain_notify: Arc<DrainSignal>,
    drain_enqueued: Arc<AtomicBool>,
    mut write_half: WorkerWriteHalf,
    mut writer_rx: mpsc::Receiver<MuxFrame>,
    write_cancel: CancellationToken,
    inbound_cancel: CancellationToken,
    heartbeat_interval: Duration,
) {
    let mut heartbeat = tokio::time::interval(heartbeat_interval);
    heartbeat.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    heartbeat.tick().await;
    let mut control_closed = false;
    let mut pending_frame: Option<MuxFrame> = None;
    let exit_reason = loop {
        if write_cancel.is_cancelled() || inbound_cancel.is_cancelled() {
            break WriteLoopExit::ForcedCancel;
        }
        let drain_wait = drain_notify.wake.notified();
        tokio::pin!(drain_wait);
        drain_wait.as_mut().enable();
        let draining_signaled = control_closed || drain_enqueued.load(Ordering::Acquire);
        if draining_signaled {
            let mut stop_exit: Option<WriteLoopExit> = None;
            if let Some(frame) = pending_frame.take() {
                match send_portal_frame_or_cancel(
                    &mut write_half,
                    frame,
                    &write_cancel,
                    &inbound_cancel,
                )
                .await
                {
                    PortalWriteStep::Completed(saw_end) => control_closed |= saw_end,
                    PortalWriteStep::IoFailed => stop_exit = Some(WriteLoopExit::IoError),
                    PortalWriteStep::Cancelled => stop_exit = Some(WriteLoopExit::ForcedCancel),
                }
            }
            while stop_exit.is_none() {
                if write_cancel.is_cancelled() || inbound_cancel.is_cancelled() {
                    stop_exit = Some(WriteLoopExit::ForcedCancel);
                    break;
                }
                let Ok(frame) = writer_rx.try_recv() else {
                    break;
                };
                match send_portal_frame_or_cancel(
                    &mut write_half,
                    frame,
                    &write_cancel,
                    &inbound_cancel,
                )
                .await
                {
                    PortalWriteStep::Completed(saw_end) => control_closed |= saw_end,
                    PortalWriteStep::IoFailed => stop_exit = Some(WriteLoopExit::IoError),
                    PortalWriteStep::Cancelled => stop_exit = Some(WriteLoopExit::ForcedCancel),
                }
            }
            if let Some(reason) = stop_exit {
                break reason;
            }
            let idle = ledger
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .is_draining_idle(worker_id);
            // End is enqueued before the ledger's final release. Re-check the
            // queue after observing idle to cover a concurrent last writer.
            if idle {
                if pending_frame.is_none() && writer_rx.is_empty() {
                    break WriteLoopExit::NormalDrain;
                }
                continue;
            }
        }
        if let Some(frame) = pending_frame.take() {
            match send_portal_coalesced_or_cancel(
                &mut write_half,
                frame,
                &mut writer_rx,
                &mut pending_frame,
                !draining_signaled && !control_closed,
                &write_cancel,
                &inbound_cancel,
            )
            .await
            {
                PortalWriteStep::Completed(saw_end) => control_closed |= saw_end,
                PortalWriteStep::IoFailed => break WriteLoopExit::IoError,
                PortalWriteStep::Cancelled => break WriteLoopExit::ForcedCancel,
            }
            continue;
        }
        tokio::select! {
            biased;
            () = write_cancel.cancelled() => break WriteLoopExit::ForcedCancel,
            () = inbound_cancel.cancelled() => break WriteLoopExit::ForcedCancel,
            maybe_frame = writer_rx.recv() => {
                let Some(frame) = maybe_frame else {
                    break WriteLoopExit::NormalDrain;
                };
                match send_portal_coalesced_or_cancel(
                    &mut write_half,
                    frame,
                    &mut writer_rx,
                    &mut pending_frame,
                    !draining_signaled && !control_closed,
                    &write_cancel,
                    &inbound_cancel,
                )
                .await
                {
                    PortalWriteStep::Completed(saw_end) => control_closed |= saw_end,
                    PortalWriteStep::IoFailed => break WriteLoopExit::IoError,
                    PortalWriteStep::Cancelled => break WriteLoopExit::ForcedCancel,
                }
            }
            () = &mut drain_wait, if draining_signaled => {
                // Re-check queued frames and idle drain completion at top of loop.
            }
            _ = heartbeat.tick(), if !control_closed => {
                let Ok(ctrl) = encode_control_message(ControlState::Active) else {
                    continue;
                };
                let frame = MuxFrame {
                    session_id: CONTROL_SESSION_ID,
                    status: MuxStatus::Keep,
                    opt: MUX_OPT_DATA,
                    target: None,
                    endpoints: None,
                    payload: Some(ctrl),
                };
                match send_portal_frame_or_cancel(
                    &mut write_half,
                    frame,
                    &write_cancel,
                    &inbound_cancel,
                )
                .await
                {
                    PortalWriteStep::Completed(_) => {}
                    PortalWriteStep::IoFailed => break WriteLoopExit::IoError,
                    PortalWriteStep::Cancelled => break WriteLoopExit::ForcedCancel,
                }
            }
        }
    };
    write_half
        .finish_write_loop(
            exit_reason,
            &write_cancel,
            Some(&inbound_cancel),
            WorkerWriteHalf::GRACEFUL_SHUTDOWN_BOUND,
        )
        .await;
}

#[derive(Clone)]
pub struct PortalOutboundEndpoint {
    pub(super) outbound_tag: Box<str>,
    pub(super) tcp_relay: bool,
    #[cfg(feature = "udp-relay")]
    pub(super) udp_relay: bool,
    pub(super) pool_slot: Arc<OnceLock<PortalPool>>,
}

impl PortalOutboundEndpoint {
    #[must_use]
    pub fn prepare(
        outbound_tag: &str,
        plan: &NativeVlessReverseOutboundPlan,
    ) -> Self {
        Self {
            outbound_tag: outbound_tag.into(),
            tcp_relay: plan.tcp_relay(),
            #[cfg(feature = "udp-relay")]
            udp_relay: plan.udp_relay(),
            pool_slot: Arc::new(OnceLock::new()),
        }
    }

    pub fn bind_pool(&self, pool: PortalPool) {
        let _ = self.pool_slot.set(pool);
    }

    /// Opens an outbound TCP substream over an active reverse portal worker.
    ///
    /// # Errors
    /// Returns a [`crate::vless_raw_state::VlessRawFailure`] if TCP relay is disabled, no pool is bound, or opening a substream fails.
    pub async fn begin_scoped(
        &self,
        target: &Destination,
        deadline: Instant,
        cancel: &CancellationToken,
        _facts: Arc<RawSessionFacts>,
        source: Option<SocketAddr>,
        local: Option<SocketAddr>,
    ) -> Result<RawUploadReady, crate::vless_raw_state::VlessRawFailure> {
        use crate::vless_raw_state::{
            VlessRawFailure, VlessRawFailureKind as Kind, VlessRawPhase as Phase,
        };
        if !self.tcp_relay {
            return Err(
                VlessRawFailure::new(Phase::Connect, Kind::Internal).with_protocol("vlessReverse")
            );
        }
        let pool = self.pool_slot.get().ok_or_else(|| {
            VlessRawFailure::new(Phase::Connect, Kind::Internal).with_protocol("vlessReverse")
        })?;
        let Opened {
            id: sid,
            receiver: rx,
            writer,
            closer,
            pair_payload_cap,
        } = pool
            .open_substream(target, source, local, deadline, cancel)
            .await
            .map_err(|err| {
                match err {
                    TcpDispatchError::Cancelled => {
                        VlessRawFailure::new(Phase::Connect, Kind::Cancelled)
                    }
                    TcpDispatchError::DeadlineExceeded => {
                        VlessRawFailure::new(Phase::Connect, Kind::Deadline)
                    }
                    _ => VlessRawFailure::new(Phase::Connect, Kind::Internal),
                }
                .with_protocol("vlessReverse")
            })?;
        let sub_cancel = CancellationToken::new();
        Ok(RawUploadReady::Reverse(ReverseUploadReady {
            reader: ReverseStreamReader {
                rx,
                buf: Vec::new(),
                off: 0,
                cancel: sub_cancel.clone(),
            },
            writer: ReverseStreamWriter {
                session_id: sid,
                writer_tx: writer,
                closer,
                cancel: sub_cancel,
                end_at: None,
                pair_payload_cap,
            },
        }))
    }

    /// Opens an outbound UDP substream over an active reverse portal worker.
    ///
    /// # Errors
    /// Returns a [`UdpDispatchError`] if UDP relay is disabled, no pool is bound, or opening a substream fails.
    #[cfg(feature = "udp-relay")]
    pub async fn open_udp(
        &self,
        target: &Destination,
        deadline: Instant,
        cancel: &CancellationToken,
        source: Option<SocketAddr>,
        local: Option<SocketAddr>,
    ) -> Result<UdpConnection, UdpDispatchError> {
        if !self.udp_relay {
            return Err(UdpDispatchError::Unsupported);
        }
        let pool = self.pool_slot.get().ok_or(UdpDispatchError::Unsupported)?;
        let Opened {
            id: sid,
            receiver: rx,
            writer,
            closer,
            pair_payload_cap: _,
        } = pool
            .open_substream(target, source, local, deadline, cancel)
            .await
            .map_err(UdpDispatchError::Dispatch)?;
        let sub_cancel = CancellationToken::new();
        Ok(UdpConnection::from_parts(
            Box::new(ReverseUdpReaderAdapter(ReverseUdpReader {
                rx,
                cancel: sub_cancel.clone(),
            })),
            Box::new(ReverseUdpWriterAdapter(ReverseUdpWriter {
                session_id: sid,
                target: MuxTarget::from_destination(target),
                writer_tx: writer,
                closer,
                cancel: sub_cancel,
            })),
            None,
            #[cfg(feature = "transport-mkcp")]
            None,
        ))
    }

    #[must_use]
    pub fn tag(&self) -> &str {
        &self.outbound_tag
    }
}

/// Server-side (`Portal`) registry of `vlessReverse` outbound pools.
#[derive(Clone, Default)]
pub struct PortalRegistry {
    pub(super) pools: Arc<Vec<PortalPool>>,
    pub(super) replaced: CancellationToken,
}

impl PortalRegistry {
    /// Builds a portal registry from configuration, reusing unchanged pools from reload handoff when available.
    ///
    /// # Errors
    /// Returns an [`io::Error`] if initializing a reverse IO runtime fails.
    pub fn from_config(
        config: &CoreConfigPlan,
        handoff: Option<&ActiveReversePools>,
    ) -> io::Result<(Self, Vec<PortalPool>)> {
        if handoff.is_some_and(ActiveReversePools::is_retired) {
            return Err(io::Error::from(io::ErrorKind::Interrupted));
        }
        let mut pools = Vec::new();
        let mut created = Vec::new();
        let mut executor = handoff.and_then(ActiveReversePools::portal_executor_of::<PortalPool>);
        for outbound in config.outbounds() {
            if let OutboundProtocolPlan::VlessReverse(rev) = outbound.protocol() {
                let digest = portal_pool_digest(outbound.tag(), rev);
                let reused = handoff.and_then(|h| h.get::<PortalPool>(&digest));
                let pool = if let Some(p) = reused {
                    if executor.is_none() {
                        executor = Some(Arc::clone(&p.0.io_runtime));
                    }
                    p
                } else {
                    let io_rt = if let Some(root) = &executor {
                        root.sibling()?
                    } else {
                        let first = ReverseIoRuntime::new("weneed-reverse-portal")?;
                        executor = Some(Arc::clone(&first));
                        first
                    };
                    let p = PortalPool::new(outbound.tag(), rev, io_rt);
                    created.push(p.clone());
                    p
                };
                pools.push(pool);
            }
        }
        Ok((Self { pools: Arc::new(pools), replaced: CancellationToken::new() }, created))
    }

    pub(crate) fn accept_driver(&self, inbound: &weneed_config_adapter::InboundHandlerPlan) -> Option<tokio::runtime::Handle> {
        use weneed_config_adapter::SniRouterTarget;
        let first = self.pools.first()?;
        let is_portal = |tag: &str| self.pools.iter().any(|pool| pool.0.inbound_tag.as_ref() == tag);
        let routed = || inbound.sni_router().is_some_and(|router| {
            router.rules().iter().map(weneed_config_adapter::SniRouterRule::target)
                .chain(router.default_target())
                .any(|target| matches!(target, SniRouterTarget::Inbound {tag, ..} if is_portal(tag)))
        });
        if is_portal(inbound.tag()) || routed() {
            first.0.io_runtime.handle()
        } else {
            None
        }
    }

    #[cfg(any(feature = "transport-grpc", feature = "transport-legacy-http"))]
    pub(crate) fn parent_owner(&self, inbound_tag: &str) -> Option<(CancellationToken,Arc<ReverseIoRuntime>)> {
        let portal=self.pools.iter().find(|pool| pool.0.inbound_tag.as_ref()==inbound_tag)?;
        Some((self.replaced.clone(),Arc::clone(&portal.0.io_runtime)))
    }

    #[must_use]
    pub fn pool_for_outbound(&self, tag: &str) -> Option<&PortalPool> {
        self.pools.iter().find(|p| p.0.tag.as_ref() == tag)
    }

    pub fn bind_endpoints(&self, endpoints: &[&PortalOutboundEndpoint]) {
        for ep in endpoints {
            if let Some(pool) = self.pool_for_outbound(ep.tag()) {
                ep.bind_pool(pool.clone());
            }
        }
    }

    pub fn kick_user(&self, user_id: &[u8; 16]) {
        for pool in self.pools.iter() {
            pool.kick_user(user_id);
        }
    }

    #[must_use]
    pub fn all_pools(&self) -> &[PortalPool] {
        &self.pools
    }

    /// Accepts a plain or Vision `Command::Reverse` inbound connection into its matching portal pool.
    ///
    /// # Errors
    /// Returns an [`io::Error`] if the user is not authorized for a portal pool, response encoding fails, or the transport kind is unexpected.
    pub(crate) fn serve_plain_or_vision<IO>(
        &self,
        inbound_tag: &str,
        accepted: AcceptedVlessInbound<IO>,
        uplink_prefix: Vec<u8>,
        admitted_policy: Option<crate::connection_policy::AdmittedPolicySession>,
        inbound_cancel: CancellationToken,
    ) -> io::Result<PortalSession>
    where
        IO: AsyncRead + AsyncWrite + weneed_platform_net::RecordPlaintextBudget + Unpin + Send + 'static,
    {
        let user_id = accepted.authenticated().account().user_id();
        let pool = self
            .pools
            .iter()
            .find(|p| p.matches_inbound_user(inbound_tag, &user_id))
            .cloned()
            .ok_or_else(|| io::Error::new(io::ErrorKind::PermissionDenied, "unknown reverse portal user"))?;

        let body_mode = accepted.body_mode();
        let vision_padding = weneed_stream_transport::vless::vision_padding_params(accepted.vision_padding());
        let mut resp_bytes = Vec::with_capacity(4);
        let established = accepted
            .send_response_to(&mut resp_bytes)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        let weneed_stream_transport::vless::VlessTransport::Plain(mut stream) = established.into_inner() else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unexpected encrypted transport on plain reverse accept",
            ));
        };
        // Spawn response flush + Mux worker on the Pool runtime so the listener
        // frontend task frees immediately and response bytes are ordered first.
        let pool_rt = Arc::clone(&pool.0.io_runtime);
        let pool_clone = pool.clone();
        let cancel_clone = inbound_cancel;
        Ok(PortalSession::new(pool_rt,async move {
            let policy_watch = admitted_policy
                .as_ref()
                .map(crate::connection_policy::AdmittedPolicySession::watch);
            if tokio::select! {
                biased;
                () = cancel_clone.cancelled() => true,
                () = async {
                    match &policy_watch {
                        Some(w) => w.wait_cancelled_or_expired().await,
                        None => std::future::pending().await,
                    }
                } => true,
                res = async {
                    stream.write_all(&resp_bytes).await?;
                    stream.flush().await
                } => res.is_err(),
            } {
                drop(admitted_policy);
                return;
            }
            let carrier_write_budget = matches!(body_mode, VlessBodyMode::Plain)
                .then(|| {
                    stream
                        .preferred_write_chunk()
                        .or_else(|| stream.effective_max_plaintext())
                })
                .flatten();
            let (r, w) = tokio::io::split(stream);
            let br: BoxedReadHalf = Box::pin(r);
            let bw: BoxedWriteHalf = Box::pin(w);
            let (read_half, write_half) = match body_mode {
                VlessBodyMode::Plain => (
                    WorkerReadHalf::Plain {
                        prefix: uplink_prefix,
                        prefix_off: 0,
                        io: br,
                    },
                    WorkerWriteHalf::Plain {
                        io: bw,
                        carrier_write_budget,
                    },
                ),
                VlessBodyMode::Vision { user_id } => {
                    let (uplink, downlink) =
                        weneed_stream_transport::vision_transforms::vision_direction_transforms_with_options(
                            user_id,
                            RawBypassCapability::Unavailable,
                            vision_padding,
                            false,
                        );
                    (
                        WorkerReadHalf::Vision {
                            io: br,
                            prefix: uplink_prefix,
                            uplink: Box::new(uplink),
                            fill: vec![0u8; 16 * 1024],
                            eof: false,
                        },
                        WorkerWriteHalf::Vision {
                            io: bw,
                            downlink: Box::new(downlink),
                        },
                    )
                }
            };
            pool_clone.prepare_worker(user_id, read_half, write_half, admitted_policy, cancel_clone).await;
        }))
    }

    /// Accepts an encrypted VLESS `Command::Reverse` inbound connection into its matching portal pool.
    ///
    /// # Errors
    /// Returns [`io::ErrorKind::PermissionDenied`] if the authenticated user does not match any portal pool.
    pub(crate) fn serve_encrypted<IO>(
        &self,
        inbound_tag: &str,
        decrypted: DecryptedAccept,
        halves: EncryptedServerHalves<IO>,
        admitted_policy: Option<crate::connection_policy::AdmittedPolicySession>,
        inbound_cancel: CancellationToken,
    ) -> io::Result<PortalSession>
    where
        IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let user_id = decrypted.request.authenticated().account().user_id();
        let pool = self
            .pools
            .iter()
            .find(|p| p.matches_inbound_user(inbound_tag, &user_id))
            .cloned()
            .ok_or_else(|| io::Error::new(io::ErrorKind::PermissionDenied, "unknown reverse portal user"))?;

        let (request, uplink_prefix, header_lease) = decrypted.into_parts();
        let body_mode = request.body_mode();
        let vision_padding = weneed_stream_transport::vless::vision_padding_params(request.vision_padding());
        let mut reader = halves.reader;
        let mut writer = halves.writer;
        let pool_rt = Arc::clone(&pool.0.io_runtime);
        let pool_clone = pool.clone();
        let cancel_clone = inbound_cancel;
        Ok(PortalSession::new(pool_rt,async move {
            let policy_watch = admitted_policy
                .as_ref()
                .map(crate::connection_policy::AdmittedPolicySession::watch);
            let flush_failed = tokio::select! {
                biased;
                () = async {
                    match &policy_watch {
                        Some(w) => w.wait_cancelled_or_expired().await,
                        None => std::future::pending().await,
                    }
                } => true,
                res = send_encrypted_response(&mut writer, request, None, &cancel_clone) => res.is_err(),
            };
            if flush_failed {
                drop(admitted_policy);
                return;
            }
            drop(header_lease);
            let _ = &mut reader;
            let br: BoxedReadHalf = Box::pin(reader);
            let bw: BoxedWriteHalf = Box::pin(writer);
            let (read_half, write_half) = match body_mode {
                VlessBodyMode::Plain => (
                    WorkerReadHalf::Plain {
                        prefix: uplink_prefix,
                        prefix_off: 0,
                        io: br,
                    },
                    WorkerWriteHalf::Plain {
                        io: bw,
                        carrier_write_budget: None,
                    },
                ),
                VlessBodyMode::Vision { user_id } => {
                    let (uplink, downlink) =
                        weneed_stream_transport::vision_transforms::vision_direction_transforms_with_options(
                            user_id,
                            RawBypassCapability::Unavailable,
                            vision_padding,
                            false,
                        );
                    (
                        WorkerReadHalf::Vision {
                            io: br,
                            prefix: uplink_prefix,
                            uplink: Box::new(uplink),
                            fill: vec![0u8; 16 * 1024],
                            eof: false,
                        },
                        WorkerWriteHalf::Vision {
                            io: bw,
                            downlink: Box::new(downlink),
                        },
                    )
                }
            };
            pool_clone.prepare_worker(user_id, read_half, write_half, admitted_policy, cancel_clone).await;
        }))
    }
}

#[cfg(test)]
mod lease_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vless_reverse::wire::decode_control_message;

    pub(super) fn test_portal_pool(drain_timeout_secs: u64) -> PortalPool {
        let io_rt = ReverseIoRuntime::new("test-portal-a29").unwrap();
        PortalPool(Arc::new(PortalPoolInner {
            tag: "portal-test".into(),
            inbound_tag: "vless-in".into(),
            user_keys: HashSet::from([[0x42u8; 16]]),
            digest: [0u8; 32],
            drain_timeout_secs,
            max_workers: 8,
            io_runtime: io_rt,
            ledger: Arc::new(Mutex::new(WorkerPoolLedger::new(8, 8))),
            workers: Mutex::new(HashMap::new()),
            active_notify: Notify::new(),
            drain_notify: Arc::new(DrainSignal::default()),
            shutdown_flag: AtomicBool::new(false),
        }))
    }

    #[tokio::test]
    #[allow(
        clippy::too_many_lines,
        reason = "drives live portal heartbeat loop through control session end and verifies ticker shutdown"
    )]
    async fn portal_heartbeat_stops_after_control_session_end() {
        let (portal_io, peer_io) = tokio::io::duplex(64 * 1024);
        let (_, portal_w) = tokio::io::split(portal_io);
        let (peer_r, _peer_w) = tokio::io::split(peer_io);
        let write_half = WorkerWriteHalf::Plain {
            io: Box::pin(portal_w),
            carrier_write_budget: None,
        };
        let mut peer_read = WorkerReadHalf::Plain {
            prefix: Vec::new(),
            prefix_off: 0,
            io: Box::pin(peer_r),
        };

        let ledger = Arc::new(Mutex::new(WorkerPoolLedger::new(4, 4)));
        let worker_id = {
            let mut g = ledger.lock().unwrap();
            let id = g.register_active();
            let _ = g.select_active(); // 1 active substream so worker stays open while draining
            id
        };
        let drain_notify = Arc::new(DrainSignal::default());
        let drain_enqueued = Arc::new(AtomicBool::new(false));
        let (writer_tx, writer_rx) = mpsc::channel::<MuxFrame>(WRITER_CMD_CAP);
        let write_cancel = CancellationToken::new();
        let inbound_cancel = CancellationToken::new();

        let writer_task = tokio::spawn(run_portal_worker_write_with_interval(
            worker_id,
            Arc::clone(&ledger),
            Arc::clone(&drain_notify),
            Arc::clone(&drain_enqueued),
            write_half,
            writer_rx,
            write_cancel.clone(),
            inbound_cancel,
            Duration::from_millis(25),
        ));

        // Before CONTROL_SESSION_ID sends End, heartbeats must fire periodically.
        let hb1 = tokio::time::timeout(Duration::from_secs(2), peer_read.read_mux_frame())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(hb1.session_id, CONTROL_SESSION_ID);
        assert_eq!(hb1.status, MuxStatus::Keep);
        assert_eq!(
            decode_control_message(hb1.payload.as_deref().unwrap())
                .unwrap()
                .state,
            ControlState::Active
        );

        // Transition to DRAIN and close CONTROL_SESSION_ID while 1 business substream stays open.
        writer_tx
            .send(MuxFrame {
                session_id: CONTROL_SESSION_ID,
                status: MuxStatus::Keep,
                opt: MUX_OPT_DATA,
                target: None,
                endpoints: None,
                payload: Some(encode_control_message(ControlState::Drain).unwrap()),
            })
            .await
            .unwrap();
        writer_tx
            .send(MuxFrame {
                session_id: CONTROL_SESSION_ID,
                status: MuxStatus::End,
                opt: 0,
                target: None,
                endpoints: None,
                payload: None,
            })
            .await
            .unwrap();
        ledger.lock().unwrap().begin_drain(worker_id);
        drain_enqueued.store(true, Ordering::Release);
        drain_notify.notify_waiters();

        // Drain any frames up to and including CONTROL_SESSION_ID End.
        let mut saw_drain = false;
        loop {
            let f = tokio::time::timeout(Duration::from_secs(2), peer_read.read_mux_frame())
                .await
                .unwrap()
                .unwrap();
            if f.session_id == CONTROL_SESSION_ID && f.status == MuxStatus::Keep {
                if let Some(p) = &f.payload
                    && decode_control_message(p).ok().map(|m| m.state) == Some(ControlState::Drain)
                {
                    saw_drain = true;
                }
            } else if f.session_id == CONTROL_SESSION_ID && f.status == MuxStatus::End {
                break;
            }
        }
        assert!(saw_drain);

        // Wait > 6 heartbeat intervals: ZERO frames (no heartbeats!) may arrive on closed sid=1.
        let no_more_hb =
            tokio::time::timeout(Duration::from_millis(180), peer_read.read_mux_frame()).await;
        assert!(
            no_more_hb.is_err(),
            "heartbeat continued firing after CONTROL_SESSION_ID End: {no_more_hb:?}"
        );

        // Once the last substream finishes, the draining worker closes promptly.
        assert!(ledger.lock().unwrap().substream_ended(worker_id));
        drain_notify.notify_waiters();
        tokio::time::timeout(Duration::from_secs(2), writer_task)
            .await
            .unwrap()
            .unwrap();
        assert!(write_cancel.is_cancelled());
    }

    #[tokio::test]
    async fn portal_idle_worker_closes_immediately_on_drain() {
        let pool = test_portal_pool(30);
        let (portal_io, peer_io) = tokio::io::duplex(64 * 1024);
        let (pr, pw) = tokio::io::split(portal_io);
        let (peer_r, _peer_w) = tokio::io::split(peer_io);
        let mut peer_read = WorkerReadHalf::Plain {
            prefix: Vec::new(),
            prefix_off: 0,
            io: Box::pin(peer_r),
        };
        let inbound_cancel = CancellationToken::new();
        pool.accept_worker(
            [0x42u8; 16],
            WorkerReadHalf::Plain {
                prefix: Vec::new(),
                prefix_off: 0,
                io: Box::pin(pr),
            },
            WorkerWriteHalf::Plain {
                io: Box::pin(pw),
                carrier_write_budget: None,
            },
            None,
            inbound_cancel,
        );

        // Read initial ACTIVE frame.
        let init = tokio::time::timeout(Duration::from_secs(2), peer_read.read_mux_frame())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(init.session_id, CONTROL_SESSION_ID);
        assert_eq!(init.status, MuxStatus::New);

        let worker = pool
            .0
            .workers
            .lock()
            .unwrap()
            .values()
            .next()
            .cloned()
            .unwrap();
        let started = Instant::now();
        pool.transition_worker_to_drain(&worker);

        // Peer receives DRAIN + End, then EOF immediately (NOT waiting 30s).
        let mut saw_end = false;
        loop {
            match tokio::time::timeout(Duration::from_secs(2), peer_read.read_mux_frame())
                .await
                .unwrap()
            {
                Ok(f) if f.session_id == CONTROL_SESSION_ID && f.status == MuxStatus::End => {
                    saw_end = true;
                }
                Ok(_) => {}
                Err(_) => break,
            }
        }
        assert!(saw_end);
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "idle portal worker failed to close immediately on DRAIN"
        );
        let wait_rt = Arc::clone(&pool.0.io_runtime);
        assert!(
            tokio::task::spawn_blocking(move || wait_rt.wait_idle_sync(Duration::from_secs(2)))
                .await
                .unwrap()
        );
        assert!(pool.0.workers.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn portal_runtime_drain_enforces_hard_deadline() {
        let pool = test_portal_pool(1);
        let (portal_io, peer_io) = tokio::io::duplex(64 * 1024);
        let (pr, pw) = tokio::io::split(portal_io);
        let (peer_r, _peer_w) = tokio::io::split(peer_io);
        let mut peer_read = WorkerReadHalf::Plain {
            prefix: Vec::new(),
            prefix_off: 0,
            io: Box::pin(peer_r),
        };
        let inbound_cancel = CancellationToken::new();
        pool.accept_worker(
            [0x42u8; 16],
            WorkerReadHalf::Plain {
                prefix: Vec::new(),
                prefix_off: 0,
                io: Box::pin(pr),
            },
            WorkerWriteHalf::Plain {
                io: Box::pin(pw),
                carrier_write_budget: None,
            },
            None,
            inbound_cancel,
        );

        let _ = tokio::time::timeout(Duration::from_secs(2), peer_read.read_mux_frame())
            .await
            .unwrap()
            .unwrap();

        let worker = pool
            .0
            .workers
            .lock()
            .unwrap()
            .values()
            .next()
            .cloned()
            .unwrap();
        // Hold 1 active substream open so worker cannot close immediately.
        let (picked, _) = pool.0.ledger.lock().unwrap().select_active().unwrap();
        assert_eq!(picked, worker.id);

        let started = Instant::now();
        pool.transition_worker_to_drain(&worker);

        // Drain DRAIN + End control frames, then wait for hard 1s drainTimeoutSecs EOF.
        let mut saw_end = false;
        loop {
            match tokio::time::timeout(Duration::from_secs(4), peer_read.read_mux_frame())
                .await
                .unwrap()
            {
                Ok(f) if f.session_id == CONTROL_SESSION_ID && f.status == MuxStatus::End => {
                    saw_end = true;
                }
                Ok(_) => {}
                Err(_) => break,
            }
        }
        let elapsed = started.elapsed();
        assert!(saw_end);
        assert!(
            elapsed >= Duration::from_millis(800) && elapsed < Duration::from_secs(4),
            "portal runtime drain deadline fired at unexpected elapsed={elapsed:?}"
        );
        let wait_rt = Arc::clone(&pool.0.io_runtime);
        assert!(
            tokio::task::spawn_blocking(move || wait_rt.wait_idle_sync(Duration::from_secs(2)))
                .await
                .unwrap()
        );
        assert!(pool.0.workers.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn open_substream_reselects_after_a_worker_is_cancelled() {
        let pool = test_portal_pool(2);
        let attach = || {
            let (portal, peer) = tokio::io::duplex(4096);
            let (rd, wr) = tokio::io::split(portal);
            let worker = pool.prepare_worker(
                [0x42u8; 16],
                WorkerReadHalf::Plain { prefix: Vec::new(), prefix_off: 0, io: Box::pin(rd) },
                WorkerWriteHalf::Plain {
                    io: Box::pin(wr),
                    carrier_write_budget: None,
                },
                None,
                CancellationToken::new(),
            );
            (worker, peer)
        };
        let first = attach();
        let second = attach();
        let preferred = pool.0.ledger.lock().expect("worker ledger").preferred_worker()
            .expect("preferred worker");
        let unavailable = pool.0.workers.lock().expect("workers").get(&preferred)
            .cloned().expect("chosen worker");
        unavailable.cancel.cancel();
        let target = Destination::new(
            weneed_routing_core::Network::Tcp,
            weneed_routing_core::Host::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            80,
        );
        let opened = pool.open_substream(
            &target, None, None, Instant::now() + Duration::from_secs(3), &CancellationToken::new(),
        ).await.expect("a healthy worker remains available");
        assert!(!opened.writer.same_channel(&unavailable.writer_tx));
        drop((opened, first, second));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn open_substream_wakes_without_lost_notify_when_worker_registers_concurrently() {
        for _ in 0..32 {
            let pool = test_portal_pool(2);
            let waiter_pool = pool.clone();
            let cancel = CancellationToken::new();
            let waiter_cancel = cancel.clone();
            let target = Destination::new(
                weneed_routing_core::Network::Tcp,
                weneed_routing_core::Host::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST)),
                80,
            );
            let opener = tokio::spawn(async move {
                waiter_pool
                    .open_substream(
                        &target,
                        None,
                        None,
                        Instant::now() + Duration::from_secs(3),
                        &waiter_cancel,
                    )
                    .await
            });

            let (portal_io, peer_io) = tokio::io::duplex(16 * 1024);
            let (pr, pw) = tokio::io::split(portal_io);
            let inbound_cancel = CancellationToken::new();
            pool.accept_worker(
                [0x42u8; 16],
                WorkerReadHalf::Plain {
                    prefix: Vec::new(),
                    prefix_off: 0,
                    io: Box::pin(pr),
                },
                WorkerWriteHalf::Plain {
                    io: Box::pin(pw),
                    carrier_write_budget: None,
                },
                None,
                inbound_cancel.clone(),
            );

            let res = tokio::time::timeout(Duration::from_secs(2), opener)
                .await
                .expect("open_substream must not miss active_notify wakeup")
                .unwrap();
            if let Err(err) = &res {
                panic!("open_substream failed: {err:?}");
            }
            drop(res);
            drop(peer_io);
            inbound_cancel.cancel();
            cancel.cancel();
            let wait_rt = Arc::clone(&pool.0.io_runtime);
            assert!(
                tokio::task::spawn_blocking(move || wait_rt.wait_idle_sync(Duration::from_secs(2)))
                    .await
                    .unwrap()
            );
        }
    }

    struct PortalStallingWriteIo {
        allow_first_bytes: usize,
        written: Arc<std::sync::atomic::AtomicUsize>,
        stalled: Arc<tokio::sync::Notify>,
        flush_called: Arc<AtomicBool>,
        shutdown_called: Arc<AtomicBool>,
    }

    impl tokio::io::AsyncWrite for PortalStallingWriteIo {
        fn poll_write(
            mut self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<io::Result<usize>> {
            if self.allow_first_bytes > 0 {
                let take = buf.len().min(self.allow_first_bytes);
                self.allow_first_bytes -= take;
                self.written.fetch_add(take, Ordering::AcqRel);
                return std::task::Poll::Ready(Ok(take));
            }
            self.stalled.notify_waiters();
            std::task::Poll::Pending
        }

        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            self.flush_called.store(true, Ordering::Release);
            std::task::Poll::Pending
        }

        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            self.shutdown_called.store(true, Ordering::Release);
            std::task::Poll::Pending
        }
    }

    struct PortalCancelAfterFirstWriteIo {
        writes_completed: Arc<std::sync::atomic::AtomicUsize>,
        cancel: CancellationToken,
        flush_count: Arc<std::sync::atomic::AtomicUsize>,
        shutdown_called: Arc<AtomicBool>,
    }

    impl tokio::io::AsyncWrite for PortalCancelAfterFirstWriteIo {
        fn poll_write(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<io::Result<usize>> {
            let prev = self.writes_completed.fetch_add(1, Ordering::AcqRel);
            if prev == 0 {
                self.cancel.cancel();
            }
            std::task::Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            let prev = self.flush_count.fetch_add(1, Ordering::AcqRel);
            if prev == 0 {
                // Allow frame 1's write_all_raw flush so control reaches loop top with pending_frame.
                std::task::Poll::Ready(Ok(()))
            } else {
                std::task::Poll::Pending
            }
        }

        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            self.shutdown_called.store(true, Ordering::Release);
            std::task::Poll::Pending
        }
    }

    struct PortalFailingWriteIo {
        flush_called: Arc<AtomicBool>,
        shutdown_called: Arc<AtomicBool>,
    }

    impl tokio::io::AsyncWrite for PortalFailingWriteIo {
        fn poll_write(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            _buf: &[u8],
        ) -> std::task::Poll<io::Result<usize>> {
            std::task::Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "simulated write failure",
            )))
        }

        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            self.flush_called.store(true, Ordering::Release);
            std::task::Poll::Pending
        }

        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            self.shutdown_called.store(true, Ordering::Release);
            std::task::Poll::Pending
        }
    }

    struct PortalStallingShutdownIo {
        shutdown_entered: Arc<Notify>,
    }

    impl tokio::io::AsyncWrite for PortalStallingShutdownIo {
        fn poll_write(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<io::Result<usize>> {
            std::task::Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }

        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            self.shutdown_entered.notify_waiters();
            std::task::Poll::Pending
        }
    }

    struct PortalWriteGate {
        state: Mutex<(bool, Option<std::task::Waker>)>,
        paused: Notify,
    }

    impl PortalWriteGate {
        fn new(open: bool) -> Arc<Self> {
            Arc::new(Self {
                state: Mutex::new((open, None)),
                paused: Notify::new(),
            })
        }

        fn close(&self) {
            self.state.lock().expect("gate").0 = false;
        }

        fn open(&self) {
            let waker = {
                let mut g = self.state.lock().expect("gate");
                g.0 = true;
                g.1.take()
            };
            if let Some(w) = waker {
                w.wake();
            }
        }
    }

    struct PortalGatedWriteIo<W> {
        inner: W,
        gate: Arc<PortalWriteGate>,
    }

    impl<W: AsyncWrite + Unpin> AsyncWrite for PortalGatedWriteIo<W> {
        fn poll_write(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<io::Result<usize>> {
            {
                let mut g = self.gate.state.lock().expect("gate");
                if !g.0 {
                    g.1 = Some(cx.waker().clone());
                    drop(g);
                    self.gate.paused.notify_waiters();
                    return std::task::Poll::Pending;
                }
            }
            std::pin::Pin::new(&mut self.inner).poll_write(cx, buf)
        }

        fn poll_flush(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            std::pin::Pin::new(&mut self.inner).poll_flush(cx)
        }

        fn poll_shutdown(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    fn make_portal_large_frame(sid: u16, fill: u8) -> MuxFrame {
        MuxFrame {
            session_id: sid,
            status: MuxStatus::Keep,
            opt: MUX_OPT_DATA,
            target: None,
            endpoints: None,
            payload: Some(vec![fill; 6_000]),
        }
    }

    #[tokio::test]
    async fn portal_write_loop_honors_cancel_with_pending_frames_backpressure_and_graceful_drain() {
        // Sub-case A: continuous uncoalesceable frames keep `pending_frame` populated;
        // inbound_cancel must stop immediately after the first write AND skip flush/shutdown.
        let ledger = Arc::new(Mutex::new(WorkerPoolLedger::new(2, 2)));
        let wid = ledger.lock().expect("ledger").register_connecting();
        assert!(ledger.lock().expect("ledger").mark_active(wid));
        let drain_notify = Arc::new(DrainSignal::default());
        let drain_enqueued = Arc::new(AtomicBool::new(false));
        let write_cancel = CancellationToken::new();
        let inbound_cancel = CancellationToken::new();
        let writes_completed = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let flush_count_a = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let shutdown_called_a = Arc::new(AtomicBool::new(false));
        let (tx, rx) = mpsc::channel::<MuxFrame>(16);
        for i in 1..=8_u8 {
            tx.try_send(make_portal_large_frame(u16::from(i), i))
                .expect("enqueue frame");
        }
        let write_half = WorkerWriteHalf::Plain {
            io: Box::pin(PortalCancelAfterFirstWriteIo {
                writes_completed: Arc::clone(&writes_completed),
                cancel: inbound_cancel.clone(),
                flush_count: Arc::clone(&flush_count_a),
                shutdown_called: Arc::clone(&shutdown_called_a),
            }),
            carrier_write_budget: Some(10_000),
        };
        tokio::time::timeout(
            Duration::from_secs(2),
            run_portal_worker_write_with_interval(
                wid,
                Arc::clone(&ledger),
                Arc::clone(&drain_notify),
                Arc::clone(&drain_enqueued),
                write_half,
                rx,
                write_cancel.clone(),
                inbound_cancel.clone(),
                Duration::from_secs(60),
            ),
        )
        .await
        .expect("portal write loop must exit promptly on inbound_cancel with pending_frame");
        assert_eq!(
            writes_completed.load(Ordering::Acquire),
            1,
            "portal write loop must stop before draining pending_frame after cancellation"
        );
        assert!(
            flush_count_a.load(Ordering::Acquire) <= 1 && !shutdown_called_a.load(Ordering::Acquire),
            "top-of-loop forced cancel must skip graceful shutdown flush/shutdown"
        );
        assert!(write_cancel.is_cancelled());

        // Sub-case B: forced write_cancel during stalled mid-frame write aborts without flush/shutdown.
        let written = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let stalled = Arc::new(tokio::sync::Notify::new());
        let flush_called = Arc::new(AtomicBool::new(false));
        let shutdown_called = Arc::new(AtomicBool::new(false));
        let stalled_wait = stalled.notified();
        tokio::pin!(stalled_wait);
        stalled_wait.as_mut().enable();

        let write_cancel_b = CancellationToken::new();
        let inbound_cancel_b = CancellationToken::new();
        let (tx_b, rx_b) = mpsc::channel::<MuxFrame>(4);
        tx_b.try_send(make_portal_large_frame(1, 0xaa))
            .expect("enqueue frame");
        let write_half_b = WorkerWriteHalf::Plain {
            io: Box::pin(PortalStallingWriteIo {
                allow_first_bytes: 24,
                written: Arc::clone(&written),
                stalled: Arc::clone(&stalled),
                flush_called: Arc::clone(&flush_called),
                shutdown_called: Arc::clone(&shutdown_called),
            }),
            carrier_write_budget: Some(16_384),
        };
        let handle_b = tokio::spawn(run_portal_worker_write_with_interval(
            wid,
            Arc::clone(&ledger),
            Arc::clone(&drain_notify),
            Arc::clone(&drain_enqueued),
            write_half_b,
            rx_b,
            write_cancel_b.clone(),
            inbound_cancel_b,
            Duration::from_secs(60),
        ));
        tokio::time::timeout(Duration::from_secs(2), stalled_wait)
            .await
            .expect("stalling portal IO must be reached");
        assert_eq!(written.load(Ordering::Acquire), 24);
        write_cancel_b.cancel();
        tokio::time::timeout(Duration::from_secs(2), handle_b)
            .await
            .expect("stalled portal write must abort immediately on write_cancel")
            .expect("portal write task join");
        assert!(
            !flush_called.load(Ordering::Acquire) && !shutdown_called.load(Ordering::Acquire),
            "aborted mid-frame portal write must skip graceful flush/shutdown"
        );

        // Sub-case C: underlying I/O error skips flush/shutdown instead of flushing damaged stream.
        let flush_called_err = Arc::new(AtomicBool::new(false));
        let shutdown_called_err = Arc::new(AtomicBool::new(false));
        let (tx_err, rx_err) = mpsc::channel::<MuxFrame>(4);
        tx_err
            .try_send(make_portal_large_frame(1, 0xee))
            .expect("enqueue frame");
        let write_half_err = WorkerWriteHalf::Plain {
            io: Box::pin(PortalFailingWriteIo {
                flush_called: Arc::clone(&flush_called_err),
                shutdown_called: Arc::clone(&shutdown_called_err),
            }),
            carrier_write_budget: Some(16_384),
        };
        tokio::time::timeout(
            Duration::from_secs(2),
            run_portal_worker_write_with_interval(
                wid,
                Arc::clone(&ledger),
                Arc::clone(&drain_notify),
                Arc::clone(&drain_enqueued),
                write_half_err,
                rx_err,
                CancellationToken::new(),
                CancellationToken::new(),
                Duration::from_secs(60),
            ),
        )
        .await
        .expect("portal write loop must exit promptly on write I/O error");
        assert!(
            !flush_called_err.load(Ordering::Acquire) && !shutdown_called_err.load(Ordering::Acquire),
            "write I/O error must skip graceful flush/shutdown"
        );

        // Sub-case D: forced cancel interrupts a stalled graceful shutdown promptly.
        let shutdown_entered = Arc::new(Notify::new());
        let shutdown_wait = shutdown_entered.notified();
        tokio::pin!(shutdown_wait);
        shutdown_wait.as_mut().enable();
        let write_cancel_d = CancellationToken::new();
        let (tx_d, rx_d) = mpsc::channel::<MuxFrame>(4);
        drop(tx_d);
        let write_half_d = WorkerWriteHalf::Plain {
            io: Box::pin(PortalStallingShutdownIo {
                shutdown_entered: Arc::clone(&shutdown_entered),
            }),
            carrier_write_budget: None,
        };
        let handle_d = tokio::spawn(run_portal_worker_write_with_interval(
            wid,
            Arc::clone(&ledger),
            Arc::clone(&drain_notify),
            Arc::clone(&drain_enqueued),
            write_half_d,
            rx_d,
            write_cancel_d.clone(),
            CancellationToken::new(),
            Duration::from_secs(60),
        ));
        tokio::time::timeout(Duration::from_secs(2), shutdown_wait)
            .await
            .expect("normal drain must reach graceful shutdown");
        write_cancel_d.cancel();
        tokio::time::timeout(Duration::from_secs(2), handle_d)
            .await
            .expect("forced cancel must interrupt stalled graceful shutdown promptly")
            .expect("stalled shutdown join");

        // Sub-case E: graceful draining delivers all queued frames intact without truncation.
        let ledger_c = Arc::new(Mutex::new(WorkerPoolLedger::new(2, 2)));
        let wid_c = ledger_c.lock().expect("ledger").register_connecting();
        assert!(ledger_c.lock().expect("ledger").mark_active(wid_c));
        let transition = ledger_c.lock().expect("ledger").begin_drain(wid_c);
        assert!(transition.transitioned);
        assert!(ledger_c.lock().expect("ledger").is_draining_idle(wid_c));
        let drain_notify_c = Arc::new(DrainSignal::default());
        let drain_enqueued_c = Arc::new(AtomicBool::new(true));
        let (portal_io, peer_io) = tokio::io::duplex(256 * 1024);
        let (_, pw) = tokio::io::split(portal_io);
        let (peer_r, _) = tokio::io::split(peer_io);
        let mut peer_read = WorkerReadHalf::Plain {
            prefix: Vec::new(),
            prefix_off: 0,
            io: Box::pin(peer_r),
        };
        let (tx_c, rx_c) = mpsc::channel::<MuxFrame>(8);
        for i in 1..=3_u8 {
            tx_c.try_send(make_portal_large_frame(u16::from(i), i * 10))
                .expect("enqueue draining frame");
        }
        tx_c.try_send(MuxFrame {
            session_id: CONTROL_SESSION_ID,
            status: MuxStatus::End,
            opt: 0,
            target: None,
            endpoints: None,
            payload: None,
        })
        .expect("enqueue control end");
        let write_half_c = WorkerWriteHalf::Plain {
            io: Box::pin(pw),
            carrier_write_budget: Some(10_000),
        };
        let writer_c = tokio::spawn(run_portal_worker_write_with_interval(
            wid_c,
            ledger_c,
            drain_notify_c,
            drain_enqueued_c,
            write_half_c,
            rx_c,
            CancellationToken::new(),
            CancellationToken::new(),
            Duration::from_secs(60),
        ));
        let mut received_frames = Vec::new();
        while let Ok(frame) =
            tokio::time::timeout(Duration::from_secs(2), peer_read.read_mux_frame())
                .await
                .expect("read draining frame")
        {
            received_frames.push(frame);
        }
        writer_c.await.expect("graceful drain task join");
        assert_eq!(received_frames.len(), 4);
        for (idx, frame) in received_frames.iter().take(3).enumerate() {
            let fill_idx = u8::try_from(idx + 1).expect("fill_idx");
            assert_eq!(frame.session_id, u16::from(fill_idx));
            assert_eq!(frame.payload.as_deref().map(<[u8]>::len), Some(6_000));
            assert!(
                frame
                    .payload
                    .as_deref()
                    .expect("payload")
                    .iter()
                    .all(|&b| b == fill_idx * 10)
            );
        }
        assert_eq!(received_frames[3].session_id, CONTROL_SESSION_ID);
        assert_eq!(received_frames[3].status, MuxStatus::End);
    }

    #[tokio::test]
    async fn portal_begin_finish_shutdown_drains_queued_frames_and_bounds_stalled_workers() {
        // Part 1: real begin_shutdown -> finish_shutdown must wait for queued final business
        // frames and substream End to flush after active_substreams drops to 0.
        let pool = test_portal_pool(10);
        let gate = PortalWriteGate::new(true);
        let (portal_io, peer_io) = tokio::io::duplex(256 * 1024);
        let (pr, pw) = tokio::io::split(portal_io);
        let (peer_r, _peer_w) = tokio::io::split(peer_io);
        let mut peer_read = WorkerReadHalf::Plain {
            prefix: Vec::new(),
            prefix_off: 0,
            io: Box::pin(peer_r),
        };
        let inbound_cancel = CancellationToken::new();
        pool.accept_worker(
            [0x42u8; 16],
            WorkerReadHalf::Plain {
                prefix: Vec::new(),
                prefix_off: 0,
                io: Box::pin(pr),
            },
            WorkerWriteHalf::Plain {
                io: Box::pin(PortalGatedWriteIo {
                    inner: pw,
                    gate: Arc::clone(&gate),
                }),
                carrier_write_budget: Some(16_384),
            },
            None,
            inbound_cancel,
        );

        // Drain initial control New frame so worker is live.
        let ctrl_new = tokio::time::timeout(Duration::from_secs(5), peer_read.read_mux_frame())
            .await
            .expect("ctrl new timeout")
            .expect("ctrl new frame");
        assert_eq!(ctrl_new.session_id, CONTROL_SESSION_ID);
        assert_eq!(ctrl_new.status, MuxStatus::New);

        let target = Destination::new(
            weneed_routing_core::Network::Tcp,
            weneed_routing_core::Host::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            8080,
        );
        let opened = pool
            .open_substream(
                &target,
                None,
                None,
                Instant::now() + Duration::from_secs(5),
                &CancellationToken::new(),
            )
            .await
            .expect("open substream");
        let sub_sid = opened.id;
        let sub_new = tokio::time::timeout(Duration::from_secs(5), peer_read.read_mux_frame())
            .await
            .expect("sub new timeout")
            .expect("sub new frame");
        assert_eq!(sub_new.session_id, sub_sid);
        assert_eq!(sub_new.status, MuxStatus::New);

        // Pause the underlying writer, then enqueue final business payloads, initiate shutdown,
        // and close the substream so active_substreams drops to 0 while frames remain queued.
        let paused_wait = gate.paused.notified();
        tokio::pin!(paused_wait);
        paused_wait.as_mut().enable();
        gate.close();

        let payloads: [&[u8]; 3] = [b"final-chunk-1", b"final-chunk-2", b"final-chunk-3"];
        for p in payloads {
            opened
                .writer
                .send(MuxFrame {
                    session_id: sub_sid,
                    status: MuxStatus::Keep,
                    opt: MUX_OPT_DATA,
                    target: None,
                    endpoints: None,
                    payload: Some(p.to_vec()),
                })
                .await
                .expect("enqueue business payload");
        }
        pool.begin_shutdown();
        // Emitting substream End decrements active_substreams to 0 while writer is still gated.
        opened.closer.emit_end();
        drop(opened);

        tokio::time::timeout(Duration::from_secs(5), paused_wait)
            .await
            .expect("gated writer must pause on queued drain frames");
        assert!(
            !pool
                .0
                .ledger
                .lock()
                .expect("ledger")
                .has_any_draining_with_active(),
            "active_substreams must already be 0 while queued frames are still blocked"
        );
        assert!(
            pool.0.ledger.lock().expect("ledger").has_any_draining(),
            "draining worker must remain tracked until queued writes finish"
        );

        let pool_finish = pool.clone();
        let finish_task = tokio::task::spawn_blocking(move || {
            pool_finish.finish_shutdown(CloseBudget {
                start: Instant::now(),
                limit: Duration::from_secs(30),
                trigger: DrainTrigger::Reload {
                    reload_drain_secs: 30,
                },
            })
        });

        pool.0.drain_notify.wait_for_drain_waiter().await;
        assert!(!finish_task.is_finished(), "worker still has a gated write");
        gate.open();

        let mut received_data = Vec::new();
        let mut saw_sub_end = false;
        let mut saw_ctrl_end = false;
        while let Ok(frame) =
            tokio::time::timeout(Duration::from_secs(5), peer_read.read_mux_frame())
                .await
                .expect("peer read timeout")
        {
            if frame.session_id == sub_sid {
                match frame.status {
                    MuxStatus::Keep => {
                        if let Some(p) = frame.payload {
                            received_data.extend_from_slice(&p);
                        }
                    }
                    MuxStatus::End => saw_sub_end = true,
                    _ => {}
                }
            } else if frame.session_id == CONTROL_SESSION_ID && frame.status == MuxStatus::End {
                saw_ctrl_end = true;
            }
        }
        let report = tokio::time::timeout(Duration::from_secs(5), finish_task)
            .await
            .expect("finish_shutdown join timeout")
            .expect("finish_shutdown join");
        assert!(report.clean(), "expected clean shutdown report: {report:?}");
        assert_eq!(
            received_data,
            b"final-chunk-1final-chunk-2final-chunk-3",
            "normal begin_shutdown->finish_shutdown must not drop queued business frames"
        );
        assert!(saw_sub_end, "substream End must be delivered during normal drain");
        assert!(saw_ctrl_end, "control End must be delivered during normal drain");

        // Part 2: permanently backpressured writer exceeding close budget is force-cancelled and
        // aborts promptly without stalling inside flush/shutdown.
        let pool2 = test_portal_pool(1);
        let written2 = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let stalled2 = Arc::new(Notify::new());
        let flush2 = Arc::new(AtomicBool::new(false));
        let shutdown2 = Arc::new(AtomicBool::new(false));
        let stalled2_wait = stalled2.notified();
        tokio::pin!(stalled2_wait);
        stalled2_wait.as_mut().enable();
        let (portal_r2, _peer_w2) = tokio::io::duplex(4096);
        pool2.accept_worker(
            [0x42u8; 16],
            WorkerReadHalf::Plain {
                prefix: Vec::new(),
                prefix_off: 0,
                io: Box::pin(portal_r2),
            },
            WorkerWriteHalf::Plain {
                io: Box::pin(PortalStallingWriteIo {
                    allow_first_bytes: 8,
                    written: Arc::clone(&written2),
                    stalled: Arc::clone(&stalled2),
                    flush_called: Arc::clone(&flush2),
                    shutdown_called: Arc::clone(&shutdown2),
                }),
                carrier_write_budget: Some(16_384),
            },
            None,
            CancellationToken::new(),
        );
        tokio::time::timeout(Duration::from_secs(5), stalled2_wait)
            .await
            .expect("stalled worker must block on backpressured write");

        pool2.begin_shutdown();
        let report2 = tokio::time::timeout(
            Duration::from_secs(8),
            tokio::task::spawn_blocking(move || {
                pool2.finish_shutdown(CloseBudget {
                    start: Instant::now(),
                    limit: Duration::from_secs(5),
                    trigger: DrainTrigger::Reload {
                        reload_drain_secs: 1,
                    },
                })
            }),
        )
        .await
        .expect("budget-exhausted finish_shutdown must return promptly")
        .expect("finish_shutdown join");
        assert!(report2.clean(), "forced abort on exhausted budget must reap cleanly: {report2:?}");
        assert!(
            !flush2.load(Ordering::Acquire) && !shutdown2.load(Ordering::Acquire),
            "forced cancellation on exhausted drain budget must skip flush/shutdown"
        );
    }
}

