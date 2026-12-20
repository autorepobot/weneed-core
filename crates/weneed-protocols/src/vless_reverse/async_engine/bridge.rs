// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{Notify, Semaphore, mpsc};
use weneed_config_adapter::NativeVlessReverseInboundPlan;
use weneed_reality_server_flight::CancellationToken;
#[cfg(feature = "udp-relay")]
use weneed_routing_core::Destination;
use weneed_routing_core::Host;

use crate::native_socks_transport::{
    NativeDispatch, NativeFrontendReport, NativeTcpDispatcher, NativeUploadReady,
};
use crate::socks_async_session::{AsyncSocksSessionEvent, AsyncSocksSessionObserver};
use crate::socks_handshake::{PendingSocksConnect, SocksConnectHost, SocksReplyVersion};
use crate::socks_raw_async_session::{AsyncRawSocksSessionReport, RawUploadReady};
#[cfg(feature = "udp-relay")]
use crate::udp_hooks::UdpDispatcher;
use crate::vless_raw_io::{RawReader, RawWriter};
use crate::vless_raw_native::RawEndpoint;

use super::super::ledger::{
    DrainTrigger, WorkerPoolLedger, WorkerState, effective_drain_timeout,
};
use super::super::wire::{
    BRIDGE_CONTROL_INACTIVITY_TIMEOUT, ControlState, MAX_MUX_TCP_CHUNK, MUX_OPT_DATA,
    MUX_OPT_ERROR, MuxFrame, MuxNet, MuxSourcePair, MuxStatus, MuxTarget, decode_control_message,
};
use super::runtime::{CloseBudget, DrainSignal, ReverseIoRuntime, ReverseShutdown};
use super::streams::{
    SUBSTREAM_CHANNEL_CAP, WRITER_CMD_CAP, WorkerReadHalf, WorkerWriteHalf, WriteLoopExit,
    reverse_pair_payload_cap,
};

mod dial;
#[cfg(test)]
mod drain_read_tests;

type ReadSubMap = Arc<Mutex<HashMap<u16, mpsc::Sender<Vec<u8>>>>>;

fn send_mux_end(writer_tx: &mpsc::Sender<MuxFrame>, session_id: u16, opt: u8) {
    let _ = writer_tx.try_send(MuxFrame {
        session_id,
        status: MuxStatus::End,
        opt,
        target: None,
        endpoints: None,
        payload: None,
    });
}

pub struct BridgeDispatchTargets {
    pub dispatcher: Arc<dyn NativeTcpDispatcher<Session = RawUploadReady>>,
    pub registry: Arc<crate::vless_raw_state::RawRegistry>,
    #[cfg(feature = "udp-relay")]
    pub udp_dispatcher: Option<Arc<dyn UdpDispatcher>>,
    pub inbound: Arc<weneed_routing_core::InboundIdentity>,
    pub stats: crate::stats_hooks::DynStatsCollector,
    pub policy_enforcer: Arc<crate::PolicyEnforcer>,
    pub outbound_tags: Arc<[Box<str>]>,
    pub establishment_timeout: Duration,
}

/// Captured under one read lock so a worker never dials one generation
/// with the policy or dispatchers of another.
pub(super) struct BridgeGeneration {
    endpoint: Arc<RawEndpoint>,
    targets: Arc<BridgeDispatchTargets>,
}

impl BridgeGeneration {
    pub(super) fn new(endpoint: Arc<RawEndpoint>, targets: BridgeDispatchTargets) -> Self {
        Self { endpoint, targets: Arc::new(targets) }
    }
}

pub(super) struct BridgeWorkerHandle {
    pub(super) cancel: CancellationToken,
}

pub(super) struct BridgePoolInner {
    pub(super) digest: [u8; 32],
    pub(super) plan: NativeVlessReverseInboundPlan,
    pub(super) drain_timeout_secs: u64,
    pub(super) io_runtime: Arc<ReverseIoRuntime>,
    generation: RwLock<BridgeGeneration>,
    pub(super) pool_authority: crate::NetworkAuthority,
    pub(super) ledger: Arc<Mutex<WorkerPoolLedger>>,
    pub(super) workers: Mutex<HashMap<u64, BridgeWorkerHandle>>,
    pub(super) dial_semaphore: Arc<Semaphore>,
    pub(super) dial_notify: Notify,
    pub(super) drain_notify: Arc<DrainSignal>,
    shutdown: CancellationToken,
    pub(super) backoff_ms: AtomicU64,
    pub(super) control_inactivity_timeout: Duration,
}

#[derive(Clone)]
pub struct BridgePool(pub(super) Arc<BridgePoolInner>);

pub(super) struct NullSubstreamObserver;

impl AsyncSocksSessionObserver for NullSubstreamObserver {
    fn core_session_id(&self) -> Option<usize> {
        None
    }
    fn observe(&self, _event: AsyncSocksSessionEvent, _at: Instant) {}
}

pub(super) type ReserveFuture = Pin<
    Box<
        dyn std::future::Future<
                Output = Result<mpsc::OwnedPermit<MuxFrame>, mpsc::error::SendError<()>>,
            > + Send,
    >,
>;

pub(super) struct BridgeTcpWriteHalf {
    pub(super) session_id: u16,
    pub(super) writer_tx: mpsc::Sender<MuxFrame>,
    pub(super) reserve_fut: Option<ReserveFuture>,
    pub(super) ended: Arc<AtomicBool>,
    pub(super) pair_payload_cap: Option<usize>,
}

impl BridgeTcpWriteHalf {
    pub(super) const fn preferred_write_chunk(&self) -> Option<usize> {
        self.pair_payload_cap
    }

    pub(super) fn send_end(&self) {
        if !self.ended.swap(true, Ordering::AcqRel) {
            let _ = self.writer_tx.try_send(MuxFrame {
                session_id: self.session_id,
                status: MuxStatus::End,
                opt: 0,
                target: None,
                endpoints: None,
                payload: None,
            });
        }
    }
}

impl AsyncWrite for BridgeTcpWriteHalf {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        let this = self.get_mut();
        let take = buf.len().min(MAX_MUX_TCP_CHUNK);
        if take == 0 {
            return std::task::Poll::Ready(Ok(0));
        }
        let Some(payload) = buf.get(..take) else {
            return std::task::Poll::Ready(Ok(0));
        };
        if this.reserve_fut.is_none()
            && buf.len() > MAX_MUX_TCP_CHUNK
            && this
                .pair_payload_cap
                .is_some_and(|cap| buf.len() <= cap)
            && let Ok(first_permit) = this.writer_tx.clone().try_reserve_owned()
        {
            if let Ok(second_permit) = this.writer_tx.clone().try_reserve_owned() {
                let first_len = buf.len().div_ceil(2);
                if let (Some(first), Some(second)) = (buf.get(..first_len), buf.get(first_len..)) {
                    let _ = first_permit.send(MuxFrame {
                        session_id: this.session_id,
                        status: MuxStatus::Keep,
                        opt: MUX_OPT_DATA,
                        target: None,
                        endpoints: None,
                        payload: Some(first.to_vec()),
                    });
                    let _ = second_permit.send(MuxFrame {
                        session_id: this.session_id,
                        status: MuxStatus::Keep,
                        opt: MUX_OPT_DATA,
                        target: None,
                        endpoints: None,
                        payload: Some(second.to_vec()),
                    });
                    return std::task::Poll::Ready(Ok(buf.len()));
                }
            }
            let _ = first_permit.send(MuxFrame {
                session_id: this.session_id,
                status: MuxStatus::Keep,
                opt: MUX_OPT_DATA,
                target: None,
                endpoints: None,
                payload: Some(payload.to_vec()),
            });
            return std::task::Poll::Ready(Ok(take));
        }
        if this.reserve_fut.is_none() {
            match this.writer_tx.clone().try_reserve_owned() {
                Ok(permit) => {
                    let _ = permit.send(MuxFrame {
                        session_id: this.session_id,
                        status: MuxStatus::Keep,
                        opt: MUX_OPT_DATA,
                        target: None,
                        endpoints: None,
                        payload: Some(payload.to_vec()),
                    });
                    return std::task::Poll::Ready(Ok(take));
                }
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    return std::task::Poll::Ready(Err(io::Error::from(
                        io::ErrorKind::BrokenPipe,
                    )));
                }
                Err(mpsc::error::TrySendError::Full(_)) => {}
            }
        }
        let fut = this
            .reserve_fut
            .get_or_insert_with(|| Box::pin(this.writer_tx.clone().reserve_owned()));
        match fut.as_mut().poll(cx) {
            std::task::Poll::Pending => std::task::Poll::Pending,
            std::task::Poll::Ready(Ok(permit)) => {
                this.reserve_fut = None;
                let _ = permit.send(MuxFrame {
                    session_id: this.session_id,
                    status: MuxStatus::Keep,
                    opt: MUX_OPT_DATA,
                    target: None,
                    endpoints: None,
                    payload: Some(payload.to_vec()),
                });
                std::task::Poll::Ready(Ok(take))
            }
            std::task::Poll::Ready(Err(_)) => {
                this.reserve_fut = None;
                std::task::Poll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe)))
            }
        }
    }

    fn poll_flush(
        self: Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        self: Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        self.send_end();
        std::task::Poll::Ready(Ok(()))
    }
}

impl Drop for BridgeTcpWriteHalf {
    fn drop(&mut self) {
        self.send_end();
    }
}

pub(super) struct BridgeTcpReadHalf {
    pub(super) rx: mpsc::Receiver<Vec<u8>>,
    pub(super) buf: Vec<u8>,
    pub(super) off: usize,
    pub(super) eof: bool,
}

impl AsyncRead for BridgeTcpReadHalf {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        out: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.eof {
            return std::task::Poll::Ready(Ok(()));
        }
        loop {
            if let Some(avail) = this.buf.get(this.off..).filter(|s| !s.is_empty()) {
                let take = avail.len().min(out.remaining());
                if let Some(chunk) = avail.get(..take) {
                    out.put_slice(chunk);
                }
                this.off += take;
                if this.off >= this.buf.len() {
                    this.off = 0;
                    this.buf.clear();
                }
                return std::task::Poll::Ready(Ok(()));
            }
            match this.rx.poll_recv(cx) {
                std::task::Poll::Pending => return std::task::Poll::Pending,
                std::task::Poll::Ready(None) => {
                    this.eof = true;
                    return std::task::Poll::Ready(Ok(()));
                }
                std::task::Poll::Ready(Some(data)) => {
                    if !data.is_empty() {
                        this.buf = data;
                        this.off = 0;
                    }
                }
            }
        }
    }
}

impl BridgePool {
    pub(super) fn new(
        digest: [u8; 32],
        plan: NativeVlessReverseInboundPlan,
        io_runtime: Arc<ReverseIoRuntime>,
        generation: BridgeGeneration,
        pool_authority: crate::NetworkAuthority,
    ) -> Self {
        let min_workers = usize::try_from(plan.min_workers()).unwrap_or(1);
        let max_draining = usize::try_from(plan.max_draining_workers()).unwrap_or(8);
        let dial_concurrency = min_workers.clamp(1, 4);
        let base_ms = plan.reconnect_interval_secs().saturating_mul(1000).clamp(100, 30_000);
        Self(Arc::new(BridgePoolInner {
            digest,
            drain_timeout_secs: plan.drain_timeout_secs(),
            plan,
            io_runtime,
            generation: RwLock::new(generation),
            pool_authority,
            ledger: Arc::new(Mutex::new(WorkerPoolLedger::new(
                min_workers,
                max_draining,
            ))),
            workers: Mutex::new(HashMap::new()),
            dial_semaphore: Arc::new(Semaphore::new(dial_concurrency)),
            dial_notify: Notify::new(),
            drain_notify: Arc::new(DrainSignal::default()),
            shutdown: CancellationToken::new(),
            backoff_ms: AtomicU64::new(base_ms),
            control_inactivity_timeout: BRIDGE_CONTROL_INACTIVITY_TIMEOUT,
        }))
    }

    pub(super) async fn run_worker(
        &self,
        worker_id: u64,
        worker_cancel: CancellationToken,
        reader: RawReader,
        writer: RawWriter,
    ) {
        let read_half = WorkerReadHalf::ClientRaw {
            reader: Box::new(reader),
            buf: Vec::new(),
            off: 0,
        };
        let carrier_write_budget = writer
            .preferred_write_chunk()
            .or_else(|| writer.effective_max_plaintext());
        let pair_payload_cap = reverse_pair_payload_cap(carrier_write_budget);
        let write_half = WorkerWriteHalf::ClientRaw {
            writer,
            carrier_write_budget,
        };
        let (writer_tx, writer_rx) = mpsc::channel::<MuxFrame>(WRITER_CMD_CAP);
        let substreams: Arc<Mutex<HashMap<u16, mpsc::Sender<Vec<u8>>>>> =
            Arc::new(Mutex::new(HashMap::new()));

        let read_task = self.run_bridge_read_loop(
            worker_id,
            read_half,
            Arc::clone(&substreams),
            writer_tx,
            pair_payload_cap,
            worker_cancel.clone(),
        );
        let write_task = run_bridge_write_loop(write_half, writer_rx, worker_cancel);

        tokio::join!(read_task, write_task);
        substreams
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
    }

    fn is_worker_draining(&self, worker_id: u64) -> bool {
        matches!(
            self.0
                .ledger
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .state_of(worker_id),
            Some(WorkerState::DrainPending | WorkerState::Draining)
        )
    }

    fn is_worker_draining_idle(&self, worker_id: u64) -> bool {
        self.0
            .ledger
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_draining_idle(worker_id)
    }

    fn runtime_drain_deadline(&self, worker_id: u64) -> Option<Instant> {
        let runtime_budget =
            effective_drain_timeout(self.0.drain_timeout_secs, DrainTrigger::Runtime);
        if runtime_budget.is_zero() {
            return None;
        }
        let started = self
            .0
            .ledger
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .drain_started_at(worker_id)
            .unwrap_or_else(Instant::now);
        started.checked_add(runtime_budget)
    }

    async fn run_bridge_read_loop(
        &self,
        worker_id: u64,
        mut read_half: WorkerReadHalf,
        read_subs: Arc<Mutex<HashMap<u16, mpsc::Sender<Vec<u8>>>>>,
        read_tx: mpsc::Sender<MuxFrame>,
        pair_payload_cap: Option<usize>,
        read_cancel: CancellationToken,
    ) {
        let last_ctrl = Mutex::new(Instant::now());
        let control_sid = AtomicUsize::new(0);
        let drain_flag = Arc::new(AtomicBool::new(false));
        let control_timeout = self.0.control_inactivity_timeout;
        let mut drain_deadline: Option<Instant> = None;
        let mut graceful_drain_complete = false;
        'frames: loop {
            let idle_deadline = *last_ctrl
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                + control_timeout;
            // A read owns the partially consumed length, metadata and payload. Rechecking
            // pool state must keep that same read alive until we retire the connection.
            let read = read_half.read_mux_frame();
            tokio::pin!(read);
            let frame = loop {
                let drain_notified = self.0.drain_notify.wake.notified();
                tokio::pin!(drain_notified);
                drain_notified.as_mut().enable();
                let is_draining = drain_flag.load(Ordering::Acquire)
                    || self.0.shutdown.is_cancelled()
                    || self.is_worker_draining(worker_id);
                if is_draining && self.is_worker_draining_idle(worker_id) {
                    graceful_drain_complete = true;
                    break 'frames;
                }
                tokio::select! {
                    biased;
                    () = read_cancel.cancelled() => break 'frames,
                    () = wait_optional_deadline(drain_deadline), if drain_deadline.is_some() => {
                        eprintln!(
                            "WARN [vlessReverse] bridge worker {} exceeded drainTimeoutSecs ({}s); forcing close",
                            worker_id, self.0.drain_timeout_secs
                        );
                        break 'frames;
                    }
                    () = self.0.shutdown.cancelled(), if !is_draining => {}
                    () = &mut drain_notified, if is_draining => {}
                    () = tokio::time::sleep_until(idle_deadline.into()), if !is_draining => break 'frames,
                    res = &mut read => match res {
                        Ok(frame) => break frame,
                        Err(_) => break 'frames,
                    }
                }
            };
            if frame.status == MuxStatus::KeepAlive {
                *last_ctrl
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = Instant::now();
                continue;
            }
            let known_ctrl_sid = control_sid.load(Ordering::Acquire);
            let is_ctrl = frame
                .target
                .as_ref()
                .is_some_and(MuxTarget::is_reverse_control)
                || (known_ctrl_sid != 0 && usize::from(frame.session_id) == known_ctrl_sid);
            if is_ctrl {
                if self.handle_bridge_control_frame(
                    worker_id,
                    &frame,
                    &control_sid,
                    &last_ctrl,
                    &drain_flag,
                ) {
                    graceful_drain_complete = true;
                    break;
                }
                if drain_flag.load(Ordering::Acquire) && drain_deadline.is_none() {
                    drain_deadline = self.runtime_drain_deadline(worker_id);
                }
                // NEVER route udp:reverse:0 to business routing!
                continue;
            }
            let dispatch = self.dispatch_bridge_business_frame(
                worker_id,
                frame,
                &read_subs,
                &read_tx,
                pair_payload_cap,
                &read_cancel,
                &drain_flag,
            );
            tokio::select! {
                biased;
                () = read_cancel.cancelled() => break,
                () = wait_optional_deadline(drain_deadline), if drain_deadline.is_some() => {
                    eprintln!(
                        "WARN [vlessReverse] bridge worker {} exceeded drainTimeoutSecs ({}s); forcing close",
                        worker_id, self.0.drain_timeout_secs
                    );
                    break;
                }
                () = dispatch => {}
            }
        }
        if !graceful_drain_complete {
            read_cancel.cancel();
        }
        drop(read_tx);
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "Business frame dispatch forwards the worker's reverse pair payload budget to new TCP substreams"
    )]
    async fn dispatch_bridge_business_frame(
        &self,
        worker_id: u64,
        frame: MuxFrame,
        read_subs: &ReadSubMap,
        read_tx: &mpsc::Sender<MuxFrame>,
        pair_payload_cap: Option<usize>,
        read_cancel: &CancellationToken,
        drain_flag: &Arc<AtomicBool>,
    ) {
        match frame.status {
            MuxStatus::New => {
                self.handle_bridge_new_substream(
                    worker_id,
                    frame,
                    read_subs,
                    read_tx,
                    pair_payload_cap,
                    read_cancel,
                    drain_flag,
                );
            }
            MuxStatus::Keep => {
                let tx = read_subs
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .get(&frame.session_id)
                    .cloned();
                if let Some(tx) = tx
                    && let Some(payload) = frame.payload
                    && tx.send(payload).await.is_err()
                {
                    read_subs
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .remove(&frame.session_id);
                }
            }
            MuxStatus::End => {
                read_subs
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .remove(&frame.session_id);
            }
            MuxStatus::KeepAlive => {}
        }
    }

    fn handle_bridge_control_frame(
        &self,
        worker_id: u64,
        frame: &MuxFrame,
        read_ctrl_sid: &AtomicUsize,
        read_last_ctrl: &Mutex<Instant>,
        read_drain_flag: &AtomicBool,
    ) -> bool {
        if frame.status == MuxStatus::New {
            read_ctrl_sid.store(usize::from(frame.session_id), Ordering::Release);
        }
        *read_last_ctrl
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Instant::now();
        let mut entered_drain = false;
        if let Some(payload) = &frame.payload
            && let Ok(msg) = decode_control_message(payload)
        {
            match msg.state {
                ControlState::Active => {
                    let activated = self
                        .0
                        .ledger
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .mark_active(worker_id);
                    if activated {
                        self.reset_backoff();
                    }
                }
                ControlState::Drain => {
                    entered_drain = true;
                    read_drain_flag.store(true, Ordering::Release);
                    let evicted = self
                        .0
                        .ledger
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .begin_drain(worker_id)
                        .evicted_oldest;
                    for vid in evicted {
                        if let Some(v) = self
                            .0
                            .workers
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .remove(&vid)
                        {
                            v.cancel.cancel();
                        }
                    }
                    // Immediately trigger replacement dial!
                    self.0.dial_notify.notify_waiters();
                }
            }
        }
        if frame.status == MuxStatus::End {
            entered_drain = true;
            read_drain_flag.store(true, Ordering::Release);
            let evicted = self
                .0
                .ledger
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .begin_drain(worker_id)
                .evicted_oldest;
            for vid in evicted {
                if let Some(v) = self
                    .0
                    .workers
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .remove(&vid)
                {
                    v.cancel.cancel();
                }
            }
            self.0.dial_notify.notify_waiters();
        }
        entered_drain
            && self
                .0
                .ledger
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .is_draining_idle(worker_id)
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "New substream setup carries the worker's reverse pair payload budget alongside existing handles"
    )]
    fn handle_bridge_new_substream(
        &self,
        worker_id: u64,
        frame: MuxFrame,
        read_subs: &ReadSubMap,
        read_tx: &mpsc::Sender<MuxFrame>,
        pair_payload_cap: Option<usize>,
        read_cancel: &CancellationToken,
        read_drain_flag: &Arc<AtomicBool>,
    ) {
        let is_draining = read_drain_flag.load(Ordering::Acquire)
            || matches!(
                self.0
                    .ledger
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .state_of(worker_id),
                Some(WorkerState::DrainPending | WorkerState::Draining)
            );
        if is_draining {
            send_mux_end(read_tx, frame.session_id, MUX_OPT_ERROR);
            return;
        }
        let Some(target) = frame.target else {
            return;
        };
        let endpoints = frame.endpoints;
        let (sub_tx, sub_rx) = mpsc::channel(SUBSTREAM_CHANNEL_CAP);
        if let Some(init) = frame.payload
            && !init.is_empty()
        {
            let _ = sub_tx.try_send(init);
        }
        read_subs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(frame.session_id, sub_tx);
        {
            let mut ledger = self
                .0
                .ledger
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if self.0.shutdown.is_cancelled() || !matches!(
                ledger.state_of(worker_id), Some(WorkerState::Active | WorkerState::Connecting)
            ) {
                drop(ledger);
                read_subs.lock().unwrap_or_else(std::sync::PoisonError::into_inner).remove(&frame.session_id);
                send_mux_end(read_tx, frame.session_id, MUX_OPT_ERROR);
                return;
            }
            ledger.mark_active(worker_id);
            ledger.record_incoming_substream(worker_id);
            if ledger.request_scale_up(
                usize::try_from(self.0.plan.max_workers()).unwrap_or(32),
                self.0.plan.scale_up_streams(),
            ) {
                self.0.dial_notify.notify_waiters();
            }
        }
        let sid = frame.session_id;
        let sp_pool = self.clone();
        let sp_tx = read_tx.clone();
        let sp_subs = Arc::clone(read_subs);
        let sp_cancel = read_cancel.clone();
        let targets = {
            let current = self.0.generation.read().unwrap_or_else(std::sync::PoisonError::into_inner);
            Arc::clone(&current.targets)
        };
        self.0.io_runtime.spawn_tracked(async move {
            Box::pin(Self::serve_bridge_substream(
                targets,
                sid,
                target,
                endpoints,
                sub_rx,
                sp_tx,
                pair_payload_cap,
                sp_cancel,
            ))
            .await;
            sp_subs
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .remove(&sid);
            let reap = sp_pool
                .0
                .ledger
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .substream_ended(worker_id);
            if reap {
                sp_pool.0.drain_notify.notify_waiters();
            }
        });
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "Bridge substream entry forwards the worker's reverse pair payload budget to TCP substreams"
    )]
    pub(super) async fn serve_bridge_substream(
        targets: Arc<BridgeDispatchTargets>,
        session_id: u16,
        target: MuxTarget,
        endpoints: Option<MuxSourcePair>,
        sub_rx: mpsc::Receiver<Vec<u8>>,
        writer_tx: mpsc::Sender<MuxFrame>,
        pair_payload_cap: Option<usize>,
        worker_cancel: CancellationToken,
    ) {
        let (source_addr, local_addr_opt) = endpoints
            .as_ref()
            .map_or((None, None), MuxSourcePair::to_socket_addrs);
        let effective_local = local_addr_opt
            .unwrap_or_else(|| SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0));
        let ended = Arc::new(AtomicBool::new(false));
        let Ok(host) = target.addr.to_host() else {
            send_mux_end(&writer_tx, session_id, MUX_OPT_ERROR);
            return;
        };
        let deadline = Instant::now() + targets.establishment_timeout.max(Duration::from_secs(10));
        match target.net {
            MuxNet::Tcp => {
                Box::pin(serve_bridge_tcp_substream(
                    session_id,
                    target.port,
                    &host,
                    (source_addr, local_addr_opt, effective_local),
                    &targets,
                    (sub_rx, &writer_tx, &ended),
                    pair_payload_cap,
                    (deadline, &worker_cancel),
                ))
                .await;
            }
            MuxNet::Udp => {
                #[cfg(feature = "udp-relay")]
                {
                    if !Box::pin(serve_bridge_udp_substream(
                        session_id,
                        &target,
                        host,
                        source_addr,
                        &targets,
                        (sub_rx, &writer_tx),
                        (deadline, &worker_cancel),
                    ))
                    .await
                    {
                        return;
                    }
                }
                #[cfg(not(feature = "udp-relay"))]
                {
                    let _ = (sub_rx, &ended);
                }
            }
        }
        if !ended.swap(true, Ordering::AcqRel) {
            send_mux_end(&writer_tx, session_id, 0);
        }
    }

    pub(super) fn update_generation(&self, generation: BridgeGeneration) -> BridgeGeneration {
        let mut current = self.0.generation.write().unwrap_or_else(std::sync::PoisonError::into_inner);
        std::mem::replace(&mut *current, generation)
    }

    pub(super) fn begin_shutdown(&self) {
        self.0.shutdown.cancel();
        self.0.dial_semaphore.close();
        self.0.ledger.lock().unwrap_or_else(std::sync::PoisonError::into_inner).retire_all();
        self.0.dial_notify.notify_waiters();
        self.0.drain_notify.notify_waiters();
    }

    pub(super) fn finish_shutdown(&self, budget: CloseBudget) -> ReverseShutdown {
        self.0.drain_notify.wait(&self.0.ledger, self.0.drain_timeout_secs, budget);
        let remaining: Vec<CancellationToken> = self
            .0
            .workers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .values()
            .map(|w| w.cancel.clone())
            .collect();
        for c in remaining {
            c.cancel();
        }
        self.0.pool_authority.stop();
        self.0.io_runtime.shutdown(budget)
    }
}

async fn wait_optional_deadline(deadline: Option<Instant>) {
    match deadline {
        Some(dl) => tokio::time::sleep_until(dl.into()).await,
        None => std::future::pending().await,
    }
}

async fn run_bridge_write_loop(
    mut write_half: WorkerWriteHalf,
    mut writer_rx: mpsc::Receiver<MuxFrame>,
    write_cancel: CancellationToken,
) {
    let mut pending_frame: Option<MuxFrame> = None;
    let exit_reason = loop {
        if write_cancel.is_cancelled() {
            break WriteLoopExit::ForcedCancel;
        }
        let frame = if let Some(frame) = pending_frame.take() {
            frame
        } else {
            tokio::select! {
                biased;
                () = write_cancel.cancelled() => break WriteLoopExit::ForcedCancel,
                maybe_frame = writer_rx.recv() => {
                    let Some(frame) = maybe_frame else {
                        break WriteLoopExit::NormalDrain;
                    };
                    frame
                }
            }
        };
        let send_outcome = tokio::select! {
            biased;
            () = write_cancel.cancelled() => break WriteLoopExit::ForcedCancel,
            res = write_half.send_mux_frames_coalesced(
                frame,
                &mut writer_rx,
                &mut pending_frame,
                true,
            ) => res,
        };
        if send_outcome.is_err() {
            break WriteLoopExit::IoError;
        }
    };
    write_half
        .finish_write_loop(
            exit_reason,
            &write_cancel,
            None,
            WorkerWriteHalf::GRACEFUL_SHUTDOWN_BOUND,
        )
        .await;
}

fn build_bridge_tcp_connect(
    host: &Host,
    target_port: u16,
    inbound: &Arc<weneed_routing_core::InboundIdentity>,
    source_addr: Option<SocketAddr>,
    local_addr_opt: Option<SocketAddr>,
    effective_local: SocketAddr,
) -> PendingSocksConnect {
    let socks_host = match host {
        Host::Ip(ip) => SocksConnectHost::Ip(*ip),
        Host::Domain(d) => {
            SocksConnectHost::Domain(d.as_str().as_bytes().to_vec().into_boxed_slice())
        }
    };
    let mut pending = PendingSocksConnect::for_inbound(
        socks_host,
        target_port,
        Vec::new(),
        Some(Arc::clone(inbound)),
        weneed_routing_core::InboundPrincipal::default(),
    );
    if let Some(src) = source_addr {
        let ctx = weneed_stream_transport::proxy_protocol::InboundEndpointContext::direct_tcp(effective_local, src)
            .without_physical_socket_options();
        pending = pending.with_endpoint_context(ctx);
    } else if let Some(loc) = local_addr_opt {
        let ctx = weneed_stream_transport::proxy_protocol::InboundEndpointContext::unix_local(loc, false);
        pending = pending.with_endpoint_context(ctx);
    }
    pending
}

async fn serve_bridge_tcp_dns_hijack(
    targets: &BridgeDispatchTargets,
    pending: &PendingSocksConnect,
    source_addr: Option<SocketAddr>,
    sniff_protocol: Option<weneed_routing_core::SniffProtocol>,
    (mux_reader, mux_writer): (&mut BridgeTcpReadHalf, &mut BridgeTcpWriteHalf),
    sniff_prefix: Vec<u8>,
    worker_cancel: &CancellationToken,
) {
    let _admitted = targets
        .policy_enforcer
        .admit_session(
            targets.inbound.tag(),
            None,
            None,
            source_addr.map(|s| s.ip()),
        )
        .ok();
    let _ = crate::native_socks_transport::serve_tcp_dns_hijack_split(
        targets.dispatcher.dns_hijack(),
        Arc::clone(&targets.inbound),
        pending,
        source_addr,
        sniff_protocol,
        mux_reader,
        mux_writer,
        sniff_prefix,
        worker_cancel,
    )
    .await;
}

#[allow(
    clippy::too_many_arguments,
    reason = "Bridge TCP substream carries the worker's reverse pair payload budget into BridgeTcpWriteHalf"
)]
async fn serve_bridge_tcp_substream(
    session_id: u16,
    target_port: u16,
    host: &Host,
    (source_addr, local_addr_opt, effective_local): (
        Option<SocketAddr>,
        Option<SocketAddr>,
        SocketAddr,
    ),
    targets: &BridgeDispatchTargets,
    (sub_rx, writer_tx, ended): (
        mpsc::Receiver<Vec<u8>>,
        &mpsc::Sender<MuxFrame>,
        &Arc<AtomicBool>,
    ),
    pair_payload_cap: Option<usize>,
    (deadline, worker_cancel): (Instant, &CancellationToken),
) {
    let pending = build_bridge_tcp_connect(
        host,
        target_port,
        &targets.inbound,
        source_addr,
        local_addr_opt,
        effective_local,
    );
    let mut mux_reader = BridgeTcpReadHalf {
        rx: sub_rx,
        buf: Vec::new(),
        off: 0,
        eof: false,
    };
    let mut mux_writer = BridgeTcpWriteHalf {
        session_id,
        writer_tx: writer_tx.clone(),
        reserve_fut: None,
        ended: Arc::clone(ended),
        pair_payload_cap,
    };
    let reg_guard = targets.registry.register();
    let mut sniff_source = crate::native_socks_transport::BufferedStreamSniffSource::new(
        &mut mux_reader,
        Vec::new(),
    );
    let dispatched = targets
        .dispatcher
        .dispatch_tcp(crate::native_socks_transport::TcpDispatchRequest {
            pending: &pending,
            session_id: Some(reg_guard.id()),
            deadline,
            cancel: worker_cancel,
            scope: None,
            source: source_addr,
            sniff_source: Some(&mut sniff_source),
            report_route_drop: true,
        })
        .await;
    let (sniff_prefix, sniff_protocol) = sniff_source.into_parts();
    let session = match dispatched {
        Ok(NativeDispatch::UploadReady(session)) => session,
        Err(crate::TcpDispatchError::DnsIntercept) if targets.dispatcher.dns_hijack().is_some() => {
            serve_bridge_tcp_dns_hijack(
                targets,
                &pending,
                source_addr,
                sniff_protocol,
                (&mut mux_reader, &mut mux_writer),
                sniff_prefix,
                worker_cancel,
            )
            .await;
            drop(reg_guard);
            return;
        }
        _ => {
            drop(reg_guard);
            if !ended.swap(true, Ordering::AcqRel) {
                send_mux_end(writer_tx, session_id, MUX_OPT_ERROR);
            }
            return;
        }
    };
    relay_bridge_tcp_session(
        session,
        targets,
        (source_addr, effective_local),
        (&mut mux_reader, &mut mux_writer),
        sniff_prefix,
        (deadline, worker_cancel),
    )
    .await;
    drop(reg_guard);
}

async fn relay_bridge_tcp_session(
    session: RawUploadReady,
    targets: &BridgeDispatchTargets,
    (source_addr, effective_local): (Option<SocketAddr>, SocketAddr),
    (mux_reader, mux_writer): (&mut BridgeTcpReadHalf, &mut BridgeTcpWriteHalf),
    sniff_prefix: Vec<u8>,
    (deadline, worker_cancel): (Instant, &CancellationToken),
) {
    let selected_outbound = session.selected_outbound_index();
    let timeouts = targets.dispatcher.effective_stream_timeouts(
        Some(targets.inbound.tag()),
        None,
        selected_outbound,
    );
    let admitted = targets
        .policy_enforcer
        .admit_session(
            targets.inbound.tag(),
            None,
            None,
            source_addr.map(|s| s.ip()),
        )
        .ok();
    let session = session.with_policy_guard(admitted, timeouts);
    let mut report = AsyncRawSocksSessionReport::new_report();
    let observer = NullSubstreamObserver;
    let client_preferred_write_chunk = mux_writer.preferred_write_chunk();
    let _ = Box::pin(session.serve_ready_split_io_aligned(
        mux_reader,
        mux_writer,
        effective_local,
        sniff_prefix,
        SocksReplyVersion::V5,
        true,
        deadline,
        Instant::now(),
        worker_cancel,
        &observer,
        &mut report,
        client_preferred_write_chunk,
    ))
    .await;
    let counters = report.counters_mut();
    let outbound_tag = selected_outbound
        .and_then(|idx| targets.outbound_tags.get(idx).map(AsRef::as_ref));
    targets.stats.record_bytes(
        Some(targets.inbound.tag()),
        outbound_tag,
        None,
        counters.uplink.committed_bytes,
        counters.downlink.committed_bytes,
    );
}

#[cfg(feature = "udp-relay")]
async fn relay_bridge_udp_packets(
    session_id: u16,
    target: &MuxTarget,
    conn: crate::udp_hooks::UdpConnection,
    mut sub_rx: mpsc::Receiver<Vec<u8>>,
    writer_tx: &mpsc::Sender<MuxFrame>,
    worker_cancel: &CancellationToken,
) -> (u64, u64) {
    let (mut udp_reader, mut udp_writer) = conn.split();
    let up_bytes = AtomicU64::new(0);
    let down_bytes = AtomicU64::new(0);
    let upload = async {
        while let Some(pkt) = sub_rx.recv().await {
            if udp_writer.send(&pkt).await.is_err() {
                break;
            }
            up_bytes.fetch_add(pkt.len() as u64, Ordering::Relaxed);
        }
        let _ = udp_writer.finish().await;
    };
    let download = async {
        while let Ok(pkt) = udp_reader.recv().await {
            let pkt_len = pkt.len() as u64;
            if writer_tx
                .send(MuxFrame {
                    session_id,
                    status: MuxStatus::Keep,
                    opt: MUX_OPT_DATA,
                    target: Some(target.clone()),
                    endpoints: None,
                    payload: Some(pkt),
                })
                .await
                .is_err()
            {
                break;
            }
            down_bytes.fetch_add(pkt_len, Ordering::Relaxed);
        }
    };
    tokio::select! {
        biased;
        () = worker_cancel.cancelled() => {}
        () = async { let _ = tokio::join!(upload, download); } => {}
    }
    (
        up_bytes.load(Ordering::Relaxed),
        down_bytes.load(Ordering::Relaxed),
    )
}

#[cfg(feature = "udp-relay")]
async fn serve_bridge_udp_substream(
    session_id: u16,
    target: &MuxTarget,
    host: Host,
    source_addr: Option<SocketAddr>,
    targets: &BridgeDispatchTargets,
    (sub_rx, writer_tx): (mpsc::Receiver<Vec<u8>>, &mpsc::Sender<MuxFrame>),
    (deadline, worker_cancel): (Instant, &CancellationToken),
) -> bool {
    let Some(udp_disp) = &targets.udp_dispatcher else {
        send_mux_end(writer_tx, session_id, MUX_OPT_ERROR);
        return false;
    };
    let dest = Destination::new(weneed_routing_core::Network::Udp, host, target.port);
    let dns_hijack = udp_disp
        .dns_hijack()
        .or_else(|| targets.dispatcher.dns_hijack());
    let open = match udp_disp
        .open_destination(
            crate::udp_hooks::UdpDestinationOpenRequest {
                logical: dest,
                deadline,
                scope: None,
                source: source_addr,
                inbound: Some(Arc::clone(&targets.inbound)),
                origin: crate::udp_hooks::UdpDestinationOrigin::Inbound {
                    unassigned_host: false,
                },
                principal: weneed_routing_core::InboundPrincipal::default(),
                initial_payload: None,
                dscp: None,
            },
            worker_cancel,
        )
        .await
    {
        Ok(open) => open,
        Err(crate::udp_hooks::UdpDispatchError::Dispatch(crate::TcpDispatchError::DnsIntercept))
            if dns_hijack.is_some() =>
        {
            let Ok(open) = crate::udp_hooks::UdpConnection::open_dns_hijack(
                dns_hijack,
                crate::udp_hooks::UdpDnsHijackRequest {
                    identity: Arc::clone(&targets.inbound),
                    source: source_addr,
                    target_port: target.port,
                    source_rewritten: false,
                    principal: &weneed_routing_core::InboundPrincipal::default(),
                    capture_domain: None,
                },
                worker_cancel.clone(),
            ) else {
                send_mux_end(writer_tx, session_id, MUX_OPT_ERROR);
                return false;
            };
            open
        }
        Err(_) => {
            send_mux_end(writer_tx, session_id, MUX_OPT_ERROR);
            return false;
        }
    };
    let Some(conn) = open.connection else {
        send_mux_end(writer_tx, session_id, 0);
        return false;
    };
    let (up, down) =
        relay_bridge_udp_packets(session_id, target, conn, sub_rx, writer_tx, worker_cancel).await;
    let outbound_tag = targets
        .outbound_tags
        .get(open.outbound_index)
        .map(AsRef::as_ref);
    targets.stats.record_bytes(
        Some(targets.inbound.tag()),
        outbound_tag,
        None,
        up,
        down,
    );
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vless_reverse::wire::{CONTROL_SESSION_ID, encode_control_message, encode_mux_frame};
    use tokio::io::AsyncWriteExt;

    struct RejectDispatcher;

    impl NativeTcpDispatcher for RejectDispatcher {
        type Session = RawUploadReady;

        fn dispatch_tcp<'a>(
            &'a self,
            _request: crate::native_socks_transport::TcpDispatchRequest<'a>,
        ) -> crate::native_socks_transport::NativeFuture<
            'a,
            Result<NativeDispatch<Self::Session>, crate::TcpDispatchError>,
        > {
            Box::pin(async { Err(crate::TcpDispatchError::RouteDropped) })
        }
    }

    pub(super) fn test_bridge_pool(drain_timeout_secs: u64) -> BridgePool {
        let json = format!(
            r#"{{
              "inbound": [
                {{
                  "tag": "rev-in",
                  "protocol": "vlessReverse",
                  "settings": {{
                    "outbound": "rev-out",
                    "minWorkers": 1,
                    "maxWorkers": 4,
                    "maxDrainingWorkers": 4,
                    "drainTimeoutSecs": {drain_timeout_secs}
                  }}
                }}
              ],
              "outbound": [
                {{
                  "tag": "rev-out",
                  "protocol": "vless",
                  "server": {{ "address": "127.0.0.1", "port": 1 }},
                  "settings": {{ "uuid": "22222222-2222-4222-8222-222222222222" }}
                }},
                {{
                  "tag": "direct",
                  "protocol": "direct"
                }}
              ],
              "route": {{ "final": "direct" }}
            }}"#
        );
        let parsed = weneed_config_adapter::parse_native_config_json(&json).unwrap();
        let rev = match parsed.inbounds()[0].protocol() {
            weneed_config_adapter::InboundProtocolPlan::VlessReverse(r) => r.clone(),
            _ => panic!("expected vlessReverse inbound"),
        };
        let out_handler = &parsed.outbounds()[rev.outbound_index()];
        let authority = crate::NetworkAuthority::default();
        let platform = crate::PlatformNetwork::default().with_network_authority(authority.clone());
        let ep = RawEndpoint::prepare(
            out_handler,
            crate::vless_raw_native::RawEndpointPrepareContext {
                platform,
                download_platform: None,
                client: None,
                counters: Arc::new(crate::vless_raw_state::RawCounters::default()),
                resolution_backend: None,
                selector: Arc::new(weneed_routing_core::FirstAddress),
                ws_domain_mode: crate::vless_raw_native::WsDomainResolutionMode::Startup,
                quic_general: weneed_config_adapter::NativeQuicGeneralPlan::default(),
                quic_limits: weneed_config_adapter::GeneralQuicLimits::default(),
                resource_budgets: None,
                runtime: None,
            },
        )
        .unwrap();
        let targets = BridgeDispatchTargets {
            dispatcher: Arc::new(RejectDispatcher),
            registry: Arc::new(crate::vless_raw_state::RawRegistry::default()),
            #[cfg(feature = "udp-relay")]
            udp_dispatcher: None,
            inbound: Arc::new(weneed_routing_core::InboundIdentity::new(
                "rev-in",
                weneed_routing_core::InboundProtocol::VlessReverse,
            )),
            stats: Arc::new(crate::stats_hooks::NoopStatsSink),
            policy_enforcer: Arc::new(crate::PolicyEnforcer::new(
                weneed_config_adapter::NativeConnectionPolicyPlan::default(),
                Arc::new(weneed_platform_net::NtpClock::new(false)),
            )),
            outbound_tags: Arc::from([Box::<str>::from("direct")]),
            establishment_timeout: Duration::from_secs(5),
        };
        let io_rt = ReverseIoRuntime::new("test-bridge-a29").unwrap();
        BridgePool::new(
            [0u8; 32],
            rev,
            io_rt,
            BridgeGeneration::new(Arc::new(ep), targets),
            authority,
        )
    }

    #[tokio::test]
    async fn bridge_idle_worker_closes_immediately_on_drain_frame() {
        let pool = test_bridge_pool(30);
        let worker_id = pool.0.ledger.lock().unwrap().register_connecting();
        let (bridge_io, mut peer_io) = tokio::io::duplex(64 * 1024);
        let (br, bw) = tokio::io::split(bridge_io);
        let read_half = WorkerReadHalf::Plain {
            prefix: Vec::new(),
            prefix_off: 0,
            io: Box::pin(br),
        };
        let write_half = WorkerWriteHalf::Plain {
            io: Box::pin(bw),
            carrier_write_budget: None,
        };
        let (writer_tx, writer_rx) = mpsc::channel::<MuxFrame>(WRITER_CMD_CAP);
        let substreams = Arc::new(Mutex::new(HashMap::new()));
        let cancel = CancellationToken::new();

        let p = pool.clone();
        let c = cancel.clone();
        let worker_task = tokio::spawn(async move {
            let r = p.run_bridge_read_loop(worker_id, read_half, substreams, writer_tx, None, c.clone());
            let w = run_bridge_write_loop(write_half, writer_rx, c);
            tokio::join!(r, w);
        });

        // Open control channel with ACTIVE.
        let active_frame = encode_mux_frame(&MuxFrame {
            session_id: CONTROL_SESSION_ID,
            status: MuxStatus::New,
            opt: MUX_OPT_DATA,
            target: Some(MuxTarget::reverse_control()),
            endpoints: None,
            payload: Some(encode_control_message(ControlState::Active).unwrap()),
        })
        .unwrap();
        peer_io.write_all(&active_frame).await.unwrap();
        peer_io.flush().await.unwrap();

        // Send ONLY ControlState::Drain (no End frame yet) to an idle bridge worker.
        let started = Instant::now();
        let drain_frame = encode_mux_frame(&MuxFrame {
            session_id: CONTROL_SESSION_ID,
            status: MuxStatus::Keep,
            opt: MUX_OPT_DATA,
            target: None,
            endpoints: None,
            payload: Some(encode_control_message(ControlState::Drain).unwrap()),
        })
        .unwrap();
        peer_io.write_all(&drain_frame).await.unwrap();
        peer_io.flush().await.unwrap();

        tokio::time::timeout(Duration::from_secs(2), worker_task)
            .await
            .expect("idle bridge worker did not close promptly on DRAIN")
            .unwrap();
        assert!(started.elapsed() < Duration::from_secs(2));
        assert_eq!(
            pool.0.ledger.lock().unwrap().state_of(worker_id),
            Some(WorkerState::Draining)
        );
    }

    #[tokio::test]
    async fn bridge_runtime_drain_enforces_hard_deadline_and_reaps_when_idle() {
        // Sub-case A: finite drainTimeoutSecs == 1 forces close even with an active substream.
        let pool = test_bridge_pool(1);
        let worker_id = pool.0.ledger.lock().unwrap().register_connecting();
        assert!(pool.0.ledger.lock().unwrap().mark_active(worker_id));
        assert!(pool.0.ledger.lock().unwrap().record_incoming_substream(worker_id));

        let (bridge_io, mut peer_io) = tokio::io::duplex(64 * 1024);
        let (br, bw) = tokio::io::split(bridge_io);
        let read_half = WorkerReadHalf::Plain {
            prefix: Vec::new(),
            prefix_off: 0,
            io: Box::pin(br),
        };
        let write_half = WorkerWriteHalf::Plain {
            io: Box::pin(bw),
            carrier_write_budget: None,
        };
        let (writer_tx, writer_rx) = mpsc::channel::<MuxFrame>(WRITER_CMD_CAP);
        let substreams = Arc::new(Mutex::new(HashMap::new()));
        let cancel = CancellationToken::new();

        let p = pool.clone();
        let c = cancel.clone();
        let worker_task = tokio::spawn(async move {
            let r = p.run_bridge_read_loop(worker_id, read_half, substreams, writer_tx, None, c.clone());
            let w = run_bridge_write_loop(write_half, writer_rx, c);
            tokio::join!(r, w);
        });

        let init = encode_mux_frame(&MuxFrame {
            session_id: CONTROL_SESSION_ID,
            status: MuxStatus::New,
            opt: MUX_OPT_DATA,
            target: Some(MuxTarget::reverse_control()),
            endpoints: None,
            payload: Some(encode_control_message(ControlState::Active).unwrap()),
        })
        .unwrap();
        peer_io.write_all(&init).await.unwrap();
        let drain = encode_mux_frame(&MuxFrame {
            session_id: CONTROL_SESSION_ID,
            status: MuxStatus::Keep,
            opt: MUX_OPT_DATA,
            target: None,
            endpoints: None,
            payload: Some(encode_control_message(ControlState::Drain).unwrap()),
        })
        .unwrap();
        let started = Instant::now();
        peer_io.write_all(&drain).await.unwrap();
        peer_io.flush().await.unwrap();

        tokio::time::timeout(Duration::from_secs(4), worker_task)
            .await
            .expect("bridge worker did not honor runtime drainTimeoutSecs")
            .unwrap();
        let elapsed = started.elapsed();
        assert!(
            elapsed >= Duration::from_millis(800) && elapsed < Duration::from_secs(4),
            "bridge runtime drain deadline fired at unexpected elapsed={elapsed:?}"
        );
        assert!(cancel.is_cancelled());

        // Sub-case B: drainTimeoutSecs == 0 (+∞) waits until the last active substream finishes, then closes immediately.
        let pool_inf = test_bridge_pool(0);
        let worker_inf = pool_inf.0.ledger.lock().unwrap().register_connecting();
        assert!(pool_inf.0.ledger.lock().unwrap().mark_active(worker_inf));
        assert!(pool_inf.0.ledger.lock().unwrap().record_incoming_substream(worker_inf));

        let (bridge_io2, mut peer_io2) = tokio::io::duplex(64 * 1024);
        let (br2, bw2) = tokio::io::split(bridge_io2);
        let (out_tx, out_rx) = mpsc::channel::<MuxFrame>(WRITER_CMD_CAP);
        let substreams2 = Arc::new(Mutex::new(HashMap::new()));
        let cancel2 = CancellationToken::new();

        let p2 = pool_inf.clone();
        let c2 = cancel2.clone();
        let mut worker_task2 = tokio::spawn(async move {
            let r = p2.run_bridge_read_loop(
                worker_inf,
                WorkerReadHalf::Plain {
                    prefix: Vec::new(),
                    prefix_off: 0,
                    io: Box::pin(br2),
                },
                substreams2,
                out_tx,
                None,
                c2.clone(),
            );
            let w = run_bridge_write_loop(
                WorkerWriteHalf::Plain {
                    io: Box::pin(bw2),
                    carrier_write_budget: None,
                },
                out_rx,
                c2,
            );
            tokio::join!(r, w);
        });

        peer_io2.write_all(&init).await.unwrap();
        peer_io2.write_all(&drain).await.unwrap();
        peer_io2.flush().await.unwrap();

        // Must stay alive while substream is open (no premature 0s kill!).
        assert!(
            tokio::time::timeout(Duration::from_millis(150), &mut worker_task2)
                .await
                .is_err(),
            "drainTimeoutSecs == 0 must NOT kill busy worker"
        );

        // Ending the last substream reaps the draining worker immediately.
        assert!(pool_inf.0.ledger.lock().unwrap().substream_ended(worker_inf));
        pool_inf.0.drain_notify.notify_waiters();
        tokio::time::timeout(Duration::from_secs(2), worker_task2)
            .await
            .expect("bridge worker did not close after last substream ended")
            .unwrap();
    }

    struct StallingWriteIo {
        allow_first_bytes: usize,
        written: Arc<AtomicUsize>,
        stalled: Arc<tokio::sync::Notify>,
        flush_called: Arc<AtomicBool>,
        shutdown_called: Arc<AtomicBool>,
    }

    impl tokio::io::AsyncWrite for StallingWriteIo {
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

    struct CancelAfterFirstWriteIo {
        writes_completed: Arc<AtomicUsize>,
        cancel: CancellationToken,
        flush_count: Arc<AtomicUsize>,
        shutdown_called: Arc<AtomicBool>,
    }

    impl tokio::io::AsyncWrite for CancelAfterFirstWriteIo {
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

    struct FailingWriteIo {
        flush_called: Arc<AtomicBool>,
        shutdown_called: Arc<AtomicBool>,
    }

    impl tokio::io::AsyncWrite for FailingWriteIo {
        fn poll_write(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            _buf: &[u8],
        ) -> std::task::Poll<io::Result<usize>> {
            std::task::Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "simulated bridge write error",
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

    struct StallingShutdownIo {
        shutdown_entered: Arc<Notify>,
    }

    impl tokio::io::AsyncWrite for StallingShutdownIo {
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

    struct BridgeWriteGate {
        state: Mutex<(bool, Option<std::task::Waker>)>,
        paused: Notify,
    }

    impl BridgeWriteGate {
        fn new(open: bool) -> Arc<Self> {
            Arc::new(Self {
                state: Mutex::new((open, None)),
                paused: Notify::new(),
            })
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

    struct BridgeGatedWriteIo<W> {
        inner: W,
        gate: Arc<BridgeWriteGate>,
    }

    impl<W: AsyncWrite + Unpin> AsyncWrite for BridgeGatedWriteIo<W> {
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

    fn make_large_uncoalesceable_mux_frame(sid: u16) -> MuxFrame {
        MuxFrame {
            session_id: sid,
            status: MuxStatus::Keep,
            opt: MUX_OPT_DATA,
            target: None,
            endpoints: None,
            payload: Some(vec![0x77_u8; 6_000]),
        }
    }

    #[tokio::test]
    async fn bridge_write_loop_honors_cancel_with_pending_frames_and_stalled_backpressure() {
        // Sub-case A: continuous non-coalesceable frames keep `pending_frame` populated;
        // cancellation must stop immediately AND skip flush/shutdown.
        let cancel = CancellationToken::new();
        let writes_completed = Arc::new(AtomicUsize::new(0));
        let flush_count_a = Arc::new(AtomicUsize::new(0));
        let shutdown_called_a = Arc::new(AtomicBool::new(false));
        let (tx, rx) = mpsc::channel::<MuxFrame>(16);
        for i in 1..=8_u16 {
            tx.try_send(make_large_uncoalesceable_mux_frame(i))
                .expect("enqueue frame");
        }
        let write_half = WorkerWriteHalf::Plain {
            io: Box::pin(CancelAfterFirstWriteIo {
                writes_completed: Arc::clone(&writes_completed),
                cancel: cancel.clone(),
                flush_count: Arc::clone(&flush_count_a),
                shutdown_called: Arc::clone(&shutdown_called_a),
            }),
            // 10_000 B budget holds one ~6_008 B frame but not two, forcing `pending_frame`.
            carrier_write_budget: Some(10_000),
        };
        tokio::time::timeout(
            Duration::from_secs(2),
            run_bridge_write_loop(write_half, rx, cancel.clone()),
        )
        .await
        .expect("bridge write loop must exit promptly when cancelled with pending_frame");
        assert_eq!(
            writes_completed.load(Ordering::Acquire),
            1,
            "loop must exit on cancellation before draining pending_frame"
        );
        assert!(
            flush_count_a.load(Ordering::Acquire) <= 1 && !shutdown_called_a.load(Ordering::Acquire),
            "top-of-loop forced cancel must skip graceful shutdown flush/shutdown"
        );

        // Sub-case B: forced cancellation during a stalled mid-frame write aborts promptly
        // without calling flush/shutdown (which would stall or flush a truncated frame).
        let written = Arc::new(AtomicUsize::new(0));
        let stalled = Arc::new(tokio::sync::Notify::new());
        let flush_called = Arc::new(AtomicBool::new(false));
        let shutdown_called = Arc::new(AtomicBool::new(false));
        let stalled_wait = stalled.notified();
        tokio::pin!(stalled_wait);
        stalled_wait.as_mut().enable();

        let stall_cancel = CancellationToken::new();
        let (tx2, rx2) = mpsc::channel::<MuxFrame>(4);
        tx2.try_send(make_large_uncoalesceable_mux_frame(1))
            .expect("enqueue frame");
        let write_half2 = WorkerWriteHalf::Plain {
            io: Box::pin(StallingWriteIo {
                allow_first_bytes: 32,
                written: Arc::clone(&written),
                stalled: Arc::clone(&stalled),
                flush_called: Arc::clone(&flush_called),
                shutdown_called: Arc::clone(&shutdown_called),
            }),
            carrier_write_budget: Some(16_384),
        };
        let handle = tokio::spawn(run_bridge_write_loop(
            write_half2,
            rx2,
            stall_cancel.clone(),
        ));
        tokio::time::timeout(Duration::from_secs(2), stalled_wait)
            .await
            .expect("stalling IO must be reached");
        assert_eq!(written.load(Ordering::Acquire), 32);

        stall_cancel.cancel();
        tokio::time::timeout(Duration::from_secs(2), handle)
            .await
            .expect("stalled bridge write must abort immediately on cancellation")
            .expect("bridge write task join");
        assert!(
            !flush_called.load(Ordering::Acquire) && !shutdown_called.load(Ordering::Acquire),
            "aborted mid-frame write must skip graceful flush/shutdown"
        );

        // Sub-case C: write I/O error skips graceful flush/shutdown.
        let flush_err = Arc::new(AtomicBool::new(false));
        let shutdown_err = Arc::new(AtomicBool::new(false));
        let (tx3, rx3) = mpsc::channel::<MuxFrame>(4);
        tx3.try_send(make_large_uncoalesceable_mux_frame(1))
            .expect("enqueue frame");
        let write_half3 = WorkerWriteHalf::Plain {
            io: Box::pin(FailingWriteIo {
                flush_called: Arc::clone(&flush_err),
                shutdown_called: Arc::clone(&shutdown_err),
            }),
            carrier_write_budget: Some(16_384),
        };
        tokio::time::timeout(
            Duration::from_secs(2),
            run_bridge_write_loop(write_half3, rx3, CancellationToken::new()),
        )
        .await
        .expect("bridge write loop must exit promptly on write I/O error");
        assert!(
            !flush_err.load(Ordering::Acquire) && !shutdown_err.load(Ordering::Acquire),
            "write I/O error must skip graceful flush/shutdown"
        );

        // Sub-case D: forced cancel interrupts a stalled graceful shutdown promptly.
        let shutdown_entered = Arc::new(Notify::new());
        let shutdown_wait = shutdown_entered.notified();
        tokio::pin!(shutdown_wait);
        shutdown_wait.as_mut().enable();
        let cancel_d = CancellationToken::new();
        let (tx4, rx4) = mpsc::channel::<MuxFrame>(4);
        drop(tx4);
        let write_half4 = WorkerWriteHalf::Plain {
            io: Box::pin(StallingShutdownIo {
                shutdown_entered: Arc::clone(&shutdown_entered),
            }),
            carrier_write_budget: None,
        };
        let handle4 = tokio::spawn(run_bridge_write_loop(write_half4, rx4, cancel_d.clone()));
        tokio::time::timeout(Duration::from_secs(2), shutdown_wait)
            .await
            .expect("normal drain must reach graceful shutdown");
        cancel_d.cancel();
        tokio::time::timeout(Duration::from_secs(2), handle4)
            .await
            .expect("forced cancel must interrupt stalled graceful shutdown")
            .expect("stalled shutdown join");
    }

    #[tokio::test]
    async fn bridge_begin_finish_shutdown_drains_queued_frames_and_bounds_stalled_workers() {
        // Part 1: real BridgePool begin_shutdown -> finish_shutdown waits for queued final
        // business frames and End to flush after active_substreams drops to 0.
        let pool = test_bridge_pool(10);
        let worker_id = {
            let mut ledger = pool.0.ledger.lock().expect("ledger");
            let id = ledger.register_connecting();
            assert!(ledger.mark_active(id));
            assert!(ledger.record_incoming_substream(id));
            id
        };
        let worker_cancel = CancellationToken::new();
        pool.0.workers.lock().expect("workers").insert(
            worker_id,
            BridgeWorkerHandle {
                cancel: worker_cancel.clone(),
            },
        );
        let gate = BridgeWriteGate::new(false);
        let paused_wait = gate.paused.notified();
        tokio::pin!(paused_wait);
        paused_wait.as_mut().enable();

        let (bridge_io, peer_io) = tokio::io::duplex(256 * 1024);
        let (br, bw) = tokio::io::split(bridge_io);
        let (peer_r, _peer_w) = tokio::io::split(peer_io);
        let mut peer_read = WorkerReadHalf::Plain {
            prefix: Vec::new(),
            prefix_off: 0,
            io: Box::pin(peer_r),
        };
        let (writer_tx, writer_rx) = mpsc::channel::<MuxFrame>(16);
        let sub_tx = writer_tx.clone();
        let worker_pool = pool.clone();
        let worker_gate = Arc::clone(&gate);
        pool.0.io_runtime.spawn_tracked(async move {
            let read_task = worker_pool.run_bridge_read_loop(
                worker_id,
                WorkerReadHalf::Plain {
                    prefix: Vec::new(),
                    prefix_off: 0,
                    io: Box::pin(br),
                },
                Arc::new(Mutex::new(HashMap::new())),
                writer_tx,
                None,
                worker_cancel.clone(),
            );
            let write_task = run_bridge_write_loop(
                WorkerWriteHalf::Plain {
                    io: Box::pin(BridgeGatedWriteIo {
                        inner: bw,
                        gate: worker_gate,
                    }),
                    carrier_write_budget: Some(16_384),
                },
                writer_rx,
                worker_cancel,
            );
            tokio::join!(read_task, write_task);
            worker_pool.0.workers.lock().expect("workers").remove(&worker_id);
            worker_pool.0.ledger.lock().expect("ledger").remove_worker(worker_id);
            worker_pool.0.drain_notify.notify_waiters();
        });

        // Enqueue final business data + substream End, initiate shutdown, then release substream
        // so active_substreams drops to 0 while the gated writer has not flushed yet.
        for payload in [b"bridge-last-1".as_slice(), b"bridge-last-2", b"bridge-last-3"] {
            sub_tx
                .send(MuxFrame {
                    session_id: 2,
                    status: MuxStatus::Keep,
                    opt: MUX_OPT_DATA,
                    target: None,
                    endpoints: None,
                    payload: Some(payload.to_vec()),
                })
                .await
                .expect("enqueue bridge data");
        }
        sub_tx
            .send(MuxFrame {
                session_id: 2,
                status: MuxStatus::End,
                opt: 0,
                target: None,
                endpoints: None,
                payload: None,
            })
            .await
            .expect("enqueue bridge end");
        drop(sub_tx);

        pool.begin_shutdown();
        assert!(pool.0.ledger.lock().expect("ledger").substream_ended(worker_id));
        pool.0.drain_notify.notify_waiters();

        tokio::time::timeout(Duration::from_secs(5), paused_wait)
            .await
            .expect("gated bridge writer must pause on queued frames");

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

        let mut received = Vec::new();
        let mut saw_end = false;
        while let Ok(frame) =
            tokio::time::timeout(Duration::from_secs(5), peer_read.read_mux_frame())
                .await
                .expect("peer read timeout")
        {
            if frame.session_id == 2 {
                match frame.status {
                    MuxStatus::Keep => {
                        if let Some(p) = frame.payload {
                            received.extend_from_slice(&p);
                        }
                    }
                    MuxStatus::End => saw_end = true,
                    _ => {}
                }
            }
        }
        let report = tokio::time::timeout(Duration::from_secs(5), finish_task)
            .await
            .expect("finish_shutdown join timeout")
            .expect("finish_shutdown join");
        assert!(report.clean(), "expected clean bridge shutdown: {report:?}");
        assert_eq!(received, b"bridge-last-1bridge-last-2bridge-last-3");
        assert!(saw_end, "bridge substream End must be delivered during normal drain");
    }

    #[tokio::test]
    async fn bridge_begin_finish_shutdown_exits_idle_workers_and_aborts_stalled_workers() {
        // Part 1: idle Bridge worker (0 active substreams, 30s drainTimeoutSecs) exits promptly
        // on begin_shutdown -> finish_shutdown without waiting out the 30s drain timeout.
        let pool_idle = test_bridge_pool(30);
        let idle_wid = {
            let mut ledger = pool_idle.0.ledger.lock().expect("ledger");
            let id = ledger.register_connecting();
            assert!(ledger.mark_active(id));
            id
        };
        let idle_cancel = CancellationToken::new();
        pool_idle.0.workers.lock().expect("workers").insert(
            idle_wid,
            BridgeWorkerHandle {
                cancel: idle_cancel.clone(),
            },
        );
        let (idle_io, _idle_peer) = tokio::io::duplex(4096);
        let (ir, iw) = tokio::io::split(idle_io);
        let (itx, irx) = mpsc::channel::<MuxFrame>(4);
        let idle_pool_clone = pool_idle.clone();
        pool_idle.0.io_runtime.spawn_tracked(async move {
            let r = idle_pool_clone.run_bridge_read_loop(
                idle_wid,
                WorkerReadHalf::Plain {
                    prefix: Vec::new(),
                    prefix_off: 0,
                    io: Box::pin(ir),
                },
                Arc::new(Mutex::new(HashMap::new())),
                itx,
                None,
                idle_cancel.clone(),
            );
            let w = run_bridge_write_loop(
                WorkerWriteHalf::Plain {
                    io: Box::pin(iw),
                    carrier_write_budget: None,
                },
                irx,
                idle_cancel,
            );
            tokio::join!(r, w);
            idle_pool_clone.0.workers.lock().expect("workers").remove(&idle_wid);
            idle_pool_clone.0.ledger.lock().expect("ledger").remove_worker(idle_wid);
            idle_pool_clone.0.drain_notify.notify_waiters();
        });
        pool_idle.begin_shutdown();
        let idle_report = tokio::time::timeout(
            Duration::from_secs(5),
            tokio::task::spawn_blocking(move || {
                pool_idle.finish_shutdown(CloseBudget {
                    start: Instant::now(),
                    limit: Duration::from_secs(30),
                    trigger: DrainTrigger::Reload {
                        reload_drain_secs: 30,
                    },
                })
            }),
        )
        .await
        .expect("idle bridge worker must exit immediately on shutdown")
        .expect("idle finish_shutdown join");
        assert!(idle_report.clean(), "expected clean idle bridge shutdown: {idle_report:?}");

        // Part 3: permanently stalled Bridge writer is force-cancelled on budget exhaustion
        // and aborts without calling flush/shutdown.
        let pool_stall = test_bridge_pool(1);
        let stall_wid = {
            let mut ledger = pool_stall.0.ledger.lock().expect("ledger");
            let id = ledger.register_connecting();
            assert!(ledger.mark_active(id));
            id
        };
        let stall_cancel = CancellationToken::new();
        pool_stall.0.workers.lock().expect("workers").insert(
            stall_wid,
            BridgeWorkerHandle {
                cancel: stall_cancel.clone(),
            },
        );
        let written3 = Arc::new(AtomicUsize::new(0));
        let stalled3 = Arc::new(Notify::new());
        let flush3 = Arc::new(AtomicBool::new(false));
        let shutdown3 = Arc::new(AtomicBool::new(false));
        let stalled3_wait = stalled3.notified();
        tokio::pin!(stalled3_wait);
        stalled3_wait.as_mut().enable();
        let (sr, _sw_peer) = tokio::io::duplex(4096);
        let (stx, srx) = mpsc::channel::<MuxFrame>(4);
        stx.try_send(make_large_uncoalesceable_mux_frame(2))
            .expect("enqueue stalled frame");
        let stall_pool_clone = pool_stall.clone();
        let stalled3_clone = Arc::clone(&stalled3);
        let flush3_clone = Arc::clone(&flush3);
        let shutdown3_clone = Arc::clone(&shutdown3);
        pool_stall.0.io_runtime.spawn_tracked(async move {
            let r = stall_pool_clone.run_bridge_read_loop(
                stall_wid,
                WorkerReadHalf::Plain {
                    prefix: Vec::new(),
                    prefix_off: 0,
                    io: Box::pin(sr),
                },
                Arc::new(Mutex::new(HashMap::new())),
                stx,
                None,
                stall_cancel.clone(),
            );
            let w = run_bridge_write_loop(
                WorkerWriteHalf::Plain {
                    io: Box::pin(StallingWriteIo {
                        allow_first_bytes: 16,
                        written: written3,
                        stalled: stalled3_clone,
                        flush_called: flush3_clone,
                        shutdown_called: shutdown3_clone,
                    }),
                    carrier_write_budget: Some(16_384),
                },
                srx,
                stall_cancel,
            );
            tokio::join!(r, w);
            stall_pool_clone.0.workers.lock().expect("workers").remove(&stall_wid);
            stall_pool_clone.0.ledger.lock().expect("ledger").remove_worker(stall_wid);
            stall_pool_clone.0.drain_notify.notify_waiters();
        });
        tokio::time::timeout(Duration::from_secs(5), stalled3_wait)
            .await
            .expect("stalled bridge writer must block on backpressure");

        pool_stall.begin_shutdown();
        let stall_report = tokio::time::timeout(
            Duration::from_secs(8),
            tokio::task::spawn_blocking(move || {
                pool_stall.finish_shutdown(CloseBudget {
                    start: Instant::now(),
                    limit: Duration::from_secs(5),
                    trigger: DrainTrigger::Reload {
                        reload_drain_secs: 1,
                    },
                })
            }),
        )
        .await
        .expect("budget-exhausted bridge finish_shutdown must abort promptly")
        .expect("stalled finish_shutdown join");
        assert!(stall_report.clean(), "expected clean forced bridge shutdown: {stall_report:?}");
        assert!(
            !flush3.load(Ordering::Acquire) && !shutdown3.load(Ordering::Acquire),
            "budget-exhausted bridge abort must skip flush/shutdown"
        );
    }
}

