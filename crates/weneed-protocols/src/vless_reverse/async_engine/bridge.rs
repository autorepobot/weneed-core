// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{Notify, Semaphore, mpsc};
use weneed_config_adapter::NativeVlessReverseInboundPlan;
use weneed_reality_server_flight::CancellationToken;
#[cfg(feature = "tun-tcp")]
use weneed_routing_core::Destination;
use weneed_routing_core::Host;

use crate::native_socks_transport::{
    NativeDispatch, NativeFrontendReport, NativeTcpDispatcher, NativeUploadReady,
};
use crate::socks_async_session::{AsyncSocksSessionEvent, AsyncSocksSessionObserver};
use crate::socks_handshake::{PendingSocksConnect, SocksConnectHost, SocksReplyVersion};
use crate::socks_raw_async_session::{AsyncRawSocksSessionReport, RawUploadReady};
#[cfg(feature = "tun-tcp")]
use crate::tun_udp_outbound::TunUdpDispatcher;
use crate::vless_raw_io::{RawReader, RawWriter};
use crate::vless_raw_native::RawEndpoint;
use crate::vless_raw_state::RawSessionFacts;

use super::super::ledger::{
    DrainTrigger, WorkerPoolLedger, WorkerState, effective_drain_timeout,
};
use super::super::wire::{
    BRIDGE_CONTROL_INACTIVITY_TIMEOUT, ControlState, MAX_MUX_TCP_CHUNK, MUX_OPT_DATA,
    MUX_OPT_ERROR, MuxFrame, MuxNet, MuxSourcePair, MuxStatus, MuxTarget, decode_control_message,
};
use super::streams::{
    ReverseIoRuntime, SUBSTREAM_CHANNEL_CAP, WRITER_CMD_CAP, WorkerReadHalf, WorkerWriteHalf,
};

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

pub(super) static NEXT_BRIDGE_REGISTRY_ID: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(1);

pub(super) struct BridgeRegistryGuard {
    pub(super) registry: Arc<crate::vless_raw_state::RawRegistry>,
    pub(super) id: usize,
}

impl BridgeRegistryGuard {
    pub(super) fn register(registry: &Arc<crate::vless_raw_state::RawRegistry>) -> Self {
        const HIGH_BIT: usize = 1usize << (usize::BITS - 1);
        let seq = NEXT_BRIDGE_REGISTRY_ID.fetch_add(1, Ordering::Relaxed);
        let id = HIGH_BIT | (seq & !HIGH_BIT);
        registry.insert(id);
        Self {
            registry: Arc::clone(registry),
            id,
        }
    }
}

impl Drop for BridgeRegistryGuard {
    fn drop(&mut self) {
        self.registry.remove(self.id);
    }
}

pub struct BridgeDispatchTargets {
    pub dispatcher: Arc<dyn NativeTcpDispatcher<Session = RawUploadReady>>,
    pub registry: Arc<crate::vless_raw_state::RawRegistry>,
    #[cfg(feature = "tun-tcp")]
    pub udp_dispatcher: Option<Arc<dyn TunUdpDispatcher>>,
    pub inbound: Arc<weneed_routing_core::InboundIdentity>,
    pub stats: Arc<crate::stats_runtime::StatsCollector>,
    pub policy_enforcer: Arc<crate::PolicyEnforcer>,
    pub outbound_tags: Arc<[Box<str>]>,
    pub establishment_timeout: Duration,
}

pub(super) struct BridgeWorkerHandle {
    pub(super) cancel: CancellationToken,
}

pub(super) struct BridgePoolInner {
    pub(super) digest: [u8; 32],
    pub(super) plan: NativeVlessReverseInboundPlan,
    pub(super) drain_timeout_secs: u64,
    pub(super) io_runtime: Arc<ReverseIoRuntime>,
    pub(super) endpoint: RwLock<Arc<RawEndpoint>>,
    pub(super) targets: RwLock<Arc<BridgeDispatchTargets>>,
    pub(super) pool_authority: crate::NetworkAuthority,
    pub(super) ledger: Arc<Mutex<WorkerPoolLedger>>,
    pub(super) workers: Mutex<HashMap<u64, BridgeWorkerHandle>>,
    pub(super) dial_semaphore: Arc<Semaphore>,
    pub(super) dial_notify: Notify,
    pub(super) drain_notify: Arc<Notify>,
    pub(super) shutdown_flag: AtomicBool,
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
}

impl BridgeTcpWriteHalf {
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
        _tag: &str,
        digest: [u8; 32],
        plan: NativeVlessReverseInboundPlan,
        io_runtime: Arc<ReverseIoRuntime>,
        endpoint: Arc<RawEndpoint>,
        targets: BridgeDispatchTargets,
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
            endpoint: RwLock::new(endpoint),
            targets: RwLock::new(Arc::new(targets)),
            pool_authority,
            ledger: Arc::new(Mutex::new(WorkerPoolLedger::new(
                min_workers,
                max_draining,
            ))),
            workers: Mutex::new(HashMap::new()),
            dial_semaphore: Arc::new(Semaphore::new(dial_concurrency)),
            dial_notify: Notify::new(),
            drain_notify: Arc::new(Notify::new()),
            shutdown_flag: AtomicBool::new(false),
            backoff_ms: AtomicU64::new(base_ms),
            control_inactivity_timeout: BRIDGE_CONTROL_INACTIVITY_TIMEOUT,
        }))
    }

    pub(super) fn start_supervisor(&self) {
        let pool = self.clone();
        self.0.io_runtime.spawn_tracked(async move {
            loop {
                let notified = pool.0.dial_notify.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                if pool.0.shutdown_flag.load(Ordering::Acquire) {
                    break;
                }
                let deficit = pool
                    .0
                    .ledger
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .deficit();
                if deficit == 0 {
                    notified.await;
                    continue;
                }
                let Ok(permit) = Arc::clone(&pool.0.dial_semaphore).acquire_owned().await else {
                    break;
                };
                if pool.0.shutdown_flag.load(Ordering::Acquire) {
                    drop(permit);
                    break;
                }
                let dial_pool = pool.clone();
                pool.0.io_runtime.spawn_tracked(async move {
                    let _permit = permit;
                    dial_pool.dial_one_worker().await;
                });
                // Short yield between queued spawns so ledger reflects Connecting state.
                tokio::task::yield_now().await;
            }
        });
    }

    pub(super) async fn dial_one_worker(&self) {
        if self.0.shutdown_flag.load(Ordering::Acquire) {
            return;
        }
        let worker_id = {
            let mut ledger = self
                .0
                .ledger
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if ledger.deficit() == 0 {
                return;
            }
            ledger.register_connecting()
        };
        let worker_cancel = CancellationToken::new();
        self.0
            .workers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(
                worker_id,
                BridgeWorkerHandle {
                    cancel: worker_cancel.clone(),
                },
            );

        let endpoint = Arc::clone(
            &self
                .0
                .endpoint
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        );
        let facts = Arc::new(RawSessionFacts::new());
        let timeout = self
            .0
            .targets
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .establishment_timeout
            .max(Duration::from_secs(10));
        let deadline = Instant::now() + timeout;
        if let Ok(ready) = endpoint.begin_reverse(deadline, &worker_cancel, facts).await {
            self.run_worker(worker_id, worker_cancel, ready.reader, ready.writer)
                .await;
        } else {
            self.0
                .workers
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .remove(&worker_id);
            self.0
                .ledger
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .remove_worker(worker_id);
            let delay_ms = self.next_backoff_with_jitter();
            if !self.0.shutdown_flag.load(Ordering::Acquire) {
                tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                self.0.dial_notify.notify_waiters();
            }
        }
    }

    pub(super) fn next_backoff_with_jitter(&self) -> u64 {
        let base = self
            .0
            .plan
            .reconnect_interval_secs()
            .saturating_mul(1000)
            .clamp(100, 30_000);
        let max_ms = (base.saturating_mul(16)).clamp(1_000, 30_000);
        let cur = self.0.backoff_ms.load(Ordering::Acquire).clamp(base, max_ms);
        let next = cur.saturating_mul(2).min(max_ms);
        self.0.backoff_ms.store(next, Ordering::Release);
        let mut rng_byte = [0u8; 1];
        let _ = SystemRandom::new().fill(&mut rng_byte);
        let jitter = (cur / 4).saturating_mul(u64::from(rng_byte[0])) / 256;
        cur.saturating_add(jitter)
    }

    pub(super) fn reset_backoff(&self) {
        let base = self
            .0
            .plan
            .reconnect_interval_secs()
            .saturating_mul(1000)
            .clamp(100, 30_000);
        self.0.backoff_ms.store(base, Ordering::Release);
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
        let write_half = WorkerWriteHalf::ClientRaw { writer };
        let (writer_tx, writer_rx) = mpsc::channel::<MuxFrame>(WRITER_CMD_CAP);
        let substreams: Arc<Mutex<HashMap<u16, mpsc::Sender<Vec<u8>>>>> =
            Arc::new(Mutex::new(HashMap::new()));

        let read_task = self.run_bridge_read_loop(
            worker_id,
            read_half,
            Arc::clone(&substreams),
            writer_tx,
            worker_cancel.clone(),
        );
        let write_task = run_bridge_write_loop(write_half, writer_rx, worker_cancel);

        tokio::join!(read_task, write_task);
        substreams
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
        self.0
            .workers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&worker_id);
        self.0
            .ledger
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove_worker(worker_id);
        self.0.drain_notify.notify_waiters();
        if !self.0.shutdown_flag.load(Ordering::Acquire) {
            self.0.dial_notify.notify_waiters();
        }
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
        Some(started + runtime_budget)
    }

    async fn run_bridge_read_loop(
        &self,
        worker_id: u64,
        mut read_half: WorkerReadHalf,
        read_subs: Arc<Mutex<HashMap<u16, mpsc::Sender<Vec<u8>>>>>,
        read_tx: mpsc::Sender<MuxFrame>,
        read_cancel: CancellationToken,
    ) {
        let last_ctrl = Mutex::new(Instant::now());
        let control_sid = AtomicUsize::new(0);
        let drain_flag = Arc::new(AtomicBool::new(false));
        let control_timeout = self.0.control_inactivity_timeout;
        let mut drain_deadline: Option<Instant> = None;
        let mut graceful_drain_complete = false;
        loop {
            let drain_notified = self.0.drain_notify.notified();
            tokio::pin!(drain_notified);
            drain_notified.as_mut().enable();
            let is_draining = drain_flag.load(Ordering::Acquire);
            if is_draining && self.is_worker_draining_idle(worker_id) {
                graceful_drain_complete = true;
                break;
            }
            let sleep_until = *last_ctrl
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                + control_timeout;
            let frame = tokio::select! {
                biased;
                () = read_cancel.cancelled() => break,
                () = wait_optional_deadline(drain_deadline), if drain_deadline.is_some() => {
                    eprintln!(
                        "WARN [vlessReverse] bridge worker {} exceeded drainTimeoutSecs ({}s); forcing close",
                        worker_id, self.0.drain_timeout_secs
                    );
                    break;
                }
                () = &mut drain_notified, if is_draining => {
                    if self.is_worker_draining_idle(worker_id) {
                        graceful_drain_complete = true;
                        break;
                    }
                    continue;
                }
                () = tokio::time::sleep_until(sleep_until.into()), if !is_draining => {
                    // 60s inactivity without control heartbeat -> recycle worker.
                    break;
                }
                res = read_half.read_mux_frame() => match res {
                    Ok(f) => f,
                    Err(_) => break,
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
            self.dispatch_bridge_business_frame(
                worker_id,
                frame,
                &read_subs,
                &read_tx,
                &read_cancel,
                &drain_flag,
            )
            .await;
        }
        if !graceful_drain_complete {
            read_cancel.cancel();
        }
        drop(read_tx);
    }

    async fn dispatch_bridge_business_frame(
        &self,
        worker_id: u64,
        frame: MuxFrame,
        read_subs: &ReadSubMap,
        read_tx: &mpsc::Sender<MuxFrame>,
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

    fn handle_bridge_new_substream(
        &self,
        worker_id: u64,
        frame: MuxFrame,
        read_subs: &ReadSubMap,
        read_tx: &mpsc::Sender<MuxFrame>,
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
        let sp_drain = Arc::clone(read_drain_flag);
        self.0.io_runtime.spawn_tracked(async move {
            Box::pin(sp_pool.serve_bridge_substream(
                sid, target, endpoints, sub_rx, sp_tx, sp_cancel,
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
            if reap && sp_drain.load(Ordering::Acquire) {
                sp_pool.0.drain_notify.notify_waiters();
            }
        });
    }

    pub(super) async fn serve_bridge_substream(
        &self,
        session_id: u16,
        target: MuxTarget,
        endpoints: Option<MuxSourcePair>,
        sub_rx: mpsc::Receiver<Vec<u8>>,
        writer_tx: mpsc::Sender<MuxFrame>,
        worker_cancel: CancellationToken,
    ) {
        let (source_addr, local_addr_opt) = endpoints
            .as_ref()
            .map_or((None, None), MuxSourcePair::to_socket_addrs);
        let effective_local = local_addr_opt
            .unwrap_or_else(|| SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0));
        let targets = Arc::clone(
            &self
                .0
                .targets
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        );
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
                    (deadline, &worker_cancel),
                ))
                .await;
            }
            MuxNet::Udp => {
                #[cfg(feature = "tun-tcp")]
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
                #[cfg(not(feature = "tun-tcp"))]
                {
                    let _ = (sub_rx, &ended);
                }
            }
        }
        if !ended.swap(true, Ordering::AcqRel) {
            send_mux_end(&writer_tx, session_id, 0);
        }
    }

    pub(super) fn update_generation(
        &self,
        endpoint: Arc<RawEndpoint>,
        targets: BridgeDispatchTargets,
    ) {
        *self
            .0
            .endpoint
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = endpoint;
        *self
            .0
            .targets
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Arc::new(targets);
    }

    pub(super) fn drain_and_shutdown(&self, trigger: DrainTrigger) {
        self.0.shutdown_flag.store(true, Ordering::Release);
        let worker_ids = self
            .0
            .ledger
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .all_ids();
        {
            let mut ledger = self
                .0
                .ledger
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            for id in worker_ids {
                ledger.begin_drain(id);
            }
        }
        self.0.dial_notify.notify_waiters();
        let budget = effective_drain_timeout(self.0.drain_timeout_secs, trigger);
        if !budget.is_zero() {
            let deadline = Instant::now() + budget;
            let runtime_guard = self
                .0
                .io_runtime
                .runtime
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(rt) = runtime_guard.as_ref() {
                rt.block_on(async {
                    loop {
                        let n = self.0.drain_notify.notified();
                        tokio::pin!(n);
                        n.as_mut().enable();
                        let has_active = self
                            .0
                            .ledger
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .has_any_draining_with_active();
                        if !has_active {
                            break;
                        }
                        let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
                            break;
                        };
                        let _ = tokio::time::timeout(rem, n).await;
                    }
                });
            }
        }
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
        self.0.io_runtime.wait_idle_sync(Duration::from_secs(2));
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
    loop {
        tokio::select! {
            biased;
            () = write_cancel.cancelled() => break,
            frame = writer_rx.recv() => {
                let Some(frame) = frame else { break };
                if write_half.send_mux_frame(frame).await.is_err() {
                    break;
                }
            }
        }
    }
    write_cancel.cancel();
    write_half.shutdown().await;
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
        let ctx = crate::proxy_protocol::InboundEndpointContext::direct_tcp(effective_local, src)
            .without_physical_socket_options();
        pending = pending.with_endpoint_context(ctx);
    } else if let Some(loc) = local_addr_opt {
        let ctx = crate::proxy_protocol::InboundEndpointContext::unix_local(loc, false);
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
    };
    let reg_guard = BridgeRegistryGuard::register(&targets.registry);
    let mut sniff_source = crate::native_socks_transport::BufferedStreamSniffSource::new(
        &mut mux_reader,
        Vec::new(),
    );
    let dispatched = targets
        .dispatcher
        .dispatch_tcp(crate::native_socks_transport::TcpDispatchRequest {
            pending: &pending,
            session_id: Some(reg_guard.id),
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
    let _ = Box::pin(session.serve_ready_split_io(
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

#[cfg(feature = "tun-tcp")]
async fn relay_bridge_udp_packets(
    session_id: u16,
    target: &MuxTarget,
    conn: crate::tun_udp_outbound::TunUdpConnection,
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

#[cfg(feature = "tun-tcp")]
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
        Err(crate::udp_hooks::TunUdpError::Dispatch(crate::TcpDispatchError::DnsIntercept))
            if dns_hijack.is_some() =>
        {
            let Ok(open) = crate::udp_hooks::TunUdpConnection::open_dns_hijack(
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

    fn test_bridge_pool(drain_timeout_secs: u64) -> BridgePool {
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
                runtime: None,
            },
        )
        .unwrap();
        let targets = BridgeDispatchTargets {
            dispatcher: Arc::new(RejectDispatcher),
            registry: Arc::new(crate::vless_raw_state::RawRegistry::default()),
            #[cfg(feature = "tun-tcp")]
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
            "rev-in",
            [0u8; 32],
            rev,
            io_rt,
            Arc::new(ep),
            targets,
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
        let write_half = WorkerWriteHalf::Plain { io: Box::pin(bw) };
        let (writer_tx, writer_rx) = mpsc::channel::<MuxFrame>(WRITER_CMD_CAP);
        let substreams = Arc::new(Mutex::new(HashMap::new()));
        let cancel = CancellationToken::new();

        let p = pool.clone();
        let c = cancel.clone();
        let worker_task = tokio::spawn(async move {
            let r = p.run_bridge_read_loop(worker_id, read_half, substreams, writer_tx, c.clone());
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
        let write_half = WorkerWriteHalf::Plain { io: Box::pin(bw) };
        let (writer_tx, writer_rx) = mpsc::channel::<MuxFrame>(WRITER_CMD_CAP);
        let substreams = Arc::new(Mutex::new(HashMap::new()));
        let cancel = CancellationToken::new();

        let p = pool.clone();
        let c = cancel.clone();
        let worker_task = tokio::spawn(async move {
            let r = p.run_bridge_read_loop(worker_id, read_half, substreams, writer_tx, c.clone());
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
                c2.clone(),
            );
            let w = run_bridge_write_loop(
                WorkerWriteHalf::Plain { io: Box::pin(bw2) },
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
}

