// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Rotate the client's active datagram path while draining the old socket.

use aws_lc_rs::rand as lc_rand;
use quinn::{
    AsyncUdpSocket, UdpPoller,
    udp::{RecvMeta, Transmit},
};
use std::future::Future;
use std::io::{self, IoSliceMut};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::{
    Arc, Mutex, Weak,
    atomic::{AtomicBool, Ordering},
};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};
use weneed_config_adapter::{NativeQuicHoppingPlan, NativeQuicHoppingTargetIp};

fn csprng_u32() -> io::Result<u32> {
    let mut bytes = [0u8; 4];
    lc_rand::fill(&mut bytes).map_err(|_| io::Error::other("CSPRNG failure"))?;
    Ok(u32::from_le_bytes(bytes))
}

fn csprng_u64() -> io::Result<u64> {
    let mut bytes = [0u8; 8];
    lc_rand::fill(&mut bytes).map_err(|_| io::Error::other("CSPRNG failure"))?;
    Ok(u64::from_le_bytes(bytes))
}

fn csprng_u128() -> io::Result<u128> {
    let mut bytes = [0u8; 16];
    lc_rand::fill(&mut bytes).map_err(|_| io::Error::other("CSPRNG failure"))?;
    Ok(u128::from_le_bytes(bytes))
}

fn sample_hop_interval(range: (u32, u32)) -> Option<Duration> {
    let (min_s, max_s) = range;
    if max_s == 0 {
        return None;
    }
    let lo = min_s.min(max_s);
    let hi = min_s.max(max_s);
    if lo == hi {
        return Some(Duration::from_secs(u64::from(lo)));
    }
    let span = u64::from(hi - lo) + 1;
    let offset = csprng_u64().map_or(0, |r| r % span);
    Some(Duration::from_secs(u64::from(lo) + offset))
}

/// Samples a concrete destination `(ip, port)` from `hopping` using canonical defaults for empty dims.
///
/// # Errors
///
/// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
pub fn sample_hop_destination(
    canonical: SocketAddr,
    hopping: &NativeQuicHoppingPlan,
) -> io::Result<SocketAddr> {
    let port = if hopping.ports.is_empty() {
        canonical.port()
    } else {
        let total: u64 = hopping
            .ports
            .iter()
            .map(|&(start, end)| u64::from(end.saturating_sub(start)) + 1)
            .sum();
        if total == 0 {
            canonical.port()
        } else {
            let mut pick = csprng_u64()? % total;
            let mut chosen = canonical.port();
            for &(start, end) in &*hopping.ports {
                let width = u64::from(end.saturating_sub(start)) + 1;
                if pick < width {
                    chosen = start.saturating_add(u16::try_from(pick).unwrap_or(u16::MAX));
                    break;
                }
                pick -= width;
            }
            chosen
        }
    };

    let ip = if hopping.ips.is_empty() {
        canonical.ip()
    } else {
        let idx = usize::try_from(csprng_u64()? % (hopping.ips.len() as u64)).unwrap_or(0);
        match hopping
            .ips
            .get(idx)
            .copied()
            .unwrap_or(NativeQuicHoppingTargetIp::Single(canonical.ip()))
        {
            NativeQuicHoppingTargetIp::Single(ip) => ip,
            NativeQuicHoppingTargetIp::Cidr { network, prefix } => match network {
                IpAddr::V4(v4) => {
                    let host_bits = 32u8.saturating_sub(prefix);
                    if host_bits == 0 {
                        IpAddr::V4(v4)
                    } else {
                        let mask = u32::MAX.checked_shl(u32::from(host_bits)).unwrap_or(0);
                        let net = u32::from(v4) & mask;
                        let rand_host = csprng_u32()? & !mask;
                        IpAddr::V4(Ipv4Addr::from(net | rand_host))
                    }
                }
                IpAddr::V6(v6) => {
                    let host_bits = 128u8.saturating_sub(prefix);
                    if host_bits == 0 {
                        IpAddr::V6(v6)
                    } else {
                        let mask = u128::MAX.checked_shl(u32::from(host_bits)).unwrap_or(0);
                        let net = u128::from(v6) & mask;
                        let rand_host = csprng_u128()? & !mask;
                        IpAddr::V6(Ipv6Addr::from(net | rand_host))
                    }
                }
            },
        }
    };

    Ok(SocketAddr::new(ip, port))
}

pub type HopDialFuture = Pin<Box<dyn Future<Output = io::Result<Arc<dyn AsyncUdpSocket>>> + Send>>;
pub type HopDialFn = Arc<dyn Fn(SocketAddr) -> HopDialFuture + Send + Sync>;

fn is_soft_udp_error(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionRefused
    ) || matches!(error.raw_os_error(), Some(10054 | 10040))
}

struct HoppingState {
    current: Arc<dyn AsyncUdpSocket>,
    previous: Option<Arc<dyn AsyncUdpSocket>>,
    poller: Pin<Box<dyn UdpPoller>>,
    destination: SocketAddr,
    next_hop_at: Option<Instant>,
    hop_in_flight: bool,
}

impl std::fmt::Debug for HoppingState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HoppingState")
            .field("destination", &self.destination)
            .field("has_previous", &self.previous.is_some())
            .field("hop_in_flight", &self.hop_in_flight)
            .finish_non_exhaustive()
    }
}

/// Client UDP socket performing initial or periodic `(IP/CIDR, port)` and local-port hopping.
///
/// Canonicalizes receive source addresses to Quinn's logical server address while rotating
/// fresh unconnected OS UDP sockets with a 1-generation `previous` overlap window.
pub struct HoppingUdpSocket {
    self_weak: Weak<Self>,
    canonical_remote: SocketAddr,
    hopping: NativeQuicHoppingPlan,
    dialer: HopDialFn,
    closed: AtomicBool,
    endpoint_driver_attached: AtomicBool,
    stop_notify: Arc<tokio::sync::Notify>,
    state: Mutex<HoppingState>,
    reader_waker: Mutex<Option<Waker>>,
    writer_waker: Mutex<Option<Waker>>,
}

impl std::fmt::Debug for HoppingUdpSocket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HoppingUdpSocket")
            .field("canonical_remote", &self.canonical_remote)
            .field("interval_secs", &self.hopping.interval_secs)
            .finish_non_exhaustive()
    }
}

impl HoppingUdpSocket {
    #[must_use]
    pub fn new(
        canonical_remote: SocketAddr,
        initial_destination: SocketAddr,
        initial_socket: Arc<dyn AsyncUdpSocket>,
        hopping: NativeQuicHoppingPlan,
        dialer: HopDialFn,
    ) -> Arc<Self> {
        let poller = Arc::clone(&initial_socket).create_io_poller();
        let next_hop_at = sample_hop_interval(hopping.interval_secs).map(|d| Instant::now() + d);
        Arc::new_cyclic(|weak| Self {
            self_weak: Weak::clone(weak),
            canonical_remote,
            hopping,
            dialer,
            closed: AtomicBool::new(false),
            endpoint_driver_attached: AtomicBool::new(false),
            stop_notify: Arc::new(tokio::sync::Notify::new()),
            state: Mutex::new(HoppingState {
                current: initial_socket,
                previous: None,
                poller,
                destination: initial_destination,
                next_hop_at,
                hop_in_flight: false,
            }),
            reader_waker: Mutex::new(None),
            writer_waker: Mutex::new(None),
        })
    }

    #[cfg(any(test, feature = "test-support"))]
    #[must_use]
    pub fn current_destination(&self) -> SocketAddr {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .destination
    }

    /// # Errors
    ///
    /// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
    pub fn current_local_addr(&self) -> io::Result<SocketAddr> {
        let sock = Arc::clone(
            &self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .current,
        );
        sock.local_addr()
    }

    pub fn mark_closed(&self) {
        self.closed.store(true, Ordering::Release);
        self.stop_notify.notify_waiters();
    }

    /// Spawns a tracked proactive hopping loop onto `aux` that dials candidate sockets on
    /// schedule and stages each one into `endpoint` via `begin_rebind_abstract` so Quinn
    /// independently pre-validates return reachability (`PATH_CHALLENGE` / `PATH_RESPONSE`)
    /// with a reserved spare remote CID before switching the active transmit path.
    ///
    /// Holds only a `Weak<HoppingUdpSocket>` inside the spawned task; `HoppingUdpSocket`
    /// never stores `quinn::Endpoint`, preventing any reference cycle.
    pub fn start_endpoint_hopping(
        self: &Arc<Self>,
        endpoint: &quinn::Endpoint,
        aux: &Arc<crate::runtime::Tasks>,
    ) {
        if self.hopping.interval_secs.1 == 0
            || self.closed.load(Ordering::Acquire)
            || self.endpoint_driver_attached.swap(true, Ordering::AcqRel)
        {
            return;
        }
        let endpoint = endpoint.clone();
        let weak = Arc::downgrade(self);
        let stop_notify = Arc::clone(&self.stop_notify);
        aux.spawn(async move {
            run_endpoint_hopping_loop(weak, stop_notify, endpoint).await;
        });
    }

    fn wake_rw(&self) {
        if let Some(w) = self
            .reader_waker
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
        {
            w.wake();
        }
        if let Some(w) = self
            .writer_waker
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
        {
            w.wake();
        }
    }

    fn maybe_trigger_hop(&self) {
        if self.endpoint_driver_attached.load(Ordering::Acquire) {
            return;
        }
        let Some(interval) = sample_hop_interval(self.hopping.interval_secs) else {
            return;
        };
        if self.closed.load(Ordering::Acquire) {
            return;
        }
        let now = Instant::now();
        let should_hop = {
            let mut state = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if state.hop_in_flight {
                false
            } else if let Some(deadline) = state.next_hop_at
                && now >= deadline
            {
                state.hop_in_flight = true;
                state.next_hop_at = Some(now + interval);
                true
            } else {
                false
            }
        };
        if !should_hop {
            return;
        }
        let Ok(next_dest) = sample_hop_destination(self.canonical_remote, &self.hopping) else {
            self.state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .hop_in_flight = false;
            return;
        };
        let weak = Weak::clone(&self.self_weak);
        let fut = (self.dialer)(next_dest);
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                let res = fut.await;
                if let Some(this) = weak.upgrade() {
                    this.finish_hop(next_dest, res);
                }
            });
        } else {
            self.state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .hop_in_flight = false;
        }
    }

    fn finish_hop(&self, next_dest: SocketAddr, result: io::Result<Arc<dyn AsyncUdpSocket>>) {
        {
            let mut state = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            state.hop_in_flight = false;
            if let Ok(new_sock) = result
                && !self.closed.load(Ordering::Acquire)
            {
                let poller = Arc::clone(&new_sock).create_io_poller();
                let old_sock = std::mem::replace(&mut state.current, new_sock);
                state.previous = Some(old_sock);
                state.poller = poller;
                state.destination = next_dest;
                state.next_hop_at =
                    sample_hop_interval(self.hopping.interval_secs).map(|d| Instant::now() + d);
            }
        }
        self.wake_rw();
    }

    fn canonicalize(&self, meta: &mut [RecvMeta], count: usize) {
        for item in meta.iter_mut().take(count) {
            item.addr = self.canonical_remote;
        }
    }
}

struct HopCandidateSocket {
    inner: Arc<dyn AsyncUdpSocket>,
    canonical_remote: SocketAddr,
    destination: SocketAddr,
}

/// Zero-socket proactive QUIC port-hopping controller for pooled `quinn::Endpoint` sessions.
///
/// Separates long-lived hopping schedule and dial state from physical UDP sockets and pollers:
/// the initial socket `S0` and all subsequent hop sockets `S1, S2, ...` are wrapped in
/// `HopCandidateSocket` and owned solely by `quinn::Endpoint` and `ConnectionDriver`, so every
/// superseded socket (including `S0`) closes promptly once its bounded drain window expires.
pub struct HoppingController {
    canonical_remote: SocketAddr,
    hopping: NativeQuicHoppingPlan,
    dialer: HopDialFn,
    closed: AtomicBool,
    endpoint_driver_attached: AtomicBool,
    stop_notify: Arc<tokio::sync::Notify>,
    next_hop_at: Mutex<Option<Instant>>,
}

impl std::fmt::Debug for HoppingController {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HoppingController")
            .field("canonical_remote", &self.canonical_remote)
            .field("interval_secs", &self.hopping.interval_secs)
            .finish_non_exhaustive()
    }
}

impl HoppingController {
    /// Wraps `initial_socket` into an endpoint-owned `AsyncUdpSocket` and returns the decoupled,
    /// zero-socket `HoppingController` handle for `SessionResources`.
    #[must_use]
    pub fn bind_initial(
        canonical_remote: SocketAddr,
        initial_destination: SocketAddr,
        initial_socket: Arc<dyn AsyncUdpSocket>,
        hopping: NativeQuicHoppingPlan,
        dialer: HopDialFn,
    ) -> (Arc<dyn AsyncUdpSocket>, Arc<Self>) {
        let endpoint_socket: Arc<dyn AsyncUdpSocket> = Arc::new(HopCandidateSocket {
            inner: initial_socket,
            canonical_remote,
            destination: initial_destination,
        });
        let next_hop_at = sample_hop_interval(hopping.interval_secs).map(|d| Instant::now() + d);
        let controller = Arc::new(Self {
            canonical_remote,
            hopping,
            dialer,
            closed: AtomicBool::new(false),
            endpoint_driver_attached: AtomicBool::new(false),
            stop_notify: Arc::new(tokio::sync::Notify::new()),
            next_hop_at: Mutex::new(next_hop_at),
        });
        (endpoint_socket, controller)
    }

    pub fn mark_closed(&self) {
        self.closed.store(true, Ordering::Release);
        self.stop_notify.notify_waiters();
    }

    /// Spawns a tracked proactive hopping loop onto `aux` that dials candidate sockets on
    /// schedule and stages each one into `endpoint` via `begin_rebind_abstract`.
    pub fn start_endpoint_hopping(
        self: &Arc<Self>,
        endpoint: &quinn::Endpoint,
        aux: &Arc<crate::runtime::Tasks>,
    ) {
        if self.hopping.interval_secs.1 == 0
            || self.closed.load(Ordering::Acquire)
            || self.endpoint_driver_attached.swap(true, Ordering::AcqRel)
        {
            return;
        }
        let endpoint = endpoint.clone();
        let weak = Arc::downgrade(self);
        let stop_notify = Arc::clone(&self.stop_notify);
        aux.spawn(async move {
            run_controller_hopping_loop(weak, stop_notify, endpoint).await;
        });
    }
}

async fn run_controller_hopping_loop(
    weak: Weak<HoppingController>,
    stop_notify: Arc<tokio::sync::Notify>,
    endpoint: quinn::Endpoint,
) {
    loop {
        let sleep_notified = stop_notify.notified();
        tokio::pin!(sleep_notified);
        sleep_notified.as_mut().enable();

        let next_deadline = {
            let Some(this) = weak.upgrade() else {
                break;
            };
            if this.closed.load(Ordering::Acquire) {
                break;
            }
            *this
                .next_hop_at
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
        };
        let Some(deadline) = next_deadline else {
            break;
        };

        tokio::select! {
            biased;
            () = &mut sleep_notified => break,
            () = tokio::time::sleep_until(deadline.into()) => {}
        }

        if endpoint.has_candidate_rebind_in_flight() {
            let settle_notified = stop_notify.notified();
            tokio::pin!(settle_notified);
            settle_notified.as_mut().enable();
            let closed = weak
                .upgrade()
                .is_none_or(|this| this.closed.load(Ordering::Acquire));
            if closed {
                break;
            }
            tokio::select! {
                biased;
                () = &mut settle_notified => break,
                () = endpoint.wait_candidate_rebind_settled() => {}
            }
        }

        endpoint.reap_expired_prev_socket();

        let dial_notified = stop_notify.notified();
        tokio::pin!(dial_notified);
        dial_notified.as_mut().enable();

        let dial_step = {
            let Some(this) = weak.upgrade() else {
                break;
            };
            if this.closed.load(Ordering::Acquire) {
                break;
            }
            if let Ok(dest) = sample_hop_destination(this.canonical_remote, &this.hopping) {
                Some((dest, (this.dialer)(dest)))
            } else {
                *this
                    .next_hop_at
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) =
                    sample_hop_interval(this.hopping.interval_secs).map(|d| Instant::now() + d);
                None
            }
        };
        let Some((next_dest, dial_fut)) = dial_step else {
            continue;
        };

        let dial_result = tokio::select! {
            biased;
            () = &mut dial_notified => break,
            res = dial_fut => res,
        };

        let Some(this) = weak.upgrade() else {
            break;
        };
        if this.closed.load(Ordering::Acquire) {
            break;
        }

        let schedule_ok = {
            let mut next_slot = this
                .next_hop_at
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if this.closed.load(Ordering::Acquire) {
                false
            } else {
                *next_slot =
                    sample_hop_interval(this.hopping.interval_secs).map(|d| Instant::now() + d);
                true
            }
        };
        if !schedule_ok {
            break;
        }

        if let Ok(new_sock) = dial_result {
            let candidate_socket: Arc<dyn AsyncUdpSocket> = Arc::new(HopCandidateSocket {
                inner: new_sock,
                canonical_remote: this.canonical_remote,
                destination: next_dest,
            });
            if endpoint.begin_rebind_abstract(candidate_socket).is_err() {
                break;
            }
        }
    }
}

impl std::fmt::Debug for HopCandidateSocket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HopCandidateSocket")
            .field("canonical_remote", &self.canonical_remote)
            .field("destination", &self.destination)
            .finish_non_exhaustive()
    }
}

impl AsyncUdpSocket for HopCandidateSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Arc::clone(&self.inner).create_io_poller()
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        let mapped = Transmit {
            destination: self.destination,
            ecn: transmit.ecn,
            contents: transmit.contents,
            segment_size: transmit.segment_size,
            src_ip: None,
        };
        match self.inner.try_send(&mapped) {
            Ok(()) => Ok(()),
            Err(err) if is_soft_udp_error(&err) => Ok(()),
            Err(err) => Err(err),
        }
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        buffers: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        match self.inner.poll_recv(cx, buffers, meta) {
            Poll::Ready(Ok(count)) => {
                for item in meta.iter_mut().take(count) {
                    item.addr = self.canonical_remote;
                }
                Poll::Ready(Ok(count))
            }
            Poll::Ready(Err(err)) if is_soft_udp_error(&err) => {
                cx.waker().wake_by_ref();
                Poll::Pending
            }
            Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
            Poll::Pending => Poll::Pending,
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        self.inner.max_transmit_segments()
    }

    fn max_receive_segments(&self) -> usize {
        self.inner.max_receive_segments()
    }

    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }
}

async fn run_endpoint_hopping_loop(
    weak: Weak<HoppingUdpSocket>,
    stop_notify: Arc<tokio::sync::Notify>,
    endpoint: quinn::Endpoint,
) {
    loop {
        let sleep_notified = stop_notify.notified();
        tokio::pin!(sleep_notified);
        sleep_notified.as_mut().enable();

        let next_deadline = {
            let Some(this) = weak.upgrade() else {
                break;
            };
            if this.closed.load(Ordering::Acquire) {
                break;
            }
            this.state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .next_hop_at
        };
        let Some(deadline) = next_deadline else {
            break;
        };

        tokio::select! {
            biased;
            () = &mut sleep_notified => break,
            () = tokio::time::sleep_until(deadline.into()) => {}
        }

        if endpoint.has_candidate_rebind_in_flight() {
            let settle_notified = stop_notify.notified();
            tokio::pin!(settle_notified);
            settle_notified.as_mut().enable();
            let closed = weak
                .upgrade()
                .is_none_or(|this| this.closed.load(Ordering::Acquire));
            if closed {
                break;
            }
            tokio::select! {
                biased;
                () = &mut settle_notified => break,
                () = endpoint.wait_candidate_rebind_settled() => {}
            }
        }

        endpoint.reap_expired_prev_socket();

        let dial_notified = stop_notify.notified();
        tokio::pin!(dial_notified);
        dial_notified.as_mut().enable();

        let dial_step = {
            let Some(this) = weak.upgrade() else {
                break;
            };
            if this.closed.load(Ordering::Acquire) {
                break;
            }
            if let Ok(dest) = sample_hop_destination(this.canonical_remote, &this.hopping) {
                Some((dest, (this.dialer)(dest)))
            } else {
                this.state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .next_hop_at =
                    sample_hop_interval(this.hopping.interval_secs).map(|d| Instant::now() + d);
                None
            }
        };
        let Some((next_dest, dial_fut)) = dial_step else {
            continue;
        };

        let dial_result = tokio::select! {
            biased;
            () = &mut dial_notified => break,
            res = dial_fut => res,
        };

        let Some(this) = weak.upgrade() else {
            break;
        };
        if this.closed.load(Ordering::Acquire) {
            break;
        }

        let schedule_ok = {
            let mut state = this
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            state.hop_in_flight = false;
            if this.closed.load(Ordering::Acquire) {
                false
            } else {
                state.next_hop_at =
                    sample_hop_interval(this.hopping.interval_secs).map(|d| Instant::now() + d);
                true
            }
        };
        if !schedule_ok {
            break;
        }

        if let Ok(new_sock) = dial_result {
            let candidate_socket: Arc<dyn AsyncUdpSocket> = Arc::new(HopCandidateSocket {
                inner: new_sock,
                canonical_remote: this.canonical_remote,
                destination: next_dest,
            });
            if endpoint.begin_rebind_abstract(candidate_socket).is_err() {
                break;
            }
        }
    }
}

impl AsyncUdpSocket for HoppingUdpSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(HoppingPoller { socket: self })
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        self.maybe_trigger_hop();
        let (sock, dest) = {
            let state = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            (Arc::clone(&state.current), state.destination)
        };
        let mapped = Transmit {
            destination: dest,
            ecn: transmit.ecn,
            contents: transmit.contents,
            segment_size: transmit.segment_size,
            src_ip: None,
        };
        match sock.try_send(&mapped) {
            Ok(()) => Ok(()),
            Err(err) if is_soft_udp_error(&err) => Ok(()),
            Err(err) => Err(err),
        }
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        buffers: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        self.maybe_trigger_hop();
        {
            *self
                .reader_waker
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(cx.waker().clone());
        }
        let (prev, current) = {
            let state = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            (state.previous.clone(), Arc::clone(&state.current))
        };

        if let Some(prev_sock) = prev {
            match prev_sock.poll_recv(cx, buffers, meta) {
                Poll::Ready(Ok(count)) => {
                    self.canonicalize(meta, count);
                    return Poll::Ready(Ok(count));
                }
                Poll::Ready(Err(err)) if is_soft_udp_error(&err) => {
                    self.state
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .previous = None;
                }
                Poll::Ready(Err(_)) => {
                    self.state
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .previous = None;
                }
                Poll::Pending => {}
            }
        }

        match current.poll_recv(cx, buffers, meta) {
            Poll::Ready(Ok(count)) => {
                self.canonicalize(meta, count);
                Poll::Ready(Ok(count))
            }
            Poll::Ready(Err(err)) if is_soft_udp_error(&err) => {
                cx.waker().wake_by_ref();
                Poll::Pending
            }
            Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
            Poll::Pending => Poll::Pending,
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.current_local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        Arc::clone(
            &self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .current,
        )
        .max_transmit_segments()
    }

    fn max_receive_segments(&self) -> usize {
        Arc::clone(
            &self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .current,
        )
        .max_receive_segments()
    }

    fn may_fragment(&self) -> bool {
        Arc::clone(
            &self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .current,
        )
        .may_fragment()
    }
}

#[derive(Debug)]
struct HoppingPoller {
    socket: Arc<HoppingUdpSocket>,
}

impl UdpPoller for HoppingPoller {
    fn poll_writable(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.socket.maybe_trigger_hop();
        *self
            .socket
            .writer_waker
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(cx.waker().clone());
        let mut state = self
            .socket
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.poller.as_mut().poll_writable(cx)
    }
}

#[cfg(test)]
mod tests;
