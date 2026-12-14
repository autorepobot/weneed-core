// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Nonblocking TCP connect completion and lifetime checks.

use std::io;
use std::net::{IpAddr, TcpStream};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

#[cfg(not(windows))]
use mio::net::TcpStream as MioTcpStream;
#[cfg(not(windows))]
use mio::{Events, Interest, Poll, Token};
use socket2::Socket;
use tokio::net::TcpStream as TokioTcpStream;
use tokio::sync::watch;
use weneed_reality_server_flight::CancellationToken;

use super::{FailureOrigin, PlatformCounters, PlatformNetworkError, PlatformNetworkInner};

#[cfg(not(windows))]
const CONNECT_TOKEN: Token = Token(0);

pub(super) struct PlatformTcpConnectAttempt {
    pub(super) socket: Socket,
    pub(super) immediately_connected: bool,
    pub(super) tcp_no_delay: bool,
    pub(super) counters: Arc<PlatformNetworkInner>,
    pub(super) path_lease: Option<crate::PathLease>,
    pub(super) resolved_bind_interface: Option<Box<str>>,
    pub(super) record_connected_egress: bool,
    pub(super) netns_name: Option<Box<str>>,
    #[cfg(target_os = "linux")]
    pub(super) netns_handle: Option<Arc<crate::netns_runtime::LinuxNetnsHandle>>,
}

// A future may be dropped while the real nonblocking connection is waiting for writability.
struct PendingTcpFinish<'a>(Option<&'a PlatformCounters>);

impl Drop for PendingTcpFinish<'_> {
    fn drop(&mut self) {
        if let Some(counters) = self.0 {
            counters.fail(FailureOrigin::FinishTokio, PlatformNetworkError::Cancelled);
        }
    }
}

async fn wait_for_path_loss(lease: Option<&crate::PathLease>) {
    if let Some(lease) = lease {
        lease.cancelled().await;
    } else {
        std::future::pending::<()>().await;
    }
}

impl PlatformTcpConnectAttempt {
    pub(super) fn finish(
        self,
        deadline: Instant,
        poll_interval: Duration,
        cancellation: &CancellationToken,
    ) -> Result<TcpStream, PlatformNetworkError> {
        self.finish_inner(deadline, poll_interval, cancellation, None)
    }

    pub(super) fn finish_with_lease(
        self,
        deadline: Instant,
        poll_interval: Duration,
        cancellation: &CancellationToken,
        lease: &crate::PathLease,
    ) -> Result<TcpStream, PlatformNetworkError> {
        self.finish_inner(deadline, poll_interval, cancellation, Some(lease))
    }

    fn finish_inner(
        self,
        deadline: Instant,
        poll_interval: Duration,
        cancellation: &CancellationToken,
        lease: Option<&crate::PathLease>,
    ) -> Result<TcpStream, PlatformNetworkError> {
        let owned_lease = self.path_lease.clone();
        let lease = lease.or(owned_lease.as_ref());
        let counters = Arc::clone(&self.counters);
        let result = check_lifetime_with_lease(deadline, cancellation, lease).and_then(|()| {
            if self.immediately_connected {
                let stream: TcpStream = self.socket.into();
                finalize_stream(stream, self.tcp_no_delay)
            } else {
                self.wait(deadline, poll_interval, cancellation, lease)
            }
        });
        match result {
            Ok(stream) => {
                counters
                    .counters
                    .connects_completed
                    .fetch_add(1, Ordering::AcqRel);
                Ok(stream)
            }
            Err(error) => Err(counters.counters.fail(FailureOrigin::FinishSync, error)),
        }
    }

    #[cfg(windows)]
    fn wait(
        self,
        deadline: Instant,
        poll_interval: Duration,
        cancellation: &CancellationToken,
        lease: Option<&crate::PathLease>,
    ) -> Result<TcpStream, PlatformNetworkError> {
        // Keep the physical socket out of Mio's Windows AFD registration
        // path. SO_ERROR surfaces a failed connect. A one-byte MSG_PEEK does
        // not consume application data: WSAENOTCONN means that connect is
        // still pending, while WSAEWOULDBLOCK means that the socket is
        // connected and currently has no readable data. The bounded sleep
        // preserves prompt cancellation without another socket owner.
        let stream: TcpStream = self.socket.into();
        let mut byte = [0_u8; 1];
        loop {
            check_lifetime_with_lease(deadline, cancellation, lease)?;
            if let Some(error) = stream.take_error().map_err(|error| {
                observe_connect_io_error("sync_take_error", &error);
                wait_error(&error)
            })? {
                observe_connect_io_error("sync_pending_so_error", &error);
                return Err(PlatformNetworkError::Connect {
                    kind: super::PlatformIoErrorKind::from_io_error(&error),
                });
            }
            match stream.peek(&mut byte) {
                Ok(_) => {
                    check_lifetime_with_lease(deadline, cancellation, lease)?;
                    break;
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    check_lifetime_with_lease(deadline, cancellation, lease)?;
                    break;
                }
                Err(error) if error.kind() == io::ErrorKind::NotConnected => {}
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => {
                    observe_connect_io_error("sync_pending_peek", &error);
                    return Err(PlatformNetworkError::Connect {
                        kind: super::PlatformIoErrorKind::from_io_error(&error),
                    });
                }
            }
            let timeout = remaining(deadline, cancellation)?.min(poll_interval);
            std::thread::sleep(timeout);
        }
        finalize_stream(stream, self.tcp_no_delay)
    }

    #[cfg(not(windows))]
    fn wait(
        self,
        deadline: Instant,
        poll_interval: Duration,
        cancellation: &CancellationToken,
        lease: Option<&crate::PathLease>,
    ) -> Result<TcpStream, PlatformNetworkError> {
        let stream: TcpStream = self.socket.into();
        let mut stream = MioTcpStream::from_std(stream);
        let mut poll = Poll::new().map_err(|error| wait_error(&error))?;
        poll.registry()
            .register(&mut stream, CONNECT_TOKEN, Interest::WRITABLE)
            .map_err(|error| wait_error(&error))?;
        let mut events = Events::with_capacity(4);
        loop {
            let timeout = remaining(deadline, cancellation)?.min(poll_interval);
            events.clear();
            match poll.poll(&mut events, Some(timeout)) {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(wait_error(&error)),
            }
            check_lifetime_with_lease(deadline, cancellation, lease)?;
            if let Some(error) = stream
                .take_error()
                .map_err(|error| wait_error(&error))?
            {
                return Err(PlatformNetworkError::Connect {
                    kind: super::PlatformIoErrorKind::from_io_error(&error),
                });
            }
            if !events.iter().any(|event| event.token() == CONNECT_TOKEN) {
                continue;
            }
            match stream.peer_addr() {
                Ok(_) => break,
                Err(error) if is_connect_pending(&error) => {}
                Err(error) => {
                    return Err(PlatformNetworkError::Connect {
                        kind: super::PlatformIoErrorKind::from_io_error(&error),
                    });
                }
            }
        }
        poll.registry()
            .deregister(&mut stream)
            .map_err(|error| finalize_error(&error))?;
        let stream = TcpStream::from(stream);
        finalize_stream(stream, self.tcp_no_delay)
    }

    pub(super) async fn finish_tokio(
        self,
        deadline: Instant,
        cancellation: &CancellationToken,
        mut cancellation_wake: watch::Receiver<bool>,
    ) -> Result<TokioTcpStream, PlatformNetworkError> {
        let check_wake = cancellation_wake.clone();
        self.finish_tokio_wait(
            deadline,
            || check_tokio_lifetime(deadline, cancellation, &check_wake),
            async move {
                let _ = cancellation_wake.changed().await;
            },
        )
        .await
    }

    pub(super) async fn finish_tokio_wait<C, F>(
        self,
        deadline: Instant,
        check: C,
        cancelled: F,
    ) -> Result<TokioTcpStream, PlatformNetworkError>
    where
        C: Fn() -> Result<(), PlatformNetworkError>,
        F: std::future::Future<Output = ()>,
    {
        let counters = Arc::clone(&self.counters);
        let tcp_no_delay = self.tcp_no_delay;
        let path_lease = self.path_lease.clone();
        let egress_meta = ConnectedEgressMeta::from_parts(
            self.record_connected_egress,
            self.resolved_bind_interface,
            self.netns_name,
            #[cfg(target_os = "linux")]
            self.netns_handle,
        );
        let check = || check_path_lease_active(&check, path_lease.as_ref());
        let path_cancelled = wait_for_path_loss(path_lease.as_ref());
        let mut pending = PendingTcpFinish(Some(&counters.counters));
        tokio::pin!(cancelled);
        tokio::pin!(path_cancelled);
        let result = async {
            check()?;
            let stream: TcpStream = self.socket.into();
            let stream =
                TokioTcpStream::from_std(stream).map_err(|error| finalize_error(&error))?;
            if !self.immediately_connected {
                loop {
                    check()?;
                    let writable = stream.writable();
                    let deadline = tokio::time::Instant::from_std(deadline);
                    tokio::select! {
                        biased;
                        () = &mut cancelled => {
                            return Err(PlatformNetworkError::Cancelled);
                        }
                        () = &mut path_cancelled => {
                            return Err(PlatformNetworkError::NetworkAdmission(crate::NetworkAdmissionError::StaleCandidate));
                        }
                        () = tokio::time::sleep_until(deadline) => {
                            return Err(PlatformNetworkError::DeadlineExceeded);
                        }
                        ready = writable => {
                            ready.map_err(|error| wait_error(&error))?;
                        }
                    }
                    check()?;
                    if let Some(error) = stream
                        .take_error()
                        .map_err(|error| wait_error(&error))?
                    {
                        return Err(PlatformNetworkError::Connect {
                            kind: super::PlatformIoErrorKind::from_io_error(&error),
                        });
                    }
                    match stream.peer_addr() {
                        Ok(_) => break,
                        Err(error) if is_connect_pending(&error) => {}
                        Err(error) => {
                            return Err(PlatformNetworkError::Connect {
                                kind: super::PlatformIoErrorKind::from_io_error(&error),
                            });
                        }
                    }
                }
            }
            stream
                .set_nodelay(tcp_no_delay)
                .map_err(|error| finalize_error(&error))?;
            check()?;
            egress_meta.record_for_stream(&stream);
            Ok(stream)
        }
        .await;
        pending.0 = None;
        match result {
            Ok(stream) => {
                counters
                    .counters
                    .connects_completed
                    .fetch_add(1, Ordering::AcqRel);
                Ok(stream)
            }
            Err(error) => Err(counters.counters.fail(FailureOrigin::FinishTokio, error)),
        }
    }
}

fn check_path_lease_active<C>(
    check: &C,
    path_lease: Option<&crate::PathLease>,
) -> Result<(), PlatformNetworkError>
where
    C: Fn() -> Result<(), PlatformNetworkError>,
{
    check()?;
    if path_lease.is_some_and(crate::PathLease::is_cancelled) {
        return Err(PlatformNetworkError::NetworkAdmission(
            crate::NetworkAdmissionError::StaleCandidate,
        ));
    }
    Ok(())
}

struct ConnectedEgressMeta {
    enabled: bool,
    bind_interface: Option<Box<str>>,
    netns_name: Option<Box<str>>,
    #[cfg(target_os = "linux")]
    netns_handle: Option<Arc<crate::netns_runtime::LinuxNetnsHandle>>,
}

impl ConnectedEgressMeta {
    fn from_parts(
        enabled: bool,
        bind_interface: Option<Box<str>>,
        netns_name: Option<Box<str>>,
        #[cfg(target_os = "linux")] netns_handle: Option<
            Arc<crate::netns_runtime::LinuxNetnsHandle>,
        >,
    ) -> Self {
        Self {
            enabled,
            bind_interface,
            netns_name,
            #[cfg(target_os = "linux")]
            netns_handle,
        }
    }

    fn record_for_stream(self, stream: &TokioTcpStream) {
        if self.enabled
            && let (Ok(local), Ok(peer)) = (stream.local_addr(), stream.peer_addr())
        {
            crate::anti_dpi::tcp_fragment::record_connected_tcp_egress(
                local,
                peer,
                crate::anti_dpi::tcp_fragment::ConnectedTcpEgressRecord {
                    bind_interface: self.bind_interface,
                    netns_name: self.netns_name,
                    #[cfg(target_os = "linux")]
                    netns_handle: self.netns_handle,
                },
            );
        }
    }
}

pub(super) fn observe_connect_io_error(stage: &'static str, error: &io::Error) {
    // Preserve the original failure before its public stable-category mapping.
    // The existing opt-in observer bounds retained events and logs no payload.
    crate::h2_diag_observe::note_lifecycle_event("platform:connect_io_error", || {
        format!(
            "stage={stage};kind={:?};raw_os_error={:?}",
            error.kind(),
            error.raw_os_error()
        )
    });
}

fn finalize_stream(
    stream: TcpStream,
    tcp_no_delay: bool,
) -> Result<TcpStream, PlatformNetworkError> {
    stream.set_nonblocking(false).map_err(|error| {
        observe_connect_io_error("finalize_blocking", &error);
        finalize_error(&error)
    })?;
    stream.set_nodelay(tcp_no_delay).map_err(|error| {
        observe_connect_io_error("finalize_nodelay", &error);
        finalize_error(&error)
    })?;
    Ok(stream)
}

fn wait_error(error: &io::Error) -> PlatformNetworkError {
    PlatformNetworkError::Wait {
        kind: super::PlatformIoErrorKind::from_io_error(error),
    }
}

fn finalize_error(error: &io::Error) -> PlatformNetworkError {
    PlatformNetworkError::Finalize {
        kind: super::PlatformIoErrorKind::from_io_error(error),
    }
}

pub(super) fn selected_lease_source(
    lease: &crate::PathLease,
    configured: Option<IpAddr>,
    target_is_ipv4: bool,
) -> Result<Option<IpAddr>, PlatformNetworkError> {
    let selected = lease.path().local_address;
    let additional = lease.path().additional_local_addresses();
    match (selected, configured) {
        (None, configured) => Ok(configured),
        (Some(primary), Some(cfg)) => {
            if cfg.is_ipv4() != target_is_ipv4 {
                return Err(PlatformNetworkError::SourceFamilyMismatch);
            }
            if cfg != primary && !additional.contains(&cfg) {
                return Err(PlatformNetworkError::SourceSelectionConflict);
            }
            Ok(Some(cfg))
        }
        (Some(primary), None) => {
            if primary.is_ipv4() == target_is_ipv4 {
                return Ok(Some(primary));
            }
            if let Some(&alt) = additional.iter().find(|addr| addr.is_ipv4() == target_is_ipv4) {
                return Ok(Some(alt));
            }
            Err(PlatformNetworkError::SourceFamilyMismatch)
        }
    }
}
pub(super) fn check_lifetime(
    deadline: Instant,
    cancellation: &CancellationToken,
) -> Result<(), PlatformNetworkError> {
    remaining(deadline, cancellation).map(|_| ())
}

pub(super) fn check_lifetime_with_lease(
    deadline: Instant,
    cancellation: &CancellationToken,
    lease: Option<&crate::PathLease>,
) -> Result<(), PlatformNetworkError> {
    check_lifetime(deadline, cancellation)?;
    if lease.is_some_and(crate::PathLease::is_cancelled) {
        return Err(PlatformNetworkError::NetworkAdmission(
            crate::NetworkAdmissionError::StaleCandidate,
        ));
    }
    Ok(())
}

pub(super) fn check_tokio_lifetime(
    deadline: Instant,
    cancellation: &CancellationToken,
    cancellation_wake: &watch::Receiver<bool>,
) -> Result<(), PlatformNetworkError> {
    if *cancellation_wake.borrow() {
        return Err(PlatformNetworkError::Cancelled);
    }
    check_lifetime(deadline, cancellation)
}

pub(super) fn check_lifetime_counted(
    deadline: Instant,
    cancellation: &CancellationToken,
    counters: &PlatformCounters,
) -> Result<(), PlatformNetworkError> {
    match check_lifetime(deadline, cancellation) {
        Ok(()) => Ok(()),
        Err(error) => Err(counters.fail(FailureOrigin::Begin, error)),
    }
}

pub(super) fn check_tcp_lifetime_counted(
    deadline: Instant,
    cancellation: &CancellationToken,
    counters: &PlatformCounters,
) -> Result<(), PlatformNetworkError> {
    check_lifetime(deadline, cancellation)
        .map_err(|error| counters.fail(FailureOrigin::BeginTcpLifetime, error))
}

fn remaining(
    deadline: Instant,
    cancellation: &CancellationToken,
) -> Result<Duration, PlatformNetworkError> {
    if cancellation.is_cancelled() {
        return Err(PlatformNetworkError::Cancelled);
    }
    let now = Instant::now();
    if now >= deadline {
        return Err(PlatformNetworkError::DeadlineExceeded);
    }
    Ok(deadline.duration_since(now))
}

pub(super) fn is_connect_pending(error: &io::Error) -> bool {
    if matches!(
        error.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::NotConnected
    ) {
        return true;
    }
    #[cfg(unix)]
    {
        matches!(
            error.raw_os_error(),
            Some(libc::EINPROGRESS | libc::EALREADY)
        )
    }
    #[cfg(windows)]
    {
        matches!(error.raw_os_error(), Some(10035..=10037))
    }
    #[cfg(not(any(unix, windows)))]
    {
        false
    }
}
