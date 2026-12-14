// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Synchronous and Tokio TCP outbound connect entrypoints on [`PlatformNetwork`].

use std::net::{IpAddr, SocketAddr, TcpStream};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use socket2::SockAddr;
use tokio::net::TcpStream as TokioTcpStream;
use tokio::sync::watch;
use weneed_reality_server_flight::CancellationToken;

use super::connect_attempt::{
    PlatformTcpConnectAttempt, check_lifetime, check_lifetime_with_lease,
    check_tcp_lifetime_counted, check_tokio_lifetime, is_connect_pending,
    observe_connect_io_error, selected_lease_source,
};
use super::socket_options::{OutboundSocketOptionContext, suppress_tfo_for_network_selection};
use super::tfo_stream::{
    DeferredEgressMeta, DeferredTfoCancellation, DeferredTfoTcpStream, PendingTfoSocket,
    PlatformTcpStream,
};
use super::{
    FailureOrigin, PlatformAddressFamily, PlatformIoErrorKind, PlatformNetwork,
    PlatformNetworkError, PlatformNetworkPurpose, PlatformSocketDescriptor, PlatformSocketKind,
};

struct PreparedBoundTcpSocket {
    socket: socket2::Socket,
    target: SocketAddr,
    path_lease: Option<crate::PathLease>,
    applied_bind_interface: Option<String>,
}

#[derive(Clone, Copy)]
struct DeferredTfoTarget<'a> {
    purpose: PlatformNetworkPurpose,
    target: SocketAddr,
    source: Option<IpAddr>,
    deadline: Instant,
    supplied_lease: Option<&'a crate::PathLease>,
    publish_lease_on_connect: bool,
}

impl PlatformNetwork {
    /// Returns `true` when this outbound dial should defer the TCP Fast Open connect syscall
    /// until the first application write (`ConnectEx` on Windows, `connectx` on macOS/iOS,
    /// implicit-connect `sendto` on FreeBSD).
    ///
    /// Suppressed on Linux/Android (which use native `TCP_FASTOPEN_CONNECT`), on detours,
    /// under anti-DPI wrapping, during multi-candidate Happy Eyeballs races, and under
    /// `networkSelection` hybrid/fallback strategies.
    #[must_use]
    pub fn should_use_deferred_tfo(
        &self,
        anti_dpi_active: bool,
        is_multi_candidate_race: bool,
    ) -> bool {
        if !cfg!(any(
            windows,
            target_os = "macos",
            target_os = "ios",
            target_os = "freebsd"
        )) {
            return false;
        }
        if anti_dpi_active || is_multi_candidate_race || self.tcp_detour_dialer().is_some() {
            return false;
        }
        let Some(cfg) = self.outbound_dial.as_ref() else {
            return false;
        };
        cfg.tcp_fast_open == Some(true) && !suppress_tfo_for_network_selection(cfg)
    }

    /// Create, protect, bind, connect, and finalize one TCP socket.
    ///
    /// # Errors
    ///
    /// Returns a stable coverage, cancellation, deadline, policy, socket, or
    /// finalization category. No target or lower error text is retained.
    pub fn connect_tcp(
        &self,
        purpose: PlatformNetworkPurpose,
        target: SocketAddr,
        source: Option<IpAddr>,
        deadline: Instant,
        poll_interval: Duration,
        cancellation: &CancellationToken,
    ) -> Result<TcpStream, PlatformNetworkError> {
        check_lifetime(deadline, cancellation)?;
        if poll_interval.is_zero() {
            return Err(PlatformNetworkError::InvalidPollInterval);
        }
        let attempt = self.begin_tcp_connect(purpose, target, source, deadline, cancellation)?;
        attempt.finish(deadline, poll_interval, cancellation)
    }

    /// Leased Direct TCP transaction. The selected path supplies its local
    /// address before the existing create/protect/bind/connect boundary.
    ///
    /// # Errors
    ///
    /// Returns network admission failures or the original stable socket error.
    #[cfg(any(test, feature = "test-support"))]
    pub fn connect_tcp_with_lease(
        &self,
        purpose: PlatformNetworkPurpose,
        target: SocketAddr,
        source: Option<IpAddr>,
        deadline: Instant,
        poll_interval: Duration,
        cancellation: &CancellationToken,
    ) -> Result<(TcpStream, crate::PathLease), PlatformNetworkError> {
        self.connect_tcp_with_lease_scoped(
            purpose,
            target,
            source,
            deadline,
            poll_interval,
            cancellation,
            None,
        )
    }

    /// Leased Direct TCP transaction scoped to an optional [`crate::ResolverScope`].
    ///
    /// # Errors
    /// Returns network admission failures or the stable socket connect error category.
    #[allow(
        clippy::too_many_arguments,
        reason = "public scoped leased TCP connect API keeps physical identity, lifetime, and scope explicit"
    )]
    pub fn connect_tcp_with_lease_scoped(
        &self,
        purpose: PlatformNetworkPurpose,
        target: SocketAddr,
        source: Option<IpAddr>,
        deadline: Instant,
        poll_interval: Duration,
        cancellation: &CancellationToken,
        scope: Option<crate::ResolverScope>,
    ) -> Result<(TcpStream, crate::PathLease), PlatformNetworkError> {
        check_lifetime(deadline, cancellation)?;
        if poll_interval.is_zero() {
            return Err(PlatformNetworkError::InvalidPollInterval);
        }
        let candidate = self
            .authority
            .begin_candidate_scoped(scope)
            .map_err(PlatformNetworkError::NetworkAdmission)?;
        let lease = self
            .authority
            .commit_candidate(candidate)
            .map_err(PlatformNetworkError::NetworkAdmission)?;
        let source = selected_lease_source(&lease, source, target.is_ipv4())?;
        let attempt = self.begin_tcp_connect_checked(
            purpose,
            target,
            source,
            Some(&lease),
            || {
                check_lifetime_with_lease(deadline, cancellation, Some(&lease)).map_err(|error| {
                    self.inner
                        .counters
                        .fail(FailureOrigin::BeginTcpLifetime, error)
                })
            },
            |_| {},
        )?;
        let stream = attempt.finish_with_lease(deadline, poll_interval, cancellation, &lease)?;
        check_lifetime_with_lease(deadline, cancellation, Some(&lease))?;
        self.authority
            .publish_candidate(&lease)
            .map_err(PlatformNetworkError::NetworkAdmission)?;
        Ok((stream, lease))
    }

    /// Create, protect, bind, and asynchronously complete one Tokio TCP socket.
    ///
    /// This crate-private adapter keeps configured DNS and `DoH` on their
    /// current-thread runtime while preserving the same physical-socket
    /// transaction and instance-local accounting as [`Self::connect_tcp`].
    ///
    /// # Errors
    /// Returns [`PlatformNetworkError`] on lifetime expiration, cancellation, admission, or socket failure.
    pub async fn connect_tcp_tokio(
        &self,
        purpose: PlatformNetworkPurpose,
        target: SocketAddr,
        source: Option<IpAddr>,
        deadline: Instant,
        cancellation: &CancellationToken,
        cancellation_wake: watch::Receiver<bool>,
    ) -> Result<TokioTcpStream, PlatformNetworkError> {
        self.connect_tcp_tokio_for_query(
            purpose,
            target,
            source,
            deadline,
            cancellation,
            cancellation_wake,
        )
        .await
        .map(|(stream, _lease)| stream)
    }

    /// Connects a Tokio TCP stream for a DNS/query caller, returning any committed path lease.
    ///
    /// # Errors
    /// Returns [`PlatformNetworkError`] on lifetime expiration, cancellation, admission, or socket failure.
    pub async fn connect_tcp_tokio_for_query(
        &self,
        purpose: PlatformNetworkPurpose,
        target: SocketAddr,
        source: Option<IpAddr>,
        deadline: Instant,
        cancellation: &CancellationToken,
        cancellation_wake: watch::Receiver<bool>,
    ) -> Result<(TokioTcpStream, Option<crate::PathLease>), PlatformNetworkError> {
        self.connect_tcp_tokio_for_query_scoped(
            purpose,
            target,
            source,
            deadline,
            cancellation,
            cancellation_wake,
            None,
        )
        .await
    }

    /// Connects a Tokio TCP stream scoped to an optional [`crate::ResolverScope`].
    ///
    /// # Errors
    /// Returns [`PlatformNetworkError`] on lifetime expiration, cancellation, admission, or socket failure.
    #[allow(
        clippy::too_many_arguments,
        reason = "public async query TCP connect API keeps purpose, source, lifetime, wake, and scope explicit"
    )]
    pub async fn connect_tcp_tokio_for_query_scoped(
        &self,
        purpose: PlatformNetworkPurpose,
        target: SocketAddr,
        source: Option<IpAddr>,
        deadline: Instant,
        cancellation: &CancellationToken,
        cancellation_wake: watch::Receiver<bool>,
        scope: Option<crate::ResolverScope>,
    ) -> Result<(TokioTcpStream, Option<crate::PathLease>), PlatformNetworkError> {
        check_tokio_lifetime(deadline, cancellation, &cancellation_wake)?;
        if let Some(detour) = self.tcp_detour_dialer() {
            let lease = self.socket_path_lease_scoped(None, scope)?;
            let detour_cancel = CancellationToken::new();
            let mut wake = cancellation_wake;
            let mut connect_fut = Box::pin(detour.connect_tcp(target, deadline, detour_cancel.clone()));
            let stream = tokio::select! {
                biased;
                () = cancellation.cancelled() => {
                    detour_cancel.cancel();
                    return Err(PlatformNetworkError::Cancelled);
                }
                () = async {
                    while !*wake.borrow_and_update() {
                        if wake.changed().await.is_err() {
                            std::future::pending::<()>().await;
                        }
                    }
                } => {
                    detour_cancel.cancel();
                    return Err(PlatformNetworkError::Cancelled);
                }
                res = &mut connect_fut => res?,
            };
            check_tokio_lifetime(deadline, cancellation, &wake)?;
            if let Some(lease) = &lease {
                if lease.is_cancelled() {
                    return Err(PlatformNetworkError::NetworkAdmission(
                        crate::NetworkAdmissionError::StaleCandidate,
                    ));
                }
                self.authority
                    .publish_candidate(lease)
                    .map_err(PlatformNetworkError::NetworkAdmission)?;
            }
            return Ok((stream, lease));
        }
        let lease = self.socket_path_lease_scoped(None, scope)?;
        let attempt = self.begin_tcp_connect_checked(
            purpose,
            target,
            source,
            lease.as_ref(),
            || {
                check_tokio_lifetime(deadline, cancellation, &cancellation_wake).map_err(|error| {
                    self.inner
                        .counters
                        .fail(FailureOrigin::BeginTcpLifetime, error)
                })
            },
            |_| {},
        )?;
        let lease = attempt.path_lease.clone();
        let stream = attempt
            .finish_tokio(deadline, cancellation, cancellation_wake)
            .await?;
        if let Some(lease) = &lease {
            self.authority
                .publish_candidate(lease)
                .map_err(PlatformNetworkError::NetworkAdmission)?;
        }
        Ok((stream, lease))
    }

    /// Event-driven TCP completion over the existing platform transaction.
    /// The caller supplies its complete authority set without impersonating a
    /// Native H1 diagnostic identity or starting a cancellation watcher.
    ///
    /// # Errors
    /// Returns [`PlatformNetworkError`] when cancellation, deadline, policy, or socket connect fails.
    #[cfg(feature = "experimental-vless-raw-async")]
    pub async fn connect_tcp_tokio_event<C, F>(
        &self,
        purpose: PlatformNetworkPurpose,
        target: SocketAddr,
        source: Option<IpAddr>,
        deadline: Instant,
        check: C,
        cancelled: F,
    ) -> Result<TokioTcpStream, PlatformNetworkError>
    where
        C: Fn() -> Result<(), PlatformNetworkError> + Send + Sync,
        F: std::future::Future<Output = ()> + Send,
    {
        self.connect_tcp_tokio_event_impl(purpose, target, source, deadline, check, cancelled)
            .await
    }

    async fn connect_tcp_tokio_event_impl<C, F>(
        &self,
        purpose: PlatformNetworkPurpose,
        target: SocketAddr,
        source: Option<IpAddr>,
        deadline: Instant,
        check: C,
        cancelled: F,
    ) -> Result<TokioTcpStream, PlatformNetworkError>
    where
        C: Fn() -> Result<(), PlatformNetworkError> + Send + Sync,
        F: std::future::Future<Output = ()> + Send,
    {
        check()?;
        if let Some(detour) = self.tcp_detour_dialer() {
            let detour_cancel = CancellationToken::new();
            let mut connect_fut = Box::pin(detour.connect_tcp(target, deadline, detour_cancel.clone()));
            let stream = tokio::select! {
                biased;
                () = cancelled => {
                    detour_cancel.cancel();
                    return Err(check().err().unwrap_or(PlatformNetworkError::Cancelled));
                }
                res = &mut connect_fut => res?,
            };
            check()?;
            return Ok(stream);
        }
        let attempt = self.begin_tcp_connect_checked(
            purpose,
            target,
            source,
            None,
            || {
                check().map_err(|error| {
                    self.inner
                        .counters
                        .fail(FailureOrigin::BeginTcpLifetime, error)
                })
            },
            |_| {},
        )?;
        let stream = attempt
            .finish_tokio_wait(deadline, &check, cancelled)
            .await?;
        check().map_err(|error| self.inner.counters.fail(FailureOrigin::FinishTokio, error))?;
        Ok(stream)
    }

    /// Event-driven platform TCP dial returning [`PlatformTcpStream`] (deferred TFO when eligible).
    ///
    /// Preserves caller cancellation across the deferred connect lifetime via [`crate::hooks::PlatformCancellation`].
    ///
    /// # Errors
    /// Returns [`PlatformNetworkError`] when cancellation, deadline, policy, or socket connect fails.
    pub async fn connect_tcp_platform_event<K>(
        &self,
        purpose: PlatformNetworkPurpose,
        target: SocketAddr,
        source: Option<IpAddr>,
        deadline: Instant,
        cancellation: &K,
        anti_dpi_active: bool,
    ) -> Result<PlatformTcpStream, PlatformNetworkError>
    where
        K: crate::hooks::PlatformCancellation,
    {
        let check = || {
            if cancellation.is_cancelled() {
                return Err(PlatformNetworkError::Cancelled);
            }
            if Instant::now() >= deadline {
                return Err(PlatformNetworkError::DeadlineExceeded);
            }
            Ok(())
        };
        if !self.should_use_deferred_tfo(anti_dpi_active, false) {
            return self
                .connect_tcp_tokio_event_impl(
                    purpose,
                    target,
                    source,
                    deadline,
                    check,
                    cancellation.cancelled(),
                )
                .await
                .map(PlatformTcpStream::Connected);
        }
        check()?;
        let tfo_cancel = DeferredTfoCancellation::from_platform_cancellation(cancellation);
        let deferred = self.prepare_deferred_tcp_tfo(
            DeferredTfoTarget {
                purpose,
                target,
                source,
                deadline,
                supplied_lease: None,
                publish_lease_on_connect: false,
            },
            tfo_cancel,
            || {
                check().map_err(|error| {
                    self.inner
                        .counters
                        .fail(FailureOrigin::BeginTcpLifetime, error)
                })
            },
            |_| {},
        )?;
        Ok(PlatformTcpStream::DeferredTfo(Box::new(deferred)))
    }

    /// Query-scoped platform TCP dial returning [`PlatformTcpStream`] (deferred TFO when eligible).
    ///
    /// # Errors
    /// Returns [`PlatformNetworkError`] on lifetime expiration, cancellation, admission, or socket failure.
    #[allow(
        clippy::too_many_arguments,
        reason = "public platform query TCP dial keeps purpose, source, deadline, cancellation, scope, and anti-DPI explicit"
    )]
    pub async fn connect_tcp_platform_for_query_scoped(
        &self,
        purpose: PlatformNetworkPurpose,
        target: SocketAddr,
        source: Option<IpAddr>,
        deadline: Instant,
        cancellation: &CancellationToken,
        cancellation_wake: watch::Receiver<bool>,
        scope: Option<crate::ResolverScope>,
        anti_dpi_active: bool,
    ) -> Result<(PlatformTcpStream, Option<crate::PathLease>), PlatformNetworkError> {
        if !self.should_use_deferred_tfo(anti_dpi_active, false) {
            return self
                .connect_tcp_tokio_for_query_scoped(
                    purpose,
                    target,
                    source,
                    deadline,
                    cancellation,
                    cancellation_wake,
                    scope,
                )
                .await
                .map(|(stream, lease)| (PlatformTcpStream::Connected(stream), lease));
        }
        check_tokio_lifetime(deadline, cancellation, &cancellation_wake)?;
        let lease = self.socket_path_lease_scoped(None, scope)?;
        let tfo_cancel = DeferredTfoCancellation::from_query(cancellation, cancellation_wake.clone());
        let deferred = self.prepare_deferred_tcp_tfo(
            DeferredTfoTarget {
                purpose,
                target,
                source,
                deadline,
                supplied_lease: lease.as_ref(),
                publish_lease_on_connect: true,
            },
            tfo_cancel,
            || {
                check_tokio_lifetime(deadline, cancellation, &cancellation_wake).map_err(|error| {
                    self.inner
                        .counters
                        .fail(FailureOrigin::BeginTcpLifetime, error)
                })
            },
            |_| {},
        )?;
        Ok((PlatformTcpStream::DeferredTfo(Box::new(deferred)), lease))
    }

    /// Event-driven leased TCP transaction used by the selected REALITY and
    /// fixed gRPC parent paths. The resolver scope is checked again at commit.
    ///
    /// # Errors
    /// Returns [`PlatformNetworkError`] when admission, cancellation, deadline, policy, or connect fails.
    #[allow(
        clippy::too_many_arguments,
        reason = "physical identity, lifetime and scoped publication stay explicit"
    )]
    pub async fn connect_tcp_tokio_event_with_lease_scoped<C, F>(
        &self,
        purpose: PlatformNetworkPurpose,
        target: SocketAddr,
        source: Option<IpAddr>,
        deadline: Instant,
        check: C,
        cancelled: F,
        scope: Option<crate::ResolverScope>,
    ) -> Result<(TokioTcpStream, crate::PathLease), PlatformNetworkError>
    where
        C: Fn() -> Result<(), PlatformNetworkError> + Send + Sync,
        F: std::future::Future<Output = ()> + Send,
    {
        check()?;
        if let Some(detour) = self.tcp_detour_dialer() {
            let candidate = self
                .authority
                .begin_candidate_scoped(scope)
                .map_err(PlatformNetworkError::NetworkAdmission)?;
            let lease = self
                .authority
                .commit_candidate(candidate)
                .map_err(PlatformNetworkError::NetworkAdmission)?;
            let detour_cancel = CancellationToken::new();
            let mut connect_fut =
                Box::pin(detour.connect_tcp(target, deadline, detour_cancel.clone()));
            let stream = tokio::select! {
                biased;
                () = cancelled => {
                    detour_cancel.cancel();
                    return Err(check().err().unwrap_or(PlatformNetworkError::Cancelled));
                }
                () = lease.cancelled() => {
                    detour_cancel.cancel();
                    return Err(PlatformNetworkError::NetworkAdmission(
                        crate::NetworkAdmissionError::StaleCandidate,
                    ));
                }
                res = &mut connect_fut => res?,
            };
            check()?;
            if lease.is_cancelled() {
                return Err(PlatformNetworkError::NetworkAdmission(
                    crate::NetworkAdmissionError::StaleCandidate,
                ));
            }
            self.authority
                .publish_candidate(&lease)
                .map_err(PlatformNetworkError::NetworkAdmission)?;
            return Ok((stream, lease));
        }
        let candidate = self
            .authority
            .begin_candidate_scoped(scope)
            .map_err(PlatformNetworkError::NetworkAdmission)?;
        let lease = self
            .authority
            .commit_candidate(candidate)
            .map_err(PlatformNetworkError::NetworkAdmission)?;
        let source = selected_lease_source(&lease, source, target.is_ipv4())?;
        let check_with_lease = || {
            check()?;
            if lease.is_cancelled() {
                Err(PlatformNetworkError::NetworkAdmission(
                    crate::NetworkAdmissionError::StaleCandidate,
                ))
            } else {
                Ok(())
            }
        };
        let attempt = self.begin_tcp_connect_checked(
            purpose,
            target,
            source,
            Some(&lease),
            || {
                check_with_lease().map_err(|error| {
                    self.inner
                        .counters
                        .fail(FailureOrigin::BeginTcpLifetime, error)
                })
            },
            |_| {},
        )?;
        let stream = attempt
            .finish_tokio_wait(deadline, &check_with_lease, cancelled)
            .await?;
        check_with_lease()
            .map_err(|error| self.inner.counters.fail(FailureOrigin::FinishTokio, error))?;
        self.authority
            .publish_candidate(&lease)
            .map_err(PlatformNetworkError::NetworkAdmission)?;
        Ok((stream, lease))
    }

    /// Event-driven leased platform TCP dial returning [`PlatformTcpStream`] (deferred TFO when
    /// eligible and not suppressed by anti-DPI or multi-candidate racing).
    ///
    /// Preserves caller cancellation across the deferred connect lifetime via [`crate::hooks::PlatformCancellation`].
    ///
    /// # Errors
    /// Returns [`PlatformNetworkError`] when admission, cancellation, deadline, policy, or connect fails.
    #[allow(
        clippy::too_many_arguments,
        reason = "public leased platform TCP dial preserves physical identity, lifetime, scope, anti-DPI, and race flags"
    )]
    pub async fn connect_tcp_platform_event_with_lease_scoped<K>(
        &self,
        purpose: PlatformNetworkPurpose,
        target: SocketAddr,
        source: Option<IpAddr>,
        deadline: Instant,
        cancellation: &K,
        scope: Option<crate::ResolverScope>,
        anti_dpi_active: bool,
        is_multi_candidate_race: bool,
    ) -> Result<(PlatformTcpStream, crate::PathLease), PlatformNetworkError>
    where
        K: crate::hooks::PlatformCancellation,
    {
        let check = || {
            if cancellation.is_cancelled() {
                return Err(PlatformNetworkError::Cancelled);
            }
            if Instant::now() >= deadline {
                return Err(PlatformNetworkError::DeadlineExceeded);
            }
            Ok(())
        };
        if !self.should_use_deferred_tfo(anti_dpi_active, is_multi_candidate_race) {
            return self
                .connect_tcp_tokio_event_with_lease_scoped(
                    purpose,
                    target,
                    source,
                    deadline,
                    check,
                    cancellation.cancelled(),
                    scope,
                )
                .await
                .map(|(stream, lease)| (PlatformTcpStream::Connected(stream), lease));
        }
        check()?;
        let candidate = self
            .authority
            .begin_candidate_scoped(scope)
            .map_err(PlatformNetworkError::NetworkAdmission)?;
        let lease = self
            .authority
            .commit_candidate(candidate)
            .map_err(PlatformNetworkError::NetworkAdmission)?;
        let source = selected_lease_source(&lease, source, target.is_ipv4())?;
        let check_with_lease = || {
            check()?;
            if lease.is_cancelled() {
                Err(PlatformNetworkError::NetworkAdmission(
                    crate::NetworkAdmissionError::StaleCandidate,
                ))
            } else {
                Ok(())
            }
        };
        let tfo_cancel = DeferredTfoCancellation::from_platform_cancellation(cancellation);
        let deferred = self.prepare_deferred_tcp_tfo(
            DeferredTfoTarget {
                purpose,
                target,
                source,
                deadline,
                supplied_lease: Some(&lease),
                publish_lease_on_connect: true,
            },
            tfo_cancel,
            || {
                check_with_lease().map_err(|error| {
                    self.inner
                        .counters
                        .fail(FailureOrigin::BeginTcpLifetime, error)
                })
            },
            |_| {},
        )?;
        Ok((PlatformTcpStream::DeferredTfo(Box::new(deferred)), lease))
    }

    /// Dials an arbitrary routing [`weneed_routing_core::Destination`] (IP or domain)
    /// via `dial.detour`, returning the connected loopback bridge stream, committed
    /// `PathLease`, and the concrete leaf `outbound_index` selected by the detour path.
    ///
    /// # Errors
    /// Returns [`PlatformNetworkError`] when no detour is configured or admission/connect/cancellation fails.
    pub async fn connect_tcp_destination_with_lease_scoped<C, F>(
        &self,
        target: weneed_routing_core::Destination,
        deadline: Instant,
        check: C,
        cancelled: F,
        scope: Option<crate::ResolverScope>,
    ) -> Result<(TokioTcpStream, crate::PathLease, usize), PlatformNetworkError>
    where
        C: Fn() -> Result<(), PlatformNetworkError> + Send + Sync,
        F: std::future::Future<Output = ()> + Send,
    {
        check()?;
        let Some(detour) = self.tcp_detour_dialer() else {
            return Err(PlatformNetworkError::Connect {
                kind: PlatformIoErrorKind::ConnectionRefused,
            });
        };
        let candidate = self
            .authority
            .begin_candidate_scoped(scope)
            .map_err(PlatformNetworkError::NetworkAdmission)?;
        let lease = self
            .authority
            .commit_candidate(candidate)
            .map_err(PlatformNetworkError::NetworkAdmission)?;
        let detour_cancel = CancellationToken::new();
        let mut connect_fut = Box::pin(detour.connect_tcp_destination_locked(
            target,
            deadline,
            detour_cancel.clone(),
        ));
        let (stream, locked_member) = tokio::select! {
            biased;
            () = cancelled => {
                detour_cancel.cancel();
                return Err(check().err().unwrap_or(PlatformNetworkError::Cancelled));
            }
            () = lease.cancelled() => {
                detour_cancel.cancel();
                return Err(PlatformNetworkError::NetworkAdmission(
                    crate::NetworkAdmissionError::StaleCandidate,
                ));
            }
            res = &mut connect_fut => res?,
        };
        check()?;
        if lease.is_cancelled() {
            return Err(PlatformNetworkError::NetworkAdmission(
                crate::NetworkAdmissionError::StaleCandidate,
            ));
        }
        self.authority
            .publish_candidate(&lease)
            .map_err(PlatformNetworkError::NetworkAdmission)?;
        Ok((stream, lease, locked_member))
    }




    pub(super) fn begin_tcp_connect(
        &self,
        purpose: PlatformNetworkPurpose,
        target: SocketAddr,
        source: Option<IpAddr>,
        deadline: Instant,
        cancellation: &CancellationToken,
    ) -> Result<PlatformTcpConnectAttempt, PlatformNetworkError> {
        self.begin_tcp_connect_checked(
            purpose,
            target,
            source,
            None,
            || check_tcp_lifetime_counted(deadline, cancellation, &self.inner.counters),
            |_| {},
        )
    }

    fn prepare_bound_tcp_socket<C, O>(
        &self,
        purpose: PlatformNetworkPurpose,
        target: SocketAddr,
        source: Option<IpAddr>,
        supplied_lease: Option<&crate::PathLease>,
        check_counted: &C,
        descriptor_observer: O,
    ) -> Result<PreparedBoundTcpSocket, PlatformNetworkError>
    where
        C: Fn() -> Result<(), PlatformNetworkError>,
        O: FnOnce(PlatformSocketDescriptor),
    {
        if purpose.socket_kind() != PlatformSocketKind::Tcp {
            return Err(PlatformNetworkError::PurposeKindMismatch);
        }
        self.check_tun_self_loop(target.ip())?;
        let (target, link_local_iface) = self
            .resolve_socket_addr_scope_id(target, None)
            .map_err(|error| {
                self.inner.counters.fail(
                    FailureOrigin::Begin,
                    PlatformNetworkError::Bind {
                        kind: PlatformIoErrorKind::from_io_error(&error),
                    },
                )
            })?;
        self.ensure_covered(purpose)?;
        let path_lease = self.socket_path_lease(supplied_lease)?;
        let leased_source = path_lease
            .as_ref()
            .map_or(Ok(source), |lease| {
                selected_lease_source(lease, source, target.is_ipv4())
            })?;
        let (source, needs_freebind) =
            self.resolve_outbound_bind_source(leased_source, target.is_ipv4());
        let family = PlatformAddressFamily::from_address(target);
        if source.is_some_and(|source| source.is_ipv4() != target.is_ipv4()) {
            return Err(PlatformNetworkError::SourceFamilyMismatch);
        }
        let descriptor = self.descriptor(purpose, PlatformSocketKind::Tcp, family)?;
        descriptor_observer(descriptor);
        let check_path = || {
            check_counted()?;
            if let Some(lease) = &path_lease {
                self.authority
                    .with_path_lease_admission(lease, || ())
                    .map_err(PlatformNetworkError::NetworkAdmission)?;
            }
            Ok(())
        };
        check_path()?;
        let socket = self.create_tcp_socket_for_dial(descriptor, target.is_ipv6())?;
        self.apply_socket2_outbound_options(&socket, true, false, None, None)?;
        let socket = self.protect_socket(descriptor, socket, path_lease.as_ref())?;
        check_path()?;

        let bind_address = self.resolve_tcp_bind_address(source, family, target);
        let has_bound_source = !bind_address.ip().is_unspecified();
        let applied_bind_interface = self.apply_outbound_socket_options(
            &socket,
            OutboundSocketOptionContext {
                target_ip: Some(target.ip()),
                family,
                kind: PlatformSocketKind::Tcp,
                has_bound_source,
                needs_freebind,
                override_bind_interface: link_local_iface.as_deref(),
            },
        )?;
        self.record_last_resolved_bind_interface(applied_bind_interface.as_deref());
        self.authority
            .with_establishment_admission(path_lease.as_ref(), None, || {
                socket.bind(&SockAddr::from(bind_address))
            })
            .map_err(PlatformNetworkError::NetworkAdmission)?
            .map_err(|error| self.counted_bind_error(&error))?;
        self.inner
            .counters
            .sockets_bound
            .fetch_add(1, Ordering::AcqRel);
        check_path()?;

        Ok(PreparedBoundTcpSocket {
            socket,
            target,
            path_lease,
            applied_bind_interface,
        })
    }

    fn prepare_deferred_tcp_tfo<C, O>(
        &self,
        req: DeferredTfoTarget<'_>,
        cancellation: DeferredTfoCancellation,
        check_counted: C,
        descriptor_observer: O,
    ) -> Result<DeferredTfoTcpStream, PlatformNetworkError>
    where
        C: Fn() -> Result<(), PlatformNetworkError>,
        O: FnOnce(PlatformSocketDescriptor),
    {
        let DeferredTfoTarget {
            purpose,
            target,
            source,
            deadline,
            supplied_lease,
            publish_lease_on_connect,
        } = req;
        let PreparedBoundTcpSocket {
            socket,
            target,
            path_lease,
            applied_bind_interface,
        } = self.prepare_bound_tcp_socket(
            purpose,
            target,
            source,
            supplied_lease,
            &check_counted,
            descriptor_observer,
        )?;
        let local_addr = socket.local_addr().ok().and_then(|sa| sa.as_socket());
        #[cfg(target_os = "linux")]
        let record_connected_egress = applied_bind_interface.is_some()
            || self.outbound_dial.is_some()
            || self.linux_dial.is_some();
        #[cfg(not(target_os = "linux"))]
        let record_connected_egress =
            applied_bind_interface.is_some() || self.outbound_dial.is_some();
        let tcp_no_delay = self
            .outbound_dial
            .as_ref()
            .and_then(|c| c.tcp_no_delay)
            .unwrap_or(true);
        Ok(DeferredTfoTcpStream::new_pending(PendingTfoSocket {
            platform: self.clone(),
            socket,
            target,
            local_addr,
            deadline,
            tcp_no_delay,
            path_lease,
            publish_lease_on_connect,
            egress_meta: DeferredEgressMeta {
                enabled: record_connected_egress,
                bind_interface: applied_bind_interface.map(String::into_boxed_str),
                netns_name: self.effective_netns_name(),
                #[cfg(target_os = "linux")]
                netns_handle: self.linux_dial.as_ref().and_then(|d| d.netns.clone()),
            },
            cancellation,
        }))
    }

    fn begin_tcp_connect_checked<C, O>(
        &self,
        purpose: PlatformNetworkPurpose,
        target: SocketAddr,
        source: Option<IpAddr>,
        supplied_lease: Option<&crate::PathLease>,
        check_counted: C,
        descriptor_observer: O,
    ) -> Result<PlatformTcpConnectAttempt, PlatformNetworkError>
    where
        C: Fn() -> Result<(), PlatformNetworkError>,
        O: FnOnce(PlatformSocketDescriptor),
    {
        let PreparedBoundTcpSocket {
            socket,
            target,
            path_lease,
            applied_bind_interface,
        } = self.prepare_bound_tcp_socket(
            purpose,
            target,
            source,
            supplied_lease,
            &check_counted,
            descriptor_observer,
        )?;

        self.inner
            .counters
            .connects_started
            .fetch_add(1, Ordering::AcqRel);

        let connect_outcome: Result<bool, std::io::Error> = self
            .authority
            .with_establishment_admission(path_lease.as_ref(), None, || {
                match socket.connect(&SockAddr::from(target)) {
                    Ok(()) => Ok(true),
                    Err(error) if is_connect_pending(&error) => Ok(false),
                    Err(error) => Err(error),
                }
            })
            .map_err(PlatformNetworkError::NetworkAdmission)?;

        let immediately_connected = match connect_outcome {
            Ok(connected) => connected,
            Err(error) => {
                observe_connect_io_error("socket_connect", &error);
                return Err(self.inner.counters.fail(
                    FailureOrigin::Begin,
                    PlatformNetworkError::Connect {
                        kind: PlatformIoErrorKind::from_io_error(&error),
                    },
                ));
            }
        };
        Ok(self.build_tcp_connect_attempt(
            socket,
            immediately_connected,
            path_lease,
            applied_bind_interface,
        ))
    }

    fn resolve_tcp_bind_address(
        &self,
        source: Option<IpAddr>,
        family: PlatformAddressFamily,
        target: SocketAddr,
    ) -> SocketAddr {
        let target_scope = match target {
            SocketAddr::V6(v6) if v6.scope_id() != 0 => Some(v6.scope_id()),
            _ => None,
        };
        self.resolve_link_local_bind_socket_addr(
            SocketAddr::new(source.unwrap_or_else(|| family.wildcard()), 0),
            target_scope,
        )
    }

    fn build_tcp_connect_attempt(
        &self,
        socket: socket2::Socket,
        immediately_connected: bool,
        path_lease: Option<crate::PathLease>,
        applied_bind_interface: Option<String>,
    ) -> PlatformTcpConnectAttempt {
        #[cfg(target_os = "linux")]
        let record_connected_egress = applied_bind_interface.is_some()
            || self.outbound_dial.is_some()
            || self.linux_dial.is_some();
        #[cfg(not(target_os = "linux"))]
        let record_connected_egress =
            applied_bind_interface.is_some() || self.outbound_dial.is_some();
        PlatformTcpConnectAttempt {
            socket,
            immediately_connected,
            tcp_no_delay: self
                .outbound_dial
                .as_ref()
                .and_then(|c| c.tcp_no_delay)
                .unwrap_or(true),
            counters: Arc::clone(&self.inner),
            path_lease,
            resolved_bind_interface: applied_bind_interface.map(String::into_boxed_str),
            record_connected_egress,
            netns_name: self.effective_netns_name(),
            #[cfg(target_os = "linux")]
            netns_handle: self.linux_dial.as_ref().and_then(|d| d.netns.clone()),
        }
    }
}
