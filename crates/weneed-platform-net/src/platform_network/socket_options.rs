// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Low-level socket creation, protection, path lease admission, and per-OS socket options.

use std::io;
use std::net::IpAddr;
#[cfg(unix)]
use std::os::fd::AsRawFd;
#[cfg(windows)]
use std::os::windows::io::AsSocket;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::Ordering;

use socket2::{Protocol, Socket, Type};

#[cfg(target_os = "android")]
use super::dial_selection::select_android_bind_interface;
#[cfg(any(target_os = "macos", target_os = "ios"))]
use super::dial_selection::select_darwin_bind_interface;
#[cfg(target_os = "linux")]
use super::dial_selection::select_linux_bind_interface;
#[cfg(windows)]
use super::dial_selection::select_windows_bind_interface;
use super::{
    FailureOrigin, OutboundDialConfig, PlatformAddressFamily, PlatformNetwork,
    PlatformNetworkError, PlatformNetworkPurpose, PlatformSocketDescriptor, PlatformSocketKind,
    PlatformSocketRef,
};

#[derive(Clone, Copy)]
pub(super) struct OutboundSocketOptionContext<'a> {
    pub(super) target_ip: Option<IpAddr>,
    pub(super) family: PlatformAddressFamily,
    pub(super) kind: PlatformSocketKind,
    pub(super) has_bound_source: bool,
    pub(super) needs_freebind: bool,
    pub(super) override_bind_interface: Option<&'a str>,
}

impl PlatformNetwork {
    pub(super) fn socket_path_lease(
        &self,
        supplied: Option<&crate::PathLease>,
    ) -> Result<Option<crate::PathLease>, PlatformNetworkError> {
        self.socket_path_lease_scoped(supplied, None)
    }

    pub(super) fn socket_path_lease_scoped(
        &self,
        supplied: Option<&crate::PathLease>,
        scope: Option<crate::ResolverScope>,
    ) -> Result<Option<crate::PathLease>, PlatformNetworkError> {
        let lease = if let Some(lease) = supplied {
            Some(lease.clone())
        } else if self.inner.policy.requires_network_path() {
            let candidate = self
                .authority
                .begin_candidate_scoped(scope)
                .map_err(PlatformNetworkError::NetworkAdmission)?;
            Some(
                self.authority
                    .commit_candidate(candidate)
                    .map_err(PlatformNetworkError::NetworkAdmission)?,
            )
        } else {
            self.authority
                .with_establishment_admission(None, scope, || ())
                .map_err(PlatformNetworkError::NetworkAdmission)?;
            None
        };
        if let Some(lease) = &lease {
            match catch_unwind(AssertUnwindSafe(|| {
                self.inner.policy.validate_network_path(lease.path())
            })) {
                Ok(Ok(())) => {}
                Ok(Err(reason)) => return Err(PlatformNetworkError::PolicyDenied { reason }),
                Err(_) => return Err(PlatformNetworkError::PolicyPanicked),
            }
        }
        Ok(lease)
    }

    pub(super) fn ensure_covered(&self, purpose: PlatformNetworkPurpose) -> Result<(), PlatformNetworkError> {
        if self.inner.coverage.supports(purpose) {
            Ok(())
        } else {
            Err(PlatformNetworkError::UnsupportedPurpose { purpose })
        }
    }

    pub(super) fn descriptor(
        &self,
        purpose: PlatformNetworkPurpose,
        kind: PlatformSocketKind,
        family: PlatformAddressFamily,
    ) -> Result<PlatformSocketDescriptor, PlatformNetworkError> {
        let attempt_id = self
            .inner
            .next_attempt
            .try_update(Ordering::AcqRel, Ordering::Acquire, |current| {
                current.checked_add(1)
            })
            .map_err(|_| PlatformNetworkError::AttemptIdExhausted)?
            + 1;
        Ok(PlatformSocketDescriptor {
            attempt_id,
            purpose,
            kind,
            family,
        })
    }

    pub(super) fn create_socket(
        &self,
        descriptor: PlatformSocketDescriptor,
        socket_type: Type,
        protocol: Protocol,
    ) -> Result<Socket, PlatformNetworkError> {
        let create_raw = || {
            #[cfg(target_os = "linux")]
            if let Some(netns) = self.linux_dial.as_ref().and_then(|dial| dial.netns.as_ref()) {
                let domain = descriptor.family.socket_domain();
                return netns.run(move || Socket::new(domain, socket_type, Some(protocol)));
            }
            Socket::new(
                descriptor.family.socket_domain(),
                socket_type,
                Some(protocol),
            )
        };
        let socket = create_raw().map_err(|error| {
            self.inner.counters.fail(
                FailureOrigin::Begin,
                PlatformNetworkError::Create {
                    kind: super::PlatformIoErrorKind::from_io_error(&error),
                },
            )
        })?;
        self.inner
            .counters
            .sockets_created
            .fetch_add(1, Ordering::AcqRel);
        socket.set_nonblocking(true).map_err(|error| {
            self.inner.counters.fail(
                FailureOrigin::Begin,
                PlatformNetworkError::Create {
                    kind: super::PlatformIoErrorKind::from_io_error(&error),
                },
            )
        })?;
        Ok(socket)
    }

    pub(super) fn protect_socket(
        &self,
        descriptor: PlatformSocketDescriptor,
        socket: Socket,
        path_lease: Option<&crate::PathLease>,
    ) -> Result<Socket, PlatformNetworkError> {
        self.inner
            .counters
            .policy_calls
            .fetch_add(1, Ordering::AcqRel);
        let result = catch_unwind(AssertUnwindSafe(|| {
            self.inner.policy.protect_with_path(
                descriptor,
                PlatformSocketRef { socket: &socket },
                path_lease.map(crate::PathLease::path),
            )
        }));
        match result {
            Ok(Ok(())) => {
                self.inner
                    .counters
                    .sockets_protected
                    .fetch_add(1, Ordering::AcqRel);
                Ok(socket)
            }
            Ok(Err(reason)) => Err(self.inner.counters.fail(
                FailureOrigin::Begin,
                PlatformNetworkError::PolicyDenied { reason },
            )),
            Err(_) => Err(self
                .inner
                .counters
                .fail(FailureOrigin::Begin, PlatformNetworkError::PolicyPanicked)),
        }
    }

    pub(super) fn counted_bind_error(&self, error: &io::Error) -> PlatformNetworkError {
        self.inner.counters.fail(
            FailureOrigin::Begin,
            PlatformNetworkError::Bind {
                kind: super::PlatformIoErrorKind::from_io_error(error),
            },
        )
    }

    pub(super) fn create_tcp_socket_for_dial(
        &self,
        descriptor: PlatformSocketDescriptor,
        is_ipv6: bool,
    ) -> Result<Socket, PlatformNetworkError> {
        let want_mptcp = self
            .outbound_dial
            .as_ref()
            .and_then(|cfg| cfg.tcp_multi_path)
            == Some(true);
        if want_mptcp {
            #[cfg(any(target_os = "linux", target_os = "android"))]
            {
                let try_mptcp = || {
                    #[cfg(target_os = "linux")]
                    if let Some(netns) = self.linux_dial.as_ref().and_then(|d| d.netns.as_ref()) {
                        return netns.run(move || {
                            weneed_network_source::linux::create_linux_mptcp_stream_fd(is_ipv6)
                        });
                    }
                    weneed_network_source::linux::create_linux_mptcp_stream_fd(is_ipv6)
                };
                match try_mptcp() {
                    Ok(stream) => {
                        self.inner.counters.sockets_created.fetch_add(1, Ordering::AcqRel);
                        return Ok(Socket::from(stream));
                    }
                    Err(err) => {
                        self.emit_dial_warning_once(&format!(
                            "tcpMultiPath (MPTCP) unavailable; falling back to IPPROTO_TCP: {err}"
                        ));
                    }
                }
            }
            #[cfg(not(any(target_os = "linux", target_os = "android")))]
            {
                let _ = is_ipv6;
            }
        }
        self.create_socket(descriptor, Type::STREAM, Protocol::TCP)
    }

    pub(super) fn apply_socket2_outbound_options(
        &self,
        socket: &Socket,
        is_tcp: bool,
        reuse_addr_override: bool,
        rx_override: Option<usize>,
        tx_override: Option<usize>,
    ) -> Result<(), PlatformNetworkError> {
        let cfg = self.outbound_dial.as_ref();
        let reuse = reuse_addr_override || cfg.and_then(|c| c.reuse_addr) == Some(true);
        if reuse {
            socket
                .set_reuse_address(true)
                .map_err(|error| self.counted_bind_error(&error))?;
        }
        let rx_bytes = rx_override.or_else(|| {
            cfg.and_then(|c| c.rx_buffer_bytes)
                .filter(|&v| v > 0)
                .map(|v| usize::try_from(v).unwrap_or(i32::MAX as usize))
        });
        if let Some(bytes) = rx_bytes.filter(|&b| b > 0) {
            let _ = socket.set_recv_buffer_size(bytes);
        }
        let tx_bytes = tx_override.or_else(|| {
            cfg.and_then(|c| c.tx_buffer_bytes)
                .filter(|&v| v > 0)
                .map(|v| usize::try_from(v).unwrap_or(i32::MAX as usize))
        });
        if let Some(bytes) = tx_bytes.filter(|&b| b > 0) {
            let _ = socket.set_send_buffer_size(bytes);
        }
        if is_tcp {
            // On these platforms post-protect tuning applies every enabled
            // keepalive control independently and reports partial failures.
            let native_keepalive = cfg!(any(
                target_os = "linux", target_os = "android", target_os = "macos",
                target_os = "ios", target_os = "freebsd"
            ));
            let keepalive = cfg.and_then(|c| c.tcp_keep_alive)
                .filter(|&(enabled, _, _)| !enabled || !native_keepalive);
            crate::tcp_options::apply(
                socket,
                cfg.and_then(|c| c.tcp_no_delay).unwrap_or(true),
                keepalive,
                |message| self.emit_dial_warning_once(&message),
            );
        }
        Ok(())
    }

    #[cfg(not(windows))]
    pub(super) fn apply_outbound_socket_options(
        &self,
        socket: &Socket,
        ctx: OutboundSocketOptionContext<'_>,
    ) -> Result<Option<String>, PlatformNetworkError> {
        #[cfg(target_os = "linux")]
        {
            self.apply_linux_socket_options(socket, ctx)
        }
        #[cfg(not(target_os = "linux"))]
        {
            self.apply_unix_outbound_dial_options(socket, ctx)
        }
    }

    #[cfg(windows)]
    pub(super) fn apply_outbound_socket_options(
        &self,
        socket: &Socket,
        ctx: OutboundSocketOptionContext<'_>,
    ) -> Result<Option<String>, PlatformNetworkError> {
        let is_ipv6 = ctx.family == PlatformAddressFamily::Ipv6;
        let Some(cfg) = self.outbound_dial.as_ref() else {
            if let Some(iface) = ctx.override_bind_interface {
                weneed_network_source::bind_windows_unicast_if(
                    socket.as_socket(),
                    iface,
                    is_ipv6,
                    None,
                )
                .map_err(|error| self.counted_bind_error(&error))?;
                return Ok(Some(iface.to_owned()));
            }
            return Ok(None);
        };
        let selected_iface = ctx
            .override_bind_interface
            .map(str::to_owned)
            .or_else(|| select_windows_bind_interface(cfg, ctx.target_ip, is_ipv6));
        let tuning = build_outbound_tuning_options(
            cfg,
            ctx,
            selected_iface.as_deref(),
            cfg.routing_mark,
            cfg.routing_table,
        );
        match weneed_network_source::apply_windows_socket_tuning(socket.as_socket(), &tuning, None)
        {
            Ok(warnings) => {
                for warn in warnings {
                    self.emit_dial_warning_once(&warn);
                }
                Ok(selected_iface)
            }
            Err(error) => Err(self.counted_bind_error(&error)),
        }
    }

    #[cfg(target_os = "android")]
    fn apply_android_outbound_dial_options(
        &self,
        socket: &impl AsRawFd,
        cfg: &OutboundDialConfig,
        ctx: OutboundSocketOptionContext<'_>,
    ) -> Result<Option<String>, PlatformNetworkError> {
        let is_ipv6 = ctx.family == PlatformAddressFamily::Ipv6;
        let mut applied_iface = None;
        if let Some((ifname, is_explicit)) = ctx
            .override_bind_interface
            .map(|name| (name.to_owned(), true))
            .or_else(|| select_android_bind_interface(cfg, ctx.target_ip, is_ipv6))
        {
            let opts = weneed_network_source::linux::LinuxSocketOptions {
                bind_interface: Some(ifname.as_str()),
                routing_mark: 0,
                reuse_addr: false,
                reuse_port: false,
                transparent: false,
                recv_origdst: false,
                ipv6_only: None,
            };
            // Non-Root Android cannot invoke SO_BINDTODEVICE for autoDetectInterface;
            // degrade and rely on protectPath / system routing.
            match weneed_network_source::linux::apply_socket_options_fd(
                socket.as_raw_fd(),
                &opts,
                is_ipv6,
            ) {
                Ok(()) => applied_iface = Some(ifname),
                Err(error)
                    if is_explicit || error.kind() != std::io::ErrorKind::PermissionDenied =>
                {
                    return Err(self.counted_bind_error(&error));
                }
                Err(_) => {}
            }
        }
        let tuning = build_outbound_tuning_options(
            cfg,
            ctx,
            None,
            cfg.routing_mark,
            cfg.routing_table,
        );
        let warnings = weneed_network_source::linux::apply_linux_socket_tuning_fd(
            socket.as_raw_fd(),
            &tuning,
            false,
        )
        .map_err(|error| self.counted_bind_error(&error))?;
        for warn in warnings {
            self.emit_dial_warning_once(&warn);
        }
        Ok(applied_iface)
    }

    #[cfg(any(target_os = "macos", target_os = "ios"))]
    fn apply_darwin_outbound_dial_options(
        &self,
        socket: &impl AsRawFd,
        cfg: &OutboundDialConfig,
        ctx: OutboundSocketOptionContext<'_>,
    ) -> Result<Option<String>, PlatformNetworkError> {
        let is_ipv6 = ctx.family == PlatformAddressFamily::Ipv6;
        let selected = ctx
            .override_bind_interface
            .map(str::to_owned)
            .or_else(|| select_darwin_bind_interface(cfg, ctx.target_ip, is_ipv6));
        if let Some(ifname) = selected.as_deref() {
            weneed_network_source::darwin::bind_darwin_socket_to_interface(
                socket.as_raw_fd(),
                ifname,
                is_ipv6,
            )
            .map_err(|error| self.counted_bind_error(&error))?;
        }
        let tuning = build_outbound_tuning_options(
            cfg,
            ctx,
            None,
            cfg.routing_mark,
            cfg.routing_table,
        );
        let warnings = weneed_network_source::darwin::apply_darwin_socket_tuning_fd(
            socket.as_raw_fd(),
            &tuning,
        )
        .map_err(|error| self.counted_bind_error(&error))?;
        for warn in warnings {
            self.emit_dial_warning_once(&warn);
        }
        Ok(selected)
    }

    #[cfg(target_os = "freebsd")]
    fn apply_freebsd_outbound_dial_options(
        &self,
        socket: &impl AsRawFd,
        cfg: &OutboundDialConfig,
        ctx: OutboundSocketOptionContext<'_>,
    ) -> Result<Option<String>, PlatformNetworkError> {
        if let Some(fib) = cfg.routing_table {
            let is_loopback_target =
                ctx.target_ip.is_some_and(|ip| ip.to_canonical().is_loopback());
            let skip_redundant = cfg.routing_table_inherited_escape
                && weneed_network_source::freebsd::query_freebsd_fib_sysctls().is_ok_and(|s| {
                    i64::from(s.my_fibnum) == i64::from(fib)
                        || (is_loopback_target && s.my_fibnum == 0)
                });
            if !skip_redundant {
                weneed_network_source::freebsd::set_socket_fib(socket.as_raw_fd(), fib)
                    .map_err(|error| self.counted_bind_error(&error))?;
            }
        }
        let explicit_iface = cfg.bind_interface.as_deref().filter(|_| {
            ctx.target_ip.is_none_or(|ip| {
                let canon = ip.to_canonical();
                !canon.is_loopback() && !canon.is_multicast() && !canon.is_unspecified()
            })
        });
        let tuning = build_outbound_tuning_options(
            cfg,
            ctx,
            explicit_iface,
            cfg.routing_mark,
            None,
        );
        let warnings = weneed_network_source::freebsd::apply_freebsd_socket_tuning_fd(
            socket.as_raw_fd(),
            &tuning,
        )
        .map_err(|error| self.counted_bind_error(&error))?;
        for warn in warnings {
            self.emit_dial_warning_once(&warn);
        }
        Ok(ctx
            .override_bind_interface
            .or(explicit_iface)
            .map(str::to_owned))
    }

    #[cfg(all(unix, not(target_os = "linux")))]
    fn apply_unix_outbound_dial_options(
        &self,
        socket: &impl AsRawFd,
        ctx: OutboundSocketOptionContext<'_>,
    ) -> Result<Option<String>, PlatformNetworkError> {
        let Some(cfg) = self.outbound_dial.as_ref() else {
            #[cfg(any(target_os = "macos", target_os = "ios"))]
            if let Some(iface) = ctx.override_bind_interface {
                let is_ipv6 = ctx.family == PlatformAddressFamily::Ipv6;
                weneed_network_source::darwin::bind_darwin_socket_to_interface(
                    socket.as_raw_fd(),
                    iface,
                    is_ipv6,
                )
                .map_err(|error| self.counted_bind_error(&error))?;
                return Ok(Some(iface.to_owned()));
            }
            return Ok(ctx.override_bind_interface.map(str::to_owned));
        };
        if let Some(protect_path) = cfg.protect_path.as_deref() {
            weneed_network_source::unix_protect::protect_fd_via_unix_socket(
                protect_path,
                socket.as_raw_fd(),
            )
            .map_err(|error| self.counted_bind_error(&error))?;
        }
        #[cfg(target_os = "android")]
        {
            self.apply_android_outbound_dial_options(socket, cfg, ctx)
        }
        #[cfg(any(target_os = "macos", target_os = "ios"))]
        {
            self.apply_darwin_outbound_dial_options(socket, cfg, ctx)
        }
        #[cfg(target_os = "freebsd")]
        {
            self.apply_freebsd_outbound_dial_options(socket, cfg, ctx)
        }
        #[cfg(not(any(
            target_os = "android",
            target_os = "macos",
            target_os = "ios",
            target_os = "freebsd"
        )))]
        {
            let _ = (socket, cfg);
            Ok(ctx.override_bind_interface.map(str::to_owned))
        }
    }

    #[cfg(target_os = "linux")]
    fn apply_linux_socket_options(
        &self,
        socket: &impl AsRawFd,
        ctx: OutboundSocketOptionContext<'_>,
    ) -> Result<Option<String>, PlatformNetworkError> {
        let is_ipv6 = ctx.family == PlatformAddressFamily::Ipv6;
        if let Some(cfg) = self.linux_dial.as_ref()
            && let Some(protect_path) = cfg.protect_path.as_deref()
        {
            weneed_network_source::unix_protect::protect_fd_via_unix_socket(
                protect_path,
                socket.as_raw_fd(),
            )
            .map_err(|error| self.counted_bind_error(&error))?;
        }
        let selected_ifname = ctx
            .override_bind_interface
            .map(str::to_owned)
            .or_else(|| {
                self.linux_dial
                    .as_ref()
                    .and_then(|cfg| select_linux_bind_interface(cfg, ctx.target_ip, is_ipv6))
            });
        let routing_mark = self
            .linux_dial
            .as_ref()
            .map(|c| c.routing_mark)
            .filter(|&m| m != 0)
            .unwrap_or_else(|| self.outbound_dial.as_ref().map_or(0, |c| c.routing_mark));
        if let Some(dial) = self.outbound_dial.as_ref() {
            let tuning = build_outbound_tuning_options(
                dial,
                ctx,
                selected_ifname.as_deref(),
                routing_mark,
                dial.routing_table,
            );
            let warnings = weneed_network_source::linux::apply_linux_socket_tuning_fd(
                socket.as_raw_fd(),
                &tuning,
                false,
            )
            .map_err(|error| self.counted_bind_error(&error))?;
            for warn in warnings {
                self.emit_dial_warning_once(&warn);
            }
            return Ok(selected_ifname);
        }
        if routing_mark == 0 && selected_ifname.is_none() && !ctx.needs_freebind {
            return Ok(None);
        }
        let opts = weneed_network_source::linux::LinuxSocketOptions {
            bind_interface: selected_ifname.as_deref(),
            routing_mark,
            reuse_addr: false,
            reuse_port: false,
            transparent: false,
            recv_origdst: false,
            ipv6_only: None,
        };
        weneed_network_source::linux::apply_socket_options_fd(socket.as_raw_fd(), &opts, is_ipv6)
            .map_err(|error| self.counted_bind_error(&error))?;
        Ok(selected_ifname)
    }
}

pub(super) fn suppress_tfo_for_network_selection(cfg: &OutboundDialConfig) -> bool {
    cfg.network_selection.as_ref().is_some_and(|ns| {
        matches!(
            ns.strategy,
            weneed_routing_core::NetworkSelectionStrategy::Hybrid
                | weneed_routing_core::NetworkSelectionStrategy::Fallback
        )
    })
}

fn build_outbound_tuning_options<'a>(
    cfg: &'a OutboundDialConfig,
    ctx: OutboundSocketOptionContext<'_>,
    bind_interface: Option<&'a str>,
    routing_mark: u32,
    routing_table: Option<i32>,
) -> weneed_network_source::SocketTuningOptions<'a> {
    let is_tcp = ctx.kind == PlatformSocketKind::Tcp;
    let is_ipv6 = ctx.family == PlatformAddressFamily::Ipv6;
    let suppress_tfo = suppress_tfo_for_network_selection(cfg);
    weneed_network_source::SocketTuningOptions {
        is_tcp,
        is_ipv6,
        ipv6_only: None,
        reuse_addr: cfg.reuse_addr == Some(true),
        reuse_port: false,
        bind_interface,
        routing_mark,
        routing_table,
        udp_fragment: if is_tcp { None } else { cfg.udp_fragment },
        tcp_no_delay: is_tcp.then(|| cfg.tcp_no_delay.unwrap_or(true)),
        tcp_keep_alive: cfg
            .tcp_keep_alive
            .and_then(|(enabled, idle, interval)| (is_tcp && enabled).then_some((idle, interval))),
        tcp_fast_open: is_tcp && cfg.tcp_fast_open == Some(true) && !suppress_tfo,
        tcp_fast_open_queue_length: 0,
        tcp_multi_path: is_tcp && cfg.tcp_multi_path == Some(true),
        tcp_congestion: cfg.tcp_congestion.as_deref(),
        tcp_user_timeout_ms: cfg.tcp_user_timeout_ms,
        tcp_window_clamp: u32::try_from(cfg.tcp_window_clamp).unwrap_or(u32::MAX),
        tcp_max_seg: u32::try_from(cfg.tcp_max_seg).unwrap_or(u32::MAX),
        rx_buffer_bytes: cfg.rx_buffer_bytes.filter(|&v| v > 0),
        tx_buffer_bytes: cfg.tx_buffer_bytes.filter(|&v| v > 0),
        transparent: false,
        recv_origdst: false,
        bind_address_no_port: is_tcp
            && ctx.has_bound_source
            && cfg.bind_address_no_port.unwrap_or(true),
        freebind: ctx.needs_freebind,
    }
}

#[cfg(test)]
mod socket_option_edge_tests {
    use std::sync::Arc;

    use super::*;
    use crate::connection_budget::ConnectionBudget;

    fn test_ctx(
        kind: PlatformSocketKind,
        family: PlatformAddressFamily,
    ) -> OutboundSocketOptionContext<'static> {
        OutboundSocketOptionContext {
            target_ip: None,
            family,
            kind,
            has_bound_source: false,
            needs_freebind: false,
            override_bind_interface: None,
        }
    }

    #[test]
    fn outbound_keepalive_applies_only_to_tcp_and_reports_repeated_failures_once() {
        use std::collections::BTreeSet;
        use std::sync::Mutex;

        let warnings = Arc::new(Mutex::new(BTreeSet::new()));
        let config = OutboundDialConfig {
            tcp_keep_alive: Some((true, 45, 15)),
            emitted_warnings: Some(Arc::clone(&warnings)),
            ..OutboundDialConfig::default()
        };
        for (kind, expected) in [
            (PlatformSocketKind::Udp, None),
            (PlatformSocketKind::Tcp, Some((45, 15))),
        ] {
            let ctx = test_ctx(kind, PlatformAddressFamily::Ipv4);
            let opts = build_outbound_tuning_options(&config, ctx, None, 0, None);
            assert_eq!(opts.tcp_keep_alive, expected);
        }
        let network = PlatformNetwork::default()
            .with_log_runtime(Some(crate::LogRuntime::disabled()))
            .with_outbound_dial(config);
        let udp = Socket::new(socket2::Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))
            .expect("create non-TCP socket");
        network.apply_socket2_outbound_options(&udp, false, false, None, None)
            .expect("valid UDP options");
        assert!(warnings.lock().expect("UDP warnings").is_empty());
        for _ in 0..2 {
            network.apply_socket2_outbound_options(&udp, true, false, None, None)
                .expect("unsupported TCP options only warn");
        }
        let messages = warnings.lock().expect("deduplicated TCP warnings");
        assert_eq!(messages.iter().filter(|m| m.contains("TCP_NODELAY")).count(), 1, "{messages:?}");
        #[cfg(windows)]
        assert_eq!(messages.iter().filter(|m| m.contains("tcpKeepAlive")).count(), 1, "{messages:?}");
    }

    #[test]
    fn reuse_addr_does_not_implicitly_enable_reuse_port() {
        let mut cfg = OutboundDialConfig {
            reuse_addr: Some(true),
            ..OutboundDialConfig::default()
        };
        let tcp_v4 = test_ctx(PlatformSocketKind::Tcp, PlatformAddressFamily::Ipv4);
        let udp_v6 = test_ctx(PlatformSocketKind::Udp, PlatformAddressFamily::Ipv6);
        let opts = build_outbound_tuning_options(&cfg, tcp_v4, None, 0, None);
        assert!(opts.reuse_addr, "reuseAddr: true must set SO_REUSEADDR");
        assert!(
            !opts.reuse_port,
            "reuseAddr: true must NOT implicitly set SO_REUSEPORT"
        );

        let opts_udp = build_outbound_tuning_options(&cfg, udp_v6, None, 0, None);
        assert!(opts_udp.reuse_addr);
        assert!(!opts_udp.reuse_port);

        // Negative: reuseAddr: false or None leaves both disabled.
        cfg.reuse_addr = Some(false);
        let opts_false = build_outbound_tuning_options(&cfg, tcp_v4, None, 0, None);
        assert!(!opts_false.reuse_addr);
        assert!(!opts_false.reuse_port);

        cfg.reuse_addr = None;
        let opts_none = build_outbound_tuning_options(&cfg, tcp_v4, None, 0, None);
        assert!(!opts_none.reuse_addr);
        assert!(!opts_none.reuse_port);
    }

    #[test]
    fn detour_platform_does_not_double_decrement_outbound_socket_budget() {
        let budget = ConnectionBudget::bounded(1).expect("limit=1 must create budget");
        let physical = PlatformNetwork::default().with_outbound_socket_budget(Arc::clone(&budget));
        let detour_logical = physical.clone().with_detour_index(Some(0));

        // Positive: logical detour stream returns Ok(None) and does NOT consume the physical permit.
        let detour_permit = detour_logical
            .reserve_outbound_socket()
            .expect("detour logical stream must not fail budget check");
        assert!(
            detour_permit.is_none(),
            "detour logical stream must not allocate a physical outbound socket permit"
        );

        // The detour target's physical dial still gets the single physical permit.
        let physical_permit = physical
            .reserve_outbound_socket()
            .expect("physical outbound must acquire the 1 available permit");
        assert!(physical_permit.is_some());

        // Negative: a second simultaneous physical outbound hits OutboundSocketLimit.
        let err = physical.reserve_outbound_socket().unwrap_err();
        assert!(
            matches!(err, PlatformNetworkError::OutboundSocketLimit),
            "expected OutboundSocketLimit, got {err:?}"
        );
        // Logical detour still does not double-count even while the physical permit is held.
        assert!(detour_logical.reserve_outbound_socket().unwrap().is_none());

        drop(physical_permit);
        assert!(physical.reserve_outbound_socket().unwrap().is_some());
    }
}
