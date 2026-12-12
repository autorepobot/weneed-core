// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! `CoreHost` integration for the config-driven VLESS raw server inbound.
//!
//! One Core generation explicitly selects the server engine with
//! `CoreSocksExecutionMode::NativeVlessRawServerExperimental`. The topology
//! rules are explicit and typed: a RAW-only configuration retains its single
//! VLESS inbound contract. A configuration containing WS or gRPC can compose VLESS
//! listener owners with separate cancellation, permits and indexed reports;
//! mixing a SOCKS client inbound with server inbounds is rejected at prepare.
//! The engine binds its listener only at start, preserving the Core contract
//! that prepare has zero socket effects. Explicit WS or gRPC selects the shared
//! engine; other configurations retain their existing execution selection.

use std::error::Error;
use std::fmt;
use std::io;
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;
use std::thread::{self, JoinHandle};

use weneed_config_adapter::{
    CoreConfigPlan, InboundHandlerPlan, RealityPlan, StreamSecurityPlan, VlessFlow,
    VlessInboundDecryptionPlan,
};
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::{AddressSelector, Destination, DialError, Dialer, Resolver};

use crate::plain_vless_server::PlainVlessServerPolicy;
use crate::raw_server_async_observe::RawServerAsyncObserver;
use crate::server_network::ServerNetwork;
use crate::{
    CoreHostPolicy, PlainVlessServer, PlainVlessServerBuildError, PlainVlessServerPolicyError,
    PlainVlessServerRunReport, PlainVlessServerServeError, RawTlsConfigError,
    RealityServerExecutionLimits, RealityServerExecutionPolicyError, RealityServerRunReport,
    RealityServerServeError, RealityVlessServer, RealityVlessServerBuildError, TlsVlessServer,
    TlsVlessServerBuildError, TlsVlessServerPolicy, TlsVlessServerPolicyError,
    TlsVlessServerRunReport, TlsVlessServerServeError,
};

#[cfg(feature = "transport-grpc")]
#[path = "core_host_grpc_server.rs"]
mod grpc;
#[cfg(any(
    feature = "transport-ws",
    feature = "transport-grpc",
    feature = "transport-httpupgrade",
    feature = "transport-legacy-http",
    feature = "transport-xhttp"
))]
#[path = "core_host_http_reality.rs"]
mod http_reality;
#[cfg(feature = "transport-httpupgrade")]
#[path = "core_host_http_upgrade_server.rs"]
mod http_upgrade;
#[cfg(feature = "transport-legacy-http")]
#[path = "core_host_legacy_http_server.rs"]
mod legacy_http;
#[cfg(feature = "transport-mkcp")]
#[path = "core_host_mkcp_server.rs"]
mod mkcp;
#[cfg(feature = "transport-quic")]
#[path = "core_host_quic_server.rs"]
mod quic;
#[cfg(any(
    feature = "transport-ws",
    feature = "transport-grpc",
    feature = "transport-httpupgrade",
    feature = "transport-legacy-http",
    feature = "transport-mkcp",
    feature = "transport-quic",
    feature = "transport-xhttp"
))]
#[path = "ws_server_group.rs"]
mod ws_group;
#[cfg(feature = "transport-xhttp")]
#[path = "core_host_xhttp_server.rs"]
mod xhttp;

/// A Core server must use its actual session-scoped platform dialer. This
/// sentinel prevents an omitted context from falling back to bare OS sockets.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct UnscopedServerDialer;

impl Dialer for UnscopedServerDialer {
    type Connection = TcpStream;

    fn dial(&self, _target: &Destination) -> Result<Self::Connection, DialError> {
        Err(DialError::new(
            "Core server dial requires an active session network context",
        ))
    }
}

/// Failure while validating the Core VLESS raw server inbound at prepare.
/// The payload stays `Copy` to match the `CorePrepareError` discipline; the
/// static descriptions carry the full underlying error text.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CoreVlessServerPrepareError {
    /// The declared platform coverage omits a required outbound purpose.
    PlatformCoverage,
    /// Outbound Freedom and Reality observation sockets do not yet implement
    /// a custom Core platform boundary; refuse instead of bypassing it.
    PlatformPolicyUnsupported,
    /// The server dialer cannot apply an outbound source binding.
    OutboundSourceUnsupported,
    /// The server engine requires exactly one inbound; mixed client/server or
    /// multi-server configurations are out of bounds.
    InboundCount { count: usize },
    /// The single configured inbound is not a VLESS server inbound.
    NotVlessServerInbound,
    /// The derived plaintext execution limits are invalid.
    PlainPolicy(PlainVlessServerPolicyError),
    /// The derived Reality execution limits are invalid.
    RealityPolicy(RealityServerExecutionPolicyError),
    /// Ordinary TLS uses the same bounded worker model with explicit phase budgets.
    TlsPolicy(TlsVlessServerPolicyError),
    /// Static TLS materials failed before any listener or DNS owner started.
    TlsConfig(RawTlsConfigError),
    /// The ordinary TLS raw server rejected the configuration.
    Tls(&'static str),
    /// The plaintext server form rejected the configuration (full text).
    Plain(&'static str),
    /// The Reality server form rejected the configuration (full text).
    Reality(&'static str),
}

impl fmt::Display for CoreVlessServerPrepareError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PlatformCoverage => formatter.write_str(
                "platform coverage does not include the server's outbound purposes",
            ),
            Self::PlatformPolicyUnsupported => formatter.write_str(
                "VLESS server mode currently requires explicit AllowAllSocketPolicy; custom platform protection is not wired",
            ),
            Self::OutboundSourceUnsupported => formatter.write_str(
                "VLESS server mode does not yet support outbound sendThrough",
            ),
            Self::InboundCount { count } => write!(
                formatter,
                "Core VLESS server mode requires exactly one server inbound, found {count}"
            ),
            Self::NotVlessServerInbound => formatter
                .write_str("Core VLESS server mode requires a VLESS server inbound"),
            Self::PlainPolicy(error) => error.fmt(formatter),
            Self::RealityPolicy(error) => error.fmt(formatter),
            Self::TlsPolicy(error) => error.fmt(formatter),
            Self::TlsConfig(error) => error.fmt(formatter),
            Self::Plain(description) | Self::Reality(description) | Self::Tls(description) => {
                formatter.write_str(description)
            }
        }
    }
}

impl Error for CoreVlessServerPrepareError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::PlainPolicy(error) => Some(error),
            Self::RealityPolicy(error) => Some(error),
            Self::TlsPolicy(error) => Some(error),
            Self::TlsConfig(error) => Some(error),
            _ => None,
        }
    }
}

/// Failure while binding or starting the prepared server inbound.
#[derive(Debug)]
pub enum CoreVlessServerStartError {
    /// A sticky shutdown request stopped startup before publication.
    Cancelled,
    /// The plaintext listener bind failed at startup.
    PlainBind(PlainVlessServerBuildError),
    /// The Reality listener bind failed at startup.
    RealityBind(RealityVlessServerBuildError),
    /// The ordinary TLS listener bind failed at startup.
    TlsBind(TlsVlessServerBuildError),
    WebSocketBind(io::Error),
    HttpUpgradeBind(io::Error),
    GrpcBind(io::Error),
    LegacyHttpBind(io::Error),
    XhttpBind(io::Error),
    #[cfg(feature = "transport-mkcp")]
    MkcpBind(io::Error),
    #[cfg(feature = "transport-quic")]
    QuicBind(io::Error),
    /// The Reality target resolver failed during startup, before listener bind.
    RealityTargetResolution(Box<str>),
    /// The bound listener address could not be queried.
    LocalAddress(io::Error),
    /// The serve worker thread could not be created.
    WorkerSpawn(io::Error),
}

impl CoreVlessServerStartError {
    #[must_use]
    pub(crate) fn kind(&self) -> io::ErrorKind {
        match self {
            Self::Cancelled => io::ErrorKind::Interrupted,
            Self::PlainBind(_) | Self::RealityBind(_) | Self::TlsBind(_) => {
                io::ErrorKind::AddrNotAvailable
            }
            Self::RealityTargetResolution(_) => io::ErrorKind::Other,
            Self::LocalAddress(error)
            | Self::WorkerSpawn(error)
            | Self::WebSocketBind(error)
            | Self::HttpUpgradeBind(error)
            | Self::LegacyHttpBind(error)
            | Self::XhttpBind(error)
            | Self::GrpcBind(error) => error.kind(),
            #[cfg(feature = "transport-mkcp")]
            Self::MkcpBind(error) => error.kind(),
            #[cfg(feature = "transport-quic")]
            Self::QuicBind(error) => error.kind(),
        }
    }
}

impl fmt::Display for CoreVlessServerStartError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Cancelled => formatter.write_str("Core VLESS server startup was cancelled"),
            Self::PlainBind(error) => error.fmt(formatter),
            Self::RealityBind(error) => error.fmt(formatter),
            Self::TlsBind(error) => error.fmt(formatter),
            Self::WebSocketBind(error) => write!(formatter, "binding WS listener: {error}"),
            Self::HttpUpgradeBind(error) => {
                write!(formatter, "binding HTTPUpgrade listener: {error}")
            }
            Self::GrpcBind(error) => write!(formatter, "binding gRPC listener: {error}"),
            Self::LegacyHttpBind(error) => {
                write!(formatter, "binding legacy HTTP listener: {error}")
            }
            Self::XhttpBind(error) => write!(formatter, "binding XHTTP listener: {error}"),
            #[cfg(feature = "transport-mkcp")]
            Self::MkcpBind(error) => write!(formatter, "binding mKCP UDP listener: {error}"),
            #[cfg(feature = "transport-quic")]
            Self::QuicBind(error) => write!(formatter, "binding QUIC transport UDP listener: {error}"),
            Self::RealityTargetResolution(error) => {
                write!(
                    formatter,
                    "resolving Core Reality target during startup: {error}"
                )
            }
            Self::LocalAddress(error) => {
                write!(
                    formatter,
                    "querying Core VLESS server listener address: {error}"
                )
            }
            Self::WorkerSpawn(error) => {
                write!(formatter, "spawning Core VLESS server worker: {error}")
            }
        }
    }
}

impl Error for CoreVlessServerStartError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::PlainBind(error) => Some(error),
            Self::RealityBind(error) => Some(error),
            Self::TlsBind(error) => Some(error),
            Self::LocalAddress(error)
            | Self::WorkerSpawn(error)
            | Self::WebSocketBind(error)
            | Self::HttpUpgradeBind(error)
            | Self::LegacyHttpBind(error)
            | Self::XhttpBind(error)
            | Self::GrpcBind(error) => Some(error),
            #[cfg(feature = "transport-mkcp")]
            Self::MkcpBind(error) => Some(error),
            #[cfg(feature = "transport-quic")]
            Self::QuicBind(error) => Some(error),
            Self::Cancelled | Self::RealityTargetResolution(_) => None,
        }
    }
}

/// Terminal per-engine server report carried by the Core run report.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum VlessServerCoreReport {
    /// Plaintext VLESS raw server report.
    Plain(PlainVlessServerRunReport),
    /// Reality VLESS raw server report.
    Reality(RealityServerRunReport),
    /// Ordinary TLS 1.3 raw server, including actual negotiation observations.
    Tls(TlsVlessServerRunReport),
    /// WS/WSS uses whole-connection Close and the shared session accounting.
    WebSocket(PlainVlessServerRunReport),
    /// `HTTPUpgrade` uses a raw byte stream and the shared async session accounting.
    #[cfg(feature = "transport-httpupgrade")]
    HttpUpgrade(PlainVlessServerRunReport),
    /// Traditional HTTP/1.1 or HTTP/2 with the shared server accounting.
    #[cfg(feature = "transport-legacy-http")]
    LegacyHttp(PlainVlessServerRunReport),
    /// VLESS application sessions over XHTTP H1 or H2.
    #[cfg(feature = "transport-xhttp")]
    Xhttp(PlainVlessServerRunReport),
    /// VLESS sessions on an XHTTP inbound with HTTP/3, including mixed TCP and UDP.
    #[cfg(feature = "transport-xhttp-h3")]
    XhttpH3 {
        sessions: PlainVlessServerRunReport,
        transport: Option<crate::XhttpH3PacketEndpointReport>,
        terminal_error: Option<Box<str>>,
    },
    /// VLESS application sessions carried by an mKCP UDP listener.
    #[cfg(feature = "transport-mkcp")]
    Mkcp(PlainVlessServerRunReport),
    /// Standard VLESS sessions on a `V2Ray` QUIC listener.
    #[cfg(feature = "transport-quic")]
    Quic {
        sessions: PlainVlessServerRunReport,
        transport: crate::QuicTransportSnapshot,
    },
    #[cfg(feature = "transport-grpc")]
    Grpc(crate::grpc_server::GrpcServerRunReport),
    /// Indexed independent server owners in a Core containing WS.
    Group(Box<[VlessServerInboundReport]>),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VlessServerInboundReport {
    pub inbound_index: usize,
    pub report: Option<Box<VlessServerCoreReport>>,
    pub failed: bool,
}

/// Fatal serve outcome with the bounded partial report preserved.
#[derive(Debug)]
pub(crate) struct VlessServerCoreServeFailure {
    report: Box<VlessServerCoreReport>,
    kind: &'static str,
    source: Box<dyn Error + Send + Sync + 'static>,
}

impl fmt::Display for VlessServerCoreServeFailure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "Core VLESS server serve failed ({}): {}",
            self.kind, self.source
        )
    }
}

/// Shutdown failure retaining any partial report the serve layer produced.
/// `report: None` means the serve worker panicked without producing one.
#[derive(Debug)]
pub(crate) struct VlessServerCoreShutdownFailure {
    pub(crate) report: Option<Box<VlessServerCoreReport>>,
}

/// Engine identity for honest empty-report defaults.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum VlessServerEngineKind {
    Plain,
    Reality,
    Tls,
    #[cfg(feature = "transport-ws")]
    WebSocket,
    #[cfg(feature = "transport-httpupgrade")]
    HttpUpgrade,
    #[cfg(feature = "transport-mkcp")]
    Mkcp,
    #[cfg(feature = "transport-quic")]
    Quic,
    #[cfg(feature = "transport-grpc")]
    Grpc,
    #[cfg(feature = "transport-legacy-http")]
    LegacyHttp,
    #[cfg(feature = "transport-xhttp")]
    Xhttp,
    #[cfg(feature = "transport-xhttp-h3")]
    XhttpH3,
    #[cfg(any(
        feature = "transport-ws",
        feature = "transport-grpc",
        feature = "transport-httpupgrade",
        feature = "transport-legacy-http",
        feature = "transport-mkcp",
        feature = "transport-quic",
        feature = "transport-xhttp"
    ))]
    Group,
}

impl VlessServerEngineKind {
    fn empty_report(self) -> VlessServerCoreReport {
        match self {
            Self::Plain => VlessServerCoreReport::Plain(PlainVlessServerRunReport::default()),
            Self::Reality => VlessServerCoreReport::Reality(RealityServerRunReport::default()),
            Self::Tls => VlessServerCoreReport::Tls(TlsVlessServerRunReport::default()),
            #[cfg(feature = "transport-ws")]
            Self::WebSocket => {
                VlessServerCoreReport::WebSocket(PlainVlessServerRunReport::default())
            }
            #[cfg(feature = "transport-httpupgrade")]
            Self::HttpUpgrade => {
                VlessServerCoreReport::HttpUpgrade(PlainVlessServerRunReport::default())
            }
            #[cfg(feature = "transport-mkcp")]
            Self::Mkcp => VlessServerCoreReport::Mkcp(PlainVlessServerRunReport::default()),
            #[cfg(feature = "transport-quic")]
            Self::Quic => VlessServerCoreReport::Quic {
                sessions: PlainVlessServerRunReport::default(),
                transport: crate::QuicTransportSnapshot::default(),
            },
            #[cfg(feature = "transport-grpc")]
            Self::Grpc => {
                VlessServerCoreReport::Grpc(crate::grpc_server::GrpcServerRunReport::default())
            }
            #[cfg(feature = "transport-legacy-http")]
            Self::LegacyHttp => {
                VlessServerCoreReport::LegacyHttp(PlainVlessServerRunReport::default())
            }
            #[cfg(feature = "transport-xhttp")]
            Self::Xhttp => VlessServerCoreReport::Xhttp(PlainVlessServerRunReport::default()),
            #[cfg(feature = "transport-xhttp-h3")]
            Self::XhttpH3 => VlessServerCoreReport::XhttpH3 {
                sessions: PlainVlessServerRunReport::default(),
                transport: None,
                terminal_error: None,
            },
            #[cfg(any(
                feature = "transport-ws",
                feature = "transport-grpc",
                feature = "transport-httpupgrade",
                feature = "transport-legacy-http",
                feature = "transport-mkcp",
                feature = "transport-quic",
                feature = "transport-xhttp"
            ))]
            Self::Group => VlessServerCoreReport::Group(Box::new([])),
        }
    }
}

/// One running Core VLESS server inbound engine.
pub(crate) struct VlessServerCoreService {
    stop: CancellationToken,
    engine: VlessServerEngineKind,
    local_addr: SocketAddr,
    additional_local_addrs: Vec<SocketAddr>,
    worker: Option<JoinHandle<Result<VlessServerCoreReport, VlessServerCoreServeFailure>>>,
    observer: Option<RawServerAsyncObserver>,
    #[cfg(any(
        feature = "transport-ws",
        feature = "transport-grpc",
        feature = "transport-httpupgrade",
        feature = "transport-legacy-http",
        feature = "transport-mkcp",
        feature = "transport-quic",
        feature = "transport-xhttp"
    ))]
    children: Option<Vec<(usize, VlessServerCoreService)>>,
    #[cfg(any(
        feature = "transport-ws",
        feature = "transport-grpc",
        feature = "transport-httpupgrade",
        feature = "transport-legacy-http",
        feature = "transport-mkcp",
        feature = "transport-quic",
        feature = "transport-xhttp"
    ))]
    group_reports: Vec<VlessServerInboundReport>,
}

impl VlessServerCoreService {
    fn spawn<F>(
        local_addr: SocketAddr,
        parent: &CancellationToken,
        serve: F,
    ) -> Result<Self, CoreVlessServerStartError>
    where
        F: FnOnce(&CancellationToken) -> Result<VlessServerCoreReport, VlessServerCoreServeFailure>
            + Send
            + 'static,
    {
        Self::spawn_with_engine(VlessServerEngineKind::Plain, local_addr, parent, serve)
    }

    fn spawn_with_engine<F>(
        engine: VlessServerEngineKind,
        local_addr: SocketAddr,
        parent: &CancellationToken,
        serve: F,
    ) -> Result<Self, CoreVlessServerStartError>
    where
        F: FnOnce(&CancellationToken) -> Result<VlessServerCoreReport, VlessServerCoreServeFailure>
            + Send
            + 'static,
    {
        if parent.is_cancelled() {
            return Err(CoreVlessServerStartError::Cancelled);
        }
        // Core registers this local stop for inline shutdown propagation.
        // Internal serve cleanup may cancel it without impersonating a public
        // Core shutdown request or changing the parent cancellation authority.
        let stop = CancellationToken::new();
        let worker_stop = stop.clone();
        let builder = thread::Builder::new().name("vless-server-inbound".to_owned());
        #[cfg(feature = "transport-xhttp-h3")]
        let builder = if engine == VlessServerEngineKind::XhttpH3 {
            builder.stack_size(crate::xhttp_h3_server::SERVER_THREAD_STACK_BYTES)
        } else {
            builder
        };
        let worker = builder
            .spawn(move || serve(&worker_stop))
            .map_err(CoreVlessServerStartError::WorkerSpawn)?;
        Ok(Self {
            stop,
            engine,
            local_addr,
            additional_local_addrs: Vec::new(),
            worker: Some(worker),
            observer: None,
            #[cfg(any(
                feature = "transport-ws",
                feature = "transport-grpc",
                feature = "transport-httpupgrade",
                feature = "transport-legacy-http",
                feature = "transport-mkcp",
                feature = "transport-quic",
                feature = "transport-xhttp"
            ))]
            children: None,
            #[cfg(any(
                feature = "transport-ws",
                feature = "transport-grpc",
                feature = "transport-httpupgrade",
                feature = "transport-legacy-http",
                feature = "transport-mkcp",
                feature = "transport-quic",
                feature = "transport-xhttp"
            ))]
            group_reports: Vec::new(),
        })
    }

    /// Starts one async-engine service and retains its bounded observer for
    /// the Core-shared numeric snapshot (design §6.2).
    fn spawn_async<F>(
        engine: VlessServerEngineKind,
        local_addr: SocketAddr,
        parent: &CancellationToken,
        observer: RawServerAsyncObserver,
        serve: F,
    ) -> Result<Self, CoreVlessServerStartError>
    where
        F: FnOnce(&CancellationToken) -> Result<VlessServerCoreReport, VlessServerCoreServeFailure>
            + Send
            + 'static,
    {
        let mut service = Self::spawn_with_engine(engine, local_addr, parent, serve)?;
        service.observer = Some(observer);
        Ok(service)
    }

    /// The async engine's bounded numeric observer; `None` for sync engines.
    pub(crate) fn observer(&self) -> Option<RawServerAsyncObserver> {
        self.observer.clone()
    }

    pub(crate) fn observers(&self) -> Vec<(usize, RawServerAsyncObserver)> {
        #[cfg(any(
            feature = "transport-ws",
            feature = "transport-grpc",
            feature = "transport-httpupgrade",
            feature = "transport-legacy-http",
            feature = "transport-mkcp",
            feature = "transport-quic",
            feature = "transport-xhttp"
        ))]
        if let Some(children) = &self.children {
            return children
                .iter()
                .filter_map(|(index, service)| {
                    service.observer().map(|observer| (*index, observer))
                })
                .collect();
        }
        self.observer()
            .map_or_else(Vec::new, |observer| vec![(0, observer)])
    }

    pub(crate) fn inbound_cancellations(&self) -> Vec<(usize, CancellationToken)> {
        #[cfg(any(
            feature = "transport-ws",
            feature = "transport-grpc",
            feature = "transport-httpupgrade",
            feature = "transport-legacy-http",
            feature = "transport-mkcp",
            feature = "transport-quic",
            feature = "transport-xhttp"
        ))]
        if let Some(children) = &self.children {
            return children
                .iter()
                .map(|(index, service)| (*index, service.stop.clone()))
                .collect();
        }
        vec![(0, self.stop.clone())]
    }

    pub(crate) fn local_addrs(&self) -> Box<[SocketAddr]> {
        #[cfg(any(
            feature = "transport-ws",
            feature = "transport-grpc",
            feature = "transport-httpupgrade",
            feature = "transport-legacy-http",
            feature = "transport-mkcp",
            feature = "transport-quic",
            feature = "transport-xhttp"
        ))]
        if let Some(children) = &self.children {
            return children
                .iter()
                .flat_map(|(_, service)| service.local_addrs())
                .collect();
        }
        std::iter::once(self.local_addr())
            .chain(self.additional_local_addrs.iter().copied())
            .collect()
    }

    pub(crate) fn request_shutdown(&self) {
        self.stop.cancel();
        #[cfg(any(
            feature = "transport-ws",
            feature = "transport-grpc",
            feature = "transport-httpupgrade",
            feature = "transport-legacy-http",
            feature = "transport-mkcp",
            feature = "transport-quic",
            feature = "transport-xhttp"
        ))]
        if let Some(children) = &self.children {
            for (_, child) in children {
                child.request_shutdown();
            }
        }
    }

    pub(crate) fn cancellation(&self) -> CancellationToken {
        self.stop.clone()
    }

    pub(crate) fn stop_accepting_handle(&self) -> Box<dyn Fn() + Send + Sync + 'static> {
        #[cfg(any(
            feature = "transport-ws",
            feature = "transport-grpc",
            feature = "transport-httpupgrade",
            feature = "transport-legacy-http",
            feature = "transport-mkcp",
            feature = "transport-quic",
            feature = "transport-xhttp"
        ))]
        if let Some(children) = &self.children {
            let child_hooks: Vec<Box<dyn Fn() + Send + Sync + 'static>> = children
                .iter()
                .map(|(_, child)| child.stop_accepting_handle())
                .collect();
            return Box::new(move || {
                for hook in &child_hooks {
                    hook();
                }
            });
        }
        if let Some(observer) = self.observer.clone() {
            return Box::new(move || {
                observer.accept_stop().cancel.cancel();
                observer.accept_stop().trigger_and_wait(|| {
                    let s = observer.snapshot();
                    !s.owner_alive && !s.listener_alive
                });
            });
        }
        let stop = self.stop.clone();
        Box::new(move || {
            stop.cancel();
        })
    }

    #[cfg(test)]
    pub(crate) fn spawn_for_test<F>(
        parent: &CancellationToken,
        serve: F,
    ) -> Result<Self, CoreVlessServerStartError>
    where
        F: FnOnce(&CancellationToken) -> io::Result<()> + Send + 'static,
    {
        Self::spawn(
            SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 0)),
            parent,
            move |stop| {
                let report = VlessServerCoreReport::Plain(PlainVlessServerRunReport::default());
                match serve(stop) {
                    Ok(()) => Ok(report),
                    Err(source) => Err(VlessServerCoreServeFailure {
                        report: Box::new(report),
                        kind: "injected-test",
                        source: Box::new(source),
                    }),
                }
            },
        )
    }

    /// Test-only composition around real service OS workers; supervision is
    /// performed by the unchanged production Core supervisor and group owner.
    #[cfg(all(
        test,
        any(
            feature = "transport-ws",
            feature = "transport-grpc",
            feature = "transport-httpupgrade",
            feature = "transport-mkcp"
        )
    ))]
    pub(crate) fn group_for_test(children: Vec<(usize, Self)>) -> Self {
        let local_addr = children.first().expect("original group child").1.local_addr;
        Self {
            stop: CancellationToken::new(),
            engine: VlessServerEngineKind::Group,
            local_addr,
            additional_local_addrs: Vec::new(),
            worker: None,
            observer: None,
            children: Some(children),
            group_reports: Vec::new(),
        }
    }

    pub(crate) fn is_finished(&self) -> bool {
        #[cfg(any(
            feature = "transport-ws",
            feature = "transport-grpc",
            feature = "transport-httpupgrade",
            feature = "transport-legacy-http",
            feature = "transport-mkcp",
            feature = "transport-quic",
            feature = "transport-xhttp"
        ))]
        if let Some(children) = &self.children {
            if self.stop.is_cancelled() {
                self.request_shutdown();
            }
            return children.iter().all(|(_, service)| service.is_finished());
        }
        self.worker.as_ref().is_none_or(JoinHandle::is_finished)
    }

    #[must_use]
    pub(crate) const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub(crate) fn shutdown(
        mut self,
    ) -> Result<VlessServerCoreReport, VlessServerCoreShutdownFailure> {
        self.finish()
    }

    fn finish(&mut self) -> Result<VlessServerCoreReport, VlessServerCoreShutdownFailure> {
        self.request_shutdown();
        #[cfg(any(
            feature = "transport-ws",
            feature = "transport-grpc",
            feature = "transport-httpupgrade",
            feature = "transport-legacy-http",
            feature = "transport-mkcp",
            feature = "transport-quic",
            feature = "transport-xhttp"
        ))]
        if self.children.is_some() {
            return self.finish_group();
        }
        let Some(worker) = self.worker.take() else {
            return Ok(self.engine.empty_report());
        };
        match worker.join() {
            Ok(Ok(report)) => Ok(report),
            Ok(Err(failure)) => Err(VlessServerCoreShutdownFailure {
                report: Some(failure.report),
            }),
            Err(_panic) => Err(VlessServerCoreShutdownFailure { report: None }),
        }
    }
}

impl Drop for VlessServerCoreService {
    fn drop(&mut self) {
        #[cfg(any(
            feature = "transport-ws",
            feature = "transport-grpc",
            feature = "transport-httpupgrade",
            feature = "transport-legacy-http",
            feature = "transport-mkcp",
            feature = "transport-quic",
            feature = "transport-xhttp"
        ))]
        let group = self.children.is_some();
        #[cfg(not(any(
            feature = "transport-ws",
            feature = "transport-grpc",
            feature = "transport-httpupgrade",
            feature = "transport-legacy-http",
            feature = "transport-mkcp",
            feature = "transport-quic",
            feature = "transport-xhttp"
        )))]
        let group = false;
        if self.worker.is_some() || group {
            let _ignored = self.finish();
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum VlessListenerAddr {
    Tcp(SocketAddr),
    #[cfg(any(
        feature = "transport-mkcp",
        feature = "transport-quic",
        feature = "transport-xhttp-h3"
    ))]
    Udp(SocketAddr),
}

impl VlessListenerAddr {
    const fn socket_addr(self) -> SocketAddr {
        match self {
            Self::Tcp(addr) => addr,
            #[cfg(any(
                feature = "transport-mkcp",
                feature = "transport-quic",
                feature = "transport-xhttp-h3"
            ))]
            Self::Udp(addr) => addr,
        }
    }
}

/// Fully validated Core VLESS server inbound awaiting the start transaction.
pub(crate) struct PreparedVlessServerCore {
    listener: VlessListenerAddr,
    other_addrs: Vec<SocketAddr>,
    starter: Box<
        dyn FnOnce(CancellationToken) -> Result<VlessServerCoreService, CoreVlessServerStartError>
            + Send,
    >,
}

impl PreparedVlessServerCore {
    #[must_use]
    pub(crate) const fn local_addr(&self) -> SocketAddr {
        self.listener.socket_addr()
    }

    pub(crate) fn local_addrs(&self) -> Box<[SocketAddr]> {
        std::iter::once(self.local_addr())
            .chain(self.other_addrs.iter().copied())
            .collect()
    }

    pub(crate) fn start(
        self,
        parent: CancellationToken,
    ) -> Result<VlessServerCoreService, CoreVlessServerStartError> {
        if parent.is_cancelled() {
            return Err(CoreVlessServerStartError::Cancelled);
        }
        let mut service = (self.starter)(parent)?;
        service.additional_local_addrs = self.other_addrs;
        Ok(service)
    }
}

/// Validates the Core VLESS raw server inbound at prepare with zero socket
/// effects, capturing the engine-specific start transaction.
pub(crate) fn prepare_vless_server_core<R, S>(
    config: &CoreConfigPlan,
    resolver: R,
    selector: S,
    policy: CoreHostPolicy,
    network: Arc<ServerNetwork>,
) -> Result<PreparedVlessServerCore, CoreVlessServerPrepareError>
where
    R: Resolver + Send + Sync + 'static,
    S: AddressSelector + Send + Sync + 'static,
{
    let [inbound] = config.inbounds() else {
        #[cfg(any(
            feature = "transport-ws",
            feature = "transport-grpc",
            feature = "transport-httpupgrade",
            feature = "transport-legacy-http",
            feature = "transport-mkcp",
            feature = "transport-quic",
            feature = "transport-xhttp"
        ))]
        if config.inbounds().iter().any(|inbound| {
            inbound.stream().is_some_and(|stream| {
                matches!(
                    stream.network(),
                    weneed_config_adapter::StreamNetwork::Ws
                        | weneed_config_adapter::StreamNetwork::Grpc
                        | weneed_config_adapter::StreamNetwork::HttpUpgrade
                ) || stream.network().is_legacy_http()
                    || stream.mkcp().is_some()
                    || cfg!(feature = "transport-xhttp") && stream.xhttp().is_some()
                    || stream.quic().is_some()
            })
        }) {
            return ws_group::prepare_group(config, resolver, selector, policy, &network);
        }
        return Err(CoreVlessServerPrepareError::InboundCount {
            count: config.inbounds().len(),
        });
    };
    prepare_one_server_core(config, inbound, resolver, selector, policy, network)
}

fn prepare_one_server_core<R, S>(
    config: &CoreConfigPlan,
    inbound: &InboundHandlerPlan,
    resolver: R,
    selector: S,
    policy: CoreHostPolicy,
    network: Arc<ServerNetwork>,
) -> Result<PreparedVlessServerCore, CoreVlessServerPrepareError>
where
    R: Resolver + Send + Sync + 'static,
    S: AddressSelector + Send + Sync + 'static,
{
    if inbound.vless().is_none() {
        return Err(CoreVlessServerPrepareError::NotVlessServerInbound);
    }
    #[cfg(feature = "transport-xhttp")]
    if inbound
        .stream()
        .is_some_and(|stream| stream.xhttp().is_some())
    {
        return xhttp::prepare(config, inbound, resolver, selector, policy, network);
    }
    #[cfg(feature = "transport-httpupgrade")]
    if inbound
        .stream()
        .is_some_and(|stream| stream.http_upgrade().is_some())
    {
        return http_upgrade::prepare(config, inbound, resolver, selector, policy, network);
    }
    #[cfg(feature = "transport-legacy-http")]
    if inbound
        .stream()
        .is_some_and(|stream| stream.network().is_legacy_http())
    {
        return legacy_http::prepare(config, inbound, resolver, selector, policy, network);
    }
    #[cfg(feature = "transport-mkcp")]
    if inbound
        .stream()
        .and_then(weneed_config_adapter::StreamPlan::mkcp)
        .is_some()
    {
        return mkcp::prepare(config, inbound, resolver, selector, policy, network);
    }
    #[cfg(feature = "transport-quic")]
    if inbound
        .stream()
        .and_then(weneed_config_adapter::StreamPlan::quic)
        .is_some()
    {
        return quic::prepare(config, inbound, resolver, selector, policy, network);
    }
    #[cfg(feature = "transport-grpc")]
    if inbound
        .stream()
        .is_some_and(|stream| stream.network() == weneed_config_adapter::StreamNetwork::Grpc)
    {
        return grpc::prepare_grpc_server_core(
            config, inbound, resolver, selector, policy, network,
        );
    }
    #[cfg(feature = "transport-ws")]
    if inbound
        .stream()
        .is_some_and(|stream| stream.network() == weneed_config_adapter::StreamNetwork::Ws)
    {
        return prepare_ws_server_core(config, inbound, resolver, selector, policy, network);
    }
    match inbound
        .stream()
        .map(weneed_config_adapter::StreamPlan::security)
    {
        Some(StreamSecurityPlan::Reality(RealityPlan::Server(_))) => {
            prepare_reality_server_core(config, inbound, resolver, selector, policy, network)
        }
        Some(StreamSecurityPlan::Tls(_)) => {
            prepare_tls_server_core(config, inbound, resolver, selector, policy, network)
        }
        _ => prepare_plain_server_core(config, inbound, resolver, selector, policy, network),
    }
}

#[cfg(feature = "transport-ws")]
enum PendingWsSecurity {
    Plain,
    Tls(Arc<rustls::ServerConfig>),
    Reality(Box<http_reality::PreparedHttpReality>),
}

#[cfg(feature = "transport-ws")]
#[allow(
    clippy::too_many_lines,
    reason = "validate the complete WS listener plan before capturing its owner"
)]
fn prepare_ws_server_core<R, S>(
    config: &CoreConfigPlan,
    inbound: &InboundHandlerPlan,
    resolver: R,
    selector: S,
    policy: CoreHostPolicy,
    network: Arc<ServerNetwork>,
) -> Result<PreparedVlessServerCore, CoreVlessServerPrepareError>
where
    R: Resolver + Send + Sync + 'static,
    S: AddressSelector + Send + Sync + 'static,
{
    use weneed_config_adapter::InboundListenPlan;
    let stream = inbound
        .stream()
        .ok_or(CoreVlessServerPrepareError::Plain("WS stream required"))?;
    if stream.address().is_some() || stream.port().is_some() {
        return Err(CoreVlessServerPrepareError::Plain(
            "WS stream address/port override unsupported",
        ));
    }
    let ip = match inbound.listen() {
        InboundListenPlan::Ip(ip) => *ip,
        InboundListenPlan::Localhost => std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
        InboundListenPlan::Any => std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
    };
    let [port] = inbound.ports() else {
        return Err(CoreVlessServerPrepareError::Plain(
            "WS requires one listener port",
        ));
    };
    if port.from() == 0 || port.from() != port.to() {
        return Err(CoreVlessServerPrepareError::Plain(
            "WS requires one nonzero listener port",
        ));
    }
    let local_addr = SocketAddr::new(ip, port.from());
    let security = match stream.security() {
        StreamSecurityPlan::None => PendingWsSecurity::Plain,
        StreamSecurityPlan::Tls(plan) => {
            let plan = plan.raw_server().ok_or(CoreVlessServerPrepareError::Plain(
                "WSS static TLS server plan required",
            ))?;
            PendingWsSecurity::Tls(
                crate::raw_tls_config::prepared_server(plan)
                    .map_err(CoreVlessServerPrepareError::TlsConfig)?,
            )
        }
        StreamSecurityPlan::Reality(RealityPlan::Server(reality)) => PendingWsSecurity::Reality(
            Box::new(http_reality::PreparedHttpReality::new_with_alpn(
                reality,
                &network,
                weneed_reality_server_runtime::RealityServerAlpnProfile::None,
            )?),
        ),
        StreamSecurityPlan::Reality(RealityPlan::Client(_)) => {
            return Err(CoreVlessServerPrepareError::Reality(
                "WS inbound requires server REALITY settings",
            ));
        }
    };
    let ws = stream
        .ws()
        .ok_or(CoreVlessServerPrepareError::Plain("WS settings required"))?;
    let mut options = crate::ws_core::options(ws, "");
    if !ws.is_native() {
        // Legacy inbound ed is not a negotiation. Accept bounded client early data even
        // when this listener has no outbound early-data preference configured.
        options.max_early_data = 16 * 1024;
    }
    options.close_timeout = policy.listener().shutdown_timeout();
    options.trusted_proxies = stream.trusted_proxies().cloned();
    let (resource_budgets, inbound_budget) = network.inbound_listener_budgets();
    let service = Arc::new(
        crate::plain_vless_tcp::VlessTcpService::from_plans_with_network(
            inbound,
            config.outbounds(),
            config.routing(),
            resolver,
            UnscopedServerDialer,
            selector,
            Some(Arc::clone(&network)),
        )
        .map_err(|error| {
            CoreVlessServerPrepareError::Plain(
                PlainVlessServerBuildError::Service(error).describe(),
            )
        })?,
    );
    let limits = PlainVlessServerPolicy::new(
        policy.listener().max_active_sessions(),
        policy.listener().max_pending_handshakes(),
        policy.connect_poll_interval(),
    )
    .and_then(|limits| {
        limits.with_handshake_timeout(policy.listener().session().establishment_timeout())
    })
    .map_err(CoreVlessServerPrepareError::PlainPolicy)?;
    let observer = RawServerAsyncObserver::new(
        limits.max_active_connections(),
        limits.max_pending_handshakes(),
    );
    let drain = policy.listener().shutdown_timeout();
    let access_control = inbound.access_control().cloned();
    Ok(PreparedVlessServerCore {
        listener: VlessListenerAddr::Tcp(local_addr),
        other_addrs: Vec::new(),
        starter: Box::new(move |parent| {
            if parent.is_cancelled() {
                return Err(CoreVlessServerStartError::Cancelled);
            }
            let (listener, ws_security) = match security {
                PendingWsSecurity::Plain => (
                    std::net::TcpListener::bind(local_addr)
                        .map_err(CoreVlessServerStartError::WebSocketBind)?,
                    crate::ws_server_session::WsSecurity::Plain,
                ),
                PendingWsSecurity::Tls(tls) => (
                    std::net::TcpListener::bind(local_addr)
                        .map_err(CoreVlessServerStartError::WebSocketBind)?,
                    crate::ws_server_session::WsSecurity::Tls(tls),
                ),
                PendingWsSecurity::Reality(reality) => {
                    let (listener, runtime, target_endpoint) =
                        reality.bind(local_addr, &network, &parent)?;
                    (
                        listener,
                        crate::ws_server_session::WsSecurity::Reality {
                            runtime,
                            network: Arc::clone(&network),
                            target_endpoint,
                        },
                    )
                }
            };
            let addr = listener
                .local_addr()
                .map_err(CoreVlessServerStartError::LocalAddress)?;
            let serving = observer.clone();
            VlessServerCoreService::spawn_async(
                VlessServerEngineKind::WebSocket,
                addr,
                &parent,
                observer,
                move |cancel| {
                    let result = crate::raw_server_async::serve_ws_async(
                        crate::tcp_inbound::TcpInboundListener::new(listener, access_control)
                            .with_budgets(resource_budgets, inbound_budget),
                        service,
                        ws_security,
                        options,
                        limits,
                        drain,
                        cancel,
                        &serving,
                    );
                    let report = VlessServerCoreReport::WebSocket(
                        PlainVlessServerRunReport::from_async_observer(&serving),
                    );
                    match result {
                        Ok(()) => Ok(report),
                        Err(crate::raw_server_async::RawAsyncServeFatal::Listener(error)) => {
                            Err(VlessServerCoreServeFailure {
                                report: Box::new(report),
                                kind: "ws-listener",
                                source: Box::new(error),
                            })
                        }
                        Err(crate::raw_server_async::RawAsyncServeFatal::WorkerSpawn(error)) => {
                            Err(VlessServerCoreServeFailure {
                                report: Box::new(report),
                                kind: "ws-worker",
                                source: Box::new(error),
                            })
                        }
                    }
                },
            )
        }),
    })
}

fn prepare_tls_server_core<R, S>(
    config: &CoreConfigPlan,
    inbound: &InboundHandlerPlan,
    resolver: R,
    selector: S,
    policy: CoreHostPolicy,
    network: Arc<ServerNetwork>,
) -> Result<PreparedVlessServerCore, CoreVlessServerPrepareError>
where
    R: Resolver + Send + Sync + 'static,
    S: AddressSelector + Send + Sync + 'static,
{
    let tls_policy = TlsVlessServerPolicy::new(
        policy.listener().max_active_sessions(),
        policy.listener().max_pending_handshakes(),
        policy.connect_poll_interval(),
        policy.listener().session().establishment_timeout(),
        policy.listener().shutdown_timeout(),
    )
    .map_err(CoreVlessServerPrepareError::TlsPolicy)?;
    let prepared = TlsVlessServer::prepare_plan_with_network(
        inbound,
        config.outbounds(),
        config.routing(),
        resolver,
        UnscopedServerDialer,
        selector,
        (tls_policy, network),
    )
    .map_err(|error| match error {
        TlsVlessServerBuildError::Tls(error) => CoreVlessServerPrepareError::TlsConfig(error),
        error => CoreVlessServerPrepareError::Tls(error.describe()),
    })?;
    let local_addr = prepared.bind_addr();
    let drain_budget = policy.listener().shutdown_timeout();
    let observer = RawServerAsyncObserver::new(
        tls_policy.limits().max_active_connections(),
        tls_policy.limits().max_pending_handshakes(),
    );
    Ok(PreparedVlessServerCore {
        listener: VlessListenerAddr::Tcp(local_addr),
        other_addrs: Vec::new(),
        starter: Box::new(move |parent| {
            if parent.is_cancelled() {
                return Err(CoreVlessServerStartError::Cancelled);
            }
            let server = prepared
                .bind()
                .map_err(CoreVlessServerStartError::TlsBind)?;
            let local_addr = server
                .local_addr()
                .map_err(CoreVlessServerStartError::LocalAddress)?;
            let serve_observer = observer.clone();
            VlessServerCoreService::spawn_async(
                VlessServerEngineKind::Tls,
                local_addr,
                &parent,
                observer,
                move |stop| {
                    server
                        .serve_async(stop, drain_budget, &serve_observer)
                        .map(VlessServerCoreReport::Tls)
                        .map_err(tls_serve_failure)
                },
            )
        }),
    })
}

fn prepare_reality_server_core<R, S>(
    config: &CoreConfigPlan,
    inbound: &InboundHandlerPlan,
    resolver: R,
    selector: S,
    policy: CoreHostPolicy,
    network: Arc<ServerNetwork>,
) -> Result<PreparedVlessServerCore, CoreVlessServerPrepareError>
where
    R: Resolver + Send + Sync + 'static,
    S: AddressSelector + Send + Sync + 'static,
{
    let shared_async = reality_inbound_supports_async_engine(inbound);
    let limits = RealityServerExecutionLimits::new(
        policy.listener().max_active_sessions(),
        policy.listener().max_pending_handshakes(),
        policy.connect_poll_interval(),
    )
    .map_err(CoreVlessServerPrepareError::RealityPolicy)?;
    let prepared = RealityVlessServer::prepare_plan_with_network(
        inbound,
        config.outbounds(),
        config.routing(),
        resolver,
        UnscopedServerDialer,
        selector,
        (limits, Arc::clone(&network)),
    )
    .map_err(|error| CoreVlessServerPrepareError::Reality(error.describe()))?;
    let local_addr = prepared.bind_addr();
    let drain_budget = policy.listener().shutdown_timeout();
    let observer = RawServerAsyncObserver::new(
        limits.max_active_connections(),
        limits.max_concurrent_handshakes(),
    );
    Ok(PreparedVlessServerCore {
        listener: VlessListenerAddr::Tcp(local_addr),
        other_addrs: Vec::new(),
        starter: Box::new(move |parent| {
            if shared_async {
                let server = prepared
                    .bind_async_with_cancellation(&parent, network)
                    .map_err(reality_bind_failure)?;
                let local_addr = server
                    .local_addr()
                    .map_err(CoreVlessServerStartError::LocalAddress)?;
                let serve_observer = observer.clone();
                return VlessServerCoreService::spawn_async(
                    VlessServerEngineKind::Reality,
                    local_addr,
                    &parent,
                    observer,
                    move |stop| {
                        server
                            .serve(stop, drain_budget, &serve_observer)
                            .map(VlessServerCoreReport::Reality)
                            .map_err(reality_serve_failure)
                    },
                );
            }
            let server = prepared
                .bind_with_cancellation(&parent)
                .map_err(reality_bind_failure)?;
            let local_addr = server
                .local_addr()
                .map_err(CoreVlessServerStartError::LocalAddress)?;
            VlessServerCoreService::spawn_with_engine(
                VlessServerEngineKind::Reality,
                local_addr,
                &parent,
                move |stop| {
                    server
                        .serve(stop)
                        .map(VlessServerCoreReport::Reality)
                        .map_err(reality_serve_failure)
                },
            )
        }),
    })
}

fn reality_bind_failure(error: RealityVlessServerBuildError) -> CoreVlessServerStartError {
    match error {
        RealityVlessServerBuildError::StartupCancelled => CoreVlessServerStartError::Cancelled,
        RealityVlessServerBuildError::TargetResolution(error) => {
            CoreVlessServerStartError::RealityTargetResolution(error)
        }
        error => CoreVlessServerStartError::RealityBind(error),
    }
}

/// Authenticated body modes sharing one Reality listener: plaintext, Vision
/// and every Encryption account mix (all-None, all-Vision, mixed) run on the
/// shared async engine (batch 1 for Encryption without Vision, batch 2 for
/// Vision×Encryption and mixed users).
fn reality_inbound_supports_async_engine(inbound: &InboundHandlerPlan) -> bool {
    let Some(vless) = inbound.vless() else {
        return false;
    };
    vless
        .users()
        .iter()
        .all(|user| matches!(user.flow(), VlessFlow::None | VlessFlow::Vision))
}

/// Engine selection for plaintext inbounds (design §3.8, batch 2): a
/// Vision-flow user without Encryption keeps the inbound on the proven sync
/// executor; all-plain and every Encryption account mix (all-None,
/// all-Vision, mixed) run on the shared async executor.
fn plain_inbound_requires_sync_engine(inbound: &InboundHandlerPlan) -> bool {
    let Some(vless) = inbound.vless() else {
        return false;
    };
    matches!(vless.decryption(), VlessInboundDecryptionPlan::None)
        && vless
            .users()
            .iter()
            .any(|user| user.flow() != VlessFlow::None)
}

fn prepare_plain_server_core<R, S>(
    config: &CoreConfigPlan,
    inbound: &InboundHandlerPlan,
    resolver: R,
    selector: S,
    policy: CoreHostPolicy,
    network: Arc<ServerNetwork>,
) -> Result<PreparedVlessServerCore, CoreVlessServerPrepareError>
where
    R: Resolver + Send + Sync + 'static,
    S: AddressSelector + Send + Sync + 'static,
{
    let plain_policy = PlainVlessServerPolicy::new(
        policy.listener().max_active_sessions(),
        policy.listener().max_pending_handshakes(),
        policy.connect_poll_interval(),
    )
    .and_then(|limits| {
        limits.with_handshake_timeout(policy.listener().session().handshake().timeout())
    })
    .map_err(CoreVlessServerPrepareError::PlainPolicy)?;
    let prepared = PlainVlessServer::prepare_plan_with_network(
        inbound,
        config.outbounds(),
        config.routing(),
        resolver,
        UnscopedServerDialer,
        selector,
        (plain_policy, network),
    )
    .map_err(|error| CoreVlessServerPrepareError::Plain(error.describe()))?;
    let local_addr = prepared.bind_addr();
    if plain_inbound_requires_sync_engine(inbound) {
        return Ok(PreparedVlessServerCore {
            listener: VlessListenerAddr::Tcp(local_addr),
            other_addrs: Vec::new(),
            starter: Box::new(move |parent| {
                if parent.is_cancelled() {
                    return Err(CoreVlessServerStartError::Cancelled);
                }
                let server = prepared
                    .bind()
                    .map_err(CoreVlessServerStartError::PlainBind)?;
                let local_addr = server
                    .local_addr()
                    .map_err(CoreVlessServerStartError::LocalAddress)?;
                VlessServerCoreService::spawn(local_addr, &parent, move |stop| {
                    server
                        .serve(stop)
                        .map(VlessServerCoreReport::Plain)
                        .map_err(plain_serve_failure)
                })
            }),
        });
    }
    let drain_budget = policy.listener().shutdown_timeout();
    let observer = RawServerAsyncObserver::new(
        plain_policy.max_active_connections(),
        plain_policy.max_pending_handshakes(),
    );
    Ok(PreparedVlessServerCore {
        listener: VlessListenerAddr::Tcp(local_addr),
        other_addrs: Vec::new(),
        starter: Box::new(move |parent| {
            if parent.is_cancelled() {
                return Err(CoreVlessServerStartError::Cancelled);
            }
            let server = prepared
                .bind()
                .map_err(CoreVlessServerStartError::PlainBind)?;
            let local_addr = server
                .local_addr()
                .map_err(CoreVlessServerStartError::LocalAddress)?;
            let serve_observer = observer.clone();
            VlessServerCoreService::spawn_async(
                VlessServerEngineKind::Plain,
                local_addr,
                &parent,
                observer,
                move |stop| {
                    server
                        .serve_async(stop, drain_budget, &serve_observer)
                        .map(VlessServerCoreReport::Plain)
                        .map_err(plain_serve_failure)
                },
            )
        }),
    })
}

fn reality_serve_failure(error: RealityServerServeError) -> VlessServerCoreServeFailure {
    let (kind, report, source): (
        &'static str,
        RealityServerRunReport,
        Box<dyn Error + Send + Sync>,
    ) = match error {
        RealityServerServeError::Listener { source, report } => {
            ("listener", *report, Box::new(source))
        }
        RealityServerServeError::WorkerSpawn { source, report } => {
            ("worker-spawn", *report, Box::new(source))
        }
    };
    VlessServerCoreServeFailure {
        report: Box::new(VlessServerCoreReport::Reality(report)),
        kind,
        source,
    }
}

fn plain_serve_failure(error: PlainVlessServerServeError) -> VlessServerCoreServeFailure {
    let (kind, report, source): (
        &'static str,
        PlainVlessServerRunReport,
        Box<dyn Error + Send + Sync>,
    ) = match error {
        PlainVlessServerServeError::Listener { source, report } => {
            ("listener", *report, Box::new(source))
        }
        PlainVlessServerServeError::WorkerSpawn { source, report } => {
            ("worker-spawn", *report, Box::new(source))
        }
    };
    VlessServerCoreServeFailure {
        report: Box::new(VlessServerCoreReport::Plain(report)),
        kind,
        source,
    }
}

fn tls_serve_failure(error: TlsVlessServerServeError) -> VlessServerCoreServeFailure {
    let (kind, report, source) = match error {
        TlsVlessServerServeError::Listener { source, report } => ("listener", report, source),
        TlsVlessServerServeError::WorkerSpawn { source, report } => {
            ("worker-spawn", report, source)
        }
    };
    VlessServerCoreServeFailure {
        report: Box::new(VlessServerCoreReport::Tls(*report)),
        kind,
        source: Box::new(source),
    }
}

#[cfg(test)]
mod cancellation_tests {
    use std::net::Ipv4Addr;
    use std::sync::mpsc;
    use std::time::Duration;

    use super::*;

    #[test]
    fn both_server_engines_use_local_stop_without_cancelling_parent() {
        for engine in [
            VlessServerEngineKind::Plain,
            VlessServerEngineKind::Reality,
            VlessServerEngineKind::Tls,
        ] {
            let parent = CancellationToken::new();
            let (ready, started) = mpsc::sync_channel(1);
            let (observed, cancelled) = mpsc::sync_channel(1);
            let service = VlessServerCoreService::spawn_with_engine(
                engine,
                SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
                &parent,
                move |stop| {
                    ready.send(()).unwrap();
                    while !stop.is_cancelled() {
                        thread::sleep(Duration::from_millis(1));
                    }
                    observed.send(()).unwrap();
                    Ok(engine.empty_report())
                },
            )
            .unwrap();
            started.recv_timeout(Duration::from_secs(1)).unwrap();
            service.cancellation().cancel();
            assert!(service.stop.is_cancelled());
            assert!(!parent.is_cancelled());
            // The registered handle stops the service without feeding an
            // internal worker-set cancellation back into Core authority.
            cancelled.recv_timeout(Duration::from_secs(1)).unwrap();
            assert_eq!(service.shutdown().unwrap(), engine.empty_report());
        }
    }

    #[test]
    fn pre_cancelled_original_parent_never_spawns_a_server_worker() {
        let parent = CancellationToken::new();
        parent.cancel();
        let result = VlessServerCoreService::spawn(
            SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            &parent,
            |_| panic!("a cancelled Core must not enter the serve worker"),
        );
        assert!(matches!(result, Err(CoreVlessServerStartError::Cancelled)));
    }
}

#[cfg(test)]
mod engine_selection_tests {
    use weneed_config_adapter::parse_native_config_json;

    use super::*;

    const UUID1: &str = "00000000-0000-0000-0000-000000000001";
    const UUID2: &str = "00000000-0000-0000-0000-000000000002";
    const VISION: &str = "vision";
    const ENC_PRIVATE_KEY: &str = "WlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlo";
    const REALITY_KEY: &str = "EDJUdpi63P4BI0VniavN7_7cuph2VDIQDx4tPEtaaXg";

    fn server_json(security: &str, encrypted: bool, flows: &[&str]) -> String {
        let users = flows
            .iter()
            .enumerate()
            .map(|(index, flow)| {
                let id = if index == 0 { UUID1 } else { UUID2 };
                if flow.is_empty() {
                    format!(r#"{{"uuid":"{id}"}}"#)
                } else {
                    format!(r#"{{"uuid":"{id}","flow":"{flow}"}}"#)
                }
            })
            .collect::<Vec<_>>()
            .join(",");
        let decryption = if encrypted {
            format!(
                r#","decryption":{{"mode":"random","ticketSecs":{{"min":60,"max":60}},"padding":[{{"probability":100,"minBytes":35,"maxBytes":35}}],"privateKeys":["{ENC_PRIVATE_KEY}"]}}"#
            )
        } else {
            String::new()
        };
        let security_field = if security == "reality" {
            format!(
                r#","security":{{"type":"reality","settings":{{"dest":"127.0.0.1:4321","serverNames":["www.microsoft.com"],"privateKey":"{REALITY_KEY}","shortIds":["1020304050607080"]}}}}"#
            )
        } else {
            String::new()
        };
        format!(
            r#"{{"general":{{"schema":{{"major":1,"minor":0}}}},"inbound":[{{"tag":"server","protocol":"vless","listen":{{"address":"127.0.0.1","port":23456}},"settings":{{"users":[{users}]{decryption}}},"transport":{{"type":"tcp"}}{security_field}}}],"outbound":[{{"tag":"direct","protocol":"direct"}}],"route":{{"final":"direct"}}}}"#
        )
    }

    #[test]
    fn plain_engine_selection_truth_table() {
        // Native JSON rejects unencrypted Vision over plaintext TCP upfront.
        for flows in [&[VISION][..], &["", VISION][..]] {
            assert!(
                parse_native_config_json(&server_json("none", false, flows)).is_err(),
                "plain unencrypted Vision must be rejected at parse time: flows={flows:?}"
            );
        }
        // (encrypted, user flows, requires the retained sync engine)
        let cases: [(bool, &[&str], bool); 4] = [
            (false, &[""], false),
            (true, &[""], false),
            (true, &[VISION], false),
            (true, &["", VISION], false),
        ];
        for (encrypted, flows, expected) in cases {
            let plan = parse_native_config_json(&server_json("none", encrypted, flows)).unwrap();
            assert_eq!(
                plain_inbound_requires_sync_engine(&plan.inbounds()[0]),
                expected,
                "plain encrypted={encrypted} flows={flows:?}"
            );
        }
    }

    #[test]
    fn reality_engine_selection_truth_table() {
        // (encrypted, user flows, supports the shared async engine)
        let cases: [(bool, &[&str], bool); 6] = [
            (false, &[""], true),
            (false, &[VISION], true),
            (false, &["", VISION], true),
            (true, &[""], true),
            (true, &[VISION], true),
            (true, &["", VISION], true),
        ];
        for (encrypted, flows, expected) in cases {
            let plan = parse_native_config_json(&server_json("reality", encrypted, flows)).unwrap();
            assert_eq!(
                reality_inbound_supports_async_engine(&plan.inbounds()[0]),
                expected,
                "reality encrypted={encrypted} flows={flows:?}"
            );
        }
    }
}
