// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Terminal views over native inbound statistics. The shared Core is the sole
//! owner of listeners, admission, cancellation and transport lifetimes.

use std::sync::Arc;

use crate::vless_inbound_transports::{PreparedVlessInbound, VlessInboundState};
use crate::vmess_inbound::VmessInboundSecurity;
use crate::vmess_inbound_transports::VmessInboundTransport;
use crate::{PlainVlessServerRunReport, RealityServerRunReport, TlsVlessServerRunReport};

/// Terminal per-transport server report carried by the Core run report.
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
    /// VLESS listeners indexed by their position in the Core configuration.
    Group(Box<[VlessServerInboundReport]>),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VlessServerInboundReport {
    pub inbound_index: usize,
    pub report: Option<Box<VlessServerCoreReport>>,
    pub failed: bool,
}

/// Stores only counters and stop signals, never the prepared handler or its credentials.
pub(crate) struct VlessReportSource {
    pub index: usize,
    pub stop_requested: bool,
    pub unexpected_exit: bool,
    pub state: Arc<VlessInboundState>,
    report: fn(&VlessInboundState) -> VlessServerCoreReport,
}

impl VlessReportSource {
    pub(crate) fn new(index: usize, inbound: &PreparedVlessInbound) -> Self {
        use VlessServerCoreReport as Report;
        use VmessInboundTransport as Transport;
        let report: fn(&VlessInboundState) -> Report = match &inbound.transport {
            Transport::Tcp(_) => {
                match inbound.security {
                    VmessInboundSecurity::None => |s| Report::Plain(plain(s)),
                    VmessInboundSecurity::Tls { .. } => {
                        |s| Report::Tls(TlsVlessServerRunReport::from_async_observer(&s.raw))
                    }
                    VmessInboundSecurity::Reality(_) => |s| {
                        Report::Reality(
                    weneed_protocols::tls_bridge::reality_server_run_report_from_async_observer(&s.raw),
                )
                    },
                }
            }
            #[cfg(feature = "transport-ws")]
            Transport::Ws(_) => |s| Report::WebSocket(plain(s)),
            #[cfg(feature = "transport-httpupgrade")]
            Transport::HttpUpgrade(_) => |s| Report::HttpUpgrade(plain(s)),
            #[cfg(feature = "transport-legacy-http")]
            Transport::H2(_) | Transport::Http1(_) => |s| Report::LegacyHttp(plain(s)),
            #[cfg(feature = "transport-grpc")]
            Transport::Grpc { .. } => |s| Report::Grpc(s.grpc.report(&s.raw)),
            #[cfg(feature = "transport-mkcp")]
            Transport::Mkcp { .. } => |s| Report::Mkcp(plain(s)),
            #[cfg(feature = "transport-quic")]
            Transport::Quic(_) => |s| Report::Quic {
                sessions: plain(s),
                transport: *s
                    .quic
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner),
            },
            #[cfg(feature = "transport-xhttp-h3")]
            Transport::Xhttp(xhttp) if xhttp.h3_config.is_some() => |s| {
                let (transport, result) = s.h3.get().cloned().unwrap_or((None, Ok(())));
                Report::XhttpH3 {
                    sessions: plain(s),
                    transport,
                    terminal_error: result.err().map(String::into_boxed_str),
                }
            },
            #[cfg(feature = "transport-xhttp")]
            Transport::Xhttp(_) => |s| Report::Xhttp(plain(s)),
        };
        Self {
            index,
            stop_requested: false,
            unexpected_exit: false,
            state: Arc::clone(&inbound.state),
            report,
        }
    }

    pub(crate) fn terminal(sources: &[Self]) -> Option<VlessServerCoreReport> {
        match sources {
            [] => None,
            [one] => Some((one.report)(&one.state)),
            many => Some(VlessServerCoreReport::Group(
                many.iter()
                    .map(|source| {
                        let snapshot = source.state.raw.snapshot();
                        VlessServerInboundReport {
                            inbound_index: source.index,
                            report: Some(Box::new((source.report)(&source.state))),
                            failed: source.unexpected_exit
                                || snapshot.task_panics != 0
                                || snapshot.owner_panics != 0
                                || snapshot.accept_failures != 0
                                || snapshot.frontend_drain_timed_out,
                        }
                    })
                    .collect(),
            )),
        }
    }
}

fn plain(state: &VlessInboundState) -> PlainVlessServerRunReport {
    PlainVlessServerRunReport::from_async_observer(&state.raw)
}
