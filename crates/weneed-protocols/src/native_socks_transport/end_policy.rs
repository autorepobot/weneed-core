// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Static stream semantics, separate from the per-stream signals held by
//! the transport. No observer, pool, or mutable exchange state lives here.

use std::time::Duration;
use weneed_reality_server_flight::CancellationToken;

/// When a carrier owner may begin the session-wide close.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ResponseRetirement {
    AfterUpload,
    AfterResponseFraming,
}

/// Finite requests have individual HTTP ends. Only an inner protocol can
/// provide the last one with a logical upload terminal.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PacketEnd {
    NoMarker,
    Protocol(ResponseRetirement),
}

/// How the two application directions relate. The writer retains authority
/// over the actual terminal (socket shutdown, DATA, protocol marker, etc.).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum StreamEndPolicy {
    /// Either direction can finish while the other continues.
    #[default]
    Duplex,
    /// Inner EOF precedes the end of an enclosing response.
    FramedResponse,
    /// The final response closes admission for new upload reads.
    FinalResponse,
    /// Closing either side starts the session close handshake.
    WholeSession,
    /// A finite request suffix may be checked after response EOF. Only
    /// split requests need an idle fallback when the host has no monitor.
    RequestBody {
        suffix_limit: Duration,
        unmonitored_idle: Option<Duration>,
        retirement: ResponseRetirement,
    },
    /// A logical upload is spread across individually complete requests.
    Packets {
        idle_after_response: Duration,
        end: PacketEnd,
    },
}

impl StreamEndPolicy {
    #[must_use]
    pub const fn retirement(self) -> ResponseRetirement {
        match self {
            Self::FramedResponse => ResponseRetirement::AfterResponseFraming,
            Self::RequestBody { retirement, .. }
            | Self::Packets {
                end: PacketEnd::Protocol(retirement),
                ..
            } => retirement,
            _ => ResponseRetirement::AfterUpload,
        }
    }

    #[must_use]
    pub const fn needs_post_drain(self) -> bool {
        matches!(
            self,
            Self::Packets {
                end: PacketEnd::NoMarker,
                ..
            }
        )
    }

    #[must_use]
    pub const fn response_stops_upload(self) -> bool {
        matches!(self, Self::FinalResponse | Self::WholeSession)
    }

    #[must_use]
    pub const fn suffix_limit(self) -> Option<Duration> {
        match self {
            Self::RequestBody { suffix_limit, .. } => Some(suffix_limit),
            _ => None,
        }
    }
}

/// Dynamic sources of a stop or deadline. A carrier may stop new reads
/// even when a framed response by itself would permit continued upload.
#[derive(Default)]
pub enum StreamEndWatch {
    #[default]
    None,
    CarrierClose(CancellationToken),
    #[cfg(feature = "transport-ws")]
    WebSocket(crate::ws_transport::WsCloseBudget),
    #[cfg(feature = "transport-grpc")]
    GrpcResponse(crate::grpc_response_drain::GrpcResponseDrainBudget),
}

#[cfg(any(test, feature = "experimental-vless-raw-async"))]
impl StreamEndWatch {
    pub(crate) fn begin_upload_close(&self) -> Option<Duration> {
        match self {
            #[cfg(feature = "transport-ws")]
            Self::WebSocket(budget) => {
                budget.begin();
                Some(budget.timeout())
            }
            #[cfg(feature = "transport-grpc")]
            Self::GrpcResponse(_) => None,
            Self::None | Self::CarrierClose(_) => None,
        }
    }

    pub(crate) fn begin_response_close(&self) -> Option<Duration> {
        #[cfg(feature = "transport-grpc")]
        if let Self::GrpcResponse(budget) = self {
            budget.begin();
            return Some(crate::grpc_response_drain::GrpcResponseDrainBudget::TIMEOUT);
        }
        self.begin_upload_close()
    }

    pub(crate) async fn expired(&self) {
        match self {
            #[cfg(feature = "transport-ws")]
            Self::WebSocket(budget) => budget.expired().await,
            #[cfg(feature = "transport-grpc")]
            Self::GrpcResponse(budget) => {
                budget.expired().await;
                budget.record_expired();
            }
            Self::None | Self::CarrierClose(_) => std::future::pending().await,
        }
    }
}
