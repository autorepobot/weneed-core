// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Statically dispatched stream establishment. Each caller keeps its own
//! deadline, admission, routing and completion policy.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;

use weneed_protocols::vless_raw_state::record_protocol_failure;
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::Destination;

use super::{EndpointTransport, RawNativeEndpoint};
use crate::socks_raw_async_session::RawUploadReady;
use crate::vless_raw_state::{
    RawCounters, RawSessionFacts, VlessRawFailure, VlessRawFailureKind as Kind,
    VlessRawPhase as Phase,
};
use crate::{ResolverScope, TcpDispatchError};

pub(crate) struct StreamRequest<'a> {
    pub(crate) target: &'a Destination,
    pub(crate) deadline: Instant,
    pub(crate) cancel: &'a CancellationToken,
    pub(crate) purpose: OpenPurpose<'a>,
}

/// A probe or infrastructure dial cannot inherit a user's ingress context.
pub(crate) enum OpenPurpose<'a> {
    Forward {
        facts: Arc<RawSessionFacts>,
        counters: &'a Arc<RawCounters>,
        scope: Option<ResolverScope>,
        source: Option<SocketAddr>,
        local: Option<SocketAddr>,
    },
    Probe,
    Detour {
        counters: &'a Arc<RawCounters>,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum StreamOpenError {
    RelayDisabled,
    UnsupportedPurpose,
    Transport(VlessRawFailure),
}

impl RawNativeEndpoint {
    pub(crate) async fn open_stream(
        &self,
        request: StreamRequest<'_>,
    ) -> Result<RawUploadReady, StreamOpenError> {
        let StreamRequest {
            target,
            deadline,
            cancel,
            purpose,
        } = request;
        if matches!(self.transport, EndpointTransport::VlessReverse(_))
            && matches!(purpose, OpenPurpose::Detour { .. })
        {
            return Err(StreamOpenError::UnsupportedPurpose);
        }
        if !self.descriptor.capabilities.tcp {
            return Err(StreamOpenError::RelayDisabled);
        }
        let (facts, counters, scope, source, local) = match purpose {
            OpenPurpose::Forward {
                facts,
                counters,
                scope,
                source,
                local,
            } => (facts, Some(counters), scope, source, local),
            OpenPurpose::Probe => (Arc::new(RawSessionFacts::new()), None, None, None, None),
            OpenPurpose::Detour { counters } => (
                Arc::new(RawSessionFacts::new()),
                Some(counters),
                None,
                None,
                None,
            ),
        };
        let failed = |failure| {
            StreamOpenError::Transport(record_protocol_failure(
                &facts,
                failure,
                self.protocol_label(),
            ))
        };
        if cancel.is_cancelled() {
            return Err(failed(VlessRawFailure::new(
                Phase::Connect,
                Kind::Cancelled,
            )));
        }
        if Instant::now() >= deadline {
            return Err(failed(VlessRawFailure::new(Phase::Connect, Kind::Deadline)));
        }
        // Keep large protocol futures out of the caller's stack frame. No
        // adapter or virtual dispatch is added to the data path.
        let session = Arc::clone(&facts);
        match &self.transport {
            EndpointTransport::Stream(ep) => {
                Box::pin(ep.begin_scoped(target, deadline, cancel, session, scope)).await
            }
            #[cfg(feature = "transport-anytls")]
            EndpointTransport::AnyTls(ep) => {
                Box::pin(ep.begin_scoped(target, deadline, cancel, session, scope))
                    .await
                    .map(RawUploadReady::AnyTls)
            }
            #[cfg(feature = "transport-hysteria2")]
            EndpointTransport::Hysteria2(ep) => {
                Box::pin(ep.begin_scoped(target, deadline, cancel, session, scope))
                    .await
                    .map(RawUploadReady::Hysteria2)
            }
            #[cfg(feature = "transport-tuic")]
            EndpointTransport::Tuic(ep) => {
                Box::pin(ep.begin_scoped(target, deadline, cancel, session, scope))
                    .await
                    .map(RawUploadReady::Tuic)
            }
            EndpointTransport::Http(ep) => {
                Box::pin(ep.begin_scoped(target, deadline, cancel, session, scope)).await
            }
            EndpointTransport::Socks(ep) => {
                Box::pin(ep.begin_scoped(target, deadline, cancel, session, scope)).await
            }
            EndpointTransport::VlessReverse(ep) => {
                Box::pin(ep.begin_scoped(target, deadline, cancel, session, source, local)).await
            }
            EndpointTransport::Wireguard(ep) => {
                let private;
                let counters = if let Some(counters) = counters {
                    counters
                } else {
                    private = Arc::new(RawCounters::default());
                    &private
                };
                Box::pin(ep.connect_raw_tcp(target, deadline, cancel, session, counters)).await
            }
        }
        .map_err(failed)
    }

    pub(crate) const fn protocol_label(&self) -> &'static str {
        self.descriptor.name
    }

    pub(crate) fn dispatch_error(&self, error: StreamOpenError) -> TcpDispatchError {
        let StreamOpenError::Transport(failure) = error else {
            return TcpDispatchError::RouteRejected;
        };
        if matches!(
            &self.transport,
            EndpointTransport::Http(_) | EndpointTransport::Socks(_)
        ) {
            return crate::proxy_outbound::map_proxy_failure_to_dispatch(failure);
        }
        let establishment = TcpDispatchError::EndpointEstablishment {
            protocol: self.protocol_label(),
        };
        match failure.kind {
            Kind::Cancelled => TcpDispatchError::Cancelled,
            Kind::Deadline => TcpDispatchError::DeadlineExceeded,
            // The transport refused the connection before the proxy could forward the target.
            // Keep the physical cause in the session record and the logical error on the wire.
            #[cfg(feature = "transport-xhttp")]
            Kind::Platform(crate::PlatformNetworkError::Connect {
                kind: crate::PlatformIoErrorKind::ConnectionRefused,
            }) if matches!(&self.transport, EndpointTransport::Stream(ep) if ep.uses_xhttp() && !ep.is_trojan()) => {
                establishment
            }
            Kind::Platform(error) => TcpDispatchError::Platform(error),
            _ => establishment,
        }
    }
}
