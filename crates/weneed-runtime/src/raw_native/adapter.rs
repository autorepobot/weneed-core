// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Opening a relay is a control operation. The returned native stream and
//! datagram halves still own all payload I/O and terminal semantics.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;

#[cfg(feature = "udp-relay")]
use weneed_protocols::udp_hooks::{UdpConnection, UdpDispatchError};
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::Destination;

use crate::native_socks_transport::NativeFuture;
use crate::socks_raw_async_session::RawUploadReady;
use crate::vless_raw_state::{RawSessionFacts, VlessRawFailure};
use crate::{ResolverScope, TcpDispatchError};

pub(crate) struct RelayRequest<'a> {
    pub target: &'a Destination,
    pub deadline: Instant,
    pub cancel: &'a CancellationToken,
    pub scope: Option<ResolverScope>,
    pub source: Option<SocketAddr>,
    pub local: Option<SocketAddr>,
}

pub(crate) trait StreamAdapter: Send + Sync + 'static {
    fn connect<'a>(
        &'a self,
        request: RelayRequest<'a>,
        facts: Arc<RawSessionFacts>,
    ) -> NativeFuture<'a, Result<RawUploadReady, VlessRawFailure>>;

    /// An adapter may carry a more precise target error from a proxy response.
    fn dispatch_failure(&self, _failure: VlessRawFailure) -> Option<TcpDispatchError> {
        None
    }

    #[cfg(feature = "udp-relay")]
    fn datagrams(self: Arc<Self>) -> Option<Arc<dyn DatagramAdapter>> {
        None
    }
}

#[cfg(feature = "udp-relay")]
pub(crate) trait DatagramAdapter: Send + Sync + 'static {
    fn supports_multiple_targets(&self) -> bool;

    fn supports_unaddressed_preopen(&self) -> bool {
        false
    }

    fn associate<'a>(
        &'a self,
        request: RelayRequest<'a>,
        allow_multi_target: bool,
    ) -> NativeFuture<'a, Result<UdpConnection, UdpDispatchError>>;

    fn open_unaddressed_multi_target<'a>(
        &'a self,
        _deadline: Instant,
        _cancel: &'a CancellationToken,
    ) -> Option<
        NativeFuture<
            'a,
            Result<weneed_protocols::udp_hooks::MultiTargetUdpPair, UdpDispatchError>,
        >,
    > {
        None
    }
}

#[derive(Clone)]
pub(crate) struct Binding {
    pub(super) stream: Arc<dyn StreamAdapter>,
    #[cfg(feature = "udp-relay")]
    pub(crate) datagrams: Option<Arc<dyn DatagramAdapter>>,
}

impl Binding {
    pub(super) fn new(endpoint: impl StreamAdapter) -> Self {
        let stream = Arc::new(endpoint);
        Self {
            #[cfg(feature = "udp-relay")]
            datagrams: Arc::clone(&stream).datagrams(),
            stream,
        }
    }
}
