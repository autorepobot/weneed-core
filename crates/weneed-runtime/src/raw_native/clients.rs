// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! The connector implementations define each proxy's stream and packet APIs.

use std::sync::Arc;

#[cfg(feature = "udp-relay")]
use weneed_protocols::udp_hooks::{UdpConnection, UdpDispatchError};

#[cfg(feature = "udp-relay")]
use super::adapter::DatagramAdapter;
use super::adapter::{RelayRequest, StreamAdapter};
use crate::native_socks_transport::NativeFuture;
use crate::socks_raw_async_session::RawUploadReady;
use crate::vless_raw_state::{RawSessionFacts, VlessRawFailure};

impl StreamAdapter for crate::proxy_outbound::HttpOutboundEndpoint {
    fn connect<'a>(
        &'a self,
        request: RelayRequest<'a>,
        facts: Arc<RawSessionFacts>,
    ) -> NativeFuture<'a, Result<RawUploadReady, VlessRawFailure>> {
        Box::pin(self.begin_scoped(
            request.target,
            request.deadline,
            request.cancel,
            facts,
            request.scope,
        ))
    }

    fn dispatch_failure(&self, failure: VlessRawFailure) -> Option<crate::TcpDispatchError> {
        Some(crate::proxy_outbound::map_proxy_failure_to_dispatch(
            failure,
        ))
    }
}

impl StreamAdapter for crate::proxy_outbound::SocksOutboundEndpoint {
    fn connect<'a>(
        &'a self,
        request: RelayRequest<'a>,
        facts: Arc<RawSessionFacts>,
    ) -> NativeFuture<'a, Result<RawUploadReady, VlessRawFailure>> {
        Box::pin(self.begin_scoped(
            request.target,
            request.deadline,
            request.cancel,
            facts,
            request.scope,
        ))
    }

    fn dispatch_failure(&self, failure: VlessRawFailure) -> Option<crate::TcpDispatchError> {
        Some(crate::proxy_outbound::map_proxy_failure_to_dispatch(
            failure,
        ))
    }

    #[cfg(feature = "udp-relay")]
    fn datagrams(self: Arc<Self>) -> Option<Arc<dyn DatagramAdapter>> {
        Some(self)
    }
}

#[cfg(feature = "udp-relay")]
impl DatagramAdapter for crate::proxy_outbound::SocksOutboundEndpoint {
    fn supports_multiple_targets(&self) -> bool {
        true
    }

    fn associate<'a>(
        &'a self,
        request: RelayRequest<'a>,
        allow_multi_target: bool,
    ) -> NativeFuture<'a, Result<UdpConnection, UdpDispatchError>> {
        Box::pin(self.open_udp_with_mode(
            request.target,
            allow_multi_target,
            request.deadline,
            request.cancel,
            request.scope,
        ))
    }
}

#[cfg(feature = "transport-anytls")]
impl StreamAdapter for crate::anytls_native::AnyTlsEndpoint {
    fn connect<'a>(
        &'a self,
        request: RelayRequest<'a>,
        facts: Arc<RawSessionFacts>,
    ) -> NativeFuture<'a, Result<RawUploadReady, VlessRawFailure>> {
        Box::pin(async move {
            self.begin_scoped(
                request.target,
                request.deadline,
                request.cancel,
                facts,
                request.scope,
            )
            .await
            .map(RawUploadReady::AnyTls)
        })
    }

    #[cfg(feature = "udp-relay")]
    fn datagrams(self: Arc<Self>) -> Option<Arc<dyn DatagramAdapter>> {
        Some(self)
    }
}

#[cfg(all(feature = "udp-relay", feature = "transport-anytls"))]
impl DatagramAdapter for crate::anytls_native::AnyTlsEndpoint {
    fn supports_multiple_targets(&self) -> bool {
        true
    }

    fn associate<'a>(
        &'a self,
        request: RelayRequest<'a>,
        allow_multi_target: bool,
    ) -> NativeFuture<'a, Result<UdpConnection, UdpDispatchError>> {
        Box::pin(self.open_udp_with_mode(
            request.target,
            allow_multi_target,
            request.deadline,
            request.cancel,
            request.scope,
        ))
    }
}

#[cfg(feature = "transport-tuic")]
impl StreamAdapter for crate::tuic::TuicOutboundEndpoint {
    fn connect<'a>(
        &'a self,
        request: RelayRequest<'a>,
        facts: Arc<RawSessionFacts>,
    ) -> NativeFuture<'a, Result<RawUploadReady, VlessRawFailure>> {
        Box::pin(async move {
            self.begin_scoped(
                request.target,
                request.deadline,
                request.cancel,
                facts,
                request.scope,
            )
            .await
            .map(RawUploadReady::Tuic)
        })
    }

    #[cfg(feature = "udp-relay")]
    fn datagrams(self: Arc<Self>) -> Option<Arc<dyn DatagramAdapter>> {
        Some(self)
    }
}

#[cfg(all(feature = "udp-relay", feature = "transport-tuic"))]
impl DatagramAdapter for crate::tuic::TuicOutboundEndpoint {
    fn supports_multiple_targets(&self) -> bool {
        true
    }

    fn associate<'a>(
        &'a self,
        request: RelayRequest<'a>,
        allow_multi_target: bool,
    ) -> NativeFuture<'a, Result<UdpConnection, UdpDispatchError>> {
        Box::pin(self.open_udp_with_mode(
            request.target,
            allow_multi_target,
            request.deadline,
            request.cancel,
            request.scope,
        ))
    }
}

#[cfg(feature = "transport-hysteria2")]
impl StreamAdapter for crate::hysteria2::Hysteria2OutboundEndpoint {
    fn connect<'a>(
        &'a self,
        request: RelayRequest<'a>,
        facts: Arc<RawSessionFacts>,
    ) -> NativeFuture<'a, Result<RawUploadReady, VlessRawFailure>> {
        Box::pin(async move {
            self.begin_scoped(
                request.target,
                request.deadline,
                request.cancel,
                facts,
                request.scope,
            )
            .await
            .map(RawUploadReady::Hysteria2)
        })
    }

    #[cfg(feature = "udp-relay")]
    fn datagrams(self: Arc<Self>) -> Option<Arc<dyn DatagramAdapter>> {
        Some(self)
    }
}

#[cfg(all(feature = "udp-relay", feature = "transport-hysteria2"))]
impl DatagramAdapter for crate::hysteria2::Hysteria2OutboundEndpoint {
    fn supports_multiple_targets(&self) -> bool {
        true
    }

    fn associate<'a>(
        &'a self,
        request: RelayRequest<'a>,
        _: bool,
    ) -> NativeFuture<'a, Result<UdpConnection, UdpDispatchError>> {
        Box::pin(self.open_udp(
            request.target,
            request.deadline,
            request.cancel,
            request.scope,
        ))
    }
}

#[cfg(feature = "transport-nowhere")]
impl StreamAdapter for weneed_protocols::nowhere::Vector {
    fn connect<'a>(
        &'a self,
        request: RelayRequest<'a>,
        facts: Arc<RawSessionFacts>,
    ) -> NativeFuture<'a, Result<RawUploadReady, VlessRawFailure>> {
        Box::pin(self.connect(
            request.target,
            request.deadline,
            request.cancel,
            facts,
            request.scope,
        ))
    }

    #[cfg(feature = "udp-relay")]
    fn datagrams(self: Arc<Self>) -> Option<Arc<dyn DatagramAdapter>> {
        Some(self)
    }
}

#[cfg(all(feature = "udp-relay", feature = "transport-nowhere"))]
impl DatagramAdapter for weneed_protocols::nowhere::Vector {
    fn supports_multiple_targets(&self) -> bool {
        true
    }

    fn associate<'a>(
        &'a self,
        request: RelayRequest<'a>,
        allow_multi_target: bool,
    ) -> NativeFuture<'a, Result<UdpConnection, UdpDispatchError>> {
        Box::pin(self.associate(
            request.target,
            allow_multi_target,
            request.deadline,
            request.cancel,
            request.scope,
        ))
    }
}

#[cfg(feature = "transport-nowhere")]
impl StreamAdapter for weneed_protocols::nowhere::PortalEgressOutbound {
    fn connect<'a>(
        &'a self,
        request: RelayRequest<'a>,
        facts: Arc<RawSessionFacts>,
    ) -> NativeFuture<'a, Result<RawUploadReady, VlessRawFailure>> {
        Box::pin(self.connect(
            request.target,
            request.deadline,
            request.cancel,
            facts,
            request.scope,
        ))
    }

    #[cfg(feature = "udp-relay")]
    fn datagrams(self: Arc<Self>) -> Option<Arc<dyn DatagramAdapter>> {
        Some(self)
    }
}

#[cfg(all(feature = "udp-relay", feature = "transport-nowhere"))]
impl DatagramAdapter for weneed_protocols::nowhere::PortalEgressOutbound {
    fn supports_multiple_targets(&self) -> bool {
        true
    }

    fn supports_unaddressed_preopen(&self) -> bool {
        true
    }

    fn associate<'a>(
        &'a self,
        request: RelayRequest<'a>,
        allow_multi_target: bool,
    ) -> NativeFuture<'a, Result<UdpConnection, UdpDispatchError>> {
        Box::pin(self.associate(
            request.target,
            allow_multi_target,
            request.deadline,
            request.cancel,
            request.scope,
        ))
    }

    fn open_unaddressed_multi_target<'a>(
        &'a self,
        deadline: std::time::Instant,
        cancel: &'a weneed_reality_server_flight::CancellationToken,
    ) -> Option<
        NativeFuture<
            'a,
            Result<weneed_protocols::udp_hooks::MultiTargetUdpPair, UdpDispatchError>,
        >,
    > {
        Some(Box::pin(self.open_multi_target_pair(deadline, cancel)))
    }
}

impl StreamAdapter for crate::vless_reverse::PortalOutboundEndpoint {
    fn connect<'a>(
        &'a self,
        request: RelayRequest<'a>,
        facts: Arc<RawSessionFacts>,
    ) -> NativeFuture<'a, Result<RawUploadReady, VlessRawFailure>> {
        Box::pin(self.begin_scoped(
            request.target,
            request.deadline,
            request.cancel,
            facts,
            request.source,
            request.local,
        ))
    }

    #[cfg(feature = "udp-relay")]
    fn datagrams(self: Arc<Self>) -> Option<Arc<dyn DatagramAdapter>> {
        Some(self)
    }
}

#[cfg(feature = "udp-relay")]
impl DatagramAdapter for crate::vless_reverse::PortalOutboundEndpoint {
    fn supports_multiple_targets(&self) -> bool {
        false
    }

    fn associate<'a>(
        &'a self,
        request: RelayRequest<'a>,
        _allow_multi_target: bool,
    ) -> NativeFuture<'a, Result<UdpConnection, UdpDispatchError>> {
        Box::pin(self.open_udp(
            request.target,
            request.deadline,
            request.cancel,
            request.source,
            request.local,
        ))
    }
}
