// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Only a resident generation registers client pools. Prepared endpoint
//! handles can be cloned by routing and probes without cloning teardown rights.

#[derive(Default)]
pub(crate) struct RelayOwners {
    #[cfg(feature = "transport-anytls")]
    pub(super) anytls: crate::anytls_native::AnyTlsRegistry,
    #[cfg(feature = "quic")]
    pub(super) quic: weneed_quic_transport::runtime::SessionOwners,
    #[cfg(feature = "transport-hysteria2")]
    pub(super) pending_dispatchers: Vec<crate::hysteria2::Hysteria2OutboundEndpoint>,
    #[cfg(feature = "transport-nowhere")]
    pub(crate) nowhere_egress: Vec<weneed_protocols::nowhere::PortalEgressOutbound>,
    pub(crate) vless_reverse: Vec<crate::vless_reverse::PortalOutboundEndpoint>,
    pub(super) http: Vec<crate::proxy_outbound::HttpOutboundEndpoint>,
}

impl RelayOwners {
    #[cfg(all(feature = "quic", feature = "tun-tcp"))]
    pub(crate) fn quic_idle_sweep(&self) -> weneed_quic_transport::runtime::IdleSweep {
        self.quic.idle_sweep()
    }

    #[cfg(feature = "transport-anytls")]
    pub(crate) fn idle_pools(&self) -> crate::anytls_client::IdleDrain {
        self.anytls.idle_drain()
    }

    #[cfg(feature = "transport-hysteria2")]
    pub(crate) fn attach_dispatcher(
        &mut self,
        dispatcher: &std::sync::Arc<
            dyn crate::native_socks_transport::NativeTcpDispatcher<
                    Session = crate::socks_raw_async_session::RawUploadReady,
                >,
        >,
    ) {
        let weak = std::sync::Arc::downgrade(dispatcher);
        for endpoint in self.pending_dispatchers.drain(..) {
            endpoint.install_dispatcher(&weak);
        }
    }

    #[cfg(feature = "quic")]
    pub(crate) fn bind_owner(
        &self,
        ready: &tokio::sync::watch::Receiver<Option<tokio::runtime::Handle>>,
    ) {
        self.quic.bind_owner(ready);
    }

    #[cfg(feature = "quic")]
    pub(crate) fn quic_monitor(&self) -> weneed_quic_transport::runtime::Monitor {
        self.quic.monitor()
    }

    #[cfg(all(feature = "tun-tcp", feature = "transport-anytls"))]
    pub(crate) fn anytls_observers(
        &self,
    ) -> Vec<(usize, crate::anytls_client::AnyTlsPoolObserver)> {
        self.anytls.observers()
    }

    #[cfg(feature = "transport-anytls")]
    pub(crate) fn anytls_snapshot(&self) -> Vec<crate::anytls_client::AnyTlsPoolSnapshot> {
        self.anytls.snapshot()
    }

    #[cfg(feature = "quic")]
    pub(crate) fn include_quic_stats(&self, snapshot: &mut Option<crate::QuicTransportSnapshot>) {
        self.quic.include_snapshot(snapshot);
    }

    pub(crate) async fn shutdown(
        &self,
        #[cfg(feature = "quic")] remaining: impl Fn() -> std::time::Duration,
    ) {
        #[cfg(feature = "transport-anytls")]
        self.anytls.shutdown().await;
        #[cfg(feature = "quic")]
        self.quic.shutdown(remaining()).await;
        for endpoint in &self.http {
            endpoint.shutdown_pool().await;
        }
    }
}
