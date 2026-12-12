// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Thin runtime bridge connecting `weneed-protocols` hooks to orchestrator services
//! remaining in `weneed-runtime` (`outbound_mux_pool`, `proxy_outbound`,
//! `happy_eyeballs`, `unix_outbound`, `transparent_inbound`, `rule_set_fetcher`).

use std::any::Any;
#[cfg(feature = "experimental-vless-raw-async")]
use std::future::Future;
#[cfg(feature = "experimental-vless-raw-async")]
use std::io;
#[cfg(feature = "experimental-vless-raw-async")]
use std::net::{IpAddr, SocketAddr};
#[cfg(feature = "experimental-vless-raw-async")]
use std::pin::Pin;
#[cfg(feature = "experimental-vless-raw-async")]
use std::sync::Arc;
#[cfg(feature = "experimental-vless-raw-async")]
use std::time::Instant;

use tokio::net::TcpStream;

#[cfg(feature = "experimental-vless-raw-async")]
use weneed_config_adapter::{NativeOutboundMultiplexPlan, VlessUdpEncoding};
#[cfg(feature = "experimental-vless-raw-async")]
use weneed_protocols::hooks::{
    BoxedAsyncIo, BoxedNativeRead, BoxedNativeWrite, DynNativeRead, DynNativeWrite,
    ExternalUploadReady, InboundMuxDispatchContext, OutboundMuxPoolHandle, RuntimeDialHooks,
    RuntimeMuxHooks, XudpMigrationTableHandle, register_runtime_dial_hooks,
    register_runtime_mux_hooks,
};
#[cfg(feature = "experimental-vless-raw-async")]
use weneed_protocols::native_socks_transport::{
    NativeFuture, NativeSocksRead, NativeSocksWrite, NativeStreamingWrite,
};
#[cfg(feature = "experimental-vless-raw-async")]
use weneed_protocols::plain_tcp::map_dispatch_error_to_vless;
#[cfg(feature = "experimental-vless-raw-async")]
use weneed_protocols::socks_raw_async_session::RawUploadReady;
#[cfg(feature = "experimental-vless-raw-async")]
use weneed_protocols::vless_raw_io::VlessRawUploadEnd;
#[cfg(feature = "experimental-vless-raw-async")]
use weneed_protocols::vless_raw_native::RawEndpoint;
#[cfg(feature = "experimental-vless-raw-async")]
use weneed_protocols::vless_raw_state::VlessRawFailure;
#[cfg(feature = "experimental-vless-raw-async")]
use weneed_reality_server_flight::CancellationToken;

#[cfg(feature = "experimental-vless-raw-async")]
use crate::connection_budget::ConnectionPermit;
#[cfg(feature = "experimental-vless-raw-async")]
use crate::outbound_mux_pool::{
    MuxUploadReady, OutboundMuxPool, XudpMigrationTable, serve_inbound_forward_mux_cool_io,
    serve_inbound_sing_mux_io,
};
#[cfg(feature = "experimental-vless-raw-async")]
use crate::proxy_outbound::ProxyUploadReady;
#[cfg(feature = "experimental-vless-raw-async")]
use crate::{PathLease, PlatformNetwork, PlatformNetworkPurpose, ResolverScope};

// =========================================================================
// 1. Runtime-Only kTLS Socket Probe Fallback (`rule_set_fetcher::ConnectedStream`)
// =========================================================================

pub(crate) fn probe_runtime_only_ktls_socket(any: &dyn Any) -> Option<(&TcpStream, bool)> {
    if let Some(connected) = any.downcast_ref::<crate::rule_set_fetcher::ConnectedStream>() {
        return match connected {
            crate::rule_set_fetcher::ConnectedStream::Direct { stream, .. } => {
                Some((stream, false))
            }
            #[cfg(feature = "experimental-vless-raw-async")]
            crate::rule_set_fetcher::ConnectedStream::DetourDuplex { .. } => None,
        };
    }
    None
}

/// Idempotently installs all runtime-side callbacks required by `weneed-protocols` and `weneed-xhttp`.
pub(crate) fn ensure_protocols_runtime_hooks_installed() {
    weneed_protocols::tls_bridge::register_runtime_ktls_probe_fallback(
        probe_runtime_only_ktls_socket,
    );
    weneed_xhttp::hooks::register_runtime_ktls_socket_probe(
        weneed_protocols::tls_bridge::probe_ktls_socket_any,
    );
    #[cfg(feature = "experimental-vless-raw-async")]
    {
        register_runtime_mux_hooks(Arc::new(RuntimeMuxBridge));
        register_runtime_dial_hooks(Arc::new(RuntimeDialBridge));
    }
}

// =========================================================================
// 2. External `RawUploadReady` Adapters (`ProxyUploadReady` & `MuxUploadReady`)
// =========================================================================

#[cfg(feature = "experimental-vless-raw-async")]
struct NativeReadAdapter<R>(R);

#[cfg(feature = "experimental-vless-raw-async")]
impl<R: NativeSocksRead + Send + 'static> DynNativeRead for NativeReadAdapter<R> {
    fn read_boxed<'a>(&'a mut self, output: &'a mut [u8]) -> NativeFuture<'a, io::Result<usize>> {
        Box::pin(self.0.read(output))
    }
}

#[cfg(feature = "experimental-vless-raw-async")]
struct NativeWriteAdapter<W>(W);

#[cfg(feature = "experimental-vless-raw-async")]
impl<W> DynNativeWrite for NativeWriteAdapter<W>
where
    W: NativeSocksWrite + NativeStreamingWrite<EndObservation = VlessRawUploadEnd> + Send + 'static,
{
    fn session_id(&self) -> Option<&str> {
        self.0.session_id()
    }

    fn write_boxed<'a>(&'a mut self, input: &'a [u8]) -> NativeFuture<'a, io::Result<usize>> {
        Box::pin(self.0.write(input))
    }


    fn close_session_boxed(&mut self) -> NativeFuture<'_, io::Result<()>> {
        Box::pin(self.0.close_session())
    }

    fn abort_session(&self) {
        self.0.abort_session();
    }

    fn finish_upload_boxed(&mut self) -> NativeFuture<'_, io::Result<VlessRawUploadEnd>> {
        Box::pin(self.0.finish_upload())
    }
}

#[cfg(feature = "experimental-vless-raw-async")]
impl ExternalUploadReady for ProxyUploadReady {
    fn session_id(&self) -> Option<&str> {
        self.writer.session_id()
    }

    fn network_lease_id(&self) -> Option<u64> {
        Self::network_lease_id(self)
    }

    fn into_split_boxed(self: Box<Self>) -> (BoxedNativeRead, BoxedNativeWrite) {
        let ready = *self;
        (
            BoxedNativeRead(Box::new(NativeReadAdapter(ready.reader))),
            BoxedNativeWrite(Box::new(NativeWriteAdapter(ready.writer))),
        )
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any + Send> {
        self
    }

    fn abort_session(&self) {
        self.writer.abort_session();
    }
}

#[cfg(feature = "experimental-vless-raw-async")]
impl ExternalUploadReady for MuxUploadReady {
    fn session_id(&self) -> Option<&str> {
        self.writer.session_id()
    }

    fn into_split_boxed(self: Box<Self>) -> (BoxedNativeRead, BoxedNativeWrite) {
        let ready = *self;
        (
            BoxedNativeRead(Box::new(NativeReadAdapter(ready.reader))),
            BoxedNativeWrite(Box::new(NativeWriteAdapter(ready.writer))),
        )
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any + Send> {
        self
    }

    fn abort_session(&self) {
        self.writer.abort_session();
    }
}

// =========================================================================
// 3. Outbound & Inbound Multiplexing Bridge
// =========================================================================

#[cfg(feature = "experimental-vless-raw-async")]
impl OutboundMuxPoolHandle for OutboundMuxPool {
    fn only_tcp(&self) -> bool {
        Self::only_tcp(self)
    }

    fn as_any(&self) -> &(dyn Any + Send + Sync) {
        self
    }

    fn as_any_arc(self: Arc<Self>) -> Arc<dyn Any + Send + Sync> {
        self
    }

    fn open_tcp<'a>(
        &'a self,
        target: &'a weneed_routing_core::Destination,
        deadline: Instant,
        cancel: &'a CancellationToken,
        expected_scope: Option<ResolverScope>,
    ) -> NativeFuture<'a, Result<RawUploadReady, VlessRawFailure>> {
        Box::pin(Self::open_tcp(self, target, deadline, cancel, expected_scope))
    }
}

#[cfg(feature = "experimental-vless-raw-async")]
impl XudpMigrationTableHandle for XudpMigrationTable {
    fn as_any(&self) -> &(dyn Any + Send + Sync) {
        self
    }

    fn shutdown_boxed<'a>(&'a self) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>> {
        Box::pin(Self::shutdown(self))
    }
}

#[cfg(feature = "experimental-vless-raw-async")]
pub(crate) fn downcast_mux_pool(pool: Arc<dyn OutboundMuxPoolHandle>) -> Option<Arc<OutboundMuxPool>> {
    Arc::downcast::<OutboundMuxPool>(pool.as_any_arc()).ok()
}

#[cfg(feature = "experimental-vless-raw-async")]
struct RuntimeMuxBridge;

#[cfg(feature = "experimental-vless-raw-async")]
impl RuntimeMuxHooks for RuntimeMuxBridge {
    fn create_outbound_mux_pool(
        &self,
        plan: NativeOutboundMultiplexPlan,
        udp_encoding: Option<VlessUdpEncoding>,
        carrier: RawEndpoint,
    ) -> Arc<dyn OutboundMuxPoolHandle> {
        Arc::new(OutboundMuxPool::new(plan, udp_encoding, carrier))
    }

    fn serve_inbound_sing_mux_io<'a>(
        &'a self,
        io: Box<dyn BoxedAsyncIo>,
        require_padding: bool,
        ctx: InboundMuxDispatchContext,
        cancel: &'a CancellationToken,
    ) -> NativeFuture<'a, Result<(), crate::AsyncSocksSessionError>> {
        Box::pin(serve_inbound_sing_mux_io(io, require_padding, ctx, cancel))
    }

    fn serve_inbound_forward_mux_cool_io<'a>(
        &'a self,
        io: Box<dyn BoxedAsyncIo>,
        ctx: InboundMuxDispatchContext,
        cancel: &'a CancellationToken,
    ) -> NativeFuture<'a, Result<(), crate::AsyncSocksSessionError>> {
        Box::pin(serve_inbound_forward_mux_cool_io(io, ctx, cancel))
    }
}

// =========================================================================
// 4. Happy Eyeballs & Unix Outbound Dial Bridge
// =========================================================================

#[cfg(feature = "experimental-vless-raw-async")]
struct RuntimeDialBridge;

#[cfg(feature = "experimental-vless-raw-async")]
fn build_bridge_attempts(
    platform: &PlatformNetwork,
    candidates: &[(SocketAddr, Option<IpAddr>)],
) -> Result<(Vec<crate::happy_eyeballs::HappyEyeballsAttempt>, bool, usize), VlessRawFailure> {
    let (he_enabled, he_delay_ms, he_interleave, he_max_concurrent) =
        platform.happy_eyeballs_settings();
    let ip_strategy = platform.outbound_dial().and_then(|c| c.ip_strategy);
    let ordered_addrs: Vec<SocketAddr> = if candidates.len() > 1 {
        let raw: Vec<SocketAddr> = candidates.iter().map(|(a, _)| *a).collect();
        crate::happy_eyeballs::order_candidates(&raw, ip_strategy, he_interleave)
    } else {
        candidates.iter().map(|(a, _)| *a).collect()
    };
    let targets: Vec<crate::tcp_dispatcher::DirectSocketTarget> = ordered_addrs
        .into_iter()
        .map(|address| {
            let source = candidates
                .iter()
                .find_map(|(cand_addr, src)| (*cand_addr == address).then_some(*src))
                .flatten();
            crate::tcp_dispatcher::DirectSocketTarget {
                address,
                source,
                verify_connected_peer: false,
            }
        })
        .collect();
    let attempts =
        crate::happy_eyeballs::build_direct_attempts(platform, &targets, None, he_delay_ms)
            .map_err(map_dispatch_error_to_vless)?;
    Ok((attempts, he_enabled, he_max_concurrent))
}

#[cfg(feature = "experimental-vless-raw-async")]
impl RuntimeDialHooks for RuntimeDialBridge {
    fn connect_plain_tcp_happy_eyeballs<'a>(
        &'a self,
        platform: &'a PlatformNetwork,
        purpose: PlatformNetworkPurpose,
        candidates: &'a [(SocketAddr, Option<IpAddr>)],
        limit: Instant,
        scope: Option<ResolverScope>,
        cancel: &'a CancellationToken,
    ) -> NativeFuture<'a, Result<(TcpStream, PathLease, Option<ConnectionPermit>), VlessRawFailure>> {
        Box::pin(async move {
            let (attempts, he_enabled, he_max_concurrent) =
                build_bridge_attempts(platform, candidates)?;
            let win = crate::happy_eyeballs::race_happy_eyeballs(
                attempts,
                &crate::happy_eyeballs::HappyEyeballsRaceOptions {
                    purpose,
                    enabled: he_enabled,
                    max_concurrent_try: he_max_concurrent,
                    deadline: limit,
                    cancel,
                    resolver_scope: scope,
                },
                |_| Ok(()),
            )
            .await
            .map_err(map_dispatch_error_to_vless)?;
            platform.record_network_selection_fallback(win.is_fallback);
            Ok((win.socket, win.lease, win.reservation))
        })
    }

    fn connect_plain_tcp_platform_happy_eyeballs<'a>(
        &'a self,
        platform: &'a PlatformNetwork,
        purpose: PlatformNetworkPurpose,
        candidates: &'a [(SocketAddr, Option<IpAddr>)],
        limit: Instant,
        scope: Option<ResolverScope>,
        cancel: &'a CancellationToken,
        session_cancel: &'a CancellationToken,
        anti_dpi_active: bool,
    ) -> weneed_protocols::hooks::PlatformHappyEyeballsConnectFuture<'a> {
        Box::pin(async move {
            let (attempts, he_enabled, he_max_concurrent) =
                build_bridge_attempts(platform, candidates)?;
            let win = crate::happy_eyeballs::race_happy_eyeballs_platform(
                attempts,
                &crate::happy_eyeballs::HappyEyeballsRaceOptions {
                    purpose,
                    enabled: he_enabled,
                    max_concurrent_try: he_max_concurrent,
                    deadline: limit,
                    cancel,
                    resolver_scope: scope,
                },
                Some(session_cancel),
                anti_dpi_active,
                |_| Ok(()),
            )
            .await
            .map_err(map_dispatch_error_to_vless)?;
            platform.record_network_selection_fallback(win.is_fallback);
            Ok((win.socket, win.lease, win.reservation))
        })
    }

    #[cfg(unix)]
    fn connect_outbound_unix_stream<'a>(
        &'a self,
        platform: &'a PlatformNetwork,
        path: &'a str,
        buffers: crate::unix_outbound::UnixDialBuffers,
        deadline: Instant,
        cancel: &'a CancellationToken,
        expected_scope: Option<ResolverScope>,
    ) -> NativeFuture<'a, Result<(tokio::net::UnixStream, PathLease), VlessRawFailure>> {
        Box::pin(crate::unix_outbound::connect_outbound_unix_stream(
            platform,
            path,
            buffers,
            deadline,
            cancel,
            expected_scope,
        ))
    }
}

// TransparentInboundTarget impls now live alongside PreparedRedirectInbound and
// PreparedTproxyInbound in `weneed-tun-platform::transparent_inbound`.

#[cfg(all(test, feature = "experimental-vless-raw-async"))]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
    use std::time::{Duration, Instant};

    use weneed_protocols::hooks::RuntimeDialHooks as _;
    use weneed_reality_server_flight::CancellationToken;

    use super::RuntimeDialBridge;
    use crate::{NetworkAuthority, NetworkPath, NetworkSourceSnapshot, PathId, PlatformNetwork, PlatformNetworkPurpose};

    #[tokio::test]
    async fn runtime_dial_bridge_prefilters_ipv6_on_ipv4_only_default_path() {
        let live = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let live_addr = live.local_addr().unwrap();
        let accept_task = tokio::spawn(async move { live.accept().await.unwrap() });

        let authority = NetworkAuthority::from_snapshot(NetworkSourceSnapshot {
            source_epoch: 1,
            accepted_sequence: 1,
            default_ipv4: Some(PathId(1)),
            paths: vec![NetworkPath::new(
                PathId(1),
                Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            )],
            resolver_view: 0,
        })
        .unwrap();
        let dial_cfg = crate::platform_network::OutboundDialConfig {
            happy_eyeballs: Some((true, 5_000, 1, 2)),
            ..crate::platform_network::OutboundDialConfig::default()
        };
        let platform = PlatformNetwork::default()
            .with_network_authority(authority)
            .with_outbound_dial(dial_cfg);

        let v6_addr = SocketAddr::new(
            IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
            443,
        );
        let candidates = [(v6_addr, None), (live_addr, None)];
        let cancel = CancellationToken::new();
        let started = Instant::now();
        let (stream, _lease, _permit) = RuntimeDialBridge
            .connect_plain_tcp_happy_eyeballs(
                &platform,
                PlatformNetworkPurpose::VlessRawTcp,
                &candidates,
                Instant::now() + Duration::from_secs(2),
                None,
                &cancel,
            )
            .await
            .expect("bridge dial must prefilter v6 and connect to live v4");

        assert_eq!(stream.peer_addr().unwrap(), live_addr);
        assert!(started.elapsed() < Duration::from_secs(2));
        assert_eq!(platform.report().failures(), 0);
        let _ = accept_task.await.unwrap();
    }
}
