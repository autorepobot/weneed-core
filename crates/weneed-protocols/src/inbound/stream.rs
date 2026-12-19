// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::{
    HandshakeDropGuard, InboundServices, InboundStream, PendingStream, PreparedInboundSlot as Slot,
};
#[cfg(feature = "transport-anytls")]
use crate::anytls_inbound::serve_anytls_direct_listener as serve_anytls;
use crate::direct_inbound::serve_direct_tcp_io;
use crate::http_proxy_inbound::InboundClientIo;
#[cfg(feature = "transport-hysteria2")]
use crate::hysteria_realm::serve_hysteria_realm_tcp as serve_realm;
use crate::native_socks_transport::{NativeFrontendReport, NativeFuture};
use crate::shadowsocks_inbound::serve_shadowsocks_direct_listener as serve_shadowsocks;
use crate::socks_async_auth::SocksAsyncAuthHandle;
use crate::socks_raw_async_session::AsyncRawSocksSessionReport as Report;
use crate::trojan_inbound::serve_trojan_direct_listener as serve_trojan;
use crate::vless_inbound_transports::serve_vless_direct_listener as serve_vless;
use crate::vmess_inbound::serve_vmess_direct_listener as serve_vmess;
use crate::{SocksSessionError, TcpDispatchError};
use std::sync::Arc;
use std::time::Instant;
use weneed_config_adapter::InboundHandlerPlan;

enum Entry<'a> {
    Listener(Option<&'a SocksAsyncAuthHandle>),
    Forwarded,
}

impl<'a> InboundStream<'a> {
    /// A physical listener owns socket metadata and may use its own auth executor.
    pub fn serve_listener(
        self,
        inbound: usize,
        services: &'a Arc<InboundServices>,
        auth: Option<&'a SocksAsyncAuthHandle>,
    ) -> NativeFuture<'a, Report> {
        self.start(inbound, services, Entry::Listener(auth))
    }

    pub(crate) fn serve_detour(
        self,
        inbound: usize,
        services: &'a Arc<InboundServices>,
    ) -> NativeFuture<'a, Report> {
        self.start(inbound, services, Entry::Forwarded)
    }

    fn start(
        self,
        inbound: usize,
        services: &'a Arc<InboundServices>,
        entry: Entry<'a>,
    ) -> NativeFuture<'a, Report> {
        let request = PendingStream {
            guard: HandshakeDropGuard::new(self.observer),
            stream: self,
            prefix: Vec::new(),
        };
        Box::pin(route(request, inbound, services, entry))
    }
}

pub(super) fn internal(admitted_at: Instant) -> Report {
    let mut report = Report::new_report();
    report.set_result(Err(
        SocksSessionError::Dispatch(TcpDispatchError::Internal).into()
    ));
    report.finish_session_time(admitted_at.elapsed());
    report
}

async fn route(
    request: PendingStream<'_>,
    index: usize,
    services: &Arc<InboundServices>,
    entry: Entry<'_>,
) -> Report {
    let at = request.stream.admitted_at;
    let Some((handler, slot)) = services.table.target(index) else {
        return internal(at);
    };
    // An SNI handoff never chains to another router. Keep the same physical
    // admission, then apply the selected target's own detour and credentials.
    let (request, index, entry, handler, slot) = if matches!(slot, Slot::SniRouter) {
        let (Entry::Listener(_), Some(plan)) = (entry, handler.sni_router()) else {
            return internal(at);
        };
        let mut report = Report::new_report();
        let Some((target, forwarded)) = Box::pin(crate::sni_router::route(
            request,
            handler.tag(),
            plan,
            services,
            &mut report,
        ))
        .await
        else {
            report.finish_session_time(at.elapsed());
            return report;
        };
        let Some((handler, slot)) = services.table.target(target) else {
            return internal(at);
        };
        (forwarded, target, Entry::Forwarded, handler, slot)
    } else {
        (request, index, entry, handler, slot)
    };
    let detoured;
    let effective = if handler.detour().is_some() {
        detoured = crate::inbound_detour::services_for_inbound_slot(
            services,
            index,
            request.stream.policy,
        );
        &detoured
    } else {
        services
    };
    serve(request, handler, slot, effective, entry).await
}

async fn serve(
    request: PendingStream<'_>,
    handler: &InboundHandlerPlan,
    slot: &Slot,
    services: &Arc<InboundServices>,
    entry: Entry<'_>,
) -> Report {
    let at = request.stream.admitted_at;
    let mut report = Report::new_report();
    // Each protocol owns its handshake. Box just the selected handler so
    // the live session does not reserve space for the largest state machine.
    let result = match slot {
        Slot::Direct(direct) => {
            request.guard.delegate();
            let stream = request.stream;
            let _outer_permit = stream.outer_permit;
            let client = InboundClientIo::from_plain_with_context(
                stream.socket,
                request.prefix,
                stream.endpoint,
            );
            return serve_direct_tcp_io(
                client,
                direct,
                matches!(entry, Entry::Listener(_)),
                services.tcp_dispatcher.as_ref(),
                at,
                stream.policy,
                stream.cancellation,
                stream.observer,
                stream.streams,
            )
            .await;
        }
        Slot::Proxy { protocol, security } => {
            let auth = match entry {
                Entry::Listener(auth) => auth,
                Entry::Forwarded => None,
            };
            return super::proxy::serve(request, handler, services, *protocol, security, auth)
                .await;
        }
        #[cfg(any(
            target_os = "linux",
            target_os = "android",
            target_os = "macos",
            target_os = "freebsd"
        ))]
        Slot::Redirect(target) => {
            return transparent(request, target.as_ref(), services, entry).await;
        }
        #[cfg(any(target_os = "linux", target_os = "android"))]
        Slot::Tproxy(target) => {
            return transparent(request, target.as_ref(), services, entry).await;
        }
        Slot::Vless(target) => Box::pin(serve_vless(request, target, services, &mut report)).await,
        Slot::Vmess(target) => Box::pin(serve_vmess(request, target, services, &mut report)).await,
        Slot::Trojan(target) => {
            Box::pin(serve_trojan(request, target, services, &mut report)).await
        }
        Slot::Shadowsocks(target) => {
            Box::pin(serve_shadowsocks(request, target, services, &mut report)).await
        }
        #[cfg(feature = "transport-anytls")]
        Slot::AnyTls(target) => {
            Box::pin(serve_anytls(request, target, services, &mut report)).await
        }
        #[cfg(feature = "transport-hysteria2")]
        Slot::HysteriaRealm(target) => {
            Box::pin(serve_realm(request, target, services, &mut report)).await
        }
        #[cfg(feature = "transport-nowhere")]
        Slot::Nowhere(portal) => {
            if !matches!(entry, Entry::Listener(_)) {
                return internal(at);
            }
            Box::pin(portal.serve(request, services, &mut report)).await
        }
        #[cfg(feature = "transport-nowhere")]
        Slot::NowhereEgress(_) => return internal(at),
        Slot::VlessReverse | Slot::SniRouter => return internal(at),
        #[cfg(feature = "transport-tuic")]
        Slot::Tuic(_) => return internal(at),
        #[cfg(feature = "transport-hysteria2")]
        Slot::Hysteria2(_) => return internal(at),
    };
    report.set_result(result);
    report.finish_session_time(at.elapsed());
    report
}

#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "freebsd"
))]
async fn transparent(
    request: PendingStream<'_>,
    target: &dyn crate::hooks::TransparentInboundTarget,
    services: &InboundServices,
    entry: Entry<'_>,
) -> Report {
    let stream = request.stream;
    if !matches!(entry, Entry::Listener(_)) || !request.prefix.is_empty() {
        return internal(stream.admitted_at);
    }
    let Ok(socket) = stream.socket.try_into_tcp() else {
        return internal(stream.admitted_at);
    };
    let route = stream.endpoint.route_local();
    let peer = stream
        .endpoint
        .verified_client()
        .unwrap_or(stream.endpoint.socket_local());
    request.guard.delegate();
    target
        .serve_tcp_io(
            socket,
            route,
            peer,
            services.tcp_dispatcher.as_ref(),
            stream.admitted_at,
            stream.policy,
            stream.cancellation,
            stream.observer,
            stream.streams,
        )
        .await
}
