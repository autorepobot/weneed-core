// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::stream::internal;
use super::{InboundSecurity, InboundServices, InboundStream, PendingStream, observe_cancellation};
use crate::http_proxy_inbound::{
    HttpView, InboundClientIo, accept_proxy_reality_with_nodelay,
    accept_proxy_tls_with_context, serve_http_inbound_io, serve_mixed_inbound_session,
};
use crate::native_socks_relay::{SocksSessionContext, serve_native_socks_io};
use crate::native_socks_transport::NativeFrontendReport;
use crate::socks_async_auth::SocksAsyncAuthHandle;
use crate::socks_raw_async_session::{
    AsyncRawSocksSessionReport as Report, AsyncRawSocksSessionTermination as End,
};
use crate::{SocksHandshakeIoError, SocksSessionError};
use std::io;
use weneed_config_adapter::{InboundHandlerPlan, ProxyProtocolKind};

pub(super) async fn serve(
    request: PendingStream<'_>,
    handler: &InboundHandlerPlan,
    services: &InboundServices,
    protocol: ProxyProtocolKind,
    security: &InboundSecurity,
    auth: Option<&SocksAsyncAuthHandle>,
) -> Report {
    let InboundStream {
        socket,
        endpoint,
        admitted_at,
        policy,
        cancellation,
        observer,
        streams,
        outer_permit: _outer_permit,
    } = request.stream;
    let dispatcher = services.tcp_dispatcher.as_ref();
    let prefix = request.prefix;
    let accepted = match security {
        InboundSecurity::Tls {
            tls,
            reject_unknown_sni,
        } => {
            let timeout = dispatcher
                .inbound_handshake_timeout(Some(handler.tag()))
                .unwrap_or_else(|| policy.handshake().timeout());
            Box::pin(accept_proxy_tls_with_context(
                socket,
                prefix,
                endpoint,
                tls,
                *reject_unknown_sni,
                protocol,
                timeout,
                cancellation,
            ))
            .await
            .map(Some)
        }
        InboundSecurity::None => Ok(Some(InboundClientIo::from_plain_with_context(
            socket, prefix, endpoint,
        ))),
        InboundSecurity::Reality(slot) => {
            Box::pin(accept_proxy_reality_with_nodelay(
                socket,
                prefix,
                endpoint,
                slot,
                admitted_at,
                cancellation,
                true,
            ))
            .await
        }
    };
    let client = match accepted {
        Ok(Some(client)) => client,
        outcome => {
            let mut report = Report::new_report();
            let result = match outcome {
                Ok(_) => Ok(End::DirectionsClosed),
                Err(err)
                    if err.kind() == io::ErrorKind::Interrupted && cancellation.is_cancelled() =>
                {
                    observe_cancellation(&mut report, observer, admitted_at);
                    Ok(End::Cancelled)
                }
                Err(err) => Err(SocksSessionError::Handshake(SocksHandshakeIoError::Read {
                    kind: err.kind(),
                })
                .into()),
            };
            report.set_result(result);
            report.finish_session_time(admitted_at.elapsed());
            return report;
        }
    };

    // Transport security alone does not complete HTTP or SOCKS admission.
    request.guard.delegate();
    match protocol {
        ProxyProtocolKind::Http => {
            let Some(plan) = handler.http() else {
                return internal(admitted_at);
            };
            serve_http_inbound_io(
                client,
                HttpView::Http(plan),
                dispatcher,
                admitted_at,
                policy,
                cancellation,
                observer,
                streams,
            )
            .await
        }
        ProxyProtocolKind::Socks => {
            let Some(plan) = handler.socks() else {
                return internal(admitted_at);
            };
            Box::pin(serve_native_socks_io(
                client,
                dispatcher,
                SocksSessionContext {
                    plan,
                    auth,
                    admitted_at,
                    policy,
                    cancellation,
                    observer,
                    streams,
                },
            ))
            .await
        }
        ProxyProtocolKind::Mixed => {
            let Some(plan) = handler.mixed() else {
                return internal(admitted_at);
            };
            serve_mixed_inbound_session(
                client,
                plan,
                dispatcher,
                auth,
                admitted_at,
                policy,
                cancellation,
                observer,
                streams,
            )
            .await
        }
    }
}
