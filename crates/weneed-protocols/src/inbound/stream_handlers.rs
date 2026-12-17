// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Bind a protocol to child streams once per listener, including injected listeners.

use super::PreparedInboundSlot;
#[cfg(any(feature = "transport-mkcp", feature = "transport-quic"))]
use super::transport;
#[cfg(any(feature = "transport-xhttp", feature = "transport-quic"))]
use super::transport::StreamHandler;
#[cfg(any(feature = "transport-mkcp", feature = "transport-quic"))]
use super::transport::{InboundTransport, UdpCarrierListenerContext};
use std::io;
use std::sync::Arc;

impl PreparedInboundSlot {
    #[cfg(any(feature = "transport-xhttp", feature = "transport-quic"))]
    pub(super) fn stream_handler<IO: crate::hooks::BoxedAsyncIo>(
        &self,
    ) -> io::Result<(Arc<dyn StreamHandler<IO>>, &str)> {
        match self {
            Self::Vless(v) => Ok((v.clone(), &v.tag)),
            Self::Vmess(v) => Ok((v.clone(), &v.tag)),
            Self::Trojan(t) => Ok((t.clone(), &t.tag)),
            Self::Shadowsocks(s) => Ok((s.clone(), &s.tag)),
            _ => Err(io::Error::other("expected an inbound stream handler")),
        }
    }

    #[cfg(feature = "transport-mkcp")]
    fn mkcp_application(
        &self,
    ) -> io::Result<(Arc<dyn transport::MkcpHandler>, &super::InboundSecurity)> {
        match self {
            Self::Vless(v) => Ok((v.clone(), &v.security)),
            Self::Vmess(v) => Ok((v.clone(), &v.security)),
            Self::Trojan(t) => Ok((t.clone(), &t.security)),
            Self::Shadowsocks(s) => Ok((s.clone(), &s.security)),
            _ => Err(io::Error::other("expected an mKCP stream handler")),
        }
    }

    /// Binds one UDP socket to the generation's stream protocol before reporting readiness.
    ///
    /// # Errors
    /// Rejects non-UDP transports or a socket or configuration that cannot be prepared.
    #[cfg(any(feature = "transport-mkcp", feature = "transport-quic"))]
    pub fn start_udp_streams(
        &self,
        socket: std::net::UdpSocket,
        context: UdpCarrierListenerContext,
    ) -> io::Result<impl std::future::Future<Output = io::Result<()>> + Send + 'static + use<>>
    {
        let state = match self {
            Self::Vless(v) => Some(Arc::clone(&v.state)),
            _ => None,
        };
        let raw = state.as_ref().map(|v| v.raw.clone());
        let task = match self.transport() {
            #[cfg(feature = "transport-mkcp")]
            Some(InboundTransport::Mkcp(mkcp)) => {
                let (handler, security) = self.mkcp_application()?;
                transport::datagram::start_mkcp(
                    socket,
                    context,
                    mkcp,
                    handler,
                    security.clone(),
                    raw,
                )?
            }
            #[cfg(feature = "transport-quic")]
            Some(InboundTransport::Quic(quic)) => {
                let (handler, _) = self.stream_handler()?;
                transport::datagram::start_quic(socket, context, quic, handler, raw)?
            }
            _ => return Err(io::Error::other("unsupported UDP stream carrier")),
        };
        let lease = state
            .as_ref()
            .map(crate::vless_inbound_transports::VlessInboundState::listener);
        Ok(async move {
            let _lease = lease;
            let outcome = task.await;
            if let Some(state) = state {
                if outcome.result.is_err() {
                    state.raw.accept_failed();
                }
                #[cfg(feature = "transport-quic")]
                if let Some(terminal) = outcome.quic {
                    let mut total = state
                        .quic
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    total.include_pool(terminal);
                }
            }
            outcome.result
        })
    }
}
