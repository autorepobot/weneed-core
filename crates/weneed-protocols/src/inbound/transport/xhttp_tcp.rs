// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Select an HTTP version once per XHTTP connection and keep the verified endpoint.

use super::xhttp::{XhttpInbound, XhttpLive, XhttpTcpMode};
use crate::TcpDispatchError;
use crate::raw_server_async_session::select_establishment;
use crate::socks_async_session::AsyncSocksSessionError;
use crate::socks_handshake::SocksHandshakeIoError;
use crate::socks_raw_async_session::AsyncRawSocksSessionTermination;
use crate::socks_session::SocksSessionError;
use crate::xhttp_h1_close::{PEER_GRACE, Shutdown};
use std::io;
use std::sync::Arc;
use std::time::Instant;
use weneed_platform_net::prefixed_io::PrefixedIo;
use weneed_reality_server_flight::CancellationToken;
use weneed_tls_certs::tls_client_auth::ClientCertificateAdmission;
use weneed_xhttp::xhttp_h1_server::H1ServerConnectionEnd;

impl super::InboundTransport {
    // Every HTTP/1 response unit is explicitly flushed. The last unit
    // of a dedicated GET can therefore be submitted with close_notify.
    pub(crate) fn prepare_server_writes<IO: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
        &self,
        mut stream: weneed_stream_transport::reality_async::RustlsAsyncStream<rustls::ServerConnection, IO>,
    ) -> weneed_stream_transport::reality_async::RustlsAsyncStream<rustls::ServerConnection, IO> {
        if let Self::Xhttp(config) = self
            && config.tcp_mode == XhttpTcpMode::Tls
            && config.options.has_h1
            && matches!(stream.negotiated_server_alpn(), Some(b"http/1.1") | None)
        {
            stream.enable_explicit_flush();
        }
        stream
    }
}

// A finite request that selected Connection: close still has a completed
// response. Keep the read half only for the existing bounded TLS grace.
fn observe_final_h1_response(mode: XhttpTcpMode, end: H1ServerConnectionEnd) -> bool {
    mode == XhttpTcpMode::Tls
        && matches!(
            end,
            H1ServerConnectionEnd::RequestClose | H1ServerConnectionEnd::ResponseClose
        )
}

fn handshake_read_err(kind: io::ErrorKind) -> AsyncSocksSessionError {
    SocksSessionError::Handshake(SocksHandshakeIoError::Read { kind }).into()
}

async fn serve_h1(
    mut io: Box<dyn crate::hooks::BoxedAsyncIo>,
    router: Arc<crate::XhttpH1PacketApplicationRouter>,
    live: &XhttpLive,
    endpoint: weneed_stream_transport::proxy_protocol::InboundEndpointContext,
    cancellation: &CancellationToken,
    mode: XhttpTcpMode,
    mtls_admission: Option<ClientCertificateAdmission>,
) -> Result<AsyncRawSocksSessionTermination, AsyncSocksSessionError> {
    let verified_peer = endpoint.verified_client();
    let effective_max_plaintext =
        weneed_platform_net::RecordPlaintextBudget::effective_max_plaintext(&io);
    let budget = live.drain.min(PEER_GRACE);
    let mut streaming = weneed_xhttp::xhttp_h1_server::H1StreamShutdown::new(budget);
    let report = Box::pin(
        weneed_xhttp::xhttp_h1_server::serve_h1_connection_with_stream_shutdown(
            &mut io,
            router,
            cancellation.clone(),
            cancellation.clone(),
            live.h1_policy.with_tls_datagram_end(mode == XhttpTcpMode::Tls),
            weneed_xhttp::xhttp_h1_server::H1EndpointPeerContext {
                peer: verified_peer,
                endpoint: Some(endpoint),
                mtls_admission,
                effective_max_plaintext,
            },
            (mode == XhttpTcpMode::Tls).then_some(&mut streaming),
        ),
    )
    .await;
    let failed = |kind| {
        SocksSessionError::RelayIo {
            direction: crate::SocksRelayDirection::Downlink,
            operation: crate::SocksRelayOperation::HalfClose,
            kind,
        }
        .into()
    };
    let observe = observe_final_h1_response(mode, report.end());
    let mut close = Shutdown::new(budget, observe);
    let closed = close.finish_server(io.as_mut(), streaming, cancellation).await;
    if cancellation.is_cancelled() {
        Ok(AsyncRawSocksSessionTermination::Cancelled)
    } else if let H1ServerConnectionEnd::IncompleteUpload(kind) = report.end() {
        weneed_transport_core::diag_observe::note_lifecycle_event("h1:incomplete_upload", || {
            format!("server kind={kind:?}")
        });
        Err(SocksSessionError::RelayIo {
            direction: crate::SocksRelayDirection::Uplink,
            operation: crate::SocksRelayOperation::Read,
            kind,
        }
        .into())
    } else {
        let aborted = report.end() == H1ServerConnectionEnd::StreamingAborted;
        if aborted {
            weneed_transport_core::diag_observe::note_lifecycle_event("h1:streaming_aborted", || {
                "server response not completed".to_owned()
            });
        }
        match closed {
            Ok(peer) => {
                peer.observe("server");
                if aborted {
                    Err(failed(io::ErrorKind::ConnectionAborted))
                } else {
                    Ok(AsyncRawSocksSessionTermination::DirectionsClosed)
                }
            }
            Err(error) => {
                let phase = if close.sending() {
                    "h1:local_shutdown_failure"
                } else {
                    "h1:peer_observation_failure"
                };
                weneed_transport_core::diag_observe::note_lifecycle_event(phase, || {
                    format!(
                        "server response_close={observe} kind={:?} os={:?}",
                        error.kind(),
                        error.raw_os_error()
                    )
                });
                Err(failed(error.kind()))
            }
        }
    }
}

async fn serve_h2(
    io: Box<dyn crate::hooks::BoxedAsyncIo>,
    live: &XhttpLive,
    endpoint: weneed_stream_transport::proxy_protocol::InboundEndpointContext,
    cancellation: &CancellationToken,
    mtls_admission: Option<ClientCertificateAdmission>,
) -> Result<AsyncRawSocksSessionTermination, AsyncSocksSessionError> {
    let effective_max_plaintext =
        weneed_platform_net::RecordPlaintextBudget::effective_max_plaintext(&io);
    let legacy = live.legacy.clone();
    let res = live
        .h2
        .serve_with_connection_cancellation_endpoint_mtls_and_budget(
            io,
            move |request| {
                let legacy = legacy.clone();
                async move { legacy.handle(request).await }
            },
            (
                cancellation.clone(),
                live.h2.policy().cancellation_poll_interval(),
            ),
            Some(endpoint),
            mtls_admission,
            effective_max_plaintext,
        )
        .await;
    if cancellation.is_cancelled() {
        Ok(AsyncRawSocksSessionTermination::Cancelled)
    } else if res.is_ok() {
        Ok(AsyncRawSocksSessionTermination::DirectionsClosed)
    } else {
        Err(handshake_read_err(io::ErrorKind::ConnectionAborted))
    }
}

pub(crate) async fn serve_xhttp_tcp(
    mut carrier: Box<dyn crate::hooks::BoxedAsyncIo>,
    xhttp: &XhttpInbound,
    negotiated_alpn: Option<&[u8]>,
    endpoint: weneed_stream_transport::proxy_protocol::InboundEndpointContext,
    deadline: Instant,
    cancellation: &CancellationToken,
) -> Result<AsyncRawSocksSessionTermination, AsyncSocksSessionError> {
    let live = xhttp
        .live
        .get()
        .ok_or(SocksSessionError::Dispatch(TcpDispatchError::Internal))?;

    match xhttp.tcp_mode {
        XhttpTcpMode::PlainH1 => {
            let Some(router) = live.h1.as_ref() else {
                return Err(SocksSessionError::Dispatch(TcpDispatchError::Internal).into());
            };
            Box::pin(serve_h1(
                carrier,
                Arc::clone(router),
                live,
                endpoint,
                cancellation,
                xhttp.tcp_mode,
                None,
            ))
            .await
        }
        XhttpTcpMode::PlainH2 => serve_h2(carrier, live, endpoint, cancellation, None).await,
        XhttpTcpMode::PlainBoth | XhttpTcpMode::Reality => {
            let preface = async {
                if xhttp.tcp_mode == XhttpTcpMode::Reality {
                    crate::xhttp_server::read_reality_preface(
                        &mut carrier,
                        negotiated_alpn,
                        xhttp.options.has_h1,
                        xhttp.options.allows_h2,
                    )
                    .await
                } else {
                    crate::xhttp_server::read_http_preface(&mut carrier).await
                }
            };
            let (is_h2, prefix) =
                match select_establishment(preface, Some(deadline), cancellation).await {
                    Ok(preface) => preface,
                    Err(err) => {
                        if cancellation.is_cancelled() {
                            return Ok(AsyncRawSocksSessionTermination::Cancelled);
                        }
                        return Err(handshake_read_err(err.kind()));
                    }
                };
            let io: Box<dyn crate::hooks::BoxedAsyncIo> = Box::new(PrefixedIo {
                io: carrier,
                prefix,
            });
            if is_h2 {
                serve_h2(io, live, endpoint, cancellation, None).await
            } else if let Some(router) = live.h1.as_ref() {
                Box::pin(serve_h1(
                    io,
                    Arc::clone(router),
                    live,
                    endpoint,
                    cancellation,
                    xhttp.tcp_mode,
                    None,
                ))
                .await
            } else {
                Err(handshake_read_err(io::ErrorKind::InvalidData))
            }
        }
        // TLS must enter through serve_tls with its handshake admission.
        XhttpTcpMode::Tls | XhttpTcpMode::H3Only => {
            Err(SocksSessionError::Dispatch(TcpDispatchError::Internal).into())
        }
    }
}

impl XhttpInbound {
    // Admission is mandatory even for server-only TLS. Only configured
    // client policies need per-request monitoring and session ownership.
    pub(crate) async fn serve_tls(
        &self,
        carrier: Box<dyn crate::hooks::BoxedAsyncIo>,
        negotiated_alpn: Option<&[u8]>,
        endpoint: weneed_stream_transport::proxy_protocol::InboundEndpointContext,
        cancellation: &CancellationToken,
        admission: ClientCertificateAdmission,
    ) -> Result<AsyncRawSocksSessionTermination, AsyncSocksSessionError> {
        let mtls_admission = admission.has_client_auth_policy().then_some(admission);
        let live = self
            .live
            .get()
            .filter(|_| self.tcp_mode == XhttpTcpMode::Tls)
            .ok_or(SocksSessionError::Dispatch(TcpDispatchError::Internal))?;
        match (negotiated_alpn, live.h1.as_ref()) {
            (Some(b"h2"), _) if self.options.allows_h2 => {
                serve_h2(carrier, live, endpoint, cancellation, mtls_admission).await
            }
            (Some(b"http/1.1") | None, Some(router)) => {
                Box::pin(serve_h1(
                    carrier,
                    Arc::clone(router),
                    live,
                    endpoint,
                    cancellation,
                    self.tcp_mode,
                    mtls_admission,
                ))
                .await
            }
            _ => Err(handshake_read_err(io::ErrorKind::InvalidData)),
        }
    }
}

#[cfg(test)]
mod response_tests {
    use super::{H1ServerConnectionEnd as End, XhttpTcpMode as Mode, observe_final_h1_response};

    #[test]
    fn request_and_response_close_share_only_the_completed_tls_grace() {
        for end in [End::RequestClose, End::ResponseClose] {
            assert!(observe_final_h1_response(Mode::Tls, end));
            assert!(!observe_final_h1_response(Mode::PlainH1, end));
            assert!(!observe_final_h1_response(Mode::Reality, end));
        }
        for end in [
            End::PeerClosed,
            End::RequestLimit,
            End::IdleTimeout,
            End::MaxLifetime,
            End::StreamingAborted,
            End::Draining,
            End::Cancelled,
        ] {
            assert!(!observe_final_h1_response(Mode::Tls, end));
        }
    }
}
