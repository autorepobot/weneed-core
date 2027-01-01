// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::Poll;
use std::time::{Duration, Instant};

use http::header::PROXY_AUTHENTICATE;
use http::{HeaderName, HeaderValue, Method, StatusCode};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use weneed_config_adapter::{ConnectReplyMode, MixedInboundPlan};
use weneed_reality_server_flight::CancellationToken;

use weneed_platform_net::connection_budget::StreamBudget;
use weneed_platform_net::listener_socket::InboundStreamIo;
use crate::native_socks_relay::{
    AsyncPolicyMonitor, HttpSingUotContext, SocksSessionContext, serve_native_socks_io,
};
use crate::native_socks_transport::{
    NativeDispatch, NativeFrontendReport, NativeTcpDispatcher, NativeSocksRead,
    NativeStreamingWrite, NativeUploadReady, StreamEndPolicy,
};
use crate::policy_types::GroupCancellation;
use crate::socks_async_auth::SocksAsyncAuthHandle;
use crate::socks_async_session::{
    AsyncSocksSessionError, AsyncSocksSessionEvent, AsyncSocksSessionObserver,
};
use crate::socks_handshake::{PendingSocksConnect, SocksConnectHost, SocksReplyVersion};
use crate::stats_hooks::stats_user_for_inbound;
use crate::{
    PolicyRejectReason, SocksHandshakeIoError, SocksSessionError, SocksSessionPolicy,
    TcpDispatchError,
};

use super::codec::{
    consume_chunk_trailers_from_socks, expect_crlf_from_socks, is_bodiless_response,
    read_chunk_size_line_from_socks, read_empty_reset_content, read_proxy_request,
    read_upstream_response_head,
    resolve_proxy_target, serialize_client_response_head, serialize_upstream_request_head,
    verify_proxy_basic_auth, write_connect_200, write_http_error_response,
};
use super::tls_accept::{
    HttpView, InboundClientIo, InboundTransport, MAX_REQUEST_BODY_BYTES, PROXY_AUTH_CHALLENGE,
};

struct HttpConnectSniffSource<'a> {
    client: &'a mut InboundClientIo,
    initial_payload: &'a mut Vec<u8>,
    replied: &'a mut bool,
    deadline: Instant,
}

impl crate::native_socks_transport::TcpSniffSource for HttpConnectSniffSource<'_> {
    fn sniff_initial_bytes<'a>(
        &'a mut self,
        dst_port: u16,
        plan: &'a weneed_routing_core::SniffRulePlan,
        capture_http_attrs: bool,
        already_sniffed: bool,
        cancellation: &'a CancellationToken,
    ) -> crate::native_socks_transport::NativeFuture<
        'a,
        Result<Option<weneed_routing_core::SniffResult>, TcpDispatchError>,
    > {
        Box::pin(async move {
            if already_sniffed
                || cancellation.is_cancelled()
                || plan.protocols.is_empty()
                || !plan.protocols.has_any_tcp()
            {
                return Ok(None);
            }
            if !*self.replied {
                if write_connect_200(self.client, cancellation, self.deadline)
                    .await
                    .is_err()
                {
                    return Err(if cancellation.is_cancelled() {
                        TcpDispatchError::Cancelled
                    } else {
                        TcpDispatchError::SessionPreparation {
                            kind: io::ErrorKind::BrokenPipe,
                        }
                    });
                }
                *self.replied = true;
            }
            if !self.initial_payload.is_empty() {
                self.client.prepend_prefix(self.initial_payload);
                self.initial_payload.clear();
            }
            let (bytes, res) = crate::sniffer::sniff_tcp_stream_ref(
                self.client,
                dst_port,
                plan,
                capture_http_attrs,
                already_sniffed,
                cancellation,
            )
            .await;
            self.client.prepend_prefix(&bytes);
            if cancellation.is_cancelled() {
                return Err(TcpDispatchError::Cancelled);
            }
            Ok(res)
        })
    }
}

impl InboundClientIo {
    /// Arms `SO_LINGER(0)` on an underlying plain TCP socket so dropping it triggers an
    /// immediate TCP RST (distinguishing `reject(default)` active reset from `reject(drop)`).
    pub fn reset_tcp_with_linger(&self) {
        if let InboundTransport::Plain(InboundStreamIo::Tcp(tcp)) = &self.transport {
            let _ = socket2::SockRef::from(tcp).set_linger(Some(Duration::ZERO));
        }
    }
}

fn extract_http_request_attrs(
    req: &ParsedProxyRequest,
    path: &str,
    canonical_host: Option<&str>,
) -> weneed_routing_core::HttpRequestAttrs {
    let mut pairs = Vec::with_capacity(req.headers.len() + 3);
    pairs.push((":method".to_owned(), req.method.as_str().to_owned()));
    pairs.push((":path".to_owned(), path.to_owned()));
    let mut saw_host = false;
    for (name, val) in &req.headers {
        let lower = name.as_str();
        if lower.eq_ignore_ascii_case("proxy-authorization") {
            continue;
        }
        if let Ok(text) = val.to_str() {
            if lower.eq_ignore_ascii_case("host") {
                saw_host = true;
            }
            pairs.push((lower.to_ascii_lowercase(), text.to_owned()));
        }
    }
    if !saw_host && let Some(host) = canonical_host {
        pairs.push(("host".to_owned(), host.to_owned()));
    }
    weneed_routing_core::HttpRequestAttrs::from_pairs(pairs)
}

/// First-byte demultiplexer for `protocol: "mixed"` after optional TLS handshake.
#[allow(
    clippy::too_many_arguments,
    reason = "Public mixed inbound entry point forwards full dispatcher, auth, policy, observer, and budget context"
)]
pub async fn serve_mixed_inbound_session<D, O>(
    client: InboundClientIo,
    plan: &MixedInboundPlan,
    dispatcher: &D,
    auth: Option<&SocksAsyncAuthHandle>,
    admitted_at: Instant,
    policy: SocksSessionPolicy,
    cancellation: &CancellationToken,
    observer: &O,
    streams: &StreamBudget,
) -> <D::Session as NativeUploadReady>::Report
where
    D: NativeTcpDispatcher + ?Sized,
    O: AsyncSocksSessionObserver + ?Sized,
{
    serve_mixed_inbound_session_dyn::<D::Session>(
        client,
        plan,
        &dispatcher,
        auth,
        admitted_at,
        policy,
        cancellation,
        observer.as_dyn_observer(),
        streams,
    )
    .await
}

#[allow(
    clippy::too_many_arguments,
    reason = "Internal dynamic-dispatch helper mirrors serve_mixed_inbound_session context"
)]
async fn serve_mixed_inbound_session_dyn<S>(
    mut client: InboundClientIo,
    plan: &MixedInboundPlan,
    dispatcher: &dyn NativeTcpDispatcher<Session = S>,
    auth: Option<&SocksAsyncAuthHandle>,
    admitted_at: Instant,
    policy: SocksSessionPolicy,
    cancellation: &CancellationToken,
    observer: &dyn AsyncSocksSessionObserver,
    streams: &StreamBudget,
) -> S::Report
where
    S: NativeUploadReady,
{
    let inbound_tag = plan.inbound().map(|id| id.tag());
    let hs_timeout = dispatcher
        .inbound_handshake_timeout(inbound_tag)
        .unwrap_or_else(|| policy.handshake().timeout());
    let deadline = admitted_at + hs_timeout;
    let mut first = [0u8; 1];
    let read_res = tokio::select! {
        biased;
        () = cancellation.cancelled() => {
            let mut r = S::Report::new_report();
            r.set_result(Ok(S::Report::cancelled()));
            r.finish_session_time(admitted_at.elapsed());
            return r;
        }
        () = tokio::time::sleep_until(deadline.into()) => {
            let mut r = S::Report::new_report();
            r.set_result(Err(SocksSessionError::Handshake(SocksHandshakeIoError::DeadlineExceeded).into()));
            r.finish_session_time(admitted_at.elapsed());
            return r;
        }
        res = client.read(&mut first) => res,
    };
    match read_res {
        Ok(0) => {
            let mut r = S::Report::new_report();
            r.set_result(Err(
                SocksSessionError::Handshake(SocksHandshakeIoError::UnexpectedEof).into(),
            ));
            r.finish_session_time(admitted_at.elapsed());
            r
        }
        Err(e) => {
            let mut r = S::Report::new_report();
            r.set_result(Err(
                SocksSessionError::Handshake(SocksHandshakeIoError::Read { kind: e.kind() }).into(),
            ));
            r.finish_session_time(admitted_at.elapsed());
            r
        }
        Ok(_) => {
            let b = first[0];
            client.push_prefix_byte(b);
            match b {
                4 | 5 => {
                    Box::pin(serve_native_socks_io(
                        client,
                        dispatcher,
                        SocksSessionContext {
                            plan: plan.socks(),
                            auth,
                            admitted_at,
                            policy,
                            cancellation,
                            observer: observer.as_dyn_observer(),
                            streams,
                        },
                    ))
                    .await
                }
                b'A'..=b'Z' => {
                    Box::pin(serve_http_inbound_io(
                        client,
                        HttpView::Mixed(plan),
                        dispatcher,
                        admitted_at,
                        policy,
                        cancellation,
                        observer,
                        streams,
                    ))
                    .await
                }
                _ => {
                    let mut r = S::Report::new_report();
                    r.set_result(Err(AsyncSocksSessionError::Session(
                        SocksSessionError::Handshake(SocksHandshakeIoError::UnexpectedEof),
                    )));
                    r.finish_session_time(admitted_at.elapsed());
                    r
                }
            }
        }
    }
}

/// Handles one accepted `http` or HTTP-branch `mixed` connection (plaintext or TLS).
#[allow(
    clippy::too_many_arguments,
    reason = "Public HTTP inbound entry point passes dispatcher, policy, cancellation, observer, and budget handles"
)]
pub async fn serve_http_inbound_io<D, O>(
    client: InboundClientIo,
    plan: HttpView<'_>,
    dispatcher: &D,
    admitted_at: Instant,
    policy: SocksSessionPolicy,
    cancellation: &CancellationToken,
    observer: &O,
    streams: &StreamBudget,
) -> <D::Session as NativeUploadReady>::Report
where
    D: NativeTcpDispatcher + ?Sized,
    O: AsyncSocksSessionObserver + ?Sized,
{
    let mut report = <D::Session as NativeUploadReady>::Report::new_report();
    let result = Box::pin(run_http_session::<D::Session>(
        client,
        plan,
        &dispatcher,
        admitted_at,
        policy,
        cancellation,
        observer.as_dyn_observer(),
        streams,
        &mut report,
    ))
    .await;
    report.set_result(result);
    report.finish_session_time(admitted_at.elapsed());
    report
}

pub struct PreparedForwardHttpRequest<'a> {
    pub head_bytes: &'a [u8],
    pub framing: HttpBodyFraming,
    pub host_port_label: &'a str,
    pub is_head: bool,
    pub client_http11: bool,
    pub expect_continue: bool,
}

pub struct HttpExchangeOutcome {
    pub keep_alive: bool,
    pub uplink_bytes: u64,
    pub downlink_bytes: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HttpBodyFraming {
    None,
    ContentLength(u64),
    Chunked,
}

pub(super) struct ParsedProxyRequest {
    pub(super) method: Method,
    pub(super) target: String,
    pub(super) headers: Vec<(HeaderName, HeaderValue)>,
    pub(super) host_header: Option<String>,
    pub(super) connection_tokens: Vec<String>,
    pub(super) proxy_auth_headers: Vec<String>,
    pub(super) framing: HttpBodyFraming,
    pub(super) keep_alive: bool,
    pub(super) is_http11: bool,
}

pub(super) struct ParsedResponseHead {
    pub(super) status: u16,
    pub(super) reason: String,
    pub(super) headers: Vec<(HeaderName, HeaderValue)>,
    pub(super) connection_tokens: Vec<String>,
    pub(super) framing: HttpBodyFraming,
    pub(super) content_length_raw: Option<u64>,
    pub(super) client_close: bool,
}

pub(super) enum HttpTarget {
    Connect {
        host: SocksConnectHost,
        port: u16,
        is_sing_uot: bool,
    },
    Forward {
        host: SocksConnectHost,
        port: u16,
        canonical_host_hdr: String,
        origin_target: String,
    },
    RejectStatus(StatusCode, &'static str),
}

#[allow(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "HTTP proxy session loop handles keep-alive framing, Basic auth, CONNECT/sing-uot, DNS hijack, and forward exchange statefully"
)]
pub(super) async fn run_http_session<S>(
    mut client: InboundClientIo,
    plan: HttpView<'_>,
    dispatcher: &dyn NativeTcpDispatcher<Session = S>,
    admitted_at: Instant,
    policy: SocksSessionPolicy,
    cancellation: &CancellationToken,
    observer: &dyn AsyncSocksSessionObserver,
    streams: &StreamBudget,
    report: &mut S::Report,
) -> Result<<S::Report as NativeFrontendReport>::End, AsyncSocksSessionError>
where
    S: NativeUploadReady,
{
    let inbound_identity = plan.inbound().cloned();
    let inbound_tag = inbound_identity.as_ref().map(|id| id.tag());
    let inbound_protocol = inbound_identity.as_ref().map(|id| id.protocol());
    let verified_client = client.verified_client();
    let peer_ip = client.verified_client_ip();
    let hs_timeout = dispatcher
        .inbound_handshake_timeout(inbound_tag)
        .unwrap_or_else(|| policy.handshake().timeout());
    let est_timeout = policy.establishment_timeout().max(hs_timeout);
    let mut prebuf = client.drain_prefix();
    let mut first_request = true;

    loop {
        if cancellation.is_cancelled() {
            return Ok(S::Report::cancelled());
        }
        let req_timeout = if first_request {
            hs_timeout
        } else {
            Duration::from_secs(60)
        };
        let req = match read_proxy_request(&mut client, &mut prebuf, req_timeout, cancellation).await
        {
            Ok(Some(req)) => req,
            Ok(None) => {
                return Ok(S::Report::completed());
            }
            Err(status) => {
                if first_request {
                    observer.observe(AsyncSocksSessionEvent::HandshakeFinished, Instant::now());
                }
                let _ = write_http_error_response(&mut client, status, &[]).await;
                return Ok(S::Report::blocked());
            }
        };

        let now_ms = dispatcher
            .ntp_clock()
            .map_or_else(weneed_platform_net::ntp_clock::system_now_unix_ms, |c| c.now_unix_ms());
        let skip_auth = plan.skips_auth(peer_ip);
        let auth_required = plan.user_store().auth_required();
        let authed_username: Option<Box<str>> = if !skip_auth && auth_required {
            if let Some(user) = verify_proxy_basic_auth(&req.proxy_auth_headers, plan, now_ms) {
                Some(user.into_boxed_str())
            } else {
                if first_request {
                    observer.observe(AsyncSocksSessionEvent::HandshakeFinished, Instant::now());
                }
                let _ = write_http_error_response(
                    &mut client,
                    StatusCode::PROXY_AUTHENTICATION_REQUIRED,
                    &[(PROXY_AUTHENTICATE.as_str(), PROXY_AUTH_CHALLENGE)],
                )
                .await;
                return Ok(S::Report::blocked());
            }
        } else {
            None
        };

        if first_request {
            observer.observe(AsyncSocksSessionEvent::HandshakeFinished, Instant::now());
            first_request = false;
        }

        let target = resolve_proxy_target(&req, plan.allow_transparent());
        match target {
            HttpTarget::RejectStatus(status, _reason) => {
                let _ = write_http_error_response(&mut client, status, &[]).await;
                return Ok(S::Report::blocked());
            }
            HttpTarget::Connect {
                host,
                port,
                is_sing_uot,
            } => {
                if is_sing_uot && !plan.udp_relay() {
                    let _ = write_http_error_response(&mut client, StatusCode::FORBIDDEN, &[]).await;
                    return Ok(S::Report::blocked());
                }
                let account_ctrl = authed_username
                    .as_deref()
                    .and_then(|u| plan.account_control(u).map(|ctrl| (u, ctrl)));
                let user_policy_name = account_ctrl
                    .as_ref()
                    .and_then(|(_, ctrl)| ctrl.policy.as_deref())
                    .map(ToOwned::to_owned);
                let account_ref = account_ctrl.as_ref().map(|(u, c)| (*u, c));
                let admitted_policy =
                    match dispatcher.admit_socks_policy(inbound_tag, account_ref, peer_ip) {
                        Ok(a) => a,
                        Err(PolicyRejectReason::AccountDisabledOrExpired) => {
                            let _ = write_http_error_response(
                                &mut client,
                                StatusCode::PROXY_AUTHENTICATION_REQUIRED,
                                &[(PROXY_AUTHENTICATE.as_str(), PROXY_AUTH_CHALLENGE)],
                            )
                            .await;
                            return Ok(S::Report::blocked());
                        }
                        Err(_) => {
                            let _ = write_http_error_response(
                                &mut client,
                                StatusCode::TOO_MANY_REQUESTS,
                                &[],
                            )
                            .await;
                            return Ok(S::Report::blocked());
                        }
                    };
                if is_sing_uot {
                    let is_v2 = match &host {
                        SocksConnectHost::Domain(dom) => {
                            crate::socks_handshake::sing_uot_version_for_host_bytes(dom) == Some(2)
                        }
                        SocksConnectHost::Ip(_) => false,
                    };
                    let deadline = Instant::now() + est_timeout;
                    if write_connect_200(&mut client, cancellation, deadline).await.is_err() {
                        return Ok(S::Report::cancelled());
                    }
                    return Box::pin(crate::native_socks_relay::serve_http_sing_uot_io(
                        client,
                        HttpSingUotContext {
                            initial_payload: prebuf,
                            is_v2,
                            nat_plan: plan.udp_nat(),
                            inbound_identity: inbound_identity.clone(),
                            inbound_tag,
                            inbound_protocol,
                            verified_client,
                            authed_username: authed_username.as_deref(),
                            user_policy_name: user_policy_name.as_deref(),
                            admitted_policy,
                            deadline,
                            cancellation,
                            streams,
                        },
                        dispatcher,
                        report,
                    ))
                    .await;
                }
                let mut pending = PendingSocksConnect::for_inbound(
                    host,
                    port,
                    prebuf,
                    inbound_identity.clone(),
                    weneed_routing_core::InboundPrincipal::username(authed_username.clone()),
                )
                .with_endpoint_context(client.endpoint().clone());
                if dispatcher.capture_http_attrs() {
                    pending = pending.with_http_attrs(extract_http_request_attrs(
                        &req,
                        &req.target,
                        None,
                    ));
                }
                if !dispatcher.accepts_target(pending.host()) {
                    let _ = write_http_error_response(&mut client, StatusCode::BAD_GATEWAY, &[]).await;
                    return Ok(S::Report::address_rejected());
                }

                let deadline = Instant::now() + est_timeout;
                let mut replied = false;
                let mut precheck_hijack = None;
                if plan.connect_reply() == ConnectReplyMode::OnRoute {
                    match dispatcher.precheck_static_route(&pending, verified_client, deadline, cancellation).await {
                        Ok(()) => {
                            if write_connect_200(&mut client, cancellation, deadline).await.is_err() {
                                return Ok(S::Report::cancelled());
                            }
                            replied = true;
                        }
                        Err(TcpDispatchError::RouteRejected) => {
                            let _ = write_http_error_response(&mut client, StatusCode::FORBIDDEN, &[])
                                .await;
                            return Ok(S::Report::blocked());
                        }
                        Err(TcpDispatchError::RouteDropped) => {
                            return Ok(S::Report::blocked());
                        }
                        Err(TcpDispatchError::DnsIntercept) => {
                            if let Some(hijack) = dispatcher.dns_hijack() {
                                if write_connect_200(&mut client, cancellation, deadline)
                                    .await
                                    .is_err()
                                {
                                    return Ok(S::Report::cancelled());
                                }
                                replied = true;
                                precheck_hijack = Some(hijack);
                            } else {
                                let _ = write_http_error_response(
                                    &mut client,
                                    StatusCode::BAD_GATEWAY,
                                    &[],
                                )
                                .await;
                                return Ok(S::Report::blocked());
                            }
                        }
                        Err(_) => {
                            let _ = write_http_error_response(
                                &mut client,
                                StatusCode::BAD_GATEWAY,
                                &[],
                            )
                            .await;
                            return Ok(S::Report::blocked());
                        }
                    }
                }

                let mut initial_payload = pending.take_initial_payload();
                if let Some(hijack) = precheck_hijack {
                    let identity = inbound_identity.clone().unwrap_or_else(|| {
                        Arc::new(weneed_routing_core::InboundIdentity::new(
                            inbound_tag.unwrap_or("http"),
                            inbound_protocol.unwrap_or(weneed_routing_core::InboundProtocol::Http),
                        ))
                    });
                    let dns = hijack
                        .for_inbound(identity)
                        .map_err(|_| SocksSessionError::Dispatch(TcpDispatchError::Internal))?;
                    if !initial_payload.is_empty() {
                        client.prepend_prefix(&initial_payload);
                        initial_payload.clear();
                    }
                    let source_rewritten = client.endpoint().is_source_rewritten();
                    return match dns
                        .serve_tcp_with_source_and_rewrite(
                            verified_client,
                            Some(port),
                            &mut client,
                            cancellation,
                            None,
                            source_rewritten,
                        )
                        .await
                    {
                        Ok(()) => Ok(S::Report::completed()),
                        Err(_) if cancellation.is_cancelled() => Ok(S::Report::cancelled()),
                        Err(_) => {
                            Err(SocksSessionError::Dispatch(TcpDispatchError::DnsIntercept).into())
                        }
                    };
                }

                let stream_permit = streams.reserve();
                let outcome = if stream_permit.is_ok() {
                    let mut sniff_source = HttpConnectSniffSource {
                        client: &mut client,
                        initial_payload: &mut initial_payload,
                        replied: &mut replied,
                        deadline,
                    };
                    tokio::select! {
                        biased;
                        () = cancellation.cancelled() => Err(TcpDispatchError::Cancelled),
                        () = tokio::time::sleep_until(deadline.into()) => Err(TcpDispatchError::DeadlineExceeded),
                        res = dispatcher.dispatch_tcp(crate::native_socks_transport::TcpDispatchRequest {
                            pending: &pending,
                            session_id: observer.core_session_id(),
                            deadline,
                            cancel: cancellation,
                            scope: None,
                            source: verified_client,
                            sniff_source: Some(&mut sniff_source),
                            report_route_drop: true,
                        }) => res,
                    }
                } else {
                    Err(TcpDispatchError::LogicalStreamLimit)
                };

                let session = match outcome {
                    Ok(NativeDispatch::UploadReady(session)) => session,
                    Ok(NativeDispatch::Blocked) => {
                        if !replied {
                            let _ =
                                write_http_error_response(&mut client, StatusCode::FORBIDDEN, &[])
                                    .await;
                        }
                        return Ok(S::Report::blocked());
                    }
                    Err(TcpDispatchError::RouteDropped) => {
                        return Ok(S::Report::blocked());
                    }
                    Err(TcpDispatchError::Cancelled) if cancellation.is_cancelled() => {
                        return Ok(S::Report::cancelled());
                    }
                    Err(TcpDispatchError::DnsIntercept) => {
                        let Some(hijack) = dispatcher.dns_hijack() else {
                            if !replied {
                                let _ = write_http_error_response(
                                    &mut client,
                                    StatusCode::BAD_GATEWAY,
                                    &[],
                                )
                                .await;
                            }
                            return Err(
                                SocksSessionError::Dispatch(TcpDispatchError::DnsIntercept).into(),
                            );
                        };
                        if !replied
                            && write_connect_200(&mut client, cancellation, deadline).await.is_err()
                        {
                            return Ok(S::Report::cancelled());
                        }
                        let identity = inbound_identity.clone().unwrap_or_else(|| {
                            Arc::new(weneed_routing_core::InboundIdentity::new(
                                inbound_tag.unwrap_or("http"),
                                inbound_protocol
                                    .unwrap_or(weneed_routing_core::InboundProtocol::Http),
                            ))
                        });
                        let dns = hijack
                            .for_inbound(identity)
                            .map_err(|_| SocksSessionError::Dispatch(TcpDispatchError::Internal))?;
                        if !initial_payload.is_empty() {
                            client.prepend_prefix(&initial_payload);
                            initial_payload.clear();
                        }
                        let source_rewritten = client.endpoint().is_source_rewritten();
                        return match dns
                            .serve_tcp_with_source_and_rewrite(
                                verified_client,
                                Some(port),
                                &mut client,
                                cancellation,
                                None,
                                source_rewritten,
                            )
                            .await
                        {
                            Ok(()) => Ok(S::Report::completed()),
                            Err(_) if cancellation.is_cancelled() => Ok(S::Report::cancelled()),
                            Err(_) => {
                                Err(SocksSessionError::Dispatch(TcpDispatchError::DnsIntercept)
                                    .into())
                            }
                        };
                    }
                    Err(err) => {
                        if !replied {
                            let status = match err {
                                TcpDispatchError::RouteRejected => StatusCode::FORBIDDEN,
                                TcpDispatchError::DeadlineExceeded => StatusCode::GATEWAY_TIMEOUT,
                                _ => StatusCode::BAD_GATEWAY,
                            };
                            let _ = write_http_error_response(&mut client, status, &[]).await;
                        }
                        return Err(SocksSessionError::Dispatch(err).into());
                    }
                };

                let selected_outbound = session.selected_outbound_index();
                if !replied && write_connect_200(&mut client, cancellation, deadline).await.is_err()
                {
                    return Ok(S::Report::cancelled());
                }

                let stream_timeouts = dispatcher
                    .effective_stream_timeouts(
                        inbound_tag,
                        user_policy_name.as_deref(),
                        selected_outbound,
                    )
                    .map(|timeouts| {
                        timeouts.with_live_counters(
                            dispatcher.live_conn_counters(observer.core_session_id()),
                        )
                    });
                let session = session.with_policy_guard(admitted_policy, stream_timeouts);
                let relay_res = Box::pin(session.serve_ready_io(
                    client,
                    initial_payload,
                    SocksReplyVersion::V5,
                    true,
                    deadline,
                    admitted_at,
                    policy.relay_poll_interval(),
                    cancellation,
                    observer,
                    report,
                ))
                .await;
                if let Some(stats) = dispatcher.stats_collector() {
                    let outbound_tag = selected_outbound.and_then(|idx| dispatcher.outbound_tag(idx));
                    let account_id = authed_username
                        .as_deref()
                        .map(|u| stats_user_for_inbound(inbound_protocol, u).account_id());
                    let counters = report.counters_mut();
                    stats.record_bytes(
                        inbound_tag,
                        outbound_tag,
                        account_id.as_deref(),
                        counters.uplink.committed_bytes,
                        counters.downlink.committed_bytes,
                    );
                }
                return relay_res.map_err(Into::into);
            }
            HttpTarget::Forward {
                host,
                port,
                canonical_host_hdr,
                origin_target,
            } => {
                let account_ctrl = authed_username
                    .as_deref()
                    .and_then(|u| plan.account_control(u).map(|ctrl| (u, ctrl)));
                let user_policy_name = account_ctrl
                    .as_ref()
                    .and_then(|(_, ctrl)| ctrl.policy.as_deref())
                    .map(ToOwned::to_owned);
                let account_ref = account_ctrl.as_ref().map(|(u, c)| (*u, c));
                let admitted_policy =
                    match dispatcher.admit_socks_policy(inbound_tag, account_ref, peer_ip) {
                        Ok(a) => a,
                        Err(PolicyRejectReason::AccountDisabledOrExpired) => {
                            let _ = write_http_error_response(
                                &mut client,
                                StatusCode::PROXY_AUTHENTICATION_REQUIRED,
                                &[(PROXY_AUTHENTICATE.as_str(), PROXY_AUTH_CHALLENGE)],
                            )
                            .await;
                            return Ok(S::Report::blocked());
                        }
                        Err(_) => {
                            let _ = write_http_error_response(
                                &mut client,
                                StatusCode::TOO_MANY_REQUESTS,
                                &[],
                            )
                            .await;
                            return Ok(S::Report::blocked());
                        }
                    };
                let mut pending = PendingSocksConnect::for_inbound(
                    host,
                    port,
                    Vec::new(),
                    inbound_identity.clone(),
                    weneed_routing_core::InboundPrincipal::username(authed_username.clone()),
                )
                .with_endpoint_context(client.endpoint().clone());
                if dispatcher.capture_http_attrs() {
                    pending = pending.with_http_attrs(extract_http_request_attrs(
                        &req,
                        &origin_target,
                        Some(&canonical_host_hdr),
                    ));
                }
                if !dispatcher.accepts_target(pending.host()) {
                    let _ = write_http_error_response(&mut client, StatusCode::BAD_GATEWAY, &[]).await;
                    return Ok(S::Report::address_rejected());
                }

                let rebuilt_head =
                    serialize_upstream_request_head(&req, &canonical_host_hdr, &origin_target);
                let deadline = Instant::now() + est_timeout;
                let stream_permit = streams.reserve();
                let outcome = if stream_permit.is_ok() {
                    let mut sniff_source =
                        crate::native_socks_transport::SliceSniffSource(rebuilt_head.as_bytes());
                    tokio::select! {
                        biased;
                        () = cancellation.cancelled() => Err(TcpDispatchError::Cancelled),
                        () = tokio::time::sleep_until(deadline.into()) => Err(TcpDispatchError::DeadlineExceeded),
                        res = dispatcher.dispatch_tcp(crate::native_socks_transport::TcpDispatchRequest {
                            pending: &pending,
                            session_id: observer.core_session_id(),
                            deadline,
                            cancel: cancellation,
                            scope: None,
                            source: verified_client,
                            sniff_source: Some(&mut sniff_source),
                            report_route_drop: true,
                        }) => res,
                    }
                } else {
                    Err(TcpDispatchError::LogicalStreamLimit)
                };
                let session = match outcome {
                    Ok(NativeDispatch::UploadReady(session)) => session,
                    Ok(NativeDispatch::Blocked) => {
                        let _ =
                            write_http_error_response(&mut client, StatusCode::FORBIDDEN, &[]).await;
                        return Ok(S::Report::blocked());
                    }
                    Err(TcpDispatchError::RouteDropped) => {
                        return Ok(S::Report::blocked());
                    }
                    Err(TcpDispatchError::Cancelled) if cancellation.is_cancelled() => {
                        return Ok(S::Report::cancelled());
                    }
                    Err(err) => {
                        let status = match err {
                            TcpDispatchError::RouteRejected => StatusCode::FORBIDDEN,
                            TcpDispatchError::DeadlineExceeded => StatusCode::GATEWAY_TIMEOUT,
                            _ => StatusCode::BAD_GATEWAY,
                        };
                        let _ = write_http_error_response(&mut client, status, &[]).await;
                        return Err(SocksSessionError::Dispatch(err).into());
                    }
                };
                let selected_outbound = session.selected_outbound_index();
                let stream_timeouts = dispatcher
                    .effective_stream_timeouts(
                        inbound_tag,
                        user_policy_name.as_deref(),
                        selected_outbound,
                    )
                    .map(|timeouts| {
                        timeouts.with_live_counters(
                            dispatcher.live_conn_counters(observer.core_session_id()),
                        )
                    });
                let is_head = req.method == Method::HEAD;
                let client_keep_alive = req.keep_alive;
                let prepared = PreparedForwardHttpRequest {
                    head_bytes: rebuilt_head.as_bytes(),
                    framing: req.framing,
                    host_port_label: &canonical_host_hdr,
                    is_head,
                    client_http11: req.is_http11,
                    expect_continue: req.is_http11
                        && req.headers.iter()
                            .filter(|(name, _)| name.as_str() == "expect")
                            .filter_map(|(_, value)| value.to_str().ok())
                            .flat_map(|value| value.split(','))
                            .any(|token| token.trim().eq_ignore_ascii_case("100-continue")),
                };
                if let Ok(outcome) = Box::pin(session.serve_http_exchange(
                    &mut client,
                    &mut prebuf,
                    prepared,
                    client_keep_alive,
                    admitted_policy,
                    stream_timeouts,
                    deadline,
                    cancellation,
                ))
                .await
                {
                    if let Some(stats) = dispatcher.stats_collector() {
                        let outbound_tag =
                            selected_outbound.and_then(|idx| dispatcher.outbound_tag(idx));
                        let account_id = authed_username.as_deref().map(|u| {
                            stats_user_for_inbound(inbound_protocol, u).account_id()
                        });
                        stats.record_bytes(
                            inbound_tag,
                            outbound_tag,
                            account_id.as_deref(),
                            outcome.uplink_bytes,
                            outcome.downlink_bytes,
                        );
                    }
                    if !outcome.keep_alive {
                        let _ = client.shutdown().await;
                        return Ok(S::Report::completed());
                    }
                } else {
                    let _ = client.shutdown().await;
                    return Err(AsyncSocksSessionError::Session(
                        SocksSessionError::RelayAborted,
                    ));
                }
            }
        }
    }
}

enum HttpBodyError {
    Read(io::Error),
    Write(io::Error),
}

impl From<io::Error> for HttpBodyError {
    fn from(error: io::Error) -> Self {
        Self::Read(error)
    }
}

impl HttpBodyError {
    fn peer_stopped(&self) -> bool {
        let Self::Write(error) = self else {
            return false;
        };
        matches!(
            error.kind(),
            io::ErrorKind::BrokenPipe
                | io::ErrorKind::ConnectionReset
                | io::ErrorKind::ConnectionAborted
                | io::ErrorKind::WriteZero
        )
    }
}

impl From<HttpBodyError> for io::Error {
    fn from(error: HttpBodyError) -> Self {
        match error {
            HttpBodyError::Read(error) | HttpBodyError::Write(error) => error,
        }
    }
}

// Applied only to a stopped upload or a fully delivered rejection.
const HTTP_UPLOAD_STOP_GRACE: Duration = Duration::from_secs(5);

struct HttpExchange<'a> {
    req: PreparedForwardHttpRequest<'a>,
    policy: Option<&'a Arc<AsyncPolicyMonitor>>,
    client_keep_alive: bool,
    continued: AtomicBool,
    complete: AtomicBool,
    final_head: CancellationToken,
    rejected: CancellationToken,
}

impl HttpExchange<'_> {
    async fn upload(
        &self,
        client: &mut (impl AsyncRead + Unpin + Send),
        prebuf: &mut Vec<u8>,
        writer: &mut impl NativeStreamingWrite,
        total: &mut u64,
        whole_session: bool,
    ) -> Result<(), HttpBodyError> {
        let mut reader = UploadReader {
            io: client,
            exchange: self,
            awaiting_expect: self.req.expect_continue && prebuf.is_empty(),
        };
        let result = BodyRelay {
            policy: self.policy,
            upload_stop: Some(&self.rejected),
            total,
        }
        .copy(&mut reader, writer, prebuf, self.req.framing, false)
        .await;
        let complete = result.is_ok();
        self.complete.store(complete, Ordering::Relaxed);
        let result = match result {
            Err(HttpBodyError::Read(error))
                if error.kind() == io::ErrorKind::UnexpectedEof && self.final_head.is_cancelled() =>
            {
                Ok(())
            }
            Err(error) if !error.peer_stopped() => return Err(error),
            result => result,
        };
        if !whole_session {
            let _ = until_deadline((!complete).then(stop_deadline), writer.finish_upload()).await;
        }
        result
    }

    async fn response(
        &self,
        reader: &mut impl NativeSocksRead,
        client: &mut (impl AsyncWrite + Unpin + Send),
    ) -> io::Result<(bool, u64)> {
        let mut up_buf = Vec::new();
        let mut total = 0;
        let mut resp = loop {
            let head = read_upstream_response_head(
                reader,
                &mut up_buf,
                self.req.is_head,
                self.client_keep_alive,
                self.policy,
            )
            .await?;
            match head.status {
                200.. => break head,
                100 => self.continued.store(true, Ordering::Relaxed),
                101 => return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "unexpected 101 Switching Protocols on ordinary HTTP proxy",
                )),
                _ => {}
            }
            if self.req.client_http11 {
                total += send_response_head(client, &head).await?;
            }
        };
        self.final_head.cancel();
        let streaming = !self.complete.load(Ordering::Relaxed);
        if streaming && resp.status >= 400 {
            self.rejected.cancel();
        }
        resp.client_close |= streaming;
        if resp.status == 205 && !self.req.is_head {
            resp.framing = match read_empty_reset_content(reader, &mut up_buf, resp.framing).await {
                Ok(()) => HttpBodyFraming::ContentLength(0),
                Err(error) if matches!(error.kind(), io::ErrorKind::InvalidData | io::ErrorKind::UnexpectedEof) => {
                    write_http_error_response(client, StatusCode::BAD_GATEWAY, &[]).await?;
                    return Err(error);
                }
                Err(error) => return Err(error),
            };
        }
        total += send_response_head(client, &resp).await?;

        let close_delimited = resp.client_close
            && !is_bodiless_response(self.req.is_head, resp.status)
            && resp.content_length_raw.is_none();
        BodyRelay {
            policy: self.policy,
            upload_stop: None,
            total: &mut total,
        }
        .copy(
            reader,
            &mut ClientBody(&mut *client, streaming),
            &mut up_buf,
            resp.framing,
            close_delimited,
        )
        .await?;
        client.flush().await?;
        Ok((resp.client_close, total))
    }

    async fn after_upload(
        &self,
        result: Result<(), HttpBodyError>,
        response: impl Future<Output = io::Result<(bool, u64)>> + Send,
    ) -> io::Result<(bool, u64)> {
        let Err(error) = result else { return response.await };
        if !error.peer_stopped() {
            return Err(error.into());
        }
        // A stopped writer may still have a final response to deliver.
        tokio::pin!(response);
        tokio::select! {
            biased;
            result = &mut response => result,
            () = self.final_head.cancelled() => response.await,
            () = tokio::time::sleep(HTTP_UPLOAD_STOP_GRACE) => Err(error.into()),
        }
    }

    async fn drive(
        &self,
        upload: impl Future<Output = Result<(), HttpBodyError>> + Send,
        response: impl Future<Output = io::Result<(bool, u64)>> + Send,
        deadline: &mut Option<tokio::time::Instant>,
    ) -> io::Result<(bool, u64)> {
        if self.complete.load(Ordering::Relaxed) {
            upload.await?;
            return response.await;
        }
        tokio::pin!(upload, response);
        let (outcome, pending_upload) = tokio::select! {
            biased;
            result = &mut response => (result?, true),
            result = &mut upload => (self.after_upload(result, &mut response).await?, false),
        };

        // The same budget covers upload completion and session cleanup, and
        // begins only after the rejection has been delivered in full.
        *deadline = self.rejected.is_cancelled().then(stop_deadline);
        if pending_upload
            && let Some(Err(error)) = until_deadline(*deadline, upload).await
            && !error.peer_stopped()
        {
            return Err(error.into());
        }
        Ok(outcome)
    }
}

async fn send_response_head(client: &mut (impl AsyncWrite + Unpin + Send), head: &ParsedResponseHead) -> io::Result<u64> {
    let wire = serialize_client_response_head(head);
    client.write_all(wire.as_bytes()).await?;
    client.flush().await?;
    Ok(wire.len() as u64)
}

fn stop_deadline() -> tokio::time::Instant {
    tokio::time::Instant::now() + HTTP_UPLOAD_STOP_GRACE
}

// One deadline covers all remaining cleanup after a rejection is delivered.
async fn until_deadline<T>(
    deadline: Option<tokio::time::Instant>,
    work: impl Future<Output = T> + Send,
) -> Option<T> {
    match deadline {
        Some(end) if end <= tokio::time::Instant::now() => None,
        Some(end) => tokio::time::timeout_at(end, work).await.ok(),
        None => Some(work.await),
    }
}

/// Executes one purified HTTP/1.1 request/response exchange on an established outbound stream.
///
/// # Errors
///
/// Returns an error for invalid HTTP framing, failed I/O or cancellation.
#[allow(clippy::too_many_arguments, reason = "HTTP forward exchange inputs")]
pub async fn execute_http_exchange_on_upstream<R, W>(
    client: &mut InboundClientIo,
    client_prebuf: &mut Vec<u8>,
    req: PreparedForwardHttpRequest<'_>,
    client_keep_alive: bool,
    reader: &mut R,
    writer: &mut W,
    policy: Option<&Arc<AsyncPolicyMonitor>>,
    cancellation: &CancellationToken,
    group_cancels: &[GroupCancellation],
) -> io::Result<HttpExchangeOutcome>
where
    R: NativeSocksRead,
    W: NativeStreamingWrite,
{
    let mut deadline = None;
    let work = async {
        write_body(writer, req.head_bytes, |_| {}).await?;
        let mut uplink_bytes = req.head_bytes.len() as u64;
        let whole_session = writer.end_policy() == StreamEndPolicy::WholeSession;
        let complete = matches!(
            req.framing,
            HttpBodyFraming::None | HttpBodyFraming::ContentLength(0)
        );
        let exchange = HttpExchange {
            req,
            policy,
            client_keep_alive,
            continued: AtomicBool::new(false),
            complete: AtomicBool::new(complete),
            final_head: CancellationToken::new(),
            rejected: CancellationToken::new(),
        };
        let (mut rx, mut tx) = tokio::io::split(&mut *client);
        let (client_close, downlink_bytes) = exchange
            .drive(
                exchange.upload(&mut rx, client_prebuf, writer, &mut uplink_bytes, whole_session),
                exchange.response(reader, &mut tx),
                &mut deadline,
            )
            .await?;
        if whole_session {
            let _ = until_deadline(deadline, async { writer.finish_upload().await }).await;
        }
        Ok::<_, io::Error>(HttpExchangeOutcome {
            keep_alive: client_keep_alive
                && !client_close
                && exchange.complete.load(Ordering::Relaxed),
            uplink_bytes,
            downlink_bytes,
        })
    };

    let result = tokio::select! {
        biased;
        () = cancellation.cancelled() => Err(io::Error::from(io::ErrorKind::Interrupted)),
        () = wait_group_cancels(group_cancels) => Err(io::Error::from(io::ErrorKind::ConnectionAborted)),
        () = wait_policy_opt(policy) => Err(io::Error::from(io::ErrorKind::ConnectionAborted)),
        result = work => result,
    };
    if until_deadline(deadline, async { writer.close_session().await }).await.is_none() {
        writer.abort_session();
    }
    result
}

// The client reader alone observes Expect and rejection. In-flight carrier
// writes are never interrupted by this adapter.
struct UploadReader<'a, 'b, R> {
    io: &'a mut R,
    exchange: &'a HttpExchange<'b>,
    awaiting_expect: bool,
}

impl<R: AsyncRead + Unpin + Send> NativeSocksRead for UploadReader<'_, '_, R> {
    async fn read<'a>(&'a mut self, output: &'a mut [u8]) -> io::Result<usize> {
        let exchange = self.exchange;
        let end_expect = async {
            exchange.final_head.cancelled().await;
            if exchange.continued.load(Ordering::Relaxed) {
                std::future::pending::<()>().await;
            }
        };
        let result = tokio::select! {
            biased;
            () = exchange.rejected.cancelled() => Err(io::Error::from(io::ErrorKind::UnexpectedEof)),
            result = self.io.read(output) => result,
            () = end_expect, if self.awaiting_expect => Err(io::Error::from(io::ErrorKind::UnexpectedEof)),
        };
        self.awaiting_expect = false;
        result
    }
}

// Both directions use the same HTTP body framing and accounting loop.
trait HttpBodyWrite: Send {
    fn write_chunk<'a>(&'a mut self, data: &'a [u8]) -> impl Future<Output = io::Result<usize>> + Send + 'a;
}

impl<W: NativeStreamingWrite> HttpBodyWrite for W {
    fn write_chunk<'a>(&'a mut self, data: &'a [u8]) -> impl Future<Output = io::Result<usize>> + Send + 'a {
        self.write(data)
    }
}

struct ClientBody<'a, W>(&'a mut W, bool);

impl<W: AsyncWrite + Unpin + Send> HttpBodyWrite for ClientBody<'_, W> {
    async fn write_chunk<'a>(&'a mut self, data: &'a [u8]) -> io::Result<usize> {
        self.0.write_all(data).await?;
        if self.1 {
            self.0.flush().await?;
        }
        Ok(data.len())
    }
}

async fn write_body(
    writer: &mut impl HttpBodyWrite,
    mut data: &[u8],
    mut account: impl FnMut(usize) + Send,
) -> Result<(), HttpBodyError> {
    while !data.is_empty() {
        let n = writer.write_chunk(data).await.map_err(HttpBodyError::Write)?;
        if n == 0 {
            return Err(HttpBodyError::Write(io::ErrorKind::WriteZero.into()));
        }
        data = data.get(n..).ok_or_else(|| {
            HttpBodyError::Write(io::Error::new(
                io::ErrorKind::InvalidData, "HTTP body write length exceeded slice",
            ))
        })?;
        account(n);
    }
    Ok(())
}

struct BodyRelay<'a> {
    policy: Option<&'a Arc<AsyncPolicyMonitor>>,
    // Present only for the upload direction.
    upload_stop: Option<&'a CancellationToken>,
    total: &'a mut u64,
}

impl BodyRelay<'_> {
    fn check(&self) -> io::Result<()> {
        if self.upload_stop.is_some_and(CancellationToken::is_cancelled) {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        Ok(())
    }

    fn account(&mut self, n: usize) {
        *self.total += n as u64;
        let Some(p) = self.policy else { return };
        p.record_activity();
        if self.upload_stop.is_some() {
            p.add_uplink_bytes(n as u64);
        } else {
            p.add_downlink_bytes(n as u64);
        }
    }

    async fn payload(
        &mut self,
        reader: &mut impl NativeSocksRead,
        writer: &mut impl HttpBodyWrite,
        prebuf: &mut Vec<u8>,
        mut remaining: Option<u64>,
    ) -> Result<(), HttpBodyError> {
        let mut scratch = vec![0; self.policy.map_or(16 * 1024, |p| p.relay_buffer_bytes())];
        while remaining != Some(0) {
            self.check()?;
            let limit = remaining.map_or(usize::MAX, |n| usize::try_from(n).unwrap_or(usize::MAX));
            let buffered = !prebuf.is_empty();
            let storage = if buffered { &mut *prebuf } else { &mut scratch };
            let take = storage.len().min(limit);
            let dst = storage.get_mut(..take).ok_or_else(|| io::Error::from(io::ErrorKind::InvalidData))?;
            let n = if buffered { take } else { reader.read(dst).await? };
            match (n, remaining) {
                (0, None) => break,
                (0, Some(_)) => return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into()),
                _ => {}
            }
            let chunk = dst.get(..n).ok_or_else(|| io::Error::from(io::ErrorKind::InvalidData))?;
            write_body(writer, chunk, |n| self.account(n)).await?;
            if buffered {
                prebuf.drain(..n);
            }
            remaining = remaining.map(|left| left - n as u64);
        }
        Ok(())
    }

    async fn copy(
        &mut self,
        reader: &mut impl NativeSocksRead,
        writer: &mut impl HttpBodyWrite,
        prebuf: &mut Vec<u8>,
        framing: HttpBodyFraming,
        close_delimited: bool,
    ) -> Result<(), HttpBodyError> {
        match framing {
            HttpBodyFraming::None if close_delimited => {
                return self.payload(reader, writer, prebuf, None).await;
            }
            HttpBodyFraming::None => return Ok(()),
            HttpBodyFraming::ContentLength(n) => {
                return self.payload(reader, writer, prebuf, Some(n)).await;
            }
            HttpBodyFraming::Chunked => {}
        }
        loop {
            self.check()?;
            let size = read_chunk_size_line_from_socks(reader, prebuf).await?;
            if self.upload_stop.is_some() && size > MAX_REQUEST_BODY_BYTES {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "chunk too large").into());
            }
            if size == 0 {
                break;
            }
            write_body(writer, format!("{size:x}\r\n").as_bytes(), |_| {}).await?;
            self.payload(reader, writer, prebuf, Some(size)).await?;
            self.check()?;
            expect_crlf_from_socks(reader, prebuf).await?;
            write_body(writer, b"\r\n", |_| {}).await?;
        }
        consume_chunk_trailers_from_socks(reader, prebuf).await?;
        write_body(writer, b"0\r\n\r\n", |_| {}).await
    }
}

pub(super) async fn wait_group_cancels(cancels: &[GroupCancellation]) {
    if cancels.is_empty() {
        std::future::pending::<()>().await;
    } else if let [only] = cancels {
        only.cancelled().await;
    } else {
        let mut futs: Vec<_> = cancels.iter().map(|g| Box::pin(g.cancelled())).collect();
        std::future::poll_fn(|cx| {
            for fut in &mut futs {
                if fut.as_mut().poll(cx).is_ready() {
                    return Poll::Ready(());
                }
            }
            Poll::Pending
        })
        .await;
    }
}

pub(super) async fn wait_policy_opt(policy: Option<&Arc<AsyncPolicyMonitor>>) {
    match policy {
        Some(p) => p.wait_cancelled_or_timed_out().await,
        None => std::future::pending().await,
    }
}

#[cfg(test)]
#[path = "../unit_tests/http_reset_content.rs"]
mod reset_content;

#[cfg(test)]
#[path = "../unit_tests/http_continue.rs"]
mod http_continue;
