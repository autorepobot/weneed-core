// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::io;
use std::sync::Arc;
use std::task::Poll;
use std::time::{Duration, Instant};

use http::header::PROXY_AUTHENTICATE;
use http::{HeaderName, HeaderValue, Method, StatusCode};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use weneed_config_adapter::{ConnectReplyMode, MixedInboundPlan};
use weneed_reality_server_flight::CancellationToken;

use weneed_platform_net::connection_budget::StreamBudget;
use weneed_platform_net::listener_socket::InboundStreamIo;
use crate::native_socks_relay::{
    AsyncPolicyMonitor, HttpSingUotContext, SocksSessionContext, serve_native_socks_io,
};
use crate::native_socks_transport::{
    NativeDispatch, NativeFrontendReport, NativeTcpDispatcher, NativeSocksRead,
    NativeStreamingWrite, NativeUploadReady,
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
    consume_chunk_trailers, consume_chunk_trailers_from_socks, expect_crlf_from_reader,
    expect_crlf_from_socks, is_bodiless_response, read_chunk_size_line,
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
                    match dispatcher.precheck_static_route(&pending, verified_client, cancellation) {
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

/// Executes one purified HTTP/1.1 request/response exchange on an established outbound stream.
///
/// # Errors
///
/// Returns [`io::Error`] if writing the request, reading/parsing the upstream response,
/// streaming the body, or cancellation/policy enforcement fails.
#[allow(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "Public HTTP forward-exchange driver coordinates request framing, 1xx skipping, response body streaming, and cancellation racing"
)]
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
    let work = async {
        let mut uplink_bytes = 0u64;
        let mut downlink_bytes = 0u64;
        let _ = req.host_port_label;

        write_all_upstream(writer, req.head_bytes).await?;
        uplink_bytes += req.head_bytes.len() as u64;

        match req.framing {
            HttpBodyFraming::None => {}
            HttpBodyFraming::ContentLength(len) => {
                uplink_bytes += forward_exact_to_upstream(
                    client,
                    client_prebuf,
                    writer,
                    len,
                    policy,
                )
                .await?;
            }
            HttpBodyFraming::Chunked => {
                uplink_bytes +=
                    forward_chunked_to_upstream(client, client_prebuf, writer, policy).await?;
            }
        }
        let _ = writer.finish_upload().await;

        let mut up_buf = Vec::new();
        let mut resp = loop {
            let head = read_upstream_response_head(
                reader,
                &mut up_buf,
                req.is_head,
                client_keep_alive,
                policy,
            )
            .await?;
            if (100..200).contains(&head.status) {
                if head.status == 101 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "unexpected 101 Switching Protocols on ordinary HTTP proxy",
                    ));
                }
                continue;
            }
            break head;
        };

        if resp.status == 205 && !req.is_head {
            if let Err(error) = read_empty_reset_content(reader, &mut up_buf, resp.framing).await {
                if matches!(
                    error.kind(),
                    io::ErrorKind::InvalidData | io::ErrorKind::UnexpectedEof
                ) {
                    write_http_error_response(client, StatusCode::BAD_GATEWAY, &[]).await?;
                }
                return Err(error);
            }
            resp.framing = HttpBodyFraming::ContentLength(0);
        }
        let out_head = serialize_client_response_head(&resp);
        client.write_all(out_head.as_bytes()).await?;
        downlink_bytes += out_head.len() as u64;

        match resp.framing {
            HttpBodyFraming::None => {}
            HttpBodyFraming::ContentLength(len) => {
                downlink_bytes +=
                    forward_exact_to_client(reader, &mut up_buf, client, len, policy).await?;
            }
            HttpBodyFraming::Chunked => {
                downlink_bytes +=
                    forward_chunked_to_client(reader, &mut up_buf, client, policy).await?;
            }
        }
        // A close-delimited response ends at upstream EOF (RFC 9112 section 6.3).
        if resp.client_close
            && resp.framing == HttpBodyFraming::None
            && !is_bodiless_response(req.is_head, resp.status)
            && resp.content_length_raw.is_none()
        {
            if !up_buf.is_empty() {
                client.write_all(&up_buf).await?;
                if let Some(p) = policy {
                    p.add_downlink_bytes(up_buf.len() as u64);
                }
                downlink_bytes += up_buf.len() as u64;
                up_buf.clear();
            }
            let buf_len = policy.map_or(16 * 1024, |p| p.relay_buffer_bytes());
            let mut scratch = vec![0u8; buf_len];
            loop {
                let n = reader.read(&mut scratch).await?;
                if n == 0 {
                    break;
                }
                let Some(slice) = scratch.get(..n) else {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "upstream read length exceeded buffer",
                    ));
                };
                client.write_all(slice).await?;
                if let Some(p) = policy {
                    p.record_activity();
                    p.add_downlink_bytes(n as u64);
                }
                downlink_bytes += n as u64;
            }
        }
        client.flush().await?;
        Ok::<_, io::Error>(HttpExchangeOutcome {
            keep_alive: client_keep_alive && !resp.client_close,
            uplink_bytes,
            downlink_bytes,
        })
    };

    let res = tokio::select! {
        biased;
        () = cancellation.cancelled() => Err(io::Error::from(io::ErrorKind::Interrupted)),
        () = wait_group_cancels(group_cancels) => Err(io::Error::from(io::ErrorKind::ConnectionAborted)),
        () = wait_policy_opt(policy) => Err(io::Error::from(io::ErrorKind::ConnectionAborted)),
        res = work => res,
    };
    let _ = writer.close_session().await;
    res
}

pub(super) async fn write_all_upstream<W: NativeStreamingWrite>(
    writer: &mut W,
    mut slice: &[u8],
) -> io::Result<()> {
    while !slice.is_empty() {
        let n = writer.write(slice).await?;
        if n == 0 {
            return Err(io::Error::from(io::ErrorKind::WriteZero));
        }
        let Some(rest) = slice.get(n..) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "upstream write length exceeded slice",
            ));
        };
        slice = rest;
    }
    Ok(())
}

pub(super) async fn forward_exact_to_upstream<W: NativeStreamingWrite>(
    client: &mut InboundClientIo,
    prebuf: &mut Vec<u8>,
    writer: &mut W,
    mut remaining: u64,
    policy: Option<&Arc<AsyncPolicyMonitor>>,
) -> io::Result<u64> {
    let mut total = 0u64;
    if !prebuf.is_empty() && remaining > 0 {
        let take = prebuf
            .len()
            .min(usize::try_from(remaining).unwrap_or(usize::MAX));
        let Some(chunk) = prebuf.get(..take) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "prebuffer slice bounds invalid",
            ));
        };
        write_all_upstream(writer, chunk).await?;
        if let Some(p) = policy {
            p.record_activity();
            p.add_uplink_bytes(take as u64);
        }
        prebuf.drain(..take);
        remaining -= take as u64;
        total += take as u64;
    }
    let buf_len = policy.map_or(16 * 1024, |p| p.relay_buffer_bytes());
    let mut buf = vec![0u8; buf_len];
    while remaining > 0 {
        let max_read = buf
            .len()
            .min(usize::try_from(remaining).unwrap_or(usize::MAX));
        let Some(dst) = buf.get_mut(..max_read) else {
            break;
        };
        let n = client.read(dst).await?;
        if n == 0 {
            return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
        }
        let Some(chunk) = buf.get(..n) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "client read length exceeded buffer",
            ));
        };
        write_all_upstream(writer, chunk).await?;
        if let Some(p) = policy {
            p.record_activity();
            p.add_uplink_bytes(n as u64);
        }
        remaining -= n as u64;
        total += n as u64;
    }
    Ok(total)
}

pub(super) async fn forward_chunked_to_upstream<W: NativeStreamingWrite>(
    client: &mut InboundClientIo,
    prebuf: &mut Vec<u8>,
    writer: &mut W,
    policy: Option<&Arc<AsyncPolicyMonitor>>,
) -> io::Result<u64> {
    let mut total = 0u64;
    loop {
        let size = read_chunk_size_line(client, prebuf, MAX_REQUEST_BODY_BYTES).await?;
        if size == 0 {
            consume_chunk_trailers(client, prebuf).await?;
            write_all_upstream(writer, b"0\r\n\r\n").await?;
            return Ok(total);
        }
        let header = format!("{size:x}\r\n");
        write_all_upstream(writer, header.as_bytes()).await?;
        total += forward_exact_to_upstream(client, prebuf, writer, size, policy).await?;
        expect_crlf_from_reader(client, prebuf).await?;
        write_all_upstream(writer, b"\r\n").await?;
    }
}

pub(super) async fn forward_exact_to_client<R: NativeSocksRead>(
    reader: &mut R,
    prebuf: &mut Vec<u8>,
    client: &mut InboundClientIo,
    mut remaining: u64,
    policy: Option<&Arc<AsyncPolicyMonitor>>,
) -> io::Result<u64> {
    let mut total = 0u64;
    if !prebuf.is_empty() && remaining > 0 {
        let take = prebuf
            .len()
            .min(usize::try_from(remaining).unwrap_or(usize::MAX));
        let Some(chunk) = prebuf.get(..take) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "prebuffer slice bounds invalid",
            ));
        };
        client.write_all(chunk).await?;
        if let Some(p) = policy {
            p.record_activity();
            p.add_downlink_bytes(take as u64);
        }
        prebuf.drain(..take);
        remaining -= take as u64;
        total += take as u64;
    }
    let buf_len = policy.map_or(16 * 1024, |p| p.relay_buffer_bytes());
    let mut buf = vec![0u8; buf_len];
    while remaining > 0 {
        let max_read = buf
            .len()
            .min(usize::try_from(remaining).unwrap_or(usize::MAX));
        let Some(dst) = buf.get_mut(..max_read) else {
            break;
        };
        let n = reader.read(dst).await?;
        if n == 0 {
            return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
        }
        let Some(chunk) = buf.get(..n) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "upstream read length exceeded buffer",
            ));
        };
        client.write_all(chunk).await?;
        if let Some(p) = policy {
            p.record_activity();
            p.add_downlink_bytes(n as u64);
        }
        remaining -= n as u64;
        total += n as u64;
    }
    Ok(total)
}

pub(super) async fn forward_chunked_to_client<R: NativeSocksRead>(
    reader: &mut R,
    prebuf: &mut Vec<u8>,
    client: &mut InboundClientIo,
    policy: Option<&Arc<AsyncPolicyMonitor>>,
) -> io::Result<u64> {
    let mut total = 0u64;
    loop {
        let size = read_chunk_size_line_from_socks(reader, prebuf).await?;
        if size == 0 {
            consume_chunk_trailers_from_socks(reader, prebuf).await?;
            client.write_all(b"0\r\n\r\n").await?;
            return Ok(total);
        }
        let header = format!("{size:x}\r\n");
        client.write_all(header.as_bytes()).await?;
        total += forward_exact_to_client(reader, prebuf, client, size, policy).await?;
        expect_crlf_from_socks(reader, prebuf).await?;
        client.write_all(b"\r\n").await?;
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

