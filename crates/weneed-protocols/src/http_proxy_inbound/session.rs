// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::io;
use std::sync::Arc;
use std::time::{Duration, Instant};

use http::header::PROXY_AUTHENTICATE;
use http::{HeaderName, HeaderValue, Method, StatusCode};
use tokio::io::AsyncReadExt;
use weneed_config_adapter::{ConnectReplyMode, MixedInboundPlan};
use weneed_reality_server_flight::CancellationToken;

use weneed_platform_net::connection_budget::StreamBudget;
use weneed_platform_net::listener_socket::InboundStreamIo;
use crate::native_socks_relay::{HttpSingUotContext, SocksSessionContext, serve_native_socks_io};
use crate::native_socks_transport::{
    NativeDispatch, NativeFrontendReport, NativeTcpDispatcher, NativeUploadReady,
};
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
    read_proxy_request, resolve_proxy_target, serialize_upstream_request_head,
    verify_proxy_basic_auth, write_connect_200, write_http_error_response,
};
use super::tls_accept::{HttpView, InboundClientIo, InboundTransport, PROXY_AUTH_CHALLENGE};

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
            Err(_) if cancellation.is_cancelled() => return Ok(S::Report::cancelled()),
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

                let (rebuilt_head, expect_continue) =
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
                    expect_continue,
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
                        return Ok(S::Report::completed());
                    }
                } else if cancellation.is_cancelled() {
                    return Ok(S::Report::cancelled());
                } else {
                    return Err(AsyncSocksSessionError::Session(
                        SocksSessionError::RelayAborted,
                    ));
                }
            }
        }
    }
}

#[cfg(test)]
#[path = "../unit_tests/http_reset_content.rs"]
mod reset_content;

#[cfg(test)]
#[path = "../unit_tests/http_continue.rs"]
mod http_continue;

#[cfg(test)]
#[path = "../unit_tests/http_exchange_lifecycle.rs"]
mod exchange_lifecycle;
