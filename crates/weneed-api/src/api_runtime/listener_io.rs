// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::io;
use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::{Arc, mpsc as std_mpsc};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use http::header::{
    ACCESS_CONTROL_ALLOW_HEADERS, ACCESS_CONTROL_ALLOW_METHODS, ACCESS_CONTROL_ALLOW_ORIGIN, HOST,
    ORIGIN, VARY,
};
use http::{HeaderMap, Method, StatusCode};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio::task::JoinSet;
use weneed_config_adapter::{NativeApiListenEndpoint, NativeApiListenPlan, NativeApiProtocol};
use weneed_reality_server_flight::CancellationToken;

use crate::tls_client_auth::ClientCertificateAdmission;

use super::grpc_wire;
use super::handlers::{
    self, DispatchOutcome, dispatch_request, error_response, run_stream, send_immediate,
    verify_credentials,
};
use super::http_wire::{
    ParsedHttpRequest, header_matches_origin, normalize_header_origin, read_http_request,
    validate_loopback_host,
};
#[cfg(unix)]
use super::{UnixAclAnchor, WsTicketStore};
use super::{
    API_REQUEST_TIMEOUT, ApiEndpointState, ApiPhysicalListener, ApiStartError, ConnSessionMeta,
    MAX_API_CONNS_PER_LISTENER,
};

pub(super) trait ApiIo: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> ApiIo for T {}
pub(super) type BoxedApiIo = Box<dyn ApiIo>;

struct ActiveApiSessionGuard(Arc<std::sync::atomic::AtomicUsize>);

impl ActiveApiSessionGuard {
    fn enter(counter: &Arc<std::sync::atomic::AtomicUsize>) -> Self {
        counter.fetch_add(1, Ordering::AcqRel);
        Self(Arc::clone(counter))
    }
}

impl Drop for ActiveApiSessionGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

#[allow(clippy::too_many_lines, reason = "unified TCP/Unix/Pipe Tokio accept loop")]
pub(super) async fn run_listener_loop(
    phys: Arc<ApiPhysicalListener>,
    endpoint_plan: NativeApiListenPlan,
    std_tcp: Option<(std::net::TcpListener, SocketAddr)>,
    accept_stop: CancellationToken,
    session_stop: CancellationToken,
    ready_tx: std_mpsc::SyncSender<Result<(), ApiStartError>>,
) {
    let mut sessions = JoinSet::new();
    let mut ruleset_tick = tokio::time::interval(Duration::from_millis(500));
    ruleset_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    let refresh_rulesets = |phys: &ApiPhysicalListener| {
        let handles = phys.current_state().bridge.handles();
        if handles.rule_sets.is_empty() {
            return;
        }
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        for rs in &handles.rule_sets {
            let _ = rs.refresh_updated_unix_secs(now_secs);
        }
    };

    match &endpoint_plan.endpoint {
        NativeApiListenEndpoint::Tcp { .. } => {
            let Some((std_listener, _)) = std_tcp else {
                let _ = ready_tx.send(Err(ApiStartError::Runtime));
                return;
            };
            let Ok(listener) = tokio::net::TcpListener::from_std(std_listener) else {
                let _ = ready_tx.send(Err(ApiStartError::Runtime));
                return;
            };
            let _ = ready_tx.send(Ok(()));
            loop {
                tokio::select! {
                    biased;
                    () = accept_stop.cancelled() => break,
                    _ = ruleset_tick.tick() => {
                        refresh_rulesets(&phys);
                    }
                    _ = sessions.join_next(), if !sessions.is_empty() => {}
                    accepted = listener.accept(), if sessions.len() < MAX_API_CONNS_PER_LISTENER => {
                        match accepted {
                            Ok((stream, _peer)) => {
                                let p = Arc::clone(&phys);
                                let a = accept_stop.clone();
                                let s = session_stop.clone();
                                let guard = ActiveApiSessionGuard::enter(&phys.active_sessions);
                                sessions.spawn(async move {
                                    let _guard = guard;
                                    Box::pin(serve_tcp_connection(p, stream, a, s)).await;
                                });
                            }
                            Err(e) if matches!(e.kind(), io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionAborted | io::ErrorKind::Interrupted) => {}
                            Err(_) => break,
                        }
                    }
                }
            }
        }
        #[cfg(unix)]
        NativeApiListenEndpoint::Unix { path, mode, is_abstract } => {
            let has_secret = phys.current_state().secret.is_some();
            let Ok((listener, anchor)) =
                bind_unix_listener(path, *mode, *is_abstract, endpoint_plan.read_only, has_secret)
            else {
                let _ = ready_tx.send(Err(ApiStartError::UnixPermissions));
                return;
            };
            if let Some(a) = anchor {
                let st = phys.current_state();
                *st.unix_identity
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(a);
            }
            let mut acl_tick = tokio::time::interval(Duration::from_millis(250));
            acl_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            let _ = ready_tx.send(Ok(()));
            loop {
                tokio::select! {
                    biased;
                    () = accept_stop.cancelled() => break,
                    _ = acl_tick.tick(), if !*is_abstract => {
                        enforce_unix_acl_tick(&phys);
                    }
                    _ = ruleset_tick.tick() => {
                        refresh_rulesets(&phys);
                    }
                    _ = sessions.join_next(), if !sessions.is_empty() => {}
                    accepted = listener.accept(), if sessions.len() < MAX_API_CONNS_PER_LISTENER => {
                        match accepted {
                            Ok((stream, _)) => {
                                if !*is_abstract && !enforce_unix_acl_tick(&phys) {
                                    drop(stream);
                                    continue;
                                }
                                let p = Arc::clone(&phys);
                                let a = accept_stop.clone();
                                let s = session_stop.clone();
                                let guard = ActiveApiSessionGuard::enter(&phys.active_sessions);
                                sessions.spawn(async move {
                                    let _guard = guard;
                                    let st = p.current_state();
                                    let meta = ConnSessionMeta {
                                        conn_auth_gen: st.auth_gen,
                                        initial_client_auth_gen: st.server_client_auth_gen_handle.as_ref().map_or(1, |h| h.load(Ordering::Acquire)),
                                        mtls_admission: ClientCertificateAdmission::default(),
                                        has_client_cert: false,
                                        is_tls: false,
                                    };
                                    serve_plaintext_connection(p, Box::new(stream), meta, a, s).await;
                                });
                            }
                            Err(_) => break,
                        }
                    }
                }
            }
            if !*is_abstract {
                cleanup_regular_unix_socket(path, &phys);
            }
        }
        #[cfg(not(unix))]
        NativeApiListenEndpoint::Unix { .. } => {
            let _ = ready_tx.send(Err(ApiStartError::Runtime));
            return;
        }
        #[cfg(windows)]
        NativeApiListenEndpoint::Pipe { device_path, .. } => {
            use std::os::windows::io::AsHandle;
            use tokio::net::windows::named_pipe::ServerOptions;
            let create_pipe = |first: bool| -> io::Result<tokio::net::windows::named_pipe::NamedPipeServer> {
                weneed_network_source::create_with_strict_pipe_dacl(
                    || {
                        ServerOptions::new()
                            .first_pipe_instance(first)
                            .reject_remote_clients(true)
                            .write_dac(true)
                            .create(device_path.as_ref())
                    },
                    AsHandle::as_handle,
                )
            };
            let initial = match create_pipe(true) {
                Ok(srv) => srv,
                Err(e) => {
                    let _ = ready_tx.send(Err(ApiStartError::BindFailed(e.kind())));
                    return;
                }
            };
            let _ = ready_tx.send(Ok(()));
            let mut server = initial;
            loop {
                tokio::select! {
                    biased;
                    () = accept_stop.cancelled() => break,
                    _ = ruleset_tick.tick() => {
                        refresh_rulesets(&phys);
                    }
                    _ = sessions.join_next(), if !sessions.is_empty() => {}
                    connected = server.connect(), if sessions.len() < MAX_API_CONNS_PER_LISTENER => {
                        if connected.is_err() {
                            break;
                        }
                        let current_strict = !phys.current_state().read_only && phys.current_state().secret.is_none();
                        let Ok(next_server) = create_pipe(false) else {
                            break;
                        };
                        let connected_pipe = std::mem::replace(&mut server, next_server);
                        if current_strict
                            && weneed_network_source::verify_strict_pipe_dacl(connected_pipe.as_handle()).is_err()
                        {
                            drop(connected_pipe);
                            continue;
                        }
                        let p = Arc::clone(&phys);
                        let a = accept_stop.clone();
                        let s = session_stop.clone();
                        let guard = ActiveApiSessionGuard::enter(&phys.active_sessions);
                        sessions.spawn(async move {
                            let _guard = guard;
                            let st = p.current_state();
                            let meta = ConnSessionMeta {
                                conn_auth_gen: st.auth_gen,
                                initial_client_auth_gen: st.server_client_auth_gen_handle.as_ref().map_or(1, |h| h.load(Ordering::Acquire)),
                                mtls_admission: ClientCertificateAdmission::default(),
                                has_client_cert: false,
                                is_tls: false,
                            };
                            serve_plaintext_connection(p, Box::new(connected_pipe), meta, a, s).await;
                        });
                    }
                }
            }
        }
        #[cfg(not(windows))]
        NativeApiListenEndpoint::Pipe { .. } => {
            let _ = ready_tx.send(Err(ApiStartError::Runtime));
            return;
        }
    }
    let drain = phys.current_state().shutdown_drain;
    if !sessions.is_empty() && !drain.is_zero() {
        let _ = tokio::time::timeout(drain, async {
            while sessions.join_next().await.is_some() {}
        })
        .await;
    }
    session_stop.cancel();
    if !sessions.is_empty() {
        let _ = tokio::time::timeout(Duration::from_secs(1), async {
            while sessions.join_next().await.is_some() {}
        })
        .await;
    }
    sessions.shutdown().await;
}

pub(super) fn bind_api_tcp_listener(
    address: SocketAddr,
    routing_mark: u32,
    routing_table: Option<i32>,
) -> io::Result<std::net::TcpListener> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if routing_mark > 0 {
        let opts = weneed_network_source::linux::LinuxSocketOptions {
            routing_mark,
            reuse_addr: true,
            ..Default::default()
        };
        return weneed_network_source::linux::bind_linux_tcp_listener(address, &opts, 128);
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    let _ = routing_mark;

    #[cfg(target_os = "freebsd")]
    if let Some(fib_raw) = routing_table {
        let fib = u32::try_from(fib_raw).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "routingTable cannot be negative")
        })?;
        return weneed_network_source::freebsd::bind_freebsd_tcp_listener(address, Some(fib), 128);
    }
    #[cfg(not(target_os = "freebsd"))]
    let _ = routing_table;

    let listener = std::net::TcpListener::bind(address)?;
    listener.set_nonblocking(true)?;
    Ok(listener)
}

pub use weneed_protocols::tls_bridge::sni_or_local_ip_matches_cert;

async fn serve_tcp_connection(
    phys: Arc<ApiPhysicalListener>,
    stream: TcpStream,
    accept_stop: CancellationToken,
    stop: CancellationToken,
) {
    let st = phys.current_state();
    let initial_client_auth_gen = st
        .server_client_auth_gen_handle
        .as_ref()
        .map_or(1, |h| h.load(Ordering::Acquire));

    if let Some(tls_cfg) = &st.tls {
        let local_addr = stream.local_addr().ok();
        let local_ip = local_addr.map(|a| a.ip());
        let peer_ip = stream.peer_addr().ok().map(|a| a.ip());
        let endpoint = tls_cfg.endpoint();
        let hs = tokio::select! {
            biased;
            () = accept_stop.cancelled() => return,
            () = stop.cancelled() => return,
            res = tokio::time::timeout(
                API_REQUEST_TIMEOUT,
                crate::raw_tls_config::accept_server_tls_async(
                    stream,
                    &endpoint,
                    peer_ip,
                    local_ip,
                    local_addr,
                ),
            ) => res,
        };
        let Ok(Ok(crate::raw_tls_config::AcceptServerTlsOutcome::Established(tls_io))) = hs else {
            return;
        };
        if st.transport.reject_unknown_sni
            && !sni_or_local_ip_matches_cert(tls_cfg, tls_io.requested_server_name(), local_ip)
        {
            return;
        }
        let peer_certs = tls_io.peer_certificates().map(<[rustls::pki_types::CertificateDer<'static>]>::to_vec);
        let has_client_cert = peer_certs.as_ref().is_some_and(|c| !c.is_empty());
        let Ok(admission) = tls_cfg.client_admission(peer_certs.as_deref()) else {
            return;
        };
        let meta = ConnSessionMeta {
            conn_auth_gen: st.auth_gen,
            initial_client_auth_gen,
            mtls_admission: admission,
            has_client_cert,
            is_tls: true,
        };
        if tls_io.alpn_protocol() == Some(b"h2") {
            if st.protocols.contains(&NativeApiProtocol::Grpc)
                || st.protocols.iter().any(|p| p.is_http_family())
            {
                grpc_wire::serve_h2_connection(phys, Box::new(tls_io), meta, stop).await;
            }
            return;
        }
        serve_http_io(phys, Box::new(tls_io), meta, accept_stop, stop).await;
    } else {
        let meta = ConnSessionMeta {
            conn_auth_gen: st.auth_gen,
            initial_client_auth_gen,
            mtls_admission: ClientCertificateAdmission::default(),
            has_client_cert: false,
            is_tls: false,
        };
        serve_plaintext_connection(phys, Box::new(stream), meta, accept_stop, stop).await;
    }
}

struct PrefixedIo<T> {
    prefix: Vec<u8>,
    pos: usize,
    inner: T,
}

impl<T> PrefixedIo<T> {
    fn new(prefix: Vec<u8>, inner: T) -> Self {
        Self {
            prefix,
            pos: 0,
            inner,
        }
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for PrefixedIo<T> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        if let Some(avail) = self.prefix.get(self.pos..)
            && !avail.is_empty()
        {
            let n = avail.len().min(buf.remaining());
            if let Some(chunk) = avail.get(..n) {
                buf.put_slice(chunk);
                self.pos += n;
            }
            return std::task::Poll::Ready(Ok(()));
        }
        std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for PrefixedIo<T> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        std::pin::Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

async fn serve_plaintext_connection(
    phys: Arc<ApiPhysicalListener>,
    mut stream: BoxedApiIo,
    meta: ConnSessionMeta,
    accept_stop: CancellationToken,
    stop: CancellationToken,
) {
    let st = phys.current_state();
    if st.protocols.contains(&NativeApiProtocol::Grpc) {
        const H2_PREFACE: &[u8; 24] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
        let mut buf = [0u8; 24];
        let mut filled = 0usize;
        let probe = tokio::select! {
            biased;
            () = accept_stop.cancelled() => return,
            () = stop.cancelled() => return,
            res = tokio::time::timeout(API_REQUEST_TIMEOUT, async {
                while filled < H2_PREFACE.len() {
                    let Some(dst) = buf.get_mut(filled..) else {
                        break;
                    };
                    let n = stream.read(dst).await?;
                    if n == 0 {
                        break;
                    }
                    filled = filled.saturating_add(n).min(buf.len());
                    if !buf
                        .get(..filled)
                        .is_some_and(|prefix| H2_PREFACE.starts_with(prefix))
                    {
                        break;
                    }
                }
                io::Result::Ok(filled)
            }) => res,
        };
        let Ok(Ok(n)) = probe else {
            return;
        };
        if n == 0 {
            return;
        }
        let Some(prefix_slice) = buf.get(..n) else {
            return;
        };
        let prefixed: BoxedApiIo = Box::new(PrefixedIo::new(prefix_slice.to_vec(), stream));
        if n == H2_PREFACE.len() && &buf == H2_PREFACE {
            grpc_wire::serve_h2_connection(phys, prefixed, meta, stop).await;
        } else {
            serve_http_io(phys, prefixed, meta, accept_stop, stop).await;
        }
    } else {
        serve_http_io(phys, stream, meta, accept_stop, stop).await;
    }
}

#[allow(clippy::too_many_lines, reason = "sequential security gates & keep-alive HTTP/1 loop")]
async fn serve_http_io(
    phys: Arc<ApiPhysicalListener>,
    mut io: BoxedApiIo,
    meta: ConnSessionMeta,
    accept_stop: CancellationToken,
    stop: CancellationToken,
) {
    let mut prebuf = Vec::with_capacity(4096);
    loop {
        let read_fut = read_http_request(&mut io, API_REQUEST_TIMEOUT, &mut prebuf);
        let parsed = tokio::select! {
            biased;
            () = accept_stop.cancelled() => break,
            () = stop.cancelled() => break,
            res = read_fut => res,
        };
        let req = match parsed {
            Ok(Some(r)) => r,
            Ok(None) => break,
            Err(status) => {
                let resp = error_response(status, status.canonical_reason().unwrap_or("bad request"), Vec::new());
                let _ = send_immediate(&mut io, resp, false, false).await;
                break;
            }
        };

        // Gate 1: Auth generation, mTLS cert expiry/revocation, Unix runtime ACL (L15-02).
        #[cfg(unix)]
        {
            let _ = enforce_unix_acl_tick(&phys);
        }
        let st = phys.current_state();
        let is_head = req.method == Method::HEAD;
        if !meta.still_authorized(&st) {
            st.auth_revoke.cancel();
            st.bridge
                .event_bus
                .publish_auth_failure("authEpochRevoked", &req.path);
            let status = if st.acl_revoked {
                StatusCode::FORBIDDEN
            } else {
                StatusCode::UNAUTHORIZED
            };
            let resp = error_response(status, "authentication session expired or revoked", Vec::new());
            let _ = send_immediate(&mut io, resp, false, is_head).await;
            break;
        }

        // Gate 2: Loopback TCP Host check (anti-DNS-rebinding, L258).
        let host_hdr = req.headers.get(HOST).and_then(|v| v.to_str().ok()).map(str::to_owned);
        if st.transport.is_tcp
            && st.transport.is_loopback
            && let Err(status) = validate_loopback_host(host_hdr.as_deref(), st.listen_port)
        {
            st.bridge
                .event_bus
                .publish_auth_failure("loopbackHostRejected", &req.path);
            let resp = error_response(status, "Host header forbidden on loopback management listener", Vec::new());
            let _ = send_immediate(&mut io, resp, false, is_head).await;
            break;
        }

        // Gate 3: Pre-dispatch Origin & CORS check (L258).
        let (cors_headers, origin_ok, normalized_origin) = evaluate_origin_and_cors(
            &req.headers,
            &st,
            host_hdr.as_deref(),
            meta.is_tls,
        );
        if st.transport.is_tcp && !origin_ok {
            st.bridge
                .event_bus
                .publish_auth_failure("originForbidden", &req.path);
            let resp = error_response(StatusCode::FORBIDDEN, "Origin not allowed", Vec::new());
            let _ = send_immediate(&mut io, resp, false, is_head).await;
            break;
        }

        // Handle OPTIONS CORS preflight before write/credential checks.
        if req.method == Method::OPTIONS {
            let mut preflight = cors_headers;
            preflight.push((
                ACCESS_CONTROL_ALLOW_METHODS.as_str().to_owned(),
                "GET, POST, PUT, PATCH, DELETE, OPTIONS".to_owned(),
            ));
            preflight.push((
                ACCESS_CONTROL_ALLOW_HEADERS.as_str().to_owned(),
                "Authorization, Content-Type, X-Weneed-Api, If-Match".to_owned(),
            ));
            if st.cors.allow_private_network
                && req
                    .headers
                    .get("access-control-request-private-network")
                    .and_then(|v| v.to_str().ok())
                    .is_some_and(|v| v.trim().eq_ignore_ascii_case("true"))
            {
                preflight.push((
                    "Access-Control-Allow-Private-Network".to_owned(),
                    "true".to_owned(),
                ));
            }
            let resp = handlers::ImmediateResponse {
                status: StatusCode::NO_CONTENT,
                content_type: None,
                extra_headers: preflight,
                body: Vec::new(),
            };
            let final_ka = req.keep_alive && !accept_stop.is_cancelled();
            let _ = send_immediate(&mut io, resp, final_ka, is_head).await;
            if !final_ka {
                break;
            }
            continue;
        }

        // Gate 4: L04-01 non-simple write CSRF gate on TCP mutations.
        if st.transport.is_tcp
            && matches!(req.method, Method::POST | Method::PUT | Method::PATCH | Method::DELETE)
            && let Err((status, msg)) = check_write_csrf_gate(&req, &st, normalized_origin.as_deref())
        {
            st.bridge
                .event_bus
                .publish_auth_failure("csrfGateRejected", &req.path);
            let resp = error_response(status, msg, cors_headers);
            let _ = send_immediate(&mut io, resp, false, is_head).await;
            break;
        }

        // Gate 5: Credentials (Bearer secret / L04-02 ws-ticket / clash ?token= / mTLS).
        if let Err((status, msg)) = verify_credentials(&req, &st, &meta) {
            st.bridge
                .event_bus
                .publish_auth_failure("credentialsRejected", &req.path);
            let resp = error_response(status, msg, cors_headers);
            let _ = send_immediate(&mut io, resp, false, is_head).await;
            break;
        }

        let keep_alive = req.keep_alive;
        match dispatch_request(req, Arc::clone(&st), cors_headers).await {
            DispatchOutcome::Immediate(resp) => {
                // Re-check post-dispatch if a reload inside this very handler changed our listener auth gen:
                let post_st = phys.current_state();
                let auth_rotated = post_st.auth_gen != meta.conn_auth_gen;
                let final_ka = keep_alive && !auth_rotated && !accept_stop.is_cancelled();
                let _ = send_immediate(&mut io, resp, final_ka, is_head).await;
                if !final_ka {
                    break;
                }
            }
            DispatchOutcome::Stream(kind, extra_headers) => {
                run_stream(
                    &mut io,
                    &mut prebuf,
                    kind,
                    extra_headers,
                    st,
                    &meta,
                    stop.clone(),
                )
                .await;
                break;
            }
        }
    }
    let _ = io.shutdown().await;
}

pub(super) fn evaluate_origin_and_cors(
    headers: &HeaderMap,
    state: &ApiEndpointState,
    host_hdr: Option<&str>,
    is_tls: bool,
) -> (Vec<(String, String)>, bool, Option<String>) {
    let mut origins = headers.get_all(ORIGIN).iter();
    let Some(first_origin) = origins.next() else {
        return (Vec::new(), true, None);
    };
    if origins.next().is_some() {
        return (Vec::new(), false, None);
    }
    let Ok(raw_origin) = first_origin.to_str() else {
        return (Vec::new(), false, None);
    };
    let Some(normalized) = normalize_header_origin(raw_origin) else {
        return (Vec::new(), false, None);
    };
    let same_ui_origin = state.ui.is_some() && header_matches_origin(&normalized, host_hdr, is_tls);
    if same_ui_origin {
        return (Vec::new(), true, Some(normalized));
    }
    if !state.cors.allows_origin(&normalized) {
        return (Vec::new(), false, Some(normalized));
    }
    let mut hdrs = Vec::with_capacity(2);
    if state.cors.allows_wildcard() && !state.cors.allows_explicit_origin(&normalized) {
        hdrs.push((ACCESS_CONTROL_ALLOW_ORIGIN.as_str().to_owned(), "*".to_owned()));
    } else {
        hdrs.push((ACCESS_CONTROL_ALLOW_ORIGIN.as_str().to_owned(), normalized.clone()));
        hdrs.push((VARY.as_str().to_owned(), "Origin".to_owned()));
    }
    (hdrs, true, Some(normalized))
}

fn is_application_json(headers: &HeaderMap) -> bool {
    let mut vals = headers.get_all(http::header::CONTENT_TYPE).iter();
    let Some(first) = vals.next() else {
        return false;
    };
    if vals.next().is_some() {
        return false;
    }
    let Ok(raw) = first.to_str() else {
        return false;
    };
    let essence = raw.split(';').next().unwrap_or("").trim();
    essence.eq_ignore_ascii_case("application/json")
}

pub(super) fn check_write_csrf_gate(
    req: &ParsedHttpRequest,
    state: &ApiEndpointState,
    normalized_origin: Option<&str>,
) -> Result<(), (StatusCode, &'static str)> {
    if let Some(site) = req.headers.get("sec-fetch-site").and_then(|v| v.to_str().ok())
        && site.trim().eq_ignore_ascii_case("cross-site")
    {
        let explicit_ok = normalized_origin.is_some_and(|o| state.cors.allows_explicit_origin(o));
        if !explicit_ok {
            return Err((
                StatusCode::FORBIDDEN,
                "cross-site mutation blocked by CSRF policy",
            ));
        }
    }
    let has_json_ct = is_application_json(&req.headers);
    if !req.body.is_empty() && !has_json_ct {
        return Err((
            StatusCode::FORBIDDEN,
            "write requests with a body require Content-Type: application/json",
        ));
    }
    if req.body.is_empty() {
        let has_auth = req.headers.contains_key(http::header::AUTHORIZATION);
        let has_custom = req.headers.contains_key("x-weneed-api");
        if !has_auth && !has_json_ct && !has_custom {
            return Err((
                StatusCode::FORBIDDEN,
                "bodyless mutation requires Authorization, Content-Type: application/json, or X-Weneed-Api",
            ));
        }
    }
    Ok(())
}

#[cfg(unix)]
pub(super) fn bind_unix_listener(
    path_str: &str,
    mode: Option<u32>,
    is_abstract: bool,
    read_only: bool,
    has_secret: bool,
) -> Result<(tokio::net::UnixListener, Option<UnixAclAnchor>), ()> {
    let strict_owner_only = !read_only && !has_secret;
    let (std_listener, anchor) = crate::listener_socket::bind_unix_listener_with_acl(
        path_str,
        mode,
        is_abstract,
        strict_owner_only,
        None,
        None,
    )
    .map_err(|_| ())?;
    let tokio_listener = tokio::net::UnixListener::from_std(std_listener).map_err(|_| ())?;
    Ok((tokio_listener, anchor))
}

#[cfg(unix)]
pub(super) fn verify_unix_acl_runtime(state: &ApiEndpointState) -> bool {
    let Some(path_str) = state.unix_path.as_deref() else {
        return true;
    };
    if state.unix_is_abstract {
        return true;
    }
    let guard = state
        .unix_identity
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some(anchor) = guard.as_ref() else {
        return true;
    };
    anchor.verify_runtime(std::path::Path::new(path_str))
}

/// Evaluates `L15-02` regular `unixPath` ACL and revokes active streams / bumps auth epoch on tamper.
#[cfg(unix)]
pub(super) fn enforce_unix_acl_tick(phys: &ApiPhysicalListener) -> bool {
    let cur = phys.current_state();
    if cur.unix_path.is_none() || cur.unix_is_abstract {
        return true;
    }
    let ok = verify_unix_acl_runtime(&cur);
    if !ok && !cur.acl_revoked {
        let mut next = (*cur).clone();
        next.acl_revoked = true;
        next.auth_gen = cur.auth_gen.saturating_add(1);
        next.auth_revoke = CancellationToken::new();
        next.ws_tickets = Arc::new(WsTicketStore::new());
        phys.swap_state(Arc::new(next));
        cur.auth_revoke.cancel();
        let _ = cur.bridge.event_bus.advance_auth_boundary();
        let _ = cur.bridge.event_bus.publish_auth_failure(
            "unixAclRevoked",
            cur.unix_path.as_deref().unwrap_or(""),
        );
        if let Some(log) = cur.bridge.handles().log_runtime {
            log.emit_runtime(
                weneed_config_adapter::NativeLogLevel::Error,
                "api",
                "unixPath ACL/inode/parent directory verification failed (L15-02); revoking active streams and rejecting requests",
            );
        }
        return false;
    }
    if ok && cur.acl_revoked {
        let mut next = (*cur).clone();
        next.acl_revoked = false;
        phys.swap_state(Arc::new(next));
    }
    ok
}

#[cfg(unix)]
pub(super) fn cleanup_regular_unix_socket(path_str: &str, phys: &ApiPhysicalListener) {
    use std::os::unix::fs::MetadataExt as _;
    let st = phys.current_state();
    let guard = st
        .unix_identity
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(anchor) = guard.as_ref()
        && let Ok(meta) = std::fs::symlink_metadata(path_str)
        && meta.dev() == anchor.sock_dev
        && meta.ino() == anchor.sock_ino
    {
        let _ = std::fs::remove_file(path_str);
    }
}
