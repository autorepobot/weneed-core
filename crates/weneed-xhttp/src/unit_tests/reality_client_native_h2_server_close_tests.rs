// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Real Reality/TCP, original H2 GOAWAY, and production server `serve_scoped`.
//! The only gate delays the client's first actual TLS shutdown delegation.
use std::io::{self, Read};
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::task::{Context, Waker};
use std::time::{Duration, Instant};

use bytes::Bytes;
use rustls::ServerConnection;
use weneed_platform_net::PlatformCancellationSet;
use weneed_reality_server_flight::CancellationToken;
use weneed_reality_server_runtime::{AcceptedConnection, RealityServerAlpnProfile};
use weneed_stream_transport::reality_async::EstablishedRealityAsyncStream;
use weneed_stream_transport::reality_client::NativeRealityEstablished;
use weneed_stream_transport::reality_client::native_tests::{
    OBSERVATION_BOUND, ORDINARY_ROOT, Peer, RecordingPolicy, connector, deadlines,
    listener, observation_peer, reality_plan,
};
use weneed_stream_transport::{PlatformNetwork, PlatformNetworkCoverage, PlatformNetworkPurpose, RealityServer};
use crate::{XhttpH2ConnectionReport, XhttpH2ConnectionService, XhttpH2LegacyRequest};
use std::io::Cursor;
use std::pin::Pin;
use std::task::Poll;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::Notify;
use weneed_transport_core::PhysicalRealityClientConnection;

const WIRE_BOUND: usize = 65_536;
type ClientTls = EstablishedRealityAsyncStream<PhysicalRealityClientConnection>;
type ServerShutdownFact = (Instant, Result<(), (io::ErrorKind, Option<i32>)>);

#[derive(Debug, Default)]
struct Facts {
    client_tcp: Option<(SocketAddr, SocketAddr)>,
    server_tcp: Option<(SocketAddr, SocketAddr)>,
    client_written: Vec<u8>,
    server_read: Vec<u8>,
    overflow: bool,
    client_flushed: Option<Instant>,
    client_shutdown_held: Option<Instant>,
    client_shutdown_delegated: Option<Instant>,
    server_shutdown: Option<ServerShutdownFact>,
    server_tcp_eof_at: Option<Instant>,
    server_cancelled_at_return: bool,
    cancellation_requested: Option<Instant>,
    server_inner_dropped: Option<Instant>,
    server_returned: Option<Instant>,
    released: bool,
    client_waker: Option<Waker>,
}

#[derive(Default)]
struct Trace { facts: Mutex<Facts>, changed: Notify }
impl Trace {
    fn release(&self) {
        let wake = { let mut f = self.facts.lock().unwrap(); f.released = true; f.client_waker.take() };
        if let Some(wake) = wake { wake.wake(); }
        self.changed.notify_waiters();
    }
    fn bytes(&self, client: bool, bytes: &[u8]) {
        let mut f = self.facts.lock().unwrap();
        let current = if client { f.client_written.len() } else { f.server_read.len() };
        if bytes.len() > WIRE_BOUND.saturating_sub(current) { f.overflow = true; return; }
        if client { f.client_written.extend_from_slice(bytes); } else { f.server_read.extend_from_slice(bytes); }
    }
    async fn wait(&self, done: impl Fn(&Facts) -> bool) {
        loop {
            let changed = self.changed.notified(); tokio::pin!(changed); changed.as_mut().enable();
            if done(&self.facts.lock().unwrap()) { return; }
            changed.await;
        }
    }
}

struct HeldClient { inner: ClientTls, trace: Arc<Trace> }
impl AsyncRead for HeldClient {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, output: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        self.inner.poll_read_native_h2(cx, output)
    }
}
impl AsyncWrite for HeldClient {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, bytes: &[u8]) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut self.inner).poll_write(cx, bytes);
        if let Poll::Ready(Ok(n)) = result { self.trace.bytes(true, &bytes[..n]); }
        result
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let result = Pin::new(&mut self.inner).poll_flush(cx);
        if matches!(result, Poll::Ready(Ok(()))) {
            let mut facts = self.trace.facts.lock().unwrap();
            if facts.client_shutdown_held.is_none() {
                facts.client_flushed = Some(Instant::now());
            }
        }
        result
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        {
            let mut f = self.trace.facts.lock().unwrap();
            f.client_shutdown_held.get_or_insert_with(Instant::now);
            if !f.released {
                f.client_waker = Some(cx.waker().clone());
                self.trace.changed.notify_waiters();
                return Poll::Pending;
            }
            f.client_shutdown_delegated.get_or_insert_with(Instant::now);
        }
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

struct ServerIo {
    inner: Option<EstablishedRealityAsyncStream<ServerConnection>>,
    trace: Arc<Trace>,
}
impl Drop for ServerIo {
    fn drop(&mut self) {
        // Record AFTER the unique TLS/TCP owner was actually dropped.
        drop(self.inner.take());
        self.trace.facts.lock().unwrap().server_inner_dropped = Some(Instant::now());
        self.trace.changed.notify_waiters();
    }
}
impl AsyncRead for ServerIo {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, output: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let before = output.filled().len(); let room = output.remaining() > 0;
        let result = self.inner.as_mut().expect("original server IO").poll_read_native_h2(cx, output);
        if matches!(result, Poll::Ready(Ok(()))) {
            let bytes = &output.filled()[before..];
            self.trace.bytes(false, bytes);
            if room && bytes.is_empty() { let mut f = self.trace.facts.lock().unwrap(); f.server_tcp_eof_at.get_or_insert_with(Instant::now); }
        }
        result
    }
}
impl AsyncWrite for ServerIo {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, bytes: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(self.inner.as_mut().expect("original server IO")).poll_write(cx, bytes)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(self.inner.as_mut().expect("original server IO")).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let result = Pin::new(self.inner.as_mut().expect("original server IO")).poll_shutdown(cx);
        if let Poll::Ready(value) = &result {
            self.trace.facts.lock().unwrap().server_shutdown = Some((Instant::now(), value.as_ref().copied().map_err(|e| (e.kind(), e.raw_os_error()))));
            self.trace.changed.notify_waiters();
        }
        result
    }
}

async fn finite_get(legacy: XhttpH2LegacyRequest) -> io::Result<()> {
    let (_, request, mut respond, _) = legacy.into_parts();
    if request.method() != http::Method::GET { return Err(io::Error::other("unexpected request method")); }
    let response = http::Response::builder().status(http::StatusCode::NO_CONTENT).body(()).map_err(io::Error::other)?;
    respond.send_response(response, true).map_err(io::Error::other)?;
    Ok(())
}

fn production_peer(mut server: RealityServer, trace: Arc<Trace>) -> Peer<io::Result<XhttpH2ConnectionReport>> {
    Peer::spawn(move |cancel| {
        let pending = server.accept(cancel.clone()).map_err(io::Error::other)?;
        let AcceptedConnection::Authenticated(session) = pending.handshake().map_err(io::Error::other)? else {
            return Err(io::Error::other("server did not authenticate Reality"));
        };
        let handoff = (*session).with_cancellation_poll(cancel.clone(), Duration::from_millis(20))?
            .into_relay_handoff().map_err(io::Error::other)?;
        let core = weneed_config_adapter::parse_native_config_json(
            &serde_json::json!({
                "general": {"schema": {"major": 1, "minor": 0}},
                "inbound": [{
                    "tag": "in-xhttp",
                    "protocol": "vless",
                    "listen": {"address": "127.0.0.1", "port": 24432},
                    "settings": {"users": [{"uuid": "00000000-3412-4000-8000-000000000001"}]},
                    "transport": {"type": "xhttp", "settings": {"path": "/server-close171/", "mode": "packet-up"}}
                }],
                "outbound": [{"tag": "direct", "protocol": "direct"}],
                "route": {"final": "direct"}
            })
            .to_string(),
        )
        .map_err(io::Error::other)?;
        let plan = core.inbounds()[0].stream().unwrap().xhttp().unwrap().clone();
        // Same default policy and inner service path as serve_with_dispatch.
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
        runtime.block_on(async {
            let service = XhttpH2ConnectionService::spawn(&plan, cancel).map_err(io::Error::other)?.with_normal_peer_close();
            let (io, cancellation, poll) = EstablishedRealityAsyncStream::<ServerConnection>::from_authenticated_handoff(handoff)?;
            trace.facts.lock().unwrap().server_tcp = Some((io.inner_ref().local_addr()?,io.inner_ref().peer_addr()?));
            let io = ServerIo { inner: Some(io), trace: Arc::clone(&trace) };
            let result = service.serve_with_connection_cancellation(io, finite_get,
                cancellation.clone(), poll, None).await;
            trace.facts.lock().unwrap().server_returned = Some(Instant::now());
            trace.changed.notify_waiters();
            trace.facts.lock().unwrap().server_cancelled_at_return = cancellation.is_cancelled();
            result.map_err(io::Error::other)
        })
    })
}

fn read_frame<R: Read>(stream: &mut R) -> io::Result<(u8, u8, u32, Vec<u8>)> {
    let mut header = [0; 9];
    stream.read_exact(&mut header)?;
    let length = u32::from_be_bytes([0, header[0], header[1], header[2]]) as usize;
    if length > 65536 {
        return Err(io::Error::other("finite frame bound exceeded"));
    }
    let mut payload = vec![0; length];
    stream.read_exact(&mut payload)?;
    Ok((
        header[3],
        header[4],
        u32::from_be_bytes(header[5..9].try_into().unwrap()) & 0x7fff_ffff,
        payload,
    ))
}
fn goaway(bytes: &[u8]) -> io::Result<bool> {
    const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
    if !bytes.starts_with(PREFACE) { return Err(io::Error::other("original client preface missing")); }
    let mut input = Cursor::new(&bytes[PREFACE.len()..]);
    let mut found = false;
    while usize::try_from(input.position()).unwrap() < input.get_ref().len() {
        let (kind, flags, id, payload) = read_frame(&mut input)?;
        if kind == 7 {
            if flags != 0 || id != 0 || payload.len() < 8 || payload[..8] != [0; 8] || found {
                return Err(io::Error::other("original client GOAWAY differs"));
            }
            found = true;
        }
    }
    Ok(found)
}

async fn original_close(trace: &Arc<Trace>, mut sender: h2::client::SendRequest<Bytes>,
    mode: CloseMode, server_cancel: &CancellationToken, shutdown_timeout: Duration) -> io::Result<()> {
    sender = sender.ready().await.map_err(io::Error::other)?;
    let request = http::Request::builder().method(http::Method::GET)
        .uri(format!("https://www.microsoft.com/server-close171/finite?x_padding={}", "X".repeat(100)))
        .version(http::Version::HTTP_2).body(()).map_err(io::Error::other)?;
    let (response, stream) = sender.send_request(request, true).map_err(io::Error::other)?;
    drop(stream);
    let response = response.await.map_err(io::Error::other)?;
    if response.status() != http::StatusCode::NO_CONTENT || !response.body().is_end_stream() {
        return Err(io::Error::other("original finite GET did not complete with empty EOS"));
    }
    drop(response);
    drop(sender); // The original h2 driver itself generates its NO_ERROR GOAWAY.
    trace.wait(|f| f.client_shutdown_held.is_some() && f.server_shutdown.is_some()).await;
    let shutdown = {
        let f = trace.facts.lock().unwrap();
        eprintln!("SERVER_CLOSE174_HELD|mode={mode:?}|client_tcp={:?}|server_tcp={:?}|flushed={:?}|held={:?}|server_shutdown={:?}|server_drop={:?}|server_return={:?}|client_delegated={:?}", f.client_tcp, f.server_tcp, f.client_flushed, f.client_shutdown_held, f.server_shutdown, f.server_inner_dropped, f.server_returned, f.client_shutdown_delegated);
        if f.overflow || f.released || f.client_shutdown_delegated.is_some() || f.server_tcp_eof_at.is_some()
            || f.server_inner_dropped.is_some() || f.server_returned.is_some()
            || f.client_flushed.zip(f.client_shutdown_held).is_none_or(|(flush, held)| flush > held)
            || !f.server_shutdown.as_ref().is_some_and(|(_, result)| result.is_ok())
            || f.client_tcp != f.server_tcp.map(|(local, peer)| (peer, local))
            || !goaway(&f.client_written)? || !goaway(&f.server_read)? {
            return Err(io::Error::other("server failed to retain original IO after its own write close"));
        }
        f.server_shutdown.as_ref().unwrap().0
    };
    match mode {
        CloseMode::Complete => trace.release(),
        CloseMode::Deadline => (),
        CloseMode::CancelDuringClose => {
            // Consume part of the existing server budget before real cancellation;
            // only this negative fixture waits, never production or a new budget.
            tokio::time::sleep_until((shutdown + shutdown_timeout / 2).into()).await;
            trace.facts.lock().unwrap().cancellation_requested = Some(Instant::now());
            server_cancel.cancel();
        }
    }
    trace.wait(|f| f.server_inner_dropped.is_some() && f.server_returned.is_some()).await;
    if mode == CloseMode::Complete {
        let f = trace.facts.lock().unwrap();
        let ordered = f.client_shutdown_delegated.zip(f.server_tcp_eof_at)
            .zip(f.server_inner_dropped.zip(f.server_returned))
            .is_some_and(|((delegated, eof), (dropped, returned))| delegated <= eof && eof <= dropped && dropped <= returned);
        eprintln!("SERVER_CLOSE174_COMPLETE|ordered={ordered}|delegated={:?}|server_tcp_eof={:?}|drop={:?}|return={:?}", f.client_shutdown_delegated, f.server_tcp_eof_at, f.server_inner_dropped, f.server_returned);
        if !ordered || f.server_tcp_eof_at.is_none() || f.server_cancelled_at_return {
            return Err(io::Error::other("server dropped before original peer TLS/TCP EOF or used cancellation"));
        }
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum CloseMode { Complete, Deadline, CancelDuringClose }

async fn run_close(mode: CloseMode) -> io::Result<()> {
    let (target_listener, target_address) = listener();
    let target = observation_peer(target_listener, false);
    let server = RealityServer::bind_with_alpn_profile(&reality_plan(target_address, false), target_address,
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)), RealityServerAlpnProfile::H2).map_err(io::Error::other)?;
    let address = server.local_addr().map_err(io::Error::other)?;
    let key = server.public_key();
    let trace = Arc::new(Trace::default());
    let peer = production_peer(server, Arc::clone(&trace));
    let platform = PlatformNetwork::new(Arc::new(RecordingPolicy::default()), PlatformNetworkCoverage::none().with(PlatformNetworkPurpose::RealityTcp));
    let connector = connector(key, None, deadlines(), platform, ORDINARY_ROOT);
    let stop = CancellationToken::new();
    let handshake_deadline = Instant::now() + OBSERVATION_BOUND;
    let established = connector.connect_native(address, None, Some(handshake_deadline), PlatformCancellationSet::single(stop.clone())).await.map_err(io::Error::other)?;
    let NativeRealityEstablished::RealityAuthenticated(stream) = established else { return Err(io::Error::other("client Reality authentication missing")); };
    trace.facts.lock().unwrap().client_tcp = Some((stream.inner_ref().local_addr()?,stream.inner_ref().peer_addr()?));
    let (sender, mut connection) = tokio::time::timeout_at(handshake_deadline.into(), h2::client::handshake(HeldClient { inner: stream, trace: Arc::clone(&trace) }))
        .await.map_err(io::Error::other)?.map_err(io::Error::other)?;
    connection.enable_peer_close_wait();
    let mut client = tokio::spawn(connection);
    let shutdown_timeout = crate::XhttpH2ConnectionPolicy::default().shutdown_timeout();
    let watchdog = if mode == CloseMode::Complete { OBSERVATION_BOUND } else { shutdown_timeout + OBSERVATION_BOUND };
    let deadline = Instant::now() + watchdog;
    let ordering = tokio::time::timeout_at(deadline.into(), original_close(&trace, sender, mode, peer.cancellation(), shutdown_timeout)).await
        .map_err(|_| io::Error::other("fixture watchdog expired before original server close result")).and_then(|x| x);
    trace.release();
    let (client_result, client_aborted) = if let Ok(result) = tokio::time::timeout_at(deadline.into(), &mut client).await {
        (result, false)
    } else {
        client.abort(); (client.await, true)
    };
    if ordering.is_err() { peer.cancellation().cancel(); target.cancellation().cancel(); }
    let server_result = peer.join();
    let target_result = target.join();
    eprintln!("SERVER_CLOSE174_RAW|mode={mode:?}|ordering={ordering:?}|client={client_result:?}|client_forced_abort={client_aborted}|server={server_result:?}|target={target_result:?}|client_cancelled={}", stop.is_cancelled());
    ordering?;
    target_result?;
    if client_aborted { return Err(io::Error::other("fixture watchdog forcibly aborted the original client task")); }
    let client_outcome = client_result.map_err(io::Error::other)?;
    if stop.is_cancelled() { return Err(io::Error::other("fixture replaced original client completion with cancellation")); }
    match mode {
        CloseMode::Complete => {
            let report = server_result?;
            clean_report(&report, 0)?;
            client_outcome.map_err(io::Error::other)
        }
        CloseMode::Deadline | CloseMode::CancelDuringClose => {
            let error = server_result.err().ok_or_else(|| io::Error::other("peer withheld close but server reported success"))?;
            let Some(crate::XhttpH2ConnectionError::NormalCloseTimedOut { started, deadline, report }) = error.get_ref()
                .and_then(|source| source.downcast_ref::<crate::XhttpH2ConnectionError>()) else {
                return Err(io::Error::other(format!("expected original server close deadline, got {error:?}")));
            };
            clean_report(report, 1)?;
            let f = trace.facts.lock().unwrap();
            let dropped = f.server_inner_dropped.unwrap();
            let returned = f.server_returned.unwrap();
            let deadline_unchanged = deadline.duration_since(*started) == shutdown_timeout
                && dropped >= *deadline && returned >= dropped
                && f.client_shutdown_held.is_some_and(|held| held < *deadline)
                && f.server_tcp_eof_at.is_none();
            eprintln!("SERVER_CLOSE174_DEADLINE|started={started:?}|deadline={deadline:?}|drop={dropped:?}|return={returned:?}|cancel={:?}|duration={shutdown_timeout:?}|unchanged={deadline_unchanged}", f.cancellation_requested);
            if !deadline_unchanged { return Err(io::Error::other("server normal close deadline was refreshed or replaced by fixture expiry")); }
            if mode == CloseMode::CancelDuringClose && !f.cancellation_requested.is_some_and(|at| at > *started && at < *deadline && returned < at + shutdown_timeout) {
                return Err(io::Error::other("late cancellation restarted the original normal close budget"));
            }
            // No business error is waived: these two negative controls require
            // an actual typed server timeout; client teardown result stays raw.
            Ok(())
        }
    }
}

fn clean_report(report: &XhttpH2ConnectionReport, expected_timeouts: usize) -> io::Result<()> {
    if report.accepted_requests() != 1 || report.completed_requests() != 1 || report.legacy_requests() != 1
        || report.legacy_failures() != 0 || report.route_failures() != 0 || report.request_panics() != 0
        || report.requests_aborted() != 0 || report.graceful_shutdowns() != 0 || report.drain_timeouts() != expected_timeouts {
        return Err(io::Error::other("production server request owners or close counters differ"));
    }
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn actual_server_waits_for_peer_tls_and_tcp_eof_before_drop() -> io::Result<()> { run_close(CloseMode::Complete).await }

#[tokio::test(flavor = "current_thread")]
async fn actual_server_peer_close_uses_original_five_second_deadline() -> io::Result<()> { run_close(CloseMode::Deadline).await }

#[tokio::test(flavor = "current_thread")]
async fn actual_server_late_cancel_keeps_original_peer_close_deadline() -> io::Result<()> { run_close(CloseMode::CancelDuringClose).await }
