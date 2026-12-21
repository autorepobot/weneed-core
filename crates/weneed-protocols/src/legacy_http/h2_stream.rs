// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! A raw H2 DATA stream and its flow-control adapter. The outbound connection
//! is driven in the same owner as its single request, including on cancellation.

use std::future::{Future, poll_fn};
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};
use std::time::Duration;

use bytes::{Buf, Bytes};
use http::{
    Request, StatusCode, Uri,
    header::{HeaderName, HeaderValue},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use weneed_config_adapter::LegacyHttpPlan;

use weneed_stream_transport::grpc_activity::{H2ActivityIo, H2Keepalive, H2ReadRole};
use crate::vless_raw_io::RawIo;

const MAX_DATA: usize = 16 * 1024;

pub struct BodyIo {
    recv: h2::RecvStream,
    send: h2::SendStream<Bytes>,
    current: Bytes,
    recv_closed: bool,
    send_closed: bool,
    reads_response: bool,
    lease: Option<crate::PathLease>,
    max_data_frame: Option<usize>,
}

impl BodyIo {
    #[must_use]
    pub const fn server(recv: h2::RecvStream, send: h2::SendStream<Bytes>) -> Self {
        Self::new(recv, send, false, None, None)
    }

    #[must_use]
    pub const fn server_with_max_frame(
        recv: h2::RecvStream,
        send: h2::SendStream<Bytes>,
        max_data_frame: Option<usize>,
    ) -> Self {
        Self::new(recv, send, false, None, max_data_frame)
    }

    #[must_use]
    pub const fn preferred_write_chunk(&self) -> Option<usize> {
        self.max_data_frame
    }

    const fn new(
        recv: h2::RecvStream,
        send: h2::SendStream<Bytes>,
        reads_response: bool,
        lease: Option<crate::PathLease>,
        max_data_frame: Option<usize>,
    ) -> Self {
        Self {
            recv,
            send,
            current: Bytes::new(),
            recv_closed: false,
            send_closed: false,
            reads_response,
            lease,
            max_data_frame,
        }
    }

    fn map_h2_error(&self, error: h2::Error) -> io::Error {
        map_h2_error_with_lease(self.lease.as_ref(), error)
    }

    fn peer_finished_response(&self, error: &h2::Error) -> bool {
        // RFC 9113 section 8.1 permits the server to stop the upload after
        // a complete response. The receive and reset facts must be from
        // this stream, in that order.
        self.reads_response
            && error.is_remote()
            && error.is_reset()
            && error.reason() == Some(h2::Reason::NO_ERROR)
            && self
                .send
                .send_state()
                .remote_reset
                .is_some_and(|reset| reset.reason == h2::Reason::NO_ERROR && reset.after_end_stream)
    }
}

impl weneed_platform_net::RecordPlaintextBudget for BodyIo {
    fn preferred_write_chunk(&self) -> Option<usize> {
        self.preferred_write_chunk()
    }
}

impl AsyncRead for BodyIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if output.remaining() == 0 || self.recv_closed {
            return Poll::Ready(Ok(()));
        }
        // Empty DATA is legal and independent of END_STREAM.
        for _ in 0..8 {
            if !self.current.is_empty() {
                let n = self.current.len().min(output.remaining());
                if self.current.len() >= n {
                    self.recv
                        .flow_control()
                        .release_capacity(n)
                        .map_err(|error| self.map_h2_error(error))?;
                    if let Some(prefix) = self.current.get(..n) {
                        output.put_slice(prefix);
                    }
                    self.current.advance(n);
                    return Poll::Ready(Ok(()));
                }
            }
            match ready!(self.recv.poll_data(cx)) {
                Some(Ok(data)) => self.current = data,
                Some(Err(error)) if !self.peer_finished_response(&error) => {
                    return Poll::Ready(Err(self.map_h2_error(error)));
                }
                Some(Err(_)) | None => {
                    self.recv_closed = true;
                    return Poll::Ready(Ok(()));
                }
            }
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }
}

impl AsyncWrite for BodyIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if self.send_closed {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if let Some(error) = self.send.send_error() {
            return Poll::Ready(Err(self.map_h2_error(error)));
        }
        let chunk_limit = self.max_data_frame.map_or(MAX_DATA, |limit| limit.min(MAX_DATA));
        let requested = data.len().min(chunk_limit);
        self.send.reserve_capacity(requested);
        let mut capacity = self.send.capacity();
        if capacity == 0 {
            capacity = match ready!(self.send.poll_capacity(cx)) {
                Some(Ok(capacity)) => capacity,
                Some(Err(error)) => return Poll::Ready(Err(self.map_h2_error(error))),
                None => {
                    return Poll::Ready(Err(map_send_closed_with_lease(self.lease.as_ref())));
                }
            };
            if capacity == 0 {
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
        }
        let n = capacity.min(requested);
        let Some(chunk) = data.get(..n) else {
            return Poll::Ready(Ok(0));
        };
        self.send
            .send_data(Bytes::copy_from_slice(chunk), false)
            .map_err(|error| self.map_h2_error(error))?;
        Poll::Ready(Ok(n))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let state = ready!(self.send.poll_send_drain(cx));
        if let Some(error) = self.send.send_error()
            && (!self.peer_finished_response(&error)
                || state.queued_data_bytes != 0
                || state.codec_pending_data_bytes != 0
                || state.discarded_data_bytes != 0)
        {
            return Poll::Ready(Err(self.map_h2_error(error)));
        }
        if state.discarded_data_bytes != 0 {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "legacy HTTP/2 DATA was discarded",
            )));
        }
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.send_closed {
            return Poll::Ready(Ok(()));
        }
        ready!(self.as_mut().poll_flush(cx))?;
        if self.send.send_error().is_none() {
            self.send
                .send_data(Bytes::new(), true)
                .map_err(|error| self.map_h2_error(error))?;
        }
        self.send_closed = true;
        Poll::Ready(Ok(()))
    }
}

pub struct ClientIo {
    body: BodyIo,
    driver: Option<h2::client::Connection<H2ActivityIo<RawIo>>>,
    keepalive: Option<H2Keepalive>,
    lease: Option<crate::PathLease>,
    driver_failure: Option<Arc<io::Error>>,
}

impl ClientIo {
    /// Opens a legacy HTTP/2 client stream over `io` according to `plan`.
    ///
    /// # Errors
    /// Returns an error if the HTTP/2 handshake, request construction, keepalive setup,
    /// response headers, or status validation fails.
    pub async fn open(
        io: RawIo,
        is_secure: bool,
        plan: &LegacyHttpPlan,
    ) -> io::Result<Self> {
        let lease = io.network_lease().cloned();
        let outer_plaintext =
            weneed_platform_net::RecordPlaintextBudget::effective_max_plaintext(&io);
        let max_data_frame =
            crate::h2_receive_windows::h2_aligned_data_payload(outer_plaintext);
        let (io, activity) = H2ActivityIo::new(io, H2ReadRole::Client);
        let mut h2_builder = h2::client::Builder::new();
        crate::h2_receive_windows::configure_data_plane_client(&mut h2_builder)
            .max_header_list_size(16 * 1024);
        if let Some(cap) =
            crate::h2_receive_windows::h2_max_send_frame_for_record_budget(outer_plaintext)
        {
            h2_builder.max_send_frame_size(cap);
        }
        let (mut sender, mut driver) = h2_builder
            .handshake(io)
            .await
            .map_err(|error| map_h2_error_with_lease(lease.as_ref(), error))?;
        let keepalive = if plan.idle_timeout_secs() > 0 {
            let ping = driver
                .ping_pong()
                .ok_or_else(|| io::Error::other("legacy HTTP/2 PING owner missing"))?;
            Some(H2Keepalive::new(
                ping,
                activity,
                Some(Duration::from_secs(u64::from(plan.idle_timeout_secs()))),
                Duration::from_secs(u64::from(plan.ping_timeout_secs().max(1))),
            )?)
        } else {
            None
        };
        tokio::select! {
            biased;
            result = poll_fn(|cx| sender.poll_ready(cx)) => {
                result.map_err(|error| map_h2_error_with_lease(lease.as_ref(), error))?;
            }
            result = &mut driver => return Err(early_client_close(lease.as_ref(), result)),
        }
        let authority = super::pick_outbound_authority(plan);
        let uri = Uri::builder()
            .scheme(if is_secure { "https" } else { "http" })
            .authority(authority.clone())
            .path_and_query(plan.path().clone())
            .build()
            .map_err(io::Error::other)?;
        let mut builder = Request::builder().method(plan.method().clone()).uri(uri);
        let has_accept_encoding = plan
            .ordered_headers()
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("accept-encoding"));
        if !has_accept_encoding {
            builder = builder.header(http::header::ACCEPT_ENCODING, "identity");
        }
        for (name, value) in plan.ordered_headers() {
            let hdr_name = HeaderName::from_bytes(name.to_ascii_lowercase().as_bytes())
                .map_err(io::Error::other)?;
            let hdr_val = HeaderValue::from_str(value).map_err(io::Error::other)?;
            builder = builder.header(hdr_name, hdr_val);
        }
        let request = builder.body(()).map_err(io::Error::other)?;
        let (response, send) = sender
            .send_request(request, false)
            .map_err(|error| map_h2_error_with_lease(lease.as_ref(), error))?;
        let response = tokio::select! {
            biased;
            result = response => {
                result.map_err(|error| map_h2_error_with_lease(lease.as_ref(), error))?
            }
            result = &mut driver => return Err(early_client_close(lease.as_ref(), result)),
        };
        if response.status() != StatusCode::OK || response.body().is_end_stream() {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionRefused,
                format!("legacy HTTP/2 rejected stream: {}", response.status()),
            ));
        }
        Ok(Self {
            driver: Some(driver),
            keepalive,
            body: BodyIo::new(
                response.into_body(),
                send,
                true,
                lease.clone(),
                max_data_frame,
            ),
            lease,
            driver_failure: None,
        })
    }

    #[must_use]
    pub const fn preferred_write_chunk(&self) -> Option<usize> {
        self.body.preferred_write_chunk()
    }

    pub fn network_lease(&self) -> Option<&crate::PathLease> {
        self.lease.as_ref()
    }

    fn drive(&mut self, cx: &mut Context<'_>) {
        if let Some(driver) = &mut self.driver
            && let Poll::Ready(result) = Pin::new(driver).poll(cx)
        {
            self.driver = None;
            self.keepalive = None;
            self.driver_failure = result
                .err()
                .map(|error| Arc::new(map_h2_error_with_lease(self.lease.as_ref(), error)));
        }
        if self.driver.is_some()
            && let Some(keepalive) = &mut self.keepalive
        {
            for _ in 0..8 {
                match keepalive.poll_event(cx, true) {
                    Poll::Ready(Ok(_)) => {}
                    Poll::Ready(Err(error)) => {
                        self.driver = None;
                        self.keepalive = None;
                        self.driver_failure =
                            Some(Arc::new(io::Error::new(io::ErrorKind::TimedOut, error)));
                        break;
                    }
                    Poll::Pending => break,
                }
            }
        }
    }

    fn check_driver(&self) -> io::Result<()> {
        if let Some(error) = &self.driver_failure {
            return Err(io::Error::new(error.kind(), Arc::clone(error)));
        }
        Ok(())
    }
}

impl AsyncRead for ClientIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.drive(cx);
        let before = output.filled().len();
        let result = Pin::new(&mut self.body).poll_read(cx, output);
        // A terminal transport error cannot discard previously accepted DATA.
        if !self.body.recv_closed
            && output.filled().len() == before
            && !matches!(result, Poll::Ready(Err(_)))
        {
            self.check_driver()?;
        }
        result
    }
}

impl AsyncWrite for ClientIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.drive(cx);
        self.check_driver()?;
        let result = Pin::new(&mut self.body).poll_write(cx, data);
        if matches!(result, Poll::Ready(Ok(_))) {
            self.drive(cx);
        }
        result
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.drive(cx);
        self.check_driver()?;
        Pin::new(&mut self.body).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.drive(cx);
        self.check_driver()?;
        ready!(Pin::new(&mut self.body).poll_shutdown(cx))?;
        self.drive(cx);
        Poll::Ready(self.check_driver())
    }
}

fn early_client_close(
    lease: Option<&crate::PathLease>,
    result: Result<(), h2::Error>,
) -> io::Error {
    result.err().map_or_else(
        || io::ErrorKind::UnexpectedEof.into(),
        |error| map_h2_error_with_lease(lease, error),
    )
}

fn map_h2_error_with_lease(lease: Option<&crate::PathLease>, error: h2::Error) -> io::Error {
    if error.is_io()
        && let Some(lease) = lease
        && lease.is_revoked()
    {
        lease.observe_cancellation(crate::NetworkOwnerKind::RawIo);
        return io::Error::new(
            io::ErrorKind::ConnectionAborted,
            crate::vless_raw_state::NetworkPathLeaseInvalidated,
        );
    }
    h2_error(error)
}

fn map_send_closed_with_lease(lease: Option<&crate::PathLease>) -> io::Error {
    if let Some(lease) = lease
        && lease.is_revoked()
    {
        lease.observe_cancellation(crate::NetworkOwnerKind::RawIo);
        return io::Error::new(
            io::ErrorKind::ConnectionAborted,
            crate::vless_raw_state::NetworkPathLeaseInvalidated,
        );
    }
    io::ErrorKind::BrokenPipe.into()
}

pub fn h2_error(error: h2::Error) -> io::Error {
    if error.is_io() {
        let fallback_kind = error.get_io().map_or(io::ErrorKind::Other, io::Error::kind);
        return error.into_io().unwrap_or_else(|| {
            io::Error::new(fallback_kind, "h2 I/O error missing inner io::Error")
        });
    }
    let kind = if error.is_reset() {
        io::ErrorKind::ConnectionReset
    } else {
        io::ErrorKind::InvalidData
    };
    io::Error::new(kind, error)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn plan() -> LegacyHttpPlan {
        weneed_config_adapter::parse_native_config_json(
            r#"{
                "general":{"schema":{"major":1,"minor":0}},
                "inbound":[{"tag":"socks-in","protocol":"socks","listen":{"address":"127.0.0.1","port":1080}}],
                "outbound":[{
                    "tag":"h2-out",
                    "protocol":"vless",
                    "server":{"address":"127.0.0.1","port":443},
                    "settings":{"uuid":"00000000-0000-0000-0000-000000000001"},
                    "security":{"type":"tls","settings":{"serverName":"tls.test"}},
                    "transport":{
                        "type":"http",
                        "settings":{"httpVersion":"h2","host":"stream.test","path":"/pipe","method":"PUT"}
                    }
                }],
                "route":{"final":"h2-out"}
            }"#,
        )
        .unwrap()
        .outbounds()[0]
            .stream()
            .unwrap()
            .legacy_http()
            .unwrap()
            .clone()
    }

    #[tokio::test]
    async fn non_success_status_is_an_establishment_error() {
        let (client, server) = tokio::io::duplex(4096);
        let peer = async {
            let mut conn = h2::server::handshake(server).await.unwrap();
            let (request, mut response) = conn.accept().await.unwrap().unwrap();
            assert_eq!(
                request.uri(),
                &"https://stream.test/pipe".parse::<Uri>().unwrap()
            );
            assert_eq!(request.method(), http::Method::PUT);
            response
                .send_response(
                    http::Response::builder().status(404).body(()).unwrap(),
                    true,
                )
                .unwrap();
            // Drive the queued response before the connection is dropped.
            while conn.accept().await.is_some() {}
        };
        let plan = plan();
        let business = async {
            let Err(error) = ClientIo::open(RawIo::TestStream(client), true, &plan).await else {
                panic!("invalid status accepted");
            };
            assert_eq!(error.kind(), io::ErrorKind::ConnectionRefused);
        };
        tokio::time::timeout(Duration::from_secs(3), async {
            tokio::join!(business, peer);
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn no_error_reset_after_end_stream_preserves_response_and_shutdown() {
        let (client, server) = tokio::io::duplex(4096);
        let peer = async {
            let mut conn = h2::server::handshake(server).await.unwrap();
            let (request, mut response) = conn.accept().await.unwrap().unwrap();
            let mut request = request.into_body();
            let mut send = response
                .send_response(http::Response::new(()), false)
                .unwrap();
            let stream = async {
                let data = request.data().await.unwrap().unwrap();
                assert_eq!(&data[..], b"request");
                request.flow_control().release_capacity(data.len()).unwrap();
                send.send_data(Bytes::from_static(b"response"), true)
                    .unwrap();
                let drained = poll_fn(|cx| send.poll_send_drain(cx)).await;
                assert_eq!(drained.discarded_data_bytes, 0);
                send.send_reset(h2::Reason::NO_ERROR);
            };
            tokio::join!(stream, async { while conn.accept().await.is_some() {} });
        };
        let plan = plan();
        let business = async {
            let mut io = ClientIo::open(RawIo::TestStream(client), true, &plan)
                .await
                .unwrap();
            io.write_all(b"request").await.unwrap();
            io.flush().await.unwrap();
            let mut response = Vec::new();
            io.read_to_end(&mut response).await.unwrap();
            assert_eq!(response, b"response");
            io.shutdown().await.unwrap();
        };
        tokio::time::timeout(Duration::from_secs(3), async {
            tokio::join!(business, peer);
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn raw_and_h2_error_paths_respect_pre_signal_revocation() {
        let authority = crate::NetworkAuthority::default();
        let lease = authority
            .commit_candidate(authority.begin_candidate().expect("route"))
            .expect("registered path");
        let (client, _server) = tokio::io::duplex(64);
        let mut raw = RawIo::with_network_lease(RawIo::TestStream(client), lease.clone());
        let (entered, release) = lease.arm_cancellation_probe_for_test();
        let worker = std::thread::spawn(move || authority.stop());
        entered.recv_timeout(Duration::from_secs(15)).expect("revocation");
        assert!(!lease.is_cancelled());
        let rejected = raw.write(b"stale").await.expect_err("stale raw write");
        let closed = map_send_closed_with_lease(Some(&lease));
        release.send(()).expect("signal lease");
        worker.join().expect("stop authority");
        for error in [rejected, closed] {
            assert_eq!(error.kind(), io::ErrorKind::ConnectionAborted);
            let cause = error.get_ref().expect("typed path error");
            assert!(cause.is::<crate::vless_raw_state::NetworkPathLeaseInvalidated>());
        }
    }

    #[tokio::test]
    async fn path_lease_invalidation_preserves_typed_cancellation() {
        let authority = crate::NetworkAuthority::from_snapshot(
            weneed_platform_net::network_authority::NetworkSourceSnapshot {
                source_epoch: 1,
                accepted_sequence: 1,
                default_ipv4: Some(weneed_platform_net::network_authority::PathId(1)),
                paths: vec![weneed_platform_net::network_authority::NetworkPath::new(
                    weneed_platform_net::network_authority::PathId(1),
                    Some(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)),
                )],
                resolver_view: 1,
            },
        )
        .expect("initial network snapshot should succeed");
        let candidate = authority
            .begin_candidate()
            .expect("candidate should be issued");
        let lease = authority
            .commit_candidate(candidate)
            .expect("candidate path lease should commit");
        authority
            .publish_candidate(&lease)
            .expect("candidate path lease should publish");
        let (client, server) = tokio::io::duplex(4096);
        let leased_client = RawIo::with_network_lease(RawIo::TestStream(client), lease);
        let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
        let peer = async move {
            let mut conn = h2::server::handshake(server)
                .await
                .expect("server h2 handshake should succeed");
            let (request, mut response) = conn
                .accept()
                .await
                .expect("server should accept stream")
                .expect("accepted stream should be valid");
            let mut request = request.into_body();
            let mut send = response
                .send_response(http::Response::new(()), false)
                .expect("server should send response headers");
            let stream = async {
                let first = request
                    .data()
                    .await
                    .expect("server should read ping")
                    .expect("ping data should be valid");
                request
                    .flow_control()
                    .release_capacity(first.len())
                    .expect("capacity release should succeed");
                send.send_data(Bytes::from_static(b"ok"), false)
                    .expect("server should send ack");
                let _ = ready_tx.send(());
                let _ = request.data().await;
            };
            tokio::join!(stream, async { while conn.accept().await.is_some() {} });
        };
        let plan = plan();
        let business = async {
            let mut io = ClientIo::open(leased_client, true, &plan)
                .await
                .expect("legacy H2 stream should open");
            io.write_all(b"hi")
                .await
                .expect("client ping write should succeed");
            io.flush().await.expect("client ping flush should succeed");
            ready_rx.await.expect("peer should acknowledge ping");
            let mut ack = [0u8; 2];
            io.read_exact(&mut ack)
                .await
                .expect("client should receive ack");
            assert_eq!(&ack, b"ok");

            authority.stop();
            let error = io
                .read_u8()
                .await
                .expect_err("stopped path lease must abort legacy H2 read");
            assert_eq!(error.kind(), io::ErrorKind::ConnectionAborted);
            let failure = crate::vless_raw_state::VlessRawFailure::io(
                crate::vless_raw_state::VlessRawPhase::Read,
                &error,
            );
            assert_eq!(
                failure.kind,
                crate::vless_raw_state::VlessRawFailureKind::Cancelled
            );
            drop(io);
        };
        tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(business, peer);
        })
        .await
        .expect("legacy H2 path-lease test should complete within bound");
    }
}
