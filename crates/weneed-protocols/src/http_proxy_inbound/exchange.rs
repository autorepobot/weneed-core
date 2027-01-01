// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! One upstream HTTP exchange owns its upload, response and terminal writes.
//! Receiving an early successful response does not end a legitimate upload.

use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::Poll;

use http::StatusCode;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::Instant;
use weneed_reality_server_flight::CancellationToken;

use super::HTTP_CLOSE_GRACE;
use super::admission::UploadAdmission;
use super::body::{BodyRelay, HttpBodyError, write_head};
use super::codec::{
    is_bodiless_response, read_empty_reset_content, read_upstream_response_head,
    serialize_client_response_head, write_http_error_response,
};
use super::session::{
    HttpBodyFraming, HttpExchangeOutcome, ParsedResponseHead, PreparedForwardHttpRequest,
};
use super::tls_accept::InboundClientIo;
use crate::native_socks_relay::AsyncPolicyMonitor;
use crate::native_socks_transport::{NativeSocksRead, NativeStreamingWrite, StreamEndPolicy};
use crate::policy_types::GroupCancellation;

// The caller can drop this future while servicing the transport. A pending
// write must lose its carrier even when the explicit cancel branches never run.
struct Carrier<'a, W: NativeStreamingWrite> {
    writer: &'a mut W,
    closed: bool,
}

impl<W: NativeStreamingWrite> Drop for Carrier<'_, W> {
    fn drop(&mut self) {
        if !self.closed {
            self.writer.abort_session();
        }
    }
}

#[derive(Default)]
struct Cleanup(Option<Instant>);

impl Cleanup {
    // The upload suffix, terminal write and carrier shutdown share this limit.
    // The timer cannot start while a normal request or response is streaming.
    async fn bounded<T>(&mut self, work: impl Future<Output = T> + Send) -> Option<T> {
        let deadline = *self
            .0
            .get_or_insert_with(|| Instant::now() + HTTP_CLOSE_GRACE);
        if deadline <= Instant::now() {
            return None;
        }
        tokio::select! {
            biased;
            () = tokio::time::sleep_until(deadline) => None,
            result = work => Some(result),
        }
    }
}

fn peer_stopped(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::BrokenPipe
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::WriteZero
    )
}

struct HttpExchange<'a> {
    req: PreparedForwardHttpRequest<'a>,
    policy: Option<&'a Arc<AsyncPolicyMonitor>>,
    client_keep_alive: bool,
    continued: AtomicBool,
    complete: AtomicBool,
    final_head: CancellationToken,
    admission: UploadAdmission<'a>,
}

enum UploadEnd {
    Complete,
    InputStopped,
}

enum ClientEnd {
    Reusable,
    Close,
    EofSent,
}

struct Delivered {
    end: ClientEnd,
    bytes: u64,
}

impl HttpExchange<'_> {
    async fn upload(
        &self,
        client: &mut (impl AsyncRead + Unpin + Send),
        prebuf: &mut Vec<u8>,
        writer: &mut impl NativeStreamingWrite,
        total: &mut u64,
    ) -> Result<UploadEnd, HttpBodyError> {
        let mut reader = UploadReader {
            io: client,
            exchange: self,
            awaiting_expect: self.req.expect_continue && prebuf.is_empty(),
            stopped: false,
        };
        let result = BodyRelay {
            policy: self.policy,
            upload_stop: Some(&self.admission),
            total,
        }
        .upload(&mut reader, writer, prebuf, self.req.framing)
        .await;
        match result {
            Err(HttpBodyError::Read(error))
                if reader.stopped && error.kind() == io::ErrorKind::Interrupted =>
            {
                Ok(UploadEnd::InputStopped)
            }
            other => other.map(|()| UploadEnd::Complete),
        }
    }

    // Use only before committing the final status. A later body framing
    // failure must close the exchange without appending a second response.
    async fn check_upstream<T>(
        &self,
        client: &mut (impl AsyncWrite + Unpin + Send),
        result: io::Result<T>,
    ) -> io::Result<T> {
        if let Err(error) = &result
            && matches!(
                error.kind(),
                io::ErrorKind::InvalidData | io::ErrorKind::UnexpectedEof
            )
        {
            self.final_head.cancel();
            self.admission.reject();
            write_http_error_response(client, StatusCode::BAD_GATEWAY, &[]).await?;
        }
        result
    }

    fn record_response_eof(&self) {
        let budget = self.admission.response_eof();
        if let Some(policy) = self.policy {
            policy.record_eof_with_transport_budget(crate::SocksRelayDirection::Downlink, budget);
        }
    }

    async fn response(
        &self,
        reader: &mut impl NativeSocksRead,
        client: &mut (impl AsyncWrite + Unpin + Send),
    ) -> io::Result<Delivered> {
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
            .await;
            let head = self.check_upstream(client, head).await?;
            match head.status {
                200.. => break head,
                100 => self.continued.store(true, Ordering::Relaxed),
                _ => {}
            }
            if self.req.client_http11 {
                total += send_response_head(client, &head).await?;
            }
        };
        self.final_head.cancel();
        let streaming = !self.complete.load(Ordering::Relaxed);
        if streaming && resp.status >= 400 {
            self.admission.reject();
        }
        resp.client_close |= streaming;
        let has_body = !is_bodiless_response(self.req.is_head, resp.status);
        if resp.status == 205 && !self.req.is_head {
            let empty = read_empty_reset_content(reader, &mut up_buf, resp.framing).await;
            self.check_upstream(client, empty).await?;
            // Validation has already consumed a close delimiter here. Do
            // not postpone the EOF signal behind a blocked client write.
            if resp.framing == HttpBodyFraming::None {
                self.record_response_eof();
            }
            resp.framing = HttpBodyFraming::ContentLength(0);
        }
        // Keep the upstream framing for the decoder. A 1.0 recipient can
        // receive the decoded body until EOF, never the chunk syntax.
        let incoming = resp.framing;
        if !self.req.client_http11 && incoming == HttpBodyFraming::Chunked {
            resp.framing = HttpBodyFraming::None;
            resp.client_close = true;
        }
        total += send_response_head(client, &resp).await?;
        if has_body {
            BodyRelay {
                policy: self.policy,
                upload_stop: None,
                total: &mut total,
            }
            .download(
                reader,
                client,
                &mut up_buf,
                incoming,
                streaming,
                self.req.client_http11,
            )
            .await?;
            // A complete fixed or chunked response is not a transport EOF.
            if incoming == HttpBodyFraming::None {
                self.record_response_eof();
            }
        }
        client.flush().await?;
        let end = if has_body && resp.framing == HttpBodyFraming::None {
            // EOF is the framing delimiter. The client can wait for it
            // before it sends its remaining request bytes.
            tokio::time::timeout(HTTP_CLOSE_GRACE, client.shutdown()).await??;
            ClientEnd::EofSent
        } else if resp.client_close {
            ClientEnd::Close
        } else {
            ClientEnd::Reusable
        };
        Ok(Delivered { end, bytes: total })
    }

    async fn wait_for_reply(
        &self,
        stopped: Option<io::Error>,
        response: impl Future<Output = io::Result<Delivered>> + Send,
    ) -> io::Result<Delivered> {
        let Some(error) = stopped else {
            return response.await;
        };
        // Losing upload admission does not imply response EOF. Once a
        // final head arrives, its body is subject to normal policy again.
        tokio::pin!(response);
        tokio::select! {
            biased;
            reply = &mut response => reply,
            () = self.final_head.cancelled() => response.await,
            () = tokio::time::sleep(HTTP_CLOSE_GRACE) => Err(error),
        }
    }

    async fn finish_and_receive(
        &self,
        writer: &mut impl NativeStreamingWrite,
        stopped: Option<io::Error>,
        response: impl Future<Output = io::Result<Delivered>> + Send,
        cleanup: &mut Cleanup,
    ) -> io::Result<Delivered> {
        let whole = writer.end_policy() == StreamEndPolicy::WholeSession;
        let finish = async { writer.finish_upload().await.map(|_| ()) };
        let incoming = self.wait_for_reply(stopped, response);
        tokio::pin!(finish, incoming);
        let delivered = if whole {
            incoming.await?
        } else {
            // Even a bodyless request may have a backpressured half-close.
            // Start that close, but never serialize the response behind it.
            tokio::select! {
                biased;
                ended = &mut finish => return match ended {
                    Ok(()) => incoming.await,
                    Err(error) if peer_stopped(&error) => {
                        self.wait_for_reply(Some(error), incoming).await
                    }
                    Err(error) => Err(error),
                },
                ready = &mut incoming => ready?,
            }
        };
        if let Some(Err(error)) = cleanup.bounded(finish).await
            && !peer_stopped(&error)
        {
            return Err(error);
        }
        Ok(delivered)
    }

    // Preserve the same in-flight write and the same response parser across
    // both request phases. A reply only starts a cleanup deadline if further
    // input has actually been stopped.
    async fn send_or_receive<T>(
        &self,
        mut sending: impl Future<Output = T> + Unpin + Send,
        response: &mut (impl Future<Output = io::Result<Delivered>> + Unpin + Send),
        delivered: &mut Option<Delivered>,
        cleanup: &mut Cleanup,
    ) -> io::Result<Option<T>> {
        if delivered.is_none() {
            tokio::select! {
                biased;
                reply = response => *delivered = Some(reply?),
                sent = &mut sending => return Ok(Some(sent)),
            }
        }
        Ok(tokio::select! {
            biased;
            () = self.admission.wait_for_read_stop() => cleanup.bounded(sending).await,
            sent = &mut sending => Some(sent),
        })
    }

    async fn transfer(
        &self,
        client: &mut InboundClientIo,
        prebuf: &mut Vec<u8>,
        reader: &mut impl NativeSocksRead,
        writer: &mut impl NativeStreamingWrite,
        cleanup: &mut Cleanup,
    ) -> io::Result<(Delivered, u64)> {
        let mut uplink = 0;
        let (mut rx, mut tx) = tokio::io::split(&mut *client);
        let response = self.response(reader, &mut tx);
        tokio::pin!(response);
        let mut delivered = None;
        let mut stopped = None;
        // Start the request before accepting any response. An immediately
        // writable bodyless request can still be reused. Once blocked, poll
        // the reply first so a refusal can prevent a new suffix submission.
        let head = {
            let sending = write_head(
                writer,
                self.req.head_bytes,
                &self.admission,
                self.policy.map(Arc::as_ref),
                &mut uplink,
            );
            tokio::pin!(sending);
            let first = std::future::poll_fn(|cx| Poll::Ready(sending.as_mut().poll(cx))).await;
            match first {
                Poll::Ready(result) => Some(result),
                Poll::Pending => {
                    self.send_or_receive(sending, &mut response, &mut delivered, cleanup)
                        .await?
                }
            }
        };
        self.admission.check_session()?;
        let incomplete_head = match head {
            Some(Ok(())) => None,
            Some(Err(error)) if peer_stopped(&error) => {
                let kind = error.kind();
                stopped = Some(error);
                Some(kind)
            }
            Some(Err(error)) => return Err(error),
            None => Some(io::ErrorKind::TimedOut),
        };
        if incomplete_head.is_none()
            && matches!(
                self.req.framing,
                HttpBodyFraming::None | HttpBodyFraming::ContentLength(0)
            )
        {
            self.complete.store(true, Ordering::Relaxed);
        } else if incomplete_head.is_none() && !self.admission.rejected() {
            let upload = self.upload(&mut rx, prebuf, writer, &mut uplink);
            tokio::pin!(upload);
            let result = self
                .send_or_receive(upload, &mut response, &mut delivered, cleanup)
                .await?;
            match result {
                Some(Ok(UploadEnd::Complete)) => self.complete.store(true, Ordering::Relaxed),
                Some(Ok(UploadEnd::InputStopped)) => {
                    if !self.final_head.is_cancelled() {
                        stopped = Some(io::ErrorKind::BrokenPipe.into());
                    }
                }
                Some(Err(HttpBodyError::Write(e))) if peer_stopped(&e) => stopped = Some(e),
                Some(Err(e)) => return Err(e.into()),
                None => {} // An unresolved write will be aborted without another submission.
            }
        }
        self.admission.check_session()?;
        let done = if let Some(reply) = delivered {
            if let Some(Err(e)) = cleanup
                .bounded(async { writer.finish_upload().await })
                .await
                && !peer_stopped(&e)
            {
                return Err(e);
            }
            reply
        } else {
            self.finish_and_receive(writer, stopped, response, cleanup)
                .await?
        };
        // Only a genuine refusal can explain an incomplete request head.
        if let Some(kind) = incomplete_head
            && !self.admission.rejected()
        {
            return Err(kind.into());
        }
        Ok((done, uplink))
    }

    async fn drive(
        &self,
        client: &mut InboundClientIo,
        prebuf: &mut Vec<u8>,
        reader: &mut impl NativeSocksRead,
        writer: &mut impl NativeStreamingWrite,
        cleanup: &mut Cleanup,
    ) -> io::Result<HttpExchangeOutcome> {
        let (done, uplink) = self
            .transfer(client, prebuf, reader, writer, cleanup)
            .await?;
        // A framed response does not need a premature TLS close while the
        // client may still be uploading. End the client exactly once.
        if matches!(done.end, ClientEnd::Close)
            && let Some(result) = cleanup.bounded(client.shutdown()).await
        {
            result?;
        }
        Ok(HttpExchangeOutcome {
            keep_alive: matches!(done.end, ClientEnd::Reusable)
                && self.complete.load(Ordering::Relaxed),
            uplink_bytes: uplink,
            downlink_bytes: done.bytes,
        })
    }
}

async fn send_response_head(
    client: &mut (impl AsyncWrite + Unpin + Send),
    head: &ParsedResponseHead,
) -> io::Result<u64> {
    let wire = serialize_client_response_head(head);
    client.write_all(wire.as_bytes()).await?;
    client.flush().await?;
    Ok(wire.len() as u64)
}

// Observe rejection while reading client input, not by dropping a carrier
// write. A preceding 100 allows the client's next read after a final head.
struct UploadReader<'a, 'b, R> {
    io: &'a mut R,
    exchange: &'a HttpExchange<'b>,
    awaiting_expect: bool,
    stopped: bool,
}

impl<R: AsyncRead + Unpin + Send> NativeSocksRead for UploadReader<'_, '_, R> {
    async fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        let exchange = self.exchange;
        let end_expect = async {
            exchange.final_head.cancelled().await;
            if exchange.continued.load(Ordering::Relaxed) {
                std::future::pending::<()>().await;
            }
        };
        let read = tokio::select! {
            biased;
            () = exchange.admission.wait_for_read_stop() => None,
            () = exchange.admission.input_expired() => return Err(io::ErrorKind::TimedOut.into()),
            result = self.io.read(output) => Some(result?),
            () = end_expect, if self.awaiting_expect => None,
        };
        // A client waiting for 100 can omit the entire body after an
        // early final reply. Once input has started, or a 100 arrived,
        // an actual EOF still has to pass the body framing checks.
        let omitted = self.awaiting_expect
            && read == Some(0)
            && exchange.final_head.is_cancelled()
            && !exchange.continued.load(Ordering::Relaxed);
        self.awaiting_expect = false;
        if let Some(n) = read
            && !omitted
        {
            return Ok(n);
        }
        self.stopped = true;
        Err(io::ErrorKind::Interrupted.into())
    }
}

async fn wait_group_cancels(cancels: &[GroupCancellation]) {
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

async fn wait_policy_opt(policy: Option<&Arc<AsyncPolicyMonitor>>) {
    match policy {
        Some(p) => p.wait_cancelled_or_timed_out().await,
        None => std::future::pending().await,
    }
}

/// Executes one purified HTTP request/response exchange on an established outbound stream.
///
/// # Errors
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
    let mut carrier = Carrier {
        writer,
        closed: false,
    };
    let exchange = HttpExchange {
        policy,
        client_keep_alive: client_keep_alive && req.client_http11,
        continued: AtomicBool::new(false),
        complete: AtomicBool::new(false),
        final_head: CancellationToken::new(),
        admission: UploadAdmission::new(
            carrier.writer,
            policy.map(Arc::as_ref),
            cancellation,
            group_cancels,
        ),
        req,
    };
    let work = async {
        let writer = &mut *carrier.writer;
        let mut cleanup = Cleanup::default();
        let result = exchange
            .drive(client, client_prebuf, reader, writer, &mut cleanup)
            .await;
        exchange.admission.check_session()?;
        if result.is_err() {
            writer.skip_graceful_close();
        }
        match cleanup
            .bounded(async { writer.close_session().await })
            .await
        {
            Some(Ok(())) => {
                carrier.closed = true;
                result
            }
            Some(Err(error)) if result.is_ok() && !peer_stopped(&error) => Err(error),
            Some(Err(_)) | None => result.map(|mut outcome| {
                outcome.keep_alive = false;
                outcome
            }),
        }
    };
    tokio::select! {
        biased;
        () = cancellation.cancelled() => Err(io::ErrorKind::Interrupted.into()),
        () = wait_group_cancels(group_cancels) => Err(io::ErrorKind::ConnectionAborted.into()),
        () = wait_policy_opt(policy) => Err(io::ErrorKind::ConnectionAborted.into()),
        () = exchange.admission.expired(&exchange.final_head) => Err(io::ErrorKind::TimedOut.into()),
        result = work => result,
    }
}
