// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Response framing and termination for a single authenticated `VMess` stream.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use tokio::io::AsyncWrite;
use weneed_vmess_wire::BodyEncoder;
#[cfg(feature = "udp-relay")]
use weneed_vmess_wire::VmessError;

#[derive(Clone)]
pub(crate) enum ResponseEnd {
    Stream,
    #[cfg(feature = "transport-mkcp")]
    MkcpTls(crate::mkcp::framed_tls::Retirement),
    #[cfg(feature = "transport-ws")]
    WebSocket(crate::ws_transport::WsPeerClose<Box<dyn crate::hooks::BoxedAsyncIo>>),
}

impl ResponseEnd {
    #[cfg(feature = "udp-relay")]
    pub(super) const fn whole_close(&self) -> bool {
        match self {
            Self::Stream => false,
            #[cfg(feature = "transport-mkcp")]
            Self::MkcpTls(_) => false,
            #[cfg(feature = "transport-ws")]
            Self::WebSocket(_) => true,
        }
    }

    fn accepts_terminal(&self) -> bool {
        match self {
            Self::Stream => true,
            #[cfg(feature = "transport-mkcp")]
            Self::MkcpTls(_) => true,
            #[cfg(feature = "transport-ws")]
            Self::WebSocket(peer) => !peer.received(),
        }
    }
}

/// Resumable `VMess` server response writer sending the 38-byte AEAD header once on first write or shutdown.
pub(super) struct VmessServerWriteHalf<W> {
    inner: W,
    encoder: BodyEncoder,
    carrier_chunk: Option<usize>,
    response_end: ResponseEnd,
    pending: Vec<u8>,
    pending_offset: usize,
    buffered_body: bool,
    drain: weneed_platform_net::buffered_write::DrainState,
    needs_inner_flush: bool,
    #[cfg(any(feature = "transport-ws", feature = "transport-mkcp"))]
    defer_carrier: bool,
}

impl<W: AsyncWrite + Unpin> VmessServerWriteHalf<W> {
    pub(super) fn new(
        inner: W,
        encoder: BodyEncoder,
        response_header: Vec<u8>,
        response_end: ResponseEnd,
    ) -> Self {
        Self {
            inner,
            encoder,
            carrier_chunk: None,
            response_end,
            pending: response_header,
            pending_offset: 0,
            buffered_body: false,
            drain: weneed_platform_net::buffered_write::DrainState::default(),
            needs_inner_flush: false,
            #[cfg(any(feature = "transport-ws", feature = "transport-mkcp"))]
            defer_carrier: false,
        }
    }

    pub(super) fn with_carrier_chunk(mut self, chunk: Option<usize>) -> Self {
        self.carrier_chunk = chunk;
        self
    }

    pub(super) fn downlink_budget(&self) -> crate::native_socks_relay::DownlinkBudget {
        crate::native_socks_relay::DownlinkBudget::prefixed(
            self.encoder.stream_batch_limit(self.carrier_chunk, self.pending.len()),
            self.encoder.stream_batch_limit(self.carrier_chunk, 0),
        )
    }

    /// Framed TCP responses can carry EOF while requests are still arriving.
    /// Datagram and multiplex owners retain their separate close policies.
    #[cfg(feature = "transport-ws")]
    pub(super) fn enable_stream_half_close(&mut self) -> Option<crate::ws_transport::WsDeadlineHandle> {
        if self.encoder.has_terminal_frame() && let ResponseEnd::WebSocket(peer) = &self.response_end {
            self.defer_carrier = true;
            return peer.deadlines();
        }
        None
    }

    #[cfg(feature = "transport-mkcp")]
    pub(super) fn enable_mkcp_half_close(&mut self) {
        // The first mKCP CLOSE stops the opposite sender, including bytes
        // still queued in its pipe. A VMess terminal closes just one direction.
        self.defer_carrier = self.encoder.has_terminal_frame();
    }

    #[cfg(any(feature = "transport-ws", feature = "transport-mkcp"))]
    pub(super) async fn retire_stream(
        &mut self,
        session: &weneed_reality_server_flight::CancellationToken,
        account: &weneed_reality_server_flight::CancellationToken,
    ) -> Result<bool, crate::SocksSessionError> {
        use tokio::io::AsyncWriteExt as _;

        if !self.defer_carrier {
            return Ok(true);
        }
        let close = async {
            #[cfg(feature = "transport-mkcp")]
            if let ResponseEnd::MkcpTls(retirement) = &self.response_end {
                retirement.arm();
                return tokio::time::timeout(std::time::Duration::from_secs(5), self.inner.shutdown())
                    .await
                    .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))?;
            }
            self.inner.shutdown().await
        };
        tokio::select! {
            biased;
            () = session.cancelled() => Ok(false),
            () = account.cancelled() => Ok(false),
            closed = close => closed.map(|()| true).map_err(|error| {
                crate::SocksSessionError::RelayIo {
                    direction: crate::SocksRelayDirection::Downlink,
                    operation: crate::SocksRelayOperation::HalfClose,
                    kind: error.kind(),
                }
            }),
        }
    }

    fn poll_flush_pending(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.drain.check()?;
        let result = self.poll_response(cx);
        self.drain.finish(cx, result)
    }

    fn poll_response(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.pending_offset < self.pending.len() {
            let Some(remaining) = self.pending.get(self.pending_offset..) else {
                break;
            };
            let n = ready!(Pin::new(&mut self.inner).poll_write(cx, remaining))?;
            if n == 0 {
                return Poll::Ready(Err(io::Error::from(io::ErrorKind::WriteZero)));
            }
            self.pending_offset += n;
            self.needs_inner_flush = true;
        }
        if !self.pending.is_empty() {
            self.pending.clear();
            self.pending_offset = 0;
        }
        if self.needs_inner_flush {
            ready!(Pin::new(&mut self.inner).poll_flush(cx))?;
            self.needs_inner_flush = false;
        }
        self.buffered_body = false;
        Poll::Ready(Ok(()))
    }

    #[cfg(feature = "udp-relay")]
    pub(super) async fn flush_header(&mut self) -> Result<(), crate::SocksSessionError> {
        self.flush_pending().await.map_err(|error| {
            crate::SocksSessionError::Dispatch(crate::TcpDispatchError::SessionPreparation {
                kind: error.kind(),
            })
        })
    }

    #[cfg(feature = "udp-relay")]
    pub(super) async fn flush_pending(&mut self) -> io::Result<()> {
        std::future::poll_fn(|cx| self.poll_flush_pending(cx)).await
    }

    #[cfg(feature = "udp-relay")]
    pub(super) async fn write_packet(&mut self, pkt: &[u8]) -> io::Result<crate::framed_udp::Delivery> {
        use crate::framed_udp::Delivery;
        self.flush_pending().await?;
        match self.encoder.encode_packet(pkt) {
            Ok(encoded) if encoded.is_empty() => Ok(Delivery::Rejected),
            Ok(encoded) => {
                // Retain the encoded frame and its accepted offset across suspension.
                self.pending = encoded;
                self.flush_pending().await?;
                self.pending = Vec::new();
                Ok(Delivery::Sent)
            }
            Err(VmessError::PacketTooLarge { .. }) => Ok(Delivery::Rejected),
            Err(e) => Err(io::Error::new(io::ErrorKind::InvalidData, e)),
        }
    }
}

impl<W: AsyncWrite + Unpin> AsyncWrite for VmessServerWriteHalf<W> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        // The header may have failed before its first byte advanced the
        // cursor. Never advance the encoder after a terminal drain error.
        self.drain.check()?;
        // An untouched response header may share the first application
        // write. A previously encoded body must drain before accepting more.
        if self.buffered_body || self.pending_offset > 0 || self.needs_inner_flush {
            ready!(self.poll_flush_pending(cx))?;
        }
        let limit = self.encoder.stream_batch_limit(self.carrier_chunk, self.pending.len());
        let take = buf.len().min(limit);
        let chunk = buf
            .get(..take)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid write slice"))?;
        let encoded = self
            .encoder
            .encode_stream(chunk)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        self.pending.extend_from_slice(&encoded);
        self.buffered_body = true;
        if let Poll::Ready(Err(error)) = self.poll_flush_pending(cx) {
            self.drain.defer(error);
        }
        Poll::Ready(Ok(take))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_flush_pending(cx))?;
        let result = Pin::new(&mut self.inner).poll_flush(cx);
        self.drain.finish(cx, result)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_flush_pending(cx))?;
        // The response header and any accepted payload must drain first.
        // A received Close prevents admission of a new terminal frame only.
        if !self.encoder.is_terminated() && self.response_end.accepts_terminal() {
            #[cfg(feature = "transport-ws")]
            if self.defer_carrier
                && let ResponseEnd::WebSocket(peer) = &self.response_end
                && let Some(order) = peer.deadlines()
            {
                order.sending_terminal();
            }
            let eof = self
                .encoder
                .finish()
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            if !eof.is_empty() {
                self.pending = eof;
                self.pending_offset = 0;
            }
        }
        ready!(self.as_mut().poll_flush(cx))?;
        #[cfg(any(feature = "transport-ws", feature = "transport-mkcp"))]
        if self.defer_carrier && self.encoder.is_terminated() {
            return Poll::Ready(Ok(()));
        }
        let result = Pin::new(&mut self.inner)
            .poll_shutdown(cx)
            .map_err(weneed_platform_net::buffered_write::terminal_io_error);
        self.drain.finish(cx, result)
    }
}

#[cfg(all(test, feature = "udp-relay"))]
mod tests {
    use super::*;
    use crate::framed_udp::DatagramControl;
    use crate::{SocksSessionError, TcpDispatchError};
    use std::future::{Future as _, poll_fn};
    use std::time::{Duration, Instant};
    use tokio::io::AsyncReadExt as _;
    use weneed_reality_server_flight::CancellationToken;
    use weneed_vmess_wire::{BodyOptions, Command, ParsedServerRequest, Security, ServerSession};

    fn request() -> ParsedServerRequest {
        let opts = BodyOptions {
            global_padding: false,
            ..BodyOptions::default()
        };
        ParsedServerRequest {
            request_key: [0x31; 16],
            request_iv: [0x43; 16],
            response_header_v: 0x42,
            wire_option: opts.to_wire_option(),
            security: Security::Aes128Gcm,
            command: Command::Udp,
            destination: None,
            body_options: opts,
        }
    }

    #[tokio::test]
    async fn response_header_and_first_payload_fit_one_carrier_write() {
        use tokio::io::AsyncWriteExt as _;

        let mut setup = request();
        setup.command = Command::Tcp;
        let (header, _, encoder) = ServerSession::into_parts(&setup).expect("valid response");
        let mut writer = VmessServerWriteHalf::new(Vec::new(), encoder, header, ResponseEnd::Stream);
        let input = [0x63; 16 * 1024];
        let budget = writer.downlink_budget();
        assert_eq!(budget.preferred(), Some(16_348));
        let accepted = writer.write(&input).await.expect("initial response");
        assert_eq!(accepted, 16_310);
        assert_eq!(writer.inner.len(), 16 * 1024);
        let next = writer.write(&input).await.expect("steady response");
        assert_eq!(next, 16_348);
        assert_eq!(writer.inner.len(), 2 * 16 * 1024);
    }

    #[tokio::test]
    async fn an_expired_header_or_revoked_session_cannot_write_more_bytes() {
        for partially_sent in [false, true] {
            let (header, _, encoder) =
                ServerSession::into_parts(&request()).expect("valid response");
            let capacity = if partially_sent { 3 } else { header.len() };
            let (io, mut peer) = tokio::io::duplex(capacity);
            let mut writer =
                VmessServerWriteHalf::new(io, encoder, header.clone(), ResponseEnd::Stream);
            let token = CancellationToken::new();
            let account = CancellationToken::new();
            let guard = DatagramControl::new(&token, Some(&account), &token, None);
            if partially_sent {
                let mut send = Box::pin(
                    guard.establish(writer.flush_header(), Instant::now() + Duration::from_secs(60)),
                );
                poll_fn(|cx| {
                    assert!(send.as_mut().poll(cx).is_pending());
                    Poll::Ready(())
                })
                .await;
                account.cancel();
                assert!(send.await.expect("account revocation").is_none());
                assert!(
                    !guard
                        .finish(tokio::io::AsyncWriteExt::shutdown(&mut writer), None)
                        .await
                        .expect("abort pending header")
                );
            } else {
                assert!(matches!(
                    guard.establish(writer.flush_header(), Instant::now()).await,
                    Err(SocksSessionError::Dispatch(
                        TcpDispatchError::DeadlineExceeded
                    ))
                ));
            }
            drop(writer);
            let mut wire = Vec::new();
            peer.read_to_end(&mut wire)
                .await
                .expect("released transport");
            assert_eq!(wire, &header[..if partially_sent { 3 } else { 0 }]);
        }
    }

    #[tokio::test]
    async fn ownership_regression_vmess_interrupted_write_and_flush() {
        use tokio::io::AsyncWriteExt as _;
        use weneed_platform_net::test_support::WriteFault;
        let mut request = request();
        request.command = Command::Tcp;
        for stream in [
            WriteFault::after(3, io::ErrorKind::Interrupted),
            WriteFault::on_flush(io::ErrorKind::Interrupted),
        ] {
            let (header, _, encoder) = ServerSession::into_parts(&request).expect("response");
            let (mut expected, _, mut reference) =
                ServerSession::into_parts(&request).expect("reference");
            expected.extend(reference.encode_stream(b"first").expect("first"));
            expected.extend(reference.encode_stream(b"!").expect("next"));
            let mut writer = VmessServerWriteHalf::new(stream, encoder, header, ResponseEnd::Stream);
            writer.write_all(b"first").await.expect("first payload");
            writer.write_all(b"!").await.expect("next payload");
            writer.flush().await.expect("flush");
            assert_eq!(writer.inner.bytes, expected);
        }
    }

    #[tokio::test]
    async fn failed_header_at_offset_zero_never_accepts_a_subsequent_body() {
        use tokio::io::AsyncWriteExt as _;
        use weneed_platform_net::test_support::WriteFault;
        let mut request = request();
        request.command = Command::Tcp;
        let (header, _, encoder) = ServerSession::into_parts(&request).expect("response");
        let inner = WriteFault::after(0, io::ErrorKind::ConnectionReset);
        let mut writer = VmessServerWriteHalf::new(inner, encoder, header.clone(), ResponseEnd::Stream);
        assert_eq!(writer.flush().await.expect_err("first header write").kind(), io::ErrorKind::ConnectionReset);
        assert_eq!(writer.write(&[]).await.expect("empty"), 0);
        assert_eq!(writer.write(b"never accepted").await.expect_err("terminal header").kind(), io::ErrorKind::ConnectionReset);
        assert_eq!(writer.shutdown().await.expect_err("terminal close").kind(), io::ErrorKind::ConnectionReset);
        assert_eq!(writer.pending, header);
        assert!(!writer.buffered_body);
        assert_eq!(writer.inner.bytes.as_slice(), b"");
    }

    #[tokio::test]
    async fn failed_idle_carrier_flush_is_terminal_for_vmess() {
        use tokio::io::AsyncWriteExt as _;
        use weneed_platform_net::test_support::WriteFault;
        let mut request = request();
        request.command = Command::Tcp;
        let (header, _, encoder) = ServerSession::into_parts(&request).expect("response");
        let mut writer = VmessServerWriteHalf::new(WriteFault::default(), encoder, header, ResponseEnd::Stream);
        writer.flush().await.expect("header");
        writer.inner = WriteFault::on_flush(io::ErrorKind::BrokenPipe);
        assert_eq!(writer.flush().await.expect_err("carrier").kind(), io::ErrorKind::BrokenPipe);
        assert_eq!(writer.flush().await.expect_err("repeat").kind(), io::ErrorKind::BrokenPipe);
        assert!(writer.write(b"late").await.is_err());
        assert_eq!(writer.inner.bytes.as_slice(), b"");
    }

    #[tokio::test]
    async fn ownership_regression_hard_error_is_reported_after_admission() {
        use tokio::io::AsyncWriteExt as _;
        use weneed_platform_net::test_support::WriteFault;
        let mut request = request();
        request.command = Command::Tcp;
        let (header, _, encoder) = ServerSession::into_parts(&request).expect("response");
        let inner = WriteFault::after(3, io::ErrorKind::ConnectionReset);
        let mut writer = VmessServerWriteHalf::new(inner, encoder, header, ResponseEnd::Stream);
        assert_eq!(writer.write(b"first").await.expect("owned body"), 5);
        let error = writer.flush().await.expect_err("deferred error");
        assert_eq!(error.kind(), io::ErrorKind::ConnectionReset);
        assert!(writer.write(b"other").await.is_err());
        assert!(writer.shutdown().await.is_err());
        assert_eq!(writer.inner.bytes.len(), 3);
    }

    #[tokio::test]
    async fn buffered_response_accounts_each_new_stream_write_once() {
        use tokio::io::AsyncWriteExt as _;
        let mut request = request();
        request.command = Command::Tcp;
        let (header, _, encoder) = ServerSession::into_parts(&request).expect("response");
        let (mut expected, _, mut reference) = ServerSession::into_parts(&request).expect("reference");
        expected.extend(reference.encode_stream(b"first").expect("first"));
        expected.extend(reference.encode_stream(b"!").expect("next"));
        let (stream, mut peer) = tokio::io::duplex(3);
        let mut writer = VmessServerWriteHalf::new(stream, encoder, header, ResponseEnd::Stream);
        poll_fn(|cx| {
            assert!(matches!(Pin::new(&mut writer).poll_write(cx, b"first"), Poll::Ready(Ok(5))));
            assert!(Pin::new(&mut writer).poll_write(cx, b"cancelled").is_pending());
            Poll::Ready(())
        }).await;
        let send = async move {
            assert_eq!(writer.write(b"!").await.expect("new payload"), 1);
            writer.flush().await.expect("flush");
        };
        let read = async {
            let mut actual = Vec::new();
            peer.read_to_end(&mut actual).await.expect("read");
            assert_eq!(actual, expected);
        };
        tokio::time::timeout(Duration::from_secs(20), async {
            tokio::join!(send, read);
        }).await.expect("header and both bodies must drain");
    }

    #[tokio::test]
    async fn a_local_datagram_refusal_neither_emits_a_frame_nor_consumes_the_writer() {
        use crate::framed_udp::Delivery;
        let (header, _, encoder) = ServerSession::into_parts(&request()).expect("session");
        let mut writer = VmessServerWriteHalf::new(Vec::new(), encoder, header, ResponseEnd::Stream);
        writer.flush_pending().await.expect("response head");
        let before = writer.inner.len();
        let remote = "[2001:db8::1]:53".parse().expect("address");
        let oversized = weneed_vmess_wire::encode_packet_addr(remote, &vec![1; 65_507]);
        for packet in [&[][..], oversized.as_slice()] {
            assert_eq!(writer.write_packet(packet).await.expect("local refusal"), Delivery::Rejected);
            assert_eq!(writer.inner.len(), before);
        }
        assert_eq!(writer.write_packet(b"next").await.expect("valid datagram"), Delivery::Sent);
        assert!(writer.inner.len() > before);
    }

    #[tokio::test]
    async fn interrupted_datagram_write_keeps_only_the_unsent_suffix() {
        let request = request();
        for in_payload in [false, true] {
            let (header, _, encoder) =
                ServerSession::into_parts(&request).expect("response writer");
            let (mut expected, _, mut reference) =
                ServerSession::into_parts(&request).expect("reference response");
            let capacity = if in_payload { header.len() + 3 } else { 3 };
            let (io, mut peer) = tokio::io::duplex(capacity);
            let mut writer = VmessServerWriteHalf::new(io, encoder, header, ResponseEnd::Stream);
            // Force a partial header or packet write, then drop the pending operation.
            let mut first = Box::pin(writer.write_packet(b"first"));
            poll_fn(|cx| {
                assert!(first.as_mut().poll(cx).is_pending());
                Poll::Ready(())
            })
            .await;
            drop(first);
            if in_payload {
                expected.extend(reference.encode_packet(b"first").expect("first frame"));
            }
            expected.extend(reference.encode_packet(b"second").expect("second frame"));
            let mut received = Vec::new();
            tokio::time::timeout(Duration::from_secs(30), async {
                let write = async move {
                    writer.write_packet(b"second").await.expect("resume writer");
                    drop(writer);
                };
                let read = async {
                    peer.read_to_end(&mut received)
                        .await
                        .expect("read response");
                };
                tokio::join!(write, read);
            })
            .await
            .expect("drain response");
            assert_eq!(
                received, expected,
                "wrong wire suffix, in_payload={in_payload}"
            );
        }
    }
}
