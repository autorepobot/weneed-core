// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Async Morph TCP carrier stream (`MorphTcpStream<IO>`) and Portal Morph TCP
//! two-phase replay, silent-hold, and `SO_LINGER=0` authentication acceptor.

use std::io;
use std::net::IpAddr;
use std::pin::Pin;
use std::task::{Context, Poll, ready};
use std::time::{Duration, Instant};

use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use weneed_nowhere_wire::auth::{
    AUTH_FRAME_LEN, AuthKeys, AuthRole, AuthTransport, EXPORTER_LABEL, EXPORTER_LEN,
};
use weneed_nowhere_wire::morph::{
    MORPH_TCP_CLIENT_HEADER_LEN, MORPH_TCP_NONCE_LEN, MORPH_TCP_PRELUDE_LEN, MorphCipher,
    MorphGrade, MorphKeys, MorphReplayRegistry, MorphTcpCodec, verify_and_decode_tcp_prelude,
};
use weneed_platform_net::listener_socket::InboundStreamIo;
use weneed_platform_net::prefixed_io::PrefixedIo;
use weneed_reality_server_flight::CancellationToken;
use weneed_stream_transport::reality_async::RustlsAsyncStream;
use weneed_tls_certs::raw_tls_config::{
    PreparedServerTls, enter_tls_handshake_addrs, refresh_server_config_ech_for_hello,
};
use weneed_tls_certs::tls_client_auth::ClientCertificateAdmission;
use zeroize::Zeroizing;

const MAX_STAGE_WRITE_CHUNK: usize = 32 * 1024;
const MAX_RETAINED_WRITE_CAPACITY: usize = 64 * 1024;
const MAX_CLIENT_HELLO_BYTES: usize = 64 * 1024;

/// Async byte stream applying directional `MorphTcpCodec` stream masking beneath TLS 1.3.
///
/// Outgoing masked bytes (and the client's initial 76-byte `Prelude || Nonce` bootstrap
/// header) are staged in `pending_write` before flushing to `io`, guaranteeing that partial
/// OS socket writes or `Poll::Pending` backpressure never double-mask or desynchronize
/// stream cipher offsets.
pub(super) struct MorphTcpStream<IO> {
    io: IO,
    reader: MorphTcpCodec,
    writer: MorphTcpCodec,
    pending_write: Vec<u8>,
    pending_offset: usize,
}

impl<IO> MorphTcpStream<IO> {
    #[must_use]
    pub(super) fn new_client(
        io: IO,
        grade: MorphGrade,
        cipher: MorphCipher,
        keys: &MorphKeys,
        bootstrap_header: &[u8; MORPH_TCP_CLIENT_HEADER_LEN],
        nonce: &[u8; MORPH_TCP_NONCE_LEN],
    ) -> Self {
        let mut pending_write = Vec::with_capacity(MAX_STAGE_WRITE_CHUNK);
        pending_write.extend_from_slice(bootstrap_header);
        Self {
            io,
            reader: MorphTcpCodec::new_receiver(grade, cipher, keys.tcp_s2c(), nonce),
            writer: MorphTcpCodec::new_sender(grade, cipher, keys.tcp_c2s(), nonce),
            pending_write,
            pending_offset: 0,
        }
    }

    #[must_use]
    pub(super) fn new_server(
        io: IO,
        grade: MorphGrade,
        cipher: MorphCipher,
        keys: &MorphKeys,
        nonce: &[u8; MORPH_TCP_NONCE_LEN],
    ) -> Self {
        Self {
            io,
            reader: MorphTcpCodec::new_receiver(grade, cipher, keys.tcp_c2s(), nonce),
            writer: MorphTcpCodec::new_sender(grade, cipher, keys.tcp_s2c(), nonce),
            pending_write: Vec::new(),
            pending_offset: 0,
        }
    }

    pub(super) const fn inner_ref(&self) -> &IO {
        &self.io
    }
}

impl<IO: AsyncWrite + Unpin> MorphTcpStream<IO> {
    fn poll_drain_pending(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.pending_offset < self.pending_write.len() {
            let Some(remaining) = self.pending_write.get(self.pending_offset..) else {
                break;
            };
            let written = ready!(Pin::new(&mut self.io).poll_write(cx, remaining))?;
            if written == 0 {
                return Poll::Ready(Err(io::Error::from(io::ErrorKind::WriteZero)));
            }
            self.pending_offset = self.pending_offset.saturating_add(written);
        }
        self.pending_write.clear();
        self.pending_offset = 0;
        if self.pending_write.capacity() > MAX_RETAINED_WRITE_CAPACITY {
            self.pending_write.shrink_to(MAX_STAGE_WRITE_CHUNK);
        }
        Poll::Ready(Ok(()))
    }
}

impl<IO: AsyncRead + Unpin> AsyncRead for MorphTcpStream<IO> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let before = output.filled().len();
        ready!(Pin::new(&mut this.io).poll_read(cx, output))?;
        let filled = output.filled_mut();
        if let Some(chunk) = filled.get_mut(before..)
            && !chunk.is_empty()
        {
            this.reader
                .transform_in_place(chunk)
                .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
        }
        Poll::Ready(Ok(()))
    }
}

impl<IO: AsyncWrite + Unpin> AsyncWrite for MorphTcpStream<IO> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        if input.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let this = self.get_mut();
        ready!(this.poll_drain_pending(cx))?;

        let take = input.len().min(MAX_STAGE_WRITE_CHUNK);
        let Some(slice) = input.get(..take) else {
            return Poll::Ready(Err(io::Error::from(io::ErrorKind::InvalidInput)));
        };
        this.pending_write.extend_from_slice(slice);
        if let Err(err) = this.writer.transform_in_place(&mut this.pending_write) {
            this.pending_write.clear();
            this.pending_offset = 0;
            return Poll::Ready(Err(io::Error::other(err)));
        }
        if let Poll::Ready(Err(err)) = this.poll_drain_pending(cx) {
            return Poll::Ready(Err(err));
        }
        Poll::Ready(Ok(take))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_drain_pending(cx))?;
        Pin::new(&mut this.io).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_drain_pending(cx))?;
        Pin::new(&mut this.io).poll_shutdown(cx)
    }
}

pub(super) type AcceptedMorphServerStream =
    RustlsAsyncStream<rustls::ServerConnection, MorphTcpStream<PrefixedIo<InboundStreamIo>>>;

pub(super) struct MorphServerAcceptParams<'a> {
    pub tls: &'a PreparedServerTls,
    pub reject_unknown_sni: bool,
    pub grade: MorphGrade,
    pub cipher: MorphCipher,
    pub morph_keys: &'a MorphKeys,
    pub auth_keys: &'a AuthKeys,
    pub replay: &'a MorphReplayRegistry,
    pub allow_egress: bool,
    pub peer_ip: Option<IpAddr>,
    pub local_ip: Option<IpAddr>,
    pub handshake_deadline: Instant,
    pub cancel: &'a CancellationToken,
}

fn enable_zero_linger(socket: &InboundStreamIo) -> io::Result<()> {
    if let InboundStreamIo::Tcp(tcp) = socket {
        socket2::SockRef::from(tcp).set_linger(Some(Duration::ZERO))?;
    }
    Ok(())
}

fn restore_normal_linger(prefixed: &PrefixedIo<InboundStreamIo>) -> io::Result<()> {
    if let InboundStreamIo::Tcp(tcp) = &prefixed.io {
        socket2::SockRef::from(tcp).set_linger(None)?;
    }
    Ok(())
}

async fn hold_silently_until_deadline(deadline: Instant, cancel: &CancellationToken) {
    if cancel.is_cancelled() || Instant::now() >= deadline {
        return;
    }
    tokio::select! {
        biased;
        () = cancel.cancelled() => {}
        () = tokio::time::sleep_until(deadline.into()) => {}
    }
}

async fn run_before_deadline<T, F>(
    future: F,
    deadline: Instant,
    cancel: &CancellationToken,
) -> io::Result<T>
where
    F: std::future::Future<Output = io::Result<T>>,
{
    if cancel.is_cancelled() {
        return Err(io::Error::from(io::ErrorKind::Interrupted));
    }
    if Instant::now() >= deadline {
        return Err(io::Error::from(io::ErrorKind::TimedOut));
    }
    tokio::select! {
        biased;
        () = cancel.cancelled() => Err(io::Error::from(io::ErrorKind::Interrupted)),
        () = tokio::time::sleep_until(deadline.into()) => Err(io::Error::from(io::ErrorKind::TimedOut)),
        res = future => res,
    }
}

async fn read_and_verify_bootstrap(
    io: &mut PrefixedIo<InboundStreamIo>,
    params: &MorphServerAcceptParams<'_>,
) -> io::Result<([u8; MORPH_TCP_NONCE_LEN], u64, u64)> {
    let mut header = [0u8; MORPH_TCP_CLIENT_HEADER_LEN];
    if let Err(err) = run_before_deadline(
        io.read_exact(&mut header),
        params.handshake_deadline,
        params.cancel,
    )
    .await
    {
        if err.kind() == io::ErrorKind::UnexpectedEof {
            hold_silently_until_deadline(params.handshake_deadline, params.cancel).await;
        }
        return Err(err);
    }

    let mut prelude = [0u8; MORPH_TCP_PRELUDE_LEN];
    prelude.copy_from_slice(&header[..MORPH_TCP_PRELUDE_LEN]);
    let mut nonce = [0u8; MORPH_TCP_NONCE_LEN];
    nonce.copy_from_slice(&header[MORPH_TCP_PRELUDE_LEN..]);

    let Ok((identity, counter)) =
        verify_and_decode_tcp_prelude(&prelude, &nonce, params.morph_keys)
    else {
        hold_silently_until_deadline(params.handshake_deadline, params.cancel).await;
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "invalid Morph TCP prelude",
        ));
    };

    if params.replay.precheck(identity, counter).is_err() {
        hold_silently_until_deadline(params.handshake_deadline, params.cancel).await;
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "replayed Morph TCP prelude counter",
        ));
    }

    Ok((nonce, identity, counter))
}

async fn accept_client_hello_and_commit(
    morph_io: &mut MorphTcpStream<PrefixedIo<InboundStreamIo>>,
    identity: u64,
    counter: u64,
    params: &MorphServerAcceptParams<'_>,
) -> io::Result<(rustls::server::Accepted, Option<Vec<u8>>)> {
    let mut acceptor = rustls::server::Acceptor::default();
    let mut recorded_hello = params
        .tls
        .config
        .ech_config
        .is_some()
        .then(|| Vec::with_capacity(2048));
    let mut total_read = 0usize;
    let mut buf = [0u8; 4096];

    let accepted = loop {
        let n = match run_before_deadline(
            morph_io.read(&mut buf),
            params.handshake_deadline,
            params.cancel,
        )
        .await
        {
            Ok(0) => {
                hold_silently_until_deadline(params.handshake_deadline, params.cancel).await;
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "EOF reading Morph TLS ClientHello",
                ));
            }
            Ok(n) => n,
            Err(err) => {
                if err.kind() == io::ErrorKind::InvalidData
                    || err.kind() == io::ErrorKind::UnexpectedEof
                {
                    hold_silently_until_deadline(params.handshake_deadline, params.cancel).await;
                }
                return Err(err);
            }
        };

        total_read = total_read.saturating_add(n);
        if total_read > MAX_CLIENT_HELLO_BYTES {
            hold_silently_until_deadline(params.handshake_deadline, params.cancel).await;
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Morph TLS ClientHello exceeds 64 KiB",
            ));
        }
        let Some(chunk) = buf.get(..n) else {
            return Err(io::Error::from(io::ErrorKind::InvalidData));
        };
        if let Some(raw) = recorded_hello.as_mut() {
            raw.extend_from_slice(chunk);
        }

        let mut cursor = io::Cursor::new(chunk);
        let chunk_len = u64::try_from(chunk.len()).unwrap_or(u64::MAX);
        while cursor.position() < chunk_len {
            if let Err(err) = acceptor.read_tls(&mut cursor) {
                hold_silently_until_deadline(params.handshake_deadline, params.cancel).await;
                return Err(io::Error::new(io::ErrorKind::InvalidData, err));
            }
        }
        match acceptor.accept() {
            Ok(Some(accepted)) => break accepted,
            Ok(None) => {}
            Err((err, _suppressed_alert)) => {
                hold_silently_until_deadline(params.handshake_deadline, params.cancel).await;
                return Err(io::Error::new(io::ErrorKind::InvalidData, err));
            }
        }
    };

    if params.cancel.is_cancelled() {
        return Err(io::Error::from(io::ErrorKind::Interrupted));
    }
    if Instant::now() >= params.handshake_deadline {
        return Err(io::Error::from(io::ErrorKind::TimedOut));
    }
    if params.replay.recheck_and_commit(identity, counter).is_err() {
        hold_silently_until_deadline(params.handshake_deadline, params.cancel).await;
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Morph TCP replay commit rejected",
        ));
    }

    Ok((accepted, recorded_hello))
}

fn build_server_connection(
    accepted: rustls::server::Accepted,
    recorded_hello: Option<Vec<u8>>,
    params: &MorphServerAcceptParams<'_>,
) -> io::Result<rustls::ServerConnection> {
    let active_cfg =
        refresh_server_config_ech_for_hello(&params.tls.config, recorded_hello.as_deref());
    let mut connection = if let Some(raw_hello) = recorded_hello {
        drop(accepted);
        let mut conn = rustls::ServerConnection::new(active_cfg)
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
        let mut cursor = io::Cursor::new(raw_hello.as_slice());
        let raw_len = u64::try_from(raw_hello.len()).unwrap_or(u64::MAX);
        while cursor.position() < raw_len {
            let read_n = conn
                .read_tls(&mut cursor)
                .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
            {
                let _guard = enter_tls_handshake_addrs(params.peer_ip, params.local_ip);
                conn.process_new_packets()
                    .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
            }
            if read_n == 0 {
                break;
            }
        }
        conn
    } else {
        let _guard = enter_tls_handshake_addrs(params.peer_ip, params.local_ip);
        accepted
            .into_connection(active_cfg)
            .map_err(|(err, _alert)| io::Error::new(io::ErrorKind::InvalidData, err))?
    };
    connection.set_buffer_limit(Some(64 * 1024));
    Ok(connection)
}

/// Executes the complete Portal Morph TCP security lifecycle:
/// `SO_LINGER=0` -> 76B `Prelude || Nonce` -> constant-time Prelude Tag + replay `precheck`
/// -> silent-alert `rustls::server::Acceptor` -> atomic `recheck_and_commit` -> TLS 1.3 +
/// `nw3` ALPN + SNI + mTLS + 32B Exporter + 16B `AuthFrame` -> deadline-checked `set_linger(None)`.
pub(super) async fn accept_morph_server_tls(
    socket: InboundStreamIo,
    prefix: Vec<u8>,
    params: &MorphServerAcceptParams<'_>,
) -> io::Result<(
    AcceptedMorphServerStream,
    ClientCertificateAdmission,
    AuthRole,
)> {
    enable_zero_linger(&socket)?;
    let mut prefixed = PrefixedIo {
        io: socket,
        prefix: Bytes::from(prefix),
    };
    let (nonce, identity, counter) = read_and_verify_bootstrap(&mut prefixed, params).await?;

    let mut morph_io = MorphTcpStream::new_server(
        prefixed,
        params.grade,
        params.cipher,
        params.morph_keys,
        &nonce,
    );
    let (accepted, recorded_hello) =
        accept_client_hello_and_commit(&mut morph_io, identity, counter, params).await?;
    let connection = build_server_connection(accepted, recorded_hello, params)?;

    // `with_vision_flow(true)` guarantees kernel kTLS is never activated over MorphTcpStream.
    let mut stream = RustlsAsyncStream::new(morph_io, connection)
        .with_handshake_addrs(params.peer_ip, params.local_ip)
        .with_vision_flow(true);
    run_before_deadline(
        stream.complete_server_handshake(),
        params.handshake_deadline,
        params.cancel,
    )
    .await?;

    if stream.negotiated_server_alpn() != Some(&b"nw3"[..])
        || stream.negotiated_protocol_version() != Some(rustls::ProtocolVersion::TLSv1_3)
        || (params.reject_unknown_sni
            && !crate::tls_bridge::sni_or_local_ip_matches_cert(
                params.tls,
                stream.requested_server_name(),
                params.local_ip,
            ))
    {
        return Err(io::Error::from(io::ErrorKind::PermissionDenied));
    }

    let admission = params
        .tls
        .client_admission(stream.peer_certificates())
        .map_err(|_| io::Error::from(io::ErrorKind::PermissionDenied))?;
    if !admission.allows_request() {
        return Err(io::Error::from(io::ErrorKind::PermissionDenied));
    }

    let mut exporter = Zeroizing::new([0u8; EXPORTER_LEN]);
    stream.export_keying_material(&mut exporter[..], EXPORTER_LABEL, b"")?;

    let mut tag = [0u8; AUTH_FRAME_LEN];
    run_before_deadline(
        stream.read_exact(&mut tag),
        params.handshake_deadline,
        params.cancel,
    )
    .await?;
    let role = params
        .auth_keys
        .authenticate_frame(&tag, AuthTransport::Tls, &exporter, params.allow_egress)
        .map_err(|_| io::Error::from(io::ErrorKind::PermissionDenied))?;

    if params.cancel.is_cancelled() {
        return Err(io::Error::from(io::ErrorKind::Interrupted));
    }
    if Instant::now() >= params.handshake_deadline {
        return Err(io::Error::from(io::ErrorKind::TimedOut));
    }
    restore_normal_linger(stream.inner_ref().inner_ref())?;
    if params.cancel.is_cancelled() {
        return Err(io::Error::from(io::ErrorKind::Interrupted));
    }
    if Instant::now() >= params.handshake_deadline {
        return Err(io::Error::from(io::ErrorKind::TimedOut));
    }

    Ok((stream, admission, role))
}
