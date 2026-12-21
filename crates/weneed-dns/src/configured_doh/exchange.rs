// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::error::Error;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use base64ct::{Base64UrlUnpadded, Encoding};
use bytes::Bytes;
use http::header::{
    ACCEPT, ACCEPT_ENCODING, AGE, CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_TYPE,
    TRANSFER_ENCODING, USER_AGENT,
};
use http::{HeaderMap, HeaderValue, Method, Request, StatusCode, Version};
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{oneshot, watch};
use weneed_reality_server_flight::CancellationToken;

use crate::h2_peer_settings::FirstServerSettingsIo;
use crate::platform_network::OutboundSocket;
use crate::tls_stream::DnsTlsStream as RustlsAsyncStream;
use crate::{PlatformNetwork, PlatformNetworkError, PlatformNetworkPurpose};

use super::endpoint::{
    DNS_MEDIA_TYPE, DohFailure, DohHttpResponse, MAX_DOH_HEADER_LIST_BYTES, MAX_DOH_REQUEST_BYTES,
    MAX_DOH_RESPONSE_BYTES, PreparedDohEndpoint,
};
use super::pool::{
    AbortOnDropDriver, DohConnection, DohDriverTerminal, DohEstablishError, DohHttp1Socket,
    DohRequestProfile, InitialH2Progress, NegotiatedConnection,
};

pub(super) fn lock_recover<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

pub(super) struct DohEstablishContext<'a> {
    pub(super) client_config: Option<Arc<ClientConfig>>,
    pub(super) tls_meta: Option<&'a crate::raw_tls_config::ClientTlsSessionTemplate>,
    pub(super) server_name: ServerName<'static>,
    pub(super) require_tls13: bool,
    pub(super) allow_http1: bool,
    pub(super) routed_endpoint: SocketAddr,
    pub(super) deadline: Instant,
    pub(super) cancellation: watch::Receiver<bool>,
    pub(super) platform: &'a PlatformNetwork,
    pub(super) network_cancellation: &'a CancellationToken,
    pub(super) scope: Option<crate::ResolverScope>,
    pub(super) ech: Option<&'a crate::ech_client::PreparedClientEch>,
}

pub struct DohSocketContext<'a> {
    pub deadline: Instant,
    pub cancellation: watch::Receiver<bool>,
    pub platform: &'a PlatformNetwork,
    pub scope: Option<crate::ResolverScope>,
    pub path_lease: Option<crate::PathLease>,
}

impl DohSocketContext<'_> {
    /// Executes `operation` while holding network-path and resolver-scope admission.
    ///
    /// # Errors
    ///
    /// Returns [`DohFailure`] if path admission or resolver scope validation rejects the call.
    pub fn admit<T>(&self, operation: impl FnOnce() -> T) -> Result<T, DohFailure> {
        with_path_admission(self.platform, self.path_lease.as_ref(), self.scope, operation)
    }

    /// Runs `operation` bounded by deadline, cancellation, and path-scope admission.
    ///
    /// # Errors
    ///
    /// Returns [`DohFailure`] if cancelled, timed out, or invalidated by a network-scope change.
    pub async fn run<F, T>(&self, operation: F) -> Result<T, DohFailure>
    where
        F: std::future::Future<Output = T>,
    {
        await_with_path(operation, self.deadline, self.cancellation.clone(), self.platform,
            self.path_lease.as_ref(), self.scope).await
    }

    /// Completes a TLS client handshake and validates negotiated ALPN and protocol version.
    ///
    /// # Errors
    ///
    /// Returns [`DohFailure::Tls`], [`DohFailure::Alpn`], or a budget/scope [`DohFailure`]
    /// if the handshake, ALPN check, or TLS 1.3 requirement fails.
    pub async fn authenticate(
        &self,
        socket: weneed_platform_net::anti_dpi::MaybeAntiDpiTcpStream,
        config: Arc<ClientConfig>,
        server_name: ServerName<'static>,
        require_tls13: bool,
        allowed_alpn: &[&[u8]],
    ) -> Result<
        RustlsAsyncStream<ClientConnection, weneed_platform_net::anti_dpi::MaybeAntiDpiTcpStream>,
        DohFailure,
    > {
        let connection =
            ClientConnection::new(Arc::clone(&config), server_name).map_err(|_| DohFailure::Tls)?;
        let mut stream =
            RustlsAsyncStream::new(socket, connection).with_client_config_ktls(&config);
        self.run(stream.complete_client_handshake()).await?.map_err(|_| DohFailure::Tls)?;
        if stream.negotiated_alpn().is_none_or(|alpn| !allowed_alpn.contains(&alpn)) {
            return Err(DohFailure::Alpn);
        }
        if require_tls13 && stream.negotiated_protocol_version() != Some(rustls::ProtocolVersion::TLSv1_3) {
            return Err(DohFailure::Tls);
        }
        Ok(stream)
    }
}

pub(super) async fn dial_doh_tcp<'a>(
    routed_endpoint: SocketAddr,
    deadline: Instant,
    cancellation: watch::Receiver<bool>,
    platform: &'a PlatformNetwork,
    network_cancellation: &'a CancellationToken,
    scope: Option<crate::ResolverScope>,
) -> Result<
    (
        Option<crate::connection_budget::ConnectionPermit>,
        DohSocketContext<'a>,
        weneed_platform_net::anti_dpi::MaybeAntiDpiTcpStream,
    ),
    DohEstablishError,
> {
    let (socket, reservation, path_lease) =
        crate::config_driven_dns::connect_dns_tcp_with_network_selection(
            platform,
            PlatformNetworkPurpose::DohTcp,
            crate::config_driven_dns::DnsTcpConnectArgs {
                endpoint: routed_endpoint,
                bind_ip: None,
                deadline,
                network_cancellation,
                cancellation: cancellation.clone(),
                scope,
            },
        )
        .await
        .map_err(|error| DohEstablishError::before_connect(map_platform_failure(error)))?;
    let setup = DohSocketContext { deadline, cancellation, platform, scope, path_lease };
    Ok((reservation, setup, socket))
}

pub(super) async fn establish_connection(
    generation: u64,
    context: DohEstablishContext<'_>,
) -> Result<NegotiatedConnection<Arc<DohConnection>>, DohEstablishError> {
    let DohEstablishContext {
        client_config,
        tls_meta,
        server_name,
        require_tls13,
        allow_http1,
        routed_endpoint,
        deadline,
        cancellation,
        platform,
        network_cancellation,
        scope,
        ech,
    } = context;

    // The authenticated name and physical socket were prepared separately.
    if let Some(client_config) = client_config {
        let allowed_alpn: &[&[u8]] = if allow_http1 { &[b"h2", b"http/1.1"] } else { &[b"h2"] };
        let (tls, reservation, setup) = if let Some(ech) = ech {
            let attempt1 = ech
                .resolve_async(&client_config, deadline)
                .await
                .map_err(|_| DohEstablishError::before_connect(DohFailure::Tls))?;
            let (reservation, setup, socket) = dial_doh_tcp(
                routed_endpoint, deadline, cancellation.clone(), platform, network_cancellation, scope,
            ).await?;
            match setup.authenticate(socket, Arc::clone(&attempt1.config), server_name.clone(), require_tls13, allowed_alpn).await {
                Ok(tls) => {
                    attempt1.mark_authenticated();
                    (tls, reservation, setup)
                }
                Err(first_err) => {
                    if !*cancellation.borrow()
                        && Instant::now() < deadline
                        && let Some(retry_bytes) = attempt1.take_retry_configs()
                        && let Ok(attempt2) = ech.build_retry_attempt(&client_config, &retry_bytes, deadline)
                    {
                        drop(setup);
                        drop(reservation);
                        let (reservation2, setup2, socket2) = dial_doh_tcp(
                            routed_endpoint, deadline, cancellation.clone(), platform, network_cancellation, scope,
                        ).await?;
                        let tls = setup2
                            .authenticate(
                                socket2,
                                Arc::clone(&attempt2.config),
                                server_name,
                                require_tls13,
                                allowed_alpn,
                            )
                            .await
                            .map_err(DohEstablishError::after_connect)?;
                        attempt2.mark_authenticated();
                        (tls, reservation2, setup2)
                    } else {
                        return Err(DohEstablishError::after_connect(first_err));
                    }
                }
            }
        } else {
            let (reservation, setup, socket) = dial_doh_tcp(
                routed_endpoint, deadline, cancellation, platform, network_cancellation, scope,
            ).await?;
            let tls = setup.authenticate(socket, client_config, server_name, require_tls13, allowed_alpn)
                .await.map_err(DohEstablishError::after_connect)?;
            (tls, reservation, setup)
        };
        if tls.negotiated_alpn() == Some(b"http/1.1") {
            Ok(NegotiatedConnection::Http1(DohHttp1Socket {
                generation, stream: Box::new(OutboundSocket::new(tls, reservation)), path_lease: setup.path_lease,
            }))
        } else {
            let tls_guard = Some(match tls_meta {
                Some(meta) => meta.capture(tls.peer_certificates()),
                None => crate::raw_tls_config::ClientTlsSessionGuard::from_peer_certs(
                    tls.peer_certificates(),
                    None,
                ),
            });
            establish_h2_connection(OutboundSocket::new(tls, reservation), generation, setup, tls_guard).await.map(NegotiatedConnection::Http2)
        }
    } else {
        let (reservation, setup, socket) = dial_doh_tcp(
            routed_endpoint, deadline, cancellation, platform, network_cancellation, scope,
        ).await?;
        establish_h2_connection(OutboundSocket::new(socket, reservation), generation, setup, None).await.map(NegotiatedConnection::Http2)
    }
}

pub(super) async fn establish_h2_connection<I>(
    io: I,
    generation: u64,
    setup: DohSocketContext<'_>,
    tls_guard: Option<crate::raw_tls_config::ClientTlsSessionGuard>,
) -> Result<Arc<DohConnection>, DohEstablishError>
where
    I: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let DohSocketContext { deadline, cancellation, platform, scope, path_lease } = setup;
    let (io, first_settings) = FirstServerSettingsIo::new(io);
    let mut builder = h2::client::Builder::new();
    builder.max_header_list_size(MAX_DOH_HEADER_LIST_BYTES);
    builder.enable_push(false);
    let (sender, driver) = match await_with_path(
        builder.handshake(io),
        deadline,
        cancellation.clone(),
        platform,
        path_lease.as_ref(),
        scope,
    )
    .await
    {
        Ok(Ok(value)) => value,
        Ok(Err(error)) => {
            return Err(DohEstablishError::after_connect(classify_h2_error(&error)));
        }
        Err(failure) => return Err(DohEstablishError::after_connect(failure)),
    };
    let mut driver = Box::pin(driver);
    await_initial_h2_progress(
        &mut driver,
        first_settings,
        deadline,
        cancellation,
        platform,
        path_lease.as_ref(),
        scope,
    )
    .await?;

    with_path_admission(platform, path_lease.as_ref(), scope, || ())
        .map_err(DohEstablishError::after_connect)?;
    let (terminal_sender, terminal) = watch::channel(None);
    let driver_lease = path_lease.clone();
    let driver = AbortOnDropDriver::new(tokio::spawn(run_connection_driver(
        driver,
        driver_lease,
        terminal_sender,
    )));
    Ok(Arc::new(DohConnection {
        generation,
        sender: Mutex::new(Some(sender)),
        terminal,
        driver: Mutex::new(Some(driver)),
        path_lease,
        tls_guard,
    }))
}

pub(super) async fn await_initial_h2_progress<F>(
    driver: &mut F,
    first_settings: oneshot::Receiver<()>,
    deadline: Instant,
    cancellation: watch::Receiver<bool>,
    platform: &PlatformNetwork,
    lease: Option<&crate::PathLease>,
    scope: Option<crate::ResolverScope>,
) -> Result<(), DohEstablishError>
where
    F: std::future::Future<Output = Result<(), h2::Error>> + Unpin,
{
    let progress = await_with_path(
        async {
            tokio::select! {
                settings = first_settings => InitialH2Progress::Settings(settings),
                result = driver => InitialH2Progress::Driver(result),
            }
        },
        deadline,
        cancellation,
        platform,
        lease,
        scope,
    )
    .await
    .map_err(DohEstablishError::after_connect)?;
    match progress {
        InitialH2Progress::Settings(Ok(())) => Ok(()),
        InitialH2Progress::Settings(Err(_)) | InitialH2Progress::Driver(Ok(())) => {
            Err(DohEstablishError::after_connect(DohFailure::H2Settings))
        }
        InitialH2Progress::Driver(Err(error)) => {
            Err(DohEstablishError::after_connect(classify_h2_error(&error)))
        }
    }
}

pub(super) struct DohDriverLeaseGuard {
    pub(super) lease: Option<crate::PathLease>,
}

impl Drop for DohDriverLeaseGuard {
    fn drop(&mut self) {
        if let Some(lease) = self.lease.as_ref().filter(|lease| lease.is_cancelled()) {
            // Abort may destroy the driver before its select arm is polled.
            // Record destruction-time observation without delaying the abort,
            // retaining a new business owner or rewriting the first failure.
            lease.observe_cancellation(crate::NetworkOwnerKind::ConfiguredDoh);
        }
    }
}

pub(super) async fn run_connection_driver<F>(
    driver: F,
    lease: Option<crate::PathLease>,
    terminal_sender: watch::Sender<Option<DohDriverTerminal>>,
) where
    F: std::future::Future<Output = Result<(), h2::Error>>,
{
    let lease_guard = DohDriverLeaseGuard { lease };
    let terminal = tokio::select! {
        biased;
        () = path_cancelled(lease_guard.lease.as_ref()) => DohDriverTerminal::NetworkScope,
        result = driver => match result {
            Ok(()) => DohDriverTerminal::Clean,
            Err(error) if error.is_io()
                && lease_guard.lease.as_ref().is_some_and(crate::PathLease::is_revoked) =>
                    DohDriverTerminal::NetworkScope,
            Err(error) => classify_driver_error(&error),
        },
    };
    terminal_sender.send_replace(Some(terminal));
}

pub(super) async fn close_connection(connection: Arc<DohConnection>) {
    lock_recover(&connection.sender).take();
    let driver = lock_recover(&connection.driver).take();
    let Some(mut driver) = driver else {
        return;
    };
    driver.abort_and_join().await;
}

pub(crate) const DEFAULT_DOH_USER_AGENT: &str = "curl/8.12.1";

/// Builds an HTTP request for a bounded DNS wire query message.
///
/// # Errors
///
/// Returns [`DohFailure::LocalConstruction`] if `message` is empty, exceeds the DNS
/// query size bound, or the HTTP request headers/URI cannot be assembled.
pub fn build_request(
    endpoint: &PreparedDohEndpoint,
    message: &[u8],
    native: Option<&DohRequestProfile>,
    version: Version,
) -> Result<Request<()>, DohFailure> {
    if message.is_empty() || message.len() > MAX_DOH_REQUEST_BYTES {
        return Err(DohFailure::LocalConstruction);
    }
    let method = native.map_or(Method::POST, |profile| profile.method.clone());
    let mut builder = Request::builder()
        .method(method.clone())
        .version(version)
        .header(ACCEPT, DNS_MEDIA_TYPE);
    if method == Method::GET {
        let url = endpoint.canonical_url();
        let separator = match url.split_once('?') {
            None => "?",
            Some((_, query)) if query.is_empty() || query.ends_with('&') => "",
            Some(_) => "&",
        };
        let dns = Base64UrlUnpadded::encode_string(message);
        builder = builder.uri(format!("{url}{separator}dns={dns}"));
    } else {
        builder = builder
            .uri(endpoint.canonical_url())
            .header(CONTENT_TYPE, DNS_MEDIA_TYPE)
            .header(CONTENT_LENGTH, message.len());
    }
    if let Some(profile) = native {
        builder = builder.header(ACCEPT_ENCODING, "identity");
        let headers = builder.headers_mut().ok_or(DohFailure::LocalConstruction)?;
        for (name, value) in &profile.headers {
            headers.append(name.clone(), value.clone());
        }
        if !headers.contains_key(USER_AGENT) {
            headers.insert(USER_AGENT, HeaderValue::from_static(DEFAULT_DOH_USER_AGENT));
        }
    } else {
        builder = builder.header(USER_AGENT, DEFAULT_DOH_USER_AGENT);
    }
    builder.body(()).map_err(|_| DohFailure::LocalConstruction)
}

pub(super) fn send_body(
    mut stream: h2::SendStream<Bytes>,
    message: &[u8],
    deadline: Instant,
    cancellation: &watch::Receiver<bool>,
) -> Result<(), DohFailure> {
    if message.is_empty() || message.len() > MAX_DOH_REQUEST_BYTES {
        return Err(DohFailure::LocalConstruction);
    }
    if *cancellation.borrow() {
        return Err(DohFailure::Cancelled);
    }
    if Instant::now() >= deadline {
        return Err(DohFailure::DeadlineExceeded);
    }
    // DNS queries are independently capped at 512 bytes. Let h2 buffer this
    // single bounded DATA frame and apply connection/stream flow control in
    // its owner-held driver; waiting for a capacity *increase* here is
    // incorrect when a fresh stream already owns capacity.
    stream
        .send_data(Bytes::copy_from_slice(message), true)
        .map_err(|error| classify_h2_error(&error))
}

pub(super) async fn read_response(
    response: http::Response<h2::RecvStream>,
    deadline: Instant,
    cancellation: watch::Receiver<bool>,
    native: bool,
) -> Result<DohHttpResponse, DohFailure> {
    let mut output = DohResponseBody::new(response.status(), response.headers(), native)?;
    let mut body = response.into_body();
    loop {
        let next = await_until(body.data(), deadline, cancellation.clone()).await?;
        match next {
            Some(Ok(bytes)) => {
                output.append(&bytes)?;
                body.flow_control()
                    .release_capacity(bytes.len())
                    .map_err(|error| classify_h2_error(&error))?;
            }
            Some(Err(error)) => return Err(classify_h2_error(&error)),
            None => break,
        }
    }
    let output = output.finish()?;
    let trailers = match await_until(body.trailers(), deadline, cancellation).await? {
        Ok(trailers) => trailers,
        Err(error) => return Err(classify_h2_error(&error)),
    };
    if trailers.is_some() {
        return Err(DohFailure::MalformedHttp);
    }
    Ok(output)
}

pub struct DohResponseBody {
    pub(super) bytes: Vec<u8>,
    pub(super) length: Option<usize>,
    pub(super) age: Duration,
}

impl DohResponseBody {
    /// Validates HTTP response status and headers and initializes a bounded body buffer.
    ///
    /// # Errors
    ///
    /// Returns [`DohFailure`] if status, content type, encoding, transfer encoding, or
    /// content length fails validation or exceeds [`MAX_DOH_RESPONSE_BYTES`].
    pub fn new(
        status: StatusCode,
        headers: &HeaderMap,
        native: bool,
    ) -> Result<Self, DohFailure> {
        if status != StatusCode::OK && !(native && status.is_success()) {
            return Err(DohFailure::HttpStatus(status.as_u16()));
        }
        if !has_dns_content_type(headers, native) {
            return Err(DohFailure::ContentType);
        }
        let mut encodings = headers.get_all(CONTENT_ENCODING).iter();
        if encodings.next().is_some_and(|encoding| {
            !native || !encoding.as_bytes().eq_ignore_ascii_case(b"identity")
        }) || encodings.next().is_some()
        {
            return Err(DohFailure::ContentEncoding);
        }
        if headers.contains_key(TRANSFER_ENCODING) {
            return Err(DohFailure::MalformedHttp);
        }
        let length = parse_content_length(headers)?;
        if length.is_some_and(|length| length > MAX_DOH_RESPONSE_BYTES) {
            return Err(DohFailure::BodyTooLarge);
        }
        let age = if native { response_age(headers) } else { Duration::ZERO };
        Ok(Self { bytes: Vec::with_capacity(length.unwrap_or(512)), length, age })
    }

    /// Appends a received chunk to the response body while enforcing length bounds.
    ///
    /// # Errors
    ///
    /// Returns [`DohFailure::BodyTooLarge`] if appending `bytes` would exceed the declared
    /// content length or [`MAX_DOH_RESPONSE_BYTES`].
    pub fn append(&mut self, bytes: &[u8]) -> Result<(), DohFailure> {
        let total = self.bytes.len().checked_add(bytes.len()).ok_or(DohFailure::BodyTooLarge)?;
        if total > self.length.unwrap_or(MAX_DOH_RESPONSE_BYTES) {
            return Err(DohFailure::BodyTooLarge);
        }
        self.bytes.extend_from_slice(bytes);
        Ok(())
    }

    /// Finalizes the buffered response and verifies exact `Content-Length` completion.
    ///
    /// # Errors
    ///
    /// Returns [`DohFailure::ContentLength`] if a declared content length does not match
    /// the total received byte count.
    pub fn finish(self) -> Result<DohHttpResponse, DohFailure> {
        if self.length.is_some_and(|length| length != self.bytes.len()) {
            return Err(DohFailure::ContentLength);
        }
        Ok(DohHttpResponse { body: self.bytes, age: self.age })
    }
}

pub(super) fn has_dns_content_type(headers: &HeaderMap, native: bool) -> bool {
    let mut values = headers.get_all(CONTENT_TYPE).iter();
    let Some(first) = values.next() else {
        return false;
    };
    let mut media_type = first.as_bytes();
    if native {
        media_type = media_type
            .split(|&byte| byte == b';')
            .next()
            .unwrap_or_default()
            .trim_ascii();
    }
    values.next().is_none() && media_type.eq_ignore_ascii_case(DNS_MEDIA_TYPE.as_bytes())
}

pub(super) fn response_age(headers: &HeaderMap) -> Duration {
    let mut values = headers.get_all(AGE).iter();
    let Some(age) = values.next().map(http::HeaderValue::as_bytes) else {
        return Duration::ZERO;
    };
    if values.next().is_some() || age.is_empty() || !age.iter().all(u8::is_ascii_digit) {
        return Duration::ZERO;
    }
    let seconds = age.iter().fold(0_u32, |seconds, digit| {
        seconds
            .saturating_mul(10)
            .saturating_add(u32::from(digit - b'0'))
    });
    Duration::from_secs(u64::from(seconds))
}

pub(super) fn parse_content_length(headers: &http::HeaderMap) -> Result<Option<usize>, DohFailure> {
    let mut values = headers.get_all(CONTENT_LENGTH).iter();
    let first = values.next();
    if values.next().is_some() {
        return Err(DohFailure::ContentLength);
    }
    first
        .map(|value| {
            let value = value.to_str().map_err(|_| DohFailure::ContentLength)?;
            if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
                return Err(DohFailure::ContentLength);
            }
            value
                .parse::<usize>()
                .map_err(|_| DohFailure::ContentLength)
        })
        .transpose()
}

pub(super) fn with_path_admission<T>(
    platform: &PlatformNetwork,
    lease: Option<&crate::PathLease>,
    scope: Option<crate::ResolverScope>,
    operation: impl FnOnce() -> T,
) -> Result<T, DohFailure> {
    platform
        .network_authority()
        .with_establishment_admission(lease, scope, operation)
        .map_err(|error| map_platform_failure(PlatformNetworkError::NetworkAdmission(error)))
}

pub(super) async fn path_cancelled(lease: Option<&crate::PathLease>) {
    if let Some(lease) = lease {
        lease
            .cancelled_by(crate::NetworkOwnerKind::ConfiguredDoh)
            .await;
    } else {
        std::future::pending::<()>().await;
    }
}

pub(super) async fn await_with_path<F, T>(
    future: F,
    deadline: Instant,
    cancellation: watch::Receiver<bool>,
    platform: &PlatformNetwork,
    lease: Option<&crate::PathLease>,
    scope: Option<crate::ResolverScope>,
) -> Result<T, DohFailure>
where
    F: std::future::Future<Output = T>,
{
    if *cancellation.borrow() {
        return Err(DohFailure::Cancelled);
    }
    if Instant::now() >= deadline {
        return Err(DohFailure::DeadlineExceeded);
    }
    with_path_admission(platform, lease, scope, || ())?;
    let result = tokio::select! {
        biased;
        () = path_cancelled(lease) => Err(DohFailure::NetworkScope),
        result = await_until(future, deadline, cancellation) => result,
    };
    match result {
        Ok(value) => {
            with_path_admission(platform, lease, scope, || ())?;
            Ok(value)
        }
        Err(failure) => Err(failure),
    }
}

pub(super) async fn await_until<F, T>(
    future: F,
    deadline: Instant,
    mut cancellation: watch::Receiver<bool>,
) -> Result<T, DohFailure>
where
    F: std::future::Future<Output = T>,
{
    if *cancellation.borrow() {
        return Err(DohFailure::Cancelled);
    }
    let deadline = tokio::time::Instant::from_std(deadline);
    if tokio::time::Instant::now() >= deadline {
        return Err(DohFailure::DeadlineExceeded);
    }
    tokio::select! {
        biased;
        changed = cancellation.changed() => {
            let _ = changed;
            Err(DohFailure::Cancelled)
        }
        () = tokio::time::sleep_until(deadline) => Err(DohFailure::DeadlineExceeded),
        result = future => Ok(result),
    }
}

#[must_use]
pub const fn map_platform_failure(error: PlatformNetworkError) -> DohFailure {
    match error {
        PlatformNetworkError::Cancelled
        | PlatformNetworkError::NetworkAdmission(crate::NetworkAdmissionError::Stopped) => {
            DohFailure::Cancelled
        }
        PlatformNetworkError::DeadlineExceeded => DohFailure::DeadlineExceeded,
        PlatformNetworkError::OutboundSocketLimit | PlatformNetworkError::QuicMemoryLimit => {
            DohFailure::SocketLimit
        }
        PlatformNetworkError::NetworkAdmission(
            crate::NetworkAdmissionError::StaleResolverScope
            | crate::NetworkAdmissionError::StaleCandidate,
        ) => DohFailure::NetworkScope,
        PlatformNetworkError::UnsupportedPurpose { .. }
        | PlatformNetworkError::PurposeKindMismatch
        | PlatformNetworkError::SourceFamilyMismatch
        | PlatformNetworkError::SourceSelectionConflict
        | PlatformNetworkError::InvalidPollInterval
        | PlatformNetworkError::AttemptIdExhausted
        | PlatformNetworkError::Create { .. }
        | PlatformNetworkError::PolicyDenied { .. }
        | PlatformNetworkError::PolicyPanicked
        | PlatformNetworkError::Bind { .. }
        | PlatformNetworkError::Connect { .. }
        | PlatformNetworkError::Wait { .. }
        | PlatformNetworkError::Finalize { .. }
        | PlatformNetworkError::NetworkAdmission(_) => DohFailure::Tcp,
    }
}

pub(super) fn classify_h2_error(error: &h2::Error) -> DohFailure {
    if error.is_go_away() {
        DohFailure::H2GoAway
    } else if error.is_io() {
        classify_io_source(error)
    } else if error.is_reset() {
        DohFailure::H2StreamReset
    } else {
        DohFailure::H2
    }
}

pub(super) fn classify_driver_error(error: &h2::Error) -> DohDriverTerminal {
    match classify_h2_error(error) {
        DohFailure::H2GoAway => DohDriverTerminal::GoAway,
        DohFailure::H2PeerEof => DohDriverTerminal::PeerEof,
        DohFailure::Tls => DohDriverTerminal::Tls,
        _ => DohDriverTerminal::H2,
    }
}

pub(super) fn classify_io_source(error: &h2::Error) -> DohFailure {
    if let Some(io) = error.get_io() {
        return classify_io_error(io);
    }
    let mut source = error.source();
    while let Some(candidate) = source {
        if let Some(io) = candidate.downcast_ref::<std::io::Error>() {
            return classify_io_error(io);
        }
        source = candidate.source();
    }
    DohFailure::H2
}

pub(super) fn classify_io_error(error: &std::io::Error) -> DohFailure {
    match error.kind() {
        std::io::ErrorKind::UnexpectedEof
        | std::io::ErrorKind::ConnectionAborted
        | std::io::ErrorKind::ConnectionReset
        | std::io::ErrorKind::BrokenPipe => DohFailure::H2PeerEof,
        std::io::ErrorKind::InvalidData => DohFailure::Tls,
        _ => DohFailure::H2,
    }
}

