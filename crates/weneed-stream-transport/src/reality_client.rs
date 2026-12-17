// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::fmt;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Shutdown, SocketAddr, TcpStream};
use std::sync::Arc;
#[cfg(all(any(test, feature = "test-support"), feature = "experimental-vless-raw-async"))]
use std::sync::Mutex;
use std::time::Instant;

use rustls::client::danger::ServerCertVerifier;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::ServerName;
use rustls::{ClientConnection, ProtocolVersion};
#[cfg(feature = "experimental-vless-raw-async")]
use tokio::io::{AsyncRead, AsyncWrite};
use weneed_config_adapter::{KtlsPlan, RealityClientPlan};
use weneed_reality_server_flight::CancellationToken;
use weneed_reality_server_runtime::TlsRecordBoundary;
use weneed_reality_wire::{RealityCertificateVerification, RealityMldsa65Verifier};
use weneed_transport_core::{PhysicalRealityClientConnection, RealityClientConnectionFactory};

use crate::deadline::{ClientConnectionLifetime, ClientPhaseBudget};
#[cfg(feature = "experimental-vless-raw-async")]
use crate::reality_async::EstablishedRealityAsyncStream;
use crate::reality_direct::RealityDirectControl;
use crate::tcp::connect_tcp;
#[cfg(feature = "experimental-vless-raw-async")]
use weneed_platform_net::{PlatformCancellation as _, PlatformCancellationSet};
use crate::{
    PlatformNetwork, RealityClientBuildError, RealityClientDeadlinePolicy, RealityClientPhase,
    RealityClientRuntimeError,
};
#[cfg(feature = "experimental-vless-raw-async")]
use crate::{PlatformNetworkError, PlatformNetworkPurpose, RealityClientDeadlineError};

/// The native transport must distinguish these outcomes before proxy writes.
#[cfg(feature = "experimental-vless-raw-async")]
pub enum NativeRealityEstablished<IO = tokio::net::TcpStream> {
    RealityAuthenticated(EstablishedRealityAsyncStream<PhysicalRealityClientConnection, IO>),
    WebPkiFallback(EstablishedRealityAsyncStream<PhysicalRealityClientConnection, IO>),
}

#[cfg(feature = "experimental-vless-raw-async")]
impl<IO: AsyncRead + AsyncWrite + Unpin> fmt::Debug for NativeRealityEstablished<IO> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (verification, stream) = match self {
            Self::RealityAuthenticated(stream) => ("RealityAuthenticated", stream),
            Self::WebPkiFallback(stream) => ("WebPkiFallback", stream),
        };
        formatter
            .debug_struct("NativeRealityEstablished")
            .field("verification", &verification)
            .field("alpn", &stream.negotiated_alpn())
            .finish_non_exhaustive()
    }
}

/// Reusable immutable inputs for establishing fresh physical Reality sessions.
pub struct RealityClientConnector {
    factory: RealityClientConnectionFactory,
    server_name: ServerName<'static>,
    spider_x: Option<Box<str>>,
    deadlines: RealityClientDeadlinePolicy,
    platform: PlatformNetwork,
    ktls: KtlsPlan,
    vision_flow: bool,
    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-vless-raw-async"))]
    native_publication_probe: Option<Arc<NativePublicationProbe>>,
}

#[cfg(all(any(test, feature = "test-support"), feature = "experimental-vless-raw-async"))]
struct NativePublicationProbe {
    gate: Mutex<
        Option<(
            tokio::sync::oneshot::Sender<Instant>,
            tokio::sync::oneshot::Receiver<()>,
        )>,
    >,
}

#[cfg(all(any(test, feature = "test-support"), feature = "experimental-vless-raw-async"))]
impl NativePublicationProbe {
    async fn wait(&self, deadline: Instant) {
        let gate = self.gate.lock().unwrap().take();
        if let Some((reached, release)) = gate {
            let _ = reached.send(deadline);
            let _ = release.await;
        }
    }
}

impl fmt::Debug for RealityClientConnector {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut debug = formatter.debug_struct("RealityClientConnector");
        #[cfg(all(any(test, feature = "test-support"), feature = "experimental-vless-raw-async"))]
        debug.field("native_publication_probe", &self.native_publication_probe.is_some());
        debug
            .field("factory", &self.factory)
            .field("server_name", &self.server_name)
            .field("spider_x", &self.spider_x)
            .field("deadlines", &self.deadlines)
            .field("platform", &self.platform)
            .field("ktls", &self.ktls)
            .field("vision_flow", &self.vision_flow)
            .finish()
    }
}

impl RealityClientConnector {
    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-vless-raw-async"))]
    #[must_use]
    pub const fn authentication_name(&self) -> &ServerName<'static> {
        &self.server_name
    }

    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-vless-raw-async"))]
    pub fn arm_native_publication_probe(
        &mut self,
    ) -> (
        tokio::sync::oneshot::Receiver<Instant>,
        tokio::sync::oneshot::Sender<()>,
    ) {
        let (reached, reached_rx) = tokio::sync::oneshot::channel();
        let (release, release_rx) = tokio::sync::oneshot::channel();
        self.native_publication_probe = Some(Arc::new(NativePublicationProbe {
            gate: Mutex::new(Some((reached, release_rx))),
        }));
        (reached_rx, release)
    }

    /// Creates a connector from an already-audited one-shot factory.
    #[must_use]
    pub fn new(
        factory: RealityClientConnectionFactory,
        server_name: ServerName<'static>,
        deadlines: RealityClientDeadlinePolicy,
    ) -> Self {
        Self::new_with_platform(factory, server_name, deadlines, PlatformNetwork::default())
    }

    /// Creates a connector bound to one explicit instance network policy.
    #[must_use]
    pub const fn new_with_platform(
        factory: RealityClientConnectionFactory,
        server_name: ServerName<'static>,
        deadlines: RealityClientDeadlinePolicy,
        platform: PlatformNetwork,
    ) -> Self {
        Self {
            factory,
            server_name,
            spider_x: None,
            deadlines,
            platform,
            ktls: KtlsPlan {
                tx: false,
                rx: false,
            },
            vision_flow: false,
            #[cfg(all(any(test, feature = "test-support"), feature = "experimental-vless-raw-async"))]
            native_publication_probe: None,
        }
    }


    #[must_use]
    pub const fn with_ktls(mut self, ktls: KtlsPlan) -> Self {
        self.ktls = ktls;
        self
    }

    #[must_use]
    pub const fn with_vision_flow(mut self, vision: bool) -> Self {
        self.vision_flow = vision;
        self
    }

    #[must_use]
    pub const fn ktls(&self) -> KtlsPlan {
        self.ktls
    }

    #[must_use]
    pub const fn vision_flow(&self) -> bool {
        self.vision_flow
    }

    /// Converts a validated official client plan into a production connector.
    ///
    /// The fallback verifier and crypto provider are explicit trust/runtime
    /// policy supplied by the executable. No process-global provider or root
    /// store is installed here.
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid SNI or unusable Reality/ML-DSA material.
    pub fn from_plan(
        plan: &RealityClientPlan,
        client_version: [u8; 3],
        crypto_provider: Arc<CryptoProvider>,
        fallback_verifier: Arc<dyn ServerCertVerifier>,
        deadlines: RealityClientDeadlinePolicy,
    ) -> Result<Self, RealityClientBuildError> {
        Self::from_plan_with_platform(
            plan,
            client_version,
            crypto_provider,
            fallback_verifier,
            deadlines,
            PlatformNetwork::default(),
        )
    }

    /// Converts a validated client plan with one explicit instance network.
    ///
    /// # Errors
    ///
    /// Returns the same pure configuration errors as [`Self::from_plan`].
    pub fn from_plan_with_platform(
        plan: &RealityClientPlan,
        client_version: [u8; 3],
        crypto_provider: Arc<CryptoProvider>,
        fallback_verifier: Arc<dyn ServerCertVerifier>,
        deadlines: RealityClientDeadlinePolicy,
        platform: PlatformNetwork,
    ) -> Result<Self, RealityClientBuildError> {
        Self::from_plan_with_platform_and_alpn(
            plan,
            client_version,
            crypto_provider,
            fallback_verifier,
            deadlines,
            platform,
            &[b"h2", b"http/1.1"],
        )
    }

    /// The physical transport supplies the final ALPN for every fingerprint.
    /// rustls derives the profile's ALPS extension from this same offer.
    ///
    /// # Errors
    ///
    /// Returns `RealityClientBuildError` if validation, state transition, or transport execution fails.
    pub fn from_plan_with_platform_and_alpn(
        plan: &RealityClientPlan,
        client_version: [u8; 3],
        crypto_provider: Arc<CryptoProvider>,
        fallback_verifier: Arc<dyn ServerCertVerifier>,
        deadlines: RealityClientDeadlinePolicy,
        platform: PlatformNetwork,
        alpn: &[&[u8]],
    ) -> Result<Self, RealityClientBuildError> {
        let client_version = plan.client_version().unwrap_or(client_version);
        let server_name = ServerName::try_from(plan.server_name().to_owned())?;
        let fingerprint = plan.fingerprint();
        let live_reg = weneed_tls_certs::live_reload::current_registry();
        let fallback_verifier = if let Some(reg) = live_reg.as_ref()
            && reg.has_custom_default_trust()
        {
            reg.default_trust_verifier(&crypto_provider).map_err(|err| {
                RealityClientBuildError::TlsConfiguration(rustls::Error::General(err.to_string()))
            })?
        } else {
            fallback_verifier
        };
        let crypto_provider = weneed_tls_certs::browser_tls::provider(crypto_provider, fingerprint)
            .map_err(RealityClientBuildError::TlsConfiguration)?;
        let profile = fingerprint.map(weneed_tls_certs::browser_tls::profile);
        let factory = match plan.mldsa65_verify() {
            Some(encoded) => RealityClientConnectionFactory::new_with_mldsa65(
                client_version,
                *plan.public_key(),
                plan.short_id(),
                crypto_provider,
                fallback_verifier,
                Arc::new(RealityMldsa65Verifier::from_bytes(encoded)?),
                profile,
            )?,
            None => RealityClientConnectionFactory::new(
                client_version,
                *plan.public_key(),
                plan.short_id(),
                crypto_provider,
                fallback_verifier,
                profile,
            )?,
        };
        let factory = factory
            .with_disable_pq_key_exchange(plan.disable_pq_key_exchange())
            .with_alpn_protocols(alpn.iter().map(|protocol| protocol.to_vec()).collect());
        let factory = if let Some(key_log_path) = plan.key_log_file() {
            let sink = weneed_tls_certs::raw_tls_config::SslKeyLogFile::open(key_log_path)
                .map_err(RealityClientBuildError::KeyLogFile)?;
            factory.with_key_log(Some(sink))
        } else {
            factory
        };
        let factory = factory.with_secret_extraction(plan.ktls().is_enabled() && cfg!(target_os = "linux"));
        let factory = if let Some(reg) = live_reg.as_ref() {
            let clock = reg.ntp_clock();
            factory
                .with_time_source(Arc::new(crate::hooks::NtpRealityTimeSource(Arc::clone(
                    &clock,
                ))))
                .with_time_provider(reg.time_provider())
        } else {
            factory
        };
        let mut connector = Self::new_with_platform(
            factory,
            server_name,
            deadlines,
            platform,
        )
        .with_ktls(plan.ktls());
        connector.spider_x = plan
            .crawl_webpki_fallback()
            .then(|| Box::from(plan.spider_x()));
        Ok(connector)
    }

    /// Bounded active fallback crawl (`spiderX`) performed strictly after ordinary
    /// `WebPKI` verification has already succeeded, never on untrusted certificates.
    #[cfg(feature = "experimental-vless-raw-async")]
    pub async fn crawl_webpki_fallback_async<IO>(
        &self,
        stream: EstablishedRealityAsyncStream<PhysicalRealityClientConnection, IO>,
    ) where
        IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let Some(spider_x) = self.spider_x.as_deref() else {
            return;
        };
        let authority = self.server_name.to_str().into_owned();
        let is_h2 = stream.negotiated_alpn() == Some(b"h2".as_slice());
        let path: Box<str> = Box::from(spider_x);
        let _ = Box::pin(tokio::time::timeout(std::time::Duration::from_secs(3), async move {
            if is_h2 {
                {
                    let Ok((mut sender, conn)) =
                        h2::client::handshake(stream).await
                    else {
                        return;
                    };
                    let conn_task = tokio::spawn(async move {
                        let _ = conn.await;
                    });
                    let Ok(uri) = format!("https://{authority}{path}").parse::<http::Uri>() else {
                        conn_task.abort();
                        return;
                    };
                    let Ok(request) = http::Request::builder()
                        .method(http::Method::GET)
                        .uri(uri)
                        .version(http::Version::HTTP_2)
                        .header(
                            http::header::USER_AGENT,
                            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/136.0.0.0 Safari/537.36",
                        )
                        .header(http::header::ACCEPT, "*/*")
                        .body(())
                    else {
                        conn_task.abort();
                        return;
                    };
                    if let Ok((response_fut, _send_stream)) = sender.send_request(request, true)
                        && let Ok(response) = response_fut.await
                    {
                        let mut body = response.into_body();
                        let mut drained = 0usize;
                        while let Some(Ok(chunk)) = body.data().await {
                            let _ = body.flow_control().release_capacity(chunk.len());
                            drained = drained.saturating_add(chunk.len());
                            if drained >= 32 * 1024 {
                                break;
                            }
                        }
                    }
                    conn_task.abort();
                }
            } else {
                use tokio::io::{AsyncReadExt, AsyncWriteExt};
                let mut stream = stream;
                let req = format!(
                    "GET {path} HTTP/1.1\r\nHost: {authority}\r\nUser-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/136.0.0.0 Safari/537.36\r\nAccept: */*\r\nConnection: close\r\n\r\n"
                );
                if stream.write_all(req.as_bytes()).await.is_ok()
                    && stream.flush().await.is_ok()
                {
                    let mut buf = vec![0u8; 4096];
                    let mut drained = 0usize;
                    while drained < 32 * 1024 {
                        match stream.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => drained = drained.saturating_add(n),
                        }
                    }
                    let _ = stream.shutdown().await;
                }
            }
        }))
        .await;
    }

    pub fn crawl_webpki_fallback_sync(&self, mut stream: RealityClientStream) {
        let Some(spider_x) = self.spider_x.as_deref() else {
            let _ = stream.shutdown(Shutdown::Both);
            return;
        };
        if stream.negotiated_alpn() == Some(b"h2".as_slice()) {
            let _ = stream.shutdown(Shutdown::Both);
            return;
        }
        let timeout = Some(std::time::Duration::from_millis(1500));
        let _ = stream.tcp_stream().set_write_timeout(timeout);
        let _ = stream.tcp_stream().set_read_timeout(timeout);
        let authority = self.server_name.to_str();
        let req = format!(
            "GET {spider_x} HTTP/1.1\r\nHost: {authority}\r\nUser-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/136.0.0.0 Safari/537.36\r\nAccept: */*\r\nConnection: close\r\n\r\n"
        );
        if stream.write_all(req.as_bytes()).is_ok() && stream.flush().is_ok() {
            let mut buf = [0u8; 4096];
            let mut drained = 0usize;
            while drained < 32 * 1024 {
                match stream.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => drained = drained.saturating_add(n),
                }
            }
        }
        let _ = stream.shutdown(Shutdown::Both);
    }

    #[must_use]
    pub const fn platform(&self) -> &PlatformNetwork {
        &self.platform
    }

    /// Establishes Reality on the caller's existing Tokio runtime. TCP and TLS
    /// keep the original non-refreshing total lifetime and all real request
    /// authorities are polled through wake-driven futures, without a watcher.
    /// The returned stream preserves ALPN; the H2 caller still accepts only
    /// its original None-or-h2 contract and rejects `WebPKI` fallback for proxy use.
    ///
    /// # Errors
    ///
    /// Returns `RealityClientRuntimeError` if validation, state transition, or transport execution fails.
    #[cfg(feature = "experimental-vless-raw-async")]
    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-vless-raw-async"))]
    pub async fn connect_native(
        &self,
        address: SocketAddr,
        source: Option<IpAddr>,
        outer_deadline: Option<Instant>,
        cancellation: PlatformCancellationSet,
    ) -> Result<NativeRealityEstablished, RealityClientRuntimeError> {
        self.connect_native_with_tcp_observation(
            address,
            source,
            outer_deadline,
            cancellation,
            |_| {},
        )
        .await
    }


    #[cfg(all(feature = "experimental-vless-raw-async", any(test, feature = "test-support")))]
    /// # Errors
    ///
    /// Returns `RealityClientRuntimeError` if validation, state transition, or transport execution fails.
    pub async fn connect_native_with_tcp_observation<F>(
        &self,
        address: SocketAddr,
        source: Option<IpAddr>,
        outer_deadline: Option<Instant>,
        cancellation: PlatformCancellationSet,
        connected: F,
    ) -> Result<NativeRealityEstablished, RealityClientRuntimeError>
    where
        F: Fn(Instant) + Send + Sync,
    {
        self.connect_native_inner_io(
            (address, source),
            outer_deadline,
            None,
            cancellation,
            connected,
            |socket| socket,
        )
        .await
        .map(|(established, _lease)| established)
    }

    /// Selected REALITY path with a resolver-scoped physical lease. The lease
    /// is returned only after a second publication check following TLS.
    ///
    /// # Errors
    ///
    /// Returns `RealityClientRuntimeError` if validation, state transition, or transport execution fails.
    #[cfg(feature = "experimental-vless-raw-async")]
    pub async fn connect_native_with_lease_scoped<F>(
        &self,
        address: SocketAddr,
        source: Option<IpAddr>,
        outer_deadline: Option<Instant>,
        scope: crate::ResolverScope,
        cancellation: PlatformCancellationSet,
        connected: F,
    ) -> Result<(NativeRealityEstablished, crate::PathLease), RealityClientRuntimeError>
    where
        F: Fn(Instant) + Send + Sync,
    {
        self.connect_native_inner_io(
            (address, source),
            outer_deadline,
            Some(scope),
            cancellation,
            connected,
            |socket| socket,
        )
        .await
    }

    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-vless-raw-async"))]
    /// Establishes Reality over [`weneed_platform_net::PlatformTcpStream`], using deferred
    /// OS TCP Fast Open (`SYN`-with-data) when eligible so the Reality `ClientHello` rides
    /// directly inside the initial SYN packet.
    ///
    /// # Errors
    ///
    /// Returns `RealityClientRuntimeError` if validation, state transition, or transport execution fails.
    pub async fn connect_native_platform(
        &self,
        address: SocketAddr,
        source: Option<IpAddr>,
        outer_deadline: Option<Instant>,
        cancellation: PlatformCancellationSet,
    ) -> Result<
        NativeRealityEstablished<weneed_platform_net::PlatformTcpStream>,
        RealityClientRuntimeError,
    > {
        self.connect_native_platform_inner((address, source), outer_deadline, None, cancellation, false)
            .await
            .map(|(established, _lease)| established)
    }

    /// Selected REALITY path over [`weneed_platform_net::PlatformTcpStream`] with a
    /// resolver-scoped physical lease. Deferred OS TFO is used when eligible and not
    /// suppressed by multi-candidate racing; the lease is returned only after a second
    /// publication check following TLS.
    ///
    /// # Errors
    ///
    /// Returns `RealityClientRuntimeError` if validation, state transition, or transport execution fails.
    #[cfg(feature = "experimental-vless-raw-async")]
    pub async fn connect_native_platform_with_lease_scoped(
        &self,
        address: SocketAddr,
        source: Option<IpAddr>,
        outer_deadline: Option<Instant>,
        scope: crate::ResolverScope,
        cancellation: PlatformCancellationSet,
        is_multi_candidate_race: bool,
    ) -> Result<
        (
            NativeRealityEstablished<weneed_platform_net::PlatformTcpStream>,
            crate::PathLease,
        ),
        RealityClientRuntimeError,
    > {
        self.connect_native_platform_inner(
            (address, source),
            outer_deadline,
            Some(scope),
            cancellation,
            is_multi_candidate_race,
        )
        .await
    }

    #[cfg(feature = "experimental-vless-raw-async")]
    async fn connect_native_platform_inner(
        &self,
        (address, source): (SocketAddr, Option<IpAddr>),
        outer_deadline: Option<Instant>,
        scope: Option<crate::ResolverScope>,
        cancellation: PlatformCancellationSet,
        is_multi_candidate_race: bool,
    ) -> Result<
        (
            NativeRealityEstablished<weneed_platform_net::PlatformTcpStream>,
            crate::PathLease,
        ),
        RealityClientRuntimeError,
    > {
        let started_at = Instant::now();
        check_native_cancellation(RealityClientPhase::TcpDial, &cancellation)?;
        let lifetime = ClientConnectionLifetime::new_at_with_outer_deadline(
            started_at,
            self.deadlines,
            outer_deadline,
            cancellation.first().clone(),
        )?;
        let dial = lifetime.phase_at(RealityClientPhase::TcpDial, started_at)?;
        check_native_phase(&dial, RealityClientPhase::TcpDial, &cancellation)?;
        let (socket, lease) = self
            .platform
            .connect_tcp_platform_event_with_lease_scoped(
                PlatformNetworkPurpose::RealityTcp,
                address,
                source,
                dial.deadline(),
                &cancellation,
                scope,
                false,
                is_multi_candidate_race,
            )
            .await?;
        check_native_phase(&dial, RealityClientPhase::TcpDial, &cancellation)?;
        let connection = self
            .factory
            .lease()?
            .into_connection(self.server_name.clone())?;
        check_native_cancellation(RealityClientPhase::TlsHandshake, &cancellation)?;
        let handshake = lifetime.phase_at(RealityClientPhase::TlsHandshake, Instant::now())?;
        check_native_phase(&handshake, RealityClientPhase::TlsHandshake, &cancellation)?;
        let stream = EstablishedRealityAsyncStream::from_reality_io(socket, connection);
        let established = self
            .drive_native_tls_with_lease(stream, handshake, cancellation, &lease)
            .await?;
        self.platform
            .network_authority()
            .publish_candidate(&lease)
            .map_err(crate::PlatformNetworkError::NetworkAdmission)?;
        Ok((established, lease))
    }

    #[cfg(feature = "experimental-vless-raw-async")]
    async fn connect_native_inner_io<F, IO, W>(
        &self,
        (address, source): (SocketAddr, Option<IpAddr>),
        outer_deadline: Option<Instant>,
        scope: Option<crate::ResolverScope>,
        cancellation: PlatformCancellationSet,
        connected: F,
        wrap: W,
    ) -> Result<(NativeRealityEstablished<IO>, crate::PathLease), RealityClientRuntimeError>
    where
        F: Fn(Instant) + Send + Sync,
        IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
        W: FnOnce(tokio::net::TcpStream) -> IO,
    {
        let started_at = Instant::now();
        check_native_cancellation(RealityClientPhase::TcpDial, &cancellation)?;
        let lifetime = ClientConnectionLifetime::new_at_with_outer_deadline(
            started_at,
            self.deadlines,
            outer_deadline,
            cancellation.first().clone(),
        )?;
        let dial = lifetime.phase_at(RealityClientPhase::TcpDial, started_at)?;
        check_native_phase(&dial, RealityClientPhase::TcpDial, &cancellation)?;
        let (socket, lease) = self
            .platform
            .connect_tcp_tokio_event_with_lease_scoped(
                PlatformNetworkPurpose::RealityTcp,
                address,
                source,
                dial.deadline(),
                || {
                    if cancellation.is_cancelled() {
                        return Err(PlatformNetworkError::Cancelled);
                    }
                    dial.remaining_at(Instant::now())
                        .map(|_| ())
                        .map_err(|error| match error {
                            RealityClientDeadlineError::Cancelled { .. } => {
                                PlatformNetworkError::Cancelled
                            }
                            RealityClientDeadlineError::Expired { .. }
                            | RealityClientDeadlineError::DeadlineOverflow { .. } => {
                                PlatformNetworkError::DeadlineExceeded
                            }
                        })
                },
                cancellation.cancelled(),
                scope,
            )
            .await?;
        connected(Instant::now());
        check_native_phase(&dial, RealityClientPhase::TcpDial, &cancellation)?;
        // As in connect_with_context, TCP must succeed before minting a lease.
        let connection = self
            .factory
            .lease()?
            .into_connection(self.server_name.clone())?;
        check_native_cancellation(RealityClientPhase::TlsHandshake, &cancellation)?;
        let handshake = lifetime.phase_at(RealityClientPhase::TlsHandshake, Instant::now())?;
        check_native_phase(&handshake, RealityClientPhase::TlsHandshake, &cancellation)?;
        let stream = EstablishedRealityAsyncStream::from_reality_io(wrap(socket), connection);
        let established = self.drive_native_tls_with_lease(stream, handshake, cancellation, &lease).await?;
        self.platform
            .network_authority()
            .publish_candidate(&lease)
            .map_err(crate::PlatformNetworkError::NetworkAdmission)?;
        Ok((established, lease))
    }

    /// Runs a caller-owned nonblocking stream (e.g. an outbound `AF_UNIX` socket
    /// or `dial.detour` bridge stream) through the native REALITY / WebPKI-fallback
    /// handshake under an already committed `PathLease`, publishing the candidate only
    /// after verification succeeds.
    ///
    /// # Errors
    ///
    /// Returns `RealityClientRuntimeError` if validation, state transition, or transport execution fails.
    #[cfg(feature = "experimental-vless-raw-async")]
    pub async fn handshake_connected_io<IO>(
        &self,
        io: IO,
        outer_deadline: Option<Instant>,
        lease: &crate::PathLease,
        cancellation: PlatformCancellationSet,
    ) -> Result<NativeRealityEstablished<IO>, RealityClientRuntimeError>
    where
        IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let started_at = Instant::now();
        check_native_cancellation(RealityClientPhase::TcpDial, &cancellation)?;
        if lease.is_cancelled() {
            return Err(RealityClientRuntimeError::Platform(
                PlatformNetworkError::Cancelled,
            ));
        }
        let lifetime = ClientConnectionLifetime::new_at_with_outer_deadline(
            started_at,
            self.deadlines,
            outer_deadline,
            cancellation.first().clone(),
        )?;
        let handshake = lifetime.phase_at(RealityClientPhase::TlsHandshake, Instant::now())?;
        check_native_phase(&handshake, RealityClientPhase::TlsHandshake, &cancellation)?;
        let connection = self
            .factory
            .lease()?
            .into_connection(self.server_name.clone())?;
        let stream = EstablishedRealityAsyncStream::from_reality_io(io, connection);
        let established = self
            .drive_native_tls_with_lease(stream, handshake, cancellation, lease)
            .await?;
        self.platform
            .network_authority()
            .publish_candidate(lease)
            .map_err(crate::PlatformNetworkError::NetworkAdmission)?;
        Ok(established)
    }

    /// Drives the original TLS phase over its uniquely owned I/O. The caller
    /// supplies the already-fixed phase budget from `ClientConnectionLifetime`;
    /// neither entering this helper nor I/O progress creates another deadline.
    #[cfg(all(test, feature = "experimental-vless-raw-async"))]
    async fn drive_native_tls<IO>(
        &self,
        stream: EstablishedRealityAsyncStream<PhysicalRealityClientConnection, IO>,
        handshake: ClientPhaseBudget,
        cancellation: PlatformCancellationSet,
    ) -> Result<NativeRealityEstablished<IO>, RealityClientRuntimeError>
    where
        IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let authority = self.platform.network_authority();
        let lease = authority
            .commit_candidate(authority.begin_candidate().map_err(crate::PlatformNetworkError::NetworkAdmission)?)
            .map_err(crate::PlatformNetworkError::NetworkAdmission)?;
        self.drive_native_tls_with_lease(stream, handshake, cancellation, &lease)
            .await
    }
    #[cfg(feature = "experimental-vless-raw-async")]
    async fn drive_native_tls_with_lease<IO>(
        &self,
        mut stream: EstablishedRealityAsyncStream<PhysicalRealityClientConnection, IO>,
        handshake: ClientPhaseBudget,
        cancellation: PlatformCancellationSet,
        lease: &crate::PathLease,
    ) -> Result<NativeRealityEstablished<IO>, RealityClientRuntimeError>
    where
        IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let result = {
            let progress = stream.complete_reality_client_handshake(|| {
                check_native_phase(&handshake, RealityClientPhase::TlsHandshake, &cancellation)
            });
            tokio::pin!(progress);
            tokio::select! {
                biased;
                () = cancellation.cancelled() => Err(RealityClientDeadlineError::Cancelled {
                    phase: RealityClientPhase::TlsHandshake,
                }.into()),
                () = lease.cancelled() => Err(RealityClientDeadlineError::Cancelled {
                    phase: RealityClientPhase::TlsHandshake,
                }.into()),
                () = tokio::time::sleep_until(handshake.deadline().into()) => Err(RealityClientDeadlineError::Expired {
                    phase: RealityClientPhase::TlsHandshake,
                }.into()),
                result = &mut progress => result,
            }
        };
        result?;
        check_native_phase(&handshake, RealityClientPhase::TlsHandshake, &cancellation)?;
        let negotiated = stream.negotiated_protocol_version();
        if negotiated != Some(ProtocolVersion::TLSv1_3) {
            return Err(RealityClientRuntimeError::UnsupportedProtocolVersion { negotiated });
        }
        let verification = stream.reality_verification();
        if verification == RealityCertificateVerification::Pending {
            return Err(RealityClientRuntimeError::VerificationPending);
        }
        // A successful ready future does not outrank a newly observed absolute
        // deadline or cancellation before this owner publishes the stream.
        #[cfg(all(any(test, feature = "test-support"), feature = "experimental-vless-raw-async"))]
        if let Some(probe) = &self.native_publication_probe {
            probe.wait(handshake.deadline()).await;
        }
        check_native_phase(&handshake, RealityClientPhase::TlsHandshake, &cancellation)?;
        match verification {
            RealityCertificateVerification::RealityAuthenticated => {
                let mut stream = stream.with_ktls_plan(self.ktls, self.vision_flow);
                stream.try_activate_reality_client_ktls().map_err(|err| {
                    RealityClientRuntimeError::io("activating REALITY client kTLS", err)
                })?;
                Ok(NativeRealityEstablished::RealityAuthenticated(stream))
            }
            RealityCertificateVerification::WebPkiFallback => {
                Ok(NativeRealityEstablished::WebPkiFallback(stream))
            }
            RealityCertificateVerification::Pending => {
                Err(RealityClientRuntimeError::VerificationPending)
            }
        }
    }

    /// Dials and authenticates one physical Reality TLS connection.
    ///
    /// TCP connection and socket setup finish before a fresh one-shot lease is
    /// minted. Dial and TLS handshake share one non-refreshing total lifetime.
    /// Temporary read/write timeouts are cleared before a successful stream is
    /// handed to the caller.
    ///
    /// # Errors
    ///
    /// Returns typed deadline, socket, TLS, protocol-version, or verification
    /// failures. No failed operation retries or reuses Reality authentication.
    pub fn connect(
        &self,
        address: SocketAddr,
        cancellation: CancellationToken,
    ) -> Result<EstablishedRealityClient, RealityClientRuntimeError> {
        self.connect_with_context(address, None, None, cancellation)
    }

    /// Dials one physical Reality connection under caller-owned source and
    /// absolute establishment limits.
    ///
    /// The optional outer deadline can only shorten the connector policy. It
    /// is never refreshed by TCP, TLS, HTTP, or application progress.
    ///
    /// # Errors
    ///
    /// Returns the same typed failures as [`Self::connect`], plus a platform
    /// source-family/bind failure when `source` cannot be used for `address`.
    pub fn connect_with_context(
        &self,
        address: SocketAddr,
        source: Option<IpAddr>,
        outer_deadline: Option<Instant>,
        cancellation: CancellationToken,
    ) -> Result<EstablishedRealityClient, RealityClientRuntimeError> {
        let started_at = Instant::now();
        let lifetime = ClientConnectionLifetime::new_at_with_outer_deadline(
            started_at,
            self.deadlines,
            outer_deadline,
            cancellation,
        )?;
        let dial_phase = lifetime.phase_at(RealityClientPhase::TcpDial, started_at)?;
        let (mut socket, mut connection) = dial_then_prepare(
            || {
                let socket = connect_tcp(&self.platform, address, source, &dial_phase)?;
                socket.set_nodelay(true).map_err(|error| {
                    RealityClientRuntimeError::io("enabling TCP_NODELAY", error)
                })?;
                Ok(socket)
            },
            || {
                self.factory
                    .lease()?
                    .into_connection(self.server_name.clone())
                    .map_err(Into::into)
            },
        )?;

        let handshake_phase =
            lifetime.phase_at(RealityClientPhase::TlsHandshake, Instant::now())?;
        drive_handshake(&mut connection, &mut socket, &handshake_phase)?;
        handshake_phase.remaining_at(Instant::now())?;

        let negotiated = connection.connection().protocol_version();
        if negotiated != Some(ProtocolVersion::TLSv1_3) {
            return Err(RealityClientRuntimeError::UnsupportedProtocolVersion { negotiated });
        }
        let verification = connection.verification_outcome();
        if verification == RealityCertificateVerification::Pending {
            return Err(RealityClientRuntimeError::VerificationPending);
        }
        clear_handshake_timeouts(&socket)?;

        let stream = RealityClientStream {
            socket,
            connection,
            tls_record: TlsRecordBoundary::default(),
            direct_control: None,
            direct_write: false,
            sent_close_notify: false,
            deferred_write_error: None,
        };
        match verification {
            RealityCertificateVerification::RealityAuthenticated => {
                Ok(EstablishedRealityClient::RealityAuthenticated(stream))
            }
            RealityCertificateVerification::WebPkiFallback => {
                Ok(EstablishedRealityClient::WebPkiFallback(stream))
            }
            RealityCertificateVerification::Pending => {
                Err(RealityClientRuntimeError::VerificationPending)
            }
        }
    }
}

#[cfg(feature = "experimental-vless-raw-async")]
fn check_native_cancellation(
    phase: RealityClientPhase,
    cancellation: &PlatformCancellationSet,
) -> Result<(), RealityClientRuntimeError> {
    if cancellation.is_cancelled() {
        Err(RealityClientDeadlineError::Cancelled { phase }.into())
    } else {
        Ok(())
    }
}

#[cfg(feature = "experimental-vless-raw-async")]
fn check_native_phase(
    budget: &ClientPhaseBudget,
    phase: RealityClientPhase,
    cancellation: &PlatformCancellationSet,
) -> Result<(), RealityClientRuntimeError> {
    check_native_cancellation(phase, cancellation)?;
    budget.remaining_at(Instant::now())?;
    Ok(())
}

fn dial_then_prepare<T, D, P>(
    dial: D,
    prepare: P,
) -> Result<(TcpStream, T), RealityClientRuntimeError>
where
    D: FnOnce() -> Result<TcpStream, RealityClientRuntimeError>,
    P: FnOnce() -> Result<T, RealityClientRuntimeError>,
{
    let socket = dial()?;
    let prepared = prepare()?;
    Ok((socket, prepared))
}

fn drive_handshake(
    connection: &mut PhysicalRealityClientConnection,
    socket: &mut TcpStream,
    phase: &ClientPhaseBudget,
) -> Result<(), RealityClientRuntimeError> {
    let mut boundary = TlsRecordBoundary::default();
    loop {
        phase.remaining_at(Instant::now())?;

        if connection.connection().wants_write() {
            let timeout = phase.io_slice_at(Instant::now())?;
            socket.set_write_timeout(Some(timeout)).map_err(|error| {
                RealityClientRuntimeError::io("setting TLS write timeout", error)
            })?;
            match connection.connection_mut().write_tls(socket) {
                Ok(0) => {
                    return Err(RealityClientRuntimeError::io(
                        "writing TLS handshake",
                        io::Error::new(io::ErrorKind::WriteZero, "TLS writer made no progress"),
                    ));
                }
                Ok(_) => continue,
                Err(error) if is_bounded_wait(&error) => continue,
                Err(error) => {
                    return Err(RealityClientRuntimeError::io(
                        "writing TLS handshake",
                        error,
                    ));
                }
            }
        }

        if !connection.connection().is_handshaking() {
            debug_assert!(boundary.is_at_record_boundary());
            break;
        }

        if connection.connection().wants_read() {
            let timeout = phase.io_slice_at(Instant::now())?;
            socket.set_read_timeout(Some(timeout)).map_err(|error| {
                RealityClientRuntimeError::io("setting TLS read timeout", error)
            })?;
            match connection
                .connection_mut()
                .read_tls(&mut boundary.reader(socket))
            {
                Ok(0) => return Err(RealityClientRuntimeError::UnexpectedHandshakeEof),
                Ok(_) => {
                    connection.connection_mut().process_new_packets()?;
                    continue;
                }
                Err(error) if is_bounded_wait(&error) => continue,
                Err(error) => {
                    return Err(RealityClientRuntimeError::io(
                        "reading TLS handshake",
                        error,
                    ));
                }
            }
        }

        return Err(RealityClientRuntimeError::HandshakeStalled);
    }
    Ok(())
}

fn is_bounded_wait(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::Interrupted | io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
    )
}

fn clear_handshake_timeouts(socket: &TcpStream) -> Result<(), RealityClientRuntimeError> {
    socket
        .set_read_timeout(None)
        .map_err(|error| RealityClientRuntimeError::io("clearing TLS read timeout", error))?;
    socket
        .set_write_timeout(None)
        .map_err(|error| RealityClientRuntimeError::io("clearing TLS write timeout", error))
}

/// This pump intentionally accepts only `Write`. Rustls `Stream` uses
/// `complete_io`, which can read on `WouldBlock`; read-Direct forbids that.
fn flush_tls_records(connection: &mut ClientConnection, output: &mut impl Write) -> io::Result<()> {
    connection.writer().flush()?;
    while connection.wants_write() {
        if connection.write_tls(output)? == 0 {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "Reality TLS writer made no progress",
            ));
        }
    }
    output.flush()
}

fn flush_client_tls(
    connection: &mut ClientConnection,
    output: &mut impl Write,
    deferred_error: &mut Option<io::Error>,
) -> io::Result<()> {
    if let Some(error) = deferred_error.take() {
        return Err(error);
    }
    flush_tls_records(connection, output)
}

fn write_client_tls(
    connection: &mut ClientConnection,
    output: &mut impl Write,
    deferred_error: &mut Option<io::Error>,
    input: &[u8],
) -> io::Result<usize> {
    if input.is_empty() {
        return Ok(0);
    }
    flush_client_tls(connection, output, deferred_error)?;
    let accepted = connection.writer().write(input)?;
    if accepted > 0
        && let Err(error) = flush_tls_records(connection, output)
    {
        // The plaintext was accepted and must not be replayed. Surface an
        // output failure on the next write/flush without losing its cause.
        *deferred_error = Some(error);
    }
    Ok(accepted)
}

/// Typed result of a completed TLS 1.3 handshake.
///
/// Callers must explicitly distinguish an authenticated Reality connection
/// from an ordinary `WebPKI` fallback before sending proxy credentials.
#[derive(Debug)]
pub enum EstablishedRealityClient {
    RealityAuthenticated(RealityClientStream),
    WebPkiFallback(RealityClientStream),
}

/// Long-lived TLS stream after temporary handshake deadlines were removed.
pub struct RealityClientStream {
    socket: TcpStream,
    connection: PhysicalRealityClientConnection,
    tls_record: TlsRecordBoundary,
    direct_control: Option<RealityDirectControl>,
    direct_write: bool,
    sent_close_notify: bool,
    deferred_write_error: Option<io::Error>,
}

impl fmt::Debug for RealityClientStream {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RealityClientStream")
            .field("local_addr", &self.socket.local_addr())
            .field("peer_addr", &self.socket.peer_addr())
            .field("alpn", &self.connection.connection().alpn_protocol())
            .finish_non_exhaustive()
    }
}

impl RealityClientStream {
    /// # Errors
    ///
    /// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
    pub fn into_async_parts(
        self,
    ) -> io::Result<(
        TcpStream,
        PhysicalRealityClientConnection,
        TlsRecordBoundary,
        Option<RealityDirectControl>,
        bool,
        bool,
    )> {
        if let Some(error) = self.deferred_write_error {
            return Err(error);
        }
        Ok((
            self.socket,
            self.connection,
            self.tls_record,
            self.direct_control,
            self.direct_write,
            self.sent_close_notify,
        ))
    }

    /// Reports whether authenticated directional Reality bypass is available.
    #[must_use]
    pub fn direct_capability(&self) -> weneed_vision_core::RawBypassCapability {
        if self.connection.verification_outcome()
            == RealityCertificateVerification::RealityAuthenticated
            && !self.connection.connection().is_handshaking()
        {
            weneed_vision_core::RawBypassCapability::BufferedCopy
        } else {
            weneed_vision_core::RawBypassCapability::Unavailable
        }
    }

    fn require_direct_authentication(&self) -> io::Result<()> {
        if self.direct_capability() == weneed_vision_core::RawBypassCapability::Unavailable {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "Reality Direct requires a completed Reality-authenticated handshake",
            ));
        }
        Ok(())
    }

    /// Retires TLS input after the last Direct frame was fully delivered.
    ///
    /// Remaining authenticated plaintext is delivered before raw socket bytes.
    ///
    /// # Errors
    ///
    /// Rejects unauthenticated/fallback connections or a partial TLS record.
    pub fn enter_direct_read(&mut self) -> io::Result<()> {
        self.require_direct_authentication()?;
        if !self.tls_record.is_at_record_boundary() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Reality Direct read requested inside a TLS record",
            ));
        }
        self.direct_control
            .get_or_insert_with(RealityDirectControl::default)
            .request_read();
        Ok(())
    }

    /// Flushes the last Direct frame before retiring this TLS write direction.
    ///
    /// # Errors
    ///
    /// Rejects unauthenticated/fallback or already-closing connections, and
    /// propagates TLS flush errors without switching the write direction.
    pub fn enter_direct_write(&mut self) -> io::Result<()> {
        self.require_direct_authentication()?;
        if self.direct_write {
            return Ok(());
        }
        if self.sent_close_notify {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "Reality TLS write direction is already closing",
            ));
        }
        self.flush_tls()?;
        self.direct_control
            .get_or_insert_with(RealityDirectControl::default)
            .request_write();
        self.direct_write = true;
        Ok(())
    }

    fn flush_tls(&mut self) -> io::Result<()> {
        flush_client_tls(
            self.connection.connection_mut(),
            &mut self.socket,
            &mut self.deferred_write_error,
        )
    }

    /// Borrows the underlying socket for lifecycle inspection.
    #[must_use]
    pub const fn tcp_stream(&self) -> &TcpStream {
        &self.socket
    }

    /// Reports the negotiated application protocol, if any.
    #[must_use]
    pub fn negotiated_alpn(&self) -> Option<&[u8]> {
        self.connection.connection().alpn_protocol()
    }

    /// Half-closes or closes the physical TCP transport.
    ///
    /// # Errors
    ///
    /// Returns the platform socket shutdown error.
    pub fn shutdown(&self, how: Shutdown) -> io::Result<()> {
        self.socket.shutdown(how)
    }

    /// Gracefully finishes the TLS application-data write direction.
    ///
    /// TLS mode queues and flushes `close_notify`; a completed Direct write
    /// switches to TCP write shutdown without injecting another TLS record.
    /// The read direction remains available in either mode.
    ///
    /// # Errors
    ///
    /// Returns the first TLS-record write or socket half-close error. A
    /// zero-progress TLS write is reported as [`io::ErrorKind::WriteZero`].
    pub fn close_write(&mut self) -> io::Result<()> {
        if self.direct_write {
            self.socket.flush()?;
        } else {
            if !self.sent_close_notify {
                self.connection.connection_mut().send_close_notify();
                self.sent_close_notify = true;
            }
            self.flush_tls()?;
        }
        self.socket.shutdown(Shutdown::Write)
    }
}

impl Read for RealityClientStream {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if buffer.is_empty() {
            return Ok(0);
        }
        let direct_read = self
            .direct_control
            .as_ref()
            .is_some_and(RealityDirectControl::read_requested);
        if !direct_read && !self.direct_write {
            self.flush_tls()?;
        }
        loop {
            match self.connection.connection_mut().reader().read(buffer) {
                Ok(read) if read != 0 => return Ok(read),
                Ok(_) if direct_read => return self.socket.read(buffer),
                Ok(read) => return Ok(read),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                Err(error) => return Err(error),
            }
            if direct_read {
                return self.socket.read(buffer);
            }
            let read = self
                .connection
                .connection_mut()
                .read_tls(&mut self.tls_record.reader(&mut self.socket))?;
            if let Err(error) = self.connection.connection_mut().process_new_packets() {
                if !self.direct_write {
                    let _ = self.flush_tls();
                }
                return Err(io::Error::new(io::ErrorKind::InvalidData, error));
            }
            if !self.direct_write {
                self.flush_tls()?;
            }
            if read == 0 {
                return self.connection.connection_mut().reader().read(buffer);
            }
        }
    }
}

impl crate::vision_direct::VisionDirectIo for RealityClientStream {
    fn direct_capability(&self) -> weneed_vision_core::RawBypassCapability {
        Self::direct_capability(self)
    }

    fn enter_direct_read(&mut self) -> io::Result<()> {
        Self::enter_direct_read(self)
    }

    fn enter_direct_write(&mut self) -> io::Result<()> {
        Self::enter_direct_write(self)
    }
}

impl Write for RealityClientStream {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        if self.direct_write {
            return self.socket.write(buffer);
        }
        write_client_tls(
            self.connection.connection_mut(),
            &mut self.socket,
            &mut self.deferred_write_error,
            buffer,
        )
    }

    fn flush(&mut self) -> io::Result<()> {
        if self.direct_write {
            self.socket.flush()
        } else {
            self.flush_tls()
        }
    }
}

#[cfg(all(any(test, feature = "test-support"), feature = "experimental-vless-raw-async"))]
#[cfg_attr(
    not(test),
    allow(
        dead_code,
        reason = "Test fixtures inside native_tests are invoked by unit tests when test-support is built as a lib"
    )
)]
#[path = "unit_tests/reality_client_native_tests.rs"]
pub mod native_tests;

#[cfg(test)]
#[path = "unit_tests/reality_client_direct_tests.rs"]
mod direct_tests;

#[cfg(test)]
mod tests {
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::thread;

    use rustls::RootCertStore;
    use rustls::client::WebPkiServerVerifier;
    use weneed_config_adapter::{RealityPlan, StreamSecurityPlan, parse_native_config_json};

    use super::*;

    const ZERO_KEY: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

    fn policy() -> RealityClientDeadlinePolicy {
        RealityClientDeadlinePolicy::new(
            std::time::Duration::from_secs(5),
            std::time::Duration::from_secs(2),
            std::time::Duration::from_secs(2),
            std::time::Duration::from_millis(20),
        )
        .unwrap()
    }

    #[derive(Default)]
    struct RecordingSocketPolicy {
        descriptors: Mutex<Vec<crate::PlatformSocketDescriptor>>,
    }

    impl crate::PlatformSocketPolicy for RecordingSocketPolicy {
        fn protect(
            &self,
            descriptor: crate::PlatformSocketDescriptor,
            socket: crate::PlatformSocketRef<'_>,
        ) -> Result<(), crate::PlatformPolicyError> {
            if let Ok(Some(address)) = socket.local_addr() {
                assert_eq!(address.port(), 0, "Reality policy must precede bind");
            }
            self.descriptors.lock().unwrap().push(descriptor);
            Ok(())
        }
    }

    fn connector_with_platform(platform: crate::PlatformNetwork) -> RealityClientConnector {
        connector_with_platform_and_key(platform, ZERO_KEY)
    }

    pub(super) fn connector_with_platform_and_key(
        platform: crate::PlatformNetwork,
        public_key: &str,
    ) -> RealityClientConnector {
        connector_for_profile(platform, public_key, Some("chrome"), &[])
    }

    fn connector_for_profile(
        platform: crate::PlatformNetwork,
        public_key: &str,
        fingerprint: Option<&str>,
        alpn: &[&[u8]],
    ) -> RealityClientConnector {
        let mut settings = serde_json::json!({
            "serverName": "example.com",
            "publicKey": public_key,
            "shortId": "1020304050607080",
            "clientVer": "26.6.27"
        });
        if let Some(fp) = fingerprint {
            settings["fingerprint"] = serde_json::json!(fp);
        }
        let core = parse_native_config_json(
            &serde_json::json!({
                "general": {"schema": {"major": 1, "minor": 0}},
                "inbound": [{
                    "tag": "local",
                    "protocol": "socks",
                    "listen": {"address": "127.0.0.1", "port": 24436},
                    "settings": {"versions": ["5"], "udpRelay": false}
                }],
                "outbound": [{
                    "tag": "out-reality",
                    "protocol": "vless",
                    "server": {"address": "example.com", "port": 443},
                    "settings": {"uuid": "00000000-3412-4000-8000-000000000001"},
                    "security": {"type": "reality", "settings": settings}
                }],
                "route": {"final": "out-reality"}
            })
            .to_string(),
        )
        .unwrap();
        let StreamSecurityPlan::Reality(RealityPlan::Client(plan)) =
            core.outbounds()[0].stream().unwrap().security()
        else {
            panic!("expected client plan");
        };
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let roots = webpki_roots::TLS_SERVER_ROOTS
            .iter()
            .cloned()
            .collect::<RootCertStore>();
        let fallback =
            WebPkiServerVerifier::builder_with_provider(Arc::new(roots), Arc::clone(&provider))
                .build()
                .unwrap();
        RealityClientConnector::from_plan_with_platform_and_alpn(
            plan,
            [26, 6, 27],
            provider,
            fallback,
            policy(),
            platform,
            alpn,
        )
        .unwrap()
    }

    #[test]
    fn connector_builds_from_a_validated_plan_without_global_roots() {
        let platform = crate::PlatformNetwork::new(
            Arc::new(crate::AllowAllSocketPolicy),
            crate::PlatformNetworkCoverage::none().with(crate::PlatformNetworkPurpose::RealityTcp),
        );
        let connector = connector_with_platform(platform);
        assert_eq!(connector.server_name.to_str(), "example.com");
    }

    // Read extension boundaries, since an extension ID can also occur in random bytes.
    pub(super) fn client_hello_alps(record: &[u8]) -> Option<&[u8]> {
        fn length(bytes: &[u8]) -> usize {
            usize::from(u16::from_be_bytes([bytes[0], bytes[1]]))
        }
        assert_eq!(record[0], 22);
        assert_eq!(record[5], 1);
        let body = &record[9..5 + length(&record[3..])];
        let ciphers = &body[35 + usize::from(body[34])..];
        let compression = &ciphers[2 + length(ciphers)..];
        let block = &compression[1 + usize::from(compression[0])..];
        let mut extensions = &block[2..2 + length(block)];
        while !extensions.is_empty() {
            let (extension, rest) = extensions.split_at(4 + length(&extensions[2..]));
            if extension[..2] == 0x44cd_u16.to_be_bytes() {
                return Some(&extension[4..]);
            }
            extensions = rest;
        }
        None
    }

    #[test]
    fn reality_connector_uses_transport_alpn_and_gates_alps_for_every_fingerprint() {
        for fingerprint in [
            None,
            Some("rustls"),
            Some("golang"),
            Some("chrome"),
            Some("firefox"),
            Some("safari"),
            Some("randomized"),
        ] {
            for alpn in [
                &[][..],
                &[b"http/1.1".as_slice()][..],
                &[b"h2".as_slice()][..],
                &[b"h2".as_slice(), b"http/1.1".as_slice()][..],
            ] {
                let platform = PlatformNetwork::default();
                let connector = connector_for_profile(
                    platform.clone(),
                    "7Xnyxrue9cBDZzQyNOFUhMVVRVTbOXgNUKamvGuC-jY",
                    fingerprint,
                    alpn,
                );
                let mut connection = connector
                    .factory
                    .lease()
                    .unwrap()
                    .into_connection(connector.server_name.clone())
                    .unwrap();
                let mut wire = Vec::new();
                connection.connection_mut().write_tls(&mut wire).unwrap();
                let mut acceptor = rustls::server::Acceptor::default();
                acceptor.read_tls(&mut wire.as_slice()).unwrap();
                let accepted = acceptor.accept().unwrap().unwrap();
                let offered = accepted
                    .client_hello()
                    .alpn()
                    .map_or_else(Vec::new, Iterator::collect::<Vec<_>>);
                assert_eq!(offered, alpn, "{fingerprint:?}");
                let alps = client_hello_alps(&wire);
                let offers_h2 = alpn.contains(&b"h2".as_slice());
                if !offers_h2 || !matches!(fingerprint, Some("chrome" | "randomized")) {
                    assert_eq!(alps, None, "{fingerprint:?} {offered:?}");
                } else if fingerprint == Some("chrome") || alps.is_some() {
                    assert_eq!(alps, Some(&b"\x00\x03\x02h2"[..]), "{fingerprint:?}");
                }
                assert_eq!(
                    connection.verification_outcome(),
                    RealityCertificateVerification::Pending
                );
                assert_eq!(platform.report(), crate::PlatformNetworkReport::default());
            }
        }
    }

    #[cfg(feature = "experimental-vless-raw-async")]
    #[test]
    fn direct_handle_is_unavailable_before_reality_authentication() {
        let platform = crate::PlatformNetwork::new(
            Arc::new(crate::AllowAllSocketPolicy),
            crate::PlatformNetworkCoverage::none().with(crate::PlatformNetworkPurpose::RealityTcp),
        );
        // Same public X25519 fixture as weneed-transport-core/src/reality.rs.
        // The zero-key configuration fixture cannot mint a real ClientHello.
        let connector = connector_with_platform_and_key(
            platform,
            "7Xnyxrue9cBDZzQyNOFUhMVVRVTbOXgNUKamvGuC-jY",
        );
        let connection = connector
            .factory
            .lease()
            .unwrap()
            .into_connection(connector.server_name.clone())
            .unwrap();
        let (io, _peer) = tokio::io::duplex(64);
        let mut stream = EstablishedRealityAsyncStream::new(io, connection);
        assert_eq!(
            stream.direct_control().unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        assert_eq!(
            stream.direct_control_if_available().unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        assert_eq!(
            stream.reality_verification(),
            RealityCertificateVerification::Pending
        );
    }

    #[test]
    fn reality_tcp_dial_uses_the_instance_platform_boundary_before_tls() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let peer = thread::spawn(move || listener.accept().is_ok());
        let policy = Arc::new(RecordingSocketPolicy::default());
        let platform = crate::PlatformNetwork::new(
            Arc::clone(&policy),
            crate::PlatformNetworkCoverage::none().with(crate::PlatformNetworkPurpose::RealityTcp),
        );
        let connector = connector_with_platform(platform.clone());

        assert!(
            connector
                .connect(address, CancellationToken::new())
                .is_err(),
            "a peer that closes before TLS authentication cannot establish Reality"
        );
        assert!(peer.join().unwrap());

        let descriptors = policy.descriptors.lock().unwrap();
        assert_eq!(descriptors.len(), 1);
        assert_eq!(descriptors[0].attempt_id(), 1);
        assert_eq!(
            descriptors[0].purpose(),
            crate::PlatformNetworkPurpose::RealityTcp
        );
        assert_eq!(descriptors[0].kind(), crate::PlatformSocketKind::Tcp);
        assert_eq!(descriptors[0].family(), crate::PlatformAddressFamily::Ipv4);
        drop(descriptors);
        let report = platform.report();
        assert_eq!(report.sockets_created(), 1);
        assert_eq!(report.policy_calls(), 1);
        assert_eq!(report.sockets_protected(), 1);
        assert_eq!(report.sockets_bound(), 1);
        assert_eq!(report.connects_started(), 1);
        assert_eq!(report.connects_completed(), 1);
        assert_eq!(report.failures(), 0);
    }

    #[test]
    fn caller_source_is_forwarded_to_the_platform_attempt() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let platform = crate::PlatformNetwork::new(
            Arc::new(crate::AllowAllSocketPolicy),
            crate::PlatformNetworkCoverage::none().with(crate::PlatformNetworkPurpose::RealityTcp),
        );
        let connector = connector_with_platform(platform.clone());

        let error = connector
            .connect_with_context(
                address,
                Some(IpAddr::V6(std::net::Ipv6Addr::LOCALHOST)),
                None,
                CancellationToken::new(),
            )
            .unwrap_err();
        assert!(matches!(
            error,
            RealityClientRuntimeError::Platform(crate::PlatformNetworkError::SourceFamilyMismatch)
        ));
        assert_eq!(platform.report().sockets_created(), 0);
    }

    #[test]
    fn expired_caller_deadline_prevents_the_platform_attempt() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let platform = crate::PlatformNetwork::new(
            Arc::new(crate::AllowAllSocketPolicy),
            crate::PlatformNetworkCoverage::none().with(crate::PlatformNetworkPurpose::RealityTcp),
        );
        let connector = connector_with_platform(platform.clone());

        let outer_deadline = Instant::now()
            .checked_sub(std::time::Duration::from_millis(1))
            .unwrap();
        let error = connector
            .connect_with_context(
                address,
                None,
                Some(outer_deadline),
                CancellationToken::new(),
            )
            .unwrap_err();
        assert!(matches!(
            error,
            RealityClientRuntimeError::Deadline(crate::RealityClientDeadlineError::Expired {
                phase: RealityClientPhase::TcpDial
            })
        ));
        assert_eq!(platform.report().sockets_created(), 0);
    }

    #[test]
    fn failed_dial_never_invokes_one_shot_preparation() {
        let preparations = AtomicUsize::new(0);
        let result: Result<(TcpStream, ()), RealityClientRuntimeError> = dial_then_prepare(
            || {
                Err(RealityClientRuntimeError::io(
                    "test dial",
                    io::Error::new(io::ErrorKind::ConnectionRefused, "refused"),
                ))
            },
            || {
                preparations.fetch_add(1, Ordering::Relaxed);
                Ok(())
            },
        );
        assert!(result.is_err());
        assert_eq!(preparations.load(Ordering::Relaxed), 0);
    }
}
