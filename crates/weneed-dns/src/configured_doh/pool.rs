// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::HashMap;
use std::hash::Hash;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use bytes::Bytes;
use h2::client::SendRequest;
use http::{HeaderMap, Method, Version};
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, RootCertStore};
use tokio::sync::{oneshot, watch};
use tokio::task::JoinHandle;
use weneed_reality_server_flight::CancellationToken;

use crate::PlatformNetwork;
use crate::tls_stream::DnsTlsStream as RustlsAsyncStream;

use super::endpoint::{
    DohEndpointRetry, DohFailure, DohHttpResponse, DohPoolBuildError, DohQueryError,
    DohQueryResult, DohTrustIdentity, PreparedDohEndpoint, finish_query_error,
    validate_query_message,
};
use super::exchange::{
    DohEstablishContext, DohSocketContext, await_until, await_with_path, build_request,
    classify_h2_error, close_connection, establish_connection, lock_recover, read_response,
    send_body, with_path_admission,
};
use super::http1;

#[derive(Clone)]
pub struct DohConnectionPool<K> {
    pub(super) inner: Arc<DohPoolInner<K>>,
}

pub(super) struct DohPoolInner<K> {
    pub(super) state: Mutex<DohPoolState<K>>,
    pub(super) next_generation: AtomicU64,
    pub(super) client_config: Option<Arc<ClientConfig>>,
    pub(super) tls_meta: Option<crate::raw_tls_config::ClientTlsSessionTemplate>,
    pub(super) native: Option<DohNativeProfile>,
    pub(super) trust_identity: DohTrustIdentity,
    pub(super) platform: PlatformNetwork,
    pub(super) network_cancellation: CancellationToken,
}

#[derive(Clone)]
pub struct DohNativeProfile {
    pub server_name: Option<ServerName<'static>>,
    pub require_tls13: bool,
    pub allow_http1: bool,
    pub request: DohRequestProfile,
    pub ech: Option<crate::ech_client::PreparedClientEch>,
}

#[derive(Clone)]
pub struct DohRequestProfile {
    pub method: Method,
    pub headers: HeaderMap,
}

pub(super) struct DohPoolState<K> {
    pub(super) closing: bool,
    pub(super) slots: HashMap<K, DohPoolSlot>,
}

pub(super) enum DohPoolSlot {
    Connecting {
        token: u64,
        changed: watch::Sender<ConnectionProgress>,
    },
    Ready(Arc<DohConnection>),
}

pub(super) struct DohConnection {
    pub(super) generation: u64,
    pub(super) sender: Mutex<Option<SendRequest<Bytes>>>,
    pub(super) terminal: watch::Receiver<Option<DohDriverTerminal>>,
    pub(super) driver: Mutex<Option<AbortOnDropDriver>>,
    pub(super) path_lease: Option<crate::PathLease>,
    pub(super) tls_guard: Option<crate::raw_tls_config::ClientTlsSessionGuard>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum DohDriverTerminal {
    NetworkScope,
    Clean,
    GoAway,
    PeerEof,
    Tls,
    H2,
}

pub(super) enum InitialH2Progress {
    Settings(Result<(), oneshot::error::RecvError>),
    Driver(Result<(), h2::Error>),
}

pub(super) struct DohLease {
    pub(super) connection: Arc<DohConnection>,
    pub(super) sender: SendRequest<Bytes>,
    pub(super) reused: bool,
}

pub(super) struct DohHttp1Socket {
    pub(super) generation: u64,
    pub(super) stream: Box<
        crate::platform_network::OutboundSocket<
            RustlsAsyncStream<
                ClientConnection,
                weneed_platform_net::anti_dpi::MaybeAntiDpiTcpStream,
            >,
        >,
    >,
    pub(super) path_lease: Option<crate::PathLease>,
}

pub(super) enum NegotiatedConnection<H2> {
    Http1(DohHttp1Socket),
    Http2(H2),
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum ConnectionProgress {
    Establishing,
    Finished,
    OneShot,
}

pub(super) enum AcquireAction {
    Ready(Arc<DohConnection>),
    Wait { token: u64, changed: watch::Receiver<ConnectionProgress> },
    Create {
        token: u64,
        changed: watch::Sender<ConnectionProgress>,
    },
    Retire(Arc<DohConnection>),
    Displaced(u64),
    Closed,
}

#[derive(Clone, Copy)]
pub(super) enum DohAcquireFailure {
    Failure {
        failure: DohFailure,
        new_connections: usize,
    },
    StaleGeneration {
        generation: u64,
        failure: DohFailure,
    },
    DisplacedGeneration(u64),
}

pub(super) fn finish_acquire_error(
    error: DohAcquireFailure,
    prior: Option<u64>,
    new_connections: usize,
) -> DohQueryError {
    let (failure, retired, added) = match error {
        DohAcquireFailure::StaleGeneration {
            generation,
            failure,
        } => (failure, Some(generation), 0),
        DohAcquireFailure::DisplacedGeneration(generation) => (DohFailure::H2, Some(generation), 0),
        DohAcquireFailure::Failure {
            failure,
            new_connections,
        } => (failure, None, new_connections),
    };
    finish_query_error(
        failure,
        prior,
        retired,
        new_connections.saturating_add(added),
        true,
    )
}

pub(super) struct DohLeaseFailure {
    pub(super) failure: DohFailure,
    pub(super) retired_generation: Option<u64>,
    pub(super) pre_stream_retryable: bool,
    pub(super) body_not_committed: bool,
}

impl DohLeaseFailure {
    pub(super) const fn without_retirement(failure: DohFailure, body_not_committed: bool) -> Self {
        Self {
            failure,
            retired_generation: None,
            pre_stream_retryable: false,
            body_not_committed,
        }
    }
}

impl From<DohFailure> for DohAcquireFailure {
    fn from(failure: DohFailure) -> Self {
        Self::Failure {
            failure,
            new_connections: 0,
        }
    }
}

pub(super) struct DohEstablishError {
    pub(super) failure: DohFailure,
    pub(super) new_connections: usize,
}

impl DohEstablishError {
    pub(super) const fn before_connect(failure: DohFailure) -> Self {
        Self {
            failure,
            new_connections: 0,
        }
    }

    pub(super) const fn after_connect(failure: DohFailure) -> Self {
        Self {
            failure,
            new_connections: 1,
        }
    }
}

pub(super) struct ConnectingReservation<K>
where
    K: Eq + Hash,
{
    pub(super) inner: Arc<DohPoolInner<K>>,
    pub(super) key: K,
    pub(super) token: u64,
    pub(super) changed: watch::Sender<ConnectionProgress>,
    pub(super) armed: bool,
}

impl<K> ConnectingReservation<K>
where
    K: Eq + Hash,
{
    pub(super) fn new(inner: Arc<DohPoolInner<K>>, key: K, token: u64, changed: watch::Sender<ConnectionProgress>) -> Self {
        Self {
            inner,
            key,
            token,
            changed,
            armed: true,
        }
    }

    pub(super) fn publish_wake(&mut self) {
        self.changed.send_replace(ConnectionProgress::Finished);
        self.armed = false;
    }

    pub(super) fn release_one_shot(&mut self) -> bool {
        let mut state = lock_recover(&self.inner.state);
        if state.closing || !matches!(state.slots.get(&self.key),
            Some(DohPoolSlot::Connecting { token, .. }) if *token == self.token)
        {
            return false;
        }
        state.slots.remove(&self.key);
        drop(state);
        self.changed.send_replace(ConnectionProgress::OneShot);
        self.armed = false;
        true
    }
}

impl<K> Drop for ConnectingReservation<K>
where
    K: Eq + Hash,
{
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let mut state = lock_recover(&self.inner.state);
        if matches!(
            state.slots.get(&self.key),
            Some(DohPoolSlot::Connecting { token, .. }) if *token == self.token
        ) {
            state.slots.remove(&self.key);
        }
        drop(state);
        self.changed.send_replace(ConnectionProgress::Finished);
    }
}

pub(super) struct AbortOnDropDriver {
    pub(super) handle: Option<JoinHandle<()>>,
}

impl AbortOnDropDriver {
    pub(super) const fn new(handle: JoinHandle<()>) -> Self {
        Self {
            handle: Some(handle),
        }
    }

    pub(super) async fn abort_and_join(&mut self) {
        let Some(handle) = self.handle.as_mut() else {
            return;
        };
        handle.abort();
        let _ = handle.await;
        self.handle.take();
    }
}

impl Drop for AbortOnDropDriver {
    fn drop(&mut self) {
        if let Some(handle) = &self.handle {
            handle.abort();
        }
    }
}

pub(super) struct DohLeaseRequest {
    pub(super) deadline: Instant,
    pub(super) cancellation: watch::Receiver<bool>,
    pub(super) scope: Option<crate::ResolverScope>,
}

impl<K> DohConnectionPool<K>
where
    K: Clone + Eq + Hash,
{
    /// Builds a `DoH` connection pool trusting the active public `WebPKI` root store.
    ///
    /// # Errors
    ///
    /// Returns [`DohPoolBuildError::TlsConfiguration`] if the TLS client configuration
    /// cannot be constructed.
    pub fn public_webpki_with_network(
        platform: PlatformNetwork,
        network_cancellation: CancellationToken,
    ) -> Result<Self, DohPoolBuildError> {
        Self::public_webpki_with_live_reload(
            crate::live_reload::current_registry().as_ref(),
            platform,
            network_cancellation,
        )
    }

    /// Builds a `DoH` connection pool trusting public `WebPKI` roots, optionally wired to a
    /// live-reload trust/clock registry.
    ///
    /// # Errors
    ///
    /// Returns [`DohPoolBuildError::TlsConfiguration`] if the TLS client configuration
    /// cannot be constructed.
    pub fn public_webpki_with_live_reload(
        live_reload: Option<&Arc<crate::live_reload::LiveReloadRegistry>>,
        platform: PlatformNetwork,
        network_cancellation: CancellationToken,
    ) -> Result<Self, DohPoolBuildError> {
        if let Some(reg) = live_reload {
            let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
            let builder = ClientConfig::builder_with_details(
                Arc::clone(&provider),
                reg.time_provider(),
            )
            .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
            .map_err(|_| DohPoolBuildError::TlsConfiguration)?;
            let mut client_config = if let Ok(verifier) = reg.default_trust_verifier(&provider) {
                builder
                    .dangerous()
                    .with_custom_certificate_verifier(verifier)
                    .with_no_client_auth()
            } else {
                builder
                    .with_root_certificates(reg.default_roots_snapshot())
                    .with_no_client_auth()
            };
            client_config.alpn_protocols = vec![b"h2".to_vec()];
            client_config.resumption = Arc::new(
                crate::live_reload::GenerationClientSessionStore::new(
                    reg.tls_auth_gen_handle(),
                    None,
                ),
            )
            .into_resumption();
            return Ok(Self::with_client_config_and_tls_meta(
                Arc::new(client_config),
                DohTrustIdentity::PublicWebPki,
                platform,
                network_cancellation,
                None,
                Some(crate::raw_tls_config::ClientTlsSessionTemplate::from_live_reload(reg)),
            ));
        }
        let roots = webpki_roots::TLS_SERVER_ROOTS
            .iter()
            .cloned()
            .collect::<RootCertStore>();
        Self::from_roots_with_live_reload(
            roots,
            DohTrustIdentity::PublicWebPki,
            None,
            platform,
            network_cancellation,
        )
    }

    /// Builds a `DoH` connection pool trusting explicit `roots`.
    ///
    /// # Errors
    ///
    /// Returns [`DohPoolBuildError::TlsConfiguration`] if the TLS client configuration
    /// cannot be constructed.
    pub fn from_roots(
        roots: RootCertStore,
        trust_identity: DohTrustIdentity,
        platform: PlatformNetwork,
        network_cancellation: CancellationToken,
    ) -> Result<Self, DohPoolBuildError> {
        Self::from_roots_with_live_reload(
            roots,
            trust_identity,
            crate::live_reload::current_registry().as_ref(),
            platform,
            network_cancellation,
        )
    }

    /// Builds a `DoH` connection pool trusting explicit `roots` with an optional live-reload
    /// time provider.
    ///
    /// # Errors
    ///
    /// Returns [`DohPoolBuildError::TlsConfiguration`] if the TLS client configuration
    /// cannot be constructed.
    pub fn from_roots_with_live_reload(
        roots: RootCertStore,
        trust_identity: DohTrustIdentity,
        live_reload: Option<&Arc<crate::live_reload::LiveReloadRegistry>>,
        platform: PlatformNetwork,
        network_cancellation: CancellationToken,
    ) -> Result<Self, DohPoolBuildError> {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let builder = match live_reload {
            Some(reg) => ClientConfig::builder_with_details(provider, reg.time_provider()),
            None => ClientConfig::builder_with_provider(provider),
        };
        let mut client_config = builder
            .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
            .map_err(|_| DohPoolBuildError::TlsConfiguration)?
            .with_root_certificates(roots)
            .with_no_client_auth();
        client_config.alpn_protocols = vec![b"h2".to_vec()];
        if let Some(reg) = live_reload {
            client_config.resumption = Arc::new(
                crate::live_reload::GenerationClientSessionStore::new(
                    reg.tls_auth_gen_handle(),
                    None,
                ),
            )
            .into_resumption();
        }
        Ok(Self::with_client_config_and_tls_meta(
            Arc::new(client_config),
            trust_identity,
            platform,
            network_cancellation,
            None,
            live_reload.map(crate::raw_tls_config::ClientTlsSessionTemplate::from_live_reload),
        ))
    }

    #[must_use]
    pub fn with_client_config(
        client_config: Arc<ClientConfig>,
        trust_identity: DohTrustIdentity,
        platform: PlatformNetwork,
        network_cancellation: CancellationToken,
        native: Option<DohNativeProfile>,
    ) -> Self {
        Self::with_transport(
            Some(client_config),
            None,
            trust_identity,
            platform,
            network_cancellation,
            native,
        )
    }

    #[must_use]
    pub fn with_client_config_and_tls_meta(
        client_config: Arc<ClientConfig>,
        trust_identity: DohTrustIdentity,
        platform: PlatformNetwork,
        network_cancellation: CancellationToken,
        native: Option<DohNativeProfile>,
        tls_meta: Option<crate::raw_tls_config::ClientTlsSessionTemplate>,
    ) -> Self {
        Self::with_transport(
            Some(client_config),
            tls_meta,
            trust_identity,
            platform,
            network_cancellation,
            native,
        )
    }

    #[must_use]
    pub fn with_cleartext(
        platform: PlatformNetwork,
        network_cancellation: CancellationToken,
        request: DohRequestProfile,
    ) -> Self {
        Self::with_transport(
            None,
            None,
            DohTrustIdentity::Cleartext,
            platform,
            network_cancellation,
            Some(DohNativeProfile {
                server_name: None,
                require_tls13: false,
                allow_http1: false,
                request,
                ech: None,
            }),
        )
    }

    pub(super) fn with_transport(
        client_config: Option<Arc<ClientConfig>>,
        tls_meta: Option<crate::raw_tls_config::ClientTlsSessionTemplate>,
        trust_identity: DohTrustIdentity,
        platform: PlatformNetwork,
        network_cancellation: CancellationToken,
        native: Option<DohNativeProfile>,
    ) -> Self {
        Self {
            inner: Arc::new(DohPoolInner {
                state: Mutex::new(DohPoolState {
                    closing: false,
                    slots: HashMap::new(),
                }),
                next_generation: AtomicU64::new(1),
                client_config,
                tls_meta,
                native,
                trust_identity,
                platform,
                network_cancellation,
            }),
        }
    }

    /// Builds a test `DoH` connection pool trusting `roots` on the default platform network.
    ///
    /// # Errors
    ///
    /// Returns [`DohPoolBuildError::TlsConfiguration`] if the TLS client configuration
    /// cannot be constructed.
    #[cfg(test)]
    pub fn test_roots(
        roots: RootCertStore,
        trust_identity: u64,
    ) -> Result<Self, DohPoolBuildError> {
        Self::test_roots_with_network(
            roots,
            trust_identity,
            PlatformNetwork::default(),
            CancellationToken::new(),
        )
    }

    /// Builds a test `DoH` connection pool trusting `roots` on an explicit platform network.
    ///
    /// # Errors
    ///
    /// Returns [`DohPoolBuildError::TlsConfiguration`] if the TLS client configuration
    /// cannot be constructed.
    #[cfg(test)]
    pub fn test_roots_with_network(
        roots: RootCertStore,
        trust_identity: u64,
        platform: PlatformNetwork,
        network_cancellation: CancellationToken,
    ) -> Result<Self, DohPoolBuildError> {
        Self::from_roots(
            roots,
            DohTrustIdentity::Test(trust_identity),
            platform,
            network_cancellation,
        )
    }

    #[must_use]
    pub fn trust_identity(&self) -> DohTrustIdentity {
        self.inner.trust_identity.clone()
    }

    #[cfg(test)]
    #[must_use]
    pub fn platform_network(&self) -> PlatformNetwork {
        self.inner.platform.clone()
    }

    #[cfg(test)]
    #[must_use]
    pub fn network_cancellation(&self) -> CancellationToken {
        self.inner.network_cancellation.clone()
    }

    #[cfg(test)]
    pub fn test_invalidate_ready_sender(&self, key: &K) -> Option<u64> {
        let state = lock_recover(&self.inner.state);
        let DohPoolSlot::Ready(connection) = state.slots.get(key)? else {
            return None;
        };
        lock_recover(&connection.sender).take()?;
        Some(connection.generation)
    }

    /// Executes an unscoped `DoH` query against `endpoint` in tests.
    ///
    /// # Errors
    ///
    /// Returns [`DohQueryError`] if connection establishment, request framing, or response
    /// validation fails.
    #[cfg(test)]
    pub async fn query(
        &self,
        key: K,
        endpoint: &PreparedDohEndpoint,
        routed_endpoint: SocketAddr,
        dns_message: &[u8],
        deadline: Instant,
        cancellation: watch::Receiver<bool>,
    ) -> Result<DohQueryResult, DohQueryError> {
        self.query_scoped(
            key,
            endpoint,
            routed_endpoint,
            dns_message,
            deadline,
            cancellation,
            None,
        )
        .await
    }

    /// Executes a `DoH` query against `endpoint` bound to an optional resolver `scope`.
    ///
    /// # Errors
    ///
    /// Returns [`DohQueryError`] if the query fails validation, path admission, transport
    /// establishment, HTTP exchange, or response verification.
    #[allow(
        clippy::too_many_arguments,
        reason = "logical endpoint and network scope remain explicit through parent and stream admission"
    )]
    pub async fn query_scoped(
        &self,
        key: K,
        endpoint: &PreparedDohEndpoint,
        routed_endpoint: SocketAddr,
        dns_message: &[u8],
        deadline: Instant,
        cancellation: watch::Receiver<bool>,
        scope: Option<crate::ResolverScope>,
    ) -> Result<DohQueryResult, DohQueryError> {
        validate_query_message(dns_message)?;
        with_path_admission(&self.inner.platform, None, scope, || ())
            .map_err(|failure| DohQueryError::new(failure, 0, DohEndpointRetry::Never))?;
        let server_name = self.inner.native.as_ref()
            .and_then(|profile| profile.server_name.clone())
            .unwrap_or_else(|| endpoint.tls_server_name());
        let mut allow_pre_stream_rebuild = true;
        let mut prior_retired = None;
        let mut new_connections = 0_usize;
        loop {
            let lease = match Box::pin(self.acquire(
                key.clone(),
                routed_endpoint,
                server_name.clone(),
                deadline,
                cancellation.clone(),
                scope,
            ))
            .await
            {
                Ok(NegotiatedConnection::Http2(lease)) => lease,
                Ok(NegotiatedConnection::Http1(socket)) => {
                    new_connections = new_connections.saturating_add(1);
                    let generation = socket.generation;
                    let response = Box::pin(self.query_http1(
                        socket, endpoint, dns_message, deadline, cancellation, scope,
                    ))
                    .await;
                    return response.map(|response| DohQueryResult {
                        body: response.body, age: response.age, connection_generation: generation, new_connections,
                    }).map_err(|failure| finish_query_error(failure, prior_retired, None, new_connections, false));
                }
                Err(DohAcquireFailure::StaleGeneration {
                    generation,
                    failure,
                }) if allow_pre_stream_rebuild && failure != DohFailure::NetworkScope => {
                    allow_pre_stream_rebuild = false;
                    prior_retired.get_or_insert(generation);
                    continue;
                }
                Err(error) => {
                    return Err(finish_acquire_error(error, prior_retired, new_connections));
                }
            };
            let generation = lease.connection.generation;
            let reused = lease.reused;
            if !reused {
                new_connections = new_connections.saturating_add(1);
            }
            match Box::pin(self.query_lease(
                &key,
                endpoint,
                lease,
                dns_message,
                DohLeaseRequest {
                    deadline,
                    cancellation: cancellation.clone(),
                    scope,
                },
            ))
            .await
            {
                Ok(response) => {
                    return Ok(DohQueryResult {
                        body: response.body,
                        age: response.age,
                        connection_generation: generation,
                        new_connections,
                    });
                }
                Err(error)
                    if error.pre_stream_retryable
                        && error.retired_generation.is_some()
                        && allow_pre_stream_rebuild =>
                {
                    allow_pre_stream_rebuild = false;
                    prior_retired.get_or_insert(generation);
                }
                Err(error) => {
                    return Err(finish_query_error(
                        error.failure,
                        prior_retired,
                        error.retired_generation,
                        new_connections,
                        error.body_not_committed,
                    ));
                }
            }
        }
    }

    pub(super) async fn query_http1(
        &self,
        socket: DohHttp1Socket,
        endpoint: &PreparedDohEndpoint,
        dns_message: &[u8],
        deadline: Instant,
        cancellation: watch::Receiver<bool>,
        scope: Option<crate::ResolverScope>,
    ) -> Result<DohHttpResponse, DohFailure> {
        let profile = &self.inner.native.as_ref().ok_or(DohFailure::LocalConstruction)?.request;
        let request = http1::encode_request(endpoint, profile, dns_message)?;
        let path = DohSocketContext {
            deadline, cancellation, platform: &self.inner.platform, scope, path_lease: socket.path_lease,
        };
        Box::pin(http1::exchange(*socket.stream, &request, &profile.method, &path)).await
    }

    pub(super) async fn query_lease(
        &self,
        key: &K,
        endpoint: &PreparedDohEndpoint,
        lease: DohLease,
        dns_message: &[u8],
        req: DohLeaseRequest,
    ) -> Result<DohHttpResponse, DohLeaseFailure> {
        let DohLeaseRequest {
            deadline,
            cancellation,
            scope,
        } = req;
        let DohLease {
            connection, sender, ..
        } = lease;
        let sender = await_with_path(
            sender.ready(),
            deadline,
            cancellation.clone(),
            &self.inner.platform,
            connection.path_lease.as_ref(),
            scope,
        )
        .await;
        let mut sender = self
            .refine_query_stage(key, &connection, sender, true)
            .await?;
        let native = self.inner.native.as_ref();
        let request = build_request(
            endpoint, dns_message, native.map(|profile| &profile.request), Version::HTTP_2,
        )
            .map_err(|failure| DohLeaseFailure::without_retirement(failure, true))?;
        let has_body = request.method() == Method::POST;
        let request = with_path_admission(
            &self.inner.platform,
            connection.path_lease.as_ref(),
            scope,
            || sender.send_request(request, !has_body),
        );
        let (response, send_stream) = self
            .refine_query_stage(key, &connection, request, true)
            .await?;
        if has_body {
            let sent = with_path_admission(
                &self.inner.platform,
                connection.path_lease.as_ref(),
                scope,
                || send_body(send_stream, dns_message, deadline, &cancellation),
            )
            .flatten();
            if let Err(failure) = sent {
                return Err(self
                    .refine_and_retire_lease_failure(key, &connection, failure, false)
                    .await);
            }
        }
        let response = await_with_path(
            response,
            deadline,
            cancellation.clone(),
            &self.inner.platform,
            connection.path_lease.as_ref(),
            scope,
        )
        .await;
        let response = self
            .refine_query_stage(key, &connection, response, false)
            .await?;
        match await_with_path(
            read_response(response, deadline, cancellation.clone(), native.is_some()),
            deadline,
            cancellation,
            &self.inner.platform,
            connection.path_lease.as_ref(),
            scope,
        )
        .await
        .flatten()
        {
            Ok(body) => Ok(body),
            Err(failure) => Err(self
                .refine_and_retire_lease_failure(key, &connection, failure, false)
                .await),
        }
    }

    pub(super) async fn refine_query_stage<T>(
        &self,
        key: &K,
        connection: &Arc<DohConnection>,
        result: Result<Result<T, h2::Error>, DohFailure>,
        pre_stream: bool,
    ) -> Result<T, DohLeaseFailure> {
        match result.and_then(|result| result.map_err(|error| classify_h2_error(&error))) {
            Ok(value) => Ok(value),
            Err(failure) => Err(self
                .refine_and_retire_lease_failure(key, connection, failure, pre_stream)
                .await),
        }
    }

    pub(super) async fn refine_and_retire_lease_failure(
        &self,
        key: &K,
        connection: &Arc<DohConnection>,
        failure: DohFailure,
        pre_stream_retryable: bool,
    ) -> DohLeaseFailure {
        let failure = connection.refine_fatal_failure(failure);
        let retired_generation = failure
            .retires_connection()
            .then_some(connection.generation);
        if let Some(generation) = retired_generation {
            self.retire(key, generation).await;
        }
        DohLeaseFailure {
            failure,
            retired_generation,
            pre_stream_retryable: pre_stream_retryable && failure != DohFailure::NetworkScope,
            body_not_committed: pre_stream_retryable,
        }
    }

    pub(super) fn select_acquire_action(
        &self,
        key: &K,
        waited_generation: &mut Option<u64>,
    ) -> Result<AcquireAction, DohFailure> {
        let mut state = lock_recover(&self.inner.state);
        let current_generation = state.slots.get(key).map(|slot| match slot {
            DohPoolSlot::Connecting { token, .. } => *token,
            DohPoolSlot::Ready(connection) => connection.generation,
        });
        if let Some(generation) = waited_generation
            .take()
            .filter(|generation| current_generation != Some(*generation))
        {
            return Ok(AcquireAction::Displaced(generation));
        }
        Ok(if state.closing {
            AcquireAction::Closed
        } else {
            match state.slots.get(key) {
                Some(DohPoolSlot::Ready(connection))
                    if connection.is_healthy() && connection.has_sender() =>
                {
                    AcquireAction::Ready(Arc::clone(connection))
                }
                Some(DohPoolSlot::Ready(connection)) => {
                    let connection = Arc::clone(connection);
                    state.slots.remove(key);
                    AcquireAction::Retire(connection)
                }
                Some(DohPoolSlot::Connecting { token, changed }) => {
                    AcquireAction::Wait { token: *token, changed: changed.subscribe() }
                }
                None => {
                    let token = self.reserve_generation()?;
                    let (changed, _) = watch::channel(ConnectionProgress::Establishing);
                    state.slots.insert(
                        key.clone(),
                        DohPoolSlot::Connecting {
                            token,
                            changed: changed.clone(),
                        },
                    );
                    AcquireAction::Create { token, changed }
                }
            }
        })
    }

    pub(super) fn establish_context<'a>(
        &'a self,
        server_name: ServerName<'static>,
        routed_endpoint: SocketAddr,
        deadline: Instant,
        cancellation: watch::Receiver<bool>,
        scope: Option<crate::ResolverScope>,
    ) -> DohEstablishContext<'a> {
        DohEstablishContext {
            client_config: self.inner.client_config.clone(),
            tls_meta: self.inner.tls_meta.as_ref(),
            server_name,
            require_tls13: self
                .inner
                .native
                .as_ref()
                .is_some_and(|profile| profile.require_tls13),
            allow_http1: self.inner.native.as_ref().is_some_and(|profile| profile.allow_http1),
            routed_endpoint,
            deadline,
            cancellation,
            platform: &self.inner.platform,
            network_cancellation: &self.inner.network_cancellation,
            scope,
            ech: self.inner.native.as_ref().and_then(|profile| profile.ech.as_ref()),
        }
    }

    pub(super) async fn acquire(
        &self,
        key: K,
        routed_endpoint: SocketAddr,
        server_name: ServerName<'static>,
        deadline: Instant,
        cancellation: watch::Receiver<bool>,
        scope: Option<crate::ResolverScope>,
    ) -> Result<NegotiatedConnection<DohLease>, DohAcquireFailure> {
        let mut waited_generation = None;
        loop {
            match self.select_acquire_action(&key, &mut waited_generation)? {
                AcquireAction::Ready(connection) => {
                    if let Some(sender) = connection.clone_sender() {
                        return Ok(NegotiatedConnection::Http2(DohLease {
                            connection,
                            sender,
                            reused: true,
                        }));
                    }
                }
                AcquireAction::Wait { token, mut changed } => {
                    match await_until(changed.changed(), deadline, cancellation.clone()).await {
                        Ok(_) => {
                            waited_generation = (*changed.borrow() != ConnectionProgress::OneShot).then_some(token);
                        }
                        Err(failure) => return Err(failure.into()),
                    }
                }
                AcquireAction::Create { token, changed } => {
                    let mut reservation = ConnectingReservation::new(
                        Arc::clone(&self.inner),
                        key.clone(),
                        token,
                        changed,
                    );
                    let established = Box::pin(establish_connection(
                        token,
                        self.establish_context(
                            server_name.clone(),
                            routed_endpoint,
                            deadline,
                            cancellation.clone(),
                            scope,
                        ),
                    ))
                    .await;
                    match established {
                        Ok(NegotiatedConnection::Http2(connection)) => {
                            let published =
                                self.publish_ready_connection(&key, token, &connection, scope);
                            reservation.publish_wake();
                            if matches!(published, Ok(true)) {
                                let sender =
                                    connection.clone_sender().ok_or(DohFailure::H2PeerEof)?;
                                return Ok(NegotiatedConnection::Http2(DohLease {
                                    connection,
                                    sender,
                                    reused: false,
                                }));
                            }
                            close_connection(connection).await;
                            return Err(DohAcquireFailure::Failure {
                                failure: published.err().unwrap_or(DohFailure::PoolClosed),
                                new_connections: 1,
                            });
                        }
                        Ok(NegotiatedConnection::Http1(connection)) => {
                            let released = with_path_admission(&self.inner.platform, connection.path_lease.as_ref(), scope,
                                || reservation.release_one_shot());
                            if matches!(released, Ok(true)) {
                                return Ok(NegotiatedConnection::Http1(connection));
                            }
                            return Err(DohAcquireFailure::Failure {
                                failure: released.err().unwrap_or(DohFailure::PoolClosed), new_connections: 1,
                            });
                        }
                        Err(error) => {
                            return Err(DohAcquireFailure::Failure {
                                failure: error.failure,
                                new_connections: error.new_connections,
                            });
                        }
                    }
                }
                AcquireAction::Retire(connection) => {
                    let generation = connection.generation;
                    let failure = connection.terminal_failure();
                    close_connection(connection).await;
                    return Err(DohAcquireFailure::StaleGeneration {
                        generation,
                        failure,
                    });
                }
                AcquireAction::Displaced(generation) => return Err(DohAcquireFailure::DisplacedGeneration(generation)),
                AcquireAction::Closed => return Err(DohFailure::PoolClosed.into()),
            }
        }
    }

    pub(super) fn publish_ready_connection(
        &self,
        key: &K,
        token: u64,
        connection: &Arc<DohConnection>,
        scope: Option<crate::ResolverScope>,
    ) -> Result<bool, DohFailure> {
        with_path_admission(
            &self.inner.platform,
            connection.path_lease.as_ref(),
            scope,
            || {
                let mut state = lock_recover(&self.inner.state);
                if state.closing {
                    false
                } else if matches!(state.slots.get(key), Some(DohPoolSlot::Connecting { token: current, .. }) if *current == token)
                {
                    state
                        .slots
                        .insert(key.clone(), DohPoolSlot::Ready(Arc::clone(connection)));
                    true
                } else {
                    false
                }
            },
        )
    }

    pub(super) fn reserve_generation(&self) -> Result<u64, DohFailure> {
        self.inner
            .next_generation
            .try_update(Ordering::AcqRel, Ordering::Acquire, |value| {
                value.checked_add(1)
            })
            .map_err(|_| DohFailure::GenerationExhausted)
    }

    pub(super) async fn retire(&self, key: &K, generation: u64) {
        let retired = {
            let mut state = lock_recover(&self.inner.state);
            match state.slots.get(key) {
                Some(DohPoolSlot::Ready(connection)) if connection.generation == generation => {
                    match state.slots.remove(key) {
                        Some(DohPoolSlot::Ready(connection)) => Some(connection),
                        _ => None,
                    }
                }
                _ => None,
            }
        };
        if let Some(connection) = retired {
            close_connection(connection).await;
        }
    }

    pub async fn retire_matching(&self, mut predicate: impl FnMut(&K) -> bool) -> usize {
        let (removed, connections) = {
            let mut state = lock_recover(&self.inner.state);
            let keys = state
                .slots
                .keys()
                .filter(|key| predicate(key))
                .cloned()
                .collect::<Vec<_>>();
            let mut connections = Vec::with_capacity(keys.len());
            let mut removed = 0_usize;
            for key in keys {
                let Some(slot) = state.slots.remove(&key) else {
                    continue;
                };
                removed = removed.saturating_add(1);
                match slot {
                    DohPoolSlot::Connecting { changed, .. } => {
                        changed.send_replace(ConnectionProgress::Finished);
                    }
                    DohPoolSlot::Ready(connection) => connections.push(connection),
                }
            }
            (removed, connections)
        };
        for connection in connections {
            close_connection(connection).await;
        }
        removed
    }

    #[cfg(test)]
    #[must_use]
    pub fn test_slot_count(&self) -> usize {
        lock_recover(&self.inner.state).slots.len()
    }

    pub async fn shutdown(&self) {
        let connections = {
            let mut state = lock_recover(&self.inner.state);
            state.closing = true;
            let slots = std::mem::take(&mut state.slots);
            slots
                .into_values()
                .filter_map(|slot| match slot {
                    DohPoolSlot::Connecting { changed, .. } => {
                        changed.send_replace(ConnectionProgress::Finished);
                        None
                    }
                    DohPoolSlot::Ready(connection) => Some(connection),
                })
                .collect::<Vec<_>>()
        };
        for connection in connections {
            close_connection(connection).await;
        }
    }
}

impl DohConnection {
    pub(super) fn is_healthy(&self) -> bool {
        self.terminal.borrow().is_none()
            && !self
                .path_lease
                .as_ref()
                .is_some_and(crate::PathLease::is_cancelled)
            && !self
                .tls_guard
                .as_ref()
                .is_some_and(crate::raw_tls_config::ClientTlsSessionGuard::is_stale)
    }

    pub(super) fn has_sender(&self) -> bool {
        lock_recover(&self.sender).is_some()
    }

    pub(super) fn clone_sender(&self) -> Option<SendRequest<Bytes>> {
        lock_recover(&self.sender).as_ref().cloned()
    }

    pub(super) fn terminal_failure(&self) -> DohFailure {
        if self
            .path_lease
            .as_ref()
            .is_some_and(crate::PathLease::is_cancelled)
        {
            return DohFailure::NetworkScope;
        }
        if self
            .tls_guard
            .as_ref()
            .is_some_and(crate::raw_tls_config::ClientTlsSessionGuard::is_stale)
        {
            return DohFailure::Tls;
        }
        match *self.terminal.borrow() {
            Some(DohDriverTerminal::NetworkScope) => DohFailure::NetworkScope,
            Some(DohDriverTerminal::GoAway) => DohFailure::H2GoAway,
            Some(DohDriverTerminal::Tls) => DohFailure::Tls,
            Some(DohDriverTerminal::H2) => DohFailure::H2,
            Some(DohDriverTerminal::Clean | DohDriverTerminal::PeerEof) | None => {
                DohFailure::H2PeerEof
            }
        }
    }

    pub(super) fn refine_fatal_failure(&self, observed: DohFailure) -> DohFailure {
        if !observed.retires_connection() {
            return observed;
        }
        if self
            .path_lease
            .as_ref()
            .is_some_and(crate::PathLease::is_cancelled)
        {
            return DohFailure::NetworkScope;
        }
        if self
            .tls_guard
            .as_ref()
            .is_some_and(crate::raw_tls_config::ClientTlsSessionGuard::is_stale)
        {
            return DohFailure::Tls;
        }
        match *self.terminal.borrow() {
            Some(DohDriverTerminal::NetworkScope) => DohFailure::NetworkScope,
            Some(DohDriverTerminal::GoAway) => DohFailure::H2GoAway,
            Some(DohDriverTerminal::Clean | DohDriverTerminal::PeerEof) => DohFailure::H2PeerEof,
            Some(DohDriverTerminal::Tls) => DohFailure::Tls,
            Some(DohDriverTerminal::H2) | None => observed,
        }
    }
}

