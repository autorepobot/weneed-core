// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::io::{self, Cursor, Read};
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use weneed_reality_server_flight::{
    CancellationToken, FlightError, FlightLimits, IngestReport, TLS13_MAX_CIPHERTEXT_PAYLOAD,
    UndecidedTargetFlight,
};
use weneed_reality_server::{
    AuthenticatedRealityClient, ClientHelloAccumulator, ClientHelloProgress, ParsedClientHello,
    RealityCertificateTemplate, RealityServerAuthenticator,
};
use rustls::server::ServerHelloCertificateResolver;
use rustls::sign::SingleCertAndKey;
use rustls::{ServerConfig, ServerConnection};

use crate::connect::{RealityTargetConnector, connect_target, connect_target_with};
use crate::io::{
    is_peer_closed_sockopt_error, is_retryable_io, read_with_budget, write_all_with_budget,
};
use crate::{
    AuthenticatedSession, ConnectionLifetime, FallbackSession, FlightDeadlinePolicy, FlightPhase,
    HandshakeFit, PhaseBudget, RuntimeError, TargetHandshakeCapacity, TlsRecordBoundary,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RuntimeLimits {
    client_wire_bytes: usize,
    client_hello_bytes: usize,
    target_flight: FlightLimits,
}

impl RuntimeLimits {
    /// Validates and stores the bounded `ClientHello` and target-flight limits.
    ///
    /// # Errors
    ///
    /// Returns a [`RuntimeError`] when the `ClientHello` limits or target-flight
    /// limits are internally inconsistent.
    pub fn new(
        client_wire_bytes: usize,
        client_hello_bytes: usize,
        target_flight: FlightLimits,
    ) -> Result<Self, RuntimeError> {
        ClientHelloAccumulator::new(client_wire_bytes, client_hello_bytes)?;
        Ok(Self {
            client_wire_bytes,
            client_hello_bytes,
            target_flight,
        })
    }
}

/// Bounded ALPN advertisement for authenticated Reality connections. The
/// default remains no ALPN so existing callers retain prior behavior.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum RealityServerAlpnProfile {
    #[default]
    None,
    Http1,
    H2,
    H2AndHttp1,
}

impl RealityServerAlpnProfile {
    fn protocols(self) -> Vec<Vec<u8>> {
        match self {
            Self::None => Vec::new(),
            Self::Http1 => vec![b"http/1.1".to_vec()],
            Self::H2 => vec![b"h2".to_vec()],
            Self::H2AndHttp1 => vec![b"h2".to_vec(), b"http/1.1".to_vec()],
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RealityServerDirectionLimit {
    pub after_bytes: u64,
    pub bytes_per_sec: u64,
    pub burst_bytes: u64,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RealityServerFallbackLimits {
    pub upload: Option<RealityServerDirectionLimit>,
    pub download: Option<RealityServerDirectionLimit>,
    pub max_connections: Option<u32>,
}

pub struct RealityServerRuntime {
    target_address: SocketAddr,
    authenticator: Arc<RealityServerAuthenticator>,
    certificate_template: Arc<RealityCertificateTemplate>,
    deadlines: FlightDeadlinePolicy,
    limits: RuntimeLimits,
    alpn_profile: RealityServerAlpnProfile,
    target_connector: Option<Arc<dyn RealityTargetConnector>>,
    aes_hardware_override: Option<bool>,
    unix_time_source: Option<Arc<dyn Fn() -> Option<Duration> + Send + Sync>>,
    key_log: Option<Arc<dyn rustls::KeyLog>>,
    enable_secret_extraction: bool,
    ktls_directions: (bool, bool),
    vision_flow: bool,
    proxy_protocol: u8,
    fallback_limits: RealityServerFallbackLimits,
}

impl RealityServerRuntime {
    /// Creates the original absolute lifetime from the actual accept instant.
    ///
    /// # Errors
    ///
    /// Returns an invalid-policy error if the total deadline overflows `Instant`.
    pub fn connection_lifetime_at(
        &self,
        accepted_at: Instant,
        cancellation: CancellationToken,
    ) -> Result<ConnectionLifetime, RuntimeError> {
        ConnectionLifetime::new_at(accepted_at, self.deadlines, cancellation)
    }

    /// Returns the bounded parser without exposing mutable runtime policy.
    ///
    /// # Errors
    ///
    /// Returns a parser error if the configured wire or `ClientHello` limits are
    /// zero or the `ClientHello` limit exceeds the wire limit.
    pub fn client_hello_accumulator(&self) -> Result<ClientHelloAccumulator, RuntimeError> {
        ClientHelloAccumulator::new(self.limits.client_wire_bytes, self.limits.client_hello_bytes)
            .map_err(Into::into)
    }

    #[must_use]
    pub fn target_address(&self) -> SocketAddr {
        self.target_address
    }

    #[must_use]
    pub fn observation(&self, lifetime: &ConnectionLifetime) -> UndecidedTargetFlight {
        UndecidedTargetFlight::new(self.limits.target_flight, lifetime.flight().clone())
    }

    /// Pure authentication; callers retain the original Unix-time snapshot.
    ///
    /// # Errors
    ///
    /// Returns an authentication error if key derivation, cipher initialization,
    /// or nonce construction fails. Credential and policy rejection is `Ok(None)`.
    pub fn authenticate_at(
        &self,
        parsed: &ParsedClientHello,
        unix_time: Duration,
    ) -> Result<Option<AuthenticatedRealityClient>, RuntimeError> {
        self.authenticator.authenticate_at(parsed, unix_time).map_err(Into::into)
    }

    /// Builds connection-local certificate material and a separate preview.
    /// This operation never touches the observation or client sockets.
    ///
    /// # Errors
    ///
    /// Returns a TLS configuration or retained-wire replay error when the local
    /// flight cannot be produced, or a target-flight/shape error when the preview
    /// exceeds its limits, violates its original lifetime, or has no usable flight.
    pub fn prepare_authenticated(
        &self,
        authenticated: &AuthenticatedRealityClient,
        wire: &[u8],
        lifetime: &ConnectionLifetime,
    ) -> Result<PreparedAuthenticatedHandshake, RuntimeError> {
        let config = self.authenticated_config(authenticated)?;
        let (required_plaintext, preview_allocation) =
            self.preview_handshake_plaintext(&config, wire, lifetime)?;
        Ok(PreparedAuthenticatedHandshake { config, required_plaintext, preview_allocation })
    }

    #[must_use]
    pub fn new(
        target_address: SocketAddr,
        authenticator: Arc<RealityServerAuthenticator>,
        certificate_template: Arc<RealityCertificateTemplate>,
        deadlines: FlightDeadlinePolicy,
        limits: RuntimeLimits,
    ) -> Self {
        Self::new_with_alpn_profile(
            target_address,
            authenticator,
            certificate_template,
            deadlines,
            limits,
            RealityServerAlpnProfile::None,
        )
    }

    #[must_use]
    pub fn new_with_alpn_profile(
        target_address: SocketAddr,
        authenticator: Arc<RealityServerAuthenticator>,
        certificate_template: Arc<RealityCertificateTemplate>,
        deadlines: FlightDeadlinePolicy,
        limits: RuntimeLimits,
        alpn_profile: RealityServerAlpnProfile,
    ) -> Self {
        Self {
            target_address,
            authenticator,
            certificate_template,
            deadlines,
            limits,
            alpn_profile,
            target_connector: None,
            aes_hardware_override: rustls::crypto::current_aes_hardware_override(),
            unix_time_source: None,
            key_log: None,
            enable_secret_extraction: false,
            ktls_directions: (false, false),
            vision_flow: false,
            proxy_protocol: 0,
            fallback_limits: RealityServerFallbackLimits::default(),
        }
    }

    /// Configures a custom Unix clock source (e.g., NTP-adjusted clock) for `maxTimeDiff` verification.
    #[must_use]
    pub fn with_unix_time_fn<F>(mut self, source: F) -> Self
    where
        F: Fn() -> Option<Duration> + Send + Sync + 'static,
    {
        self.unix_time_source = Some(Arc::new(source));
        self
    }

    /// Returns the current Unix time duration using the configured clock source or `SystemTime::now()`.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::SystemClockBeforeUnixEpoch`] if the configured or OS clock precedes 1970-01-01.
    pub fn unix_time_now(&self) -> Result<Duration, RuntimeError> {
        if let Some(source) = &self.unix_time_source {
            return source().ok_or(RuntimeError::SystemClockBeforeUnixEpoch);
        }
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| RuntimeError::SystemClockBeforeUnixEpoch)
    }

    /// Overrides the server's hardware AES-GCM cipher-priority detection for deterministic testing.
    #[must_use]
    pub const fn with_aes_hardware_override(mut self, aes_hardware_override: Option<bool>) -> Self {
        self.aes_hardware_override = aes_hardware_override;
        self
    }

    /// Installs an instance-owned observation connector before any socket work.
    /// The returned target remains the sole observation/fallback socket.
    #[must_use]
    pub fn with_target_connector(mut self, connector: Arc<dyn RealityTargetConnector>) -> Self {
        self.target_connector = Some(connector);
        self
    }

    #[must_use]
    pub fn with_key_log(mut self, key_log: Option<Arc<dyn rustls::KeyLog>>) -> Self {
        self.key_log = key_log;
        self
    }

    #[must_use]
    pub const fn with_secret_extraction(mut self, enable: bool) -> Self {
        self.enable_secret_extraction = enable;
        self
    }

    #[must_use]
    pub const fn with_ktls_directions(mut self, tx: bool, rx: bool) -> Self {
        self.ktls_directions = (tx, rx);
        self
    }

    #[must_use]
    pub const fn ktls_directions(&self) -> (bool, bool) {
        self.ktls_directions
    }

    #[must_use]
    pub const fn with_vision_flow(mut self, vision: bool) -> Self {
        self.vision_flow = vision;
        self
    }

    #[must_use]
    pub const fn vision_flow(&self) -> bool {
        self.vision_flow
    }

    #[must_use]
    pub const fn with_proxy_protocol(mut self, proxy_protocol: u8) -> Self {
        self.proxy_protocol = proxy_protocol;
        self
    }

    #[must_use]
    pub const fn proxy_protocol(&self) -> u8 {
        self.proxy_protocol
    }

    #[must_use]
    pub const fn with_fallback_limits(mut self, fallback_limits: RealityServerFallbackLimits) -> Self {
        self.fallback_limits = fallback_limits;
        self
    }

    #[must_use]
    pub const fn fallback_limits(&self) -> RealityServerFallbackLimits {
        self.fallback_limits
    }

    /// Routes one accepted TCP socket into an authenticated Reality session
    /// or an exact transparent fallback session.
    ///
    /// # Errors
    ///
    /// Returns a [`RuntimeError`] for local policy, deadline, target I/O,
    /// `ClientHello`, authentication, shaping, or Rustls handshake failures.
    pub fn accept(
        &self,
        client: TcpStream,
        cancellation: CancellationToken,
    ) -> Result<AcceptedConnection, RuntimeError> {
        self.accept_started_at(client, cancellation, Instant::now())
    }

    pub(crate) fn accept_started_at(
        &self,
        client: TcpStream,
        cancellation: CancellationToken,
        started_at: Instant,
    ) -> Result<AcceptedConnection, RuntimeError> {
        let lifetime = ConnectionLifetime::new_at(started_at, self.deadlines, cancellation)?;
        let now_since_unix_epoch = self.unix_time_now()?;
        self.accept_with_lifetime(client, &lifetime, now_since_unix_epoch)
    }

    fn accept_with_lifetime(
        &self,
        mut client: TcpStream,
        lifetime: &ConnectionLifetime,
        now_since_unix_epoch: Duration,
    ) -> Result<AcceptedConnection, RuntimeError> {
        let client_phase = lifetime.phase_at(FlightPhase::ClientHello, Instant::now())?;
        let (parsed, retained_client_wire) = self.read_client_hello(&mut client, &client_phase)?;
        let authenticated = self.authenticate_at(&parsed, now_since_unix_epoch)?;

        let dial_phase = lifetime.phase_at(FlightPhase::TargetDial, Instant::now())?;
        let target_reservation = self.target_connector.as_ref()
            .map(|connector| connector.reserve_target_socket())
            .transpose()
            .map_err(|error| RuntimeError::io("reserving observation target socket", error))?
            .flatten();
        let mut target = self.connect_target(&dial_phase)?;
        let observation_phase =
            lifetime.phase_at(FlightPhase::TargetObservation, Instant::now())?;
        write_all_with_budget(
            &mut target,
            &retained_client_wire,
            &observation_phase,
            "writing ClientHello to target",
        )?;
        observation_phase.remaining_at(Instant::now())?;

        let mut observation = self.observation(lifetime);
        if let Some(authenticated) = authenticated {
            let prepared = self.prepare_authenticated(&authenticated, &retained_client_wire, lifetime)?;
            let shape = Self::observe_authenticated_shape(
                &mut target,
                observation,
                &observation_phase,
                &prepared,
            )?;
            drop(target);
            drop(target_reservation);

            let handshake_phase =
                lifetime.phase_at(FlightPhase::AuthenticatedHandshake, Instant::now())?;
            let mut server = prepared.into_shaped_connection(shape, &retained_client_wire)?;
            complete_authenticated_handshake(&mut server, &mut client, &handshake_phase)?;
            Ok(AcceptedConnection::Authenticated(Box::new(
                AuthenticatedSession::new(server, client)?,
            )))
        } else {
            Self::observe_server_hello(&mut target, &mut observation, &observation_phase)?;
            let handoff = lifetime.phase_at(FlightPhase::FallbackHandoff, Instant::now())?;
            handoff.remaining_at(Instant::now())?;
            let client_writer = client
                .try_clone()
                .map_err(|error| RuntimeError::io("cloning fallback client socket", error))?;
            let target_writer = target
                .try_clone()
                .map_err(|error| RuntimeError::io("cloning fallback target socket", error))?;
            let fallback = observation.into_fallback_at(Instant::now(), target)?;
            let mut session = FallbackSession::new(
                fallback,
                client,
                client_writer,
                target_writer,
                self.deadlines.cancellation_poll(),
            )?;
            session.target_reservation = target_reservation;
            Ok(AcceptedConnection::Fallback(session))
        }
    }

    fn read_client_hello(
        &self,
        client: &mut TcpStream,
        phase: &PhaseBudget,
    ) -> Result<(weneed_reality_server::ParsedClientHello, Vec<u8>), RuntimeError> {
        let mut accumulator = self.client_hello_accumulator()?;
        let mut buffer = [0u8; 4096];
        let mut boundary = TlsRecordBoundary::default();
        loop {
            let timeout = phase.io_slice_at(Instant::now())?;
            client
                .set_read_timeout(Some(timeout))
                .map_err(|error| RuntimeError::io("setting socket read timeout", error))?;
            let read = match boundary.reader(client).read(&mut buffer) {
                Ok(read) => read,
                Err(error) if is_retryable_io(&error) => continue,
                Err(error) => return Err(RuntimeError::io("reading client ClientHello", error)),
            };
            if read == 0 {
                return Err(RuntimeError::UnexpectedEof("ClientHello capture"));
            }
            let Some(chunk) = buffer.get(..read) else {
                return Err(RuntimeError::io(
                    "reading client ClientHello",
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        "socket read exceeded ClientHello buffer capacity",
                    ),
                ));
            };
            if accumulator.push(chunk)? == ClientHelloProgress::Complete {
                debug_assert!(boundary.is_at_record_boundary());
                return accumulator.into_parts().map_err(Into::into);
            }
        }
    }

    fn connect_target(&self, phase: &PhaseBudget) -> Result<TcpStream, RuntimeError> {
        let Some(connector) = self.target_connector.as_ref() else {
            return connect_target(self.target_address, phase);
        };
        connect_target_with(connector.as_ref(), self.target_address, phase)
    }

    fn authenticated_config(
        &self,
        authenticated: &weneed_reality_server::AuthenticatedRealityClient,
    ) -> Result<AuthenticatedServerConfig, RuntimeError> {
        let material = self.certificate_template.material_for(authenticated);
        let (certified_key, certificate_resolver) = material.into_rustls_parts();
        let mut provider = rustls::crypto::aws_lc_rs::default_provider();
        // Isolate REALITY from ordinary TLS server group defaults and lock
        // 0-HRR key exchange strictly to X25519MLKEM768 (+ X25519 when PQ is optional).
        provider.kx_groups = if self.authenticator.requires_pq_key_exchange() {
            vec![rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768]
        } else {
            vec![
                rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768,
                rustls::crypto::aws_lc_rs::kx_group::X25519,
            ]
        };
        let mut config = ServerConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(SingleCertAndKey::from(certified_key)));
        config.key_exchange_preference = rustls::server::KeyExchangePreference::OfferedKeyShare;
        config.alpn_protocols = self.alpn_profile.protocols();
        if let Some(aes_hardware_override) = self.aes_hardware_override {
            config.aes_hardware_override = Some(aes_hardware_override);
        }
        let (preview_config, session_config) =
            if self.key_log.is_some() || self.enable_secret_extraction {
                let preview = Arc::new(config.clone());
                if let Some(key_log) = &self.key_log {
                    config.key_log = Arc::clone(key_log);
                }
                config.enable_secret_extraction = self.enable_secret_extraction;
                (preview, Arc::new(config))
            } else {
                let shared = Arc::new(config);
                (Arc::clone(&shared), shared)
            };
        Ok(AuthenticatedServerConfig {
            preview_config,
            config: session_config,
            certificate_resolver,
        })
    }

    fn preview_handshake_plaintext(
        &self,
        config: &AuthenticatedServerConfig,
        retained_client_wire: &[u8],
        lifetime: &ConnectionLifetime,
    ) -> Result<(usize, PreviewAllocation), RuntimeError> {
        let mut preview = config.preview_connection()?;
        feed_client_wire(&mut preview, retained_client_wire)?;
        let preview_wire = collect_pending_tls(&mut preview)?;
        if preview_wire.is_empty() {
            return Err(RuntimeError::InvalidTargetShape(
                "local Reality preview emitted no server flight",
            ));
        }
        let mut observer =
            UndecidedTargetFlight::new(self.limits.target_flight, lifetime.flight().clone());
        observer.ingest_at(Instant::now(), &preview_wire)?;
        let preview_shape = observer.authenticate_at(Instant::now())?.into_shape();
        let capacity = TargetHandshakeCapacity::from_shape(&preview_shape)?;
        Ok((capacity.plaintext_capacity(), PreviewAllocation {
            wire_bytes: preview_wire.len(),
            wire_capacity: preview_wire.capacity(),
        }))
    }

    fn observe_server_hello(
        target: &mut TcpStream,
        observation: &mut UndecidedTargetFlight,
        phase: &PhaseBudget,
    ) -> Result<(), RuntimeError> {
        let mut read_buffer = target_read_buffer()?;
        loop {
            if observation.shape_snapshot().is_ok() {
                return Ok(());
            }
            Self::ingest_next_target_fragment(target, observation, phase, &mut read_buffer)?;
        }
    }

    fn observe_authenticated_shape(
        target: &mut TcpStream,
        mut observation: UndecidedTargetFlight,
        phase: &PhaseBudget,
        prepared: &PreparedAuthenticatedHandshake,
    ) -> Result<rustls::server::ServerHandshakeFlightShape, RuntimeError> {
        let mut read_buffer = target_read_buffer()?;
        loop {
            if prepared.observation_progress(&observation)? == HandshakeFit::Ready {
                return prepared.finish_observation(observation, Instant::now());
            }
            Self::ingest_next_target_fragment(target, &mut observation, phase, &mut read_buffer)?;
        }
    }

    fn ingest_next_target_fragment(
        target: &mut TcpStream,
        observation: &mut UndecidedTargetFlight,
        phase: &PhaseBudget,
        buffer: &mut [u8],
    ) -> Result<IngestReport, RuntimeError> {
        let limit = observation.next_record_read_limit();
        debug_assert!(limit <= TLS13_MAX_CIPHERTEXT_PAYLOAD);
        debug_assert!(limit <= buffer.len());
        let Some(target_buf) = buffer.get_mut(..limit) else {
            return Err(RuntimeError::io(
                "reading target TLS flight",
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "target read limit exceeded buffer capacity",
                ),
            ));
        };
        let read = read_with_budget(
            target,
            target_buf,
            phase,
            "reading target TLS flight",
        )?;
        if read == 0 {
            observation.finish_target_eof_at(Instant::now())?;
            return Err(RuntimeError::UnexpectedEof(
                "target flight before routing decision",
            ));
        }
        let Some(chunk) = buffer.get(..read) else {
            return Err(RuntimeError::io(
                "reading target TLS flight",
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "socket read exceeded target buffer capacity",
                ),
            ));
        };
        observation
            .ingest_at(Instant::now(), chunk)
            .map_err(Into::into)
    }
}

/// Public allocation facts for the owned preview Vec; internal Rustls
/// capacities are deliberately not inferred from these values.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct PreviewAllocation {
    pub wire_bytes: usize,
    pub wire_capacity: usize,
}

/// Opaque pure handshake state shared by the sync and readiness adapters.
pub struct PreparedAuthenticatedHandshake {
    config: AuthenticatedServerConfig,
    required_plaintext: usize,
    preview_allocation: PreviewAllocation,
}

impl PreparedAuthenticatedHandshake {
    #[must_use]
    pub fn preview_allocation(&self) -> PreviewAllocation {
        self.preview_allocation
    }

    /// Compares a complete target prefix with this handshake's required capacity.
    ///
    /// # Errors
    ///
    /// Returns a shape or capacity error for an unsupported complete target
    /// prefix or more encrypted records than the local handshake can populate.
    pub fn observation_progress(&self, observation: &UndecidedTargetFlight) -> Result<HandshakeFit, RuntimeError> {
        let Ok(snapshot) = observation.shape_snapshot() else { return Ok(HandshakeFit::NeedMore); };
        if !snapshot.records().iter().any(|record| record.content_type() == weneed_reality_server_flight::TlsRecordContentType::ApplicationData) {
            return Ok(HandshakeFit::NeedMore);
        }
        match TargetHandshakeCapacity::from_shape(&snapshot)?.fit_for(self.required_plaintext) {
            HandshakeFit::Impossible => Err(RuntimeError::InvalidTargetShape(
                "target uses more encrypted records than the Reality handshake can populate",
            )),
            fit => Ok(fit),
        }
    }

    /// Consumes the target observation and returns its validated encrypted shape.
    ///
    /// # Errors
    ///
    /// Returns the original cancellation/deadline error or a target-flight error
    /// for poisoned, incomplete, or missing `ServerHello` state; returns a shape
    /// or capacity error if the completed target prefix is unsupported.
    pub fn finish_observation(&self, observation: UndecidedTargetFlight, now: Instant) -> Result<rustls::server::ServerHandshakeFlightShape, RuntimeError> {
        let shape = observation.authenticate_at(now)?.into_shape();
        Ok(TargetHandshakeCapacity::from_shape(&shape)?.into_shape())
    }

    /// Builds the final pure TLS state using the original retained client wire.
    ///
    /// # Errors
    ///
    /// Returns a TLS configuration/shape error or an I/O, EOF, or TLS parsing
    /// error while replaying the retained client wire.
    pub fn into_shaped_connection(self, shape: rustls::server::ServerHandshakeFlightShape, wire: &[u8]) -> Result<ServerConnection, RuntimeError> {
        let mut server = self.config.connection()?;
        server.set_handshake_flight_shape(shape)?;
        feed_client_wire(&mut server, wire)?;
        Ok(server)
    }
}

struct AuthenticatedServerConfig {
    preview_config: Arc<ServerConfig>,
    config: Arc<ServerConfig>,
    certificate_resolver: Option<Arc<dyn ServerHelloCertificateResolver>>,
}

impl AuthenticatedServerConfig {
    fn preview_connection(&self) -> Result<ServerConnection, RuntimeError> {
        Self::build_connection(&self.preview_config, self.certificate_resolver.as_ref())
    }

    fn connection(&self) -> Result<ServerConnection, RuntimeError> {
        Self::build_connection(&self.config, self.certificate_resolver.as_ref())
    }

    fn build_connection(
        config: &Arc<ServerConfig>,
        certificate_resolver: Option<&Arc<dyn ServerHelloCertificateResolver>>,
    ) -> Result<ServerConnection, RuntimeError> {
        let mut connection = ServerConnection::new(Arc::clone(config))?;
        connection.enable_reality_ed25519_signature_compatibility()?;
        if let Some(resolver) = certificate_resolver {
            connection.set_server_hello_certificate_resolver(Arc::clone(resolver))?;
        }
        Ok(connection)
    }
}

fn target_read_buffer() -> Result<Vec<u8>, RuntimeError> {
    let mut buffer = Vec::new();
    buffer
        .try_reserve_exact(TLS13_MAX_CIPHERTEXT_PAYLOAD)
        .map_err(|_| RuntimeError::TargetFlight(FlightError::AllocationFailed))?;
    buffer.resize(TLS13_MAX_CIPHERTEXT_PAYLOAD, 0);
    Ok(buffer)
}

pub enum AcceptedConnection {
    Authenticated(Box<AuthenticatedSession>),
    Fallback(FallbackSession),
}

fn feed_client_wire(server: &mut ServerConnection, wire: &[u8]) -> Result<(), RuntimeError> {
    let mut cursor = Cursor::new(wire);
    while cursor.position() < wire.len() as u64 {
        let read = server
            .read_tls(&mut cursor)
            .map_err(|error| RuntimeError::io("feeding retained ClientHello to Rustls", error))?;
        if read == 0 {
            return Err(RuntimeError::UnexpectedEof(
                "retained ClientHello replay into Rustls",
            ));
        }
    }
    server.process_new_packets()?;
    Ok(())
}

fn collect_pending_tls(server: &mut ServerConnection) -> Result<Vec<u8>, RuntimeError> {
    let mut wire = Vec::new();
    while server.wants_write() {
        server
            .write_tls(&mut wire)
            .map_err(|error| RuntimeError::io("collecting local Reality preview", error))?;
    }
    Ok(wire)
}

fn is_peer_closed_write_error(error: &io::Error) -> bool {
    #[cfg(target_vendor = "apple")]
    let apple_closing_write = error.raw_os_error() == Some(libc::EPROTOTYPE);
    #[cfg(not(target_vendor = "apple"))]
    let apple_closing_write = false;

    matches!(
        error.kind(),
        io::ErrorKind::BrokenPipe
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::NotConnected
    ) || apple_closing_write
}

fn complete_authenticated_handshake(
    server: &mut ServerConnection,
    client: &mut TcpStream,
    phase: &PhaseBudget,
) -> Result<(), RuntimeError> {
    let mut boundary = TlsRecordBoundary::default();
    loop {
        let tls13_post_handshake = !server.is_handshaking()
            && server.protocol_version() == Some(rustls::ProtocolVersion::TLSv1_3);
        match write_pending_tls(server, client, phase) {
            Ok(()) => {}
            Err(RuntimeError::Io { operation, source })
                if tls13_post_handshake
                    && (is_peer_closed_write_error(&source)
                        || (operation == "setting TLS write timeout"
                            && is_peer_closed_sockopt_error(&source))) =>
            {
                debug_assert!(boundary.is_at_record_boundary());
                return Ok(());
            }
            Err(error) => return Err(error),
        }
        if !server.is_handshaking() {
            debug_assert!(boundary.is_at_record_boundary());
            return Ok(());
        }
        let timeout = phase.io_slice_at(Instant::now())?;
        client
            .set_read_timeout(Some(timeout))
            .map_err(|error| RuntimeError::io("setting TLS read timeout", error))?;
        match server.read_tls(&mut boundary.reader(client)) {
            Ok(0) => {
                return Err(RuntimeError::UnexpectedEof(
                    "authenticated Reality handshake",
                ));
            }
            Ok(_) => {
                server.process_new_packets()?;
            }
            Err(error) if is_retryable_io(&error) => {
                phase.remaining_at(Instant::now())?;
            }
            Err(error) => {
                return Err(RuntimeError::io(
                    "reading authenticated Reality handshake",
                    error,
                ));
            }
        }
    }
}

fn write_pending_tls(
    server: &mut ServerConnection,
    client: &mut TcpStream,
    phase: &PhaseBudget,
) -> Result<(), RuntimeError> {
    while server.wants_write() {
        let timeout = phase.io_slice_at(Instant::now())?;
        client
            .set_write_timeout(Some(timeout))
            .map_err(|error| RuntimeError::io("setting TLS write timeout", error))?;
        match server.write_tls(client) {
            Ok(0) => {
                return Err(RuntimeError::io(
                    "writing authenticated Reality handshake",
                    io::Error::new(io::ErrorKind::WriteZero, "Rustls wrote zero TLS bytes"),
                ));
            }
            Ok(_) => {}
            Err(error) if is_retryable_io(&error) => {
                phase.remaining_at(Instant::now())?;
            }
            Err(error) => {
                return Err(RuntimeError::io(
                    "writing authenticated Reality handshake",
                    error,
                ));
            }
        }
    }
    phase.remaining_at(Instant::now()).map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn peer_closed_write_error_recognizes_teardown_kinds_and_rejects_unrelated_errors() {
        for kind in [
            io::ErrorKind::BrokenPipe,
            io::ErrorKind::ConnectionReset,
            io::ErrorKind::ConnectionAborted,
            io::ErrorKind::NotConnected,
        ] {
            assert!(is_peer_closed_write_error(&io::Error::from(kind)));
        }
        #[cfg(target_vendor = "apple")]
        assert!(is_peer_closed_write_error(&io::Error::from_raw_os_error(
            libc::EPROTOTYPE
        )));
        for kind in [
            io::ErrorKind::InvalidInput,
            io::ErrorKind::TimedOut,
            io::ErrorKind::UnexpectedEof,
        ] {
            assert!(!is_peer_closed_write_error(&io::Error::from(kind)));
        }
    }
}
