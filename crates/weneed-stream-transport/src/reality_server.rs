// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::fmt;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use weneed_config_adapter::{KtlsPlan, RealityFallbackLimits, RealityServerPlan, RealityTargetPlan};
use weneed_reality_server_flight::{CancellationToken, FlightLimits};
use weneed_reality_server::{
    RealityCertificateTemplate, RealityServerAuthenticator, RealityServerPolicy,
};
use weneed_reality_server_runtime::{
    FlightDeadlinePolicy, PendingRealityConnection, RealityListenerError, RealityServerAlpnProfile,
    RealityServerDirectionLimit, RealityServerFallbackLimits, RealityServerListener,
    RealityServerRuntime, RealityTargetConnector, RuntimeLimits,
};

use crate::RealityServerBuildError;

/// Total handshake budget for a standalone REALITY listener.
pub const REALITY_FLIGHT_DEADLINE: Duration = Duration::from_secs(10);
const CLIENT_HELLO_DEADLINE: Duration = Duration::from_secs(3);
const TARGET_DIAL_DEADLINE: Duration = Duration::from_secs(3);
const TARGET_OBSERVATION_DEADLINE: Duration = Duration::from_secs(4);
const AUTHENTICATED_HANDSHAKE_DEADLINE: Duration = Duration::from_secs(4);
const FALLBACK_HANDOFF_DEADLINE: Duration = Duration::from_secs(2);
const CANCELLATION_POLL: Duration = Duration::from_millis(20);

const MAX_CLIENT_WIRE_BYTES: usize = 64 * 1024;
const MAX_CLIENT_HELLO_BYTES: usize = 32 * 1024;
const MAX_TARGET_FLIGHT_BYTES: usize = 256 * 1024;
const MAX_TARGET_RECORDS: usize = 64;
const MAX_SERVER_HELLO_BYTES: usize = 16 * 1024;
const REPLAY_SEGMENT_BYTES: usize = 4096;

static PROCESS_CERTIFICATE_TEMPLATE: OnceLock<Arc<RealityCertificateTemplate>> = OnceLock::new();

/// Bound Reality server assembled only from validated configuration.
pub struct RealityServer {
    listener: RealityServerListener,
    target_address: SocketAddr,
    public_key: [u8; 32],
    mldsa65_verify_key: Option<Box<[u8]>>,
}

impl fmt::Debug for RealityServer {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RealityServer")
            .field("listener", &self.listener)
            .field("target_address", &self.target_address)
            .field("public_key", &"[public]")
            .field("uses_mldsa65", &self.mldsa65_verify_key.is_some())
            .finish()
    }
}

impl RealityServer {
    #[cfg(feature = "experimental-vless-raw-async")]
    #[must_use]
    pub fn with_peer_filter(
        mut self,
        filter: impl Fn(IpAddr) -> bool + Send + Sync + 'static,
    ) -> Self {
        self.listener = self.listener.with_peer_filter(filter);
        self
    }

    /// Builds and binds a production Reality listener.
    ///
    /// Target resolution is deliberately outside this method. The caller must
    /// supply one pre-resolved address, so DNS work cannot consume or refresh a
    /// connection's absolute handshake budget. A literal configured IP must
    /// match that address; domain targets retain the caller's selected result.
    ///
    /// # Errors
    ///
    /// Returns a typed target-consistency, authentication, certificate,
    /// bounded-policy, or listener error. The listener is bound only after all
    /// reusable cryptographic and runtime inputs have been validated.
    pub fn bind(
        plan: &RealityServerPlan,
        resolved_target: SocketAddr,
        listen_address: SocketAddr,
    ) -> Result<Self, RealityServerBuildError> {
        Self::bind_with_alpn_profile(
            plan,
            resolved_target,
            listen_address,
            RealityServerAlpnProfile::None,
        )
    }

    /// Builds and binds a production Reality listener with one explicit,
    /// bounded ALPN advertisement profile. This is used when the authenticated
    /// byte stream is owned by an H1 or H2 application adapter.
    ///
    /// # Errors
    ///
    /// Returns the same typed failures as [`Self::bind`].
    pub fn bind_with_alpn_profile(
        plan: &RealityServerPlan,
        resolved_target: SocketAddr,
        listen_address: SocketAddr,
        alpn_profile: RealityServerAlpnProfile,
    ) -> Result<Self, RealityServerBuildError> {
        Self::prepare_with_alpn_profile(plan, resolved_target, alpn_profile)?.bind(listen_address)
    }

    /// Validates every reusable cryptographic and runtime input without
    /// creating any socket. The returned value binds the listener exactly
    /// once when the owning lifecycle starts.
    ///
    /// # Errors
    /// Returns the same typed failures as [`Self::bind_with_alpn_profile`]
    /// except listener bind errors, which happen at [`PreparedRealityServer::bind`].
    pub fn prepare_with_alpn_profile(
        plan: &RealityServerPlan,
        resolved_target: SocketAddr,
        alpn_profile: RealityServerAlpnProfile,
    ) -> Result<PreparedRealityServer, RealityServerBuildError> {
        validate_resolved_target(plan.target(), resolved_target)?;
        Self::prepare_inputs(plan, alpn_profile)?.with_resolved_target(resolved_target)
    }

    /// Validates reusable authentication, certificate and runtime inputs before
    /// target resolution. No address placeholder or resolver call is needed.
    ///
    /// # Errors
    ///
    /// Returns `RealityServerBuildError` if validation, state transition, or transport execution fails.
    pub fn prepare_inputs(
        plan: &RealityServerPlan,
        alpn_profile: RealityServerAlpnProfile,
    ) -> Result<PreparedRealityServerInputs, RealityServerBuildError> {
        let policy =
            RealityServerPolicy::new(plan.server_names().to_vec(), plan.short_ids().to_vec())
                .with_client_version_range(
                    plan.minimum_client_version(),
                    plan.maximum_client_version(),
                )
                .with_maximum_time_difference(plan.maximum_time_difference())
                .with_require_pq_key_exchange(plan.require_pq_key_exchange());
        let authenticator = Arc::new(RealityServerAuthenticator::new(plan.private_key(), policy)?);
        let public_key = authenticator.public_key();
        let certificate_template = if let Some(seed) = plan.mldsa65_seed() {
            Arc::new(RealityCertificateTemplate::generate_with_mldsa65_seed(
                seed,
            )?)
        } else {
            process_certificate_template()?
        };
        let mldsa65_verify_key = certificate_template
            .mldsa65_verify_key()
            .map(<[u8]>::to_vec)
            .map(Vec::into_boxed_slice);

        let deadlines = FlightDeadlinePolicy::new(
            REALITY_FLIGHT_DEADLINE,
            CLIENT_HELLO_DEADLINE,
            TARGET_DIAL_DEADLINE,
            TARGET_OBSERVATION_DEADLINE,
            AUTHENTICATED_HANDSHAKE_DEADLINE,
            FALLBACK_HANDOFF_DEADLINE,
            CANCELLATION_POLL,
        )?;
        let target_flight = FlightLimits::new(
            MAX_TARGET_FLIGHT_BYTES,
            MAX_TARGET_RECORDS,
            MAX_SERVER_HELLO_BYTES,
            REPLAY_SEGMENT_BYTES,
        )?;
        let limits =
            RuntimeLimits::new(MAX_CLIENT_WIRE_BYTES, MAX_CLIENT_HELLO_BYTES, target_flight)?;
        let key_log = if let Some(key_log_path) = plan.key_log_file() {
            Some(
                weneed_tls_certs::raw_tls_config::SslKeyLogFile::open(key_log_path)
                    .map_err(RealityServerBuildError::KeyLogFile)?,
            )
        } else {
            None
        };
        Ok(PreparedRealityServerInputs {
            target: plan.target().clone(),
            authenticator,
            certificate_template,
            deadlines,
            limits,
            alpn_profile,
            public_key,
            mldsa65_verify_key,
            target_connector: None,
            key_log,
            ktls: plan.ktls(),
            vision_flow: false,
            proxy_protocol: plan.proxy_protocol(),
            fallback_limits: convert_fallback_limits(plan.fallback_limits()),
        })
    }

    /// Returns the actual local listener address.
    ///
    /// # Errors
    ///
    /// Returns the platform socket error when the address cannot be queried.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    #[must_use]
    pub const fn target_address(&self) -> SocketAddr {
        self.target_address
    }

    /// Returns the public half of the configured Reality X25519 key.
    #[must_use]
    pub const fn public_key(&self) -> [u8; 32] {
        self.public_key
    }

    /// Returns the public ML-DSA-65 key clients use for Reality proof
    /// verification when the server seed is configured.
    #[must_use]
    pub fn mldsa65_verify_key(&self) -> Option<&[u8]> {
        self.mldsa65_verify_key.as_deref()
    }

    /// Accepts one socket for dispatch to a handshake worker.
    ///
    /// # Errors
    ///
    /// Returns cancellation or listener/socket setup failures. The slow
    /// handshake starts only when the returned pending value is consumed.
    pub fn accept(
        &mut self,
        cancellation: CancellationToken,
    ) -> Result<PendingRealityConnection, RealityListenerError> {
        self.listener.accept(cancellation)
    }
}

/// Purely prepared Reality inputs. A real target address is required before
/// a runtime or listener can be constructed.
pub struct PreparedRealityServerInputs {
    target: RealityTargetPlan,
    authenticator: Arc<RealityServerAuthenticator>,
    certificate_template: Arc<RealityCertificateTemplate>,
    deadlines: FlightDeadlinePolicy,
    limits: RuntimeLimits,
    alpn_profile: RealityServerAlpnProfile,
    public_key: [u8; 32],
    mldsa65_verify_key: Option<Box<[u8]>>,
    target_connector: Option<Arc<dyn RealityTargetConnector>>,
    key_log: Option<Arc<dyn rustls::KeyLog>>,
    ktls: KtlsPlan,
    vision_flow: bool,
    proxy_protocol: u8,
    fallback_limits: RealityServerFallbackLimits,
}

fn convert_fallback_limits(limits: RealityFallbackLimits) -> RealityServerFallbackLimits {
    let map_dir = |d: weneed_config_adapter::RealityDirectionLimit| RealityServerDirectionLimit {
        after_bytes: d.after_bytes,
        bytes_per_sec: d.bytes_per_sec,
        burst_bytes: d.burst_bytes,
    };
    RealityServerFallbackLimits {
        upload: limits.upload.map(map_dir),
        download: limits.download.map(map_dir),
        max_connections: limits.max_connections,
    }
}

impl PreparedRealityServerInputs {
    /// Override only the handshake clock for tests exercising slow loopback peers.
    #[cfg(feature = "test-support")]
    #[doc(hidden)]
    #[must_use]
    pub fn with_test_deadlines(mut self, deadlines: FlightDeadlinePolicy) -> Self {
        self.deadlines = deadlines;
        self
    }

    #[must_use]
    pub const fn with_vision_flow(mut self, vision: bool) -> Self {
        self.vision_flow = vision;
        self
    }

    #[cfg(feature = "experimental-vless-raw-async")]
    #[must_use]
    pub fn with_target_connector(
        mut self,
        connector: Arc<dyn RealityTargetConnector>,
    ) -> Self {
        self.target_connector = Some(connector);
        self
    }

    fn build_runtime(self, resolved_target: SocketAddr) -> Arc<RealityServerRuntime> {
        let mut runtime = RealityServerRuntime::new_with_alpn_profile(
            resolved_target,
            self.authenticator,
            self.certificate_template,
            self.deadlines,
            self.limits,
            self.alpn_profile,
        );
        if let Some(reg) = weneed_tls_certs::live_reload::current_registry() {
            let clock = reg.ntp_clock();
            runtime = runtime.with_unix_time_fn(move || {
                u64::try_from(clock.now_unix_ms().div_euclid(1000))
                    .ok()
                    .map(Duration::from_secs)
            });
        }
        if let Some(connector) = self.target_connector {
            runtime = runtime.with_target_connector(connector);
        }
        runtime = runtime
            .with_key_log(self.key_log)
            .with_secret_extraction(self.ktls.is_enabled() && cfg!(target_os = "linux"))
            .with_ktls_directions(self.ktls.tx, self.ktls.rx)
            .with_vision_flow(self.vision_flow)
            .with_proxy_protocol(self.proxy_protocol)
            .with_fallback_limits(self.fallback_limits);
        Arc::new(runtime)
    }

    #[cfg(feature = "experimental-vless-raw-async")]
    #[must_use]
    pub fn into_async_runtime_with_placeholder(self) -> Arc<RealityServerRuntime> {
        let placeholder = SocketAddr::from(([127, 0, 0, 1], 443));
        self.build_runtime(placeholder)
    }

    /// # Errors
    ///
    /// Returns `RealityServerBuildError` if validation, state transition, or transport execution fails.
    pub fn with_resolved_target(
        self,
        resolved_target: SocketAddr,
    ) -> Result<PreparedRealityServer, RealityServerBuildError> {
        validate_resolved_target(&self.target, resolved_target)?;
        let public_key = self.public_key;
        let mldsa65_verify_key = self.mldsa65_verify_key.clone();
        let runtime = self.build_runtime(resolved_target);
        Ok(PreparedRealityServer {
            runtime,
            target_address: resolved_target,
            public_key,
            mldsa65_verify_key,
        })
    }
}

/// Fully validated Reality server runtime awaiting its single bind.
pub struct PreparedRealityServer {
    runtime: std::sync::Arc<weneed_reality_server_runtime::RealityServerRuntime>,
    target_address: SocketAddr,
    public_key: [u8; 32],
    mldsa65_verify_key: Option<Box<[u8]>>,
}

impl PreparedRealityServer {
    /// Public authentication material for clients of a prepared listener.
    #[cfg(feature = "experimental-vless-raw-async")]
    #[must_use]
    pub fn take_verification_keys(&mut self) -> ([u8; 32], Option<Box<[u8]>>) {
        (self.public_key, self.mldsa65_verify_key.take())
    }

    /// The shared Core driver registers this socket with Tokio exactly once.
    /// In particular it never inherits a Windows mio selector association.
    ///
    /// # Errors
    ///
    /// Returns `RealityServerBuildError` if validation, state transition, or transport execution fails.
    #[cfg(feature = "experimental-vless-raw-async")]
    pub fn bind_async(
        self,
        listen_address: SocketAddr,
    ) -> Result<(std::net::TcpListener, Arc<RealityServerRuntime>), RealityServerBuildError> {
        let listener = std::net::TcpListener::bind(listen_address).map_err(|source| {
            RealityListenerError::Io {
                operation: "binding async Reality listener",
                source,
            }
        })?;
        Ok((listener, self.runtime))
    }

    #[cfg(feature = "experimental-vless-raw-async")]
    #[must_use]
    pub fn into_runtime(self) -> Arc<weneed_reality_server_runtime::RealityServerRuntime> {
        self.runtime
    }

    /// Binds the validated listener exactly once.
    ///
    /// # Errors
    /// Returns the listener bind or runtime error.
    pub fn bind(
        self,
        listen_address: SocketAddr,
    ) -> Result<RealityServer, RealityServerBuildError> {
        let listener =
            RealityServerListener::bind(listen_address, self.runtime, CANCELLATION_POLL)?;
        Ok(RealityServer {
            listener,
            target_address: self.target_address,
            public_key: self.public_key,
            mldsa65_verify_key: self.mldsa65_verify_key,
        })
    }
}

/// # Errors
///
/// Returns `RealityServerBuildError` if validation, state transition, or transport execution fails.
pub fn validate_resolved_target(
    target: &RealityTargetPlan,
    resolved: SocketAddr,
) -> Result<(), RealityServerBuildError> {
    let RealityTargetPlan::Tcp { host, port } = target else {
        return Err(RealityServerBuildError::InvalidTarget(
            "Unix REALITY target cannot be resolved to a TCP SocketAddr",
        ));
    };
    if *port != resolved.port() {
        return Err(RealityServerBuildError::ResolvedTargetPortMismatch {
            configured: *port,
            resolved: resolved.port(),
        });
    }
    if let Ok(configured) = host.parse::<IpAddr>() {
        let configured = canonical_ip(configured);
        let resolved = canonical_ip(resolved.ip());
        if configured != resolved {
            return Err(RealityServerBuildError::ResolvedTargetIpMismatch {
                configured,
                resolved,
            });
        }
    }
    Ok(())
}

fn canonical_ip(address: IpAddr) -> IpAddr {
    match address {
        IpAddr::V4(_) => address,
        IpAddr::V6(address) => address
            .to_ipv4_mapped()
            .map_or(IpAddr::V6(address), IpAddr::V4),
    }
}

fn process_certificate_template() -> Result<Arc<RealityCertificateTemplate>, RealityServerBuildError>
{
    if let Some(template) = PROCESS_CERTIFICATE_TEMPLATE.get() {
        return Ok(Arc::clone(template));
    }

    let generated = Arc::new(RealityCertificateTemplate::generate()?);
    match PROCESS_CERTIFICATE_TEMPLATE.set(Arc::clone(&generated)) {
        Ok(()) => Ok(generated),
        Err(unused) => Ok(PROCESS_CERTIFICATE_TEMPLATE
            .get()
            .map_or(unused, Arc::clone)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use weneed_config_adapter::{RealityPlan, StreamSecurityPlan, parse_native_config_json};

    const ZERO_KEY: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

    struct NativeRealityServerPlan(weneed_config_adapter::CoreConfigPlan);

    impl std::ops::Deref for NativeRealityServerPlan {
        type Target = RealityServerPlan;

        fn deref(&self) -> &Self::Target {
            let StreamSecurityPlan::Reality(RealityPlan::Server(plan)) =
                self.0.inbounds()[0].stream().unwrap().security()
            else {
                panic!("expected server plan");
            };
            plan
        }
    }

    fn plan(target: &str) -> NativeRealityServerPlan {
        NativeRealityServerPlan(
            parse_native_config_json(
                &serde_json::json!({
                    "general": {"schema": {"major": 1, "minor": 0}},
                    "inbound": [{
                        "tag": "in-reality",
                        "protocol": "vless",
                        "listen": {"address": "127.0.0.1", "port": 24430},
                        "settings": {"users": [{"uuid": "00000000-3412-4000-8000-000000000001"}]},
                        "security": {
                            "type": "reality",
                            "settings": {
                                "dest": target,
                                "serverNames": ["www.microsoft.com"],
                                "privateKey": ZERO_KEY,
                                "shortIds": ["1020304050607080"]
                            }
                        }
                    }],
                    "outbound": [{"tag": "direct", "protocol": "direct"}],
                    "route": {"final": "direct"}
                })
                .to_string(),
            )
            .unwrap(),
        )
    }

    #[test]
    fn mismatched_resolved_port_is_rejected_before_binding() {
        let error = RealityServer::bind(
            &plan("origin.example:443"),
            "127.0.0.1:8443".parse().unwrap(),
            "127.0.0.1:0".parse().unwrap(),
        )
        .unwrap_err();
        assert!(matches!(
            error,
            RealityServerBuildError::ResolvedTargetPortMismatch {
                configured: 443,
                resolved: 8443
            }
        ));
    }

    #[test]
    fn mismatched_literal_target_ip_is_rejected() {
        let error = RealityServer::bind(
            &plan("192.0.2.1:443"),
            "192.0.2.2:443".parse().unwrap(),
            "127.0.0.1:0".parse().unwrap(),
        )
        .unwrap_err();
        assert!(matches!(
            error,
            RealityServerBuildError::ResolvedTargetIpMismatch { .. }
        ));
    }

    #[test]
    fn ipv4_mapped_resolution_matches_the_same_literal_ipv4() {
        let server = RealityServer::bind(
            &plan("192.0.2.1:443"),
            "[::ffff:192.0.2.1]:443".parse().unwrap(),
            "127.0.0.1:0".parse().unwrap(),
        )
        .unwrap();
        assert_ne!(server.public_key(), [0; 32]);
        assert_ne!(server.local_addr().unwrap().port(), 0);
    }

    #[test]
    fn cancellation_is_preserved_at_the_bound_server_boundary() {
        let mut server = RealityServer::bind(
            &plan("origin.example:443"),
            "127.0.0.1:443".parse().unwrap(),
            "127.0.0.1:0".parse().unwrap(),
        )
        .unwrap();
        let cancellation = CancellationToken::new();
        cancellation.cancel();
        assert!(matches!(
            server.accept(cancellation),
            Err(RealityListenerError::Cancelled)
        ));
    }

    #[test]
    fn certificate_template_is_shared_for_the_process_lifetime() {
        let first = process_certificate_template().unwrap();
        let second = process_certificate_template().unwrap();
        assert!(Arc::ptr_eq(&first, &second));
    }
}
