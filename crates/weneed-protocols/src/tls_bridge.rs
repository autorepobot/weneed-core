// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Protocol-layer TLS/ACME accept, remote TLS client builder, kTLS socket probing,
//! and transport observers for `weneed-protocols`.

use std::any::Any;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, OnceLock};

use rustls::client::danger::ServerCertVerifier;
use rustls::crypto::CryptoProvider;
use rustls::{ClientConfig, ClientConnection, ServerConfig, ServerConnection};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::net::TcpStream;
use weneed_config_adapter::{BrowserFingerprint, KtlsPlan, NativeRemoteTlsPlan, TlsVersions};
use weneed_tls_certs::ktls_stream::{
    KtlsActivation, probe_ktls_platform_socket, try_activate_client_ktls_with_probe,
    try_activate_reality_client_ktls_with_probe, try_activate_server_ktls_with_probe,
};
use weneed_tls_certs::raw_tls_config::{
    PreparedServerTls, ServerTlsEndpoint, SslKeyLogFile, enter_tls_handshake_addrs,
    load_client_identity, refresh_server_config_ech_for_hello,
};
use weneed_transport_core::PhysicalRealityClientConnection;

use weneed_stream_transport::reality_async::RustlsAsyncStream;

// =========================================================================
// 1. Server TLS SAN Matching & Remote Client TLS Config Builder
// =========================================================================

#[must_use]
pub fn sni_or_local_ip_matches_cert(
    tls_cfg: &PreparedServerTls,
    requested_sni: Option<&str>,
    local_ip: Option<IpAddr>,
) -> bool {
    tls_cfg.matches_sni_or_local_ip(requested_sni, local_ip)
}

#[derive(Clone, Debug)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "Public remote TLS option flags map directly to independent rustls and browser profile toggles"
)]
pub struct RemoteTlsClientOptions {
    pub is_initial_origin: bool,
    pub force_tls13: bool,
    pub default_alpn: Vec<Vec<u8>>,
    pub disable_sni: bool,
    pub apply_http1_browser_profile: bool,
}

fn tls_provider_for_remote(plan: Option<&NativeRemoteTlsPlan>) -> Result<Arc<CryptoProvider>, String> {
    let default_provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let fingerprint = plan.and_then(|p| p.fingerprint);
    let disable_pq = plan.is_some_and(|p| p.disable_pq_key_exchange);
    let key_exchange_groups = plan.and_then(|p| p.key_exchange_groups.as_deref());
    let tls12_cipher_suites = plan.and_then(|p| p.tls12_cipher_suites.as_deref());
    weneed_tls_certs::browser_tls::provider_with_overrides(
        &default_provider,
        fingerprint,
        disable_pq,
        key_exchange_groups,
        tls12_cipher_suites,
    )
    .map_err(|e| format!("TLS provider init failed: {e}"))
}

/// Builds the outer ECH certificate verifier for remote TLS connections.
///
/// # Errors
///
/// Returns an error string if initializing the TLS crypto provider or verifier fails.
pub fn build_remote_ech_outer_verifier(
    plan: Option<&NativeRemoteTlsPlan>,
) -> Result<Arc<dyn ServerCertVerifier>, String> {
    let provider = tls_provider_for_remote(plan)?;
    weneed_tls_certs::client_tls_verifier::build_remote_ech_outer_verifier(plan, &provider)
}

/// Builds a `rustls::ClientConfig` for remote outbound TLS connections with browser fingerprinting,
/// mTLS live reload, session resumption, key logging, and kTLS support.
///
/// # Errors
///
/// Returns an error string if provider initialization, protocol versions, verifier, mTLS client
/// certificates, browser fingerprint overrides, or keylog setup fail.
#[allow(
    clippy::too_many_lines,
    reason = "Single linear rustls ClientConfig assembly coordinates versions, verifier, mTLS, browser fingerprint, ALPN, resumption, keylog, and kTLS"
)]
pub fn build_remote_tls_client_config(
    plan: Option<&NativeRemoteTlsPlan>,
    options: &RemoteTlsClientOptions,
) -> Result<Arc<ClientConfig>, String> {
    let provider = tls_provider_for_remote(plan)?;

    let supports_tls12_and_13 = if options.force_tls13 {
        false
    } else {
        match plan.map(|p| p.versions) {
            Some(TlsVersions::Tls12) => false,
            Some(TlsVersions::Tls13) => plan
                .and_then(|p| p.fingerprint)
                .is_some_and(BrowserFingerprint::is_frozen_template),
            Some(TlsVersions::Tls12And13) | None => true,
        }
    };
    let offered_versions: &[&rustls::SupportedProtocolVersion] = if options.force_tls13 {
        &[&rustls::version::TLS13]
    } else if supports_tls12_and_13 {
        &[&rustls::version::TLS13, &rustls::version::TLS12]
    } else {
        match plan.map(|p| p.versions) {
            Some(TlsVersions::Tls12) => &[&rustls::version::TLS12],
            Some(TlsVersions::Tls13) => &[&rustls::version::TLS13],
            Some(TlsVersions::Tls12And13) | None => {
                &[&rustls::version::TLS13, &rustls::version::TLS12]
            }
        }
    };

    let registry = weneed_tls_certs::live_reload::current_registry();
    let is_initial_origin = options.is_initial_origin;
    let verifier =
        weneed_tls_certs::client_tls_verifier::build_remote_client_verifier(plan, is_initial_origin, &provider)?;

    let time_provider = registry.as_ref().map_or_else(
        || {
            Arc::new(rustls::time_provider::DefaultTimeProvider)
                as Arc<dyn rustls::time_provider::TimeProvider>
        },
        |reg| reg.time_provider(),
    );
    let builder = ClientConfig::builder_with_details(Arc::clone(&provider), time_provider)
        .with_protocol_versions(offered_versions)
        .map_err(|e| format!("TLS version config failed: {e}"))?
        .dangerous()
        .with_custom_certificate_verifier(verifier);

    let (mut cfg, client_cert_gen) = if is_initial_origin
        && let Some(p) = plan
        && let Some(client_cert) = &p.client_cert
    {
        if client_cert.auto_reload()
            && let Some(reg) = registry.as_ref()
        {
            let resolver = reg
                .client_cert_resolver(client_cert, &provider)
                .map_err(|e| format!("mTLS clientCert live resolver failed: {e}"))?;
            let cert_gen = resolver.generation_handle();
            (builder.with_client_cert_resolver(resolver), Some(cert_gen))
        } else {
            let (chain, key) = load_client_identity(client_cert)
                .map_err(|e| format!("mTLS clientCert load failed: {e}"))?;
            let built = builder
                .with_client_auth_cert(chain, key)
                .map_err(|e| format!("mTLS clientCert invalid: {e}"))?;
            (built, None)
        }
    } else {
        (builder.with_no_client_auth(), None)
    };

    cfg.alpn_protocols = match plan.and_then(|p| p.alpn.as_ref()) {
        Some(alpn) => alpn.iter().map(|s| s.as_bytes().to_vec()).collect(),
        None => options.default_alpn.clone(),
    };
    cfg.enable_sni = !options.disable_sni;
    let chrome_quic_parrot = options.force_tls13
        && plan.and_then(|p| p.fingerprint) == Some(BrowserFingerprint::Chrome133);
    if options.apply_http1_browser_profile {
        cfg = weneed_tls_certs::browser_tls::apply_native(
            cfg,
            plan.and_then(|p| p.fingerprint),
            true,
            supports_tls12_and_13,
        )
        .map_err(|e| format!("TLS fingerprint incompatible with TLS versions: {e}"))?;
    } else if options.force_tls13 {
        if let Some(fp) = plan.and_then(|p| p.fingerprint) {
            if fp != BrowserFingerprint::Chrome133 {
                return Err(format!(
                    "QUIC/TLS 1.3-only client does not support fingerprint {fp:?}; only Chrome QUIC Parrot (\"chrome\") is supported"
                ));
            }
            let desired_alpn = cfg.alpn_protocols.clone();
            cfg = cfg.with_client_hello_profile(weneed_tls_certs::browser_tls::profile(fp));
            cfg.alpn_protocols = desired_alpn;
            cfg.resumption = rustls::client::Resumption::disabled();
            cfg.enable_early_data = false;
        }
    } else if let Some(fp) = plan.and_then(|p| p.fingerprint) {
        cfg = weneed_tls_certs::browser_tls::apply_native(cfg, Some(fp), false, supports_tls12_and_13)
            .map_err(|e| format!("TLS fingerprint incompatible with TLS versions: {e}"))?;
    }
    if let Some(p) = plan {
        cfg = weneed_tls_certs::browser_tls::apply_client_overrides(
            cfg,
            p.disable_pq_key_exchange,
            p.key_exchange_groups.as_deref(),
            p.tls12_cipher_suites.as_deref(),
        );
    }
    if !options.apply_http1_browser_profile
        && !chrome_quic_parrot
        && plan.is_none_or(|p| p.session_tickets)
    {
        if let Some(reg) = registry.as_ref() {
            cfg.resumption = Arc::new(weneed_tls_certs::live_reload::GenerationClientSessionStore::new(
                reg.tls_auth_gen_handle(),
                client_cert_gen,
            ))
            .into_resumption();
        } else {
            cfg.resumption = rustls::client::Resumption::default();
        }
    } else {
        cfg.resumption = rustls::client::Resumption::disabled();
    }
    if let Some(key_log_path) = plan.and_then(|p| p.key_log_file.as_deref()) {
        cfg.key_log = SslKeyLogFile::open(key_log_path)
            .map_err(|err| format!("opening TLS keyLogFile: {err}"))?;
    }
    if plan.is_some_and(|p| p.ktls.is_enabled()) && cfg!(target_os = "linux") {
        cfg.enable_secret_extraction = true;
    }
    Ok(Arc::new(cfg))
}

// =========================================================================
// 2. Async Server TLS Acceptor (`RustlsAsyncStream` + in-place ACME ALPN-01)
// =========================================================================

pub enum AcceptServerTlsOutcome<IO> {
    Established(RustlsAsyncStream<rustls::ServerConnection, IO>),
    AcmeChallengeServed,
}

/// Accepts a server TLS handshake using `rustls::server::Acceptor`, cleanly handling
/// in-place `acme-tls/1` validation challenges before proxy/protocol handoffs.
///
/// # Errors
///
/// Returns an `io::Error` on EOF, oversized `ClientHello`, TLS alert/handshake failure, or kTLS
/// activation error.
pub async fn accept_server_tls_async<IO>(
    io: IO,
    endpoint: &ServerTlsEndpoint,
    peer_ip: Option<IpAddr>,
    local_ip: Option<IpAddr>,
    listener_addr: Option<SocketAddr>,
) -> io::Result<AcceptServerTlsOutcome<IO>>
where
    IO: AsyncRead + AsyncWrite + Unpin + 'static,
{
    accept_server_tls_async_with_vision(io, endpoint, peer_ip, local_ip, listener_addr, false).await
}

/// Accepts a server TLS handshake like [`accept_server_tls_async`], while allowing
/// dynamic-user Vision inbounds to disable `AF_KTLS` activation for this connection.
///
/// # Errors
///
/// Returns an `io::Error` on EOF, oversized `ClientHello`, TLS alert/handshake failure, or kTLS
/// activation error.
#[allow(
    clippy::too_many_lines,
    reason = "Async TLS acceptor coordinates ClientHello buffering, ACME ALPN-01 challenge, ECH replay, handshake completion, and kTLS"
)]
pub async fn accept_server_tls_async_with_vision<IO>(
    mut io: IO,
    endpoint: &ServerTlsEndpoint,
    peer_ip: Option<IpAddr>,
    local_ip: Option<IpAddr>,
    listener_addr: Option<SocketAddr>,
    force_vision_flow: bool,
) -> io::Result<AcceptServerTlsOutcome<IO>>
where
    IO: AsyncRead + AsyncWrite + Unpin + 'static,
{
    ensure_protocol_ktls_probe_installed();
    let mut acceptor = rustls::server::Acceptor::default();
    let mut recorded_hello = endpoint
        .config
        .ech_config
        .is_some()
        .then(|| Vec::with_capacity(2048));
    let mut buf = vec![0u8; 4096];
    let accepted = loop {
        let n = io.read(&mut buf).await?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "EOF reading TLS ClientHello",
            ));
        }
        let Some(chunk) = buf.get(..n) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid TLS ClientHello read length",
            ));
        };
        if let Some(ref mut raw) = recorded_hello {
            if raw.len().saturating_add(n) > 65536 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "TLS ClientHello exceeds 64 KiB",
                ));
            }
            raw.extend_from_slice(chunk);
        }
        let mut cursor = io::Cursor::new(chunk);
        let chunk_len = u64::try_from(chunk.len()).unwrap_or(u64::MAX);
        while cursor.position() < chunk_len {
            acceptor
                .read_tls(&mut cursor)
                .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
        }
        match acceptor.accept() {
            Ok(Some(accepted)) => break accepted,
            Ok(None) => {}
            Err((err, mut alert)) => {
                let mut alert_bytes = Vec::new();
                let _ = alert.write_all(&mut alert_bytes);
                if !alert_bytes.is_empty() {
                    let _ = io.write_all(&alert_bytes).await;
                    let _ = io.flush().await;
                }
                return Err(io::Error::new(io::ErrorKind::InvalidData, err));
            }
        }
    };

    let ch = accepted.client_hello();
    let is_acme_alpn = ch
        .alpn()
        .is_some_and(|mut protocols| protocols.any(|proto| proto == b"acme-tls/1"));
    if is_acme_alpn {
        let sni = ch.server_name();
        let looked_up = if endpoint.inplace_acme_tags.is_empty() && endpoint.registry.is_none() {
            weneed_tls_certs::live_reload::LiveReloadRegistry::lookup_acme_for_server_config(&endpoint.config)
        } else {
            None
        };
        let (effective_reg, effective_tags): (
            Option<&weneed_tls_certs::live_reload::LiveReloadRegistry>,
            &[Box<str>],
        ) = match &looked_up {
            Some((reg, tags)) => (Some(reg.as_ref()), tags.as_ref()),
            None => (
                endpoint.registry.as_deref(),
                endpoint.inplace_acme_tags.as_ref(),
            ),
        };
        let backend = (!effective_tags.is_empty())
            .then(|| {
                effective_reg
                    .and_then(|r| r.cert_backend().cloned())
                    .or_else(|| {
                        weneed_tls_certs::live_reload::current_registry()
                            .and_then(|r| r.cert_backend().cloned())
                    })
            })
            .flatten();
        if let Some(b) = backend
            && let Some((chal_cfg, _l06_guard)) =
                b.resolve_alpn01_challenge(effective_tags, sni, local_ip, listener_addr)
        {
            let mut conn = match accepted.into_connection(chal_cfg) {
                Ok(conn) => conn,
                Err((err, mut alert)) => {
                    let mut alert_bytes = Vec::new();
                    let _ = alert.write_all(&mut alert_bytes);
                    if !alert_bytes.is_empty() {
                        let _ = io.write_all(&alert_bytes).await;
                        let _ = io.flush().await;
                    }
                    return Err(io::Error::new(io::ErrorKind::InvalidData, err));
                }
            };
            conn.set_buffer_limit(Some(64 * 1024));
            let mut stream = RustlsAsyncStream::new(io, conn);
            stream.complete_server_handshake().await?;
            let _ = stream.shutdown().await;
            return Ok(AcceptServerTlsOutcome::AcmeChallengeServed);
        }
    }

    let active_cfg =
        refresh_server_config_ech_for_hello(&endpoint.config, recorded_hello.as_deref());
    let mut connection = if let Some(raw_hello) = recorded_hello {
        drop(accepted);
        let mut conn = rustls::ServerConnection::new(active_cfg)
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
        let mut cursor = io::Cursor::new(raw_hello.as_slice());
        let raw_hello_len = u64::try_from(raw_hello.len()).unwrap_or(u64::MAX);
        while cursor.position() < raw_hello_len {
            let read_n = conn
                .read_tls(&mut cursor)
                .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
            let proc_res = {
                let _addr_guard = enter_tls_handshake_addrs(peer_ip, local_ip);
                conn.process_new_packets()
            };
            if let Err(err) = proc_res {
                let mut alert_bytes = Vec::new();
                while conn.wants_write() {
                    if conn.write_tls(&mut alert_bytes).unwrap_or(0) == 0 {
                        break;
                    }
                }
                if !alert_bytes.is_empty() {
                    let _ = io.write_all(&alert_bytes).await;
                    let _ = io.flush().await;
                }
                return Err(io::Error::new(io::ErrorKind::InvalidData, err));
            }
            if read_n == 0 {
                break;
            }
        }
        conn
    } else {
        let conn_res = {
            let _addr_guard = enter_tls_handshake_addrs(peer_ip, local_ip);
            accepted.into_connection(active_cfg)
        };
        match conn_res {
            Ok(conn) => conn,
            Err((err, mut alert)) => {
                let mut alert_bytes = Vec::new();
                let _ = alert.write_all(&mut alert_bytes);
                if !alert_bytes.is_empty() {
                    let _ = io.write_all(&alert_bytes).await;
                    let _ = io.flush().await;
                }
                return Err(io::Error::new(io::ErrorKind::InvalidData, err));
            }
        }
    };
    connection.set_buffer_limit(Some(64 * 1024));
    let mut stream = RustlsAsyncStream::new(io, connection)
        .with_handshake_addrs(peer_ip, local_ip)
        .with_server_config_ktls(&endpoint.config)
        .with_vision_flow(force_vision_flow);
    if let Err(err) = stream.complete_server_handshake().await {
        let _ = stream.finish_rejected_handshake().await;
        return Err(err);
    }
    if !force_vision_flow {
        stream.try_activate_server_ktls()?;
    }
    Ok(AcceptServerTlsOutcome::Established(stream))
}

/// Accepts a server TLS handshake using a raw `rustls::ServerConfig` without ACME tags.
///
/// # Errors
///
/// Returns an `io::Error` if the TLS handshake or kTLS activation fails.
pub async fn accept_server_tls_for_config_async<IO>(
    io: IO,
    config: &Arc<ServerConfig>,
    peer_ip: Option<IpAddr>,
    local_ip: Option<IpAddr>,
    listener_addr: Option<SocketAddr>,
) -> io::Result<AcceptServerTlsOutcome<IO>>
where
    IO: AsyncRead + AsyncWrite + Unpin + 'static,
{
    let endpoint = ServerTlsEndpoint {
        config: Arc::clone(config),
        inplace_acme_tags: Arc::from([]),
        reject_unknown_sni: false,
        registry: None,
    };
    Box::pin(accept_server_tls_async(
        io,
        &endpoint,
        peer_ip,
        local_ip,
        listener_addr,
    ))
    .await
}

// =========================================================================
// 3. Protocol & Runtime kTLS Socket Probing Bridge
// =========================================================================

pub type DynRuntimeKtlsProbe = fn(&dyn Any) -> Option<(&TcpStream, bool)>;

static EXTRA_RUNTIME_KTLS_PROBE: OnceLock<DynRuntimeKtlsProbe> = OnceLock::new();

/// Registers an optional higher-layer runtime kTLS socket probe (e.g. `rule_set_fetcher::ConnectedStream`).
pub fn register_runtime_ktls_probe_fallback(probe: DynRuntimeKtlsProbe) {
    let _ = EXTRA_RUNTIME_KTLS_PROBE.set(probe);
    ensure_protocol_ktls_probe_installed();
}

/// Idempotently installs `weneed-protocols`'s kTLS wrapper socket probe into `weneed-stream-transport`.
pub fn ensure_protocol_ktls_probe_installed() {
    weneed_stream_transport::hooks::register_runtime_ktls_socket_probe(probe_ktls_socket_any);
}

pub fn probe_ktls_socket_any(any: &dyn Any) -> Option<(&TcpStream, bool)> {
    #[cfg(feature = "experimental-vless-raw-async")]
    if let Some(obs) =
        any.downcast_ref::<crate::raw_server_async_observe::ObservedAsyncIo<TcpStream>>()
    {
        return Some((obs.inner_ref(), false));
    }
    #[cfg(feature = "experimental-vless-raw-async")]
    if let Some(obs) = any.downcast_ref::<crate::raw_server_async_observe::ObservedAsyncIo<
        weneed_platform_net::listener_socket::InboundStreamIo,
    >>() {
        return if let weneed_platform_net::listener_socket::InboundStreamIo::Tcp(tcp) = obs.inner_ref() {
            Some((tcp, false))
        } else {
            None
        };
    }
    #[cfg(feature = "experimental-vless-raw-async")]
    if let Some(bounded) = any.downcast_ref::<crate::raw_tls_async::BoundedIo<TcpStream>>() {
        return bounded.inner_io().map(|tcp| (tcp, false));
    }
    #[cfg(feature = "experimental-vless-raw-async")]
    if let Some(bounded) =
        any.downcast_ref::<crate::raw_tls_async::BoundedIo<weneed_platform_net::anti_dpi::AntiDpiTcpStream>>()
    {
        return bounded
            .inner_io()
            .map(|anti| (anti.as_tcp_stream(), anti.blocks_post_handshake_ktls()));
    }
    #[cfg(feature = "experimental-vless-raw-async")]
    if let Some(bounded) =
        any.downcast_ref::<crate::raw_tls_async::BoundedIo<weneed_platform_net::DeferredTfoTcpStream>>()
    {
        return bounded
            .inner_io()
            .and_then(weneed_platform_net::DeferredTfoTcpStream::as_tcp_stream)
            .map(|tcp| (tcp, false));
    }
    #[cfg(feature = "experimental-vless-raw-async")]
    if let Some(bounded) =
        any.downcast_ref::<crate::raw_tls_async::BoundedIo<weneed_platform_net::PlatformTcpStream>>()
    {
        return bounded
            .inner_io()
            .and_then(weneed_platform_net::PlatformTcpStream::as_tcp_stream)
            .map(|tcp| (tcp, false));
    }
    #[cfg(feature = "experimental-vless-raw-async")]
    if let Some(bounded) =
        any.downcast_ref::<crate::raw_tls_async::BoundedIo<weneed_platform_net::anti_dpi::MaybeAntiDpiTcpStream>>()
    {
        return bounded.inner_io().and_then(|maybe| {
            maybe
                .connected_tcp_stream()
                .map(|tcp| (tcp, maybe.blocks_post_handshake_ktls()))
        });
    }
    if let Some(dns_stream) = any.downcast_ref::<weneed_dns::config_driven_dns::DnsTcpTransportStream>()
    {
        return match dns_stream {
            weneed_dns::config_driven_dns::DnsTcpTransportStream::Tcp(tcp) => tcp
                .connected_tcp_stream()
                .map(|stream| (stream, tcp.blocks_post_handshake_ktls())),
            #[cfg(unix)]
            weneed_dns::config_driven_dns::DnsTcpTransportStream::Unix(_) => None,
            weneed_dns::config_driven_dns::DnsTcpTransportStream::Detour(stream) => {
                #[cfg(target_os = "linux")]
                {
                    stream.ktls_tcp_socket()
                }
                #[cfg(not(target_os = "linux"))]
                {
                    let _ = stream;
                    None
                }
            }
        };
    }
    #[cfg(feature = "transport-hysteria2")]
    if let Some(realm_stream) =
        any.downcast_ref::<crate::hysteria_realm::http_client::RealmPlainStream>()
    {
        return match realm_stream {
            crate::hysteria_realm::http_client::RealmPlainStream::Direct { io, .. } => {
                Some((io, false))
            }
            crate::hysteria_realm::http_client::RealmPlainStream::Detour { .. } => None,
        };
    }
    EXTRA_RUNTIME_KTLS_PROBE
        .get()
        .and_then(|probe| probe(any))
}

pub fn probe_ktls_socket<IO: 'static>(io: &IO) -> Option<(&TcpStream, bool)> {
    probe_ktls_platform_socket(io).or_else(|| probe_ktls_socket_any(io))
}

/// Attempts to activate client-side kernel TLS (kTLS) on `io` using the registered socket probe.
///
/// # Errors
///
/// Returns an `io::Error` if required kTLS activation fails on the socket.
pub fn try_activate_client_ktls<IO: 'static>(
    io: &IO,
    conn: ClientConnection,
    ktls: KtlsPlan,
    vision_flow: bool,
    at_record_boundary: bool,
) -> io::Result<KtlsActivation<ClientConnection>> {
    try_activate_client_ktls_with_probe(
        io,
        probe_ktls_socket::<IO>,
        conn,
        ktls,
        vision_flow,
        at_record_boundary,
    )
}

/// Attempts to activate server-side kernel TLS (kTLS) on `io` using the registered socket probe.
///
/// # Errors
///
/// Returns an `io::Error` if required kTLS activation fails on the socket.
pub fn try_activate_server_ktls<IO: 'static>(
    io: &IO,
    conn: ServerConnection,
    ktls: KtlsPlan,
    vision_flow: bool,
    has_direct_control: bool,
    at_record_boundary: bool,
) -> io::Result<KtlsActivation<ServerConnection>> {
    try_activate_server_ktls_with_probe(
        io,
        probe_ktls_socket::<IO>,
        conn,
        ktls,
        vision_flow,
        has_direct_control,
        at_record_boundary,
    )
}

/// Attempts to activate REALITY client-side kernel TLS (kTLS) on `io`.
///
/// # Errors
///
/// Returns an `io::Error` if required kTLS activation fails on the socket.
pub fn try_activate_reality_client_ktls<IO: 'static>(
    io: &IO,
    conn: PhysicalRealityClientConnection,
    ktls: KtlsPlan,
    vision_flow: bool,
    has_direct_control: bool,
    at_record_boundary: bool,
) -> io::Result<KtlsActivation<PhysicalRealityClientConnection>> {
    try_activate_reality_client_ktls_with_probe(
        io,
        probe_ktls_socket::<IO>,
        conn,
        ktls,
        vision_flow,
        has_direct_control,
        at_record_boundary,
    )
}

// =========================================================================
// Transport observer implementations for `RawServerAsyncObserver`
// =========================================================================

#[cfg(feature = "experimental-vless-raw-async")]
impl weneed_stream_transport::hooks::RealityCloseObserver
    for crate::raw_server_async_observe::RawServerAsyncObserver
{
    fn close_notify_sent(&self) {
        Self::close_notify_sent(self);
    }

    fn tcp_write_shutdown(&self) {
        Self::tcp_write_shutdown(self);
    }
}

#[cfg(feature = "transport-xhttp-h3")]
impl weneed_xhttp::hooks::H3CoreObserver
    for crate::raw_server_async_observe::RawServerAsyncObserver
{
    fn connection_accepted(&self) {
        Self::connection_accepted(self);
    }

    fn tls_handshake_completed(&self) {
        Self::tls_handshake_completed(self);
    }

    fn record_alpn(&self, alpn: Option<&[u8]>) {
        Self::record_alpn(self, alpn);
    }

    fn dispatch_failure(&self, message: String) {
        Self::dispatch_failure(self, message);
    }
}

#[cfg(feature = "experimental-vless-raw-async")]
#[must_use]
pub fn reality_server_run_report_from_async_observer(
    observer: &crate::raw_server_async_observe::RawServerAsyncObserver,
) -> weneed_stream_transport::RealityServerRunReport {
    use weneed_stream_transport::server_service::{RealityServerRunReport, RealityServerRunReportInit};

    let raw = observer.snapshot();
    let reality = raw.reality.unwrap_or_default();
    let cpu_panics = reality.cpu.as_ref().map_or(0, |cpu| cpu.panics);
    RealityServerRunReport::from_init(RealityServerRunReportInit {
        accepted_connections: raw.accepted,
        handshake_failures: raw.handshake_failures,
        handshakes_cancelled: raw.handshakes_cancelled,
        authenticated_started: reality.authenticated_started,
        authenticated_completed: reality.authenticated_completed,
        authenticated_failed: reality.authenticated_failed,
        authenticated_cancelled: reality.authenticated_cancelled,
        fallback_started: reality.fallback_started,
        fallback_completed: reality.fallback_completed,
        fallback_failed: reality.fallback_failed,
        fallback_cancelled: reality.fallback_cancelled,
        worker_panics: raw.worker_panics + cpu_panics,
        peak_active_connections: raw.active_peak,
        peak_concurrent_handshakes: raw.handshake_peak,
        first_handshake_failure: raw.first_handshake_failure,
        first_authenticated_failure: reality.first_authenticated_failure,
        first_fallback_failure: reality.first_fallback_failure,
    })
}

// =========================================================================
// 5. Test-Support Only: XHTTP VLESS Application Error Proofs
// =========================================================================

#[cfg(any(test, feature = "test-support"))]
pub fn exact_application_proof(
    error: &dyn std::any::Any,
) -> Option<weneed_xhttp::h2_legacy_reset_test_proof::LegacyResetIo> {
    use weneed_xhttp::h2_legacy_reset_test_proof::LegacyResetIo;

    let error = error.downcast_ref::<crate::XhttpVlessApplicationError>()?;
    let (crate::XhttpVlessApplicationError::Establish(crate::PlainVlessTcpServiceError::Vless(
        crate::VlessRuntimeError::Session(weneed_vless_session::SessionError::Wire(
            weneed_vless_wire::WireError::Io(io),
        )),
    ))
    | crate::XhttpVlessApplicationError::Direction {
        source: crate::XhttpVlessDirectionError::Io(io),
        ..
    }) = error
    else {
        return None;
    };
    let typed = io.get_ref()?.downcast_ref::<LegacyResetIo>()?;
    (matches!(
        typed.site,
        "upload_terminal_error"
            | "upload_message_error"
            | "upload_channel_cancelled"
            | "downlink_cancelled"
            | "downlink_channel_closed"
            | "downlink_completion_channel_closed"
    ) && typed.kind == io.kind()
        && typed.proof.event.peer_cancel()
        && typed.proof.event.at <= typed.at)
        .then(|| typed.clone())
}
