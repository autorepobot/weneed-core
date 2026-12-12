// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! H3 TLS configuration builders (enforcing security boundaries).
//!
//! Hard boundaries enforced by types and constants in this module:
//!
//! - Plain QUIC TLS over UDP: builds only rustls TLS 1.3 configs, with no REALITY,
//!   TCP assumptions, or H2 connection ownership.
//! - ALPN is strictly the single value `h3`.
//! - 0-RTT is disabled in both directions: client `enable_early_data = false`,
//!   server `max_early_data_size = 0`.
//! - Standard certificate verification: client trust roots are supplied by the
//!   caller via [`rustls::RootCertStore`]; no verification-skipping builder exists.
//! - Crypto provider is pinned to the vendored rustls aws-lc-rs provider.

use std::sync::Arc;

use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};

use crate::error::H3Error;

/// TLS ALPN protocol identifier for HTTP/3.
pub const H3_ALPN: &[u8] = b"h3";

/// Builds an H3 server QUIC configuration: TLS 1.3, single cert chain, exact `h3` ALPN, 0-RTT disabled.
///
/// # Errors
///
/// Fails if the certificate/private key is rejected by rustls or no initial QUIC cipher suite is available.
pub fn server_config(
    certificate_chain: Vec<CertificateDer<'static>>,
    private_key: PrivateKeyDer<'static>,
) -> Result<quinn::ServerConfig, H3Error> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut tls = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(certificate_chain, private_key)?;
    tls.alpn_protocols = vec![H3_ALPN.to_vec()];
    server_config_from_tls(tls)
}

/// Adapts an already validated TLS 1.3 server configuration to HTTP/3.
///
/// # Errors
///
/// Rejects any other ALPN or a TLS configuration without a QUIC cipher suite.
pub fn server_config_from_tls(mut tls: rustls::ServerConfig) -> Result<quinn::ServerConfig, H3Error> {
    if !matches!(tls.alpn_protocols.as_slice(), [alpn] if alpn == H3_ALPN) {
        return Err(crate::error::protocol_violation("HTTP/3 requires exactly h3 ALPN"));
    }
    tls.max_early_data_size = 0;
    Ok(quinn::ServerConfig::with_crypto(Arc::new(
        QuicServerConfig::try_from(tls).map_err(H3Error::QuicCrypto)?,
    )))
}

/// Builds an H3 client QUIC configuration: TLS 1.3, caller-supplied root store,
/// exact `h3` ALPN, 0-RTT disabled, and normal certificate/hostname verification.
///
/// # Errors
///
/// Fails if rustls rejects the cipher suite configuration.
pub fn client_config(roots: rustls::RootCertStore) -> Result<quinn::ClientConfig, H3Error> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(roots)
        .with_no_client_auth();
    client_config_from_tls(tls)
}

/// Adapts an already verified TLS client configuration to QUIC with HTTP/3.
///
/// # Errors
/// Returns an error if the configuration has no usable QUIC cipher suite.
pub fn client_config_from_tls(mut tls: rustls::ClientConfig) -> Result<quinn::ClientConfig, H3Error> {
    tls.alpn_protocols = vec![H3_ALPN.to_vec()];
    tls.enable_early_data = false;
    let chrome_parrot =
        tls.client_hello_profile() == Some(rustls::client::ClientHelloProfile::Chrome133);
    if chrome_parrot {
        tls.resumption = rustls::client::Resumption::disabled();
    }
    let mut cfg = quinn::ClientConfig::new(Arc::new(
        QuicClientConfig::try_from(tls).map_err(H3Error::QuicCrypto)?,
    ));
    if chrome_parrot {
        let mut transport = quinn::TransportConfig::default();
        transport.chrome_parrot(true);
        cfg.transport_config(Arc::new(transport));
    }
    Ok(cfg)
}

/// Reads the ALPN protocol negotiated by rustls from the connection handshake data.
///
/// # Errors
///
/// Returns a protocol violation if handshake data is missing, not from rustls, or has no ALPN.
pub fn negotiated_alpn(connection: &quinn::Connection) -> Result<Vec<u8>, H3Error> {
    let handshake = connection
        .handshake_data()
        .ok_or_else(|| crate::error::protocol_violation("QUIC handshake data is unavailable"))?
        .downcast::<quinn::crypto::rustls::HandshakeData>()
        .map_err(|_| crate::error::protocol_violation("QUIC handshake data is not rustls data"))?;
    handshake
        .protocol
        .ok_or_else(|| crate::error::protocol_violation("QUIC handshake negotiated no ALPN"))
}

/// Asserts that the connection negotiated strictly the `h3` ALPN.
///
/// # Errors
///
/// Returns a protocol violation if ALPN is absent or differs from `h3`.
pub fn ensure_h3_alpn(connection: &quinn::Connection) -> Result<(), H3Error> {
    let alpn = negotiated_alpn(connection)?;
    if alpn == H3_ALPN {
        Ok(())
    } else {
        Err(crate::error::protocol_violation(
            "negotiated ALPN is not exactly h3",
        ))
    }
}
