// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Immutable ordinary raw TLS snapshots. Preparation performs bounded local
//! file reads only; connections share the resulting configs and never reload.

mod client;
mod material;
mod server;

use std::fmt;

use weneed_config_adapter::TlsVersions;

pub use client::{
    ClientConfigExtras, ClientTlsSessionGuard, ClientTlsSessionTemplate, PeerCertExpiryPolicy,
    PreparedClientTlsMeta, SslKeyLogFile, cert_not_after_unix_secs, lookup_client_config_extras,
    mark_client_config_vision, min_cert_chain_not_after_unix_secs, prepared_client,
    prepared_client_meta, prepared_client_with_roots, prepared_client_with_roots_meta,
    prepared_client_with_verifier, prepared_dns_client, prepared_dns_client_meta,
    read_client_roots, register_client_config_ktls,
};
pub use material::{
    CERTIFICATE_FILE_LIMIT, PRIVATE_KEY_FILE_LIMIT, certificates, load_client_identity,
    pem_sections, read_ca_certificates, read_material, static_material,
};
pub(crate) use server::certified_key_from_pem;
pub use server::{
    AcceptSyncServerTlsOutcome, CertMatchRank, PreparedClientAuth, PreparedServerTls,
    ScopedAddrCertResolver, ServerConfigExtras, ServerEchKeyEntryConfig, ServerEchKeySet,
    ServerTlsEndpoint, TlsHandshakeAddrGuard, accept_server_tls_for_config_sync,
    accept_server_tls_sync, build_rustls_server_ech, build_rustls_server_ech_set,
    cert_match_rank, cert_matches_server_name_or_ip, client_admission_for_server_config,
    clone_server_config_for_h3, current_tls_handshake_addrs, enter_tls_handshake_addrs,
    extract_outer_client_hello_ech_selector, load_certified_key, lookup_server_config_extras,
    mark_server_config_vision, prepared_server, prepared_server_with_admission,
    rebind_acme_server_config, refresh_server_config_ech, refresh_server_config_ech_for_hello,
    register_server_config_extras,
};

#[cfg(all(test, feature = "experimental-vless-raw-async"))]
use material::supported_material_path;

static TLS12_ONLY: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS12];
static TLS13_ONLY: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS13];
static TLS12_AND_13: &[&rustls::SupportedProtocolVersion] =
    &[&rustls::version::TLS13, &rustls::version::TLS12];

const fn versions(selected: TlsVersions) -> &'static [&'static rustls::SupportedProtocolVersion] {
    match selected {
        TlsVersions::Tls12 => TLS12_ONLY,
        TlsVersions::Tls13 => TLS13_ONLY,
        TlsVersions::Tls12And13 => TLS12_AND_13,
    }
}

/// Preparation category; intentionally excludes file paths and key material.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RawTlsConfigError {
    InvalidServerName,
    InvalidMaterialPath,
    MaterialRead,
    EmptyMaterial,
    MaterialLimit,
    MalformedPem,
    InvalidCertificate,
    InvalidPrivateKey,
    CertificateKeyMismatch,
    TlsConfiguration,
    MissingCertificateProvider,
    KeyLogFile,
}

impl fmt::Display for RawTlsConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "raw TLS preparation: {self:?}")
    }
}

impl std::error::Error for RawTlsConfigError {}

#[cfg(all(test, feature = "experimental-vless-raw-async"))]
#[path = "../unit_tests/inline/raw_tls_config_tests.rs"]
mod tests;
