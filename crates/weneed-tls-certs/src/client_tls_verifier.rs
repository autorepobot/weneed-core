// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Unified client TLS certificate verifier, trust-expression evaluator,
//! pinned-leaf EKU/SAN/expiry validator, and ECH outer verifier builders.

use std::fs;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use aws_lc_rs::digest::{SHA256, digest};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{
    CryptoProvider, WebPkiSupportedAlgorithms, verify_tls12_signature, verify_tls13_signature,
};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{CertificateError, DigitallySignedStruct, Error as TlsError, RootCertStore, SignatureScheme};
use weneed_config_adapter::{NativeRemoteTlsPlan, RawTlsClientPlan, RemoteTlsTrustExpr, TlsMaterial};
use x509_parser::parse_x509_certificate;

use crate::raw_tls_config::{RawTlsConfigError, read_ca_certificates};

const MAX_CA_CERTS: usize = 256;
const MAX_DIR_ENTRIES: usize = 1024;

/// Resolves the `ServerName` passed to rustls/quinn client constructors.
///
/// When `disableSni: true`, `insecure: true`, or `verifyServerNames` leaves
/// `plan.server_name()` empty, supplies a fallback `ServerName::IpAddress`
/// (`peer_ip` or `0.0.0.0`) so rustls emits no DNS SNI extension while still
/// enforcing configured `verify_server_names` / trust policies.
///
/// # Errors
///
/// Returns [`RawTlsConfigError::InvalidServerName`] if SNI is required and
/// `plan.server_name()` is missing or cannot be parsed as a valid TLS server name.
pub fn effective_client_server_name(
    plan: &RawTlsClientPlan,
    peer_ip: Option<IpAddr>,
) -> Result<ServerName<'static>, RawTlsConfigError> {
    if !plan.disable_sni() && !plan.server_name().is_empty() {
        return ServerName::try_from(plan.server_name().to_owned())
            .map_err(|_| RawTlsConfigError::InvalidServerName);
    }
    if plan.disable_sni()
        || plan.insecure()
        || plan.verify_server_names().is_some()
        || plan
            .trust()
            .is_some_and(RemoteTlsTrustExpr::has_nameless_anchor)
    {
        let ip = peer_ip.unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
        return Ok(ServerName::IpAddress(ip.into()));
    }
    if let Some(ip) = peer_ip {
        return Ok(ServerName::IpAddress(ip.into()));
    }
    Err(RawTlsConfigError::InvalidServerName)
}

#[must_use]
pub fn effective_client_sni_string(plan: &RawTlsClientPlan, remote_ip: IpAddr) -> String {
    if !plan.disable_sni() && !plan.server_name().is_empty() {
        plan.server_name().to_owned()
    } else {
        remote_ip.to_string()
    }
}

#[must_use]
pub fn collect_trust_paths(expr: &RemoteTlsTrustExpr) -> (Vec<PathBuf>, Vec<PathBuf>) {
    fn walk(expr: &RemoteTlsTrustExpr, files: &mut Vec<PathBuf>, dirs: &mut Vec<PathBuf>) {
        match expr {
            RemoteTlsTrustExpr::CaCertificates(certs) => {
                for src in certs.iter() {
                    if let TlsMaterial::File(path) = src {
                        files.push(PathBuf::from(path.as_ref()));
                    }
                }
            }
            RemoteTlsTrustExpr::CaDirectories(dir_list) => {
                for dir in dir_list {
                    dirs.push(PathBuf::from(dir.as_ref()));
                }
            }
            RemoteTlsTrustExpr::All(items) | RemoteTlsTrustExpr::Any(items) => {
                for item in items {
                    walk(item, files, dirs);
                }
            }
            RemoteTlsTrustExpr::Not(inner) => walk(inner, files, dirs),
            RemoteTlsTrustExpr::SystemRoots
            | RemoteTlsTrustExpr::PinnedCertificate(_)
            | RemoteTlsTrustExpr::PinnedCertificateOnly(_)
            | RemoteTlsTrustExpr::PinnedCaCertificate(_)
            | RemoteTlsTrustExpr::PinnedPublicKey(_) => {}
        }
    }
    let mut files = Vec::new();
    let mut dirs = Vec::new();
    walk(expr, &mut files, &mut dirs);
    (files, dirs)
}

#[must_use]
pub fn strip_pins_from_trust(expr: &RemoteTlsTrustExpr) -> Option<RemoteTlsTrustExpr> {
    match expr {
        RemoteTlsTrustExpr::SystemRoots
        | RemoteTlsTrustExpr::CaCertificates(_)
        | RemoteTlsTrustExpr::CaDirectories(_) => Some(expr.clone()),
        RemoteTlsTrustExpr::PinnedCertificate(_)
        | RemoteTlsTrustExpr::PinnedCertificateOnly(_)
        | RemoteTlsTrustExpr::PinnedCaCertificate(_)
        | RemoteTlsTrustExpr::PinnedPublicKey(_) => None,
        RemoteTlsTrustExpr::All(items) => {
            let kept: Vec<_> = items.iter().filter_map(strip_pins_from_trust).collect();
            (!kept.is_empty()).then(|| RemoteTlsTrustExpr::All(kept.into_boxed_slice()))
        }
        RemoteTlsTrustExpr::Any(items) => {
            let kept: Vec<_> = items.iter().filter_map(strip_pins_from_trust).collect();
            (!kept.is_empty()).then(|| RemoteTlsTrustExpr::Any(kept.into_boxed_slice()))
        }
        RemoteTlsTrustExpr::Not(inner) => {
            strip_pins_from_trust(inner).map(|kept| RemoteTlsTrustExpr::Not(Box::new(kept)))
        }
    }
}

/// Builds a client-side server certificate verifier for raw TLS outbounds.
///
/// # Errors
///
/// Returns [`RawTlsConfigError::TlsConfiguration`] if the configured trust
/// anchors or `WebPki` verifier cannot be initialized.
pub fn build_raw_client_verifier(
    plan: &RawTlsClientPlan,
    custom_roots: Option<&RootCertStore>,
    provider: &Arc<CryptoProvider>,
) -> Result<Arc<dyn ServerCertVerifier>, RawTlsConfigError> {
    if plan.insecure() {
        return Ok(Arc::new(InsecureVerifier {
            algorithms: provider.signature_verification_algorithms,
        }));
    }
    if let Some(roots) = custom_roots
        && plan.trust().is_none()
    {
        let trust = if roots.is_empty() {
            LoadedTrust::EmptyRoots
        } else {
            LoadedTrust::CustomRoots(
                webpki_verifier(roots, provider)
                    .map_err(|_| RawTlsConfigError::TlsConfiguration)?,
            )
        };
        return Ok(Arc::new(UnifiedClientCertVerifier {
            trust,
            verify_names: plan
                .verify_server_names()
                .map(|names| names.to_vec().into_boxed_slice()),
            algorithms: provider.signature_verification_algorithms,
        }));
    }
    let effective_trust = effective_trust_for_raw(plan);
    build_verifier_with_reload(
        b"raw-client\0",
        effective_trust.as_ref(),
        plan.verify_server_names()
            .map(|names| names.to_vec().into_boxed_slice()),
        plan.trust_auto_reload(),
        provider,
        crate::live_reload::current_registry().as_ref(),
    )
    .map_err(|_| RawTlsConfigError::TlsConfiguration)
}

/// Builds a CA-only ECH outer certificate verifier for raw TLS outbounds.
///
/// # Errors
///
/// Returns [`RawTlsConfigError::TlsConfiguration`] if the outer verifier cannot
/// be constructed from the configured trust roots.
pub fn build_raw_ech_outer_verifier(
    plan: &RawTlsClientPlan,
    custom_roots: Option<&RootCertStore>,
    provider: &Arc<CryptoProvider>,
    registry: Option<&Arc<crate::live_reload::LiveReloadRegistry>>,
) -> Result<Arc<dyn ServerCertVerifier>, RawTlsConfigError> {
    if plan.insecure() {
        return Ok(Arc::new(crate::ech_client::AlwaysRejectOuterVerifier::new(
            provider,
        )));
    }
    if let Some(roots) = custom_roots
        && plan.trust().is_none()
    {
        if roots.is_empty() {
            return Ok(Arc::new(UnifiedClientCertVerifier {
                trust: LoadedTrust::EmptyRoots,
                verify_names: None,
                algorithms: provider.signature_verification_algorithms,
            }));
        }
        return rustls::client::WebPkiServerVerifier::builder_with_provider(
            Arc::new(roots.clone()),
            Arc::clone(provider),
        )
        .build()
        .map(|v| v as Arc<dyn ServerCertVerifier>)
        .map_err(|_| RawTlsConfigError::TlsConfiguration);
    }
    let effective_trust = effective_trust_for_raw(plan);
    let ca_only = match effective_trust.as_ref() {
        Some(expr) => match strip_pins_from_trust(expr) {
            Some(ca) => Some(ca),
            None => {
                return Ok(Arc::new(crate::ech_client::AlwaysRejectOuterVerifier::new(
                    provider,
                )));
            }
        },
        None => None,
    };
    build_verifier_with_reload(
        b"raw-ech-outer\0",
        ca_only.as_ref(),
        None,
        plan.trust_auto_reload(),
        provider,
        registry,
    )
    .map_err(|_| RawTlsConfigError::TlsConfiguration)
}

/// Builds a client-side server certificate verifier for remote HTTP/DoH/ACME requests.
///
/// # Errors
///
/// Returns a descriptive error string if trust roots or `WebPki` verifier setup fails.
pub fn build_remote_client_verifier(
    plan: Option<&NativeRemoteTlsPlan>,
    is_initial_origin: bool,
    provider: &Arc<CryptoProvider>,
) -> Result<Arc<dyn ServerCertVerifier>, String> {
    if plan.is_some_and(|p| p.insecure) {
        return Ok(Arc::new(InsecureVerifier {
            algorithms: provider.signature_verification_algorithms,
        }));
    }
    let verify_names = if is_initial_origin {
        plan.and_then(|p| p.verify_server_names.clone())
    } else {
        None
    };
    let auto_reload = plan.is_some_and(|p| p.trust_auto_reload && !p.insecure);
    let key_prefix: &[u8] = if is_initial_origin {
        b"remote-client-init\0"
    } else {
        b"remote-client-redir\0"
    };
    build_verifier_with_reload(
        key_prefix,
        plan.and_then(|p| p.trust.as_ref()),
        verify_names,
        auto_reload,
        provider,
        crate::live_reload::current_registry().as_ref(),
    )
}

/// Builds a CA-only ECH outer certificate verifier for remote HTTP/DoH/ACME requests.
///
/// # Errors
///
/// Returns a descriptive error string if outer trust verifier setup fails.
pub fn build_remote_ech_outer_verifier(
    plan: Option<&NativeRemoteTlsPlan>,
    provider: &Arc<CryptoProvider>,
) -> Result<Arc<dyn ServerCertVerifier>, String> {
    if plan.is_some_and(|p| p.insecure) {
        return Ok(Arc::new(crate::ech_client::AlwaysRejectOuterVerifier::new(
            provider,
        )));
    }
    let ca_only = match plan.and_then(|p| p.trust.as_ref()) {
        Some(expr) => match strip_pins_from_trust(expr) {
            Some(ca) => Some(ca),
            None => {
                return Ok(Arc::new(crate::ech_client::AlwaysRejectOuterVerifier::new(
                    provider,
                )));
            }
        },
        None => None,
    };
    let auto_reload = plan.is_some_and(|p| p.trust_auto_reload && !p.insecure);
    build_verifier_with_reload(
        b"remote-ech-outer\0",
        ca_only.as_ref(),
        None,
        auto_reload,
        provider,
        crate::live_reload::current_registry().as_ref(),
    )
}

fn effective_trust_for_raw(plan: &RawTlsClientPlan) -> Option<RemoteTlsTrustExpr> {
    if let Some(trust) = plan.trust() {
        return Some(trust.clone());
    }
    plan.root_certificates().map(|files| {
        RemoteTlsTrustExpr::CaCertificates(Arc::from(
            files
                .iter()
                .map(|path| TlsMaterial::File(path.clone()))
                .collect::<Vec<_>>(),
        ))
    })
}

fn build_verifier_with_reload(
    key_prefix: &[u8],
    trust_expr: Option<&RemoteTlsTrustExpr>,
    verify_names: Option<Box<[Box<str>]>>,
    trust_auto_reload: bool,
    provider: &Arc<CryptoProvider>,
    registry: Option<&Arc<crate::live_reload::LiveReloadRegistry>>,
) -> Result<Arc<dyn ServerCertVerifier>, String> {
    if trust_auto_reload
        && let (Some(expr), Some(reg)) = (trust_expr, registry)
        && expr.has_file_sources()
    {
        let (files, dirs) = collect_trust_paths(expr);
        if !files.is_empty() || !dirs.is_empty() {
            let initial = build_static_verifier(Some(expr), verify_names.clone(), provider, Some(reg))?;
            let expr_cloned = expr.clone();
            let verify_cloned = verify_names.clone();
            let provider_cloned = Arc::clone(provider);
            let dedup_key = verifier_dedup_key(
                key_prefix,
                &expr_cloned,
                &files,
                &dirs,
                verify_names.as_deref(),
            );
            let rebuild = Arc::new(move || {
                let reg_inner = crate::live_reload::current_registry();
                build_static_verifier(
                    Some(&expr_cloned),
                    verify_cloned.clone(),
                    &provider_cloned,
                    reg_inner.as_ref(),
                )
                .map_err(|_| RawTlsConfigError::TlsConfiguration)
            });
            return Ok(reg.watch_remote_verifier(dedup_key, initial, files, dirs, rebuild));
        }
    }
    build_static_verifier(trust_expr, verify_names, provider, registry)
}

fn verifier_dedup_key(
    prefix: &[u8],
    expr: &RemoteTlsTrustExpr,
    files: &[PathBuf],
    dirs: &[PathBuf],
    verify_names: Option<&[Box<str>]>,
) -> Vec<u8> {
    let mut key = prefix.to_vec();
    for f in files {
        key.extend_from_slice(f.to_string_lossy().as_bytes());
        key.push(0);
    }
    for d in dirs {
        key.extend_from_slice(d.to_string_lossy().as_bytes());
        key.push(1);
    }
    if let Some(names) = verify_names {
        for n in names {
            key.extend_from_slice(n.as_bytes());
            key.push(2);
        }
    }
    key.push(3);
    key.extend_from_slice(format!("{expr:?}").as_bytes());
    key
}

fn build_static_verifier(
    trust_expr: Option<&RemoteTlsTrustExpr>,
    verify_names: Option<Box<[Box<str>]>>,
    provider: &Arc<CryptoProvider>,
    registry: Option<&Arc<crate::live_reload::LiveReloadRegistry>>,
) -> Result<Arc<dyn ServerCertVerifier>, String> {
    let trust = match trust_expr {
        Some(expr) => LoadedTrust::load(expr, provider, registry)?,
        None => default_system_trust(provider, registry)?,
    };
    Ok(Arc::new(UnifiedClientCertVerifier {
        trust,
        verify_names,
        algorithms: provider.signature_verification_algorithms,
    }))
}

fn default_system_trust(
    provider: &Arc<CryptoProvider>,
    registry: Option<&Arc<crate::live_reload::LiveReloadRegistry>>,
) -> Result<LoadedTrust, String> {
    if let Some(reg) = registry {
        Ok(LoadedTrust::SystemWebPki(
            reg.default_trust_verifier(provider)
                .map_err(|e| format!("default trust init failed: {e}"))?,
        ))
    } else {
        Ok(LoadedTrust::SystemWebPki(webpki_verifier(
            &webpki_roots_store(),
            provider,
        )?))
    }
}

fn webpki_roots_store() -> RootCertStore {
    let mut store = RootCertStore::empty();
    store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    store
}

fn webpki_verifier(
    roots: &RootCertStore,
    provider: &Arc<CryptoProvider>,
) -> Result<Arc<dyn ServerCertVerifier>, String> {
    rustls::client::WebPkiServerVerifier::builder_with_provider(
        Arc::new(roots.clone()),
        Arc::clone(provider),
    )
    .build()
    .map(|verifier| verifier as Arc<dyn ServerCertVerifier>)
    .map_err(|e| format!("webpki verifier init failed: {e}"))
}

#[derive(Debug)]
enum LoadedTrust {
    SystemWebPki(Arc<dyn ServerCertVerifier>),
    CustomRoots(Arc<dyn ServerCertVerifier>),
    EmptyRoots,
    Leaf(Box<[[u8; 32]]>),
    LeafOnly(Box<[[u8; 32]]>),
    Ca(Box<[[u8; 32]]>),
    PublicKey(Box<[[u8; 32]]>),
    All(Box<[Self]>),
    Any(Box<[Self]>),
    Not(Box<Self>),
}

impl LoadedTrust {
    fn load(
        expr: &RemoteTlsTrustExpr,
        provider: &Arc<CryptoProvider>,
        registry: Option<&Arc<crate::live_reload::LiveReloadRegistry>>,
    ) -> Result<Self, String> {
        Ok(match expr {
            RemoteTlsTrustExpr::SystemRoots => default_system_trust(provider, registry)?,
            RemoteTlsTrustExpr::CaCertificates(certs) => {
                let mut roots = RootCertStore::empty();
                let mut remaining = MAX_CA_CERTS;
                for cert_src in certs.iter() {
                    let parsed = read_ca_certificates(cert_src, remaining)
                        .map_err(|e| format!("CA cert load failed: {e}"))?;
                    remaining = remaining.saturating_sub(parsed.len());
                    for der in parsed {
                        roots
                            .add(der)
                            .map_err(|e| format!("invalid CA cert: {e}"))?;
                    }
                }
                if roots.is_empty() {
                    Self::EmptyRoots
                } else {
                    Self::CustomRoots(webpki_verifier(&roots, provider)?)
                }
            }
            RemoteTlsTrustExpr::CaDirectories(dirs) => {
                let mut roots = RootCertStore::empty();
                let mut remaining = MAX_CA_CERTS;
                for dir in dirs {
                    let entries = fs::read_dir(Path::new(dir.as_ref()))
                        .map_err(|e| format!("CA dir read failed: {e}"))?;
                    for (idx, entry) in entries.enumerate() {
                        if idx >= MAX_DIR_ENTRIES {
                            return Err("CA directory exceeds entry limit".to_owned());
                        }
                        let path = entry
                            .map_err(|e| format!("CA dir entry failed: {e}"))?
                            .path();
                        if !path
                            .extension()
                            .and_then(|ext| ext.to_str())
                            .is_some_and(|ext| {
                                ["pem", "crt", "cer"]
                                    .iter()
                                    .any(|c| ext.eq_ignore_ascii_case(c))
                            })
                        {
                            continue;
                        }
                        let path_str = path
                            .to_str()
                            .ok_or_else(|| "non-UTF8 CA path".to_owned())?;
                        let parsed =
                            read_ca_certificates(&TlsMaterial::File(path_str.into()), remaining)
                                .map_err(|e| format!("CA file failed: {e}"))?;
                        remaining = remaining.saturating_sub(parsed.len());
                        for der in parsed {
                            roots
                                .add(der)
                                .map_err(|e| format!("invalid CA cert: {e}"))?;
                        }
                    }
                }
                if roots.is_empty() {
                    Self::EmptyRoots
                } else {
                    Self::CustomRoots(webpki_verifier(&roots, provider)?)
                }
            }
            RemoteTlsTrustExpr::PinnedCertificate(pins) => Self::Leaf(pins.clone()),
            RemoteTlsTrustExpr::PinnedCertificateOnly(pins) => Self::LeafOnly(pins.clone()),
            RemoteTlsTrustExpr::PinnedCaCertificate(pins) => Self::Ca(pins.clone()),
            RemoteTlsTrustExpr::PinnedPublicKey(pins) => Self::PublicKey(pins.clone()),
            RemoteTlsTrustExpr::All(items) => Self::All(
                items
                    .iter()
                    .map(|i| Self::load(i, provider, registry))
                    .collect::<Result<Vec<_>, _>>()?
                    .into_boxed_slice(),
            ),
            RemoteTlsTrustExpr::Any(items) => Self::Any(
                items
                    .iter()
                    .map(|i| Self::load(i, provider, registry))
                    .collect::<Result<Vec<_>, _>>()?
                    .into_boxed_slice(),
            ),
            RemoteTlsTrustExpr::Not(inner) => {
                Self::Not(Box::new(Self::load(inner, provider, registry)?))
            }
        })
    }

    fn verify(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        names: &[ServerName<'_>],
        ocsp_response: &[u8],
        now: UnixTime,
        algorithms: &WebPkiSupportedAlgorithms,
    ) -> Result<(), TlsError> {
        match self {
            Self::SystemWebPki(v) | Self::CustomRoots(v) => {
                let mut last_err = None;
                for name in names {
                    match v.verify_server_cert(end_entity, intermediates, name, ocsp_response, now) {
                        Ok(_) => return Ok(()),
                        Err(e) => last_err = Some(e),
                    }
                }
                Err(last_err.unwrap_or(TlsError::InvalidCertificate(
                    CertificateError::ApplicationVerificationFailure,
                )))
            }
            Self::EmptyRoots => Err(TlsError::InvalidCertificate(CertificateError::UnknownIssuer)),
            Self::Leaf(pins) => {
                let hash = sha256_arr(end_entity.as_ref());
                if !pin_list_matches(pins, &hash) {
                    return Err(TlsError::InvalidCertificate(
                        CertificateError::ApplicationVerificationFailure,
                    ));
                }
                verify_leaf_usage_and_name(end_entity, names, now)
            }
            Self::LeafOnly(pins) => {
                let hash = sha256_arr(end_entity.as_ref());
                if pin_list_matches(pins, &hash) {
                    Ok(())
                } else {
                    Err(TlsError::InvalidCertificate(
                        CertificateError::ApplicationVerificationFailure,
                    ))
                }
            }
            Self::PublicKey(pins) => {
                let (_, cert) = parse_x509_certificate(end_entity.as_ref())
                    .map_err(|_| TlsError::InvalidCertificate(CertificateError::BadEncoding))?;
                let hash = sha256_arr(cert.public_key().raw);
                if !pin_list_matches(pins, &hash) {
                    return Err(TlsError::InvalidCertificate(
                        CertificateError::ApplicationVerificationFailure,
                    ));
                }
                verify_leaf_usage_and_name(end_entity, names, now)
            }
            Self::Ca(pins) => {
                verify_pinned_ca_chain(pins, end_entity, intermediates, names, now, algorithms)
            }
            Self::All(items) => {
                for item in items {
                    item.verify(end_entity, intermediates, names, ocsp_response, now, algorithms)?;
                }
                Ok(())
            }
            Self::Any(items) => {
                let mut last_err = None;
                for item in items {
                    match item.verify(
                        end_entity,
                        intermediates,
                        names,
                        ocsp_response,
                        now,
                        algorithms,
                    ) {
                        Ok(()) => return Ok(()),
                        Err(e) => last_err = Some(e),
                    }
                }
                Err(last_err.unwrap_or(TlsError::InvalidCertificate(
                    CertificateError::ApplicationVerificationFailure,
                )))
            }
            Self::Not(inner) => {
                if inner
                    .verify(
                        end_entity,
                        intermediates,
                        names,
                        ocsp_response,
                        now,
                        algorithms,
                    )
                    .is_ok()
                {
                    Err(TlsError::InvalidCertificate(
                        CertificateError::ApplicationVerificationFailure,
                    ))
                } else {
                    Ok(())
                }
            }
        }
    }
}

fn verify_leaf_usage_and_name(
    end_entity: &CertificateDer<'_>,
    names: &[ServerName<'_>],
    now: UnixTime,
) -> Result<(), TlsError> {
    let (_, cert) = parse_x509_certificate(end_entity.as_ref())
        .map_err(|_| TlsError::InvalidCertificate(CertificateError::BadEncoding))?;
    let now_secs = i64::try_from(now.as_secs())
        .map_err(|_| TlsError::InvalidCertificate(CertificateError::Expired))?;
    if now_secs < cert.validity().not_before.timestamp()
        || now_secs > cert.validity().not_after.timestamp()
    {
        return Err(TlsError::InvalidCertificate(CertificateError::Expired));
    }
    if cert
        .extended_key_usage()
        .map_err(|_| TlsError::InvalidCertificate(CertificateError::BadEncoding))?
        .is_some_and(|usage| !usage.value.server_auth && !usage.value.any)
    {
        return Err(TlsError::InvalidCertificate(CertificateError::InvalidPurpose));
    }
    let leaf = webpki::EndEntityCert::try_from(end_entity)
        .map_err(|_| TlsError::InvalidCertificate(CertificateError::BadEncoding))?;
    if names
        .iter()
        .any(|name| leaf.verify_is_valid_for_subject_name(name).is_ok())
    {
        Ok(())
    } else {
        Err(TlsError::InvalidCertificate(CertificateError::NotValidForName))
    }
}

fn verify_pinned_ca_chain(
    pins: &[[u8; 32]],
    end_entity: &CertificateDer<'_>,
    intermediates: &[CertificateDer<'_>],
    names: &[ServerName<'_>],
    now: UnixTime,
    algorithms: &WebPkiSupportedAlgorithms,
) -> Result<(), TlsError> {
    let leaf = webpki::EndEntityCert::try_from(end_entity)
        .map_err(|_| TlsError::InvalidCertificate(CertificateError::BadEncoding))?;
    for (idx, der) in intermediates.iter().enumerate() {
        if !pins.contains(&sha256_arr(der.as_ref())) {
            continue;
        }
        let Ok(anchor) = webpki::anchor_from_trusted_cert(der) else {
            continue;
        };
        let chain_below = intermediates.get(..idx).unwrap_or_default();
        if leaf
            .verify_for_usage(
                algorithms.all,
                std::slice::from_ref(&anchor),
                chain_below,
                now,
                webpki::KeyUsage::server_auth(),
                None,
                None,
            )
            .is_ok()
            && names
                .iter()
                .any(|n| leaf.verify_is_valid_for_subject_name(n).is_ok())
        {
            return Ok(());
        }
    }
    Err(TlsError::InvalidCertificate(
        CertificateError::ApplicationVerificationFailure,
    ))
}

fn pin_list_matches(pins: &[[u8; 32]], actual: &[u8; 32]) -> bool {
    let mut matched = 0u8;
    for pin in pins {
        matched |= u8::from(
            aws_lc_rs::constant_time::verify_slices_are_equal(actual, pin).is_ok(),
        );
    }
    matched != 0
}

fn sha256_arr(bytes: &[u8]) -> [u8; 32] {
    let digest_val = digest(&SHA256, bytes);
    let mut out = [0u8; 32];
    for (dst, &src) in out.iter_mut().zip(digest_val.as_ref()) {
        *dst = src;
    }
    out
}

#[derive(Debug)]
struct UnifiedClientCertVerifier {
    trust: LoadedTrust,
    verify_names: Option<Box<[Box<str>]>>,
    algorithms: WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for UnifiedClientCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        let candidate_names: Vec<ServerName<'_>> = match &self.verify_names {
            Some(list) => list
                .iter()
                .filter_map(|n| ServerName::try_from(n.as_ref().to_owned()).ok())
                .collect(),
            None => vec![server_name.clone()],
        };
        if candidate_names.is_empty() {
            return Err(TlsError::InvalidCertificate(CertificateError::NotValidForName));
        }
        self.trust
            .verify(
                end_entity,
                intermediates,
                &candidate_names,
                ocsp_response,
                now,
                &self.algorithms,
            )
            .map(|()| ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls12_signature(message, cert, dss, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls13_signature(message, cert, dss, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

#[derive(Debug)]
struct InsecureVerifier {
    algorithms: WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for InsecureVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls12_signature(message, cert, dss, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls13_signature(message, cert, dss, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::sync::Arc;

    use base64ct::{Base64, Encoding};
    use rcgen::{CertificateParams, ExtendedKeyUsagePurpose, KeyPair};
    use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
    use serde_json::json;
    use weneed_config_adapter::{
        NativeRemoteTlsPlan, RawTlsClientPlan, RemoteTlsTrustExpr, StreamSecurityPlan, TlsVersions,
        parse_native_config_json,
    };

    use super::{
        build_raw_client_verifier, build_remote_client_verifier, effective_client_server_name,
        sha256_arr,
    };

    fn signed_leaf(sans: &[&str]) -> (CertificateDer<'static>, [u8; 32]) {
        let kp = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(
            sans.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>(),
        )
        .unwrap();
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let cert = params.self_signed(&kp).unwrap();
        let der = CertificateDer::from(cert.der().to_vec());
        let (_, parsed) = x509_parser::parse_x509_certificate(der.as_ref()).unwrap();
        let spki = sha256_arr(parsed.public_key().raw);
        (der, spki)
    }

    fn raw_client_from_tls_json(tls_settings: &serde_json::Value) -> RawTlsClientPlan {
        let cfg = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "s",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": 10808},
                "settings": {"versions": ["5"], "udpRelay": false}
            }],
            "outbound": [{
                "tag": "p",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": 443},
                "security": {"type": "tls", "settings": tls_settings},
                "settings": {"uuid": "11111111-2222-3333-4444-555555555555"}
            }],
            "route": {"final": "p"}
        });
        let plan = parse_native_config_json(&cfg.to_string()).unwrap();
        let StreamSecurityPlan::Tls(tls) = plan.outbounds()[0].stream().unwrap().security() else {
            panic!("expected tls");
        };
        tls.raw_client().unwrap().clone()
    }

    #[test]
    fn insecure_accepts_mismatched_self_signed_certificate() {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let raw = raw_client_from_tls_json(&json!({"insecure": true}));
        let verifier = build_raw_client_verifier(&raw, None, &provider).expect("insecure verifier");
        let (cert, _) = signed_leaf(&["unrelated.example"]);
        let name = ServerName::try_from("wrong.example".to_owned()).unwrap();
        verifier
            .verify_server_cert(&cert, &[], &name, &[], UnixTime::now())
            .expect("insecure must accept untrusted mismatched cert");
    }

    #[test]
    fn disable_sni_omits_dns_sni_while_verify_server_names_checks_san() {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let (cert_dns, spki_dns) = signed_leaf(&["alt.example", "2001:db8::1"]);
        let raw = raw_client_from_tls_json(&json!({
            "disableSni": true,
            "verifyServerNames": ["alt.example"],
            "trust": {"pinnedPublicKeySha256": [Base64::encode_string(&spki_dns)]}
        }));
        let effective = effective_client_server_name(&raw, Some(IpAddr::V4(Ipv4Addr::LOCALHOST)))
            .expect("disableSni falls back to peer IP ServerName");
        assert!(matches!(effective, ServerName::IpAddress(_)));

        let verifier = build_raw_client_verifier(&raw, None, &provider).unwrap();
        verifier
            .verify_server_cert(&cert_dns, &[], &effective, &[], UnixTime::now())
            .expect("verifyServerNames + matching SPKI pin must pass");

        let (wrong_san, wrong_spki) = signed_leaf(&["other.example"]);
        let mismatched = raw_client_from_tls_json(&json!({
            "disableSni": true,
            "verifyServerNames": ["alt.example"],
            "trust": {"pinnedPublicKeySha256": [Base64::encode_string(&wrong_spki)]}
        }));
        let mismatched_verifier = build_raw_client_verifier(&mismatched, None, &provider).unwrap();
        assert!(
            mismatched_verifier
                .verify_server_cert(&wrong_san, &[], &effective, &[], UnixTime::now())
                .is_err()
        );
    }

    #[test]
    fn verify_server_names_matches_ipv6_and_spki_pin_mismatch_fails() {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let (cert, spki) = signed_leaf(&["2001:db8::1"]);
        let mut remote = NativeRemoteTlsPlan {
            fingerprint: None,
            disable_pq_key_exchange: false,
            key_exchange_groups: None,
            tls12_cipher_suites: None,
            versions: TlsVersions::Tls12And13,
            session_tickets: true,
            alpn: None,
            server_name: None,
            verify_server_names: Some(Box::new([Box::from("2001:db8::1")])),
            trust: Some(RemoteTlsTrustExpr::PinnedPublicKey(Box::from([spki]))),
            trust_auto_reload: false,
            client_cert: None,
            insecure: false,
            ech: None,
            key_log_file: None,
            ktls: weneed_config_adapter::KtlsPlan::default(),
        };
        let verifier = build_remote_client_verifier(Some(&remote), true, &provider).unwrap();
        let peer_ip = ServerName::IpAddress(IpAddr::V6(Ipv6Addr::LOCALHOST).into());
        verifier
            .verify_server_cert(&cert, &[], &peer_ip, &[], UnixTime::now())
            .expect("IPv6 verifyServerNames + SPKI pin match");

        remote.trust = Some(RemoteTlsTrustExpr::PinnedPublicKey(Box::from([[0x42_u8; 32]])));
        let bad_pin = build_remote_client_verifier(Some(&remote), true, &provider).unwrap();
        assert!(
            bad_pin
                .verify_server_cert(&cert, &[], &peer_ip, &[], UnixTime::now())
                .is_err()
        );
    }

    fn hex_lower(bytes: &[u8]) -> String {
        let mut out = String::with_capacity(bytes.len() * 2);
        for b in bytes {
            use std::fmt::Write as _;
            write!(&mut out, "{b:02x}").expect("hex formatting");
        }
        out
    }

    fn expired_localhost_client_eku_cert() -> (CertificateDer<'static>, KeyPair, [u8; 32]) {
        let kp = KeyPair::generate().expect("generate keypair");
        let mut params =
            CertificateParams::new(vec!["localhost".to_owned()]).expect("cert params");
        params.not_before = rcgen::date_time_ymd(2020, 1, 1);
        params.not_after = rcgen::date_time_ymd(2021, 1, 1);
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        let cert = params.self_signed(&kp).expect("self-sign cert");
        let der = CertificateDer::from(cert.der().to_vec());
        let pin = sha256_arr(der.as_ref());
        (der, kp, pin)
    }

    fn tls13_server_config_with_cert_and_key(
        cert_der: CertificateDer<'static>,
        signing_kp: &KeyPair,
    ) -> Arc<rustls::ServerConfig> {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let key_der =
            rustls::pki_types::PrivateKeyDer::Pkcs8(signing_kp.serialize_der().into());
        let mut cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("TLS 1.3 server versions")
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)
            .expect("server cert/key");
        cfg.alpn_protocols = vec![b"nw3".to_vec()];
        Arc::new(cfg)
    }

    #[derive(Debug)]
    struct FixedCertifiedKeyResolver(Arc<rustls::sign::CertifiedKey>);

    impl rustls::server::ResolvesServerCert for FixedCertifiedKeyResolver {
        fn resolve(
            &self,
            _client_hello: rustls::server::ClientHello<'_>,
        ) -> Option<Arc<rustls::sign::CertifiedKey>> {
            Some(Arc::clone(&self.0))
        }
    }

    fn drive_tls13_handshake(
        client: &mut rustls::ClientConnection,
        server: &mut rustls::ServerConnection,
    ) -> Result<(), rustls::Error> {
        use std::io::{Read as _, Write as _};

        for _ in 0..32 {
            let mut progressed = false;
            if client.wants_write() {
                let mut buf = Vec::new();
                client.write_tls(&mut buf).expect("client write_tls");
                let mut slice = buf.as_slice();
                while !slice.is_empty() {
                    server.read_tls(&mut slice).expect("server read_tls");
                    server.process_new_packets()?;
                }
                progressed = true;
            }
            if server.wants_write() {
                let mut buf = Vec::new();
                server.write_tls(&mut buf).expect("server write_tls");
                let mut slice = buf.as_slice();
                while !slice.is_empty() {
                    client.read_tls(&mut slice).expect("client read_tls");
                    client.process_new_packets()?;
                }
                progressed = true;
            }
            if !client.is_handshaking() && !server.is_handshaking() {
                client
                    .writer()
                    .write_all(b"ping")
                    .expect("client payload write");
                let mut buf = Vec::new();
                client.write_tls(&mut buf).expect("flush client payload");
                let mut slice = buf.as_slice();
                server.read_tls(&mut slice).expect("server read payload");
                server.process_new_packets()?;
                let mut got = [0u8; 4];
                server
                    .reader()
                    .read_exact(&mut got)
                    .expect("server payload read");
                assert_eq!(&got, b"ping");
                return Ok(());
            }
            assert!(progressed, "TLS 1.3 handshake stalled without progress");
        }
        panic!("TLS 1.3 handshake exceeded iteration bound");
    }

    fn raw_client_for_endpoint(
        server_obj: &serde_json::Value,
        tls_settings: &serde_json::Value,
    ) -> (RawTlsClientPlan, Vec<String>) {
        let cfg = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "s",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": 10808},
                "settings": {"versions": ["5"], "udpRelay": false}
            }],
            "outbound": [{
                "tag": "p",
                "protocol": "vless",
                "server": server_obj,
                "security": {"type": "tls", "settings": tls_settings},
                "settings": {"uuid": "11111111-2222-4333-8444-555555555555"}
            }],
            "route": {"final": "p"}
        });
        let plan = weneed_config_adapter::parse_native_config_json_for_platform(
            &cfg.to_string(),
            None,
            weneed_config_adapter::TunHostPlatform::Linux,
        )
        .expect("valid test config");
        let warnings = plan
            .warnings()
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>();
        let StreamSecurityPlan::Tls(tls) = plan.outbounds()[0]
            .stream()
            .expect("vless stream")
            .security()
        else {
            panic!("expected tls");
        };
        (tls.raw_client().expect("raw client").clone(), warnings)
    }

    #[test]
    fn pinned_cert_sha256_only_tls13_handshake_accepts_wrong_san_expired_and_non_server_eku() {
        let (cert_der, kp, pin) = expired_localhost_client_eku_cert();
        let pin_hex = hex_lower(&pin);
        let server_cfg = tls13_server_config_with_cert_and_key(cert_der, &kp);

        // 1. Dial IP literal 127.0.0.1 against expired self-signed `localhost` cert lacking serverAuth EKU.
        let (raw_ip, warnings_ip) = raw_client_for_endpoint(
            &json!({"address": "127.0.0.1", "port": 2000}),
            &json!({
                "alpn": ["nw3"],
                "trust": {"pinnedCertSha256Only": [pin_hex]}
            }),
        );
        assert!(warnings_ip.is_empty(), "unexpected warnings: {warnings_ip:?}");
        let client_cfg_ip = crate::raw_tls_config::prepared_client(&raw_ip)
            .expect("prepare client for IP literal");
        let name_ip =
            effective_client_server_name(&raw_ip, Some(IpAddr::V4(Ipv4Addr::LOCALHOST)))
                .expect("effective ServerName for IP literal");
        let mut client_conn =
            rustls::ClientConnection::new(client_cfg_ip, name_ip).expect("client conn");
        let mut server_conn =
            rustls::ServerConnection::new(Arc::clone(&server_cfg)).expect("server conn");
        drive_tls13_handshake(&mut client_conn, &mut server_conn)
            .expect("TLS 1.3 handshake must pass with pinnedCertSha256Only");
        assert_eq!(
            client_conn.protocol_version(),
            Some(rustls::ProtocolVersion::TLSv1_3)
        );
        assert_eq!(client_conn.alpn_protocol(), Some(b"nw3".as_slice()));
        let template_ip = crate::raw_tls_config::prepared_client_meta(&raw_ip)
            .expect("prepare client meta for IP literal")
            .session_template();
        let guard = template_ip.capture(client_conn.peer_certificates());
        assert!(
            !guard.is_stale(),
            "centralized session_template().capture() must exempt expired pinnedCertSha256Only leaf"
        );
        assert_eq!(guard.cert_not_after_unix_secs, None);

        // 2. Dial mismatched domain `portal.invalid`.
        let (raw_domain, _) = raw_client_for_endpoint(
            &json!({"address": "127.0.0.1", "port": 2000}),
            &json!({
                "serverName": "portal.invalid",
                "alpn": ["nw3"],
                "trust": {"pinnedCertSha256Only": [Base64::encode_string(&pin)]}
            }),
        );
        let client_cfg_dom = crate::raw_tls_config::prepared_client(&raw_domain)
            .expect("prepare client for mismatched domain");
        let name_dom = effective_client_server_name(&raw_domain, None)
            .expect("effective ServerName for portal.invalid");
        let mut client_dom =
            rustls::ClientConnection::new(client_cfg_dom, name_dom).expect("client conn");
        let mut server_dom =
            rustls::ServerConnection::new(Arc::clone(&server_cfg)).expect("server conn");
        drive_tls13_handshake(&mut client_dom, &mut server_dom)
            .expect("TLS 1.3 handshake must ignore mismatched serverName SAN");

        // 3. Empty serverName (`unixPath` / `hopping.ips` omitting `server.address`) falls back to IpAddress.
        let (raw_hop, _) = raw_client_for_endpoint(
            &json!({"unixPath": "/tmp/portal.sock"}),
            &json!({
                "alpn": ["nw3"],
                "trust": {"pinnedCertSha256Only": [hex_lower(&pin)]}
            }),
        );
        assert_eq!(raw_hop.server_name(), "");
        assert!(matches!(
            effective_client_server_name(&raw_hop, None),
            Ok(ServerName::IpAddress(_))
        ));
        let hop_name =
            effective_client_server_name(&raw_hop, Some(IpAddr::V4(Ipv4Addr::LOCALHOST)))
                .expect("fallback peer_ip ServerName");
        let client_cfg_hop =
            crate::raw_tls_config::prepared_client(&raw_hop).expect("prepare hopping client");
        let mut client_hop =
            rustls::ClientConnection::new(client_cfg_hop, hop_name).expect("client conn");
        let mut server_hop =
            rustls::ServerConnection::new(Arc::clone(&server_cfg)).expect("server conn");
        drive_tls13_handshake(&mut client_hop, &mut server_hop)
            .expect("TLS 1.3 handshake must pass with empty serverName + pinnedCertSha256Only");

        // 4. Contrast: regular `pinnedCertSha256` rejects the exact same expired/wrong-SAN/EKU cert.
        let (raw_strict, _) = raw_client_for_endpoint(
            &json!({"address": "127.0.0.1", "port": 2000}),
            &json!({
                "alpn": ["nw3"],
                "trust": {"pinnedCertSha256": [hex_lower(&pin)]}
            }),
        );
        let strict_cfg =
            crate::raw_tls_config::prepared_client(&raw_strict).expect("prepare strict client");
        let strict_name =
            effective_client_server_name(&raw_strict, Some(IpAddr::V4(Ipv4Addr::LOCALHOST)))
                .expect("strict name");
        let mut strict_client =
            rustls::ClientConnection::new(strict_cfg, strict_name).expect("strict client conn");
        let mut strict_server =
            rustls::ServerConnection::new(server_cfg).expect("strict server conn");
        assert!(
            drive_tls13_handshake(&mut strict_client, &mut strict_server).is_err(),
            "regular pinnedCertSha256 must still reject expired/wrong-SAN/wrong-EKU leaf"
        );
    }

    #[test]
    fn pinned_cert_sha256_only_tls13_handshake_rejects_wrong_pin_and_tampered_signature() {
        let (cert_der, kp, pin) = expired_localhost_client_eku_cert();
        let server_cfg = tls13_server_config_with_cert_and_key(cert_der.clone(), &kp);

        // 1. Wrong pin must fail during TLS 1.3 handshake.
        let (raw_wrong_pin, _) = raw_client_for_endpoint(
            &json!({"address": "127.0.0.1", "port": 2000}),
            &json!({
                "alpn": ["nw3"],
                "trust": {"pinnedCertSha256Only": [hex_lower(&[0x99_u8; 32])]}
            }),
        );
        let wrong_cfg =
            crate::raw_tls_config::prepared_client(&raw_wrong_pin).expect("wrong pin client");
        let peer_name =
            effective_client_server_name(&raw_wrong_pin, Some(IpAddr::V4(Ipv4Addr::LOCALHOST)))
                .expect("peer name");
        let mut wrong_client =
            rustls::ClientConnection::new(wrong_cfg, peer_name.clone()).expect("client");
        let mut real_server =
            rustls::ServerConnection::new(server_cfg).expect("server");
        let wrong_err = drive_tls13_handshake(&mut wrong_client, &mut real_server)
            .expect_err("mismatched leaf pin must fail TLS 1.3 handshake");
        assert!(
            matches!(
                wrong_err,
                rustls::Error::InvalidCertificate(
                    rustls::CertificateError::ApplicationVerificationFailure
                )
            ),
            "unexpected wrong-pin error: {wrong_err:?}"
        );

        // 2. Impersonator replays the exact pinned leaf DER (matching `pinnedCertSha256Only`)
        //    but signs TLS 1.3 `CertificateVerify` with a different private key.
        let attacker_kp = KeyPair::generate().expect("attacker keypair");
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let attacker_key = provider
            .key_provider
            .load_private_key(rustls::pki_types::PrivateKeyDer::Pkcs8(
                attacker_kp.serialize_der().into(),
            ))
            .expect("load attacker signing key");
        let forged_ck = Arc::new(rustls::sign::CertifiedKey::new(
            vec![cert_der],
            attacker_key,
        ));
        let mut forged_server_cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("TLS 1.3")
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(FixedCertifiedKeyResolver(forged_ck)));
        forged_server_cfg.alpn_protocols = vec![b"nw3".to_vec()];

        let (raw_valid_pin, _) = raw_client_for_endpoint(
            &json!({"address": "127.0.0.1", "port": 2000}),
            &json!({
                "alpn": ["nw3"],
                "trust": {"pinnedCertSha256Only": [hex_lower(&pin)]}
            }),
        );
        let valid_cfg =
            crate::raw_tls_config::prepared_client(&raw_valid_pin).expect("valid pin client");
        let mut victim_client =
            rustls::ClientConnection::new(valid_cfg, peer_name).expect("victim client");
        let mut forged_server =
            rustls::ServerConnection::new(Arc::new(forged_server_cfg)).expect("forged server");
        let sig_err = drive_tls13_handshake(&mut victim_client, &mut forged_server)
            .expect_err("forged TLS 1.3 CertificateVerify signature must be rejected");
        assert!(
            matches!(
                sig_err,
                rustls::Error::InvalidCertificate(rustls::CertificateError::BadSignature)
            ),
            "expected BadSignature on forged TLS 1.3 handshake signature, got: {sig_err:?}"
        );
    }

    #[test]
    fn pinned_cert_sha256_only_warns_on_verify_server_names_and_rejects_server_mtls() {
        let (cert_der, _kp, pin) = expired_localhost_client_eku_cert();
        let other_pin = [0x11_u8; 32];

        // Explicit verifyServerNames + pure pinnedCertSha256Only emits ConfigWarning;
        // multi-pin rotation accepts second pin.
        let (raw_warn, warnings) = raw_client_for_endpoint(
            &json!({"address": "127.0.0.1", "port": 2000}),
            &json!({
                "alpn": ["nw3"],
                "verifyServerNames": ["ignored.example"],
                "trust": {"pinnedCertSha256Only": [hex_lower(&other_pin), hex_lower(&pin)]}
            }),
        );
        assert_eq!(warnings.len(), 1, "expected 1 warning, got: {warnings:?}");
        assert!(
            warnings[0].contains("pinnedCertSha256Only"),
            "warning must explain pinnedCertSha256Only hostname skip: {:?}",
            warnings[0]
        );
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let verifier =
            build_raw_client_verifier(&raw_warn, None, &provider).expect("rotation verifier");
        let name = ServerName::try_from("other.invalid".to_owned()).expect("server name");
        verifier
            .verify_server_cert(&cert_der, &[], &name, &[], UnixTime::now())
            .expect("multi-pin rotation must accept matching leaf pin");

        // Server inbound mTLS `clientAuth.trust` must reject `pinnedCertSha256Only`.
        let mtls_cfg = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "in-tls",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": 10808},
                "settings": {"versions": ["5"], "udpRelay": false},
                "security": {
                    "type": "tls",
                    "settings": {
                        "certificates": [{
                            "certPem": "-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----",
                            "keyPem": "-----BEGIN PRIVATE KEY-----\nAA==\n-----END PRIVATE KEY-----"
                        }],
                        "clientAuth": {
                            "enabled": true,
                            "required": true,
                            "trust": {"pinnedCertSha256Only": [hex_lower(&pin)]}
                        }
                    }
                }
            }],
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "route": {"final": "direct"}
        });
        let err = parse_native_config_json(&mtls_cfg.to_string())
            .expect_err("server inbound clientAuth.trust must reject pinnedCertSha256Only");
        assert!(
            err.to_string().contains("clientAuth.trust.pinnedCertSha256Only"),
            "unexpected mTLS error: {err}"
        );
    }

    #[test]
    fn session_template_capture_enforces_exact_mixed_trust_peer_expiry_matrix() {
        use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, date_time_ymd};
        use weneed_platform_net::NtpClock;

        let clock = Arc::new(NtpClock::default());
        let set_clock_secs = |target_secs: i64| {
            let target_ms = target_secs * 1000;
            let offset = target_ms - weneed_platform_net::ntp_clock::system_now_unix_ms();
            clock.apply_sample(offset, target_ms, 1);
        };

        // Build a CA (valid until 2045) + CA-issued server leaf (valid until 2035)
        // + independent already-expired self-signed leaf (expired in 2021).
        let mut ca_params = CertificateParams::new(Vec::<String>::new()).expect("ca params");
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.not_before = date_time_ymd(2020, 1, 1);
        ca_params.not_after = date_time_ymd(2045, 1, 1);
        let ca_issuer =
            CertifiedIssuer::self_signed(ca_params, KeyPair::generate().expect("ca key"))
                .expect("ca self-sign");
        let ca_pem = format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            Base64::encode_string(ca_issuer.as_ref().der())
        );

        let mut ca_leaf_params =
            CertificateParams::new(vec!["ca-server.example".to_owned()]).expect("leaf params");
        ca_leaf_params.not_before = date_time_ymd(2020, 1, 1);
        ca_leaf_params.not_after = date_time_ymd(2035, 1, 1);
        let ca_leaf_kp = KeyPair::generate().expect("ca leaf key");
        let ca_leaf = ca_leaf_params
            .signed_by(&ca_leaf_kp, &ca_issuer)
            .expect("sign ca leaf");
        let ca_leaf_der = CertificateDer::from(ca_leaf.der().to_vec());
        let ca_leaf_pin = sha256_arr(ca_leaf_der.as_ref());
        let ca_leaf_not_after =
            crate::raw_tls_config::cert_not_after_unix_secs(ca_leaf_der.as_ref())
                .expect("ca leaf notAfter");

        let (expired_self_der, _self_kp, self_pin) = expired_localhost_client_eku_cert();
        let other_pin = [0x55_u8; 32];

        let template_for = |tls_settings: serde_json::Value| {
            let (raw, _) = raw_client_for_endpoint(
                &json!({"address": "ca-server.example", "port": 443}),
                &tls_settings,
            );
            let mut tmpl = crate::raw_tls_config::prepared_client_meta(&raw)
                .expect("prepare meta")
                .session_template();
            tmpl.ntp_clock = Some(Arc::clone(&clock));
            tmpl
        };

        // 1. Omitted `trust` (default SystemRoots): enforces peer `server_not_after`.
        set_clock_secs(1_893_456_000); // 2030-01-01
        let default_tmpl = template_for(json!({}));
        let g_default = default_tmpl.capture(Some(std::slice::from_ref(&ca_leaf_der)));
        assert_eq!(g_default.cert_not_after_unix_secs, Some(ca_leaf_not_after));
        assert!(!g_default.is_stale());
        set_clock_secs(ca_leaf_not_after);
        assert!(g_default.is_stale());

        // 2. Legacy `pinnedCertSha256`: enforces peer `server_not_after`.
        let legacy_tmpl =
            template_for(json!({"trust": {"pinnedCertSha256": [hex_lower(&ca_leaf_pin)]}}));
        let g_legacy = legacy_tmpl.capture(Some(std::slice::from_ref(&ca_leaf_der)));
        assert_eq!(g_legacy.cert_not_after_unix_secs, Some(ca_leaf_not_after));
        assert!(g_legacy.is_stale());

        // 3. `insecure: true`: BypassInsecure exempts peer `server_not_after`.
        let insecure_tmpl = template_for(json!({"insecure": true}));
        assert_eq!(
            insecure_tmpl.peer_expiry_policy,
            crate::raw_tls_config::PeerCertExpiryPolicy::BypassInsecure
        );
        let g_insecure = insecure_tmpl.capture(Some(std::slice::from_ref(&expired_self_der)));
        assert_eq!(g_insecure.cert_not_after_unix_secs, None);
        assert!(!g_insecure.is_stale());

        // 4. `any` ([caCerts, pinnedCertSha256Only]): exempts when presenting pinned self-signed
        //    leaf, but STILL enforces expiry when presenting CA-authenticated leaf!
        let any_tmpl = template_for(json!({
            "trust": {
                "any": [
                    {"caCerts": [ca_pem.clone()]},
                    {"pinnedCertSha256Only": [hex_lower(&self_pin)]}
                ]
            }
        }));
        let g_any_pin = any_tmpl.capture(Some(std::slice::from_ref(&expired_self_der)));
        assert_eq!(g_any_pin.cert_not_after_unix_secs, None);
        assert!(!g_any_pin.is_stale());

        set_clock_secs(1_893_456_000);
        let g_any_ca = any_tmpl.capture(Some(std::slice::from_ref(&ca_leaf_der)));
        assert_eq!(g_any_ca.cert_not_after_unix_secs, Some(ca_leaf_not_after));
        assert!(!g_any_ca.is_stale());
        set_clock_secs(ca_leaf_not_after);
        assert!(
            g_any_ca.is_stale(),
            "CA-matched branch of `any` must expire once peer cert passes notAfter"
        );

        // 5. `all` ([caCerts, pinnedCertSha256Only]): MUST STILL EXPIRE even when leaf matches pin!
        let all_tmpl = template_for(json!({
            "trust": {
                "all": [
                    {"caCerts": [ca_pem.clone()]},
                    {"pinnedCertSha256Only": [hex_lower(&ca_leaf_pin)]}
                ]
            }
        }));
        let g_all = all_tmpl.capture(Some(std::slice::from_ref(&ca_leaf_der)));
        assert_eq!(g_all.cert_not_after_unix_secs, Some(ca_leaf_not_after));
        assert!(g_all.is_stale());

        // 6. `not`: leaf exclusion (`Not(PinnedCertificate([other]))`) preserves exemption,
        //    whereas `Not(CaCertificates)` conservatively enforces expiry.
        let not_leaf_tmpl = template_for(json!({
            "trust": {
                "all": [
                    {"pinnedCertSha256Only": [hex_lower(&self_pin)]},
                    {"not": {"pinnedCertSha256": [hex_lower(&other_pin)]}}
                ]
            }
        }));
        let g_not_leaf = not_leaf_tmpl.capture(Some(std::slice::from_ref(&expired_self_der)));
        assert_eq!(g_not_leaf.cert_not_after_unix_secs, None);
        assert!(!g_not_leaf.is_stale());

        let not_ca_tmpl = template_for(json!({
            "trust": {
                "all": [
                    {"pinnedCertSha256Only": [hex_lower(&ca_leaf_pin)]},
                    {"not": {"caCerts": [ca_pem]}}
                ]
            }
        }));
        let g_not_ca = not_ca_tmpl.capture(Some(std::slice::from_ref(&ca_leaf_der)));
        assert_eq!(g_not_ca.cert_not_after_unix_secs, Some(ca_leaf_not_after));

        // 7. `NativeRemoteTlsPlan` template builder (`for_remote_tls_plan`).
        let remote_pin = NativeRemoteTlsPlan {
            fingerprint: None,
            disable_pq_key_exchange: false,
            key_exchange_groups: None,
            tls12_cipher_suites: None,
            versions: TlsVersions::Tls13,
            session_tickets: true,
            alpn: None,
            server_name: None,
            verify_server_names: None,
            trust: Some(RemoteTlsTrustExpr::PinnedCertificateOnly(Box::new([self_pin]))),
            trust_auto_reload: false,
            client_cert: None,
            insecure: false,
            ech: None,
            ktls: weneed_config_adapter::KtlsPlan::default(),
            key_log_file: None,
        };
        let remote_tmpl =
            crate::raw_tls_config::ClientTlsSessionTemplate::for_remote_tls_plan(Some(&remote_pin), true)
                .expect("remote template");
        assert_eq!(
            remote_tmpl
                .capture(Some(std::slice::from_ref(&expired_self_der)))
                .cert_not_after_unix_secs,
            None
        );
        let remote_default =
            crate::raw_tls_config::ClientTlsSessionTemplate::for_remote_tls_plan(None, true)
                .expect("default remote template");
        assert_eq!(
            remote_default
                .capture(Some(std::slice::from_ref(&ca_leaf_der)))
                .cert_not_after_unix_secs,
            Some(ca_leaf_not_after)
        );
    }

    #[test]
    fn session_template_capture_always_enforces_mtls_client_not_after_even_when_peer_exempted() {
        use rcgen::{CertificateParams, date_time_ymd};
        use weneed_platform_net::NtpClock;

        let (expired_server_der, _srv_kp, server_pin) = expired_localhost_client_eku_cert();

        let mut cli_params =
            CertificateParams::new(vec!["mtls-client.example".to_owned()]).expect("cli params");
        cli_params.not_before = date_time_ymd(2025, 1, 1);
        cli_params.not_after = date_time_ymd(2036, 1, 1);
        let cli_kp = KeyPair::generate().expect("client key");
        let cli_cert = cli_params.self_signed(&cli_kp).expect("self-sign client cert");
        let cli_cert_pem = format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            Base64::encode_string(cli_cert.der().as_ref())
        );
        let cli_key_pem = format!(
            "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
            Base64::encode_string(&cli_kp.serialize_der())
        );
        let cli_not_after =
            crate::raw_tls_config::cert_not_after_unix_secs(cli_cert.der().as_ref())
                .expect("client cert notAfter");

        let clock = Arc::new(NtpClock::default());
        let set_clock_secs = |target_secs: i64| {
            let target_ms = target_secs * 1000;
            let offset = target_ms - weneed_platform_net::ntp_clock::system_now_unix_ms();
            clock.apply_sample(offset, target_ms, 1);
        };

        for tls_settings in [
            json!({
                "alpn": ["nw3"],
                "trust": {"pinnedCertSha256Only": [hex_lower(&server_pin)]},
                "clientCert": {
                    "cert": cli_cert_pem.clone(),
                    "key": cli_key_pem.clone()
                }
            }),
            json!({
                "insecure": true,
                "clientCert": {
                    "cert": cli_cert_pem,
                    "key": cli_key_pem
                }
            }),
        ] {
            let (raw, _) = raw_client_for_endpoint(
                &json!({"address": "127.0.0.1", "port": 2000}),
                &tls_settings,
            );
            let mut tmpl = crate::raw_tls_config::prepared_client_meta(&raw)
                .expect("prepare mTLS client meta")
                .session_template();
            tmpl.ntp_clock = Some(Arc::clone(&clock));

            let guard = tmpl.capture(Some(std::slice::from_ref(&expired_server_der)));
            assert_eq!(
                guard.cert_not_after_unix_secs,
                Some(cli_not_after),
                "client mTLS notAfter must always be tracked even when peer expiry is exempted"
            );

            // Server cert expired in 2021, but at 2030 client mTLS cert is still valid.
            set_clock_secs(1_893_456_000); // 2030-01-01
            assert!(!guard.is_stale());

            // Once clock reaches client mTLS `notAfter`, session guard MUST become stale!
            set_clock_secs(cli_not_after);
            assert!(
                guard.is_stale(),
                "expired client mTLS certificate must invalidate session even under pinnedCertSha256Only / insecure"
            );
        }
    }
}
