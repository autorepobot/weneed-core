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
    if plan.disable_sni() || plan.insecure() || plan.verify_server_names().is_some() {
        let ip = peer_ip.unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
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
                if !pins.contains(&hash) {
                    return Err(TlsError::InvalidCertificate(
                        CertificateError::ApplicationVerificationFailure,
                    ));
                }
                verify_leaf_usage_and_name(end_entity, names, now)
            }
            Self::PublicKey(pins) => {
                let (_, cert) = parse_x509_certificate(end_entity.as_ref())
                    .map_err(|_| TlsError::InvalidCertificate(CertificateError::BadEncoding))?;
                let hash = sha256_arr(cert.public_key().raw);
                if !pins.contains(&hash) {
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
}
