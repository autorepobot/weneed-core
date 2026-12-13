// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! One mapping for all configured TCP TLS `ClientHello` factories.

use std::sync::Arc;

use rustls::client::{danger::ServerCertVerifier, ClientHelloProfile, Resumption};
use rustls::crypto::CryptoProvider;
use rustls::ClientConfig;
use weneed_config_adapter::{
    BrowserFingerprint, Tls12CipherSuite, TlsKeyExchangeGroup, TlsPlan, TlsVersions,
};

#[must_use]
pub const fn profile(value: BrowserFingerprint) -> ClientHelloProfile {
    match value {
        BrowserFingerprint::Chrome133 => ClientHelloProfile::Chrome133,
        BrowserFingerprint::Firefox148 => ClientHelloProfile::Firefox148,
        BrowserFingerprint::Safari26_3 => ClientHelloProfile::Safari26_3,
        BrowserFingerprint::Golang1_26_8 => ClientHelloProfile::Golang1_26_8,
        BrowserFingerprint::Randomized => ClientHelloProfile::Randomized,
        BrowserFingerprint::RandomizedStrongShare => ClientHelloProfile::RandomizedStrongShare,
    }
}

const fn is_pq_group(name: rustls::NamedGroup) -> bool {
    matches!(
        name,
        rustls::NamedGroup::X25519MLKEM768
            | rustls::NamedGroup::secp256r1MLKEM768
            | rustls::NamedGroup::secp384r1MLKEM1024
            | rustls::NamedGroup::MLKEM512
            | rustls::NamedGroup::MLKEM768
            | rustls::NamedGroup::MLKEM1024
    )
}

pub fn aws_kx_group_for_name(
    name: rustls::NamedGroup,
) -> Option<&'static dyn rustls::crypto::SupportedKxGroup> {
    use rustls::crypto::aws_lc_rs::kx_group;
    match name {
        rustls::NamedGroup::secp384r1MLKEM1024 => Some(kx_group::SECP384R1MLKEM1024),
        rustls::NamedGroup::X25519MLKEM768 => Some(kx_group::X25519MLKEM768),
        rustls::NamedGroup::secp256r1MLKEM768 => Some(kx_group::SECP256R1MLKEM768),
        rustls::NamedGroup::MLKEM1024 => Some(kx_group::MLKEM1024),
        rustls::NamedGroup::MLKEM768 => Some(kx_group::MLKEM768),
        rustls::NamedGroup::secp521r1 => Some(kx_group::SECP521R1),
        rustls::NamedGroup::secp384r1 => Some(kx_group::SECP384R1),
        rustls::NamedGroup::X25519 => Some(kx_group::X25519),
        rustls::NamedGroup::secp256r1 => Some(kx_group::SECP256R1),
        _ => None,
    }
}

/// Add the explicitly advertised legacy compatibility capabilities for frozen
/// browser profiles, retain Go's original four CBC suites, add Firefox/Safari's
/// advertised P521 backend, and select the complete Go or Randomized group set
/// when requested. Cipher implementations/order, RNG, signatures and key
/// provider are retained from the caller's provider.
///
/// # Errors
///
/// Returns an error if legacy TLS 1.2 cipher upgrade fails or if the frozen Go
/// profile is requested with a FIPS-only crypto provider.
pub fn provider(
    provider: Arc<CryptoProvider>,
    fingerprint: Option<BrowserFingerprint>,
) -> Result<Arc<CryptoProvider>, rustls::Error> {
    if fingerprint.is_none() {
        return Ok(provider);
    }
    if fingerprint.is_some_and(BrowserFingerprint::is_randomized) {
        let mut selected = provider.as_ref().clone();
        let randomized = rustls::crypto::aws_lc_rs::randomized_provider();
        selected.kx_groups = randomized
            .kx_groups
            .into_iter()
            .filter(|group| !selected.fips() || group.fips())
            .map(|group| {
                provider
                    .kx_groups
                    .iter()
                    .find(|existing| existing.name() == group.name())
                    .copied()
                    .unwrap_or(group)
            })
            .collect();
        return Ok(Arc::new(selected));
    }
    let mut selected = if fingerprint == Some(BrowserFingerprint::Golang1_26_8) {
        rustls::crypto::aws_lc_rs::with_tls12_cbc(provider.as_ref().clone())?
    } else {
        rustls::crypto::aws_lc_rs::with_tls12_legacy(provider.as_ref().clone())?
    };
    if matches!(
        fingerprint,
        Some(BrowserFingerprint::Firefox148 | BrowserFingerprint::Safari26_3)
    ) && selected
        .kx_groups
        .iter()
        .all(|group| group.name() != rustls::NamedGroup::secp521r1)
    {
        selected
            .kx_groups
            .push(rustls::crypto::aws_lc_rs::kx_group::SECP521R1);
    }
    if fingerprint != Some(BrowserFingerprint::Golang1_26_8) {
        return Ok(Arc::new(selected));
    }
    if provider.fips() {
        return Err(rustls::Error::General(
            "the frozen Go 1.26.8 ClientHello requires the non-FIPS reference policy".into(),
        ));
    }
    selected.kx_groups = rustls::crypto::aws_lc_rs::golang_1_26_8_provider()?.kx_groups;
    Ok(Arc::new(selected))
}

/// Builds a [`CryptoProvider`] applying browser fingerprint capabilities and
/// explicit key-exchange / TLS 1.2 cipher-suite overrides.
///
/// # Errors
///
/// Returns an error if the requested overrides conflict with the fingerprint
/// policy, FIPS mode, or supported cipher/group implementations.
pub fn provider_with_overrides(
    provider: &Arc<CryptoProvider>,
    fingerprint: Option<BrowserFingerprint>,
    disable_pq_key_exchange: bool,
    key_exchange_groups: Option<&[TlsKeyExchangeGroup]>,
    tls12_cipher_suites: Option<&[Tls12CipherSuite]>,
) -> Result<Arc<CryptoProvider>, rustls::Error> {
    let base = self::provider(Arc::clone(provider), fingerprint)?;
    if !disable_pq_key_exchange
        && key_exchange_groups.is_none()
        && tls12_cipher_suites.is_none()
    {
        return Ok(base);
    }
    let is_randomized = fingerprint.is_some_and(BrowserFingerprint::is_randomized);
    if is_randomized {
        validate_randomized_overrides(&base, key_exchange_groups, tls12_cipher_suites)?;
    }
    let mut selected = base.as_ref().clone();
    if !is_randomized
        && let Some(suites) = tls12_cipher_suites
    {
        let needs_upgrade = suites.iter().any(|requested| {
            let code = requested.wire_code();
            !selected
                .cipher_suites
                .iter()
                .any(|cs| u16::from(cs.suite()) == code)
        });
        if needs_upgrade {
            selected = rustls::crypto::aws_lc_rs::with_tls12_legacy(selected)?;
        }
    }
    if let Some(groups) = key_exchange_groups {
        ensure_requested_kx_groups(&mut selected, provider, groups)?;
    }
    if fingerprint.is_none() {
        apply_unfingerprinted_overrides(
            &mut selected,
            disable_pq_key_exchange,
            key_exchange_groups,
            tls12_cipher_suites,
        )?;
    }
    Ok(Arc::new(selected))
}

fn validate_randomized_overrides(
    base: &CryptoProvider,
    key_exchange_groups: Option<&[TlsKeyExchangeGroup]>,
    tls12_cipher_suites: Option<&[Tls12CipherSuite]>,
) -> Result<(), rustls::Error> {
    if let Some(groups) = key_exchange_groups
        && groups.iter().any(|g| !g.is_randomized_modern_pool())
    {
        return Err(rustls::Error::General(
            "randomized fingerprint only permits the nine modern negotiable key-exchange groups"
                .into(),
        ));
    }
    if let Some(suites) = tls12_cipher_suites
        && suites.iter().any(|requested| {
            !requested.is_modern_ecdhe_aead()
                || !base
                    .cipher_suites
                    .iter()
                    .any(|cs| u16::from(cs.suite()) == requested.wire_code())
        })
    {
        return Err(rustls::Error::General(
            "randomized fingerprint forbids legacy static-RSA, 3DES, or CBC cipher suites".into(),
        ));
    }
    Ok(())
}

fn ensure_requested_kx_groups(
    selected: &mut CryptoProvider,
    provider: &CryptoProvider,
    groups: &[TlsKeyExchangeGroup],
) -> Result<(), rustls::Error> {
    for group in groups {
        let named = rustls::NamedGroup::from(group.wire_code());
        if !selected.kx_groups.iter().any(|g| g.name() == named) {
            let Some(impl_group) = provider
                .kx_groups
                .iter()
                .find(|g| g.name() == named)
                .copied()
                .or_else(|| aws_kx_group_for_name(named))
            else {
                return Err(rustls::Error::General(format!(
                    "unsupported keyExchangeGroups entry: {group:?}"
                )));
            };
            if selected.fips() && !impl_group.fips() {
                return Err(rustls::Error::General(format!(
                    "keyExchangeGroups entry {group:?} is not FIPS-qualified"
                )));
            }
            selected.kx_groups.push(impl_group);
        }
    }
    Ok(())
}

fn apply_unfingerprinted_overrides(
    selected: &mut CryptoProvider,
    disable_pq_key_exchange: bool,
    key_exchange_groups: Option<&[TlsKeyExchangeGroup]>,
    tls12_cipher_suites: Option<&[Tls12CipherSuite]>,
) -> Result<(), rustls::Error> {
    if let Some(groups) = key_exchange_groups {
        let mut ordered = Vec::with_capacity(groups.len());
        for group in groups {
            let named = rustls::NamedGroup::from(group.wire_code());
            if let Some(found) = selected.kx_groups.iter().find(|g| g.name() == named)
                && !ordered
                    .iter()
                    .any(|existing: &&dyn rustls::crypto::SupportedKxGroup| {
                        existing.name() == found.name()
                    })
            {
                ordered.push(*found);
            }
        }
        selected.kx_groups = ordered;
    }
    if disable_pq_key_exchange {
        selected.kx_groups.retain(|group| !is_pq_group(group.name()));
    }
    if selected.kx_groups.is_empty() {
        return Err(rustls::Error::General(
            "key-exchange overrides left no usable groups".into(),
        ));
    }
    if let Some(suites) = tls12_cipher_suites {
        let mut updated: Vec<_> = selected
            .cipher_suites
            .iter()
            .filter(|cs| matches!(cs, rustls::SupportedCipherSuite::Tls13(_)))
            .copied()
            .collect();
        for requested in suites {
            let code = requested.wire_code();
            let Some(found) = selected
                .cipher_suites
                .iter()
                .find(|cs| u16::from(cs.suite()) == code)
                .copied()
            else {
                return Err(rustls::Error::General(format!(
                    "unsupported TLS 1.2 cipher suite override: {requested:?}"
                )));
            };
            if !updated.iter().any(|cs| cs.suite() == found.suite()) {
                updated.push(found);
            }
        }
        if !updated
            .iter()
            .any(|cs| matches!(cs, rustls::SupportedCipherSuite::Tls12(_)))
        {
            return Err(rustls::Error::General(
                "TLS 1.2 cipherSuites override cannot be empty".into(),
            ));
        }
        selected.cipher_suites = updated;
    }
    Ok(())
}

fn is_dual_browser_alpn(alpn: &[Vec<u8>]) -> bool {
    matches!(alpn, [first, second] if first.as_slice() == b"h2" && second.as_slice() == b"http/1.1")
}

/// Go and Randomized keep the caller's actual ALPN, including raw TLS's empty
/// default. Frozen browser profiles keep a caller-provided ALPN (for
/// example `["h2"]`, with ALPS gated by the final ALPN inside rustls) and fall
/// back to their frozen `["h2","http/1.1"]` template only when no ALPN was
/// configured. The raw/WS HTTP/1.1 adapter narrows the browser dual offer to
/// `["http/1.1"]`.
#[must_use]
pub fn apply(
    mut config: ClientConfig,
    fingerprint: Option<BrowserFingerprint>,
    http1_only: bool,
) -> ClientConfig {
    if let Some(fingerprint) = fingerprint {
        let keeps_empty_alpn = matches!(
            fingerprint,
            BrowserFingerprint::Golang1_26_8
                | BrowserFingerprint::Randomized
                | BrowserFingerprint::RandomizedStrongShare
        );
        let configured_alpn = std::mem::take(&mut config.alpn_protocols);
        config = config.with_client_hello_profile(profile(fingerprint));
        if keeps_empty_alpn || !configured_alpn.is_empty() {
            config.alpn_protocols = configured_alpn;
        }
        if !keeps_empty_alpn && http1_only && is_dual_browser_alpn(&config.alpn_protocols) {
            config.alpn_protocols = vec![b"http/1.1".to_vec()];
        }
    }
    config.resumption = Resumption::disabled();
    config.enable_early_data = false;
    config
}

/// Applies `ClientHelloProfile` when the configured TLS version range satisfies
/// the profile's `vendor/rustls` invariants, always with the exact final ALPN
/// (including an explicit `["h2"]` or `[]` on a browser template,
/// whose deviation warning is emitted by the config layer).
///
/// Fails closed (returns `Err`) instead of silently falling back to native
/// rustls when a frozen browser/Go fingerprint is combined with TLS 1.2-only
/// (`!supports_tls12_and_13`). `BrowserFingerprint::Randomized`
/// supports TLS 1.2-only and preserves its randomized `ClientHello` profile.
///
/// # Errors
///
/// Returns an error when a frozen browser/Go fingerprint is combined with a
/// TLS 1.2-only configuration (`!supports_tls12_and_13`).
pub fn apply_native(
    mut config: ClientConfig,
    fingerprint: Option<BrowserFingerprint>,
    http1_only: bool,
    supports_tls12_and_13: bool,
) -> Result<ClientConfig, rustls::Error> {
    let desired_alpn = if http1_only && is_dual_browser_alpn(&config.alpn_protocols) {
        vec![b"http/1.1".to_vec()]
    } else {
        config.alpn_protocols.clone()
    };
    if let Some(fingerprint) = fingerprint {
        let profile_compatible = match fingerprint {
            BrowserFingerprint::Randomized | BrowserFingerprint::RandomizedStrongShare => true,
            BrowserFingerprint::Golang1_26_8
            | BrowserFingerprint::Chrome133
            | BrowserFingerprint::Firefox148
            | BrowserFingerprint::Safari26_3 => supports_tls12_and_13,
        };
        if !profile_compatible {
            return Err(rustls::Error::General(format!(
                "TLS fingerprint {fingerprint:?} requires TLS 1.3 support and cannot be applied to a TLS 1.2-only client config"
            )));
        }
        config = config.with_client_hello_profile(profile(fingerprint));
    }
    config.alpn_protocols = desired_alpn;
    config.resumption = Resumption::disabled();
    config.enable_early_data = false;
    Ok(config)
}

#[must_use]
pub fn apply_client_overrides(
    mut config: ClientConfig,
    disable_pq_key_exchange: bool,
    key_exchange_groups: Option<&[TlsKeyExchangeGroup]>,
    tls12_cipher_suites: Option<&[Tls12CipherSuite]>,
) -> ClientConfig {
    config.disable_pq_key_exchange = disable_pq_key_exchange;
    config.explicit_key_exchange_groups = key_exchange_groups.map(|groups| {
        groups
            .iter()
            .map(|group| rustls::NamedGroup::from(group.wire_code()))
            .collect()
    });
    config.explicit_tls12_cipher_suites = tls12_cipher_suites.map(|suites| {
        suites
            .iter()
            .map(|suite| rustls::CipherSuite::from(suite.wire_code()))
            .collect()
    });
    config
}

/// Builds a client TLS configuration for XHTTP outbounds.
///
/// # Errors
///
/// Returns an error if crypto provider overrides, protocol versions, or browser
/// fingerprint constraints are invalid.
pub fn xhttp_client(
    plan: &TlsPlan,
    provider: &Arc<CryptoProvider>,
    verifier: Arc<dyn ServerCertVerifier>,
) -> Result<Arc<ClientConfig>, rustls::Error> {
    let raw = plan.raw_client();
    let disable_pq = raw.is_some_and(weneed_config_adapter::RawTlsClientPlan::disable_pq_key_exchange);
    let key_exchange_groups = raw.and_then(|r| r.key_exchange_groups());
    let tls12_cipher_suites = raw.and_then(|r| r.tls12_cipher_suites());
    let provider = self::provider_with_overrides(
        provider,
        plan.fingerprint(),
        disable_pq,
        key_exchange_groups,
        tls12_cipher_suites,
    )?;
    let offered: &[&rustls::SupportedProtocolVersion] = if let Some(raw) = raw {
        match raw.options().versions {
            TlsVersions::Tls12 => &[&rustls::version::TLS12],
            TlsVersions::Tls13 => {
                if plan
                    .fingerprint()
                    .is_some_and(BrowserFingerprint::is_frozen_template)
                {
                    &[&rustls::version::TLS13, &rustls::version::TLS12]
                } else {
                    &[&rustls::version::TLS13]
                }
            }
            TlsVersions::Tls12And13 => &[&rustls::version::TLS13, &rustls::version::TLS12],
        }
    } else {
        &[&rustls::version::TLS13, &rustls::version::TLS12]
    };
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(offered)?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    config.alpn_protocols = plan
        .alpn()
        .iter()
        .map(|protocol| protocol.as_bytes().to_vec())
        .collect();
    let config = if let Some(raw) = raw {
        let supports_tls12_and_13 = match raw.options().versions {
            TlsVersions::Tls12 => false,
            TlsVersions::Tls13 => plan
                .fingerprint()
                .is_some_and(BrowserFingerprint::is_frozen_template),
            TlsVersions::Tls12And13 => true,
        };
        apply_native(config, plan.fingerprint(), false, supports_tls12_and_13)?
    } else {
        apply(config, plan.fingerprint(), false)
    };
    let mut config = apply_client_overrides(
        config,
        disable_pq,
        key_exchange_groups,
        tls12_cipher_suites,
    );
    config.enable_sni = raw.is_none_or(|r| !r.disable_sni() && !r.server_name().is_empty());
    if raw.is_none_or(|r| r.options().session_tickets) {
        config.resumption = Resumption::default();
    } else {
        config.resumption = Resumption::disabled();
    }
    Ok(Arc::new(config))
}

#[cfg(test)]
#[path = "unit_tests/inline/browser_tls_tests.rs"]
mod tests;
