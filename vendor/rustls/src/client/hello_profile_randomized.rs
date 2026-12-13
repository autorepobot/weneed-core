//! Randomized ClientHello profile state construction, 9-group key-exchange
//! sampling, hardened/strong-share derivation, and validation.

use alloc::vec;
use alloc::vec::Vec;

use super::{
    CHROME_ECH_PAYLOAD_LENGTHS, ClientHelloProfileState, DerivedKeyShares,
    derive_single_source_key_shares, hybrid_classical_component, is_pq_group, is_tls13_suite,
    profile_error, resolve_overridden_groups, supported_backend_groups,
};
use crate::client::client_conn::{ClientConfig, ClientHelloProfile};
use crate::common_state::Protocol;
use crate::crypto::SecureRandom;
use crate::enums::{CipherSuite, ProtocolVersion, SignatureScheme};
use crate::error::Error;
use crate::msgs::base::PayloadU16;
use crate::msgs::enums::{ExtensionType, HpkeAead, HpkeKdf, NamedGroup};
use crate::msgs::handshake::{
    ClientExtensionsInput, EncryptedClientHello, EncryptedClientHelloOuter,
    HpkeSymmetricCipherSuite,
};

const RANDOMIZED_TLS13_SUITES: [CipherSuite; 3] = [
    CipherSuite::TLS13_AES_128_GCM_SHA256,
    CipherSuite::TLS13_AES_256_GCM_SHA384,
    CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
];

const RANDOMIZED_TLS12_ECDSA_AEAD: [u16; 3] = [0xc02b, 0xc02c, 0xcca9];
const RANDOMIZED_TLS12_RSA_AEAD: [u16; 3] = [0xc02f, 0xc030, 0xcca8];

const RANDOMIZED_HYBRID_PQ_GROUPS: [NamedGroup; 3] = [
    NamedGroup::secp384r1MLKEM1024,
    NamedGroup::X25519MLKEM768,
    NamedGroup::secp256r1MLKEM768,
];

const RANDOMIZED_PURE_PQ_GROUPS: [NamedGroup; 2] = [NamedGroup::MLKEM1024, NamedGroup::MLKEM768];

const RANDOMIZED_MODERN_ECDHE_GROUPS: [NamedGroup; 4] = [
    NamedGroup::secp521r1,
    NamedGroup::secp384r1,
    NamedGroup::X25519,
    NamedGroup::secp256r1,
];

const RANDOMIZED_CORE_SIG_SCHEMES: [SignatureScheme; 7] = [
    SignatureScheme::ECDSA_NISTP256_SHA256,
    SignatureScheme::ECDSA_NISTP384_SHA384,
    SignatureScheme::RSA_PSS_SHA256,
    SignatureScheme::RSA_PSS_SHA384,
    SignatureScheme::RSA_PSS_SHA512,
    SignatureScheme::ED25519,
    SignatureScheme::RSA_PKCS1_SHA256,
];

const RANDOMIZED_MODERN_SIG_SCHEMES: [SignatureScheme; 10] = [
    SignatureScheme::ECDSA_NISTP256_SHA256,
    SignatureScheme::ECDSA_NISTP384_SHA384,
    SignatureScheme::ECDSA_NISTP521_SHA512,
    SignatureScheme::RSA_PSS_SHA256,
    SignatureScheme::RSA_PSS_SHA384,
    SignatureScheme::RSA_PSS_SHA512,
    SignatureScheme::ED25519,
    SignatureScheme::RSA_PKCS1_SHA256,
    SignatureScheme::RSA_PKCS1_SHA384,
    SignatureScheme::RSA_PKCS1_SHA512,
];

struct CsprngStream<'a> {
    random: &'a dyn SecureRandom,
    buf: [u8; 64],
    pos: usize,
}

impl<'a> CsprngStream<'a> {
    fn new(random: &'a dyn SecureRandom) -> Result<Self, Error> {
        let mut buf = [0u8; 64];
        random.fill(&mut buf)?;
        Ok(Self {
            random,
            buf,
            pos: 0,
        })
    }

    fn next_byte(&mut self) -> Result<u8, Error> {
        if self.pos >= self.buf.len() {
            self.random.fill(&mut self.buf)?;
            self.pos = 0;
        }
        let b = self.buf[self.pos];
        self.pos += 1;
        Ok(b)
    }

    fn next_u16(&mut self) -> Result<u16, Error> {
        let lo = self.next_byte()?;
        let hi = self.next_byte()?;
        Ok(u16::from_le_bytes([lo, hi]))
    }

    fn uniform_usize(&mut self, upper: usize) -> Result<usize, Error> {
        if upper <= 1 {
            return Ok(0);
        }
        if upper <= 256 {
            let limit = 256 - (256 % upper);
            loop {
                let b = usize::from(self.next_byte()?);
                if b < limit {
                    return Ok(b % upper);
                }
            }
        }
        let limit = 65536 - (65536 % upper);
        loop {
            let v = usize::from(self.next_u16()?);
            if v < limit {
                return Ok(v % upper);
            }
        }
    }

    fn bool_pct(&mut self, percent: u8) -> Result<bool, Error> {
        Ok(self.uniform_usize(100)? < usize::from(percent))
    }

    fn shuffle<T>(&mut self, values: &mut [T]) -> Result<(), Error> {
        for index in (1..values.len()).rev() {
            let swap_with = self.uniform_usize(index + 1)?;
            values.swap(index, swap_with);
        }
        Ok(())
    }
}

pub(super) fn is_randomized_modern_group(group: NamedGroup) -> bool {
    RANDOMIZED_HYBRID_PQ_GROUPS.contains(&group)
        || RANDOMIZED_PURE_PQ_GROUPS.contains(&group)
        || RANDOMIZED_MODERN_ECDHE_GROUPS.contains(&group)
}

fn is_pure_pq_group(group: NamedGroup) -> bool {
    RANDOMIZED_PURE_PQ_GROUPS.contains(&group)
}

/// Auto-sampled initial `key_share[0]` candidates strictly stronger than P-256
/// (excluding pure ML-KEM, which is never emitted as an auto-sampled initial share).
fn is_strong_auto_initial_group(group: NamedGroup) -> bool {
    matches!(
        group,
        NamedGroup::secp384r1MLKEM1024
            | NamedGroup::X25519MLKEM768
            | NamedGroup::secp256r1MLKEM768
            | NamedGroup::secp521r1
            | NamedGroup::secp384r1
    )
}

/// Groups meeting the `>= P-384` strength bar for explicit `randomizedStrongShare`
/// configurations (all 5 PQ groups plus P-521 and P-384).
fn is_strong_explicit_group(group: NamedGroup) -> bool {
    is_strong_auto_initial_group(group) || is_pure_pq_group(group)
}

fn is_universal_classical_fallback(group: NamedGroup) -> bool {
    matches!(
        group,
        NamedGroup::X25519 | NamedGroup::secp256r1 | NamedGroup::secp384r1
    )
}

fn is_modern_tls12_ecdhe_aead(suite: CipherSuite) -> bool {
    let raw = u16::from(suite);
    RANDOMIZED_TLS12_ECDSA_AEAD.contains(&raw) || RANDOMIZED_TLS12_RSA_AEAD.contains(&raw)
}

fn insert_pure_pq_middle_or_tail(
    rng: &mut CsprngStream<'_>,
    real_groups: &mut Vec<NamedGroup>,
    pure_pq: &[NamedGroup],
) -> Result<(), Error> {
    if pure_pq.is_empty() || real_groups.len() < 2 || !rng.bool_pct(20)? {
        return Ok(());
    }
    let mut pool = pure_pq.to_vec();
    rng.shuffle(&mut pool)?;
    let count = 1 + rng.uniform_usize(pool.len())?;
    for group in pool.into_iter().take(count) {
        if real_groups.contains(&group) {
            continue;
        }
        // Always place pure ML-KEM strictly in the middle/tail (index >= 1, never first/alone).
        let split = (real_groups.len() / 2).max(1);
        let insert_at = split + rng.uniform_usize(real_groups.len() - split + 1)?;
        real_groups.insert(insert_at, group);
    }
    Ok(())
}

fn build_derived_key_shares(
    config: &ClientConfig,
    preferred_initial: NamedGroup,
    fallback: Option<(NamedGroup, bool)>,
) -> Result<DerivedKeyShares, Error> {
    let mut reuses_hybrid_component_group = None;
    let mut additional_key_shares = Vec::new();
    if let Some((fb_group, reuse_hybrid)) = fallback {
        if reuse_hybrid {
            reuses_hybrid_component_group = Some(fb_group);
        } else {
            let kx = config
                .find_kx_group(fb_group, ProtocolVersion::TLSv1_3)
                .ok_or_else(|| profile_error("missing fallback KeyShare group in provider"))?
                .start()?;
            additional_key_shares.push(kx);
        }
    }
    Ok(DerivedKeyShares {
        preferred_initial,
        reuses_hybrid_component_group,
        additional_key_shares,
    })
}

fn select_explicit_randomized_groups_and_shares(
    profile: ClientHelloProfile,
    rng: &mut CsprngStream<'_>,
    config: &ClientConfig,
    is_reality: bool,
    supports_tls13: bool,
) -> Result<(Vec<NamedGroup>, DerivedKeyShares), Error> {
    let real_groups = resolve_overridden_groups(config, &[], is_reality, Protocol::Tcp)?;
    if real_groups.iter().any(|g| !is_randomized_modern_group(*g)) {
        return Err(profile_error(
            "randomized explicit keyExchangeGroups only permits the nine modern negotiable groups",
        ));
    }
    if !supports_tls13 {
        return Ok((
            real_groups.clone(),
            DerivedKeyShares {
                preferred_initial: real_groups[0],
                reuses_hybrid_component_group: None,
                additional_key_shares: Vec::new(),
            },
        ));
    }
    if profile == ClientHelloProfile::RandomizedStrongShare {
        if is_reality {
            if config.disable_pq_key_exchange {
                return Err(profile_error(
                    "randomizedStrongShare with REALITY cannot disable PQ key exchange",
                ));
            }
            if !real_groups.contains(&NamedGroup::X25519MLKEM768) {
                return Err(profile_error(
                    "REALITY randomizedStrongShare explicit keyExchangeGroups requires X25519MLKEM768",
                ));
            }
            return Ok((
                real_groups,
                DerivedKeyShares {
                    preferred_initial: NamedGroup::X25519MLKEM768,
                    reuses_hybrid_component_group: None,
                    additional_key_shares: Vec::new(),
                },
            ));
        }

        let Some(primary_idx) = real_groups
            .iter()
            .position(|g| is_strong_explicit_group(*g))
        else {
            return Err(profile_error(
                "randomizedStrongShare explicit keyExchangeGroups requires at least one >= P-384 or PQ group",
            ));
        };
        let primary = real_groups[primary_idx];
        let fallback = if primary != NamedGroup::secp384r1
            && real_groups[primary_idx + 1..].contains(&NamedGroup::secp384r1)
            && config
                .find_kx_group(NamedGroup::secp384r1, ProtocolVersion::TLSv1_3)
                .is_some()
        {
            Some((
                NamedGroup::secp384r1,
                primary == NamedGroup::secp384r1MLKEM1024,
            ))
        } else {
            None
        };
        let derived = build_derived_key_shares(config, primary, fallback)?;
        return Ok((real_groups, derived));
    }

    let prefer_hybrid_reuse = rng.bool_pct(65)?;
    let prefer_second_share = rng.bool_pct(35)?;
    let derived = derive_single_source_key_shares(
        config,
        &real_groups,
        is_reality,
        prefer_hybrid_reuse,
        prefer_second_share,
        Protocol::Tcp,
    )?;
    Ok((real_groups, derived))
}

fn select_randomized_groups_and_key_shares(
    profile: ClientHelloProfile,
    rng: &mut CsprngStream<'_>,
    config: &ClientConfig,
    is_reality: bool,
    supports_tls12: bool,
    supports_tls13: bool,
) -> Result<(Vec<NamedGroup>, DerivedKeyShares), Error> {
    if config.explicit_key_exchange_groups.is_some() {
        return select_explicit_randomized_groups_and_shares(
            profile,
            rng,
            config,
            is_reality,
            supports_tls13,
        );
    }

    let mut available = supported_backend_groups(config, supports_tls12, supports_tls13);
    available.retain(|g| is_randomized_modern_group(*g));
    if available.is_empty() {
        return Err(profile_error(
            "randomized profile provider has no supported modern key-exchange groups",
        ));
    }

    let hybrid_pq: Vec<NamedGroup> = available
        .iter()
        .copied()
        .filter(|g| RANDOMIZED_HYBRID_PQ_GROUPS.contains(g))
        .collect();
    let pure_pq: Vec<NamedGroup> = available
        .iter()
        .copied()
        .filter(|g| is_pure_pq_group(*g))
        .collect();
    let classical: Vec<NamedGroup> = available
        .iter()
        .copied()
        .filter(|g| RANDOMIZED_MODERN_ECDHE_GROUPS.contains(g))
        .collect();

    if is_reality {
        return select_reality_randomized_groups(
            profile,
            rng,
            config,
            &hybrid_pq,
            &pure_pq,
            &classical,
        );
    }

    if !supports_tls13 {
        let mut classical_pool = classical;
        if classical_pool.is_empty() {
            return Err(profile_error(
                "randomized group selection left no classical key-exchange groups",
            ));
        }
        rng.shuffle(&mut classical_pool)?;
        let classical_len = if classical_pool.len() >= 2 {
            2 + rng.uniform_usize(classical_pool.len() - 1)?
        } else {
            classical_pool.len()
        };
        let mut selected: Vec<NamedGroup> = classical_pool.into_iter().take(classical_len).collect();
        for universal in [NamedGroup::X25519, NamedGroup::secp256r1] {
            if available.contains(&universal) && !selected.contains(&universal) {
                selected.push(universal);
            }
        }
        rng.shuffle(&mut selected)?;
        let preferred_initial = selected[0];
        return Ok((
            selected,
            DerivedKeyShares {
                preferred_initial,
                reuses_hybrid_component_group: None,
                additional_key_shares: Vec::new(),
            },
        ));
    }

    select_tls13_randomized_groups(
        profile,
        rng,
        config,
        &available,
        &hybrid_pq,
        &pure_pq,
        &classical,
    )
}

fn select_reality_randomized_groups(
    profile: ClientHelloProfile,
    rng: &mut CsprngStream<'_>,
    config: &ClientConfig,
    hybrid_pq: &[NamedGroup],
    pure_pq: &[NamedGroup],
    classical: &[NamedGroup],
) -> Result<(Vec<NamedGroup>, DerivedKeyShares), Error> {
    if profile == ClientHelloProfile::RandomizedStrongShare {
        if config.disable_pq_key_exchange {
            return Err(profile_error(
                "randomizedStrongShare with REALITY cannot disable PQ key exchange",
            ));
        }
        if !hybrid_pq.contains(&NamedGroup::X25519MLKEM768) {
            return Err(profile_error(
                "REALITY randomizedStrongShare requires X25519MLKEM768",
            ));
        }

        // Full 9-group supported_groups pool (shared with ordinary TLS).
        let mut extra_hybrids: Vec<NamedGroup> = hybrid_pq
            .iter()
            .copied()
            .filter(|g| *g != NamedGroup::X25519MLKEM768)
            .collect();
        rng.shuffle(&mut extra_hybrids)?;
        let hybrid_take = rng.uniform_usize(extra_hybrids.len() + 1)?;
        extra_hybrids.truncate(hybrid_take);

        let mut extra_classical = classical.to_vec();
        rng.shuffle(&mut extra_classical)?;
        let classical_take = if extra_classical.len() >= 2 {
            2 + rng.uniform_usize(extra_classical.len() - 1)?
        } else {
            extra_classical.len()
        };
        extra_classical.truncate(classical_take);
        for universal in [NamedGroup::X25519, NamedGroup::secp256r1] {
            if classical.contains(&universal) && !extra_classical.contains(&universal) {
                extra_classical.push(universal);
            }
        }

        let mut tail = extra_hybrids;
        tail.extend(extra_classical);
        rng.shuffle(&mut tail)?;

        let mut real_groups = Vec::with_capacity(1 + tail.len() + pure_pq.len());
        real_groups.push(NamedGroup::X25519MLKEM768);
        real_groups.extend(tail);
        insert_pure_pq_middle_or_tail(rng, &mut real_groups, pure_pq)?;

        // Strictly single [X25519MLKEM768] key_share (never emit standalone X25519).
        let derived = DerivedKeyShares {
            preferred_initial: NamedGroup::X25519MLKEM768,
            reuses_hybrid_component_group: None,
            additional_key_shares: Vec::new(),
        };
        return Ok((real_groups, derived));
    }

    // Randomized / randomizedHardened REALITY:
    // - default (!disablePq): fixed [X25519MLKEM768, X25519] key_share + full 9-group supported_groups
    // - disablePq == true: fixed [X25519] key_share + classical supported_groups
    if !classical.contains(&NamedGroup::X25519) {
        return Err(profile_error("REALITY randomized profile requires X25519"));
    }

    let mut other_classical: Vec<NamedGroup> = classical
        .iter()
        .copied()
        .filter(|g| *g != NamedGroup::X25519)
        .collect();
    rng.shuffle(&mut other_classical)?;
    let tail_classical_len = rng.uniform_usize(other_classical.len() + 1)?;
    other_classical.truncate(tail_classical_len);

    if !config.disable_pq_key_exchange {
        if !hybrid_pq.contains(&NamedGroup::X25519MLKEM768) {
            return Err(profile_error(
                "REALITY randomized profile requires X25519MLKEM768 when PQ is enabled",
            ));
        }
        let mut extra_hybrids: Vec<NamedGroup> = hybrid_pq
            .iter()
            .copied()
            .filter(|g| *g != NamedGroup::X25519MLKEM768)
            .collect();
        rng.shuffle(&mut extra_hybrids)?;
        let extra_hybrid_len = rng.uniform_usize(extra_hybrids.len() + 1)?;
        extra_hybrids.truncate(extra_hybrid_len);

        let mut tail = Vec::with_capacity(1 + extra_hybrids.len() + other_classical.len());
        tail.push(NamedGroup::X25519);
        tail.extend(extra_hybrids);
        tail.extend(other_classical);
        rng.shuffle(&mut tail)?;

        let mut real_groups = Vec::with_capacity(1 + tail.len() + pure_pq.len());
        real_groups.push(NamedGroup::X25519MLKEM768);
        real_groups.extend(tail);
        insert_pure_pq_middle_or_tail(rng, &mut real_groups, pure_pq)?;

        let derived = DerivedKeyShares {
            preferred_initial: NamedGroup::X25519MLKEM768,
            reuses_hybrid_component_group: Some(NamedGroup::X25519),
            additional_key_shares: Vec::new(),
        };
        return Ok((real_groups, derived));
    }

    let mut real_groups = Vec::with_capacity(1 + other_classical.len());
    real_groups.push(NamedGroup::X25519);
    real_groups.extend(other_classical);
    let derived = DerivedKeyShares {
        preferred_initial: NamedGroup::X25519,
        reuses_hybrid_component_group: None,
        additional_key_shares: Vec::new(),
    };
    Ok((real_groups, derived))
}

fn select_tls13_randomized_groups(
    profile: ClientHelloProfile,
    rng: &mut CsprngStream<'_>,
    config: &ClientConfig,
    available: &[NamedGroup],
    hybrid_pq: &[NamedGroup],
    pure_pq: &[NamedGroup],
    classical: &[NamedGroup],
) -> Result<(Vec<NamedGroup>, DerivedKeyShares), Error> {
    let strong_pq: Vec<NamedGroup> = hybrid_pq
        .iter()
        .copied()
        .filter(|g| is_strong_auto_initial_group(*g))
        .collect();
    let strong_classical: Vec<NamedGroup> = classical
        .iter()
        .copied()
        .filter(|g| is_strong_auto_initial_group(*g))
        .collect();
    if strong_pq.is_empty() && strong_classical.is_empty() {
        return Err(profile_error(
            "randomized TLS 1.3 profile requires at least one > P-256 key-exchange group",
        ));
    }

    let primary = if !strong_pq.is_empty()
        && (strong_classical.is_empty() || rng.bool_pct(75)?)
    {
        strong_pq[rng.uniform_usize(strong_pq.len())?]
    } else {
        strong_classical[rng.uniform_usize(strong_classical.len())?]
    };

    let fallback: Option<(NamedGroup, bool)> =
        if profile == ClientHelloProfile::RandomizedStrongShare {
            if primary == NamedGroup::secp384r1 {
                None
            } else if classical.contains(&NamedGroup::secp384r1) && rng.bool_pct(75)? {
                Some((
                    NamedGroup::secp384r1,
                    primary == NamedGroup::secp384r1MLKEM1024,
                ))
            } else {
                None
            }
        } else if primary == NamedGroup::secp384r1 {
            let extra_universal: Vec<NamedGroup> = classical
                .iter()
                .copied()
                .filter(|g| matches!(g, NamedGroup::X25519 | NamedGroup::secp256r1))
                .collect();
            if !extra_universal.is_empty() && rng.bool_pct(40)? {
                let fb = extra_universal[rng.uniform_usize(extra_universal.len())?];
                Some((fb, false))
            } else {
                None
            }
        } else {
            // Non-P384 primary under `randomized`/`randomizedHardened` MUST attach
            // one universally-negotiable >= P-256 classical fallback share
            // (preferring hybrid classical component reuse while occasionally
            // generating an independent classical fallback share).
            if let Some(comp) = hybrid_classical_component(primary)
                .filter(|c| is_universal_classical_fallback(*c) && classical.contains(c))
            {
                if rng.bool_pct(80)? {
                    Some((comp, true))
                } else {
                    Some((comp, false))
                }
            } else {
                let universal: Vec<NamedGroup> = classical
                    .iter()
                    .copied()
                    .filter(|g| is_universal_classical_fallback(*g))
                    .collect();
                if universal.is_empty() {
                    return Err(profile_error(
                        "randomized profile requires a universal classical fallback group (X25519/P-256/P-384)",
                    ));
                }
                let fb = universal[rng.uniform_usize(universal.len())?];
                Some((fb, false))
            }
        };

    // Sample supported_groups from the full 9-group pool while placing `primary`
    // at index 0 and guaranteeing `fallback` (if present) appears after `primary`
    // to preserve strict RFC 8446 Section 4.2.8 relative order.
    let mut tail_classical: Vec<NamedGroup> = classical
        .iter()
        .copied()
        .filter(|g| *g != primary)
        .collect();
    rng.shuffle(&mut tail_classical)?;
    let target_classical = if tail_classical.len() >= 2 {
        2 + rng.uniform_usize(tail_classical.len() - 1)?
    } else {
        tail_classical.len()
    };
    let mut tail: Vec<NamedGroup> = tail_classical.into_iter().take(target_classical).collect();

    if let Some((fb_group, _)) = fallback {
        if fb_group != primary && !tail.contains(&fb_group) {
            tail.push(fb_group);
        }
    }
    // Keep universally deployed classical curves (X25519 and P-256 when
    // available in the provider) in supported_groups, matching real browsers
    // and guaranteeing deterministic HRR reachability to legacy single-curve
    // servers even under randomizedStrongShare.
    for universal in [NamedGroup::X25519, NamedGroup::secp256r1] {
        if available.contains(&universal) && primary != universal && !tail.contains(&universal) {
            tail.push(universal);
        }
    }

    if !config.disable_pq_key_exchange {
        let mut extra_hybrids: Vec<NamedGroup> = hybrid_pq
            .iter()
            .copied()
            .filter(|g| *g != primary)
            .collect();
        rng.shuffle(&mut extra_hybrids)?;
        let extra_hybrid_len = rng.uniform_usize(extra_hybrids.len() + 1)?;
        tail.extend(extra_hybrids.into_iter().take(extra_hybrid_len));
    }

    rng.shuffle(&mut tail)?;
    let mut real_groups = Vec::with_capacity(1 + tail.len() + pure_pq.len());
    real_groups.push(primary);
    real_groups.extend(tail);
    if !config.disable_pq_key_exchange {
        insert_pure_pq_middle_or_tail(rng, &mut real_groups, pure_pq)?;
    }

    let derived = build_derived_key_shares(config, primary, fallback)?;
    Ok((real_groups, derived))
}

fn shuffle_tls13_suites(
    rng: &mut CsprngStream<'_>,
    suites: &mut [CipherSuite],
    aes_hardware: bool,
) -> Result<(), Error> {
    if suites.len() <= 1 {
        return Ok(());
    }
    if !aes_hardware && rng.bool_pct(75)? {
        if let Some(pos) = suites
            .iter()
            .position(|s| *s == CipherSuite::TLS13_CHACHA20_POLY1305_SHA256)
        {
            suites.swap(0, pos);
            rng.shuffle(&mut suites[1..])?;
            return Ok(());
        }
    }
    rng.shuffle(suites)
}

fn tls13_kdf_compatible(a: CipherSuite, b: CipherSuite) -> bool {
    let is_sha384 = |s: CipherSuite| s == CipherSuite::TLS13_AES_256_GCM_SHA384;
    is_sha384(a) == is_sha384(b)
}

fn select_randomized_cipher_suites(
    rng: &mut CsprngStream<'_>,
    config: &ClientConfig,
    grease_cipher_suite: Option<CipherSuite>,
    supports_tls12: bool,
    supports_tls13: bool,
    aes_hardware: bool,
    resuming_tls13_suite: Option<CipherSuite>,
) -> Result<Vec<CipherSuite>, Error> {
    let supported: Vec<CipherSuite> = config
        .provider
        .cipher_suites
        .iter()
        .filter(|cs| cs.usable_for_protocol(Protocol::Tcp))
        .map(|cs| cs.suite())
        .collect();

    let mut out = Vec::new();
    if let Some(grease) = grease_cipher_suite {
        out.push(grease);
    }

    if supports_tls13 {
        let mut tls13: Vec<CipherSuite> = RANDOMIZED_TLS13_SUITES
            .iter()
            .copied()
            .filter(|s| supported.contains(s))
            .collect();
        if tls13.is_empty() {
            return Err(profile_error(
                "randomized profile requires at least one modern TLS 1.3 AEAD cipher suite",
            ));
        }
        if let Some(resumed) = resuming_tls13_suite.filter(|r| tls13.contains(r)) {
            let mut compat_other = Vec::new();
            let mut rest = Vec::new();
            for s in tls13 {
                if s == resumed {
                    continue;
                }
                if tls13_kdf_compatible(s, resumed) {
                    compat_other.push(s);
                } else {
                    rest.push(s);
                }
            }
            rng.shuffle(&mut compat_other)?;
            rng.shuffle(&mut rest)?;
            let mut ordered = Vec::with_capacity(1 + compat_other.len() + rest.len());
            ordered.push(resumed);
            ordered.extend(compat_other);
            ordered.extend(rest);
            tls13 = ordered;
        } else {
            shuffle_tls13_suites(rng, &mut tls13, aes_hardware)?;
        }
        out.extend(tls13);
    }

    if supports_tls12 {
        if let Some(explicit) = &config.explicit_tls12_cipher_suites {
            let mut dedup = Vec::with_capacity(explicit.len());
            for suite in explicit {
                if is_tls13_suite(*suite)
                    || !is_modern_tls12_ecdhe_aead(*suite)
                    || !supported.contains(suite)
                {
                    return Err(profile_error(
                        "randomized explicit TLS 1.2 cipherSuites only permits modern ECDHE AEAD suites supported by provider",
                    ));
                }
                if !dedup.contains(suite) {
                    dedup.push(*suite);
                }
            }
            if dedup.is_empty() {
                return Err(profile_error("explicit TLS 1.2 cipherSuites is empty"));
            }
            out.extend(dedup);
        } else {
            let mut ecdsa_aead: Vec<CipherSuite> = RANDOMIZED_TLS12_ECDSA_AEAD
                .iter()
                .copied()
                .map(CipherSuite::from)
                .filter(|s| supported.contains(s))
                .collect();
            let mut rsa_aead: Vec<CipherSuite> = RANDOMIZED_TLS12_RSA_AEAD
                .iter()
                .copied()
                .map(CipherSuite::from)
                .filter(|s| supported.contains(s))
                .collect();
            let mut tls12_selected = Vec::new();
            rng.shuffle(&mut ecdsa_aead)?;
            rng.shuffle(&mut rsa_aead)?;
            if !ecdsa_aead.is_empty() {
                let take_ecdsa = 1 + rng.uniform_usize(ecdsa_aead.len())?;
                tls12_selected.extend(ecdsa_aead.into_iter().take(take_ecdsa));
            }
            if !rsa_aead.is_empty() {
                let take_rsa = 1 + rng.uniform_usize(rsa_aead.len())?;
                tls12_selected.extend(rsa_aead.into_iter().take(take_rsa));
            }
            if tls12_selected.is_empty() {
                return Err(profile_error(
                    "randomized profile requires at least one modern TLS 1.2 ECDHE AEAD cipher suite",
                ));
            }
            rng.shuffle(&mut tls12_selected)?;
            if !aes_hardware && rng.bool_pct(65)? {
                if let Some(pos) = tls12_selected
                    .iter()
                    .position(|s| matches!(u16::from(*s), 0xcca8 | 0xcca9))
                {
                    tls12_selected.swap(0, pos);
                }
            }
            out.extend(tls12_selected);
        }
    }

    Ok(out)
}

fn select_randomized_signature_schemes(
    rng: &mut CsprngStream<'_>,
    config: &ClientConfig,
    supports_tls13: bool,
) -> Result<Vec<SignatureScheme>, Error> {
    let mut supported = config.verifier.supported_verify_schemes();
    supported.retain(|scheme| RANDOMIZED_MODERN_SIG_SCHEMES.contains(scheme));
    if !supports_tls13 {
        supported.retain(|scheme| scheme.algorithm().is_some());
    }
    if supported.is_empty() {
        return Err(profile_error(
            "randomized profile verifier has no modern signature schemes",
        ));
    }

    let mut selected = Vec::new();
    for core in RANDOMIZED_CORE_SIG_SCHEMES {
        if supported.contains(&core) && !selected.contains(&core) {
            selected.push(core);
        }
    }
    let mut extra: Vec<SignatureScheme> = supported
        .into_iter()
        .filter(|scheme| !selected.contains(scheme))
        .collect();
    if !extra.is_empty() {
        rng.shuffle(&mut extra)?;
        let take_extra = if selected.is_empty() {
            1 + rng.uniform_usize(extra.len())?
        } else {
            rng.uniform_usize(extra.len() + 1)?
        };
        selected.extend(extra.into_iter().take(take_extra));
    }
    if selected.is_empty() {
        return Err(profile_error(
            "randomized profile verifier has no modern signature schemes",
        ));
    }
    rng.shuffle(&mut selected)?;
    Ok(selected)
}

pub(super) fn build_randomized_state(
    profile: ClientHelloProfile,
    config: &ClientConfig,
    random: &'static dyn SecureRandom,
    resuming_tls13_suite: Option<CipherSuite>,
    real_ech: bool,
) -> Result<ClientHelloProfileState, Error> {
    let mut rng = CsprngStream::new(random)?;
    // Real ECH requires TLS 1.3 on both hellos (RFC 9849 Section 6.1): no TLS 1.2
    // suites, EMS, point formats or renegotiation_info are offered.
    let supports_tls12 =
        config.supports_version(ProtocolVersion::TLSv1_2, Protocol::Tcp) && !real_ech;
    let supports_tls13 = config.supports_version(ProtocolVersion::TLSv1_3, Protocol::Tcp);
    let is_reality = config.client_hello_session_id_provider.is_some();

    let use_grease = rng.bool_pct(75)?;
    let grease_cipher_suite = use_grease
        .then(|| Ok::<_, Error>(CipherSuite::Unknown(super::grease_value(rng.next_u16()?))))
        .transpose()?;
    let grease_group = use_grease
        .then(|| Ok::<_, Error>(NamedGroup::Unknown(super::grease_value(rng.next_u16()?))))
        .transpose()?;
    let grease_version = use_grease
        .then(|| Ok::<_, Error>(super::grease_value(rng.next_u16()?)))
        .transpose()?;
    let (first_grease_extension, second_grease_extension) = if use_grease {
        let first = super::grease_value(rng.next_u16()?);
        let mut second = super::grease_value(rng.next_u16()?);
        if second == first {
            second ^= 0x1010;
        }
        (
            Some(ExtensionType::Unknown(first)),
            Some(ExtensionType::Unknown(second)),
        )
    } else {
        (None, None)
    };
    let grease_key_share = supports_tls13 && grease_group.is_some() && rng.bool_pct(55)?;

    let (real_groups, derived_kx) = select_randomized_groups_and_key_shares(
        profile,
        &mut rng,
        config,
        is_reality,
        supports_tls12,
        supports_tls13,
    )?;
    let mut effective_named_groups = Vec::with_capacity(real_groups.len() + 1);
    if let Some(g) = grease_group {
        effective_named_groups.push(g);
    }
    effective_named_groups.extend(real_groups.iter().copied());

    let aes_hardware = config.effective_has_aes_hardware();
    let effective_cipher_suites = select_randomized_cipher_suites(
        &mut rng,
        config,
        grease_cipher_suite,
        supports_tls12,
        supports_tls13,
        aes_hardware,
        resuming_tls13_suite,
    )?;
    let effective_signature_schemes =
        select_randomized_signature_schemes(&mut rng, config, supports_tls13)?;

    let effective_compression_algorithms = if supports_tls13
        && !config.cert_decompressors.is_empty()
        && rng.bool_pct(75)?
    {
        let mut algs = Vec::new();
        for dec in &config.cert_decompressors {
            let alg = dec.algorithm();
            if !algs.contains(&alg) {
                algs.push(alg);
            }
        }
        rng.shuffle(&mut algs)?;
        let count = 1 + rng.uniform_usize(algs.len())?;
        algs.truncate(count);
        Some(algs)
    } else {
        None
    };

    // Build GREASE ECH consistent with the outer first non-GREASE TLS 1.3 cipher suite.
    let grease_ech = if supports_tls13
        && config.ech_mode.is_none()
        && use_grease
        && rng.bool_pct(65)?
        && config
            .find_kx_group(NamedGroup::X25519, ProtocolVersion::TLSv1_3)
            .is_some()
    {
        let first_tls13 = effective_cipher_suites
            .iter()
            .copied()
            .find(|s| is_tls13_suite(*s));
        let aead_id = if first_tls13 == Some(CipherSuite::TLS13_CHACHA20_POLY1305_SHA256) {
            HpkeAead::CHACHA20_POLY_1305
        } else {
            HpkeAead::AES_128_GCM
        };
        let config_id = rng.next_byte()?;
        let enc = config
            .find_kx_group(NamedGroup::X25519, ProtocolVersion::TLSv1_3)
            .ok_or_else(|| profile_error("GREASE ECH requires X25519"))?
            .start()?
            .pub_key()
            .to_vec();
        let payload_len = CHROME_ECH_PAYLOAD_LENGTHS[rng.uniform_usize(4)?];
        let mut payload = vec![0u8; payload_len];
        random.fill(&mut payload)?;
        Some(EncryptedClientHello::Outer(EncryptedClientHelloOuter {
            cipher_suite: HpkeSymmetricCipherSuite {
                kdf_id: HpkeKdf::HKDF_SHA256,
                aead_id,
            },
            config_id,
            enc: PayloadU16::new(enc),
            payload: PayloadU16::new(payload),
        }))
    } else {
        None
    };

    let randomized_include_sct = rng.bool_pct(50)?;
    let randomized_include_alps = supports_tls13 && rng.bool_pct(50)?;
    let randomized_padding_len = if supports_tls13 && rng.bool_pct(45)? {
        16 + rng.uniform_usize(81)?
    } else {
        0
    };

    let mut middle_exts = vec![
        ExtensionType::ServerName,
        ExtensionType::ExtendedMasterSecret,
        ExtensionType::RenegotiationInfo,
        ExtensionType::EllipticCurves,
        ExtensionType::ECPointFormats,
        ExtensionType::SessionTicket,
        ExtensionType::ALProtocolNegotiation,
        ExtensionType::StatusRequest,
        ExtensionType::SignatureAlgorithms,
        ExtensionType::SCT,
        ExtensionType::KeyShare,
        ExtensionType::PSKKeyExchangeModes,
        ExtensionType::SupportedVersions,
        ExtensionType::CompressCertificate,
        ExtensionType::ApplicationSettings,
        ExtensionType::EncryptedClientHello,
        ExtensionType::Cookie,
        ExtensionType::EarlyData,
    ];
    rng.shuffle(&mut middle_exts)?;
    let mut extension_order = Vec::with_capacity(middle_exts.len() + 3);
    if let Some(first) = first_grease_extension {
        extension_order.push(first);
    }
    extension_order.extend(middle_exts);
    if let Some(second) = second_grease_extension {
        extension_order.push(second);
    }
    if randomized_padding_len > 0 {
        extension_order.push(ExtensionType::Padding);
    }

    Ok(ClientHelloProfileState {
        profile,
        is_quic: false,
        grease_cipher_suite,
        grease_group,
        grease_version,
        first_grease_extension,
        second_grease_extension,
        grease_key_share,
        extension_order,
        grease_ech,
        random,
        go_aes_gcm_preferred: aes_hardware,
        supports_tls12,
        supports_tls13,
        reuses_hybrid_component_group: derived_kx.reuses_hybrid_component_group,
        effective_named_groups: Some(effective_named_groups),
        effective_cipher_suites: Some(effective_cipher_suites),
        effective_signature_schemes: Some(effective_signature_schemes),
        effective_compression_algorithms,
        randomized_include_sct,
        randomized_include_alps,
        randomized_padding_len,
        preferred_initial_group: Some(derived_kx.preferred_initial),
        additional_key_shares: derived_kx.additional_key_shares,
        real_ech,
    })
}

pub(super) fn validate_randomized_profile(
    profile: ClientHelloProfile,
    config: &ClientConfig,
    extra_exts: &ClientExtensionsInput<'_>,
) -> Result<(), Error> {
    let supports_tls12 = config.supports_version(ProtocolVersion::TLSv1_2, Protocol::Tcp);
    let supports_tls13 = config.supports_version(ProtocolVersion::TLSv1_3, Protocol::Tcp);
    if !supports_tls12 && !supports_tls13 {
        return Err(profile_error(
            "randomized profile requires TLS 1.2 or TLS 1.3",
        ));
    }
    let protocols = extra_exts.protocols.as_deref().unwrap_or_default();
    if protocols
        .iter()
        .any(|p| p.as_ref().is_empty() || p.as_ref().len() > 255)
        || protocols
            .iter()
            .map(|p| 1 + p.as_ref().len())
            .sum::<usize>()
            > 65535
    {
        return Err(profile_error(
            "randomized profile ALPN entries must be 1..255 bytes with total <=65535",
        ));
    }
    let is_reality = config.client_hello_session_id_provider.is_some();
    if is_reality && !supports_tls13 {
        return Err(profile_error("REALITY randomized profile requires TLS 1.3"));
    }
    if is_reality
        && profile == ClientHelloProfile::RandomizedStrongShare
        && config.disable_pq_key_exchange
    {
        return Err(profile_error(
            "randomizedStrongShare with REALITY cannot disable PQ key exchange",
        ));
    }

    let mut supported_groups = supported_backend_groups(config, supports_tls12, supports_tls13);
    supported_groups.retain(|g| is_randomized_modern_group(*g));
    if supported_groups.is_empty() {
        return Err(profile_error(
            "randomized profile provider has no supported modern key-exchange groups",
        ));
    }

    if config.explicit_key_exchange_groups.is_none() {
        if is_reality {
            if profile == ClientHelloProfile::RandomizedStrongShare {
                if !supported_groups.contains(&NamedGroup::X25519MLKEM768) {
                    return Err(profile_error(
                        "REALITY randomizedStrongShare requires X25519MLKEM768",
                    ));
                }
            } else {
                if !supported_groups.contains(&NamedGroup::X25519) {
                    return Err(profile_error("REALITY randomized profile requires X25519"));
                }
                if !config.disable_pq_key_exchange
                    && !supported_groups.contains(&NamedGroup::X25519MLKEM768)
                {
                    return Err(profile_error(
                        "REALITY randomized profile requires X25519MLKEM768 when PQ is enabled",
                    ));
                }
            }
        } else if supports_tls13
            && !supported_groups
                .iter()
                .any(|g| is_strong_auto_initial_group(*g))
        {
            return Err(profile_error(
                "randomized TLS 1.3 profile requires at least one > P-256 key-exchange group",
            ));
        }
    }

    if let Some(explicit) = &config.explicit_key_exchange_groups {
        if explicit.is_empty() {
            return Err(profile_error("explicit keyExchangeGroups must not be empty"));
        }
        let mut seen = Vec::with_capacity(explicit.len());
        for group in explicit {
            if config.disable_pq_key_exchange && is_pq_group(*group) {
                return Err(profile_error(
                    "disablePqKeyExchange cannot be combined with explicit PQ keyExchangeGroups",
                ));
            }
            if !is_randomized_modern_group(*group) {
                return Err(profile_error(
                    "randomized explicit keyExchangeGroups only permits the nine modern negotiable groups",
                ));
            }
            if !supported_groups.contains(group) {
                return Err(profile_error(
                    "explicit keyExchangeGroups contains a group unsupported by active provider/version",
                ));
            }
            if seen.contains(group) {
                return Err(profile_error("duplicate entry in explicit keyExchangeGroups"));
            }
            seen.push(*group);
        }
        if is_reality {
            if profile == ClientHelloProfile::RandomizedStrongShare {
                if !seen.contains(&NamedGroup::X25519MLKEM768) {
                    return Err(profile_error(
                        "REALITY randomizedStrongShare explicit keyExchangeGroups requires X25519MLKEM768",
                    ));
                }
            } else if !seen.contains(&NamedGroup::X25519)
                && !(!config.disable_pq_key_exchange && seen.contains(&NamedGroup::X25519MLKEM768))
            {
                return Err(profile_error(
                    "REALITY keyExchangeGroups requires X25519 or X25519MLKEM768",
                ));
            }
        } else if supports_tls13
            && profile == ClientHelloProfile::RandomizedStrongShare
            && !seen.iter().any(|g| is_strong_explicit_group(*g))
        {
            return Err(profile_error(
                "randomizedStrongShare explicit keyExchangeGroups requires at least one >= P-384 or PQ group",
            ));
        }
    }

    let supported_suites: Vec<CipherSuite> = config
        .provider
        .cipher_suites
        .iter()
        .filter(|cs| cs.usable_for_protocol(Protocol::Tcp))
        .map(|cs| cs.suite())
        .collect();
    if supports_tls13
        && !RANDOMIZED_TLS13_SUITES
            .iter()
            .any(|s| supported_suites.contains(s))
    {
        return Err(profile_error(
            "randomized profile requires at least one modern TLS 1.3 AEAD cipher suite",
        ));
    }
    if let Some(explicit_suites) = &config.explicit_tls12_cipher_suites {
        if explicit_suites.is_empty() {
            return Err(profile_error(
                "explicit TLS 1.2 cipherSuites must not be empty",
            ));
        }
        let mut seen = Vec::with_capacity(explicit_suites.len());
        for s in explicit_suites {
            if is_tls13_suite(*s)
                || !is_modern_tls12_ecdhe_aead(*s)
                || !supported_suites.contains(s)
            {
                return Err(profile_error(
                    "randomized explicit cipherSuites only permits modern TLS 1.2 ECDHE AEAD suites supported by provider",
                ));
            }
            if seen.contains(s) {
                return Err(profile_error("duplicate entry in explicit cipherSuites"));
            }
            seen.push(*s);
        }
    } else if supports_tls12
        && !supported_suites
            .iter()
            .any(|s| is_modern_tls12_ecdhe_aead(*s))
    {
        return Err(profile_error(
            "randomized profile requires at least one modern TLS 1.2 ECDHE AEAD cipher suite",
        ));
    }
    if !config
        .verifier
        .supported_verify_schemes()
        .into_iter()
        .any(|scheme| {
            RANDOMIZED_MODERN_SIG_SCHEMES.contains(&scheme)
                && (supports_tls13 || scheme.algorithm().is_some())
        })
    {
        return Err(profile_error(
            "randomized profile verifier has no modern signature schemes",
        ));
    }
    Ok(())
}

#[cfg(all(
    test,
    feature = "aws_lc_rs",
    feature = "std",
    feature = "tls12",
    not(feature = "fips")
))]
mod randomized_tests {
    use super::*;
    use crate::client::ClientConnection;
    use crate::msgs::deframer::MessageDeframer;
    use crate::msgs::handshake::HandshakePayload;
    use crate::msgs::message::{Message, MessagePayload};
    use crate::sync::Arc;
    use pki_types::ServerName;
    use std::collections::HashSet;

    fn parse_client_hello(wire: &[u8]) -> crate::msgs::handshake::ClientHelloPayload {
        let mut deframer = MessageDeframer::default();
        deframer.read(&mut &wire[..]).expect("read record");
        let inbound = deframer
            .pop(
                &mut crate::record_layer::RecordLayer::new(),
                None,
                &mut crate::msgs::deframer::DeframerVecBuffer::default(),
            )
            .expect("deframe")
            .expect("message");
        let msg = Message::try_from(inbound.message).expect("parse message");
        match msg.payload {
            MessagePayload::Handshake { parsed, .. } => match parsed.0 {
                HandshakePayload::ClientHello(ch) => ch,
                other => panic!("expected ClientHello, got {other:?}"),
            },
            other => panic!("expected handshake payload, got {other:?}"),
        }
    }

    fn is_grease_group(group: NamedGroup) -> bool {
        let code = u16::from(group);
        (code & 0x0f0f) == 0x0a0a && (code >> 8) == (code & 0xff)
    }

    #[test]
    fn no_aes_hardware_weights_chacha20_first_frequently() {
        let random = crate::crypto::aws_lc_rs::randomized_provider().secure_random;
        let mut rng = CsprngStream::new(random).expect("csprng");
        let mut no_aes_chacha_first = 0usize;
        for _ in 0..200 {
            let mut suites = RANDOMIZED_TLS13_SUITES.to_vec();
            shuffle_tls13_suites(&mut rng, &mut suites, false).expect("shuffle");
            assert_eq!(suites.len(), 3);
            if suites[0] == CipherSuite::TLS13_CHACHA20_POLY1305_SHA256 {
                no_aes_chacha_first += 1;
            }
        }
        assert!(
            no_aes_chacha_first >= 120,
            "expected >=60% ChaCha20 first without AES hw, got {no_aes_chacha_first}/200"
        );
    }

    #[test]
    fn randomized_profile_enforces_hardened_keyshare_and_pure_mlkem_safeguards() {
        let mut config = ClientConfig::builder_with_provider(Arc::new(
            crate::crypto::aws_lc_rs::randomized_provider(),
        ))
        .with_protocol_versions(&[&crate::version::TLS13, &crate::version::TLS12])
        .expect("versions")
        .with_root_certificates(crate::RootCertStore::empty())
        .with_no_client_auth()
        .with_client_hello_profile(ClientHelloProfile::Randomized);
        config.alpn_protocols = vec![b"h2".to_vec()];
        let config = Arc::new(config);
        let server_name = ServerName::try_from("randomized.test").expect("server name");

        let mut distinct_groups = HashSet::new();
        let mut saw_pure_mlkem = false;
        let mut saw_p384_mlkem1024 = false;
        for _ in 0..256 {
            let mut conn =
                ClientConnection::new(Arc::clone(&config), server_name.clone()).expect("conn");
            let mut wire = Vec::new();
            conn.write_tls(&mut wire).expect("write tls");
            let ch = parse_client_hello(&wire);
            let sg: Vec<NamedGroup> = ch
                .named_groups
                .expect("named_groups")
                .into_iter()
                .filter(|g| !is_grease_group(*g))
                .collect();
            let ks: Vec<NamedGroup> = ch
                .key_shares
                .expect("key_shares")
                .into_iter()
                .map(|e| e.group)
                .filter(|g| !is_grease_group(*g))
                .collect();

            assert!(sg.len() >= 2);
            assert!(!is_pure_pq_group(sg[0]), "pure ML-KEM must never be first");
            if sg.iter().any(|g| is_pure_pq_group(*g)) {
                saw_pure_mlkem = true;
            }
            if sg.contains(&NamedGroup::secp384r1MLKEM1024) {
                saw_p384_mlkem1024 = true;
            }

            // key_share[0] strictly > P-256 and never pure ML-KEM.
            assert!(
                is_strong_auto_initial_group(ks[0]),
                "unexpected initial key_share[0]: {:?}",
                ks[0]
            );
            assert!(
                !ks.iter().any(|g| is_pure_pq_group(*g)),
                "pure ML-KEM must never appear in initial key_share"
            );
            if ks[0] != NamedGroup::secp384r1 {
                assert_eq!(ks.len(), 2, "non-P384 primary must include universal fallback");
                assert!(
                    is_universal_classical_fallback(ks[1]),
                    "invalid fallback share {:?}",
                    ks[1]
                );
            }
            // RFC 8446 Section 4.2.8 relative order.
            let mut prev = None;
            for g in &ks {
                let pos = sg.iter().position(|x| x == g).expect("share in supported_groups");
                if let Some(p) = prev {
                    assert!(pos > p, "key_share order diverged from supported_groups");
                }
                prev = Some(pos);
            }
            distinct_groups.insert(sg);
        }
        assert!(distinct_groups.len() > 16);
        assert!(saw_pure_mlkem, "expected pure ML-KEM in supported_groups sample");
        assert!(saw_p384_mlkem1024, "expected SecP384r1MLKEM1024 in sample");
    }

    #[test]
    fn randomized_strong_share_never_emits_x25519_or_p256_shares() {
        let config = Arc::new(
            ClientConfig::builder_with_provider(Arc::new(
                crate::crypto::aws_lc_rs::randomized_provider(),
            ))
            .with_protocol_versions(&[&crate::version::TLS13, &crate::version::TLS12])
            .expect("versions")
            .with_root_certificates(crate::RootCertStore::empty())
            .with_no_client_auth()
            .with_client_hello_profile(ClientHelloProfile::RandomizedStrongShare),
        );
        let server_name = ServerName::try_from("strong-share.test").expect("server name");

        let mut saw_x25519_or_p256_in_supported = false;
        let mut saw_p384_fallback = false;
        for _ in 0..256 {
            let mut conn =
                ClientConnection::new(Arc::clone(&config), server_name.clone()).expect("conn");
            let mut wire = Vec::new();
            conn.write_tls(&mut wire).expect("write tls");
            let ch = parse_client_hello(&wire);
            let sg: Vec<NamedGroup> = ch
                .named_groups
                .expect("named_groups")
                .into_iter()
                .filter(|g| !is_grease_group(*g))
                .collect();
            let ks: Vec<NamedGroup> = ch
                .key_shares
                .expect("key_shares")
                .into_iter()
                .map(|e| e.group)
                .filter(|g| !is_grease_group(*g))
                .collect();

            if sg.contains(&NamedGroup::X25519) || sg.contains(&NamedGroup::secp256r1) {
                saw_x25519_or_p256_in_supported = true;
            }
            assert!(!ks.is_empty());
            assert!(is_strong_auto_initial_group(ks[0]));
            for &g in &ks {
                assert!(
                    g != NamedGroup::X25519 && g != NamedGroup::secp256r1 && !is_pure_pq_group(g),
                    "forbidden key_share {g:?} under randomizedStrongShare"
                );
            }
            if ks.len() == 2 {
                assert_ne!(ks[0], NamedGroup::secp384r1);
                assert_eq!(ks[1], NamedGroup::secp384r1);
                saw_p384_fallback = true;
            } else {
                assert_eq!(ks.len(), 1);
            }
            let mut prev = None;
            for g in &ks {
                let pos = sg.iter().position(|x| x == g).expect("share in supported_groups");
                if let Some(p) = prev {
                    assert!(pos > p, "P-384 fallback must appear after primary in supported_groups");
                }
                prev = Some(pos);
            }
        }
        assert!(
            saw_x25519_or_p256_in_supported,
            "supported_groups should retain classical curves for HRR reachability"
        );
        assert!(
            saw_p384_fallback,
            "expected P-384 fallback share in randomizedStrongShare sample"
        );
    }
}
