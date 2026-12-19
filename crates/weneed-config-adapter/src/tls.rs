// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::fmt;
use std::sync::Arc;

use serde_json::Value;
use weneed_routing_core::DnsResolverId;
use zeroize::Zeroizing;

use crate::{BrowserFingerprint, ConfigError, ConfigErrorKind};


mod ech;

pub use ech::{
    ClientEchOuterAlpn, ClientEchPlan, ClientEchSource, ServerEchKeyEntry, ServerEchPlan,
    ServerEchSource, decode_ech_config_list_text, decode_server_ech_keys_text,
    parse_ech_config_list_public_names,
};

/// Unified client TLS certificate trust expression tree.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RemoteTlsTrustExpr {
    SystemRoots,
    CaCertificates(Arc<[TlsMaterial]>),
    CaDirectories(Box<[Box<str>]>),
    PinnedCertificate(Box<[[u8; 32]]>),
    PinnedCertificateOnly(Box<[[u8; 32]]>),
    PinnedCaCertificate(Box<[[u8; 32]]>),
    PinnedPublicKey(Box<[[u8; 32]]>),
    All(Box<[Self]>),
    Any(Box<[Self]>),
    Not(Box<Self>),
}

impl RemoteTlsTrustExpr {
    #[must_use]
    pub fn has_anchor(&self) -> bool {
        match self {
            Self::All(items) => items.iter().any(Self::has_anchor),
            Self::Any(items) => items.iter().all(Self::has_anchor),
            Self::Not(_) => false,
            _ => true,
        }
    }

    #[must_use]
    pub fn has_file_sources(&self) -> bool {
        match self {
            Self::CaCertificates(items) => {
                items.iter().any(|item| matches!(item, TlsMaterial::File(_)))
            }
            Self::CaDirectories(_) => true,
            Self::All(items) | Self::Any(items) => items.iter().any(Self::has_file_sources),
            Self::Not(inner) => inner.has_file_sources(),
            _ => false,
        }
    }

    /// Returns `true` when the entire trust expression tree consists solely of positive
    /// [`Self::PinnedCertificateOnly`] leaves (combined via non-empty [`Self::All`] or
    /// [`Self::Any`]), with no [`Self::Not`] negations or CA/SAN-verifying branches.
    #[must_use]
    pub fn is_pinned_certificate_only(&self) -> bool {
        match self {
            Self::PinnedCertificateOnly(_) => true,
            Self::All(items) | Self::Any(items) => {
                !items.is_empty() && items.iter().all(Self::is_pinned_certificate_only)
            }
            _ => false,
        }
    }

    /// Evaluates whether an established TLS session presenting a peer end-entity leaf
    /// certificate with SHA-256 digest `leaf_sha256` remains trusted after the peer
    /// certificate chain's `notAfter` timestamp has passed.
    ///
    /// - Returns `false` unless [`Self::has_anchor`] is `true` (`not` can never independently
    ///   grant trust or exempt peer certificate expiry).
    /// - Evaluates the boolean trust tree when all expiry-enforcing leaf primitives
    ///   ([`Self::SystemRoots`], [`Self::CaCertificates`], [`Self::CaDirectories`],
    ///   [`Self::PinnedCertificate`], [`Self::PinnedCaCertificate`], [`Self::PinnedPublicKey`])
    ///   evaluate to `false` (expired) and [`Self::PinnedCertificateOnly`] evaluates via
    ///   constant-time comparison of `leaf_sha256`.
    /// - Evaluates [`Self::Not`] conservatively via Kleene dual negation
    ///   (`!inner.may_match_ignoring_expiry(leaf_sha256)`): leaf-hash exclusions
    ///   (`Not(PinnedCertificateOnly(pins))` and `Not(PinnedCertificate(pins))`) succeed
    ///   when `leaf_sha256` is absent from `pins`, whereas negated CA or SPKI predicates
    ///   conservatively return `false` so expiry cannot silently invert a CA/SPKI exclusion.
    #[must_use]
    pub fn exempts_peer_expiry_for_leaf(&self, leaf_sha256: &[u8; 32]) -> bool {
        self.has_anchor() && self.eval_post_expiry(leaf_sha256)
    }

    fn eval_post_expiry(&self, leaf_sha256: &[u8; 32]) -> bool {
        match self {
            Self::PinnedCertificateOnly(pins) => pin_list_matches_ct(pins, leaf_sha256),
            Self::SystemRoots
            | Self::CaCertificates(_)
            | Self::CaDirectories(_)
            | Self::PinnedCertificate(_)
            | Self::PinnedCaCertificate(_)
            | Self::PinnedPublicKey(_) => false,
            Self::Any(items) => items
                .iter()
                .any(|item| item.eval_post_expiry(leaf_sha256)),
            Self::All(items) => {
                !items.is_empty()
                    && items
                        .iter()
                        .all(|item| item.eval_post_expiry(leaf_sha256))
            }
            Self::Not(inner) => !inner.may_match_ignoring_expiry(leaf_sha256),
        }
    }

    fn may_match_ignoring_expiry(&self, leaf_sha256: &[u8; 32]) -> bool {
        match self {
            Self::PinnedCertificateOnly(pins) | Self::PinnedCertificate(pins) => {
                pin_list_matches_ct(pins, leaf_sha256)
            }
            Self::SystemRoots
            | Self::CaCertificates(_)
            | Self::CaDirectories(_)
            | Self::PinnedCaCertificate(_)
            | Self::PinnedPublicKey(_) => true,
            Self::All(items) => {
                !items.is_empty()
                    && items
                        .iter()
                        .all(|item| item.may_match_ignoring_expiry(leaf_sha256))
            }
            Self::Any(items) => items
                .iter()
                .any(|item| item.may_match_ignoring_expiry(leaf_sha256)),
            Self::Not(inner) => !inner.eval_post_expiry(leaf_sha256),
        }
    }

    /// Returns `true` when this trust expression contains only nameless leaf
    /// predicates (never invoking hostname/SAN verification even inside `not`).
    #[must_use]
    pub fn is_nameless_predicate(&self) -> bool {
        match self {
            Self::PinnedCertificateOnly(_) => true,
            Self::Any(items) | Self::All(items) => {
                !items.is_empty() && items.iter().all(Self::is_nameless_predicate)
            }
            Self::Not(inner) => inner.is_nameless_predicate(),
            Self::SystemRoots
            | Self::CaCertificates(_)
            | Self::CaDirectories(_)
            | Self::PinnedCaCertificate(_)
            | Self::PinnedCertificate(_)
            | Self::PinnedPublicKey(_) => false,
        }
    }

    /// Returns `true` when this trust expression can positively authenticate a server
    /// leaf certificate without requiring an SNI hostname or `verifyServerNames`.
    #[must_use]
    pub fn has_nameless_anchor(&self) -> bool {
        match self {
            Self::PinnedCertificateOnly(_) => true,
            Self::Any(items) => !items.is_empty() && items.iter().any(Self::has_nameless_anchor),
            Self::All(items) => {
                items.iter().any(Self::has_nameless_anchor)
                    && items.iter().all(|item| match item {
                        Self::Not(inner) => inner.is_nameless_predicate(),
                        other => other.has_nameless_anchor(),
                    })
            }
            _ => false,
        }
    }

    pub fn encode_identity(&self, out: &mut Vec<u8>) {
        self.encode_identity_with_general_trust(None, out);
    }

    pub fn encode_identity_with_general_trust(
        &self,
        general_trust: Option<&crate::NativeTrustPlan>,
        out: &mut Vec<u8>,
    ) {
        match self {
            Self::SystemRoots => {
                out.push(1);
                if let Some(trust) = general_trust {
                    out.push(1);
                    trust.encode_identity(out);
                } else {
                    out.push(0);
                }
            }
            Self::CaCertificates(certs) => {
                out.push(2);
                encode_len(out, certs.len());
                for cert in certs.iter() {
                    encode_tls_material_identity(cert, out);
                }
            }
            Self::CaDirectories(dirs) => {
                out.push(3);
                encode_len(out, dirs.len());
                for dir in dirs {
                    encode_ca_dir_identity(std::path::Path::new(dir.as_ref()), out);
                }
            }
            Self::PinnedCertificate(pins) => encode_pin_list(4, pins, out),
            Self::PinnedCertificateOnly(pins) => encode_pin_list(10, pins, out),
            Self::PinnedCaCertificate(pins) => encode_pin_list(5, pins, out),
            Self::PinnedPublicKey(pins) => encode_pin_list(6, pins, out),
            Self::All(children) => {
                out.push(7);
                encode_len(out, children.len());
                for c in children {
                    c.encode_identity_with_general_trust(general_trust, out);
                }
            }
            Self::Any(children) => {
                out.push(8);
                encode_len(out, children.len());
                for c in children {
                    c.encode_identity_with_general_trust(general_trust, out);
                }
            }
            Self::Not(inner) => {
                out.push(9);
                inner.encode_identity_with_general_trust(general_trust, out);
            }
        }
    }
}

const MAX_CA_DIR_IDENTITY_ENTRIES: usize = 1024;
const MAX_CA_FILE_IDENTITY_BYTES: u64 = 16 * 1024 * 1024;

pub(crate) fn is_ca_dir_cert_filename(path: &std::path::Path) -> bool {
    let Some(ext) = path.extension().and_then(|ext| ext.to_str()) else {
        return false;
    };
    if ["pem", "crt", "cer"]
        .iter()
        .any(|expected| ext.eq_ignore_ascii_case(expected))
    {
        return true;
    }
    if !ext.is_empty()
        && ext.bytes().all(|b| b.is_ascii_digit())
        && let Some(stem) = path.file_stem().and_then(|stem| stem.to_str())
    {
        return stem.len() == 8 && stem.bytes().all(|b| b.is_ascii_hexdigit());
    }
    false
}

pub(crate) fn encode_ca_file_identity(path: &std::path::Path, out: &mut Vec<u8>) {
    encode_len_str(out, &path.to_string_lossy());
    if let Ok(meta) = std::fs::metadata(path)
        && meta.is_file()
        && meta.len() <= MAX_CA_FILE_IDENTITY_BYTES
        && let Ok(bytes) = std::fs::read(path)
    {
        out.push(1);
        encode_len_bytes(out, &bytes);
    } else {
        out.push(0);
    }
}

pub(crate) fn encode_ca_dir_identity(dir: &std::path::Path, out: &mut Vec<u8>) {
    encode_len_str(out, &dir.to_string_lossy());
    let Ok(entries) = std::fs::read_dir(dir) else {
        out.push(0);
        return;
    };
    let mut files: Vec<(String, Vec<u8>)> = Vec::new();
    for entry in entries.take(MAX_CA_DIR_IDENTITY_ENTRIES).flatten() {
        let path = entry.path();
        if !is_ca_dir_cert_filename(&path) {
            continue;
        }
        let Ok(meta) = std::fs::metadata(&path) else {
            continue;
        };
        if !meta.is_file() || meta.len() > MAX_CA_FILE_IDENTITY_BYTES {
            continue;
        }
        let Ok(bytes) = std::fs::read(&path) else {
            continue;
        };
        files.push((entry.file_name().to_string_lossy().into_owned(), bytes));
    }
    files.sort_unstable_by(|a, b| a.0.cmp(&b.0));
    out.push(1);
    encode_len(out, files.len());
    for (name, bytes) in files {
        encode_len_str(out, &name);
        encode_len_bytes(out, &bytes);
    }
}

pub(crate) fn encode_len(out: &mut Vec<u8>, len: usize) {
    out.extend_from_slice(&u32::try_from(len).unwrap_or(u32::MAX).to_be_bytes());
}

pub(crate) fn encode_len_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    encode_len(out, bytes.len());
    out.extend_from_slice(bytes);
}

pub(crate) fn encode_len_str(out: &mut Vec<u8>, text: &str) {
    encode_len_bytes(out, text.as_bytes());
}

fn pin_list_matches_ct(pins: &[[u8; 32]], target: &[u8; 32]) -> bool {
    let mut matched = 0_u8;
    for pin in pins {
        let mut diff = 0_u8;
        for (&lhs, &rhs) in pin.iter().zip(target.iter()) {
            diff |= lhs ^ rhs;
        }
        let eq = ((u16::from(diff).wrapping_sub(1)) >> 8) as u8 & 1;
        matched |= eq;
    }
    matched != 0
}

fn encode_pin_list(tag: u8, pins: &[[u8; 32]], out: &mut Vec<u8>) {
    out.push(tag);
    encode_len(out, pins.len());
    for pin in pins {
        out.extend_from_slice(pin);
    }
}

pub(crate) fn encode_tls_material_identity(material: &TlsMaterial, out: &mut Vec<u8>) {
    match material {
        TlsMaterial::File(path) => {
            out.push(1);
            encode_len_str(out, path);
            if let Ok(bytes) = std::fs::read(path.as_ref()) {
                encode_len_bytes(out, &bytes);
            } else {
                out.extend_from_slice(&0u32.to_be_bytes());
            }
        }
        TlsMaterial::Inline(pem) => {
            out.push(2);
            encode_len_bytes(out, pem.as_bytes());
        }
    }
}

const HTTP1_ALPN: &str = "http/1.1";
#[cfg(feature = "experimental-h3")]
const H3_ALPN: &str = "h3";

/// A registered ALPN capability.
///
/// Regular XHTTP TLS always supports H2 and H1. Enabling `experimental-h3`
/// registers `h3` so the parser can build an H3 outbound skeleton.
/// Otherwise the parser returns the existing typed error.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AlpnCapability {
    /// H2 outbound.
    H2,
    /// HTTP/1.1 outbound.
    Http1,
    /// Experimental H3 over QUIC TLS on UDP, available with `experimental-h3`.
    #[cfg(feature = "experimental-h3")]
    H3Experimental,
}

/// Whether this entry enables H3. Without the feature, the H3 variant is absent.
#[cfg(feature = "experimental-h3")]
fn is_h3_capability(capability: AlpnCapability) -> bool {
    matches!(capability, AlpnCapability::H3Experimental)
}

/// Always false when the build omits the experimental H3 variant.
#[cfg(not(feature = "experimental-h3"))]
fn is_h3_capability(_capability: AlpnCapability) -> bool {
    false
}

/// Strict ordinary-TLS client settings used by the implemented XHTTP
/// transport. Trust material remains an explicit runtime dependency and is
/// never sourced implicitly from this plan.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TlsPlan {
    server_name: Option<Box<str>>,
    alpn: Box<[Box<str>]>,
    capabilities: Box<[AlpnCapability]>,
    fingerprint: Option<BrowserFingerprint>,
    raw: Option<RawTlsPlan>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum RawTlsPlan {
    Client(RawTlsClientPlan),
    Server(RawTlsServerPlan),
}

/// Configured protocol version range for ordinary TLS.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TlsVersions {
    Tls12,
    Tls13,
    Tls12And13,
}

/// TLS version and resumption settings understood by the raw backend.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RawTlsOptions {
    pub versions: TlsVersions,
    pub session_tickets: bool,
}

impl RawTlsOptions {
    pub(crate) const fn compatibility() -> Self {
        Self { versions: TlsVersions::Tls13, session_tickets: false }
    }
}

/// Kernel TLS (`AF_KTLS`) offload direction toggles (`tx` / `rx`).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct KtlsPlan {
    pub tx: bool,
    pub rx: bool,
}

impl KtlsPlan {
    #[must_use]
    pub const fn is_enabled(self) -> bool {
        self.tx || self.rx
    }
}

/// Validated TLS key-exchange groups supported by native client and server TLS plans.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum TlsKeyExchangeGroup {
    SecP384r1MLKEM1024,
    X25519MLKEM768,
    SecP256r1MLKEM768,
    Mlkem1024,
    Mlkem768,
    P521,
    P384,
    X25519,
    P256,
}

impl TlsKeyExchangeGroup {
    /// Parses a native JSON `keyExchangeGroups` entry.
    #[must_use]
    pub fn parse(token: &str) -> Option<Self> {
        match token {
            "SecP384r1MLKEM1024" | "secp384r1MLKEM1024" => Some(Self::SecP384r1MLKEM1024),
            "X25519MLKEM768" => Some(Self::X25519MLKEM768),
            "SecP256r1MLKEM768" | "secp256r1MLKEM768" => Some(Self::SecP256r1MLKEM768),
            "MLKEM1024" => Some(Self::Mlkem1024),
            "MLKEM768" => Some(Self::Mlkem768),
            "P521" | "secp521r1" => Some(Self::P521),
            "P384" | "secp384r1" => Some(Self::P384),
            "X25519" => Some(Self::X25519),
            "P256" | "secp256r1" => Some(Self::P256),
            _ => None,
        }
    }

    /// Returns whether this group is a TLS 1.3 post-quantum key exchange
    /// (covering all three hybrid PQ groups and both pure ML-KEM groups).
    #[must_use]
    pub const fn is_pq(self) -> bool {
        matches!(
            self,
            Self::SecP384r1MLKEM1024
                | Self::X25519MLKEM768
                | Self::SecP256r1MLKEM768
                | Self::Mlkem1024
                | Self::Mlkem768
        )
    }

    /// Returns whether this group is a pure (non-hybrid) ML-KEM key exchange.
    #[must_use]
    pub const fn is_pure_pq(self) -> bool {
        matches!(self, Self::Mlkem1024 | Self::Mlkem768)
    }

    /// Cryptographic security tier used by `keyExchangePreference: "preferStrongerTier"`:
    /// Tier 3 = PQ (all 5 groups), Tier 2 = P-521 / P-384, Tier 1 = X25519 / P-256.
    #[must_use]
    pub const fn security_tier(self) -> u8 {
        match self {
            Self::SecP384r1MLKEM1024
            | Self::X25519MLKEM768
            | Self::SecP256r1MLKEM768
            | Self::Mlkem1024
            | Self::Mlkem768 => 3,
            Self::P521 | Self::P384 => 2,
            Self::X25519 | Self::P256 => 1,
        }
    }

    /// Returns whether this group meets the `>= P-384` strength bar for TLS 1.3
    /// strong initial key shares.
    #[must_use]
    pub const fn is_strong_tls13_group(self) -> bool {
        self.security_tier() >= 2
    }

    /// Returns whether this group is in the 9-group modern Randomized pool.
    #[must_use]
    pub const fn is_randomized_modern_pool(self) -> bool {
        true
    }

    /// Returns the TLS wire `NamedGroup` codepoint.
    #[must_use]
    pub const fn wire_code(self) -> u16 {
        match self {
            Self::SecP384r1MLKEM1024 => 0x11ed,
            Self::X25519MLKEM768 => 0x11ec,
            Self::SecP256r1MLKEM768 => 0x11eb,
            Self::Mlkem1024 => 0x0202,
            Self::Mlkem768 => 0x0201,
            Self::P521 => 0x0019,
            Self::P384 => 0x0018,
            Self::X25519 => 0x001d,
            Self::P256 => 0x0017,
        }
    }
}

/// Server TLS 1.3 key-exchange selection policy (`security.settings.keyExchangePreference`).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum TlsKeyExchangePreference {
    /// Prefer an already-offered `key_share` in server order (0-HRR); HRR only if none offered.
    #[default]
    OfferedKeyShare,
    /// Accept 0-HRR within the highest mutually reachable security tier; HRR to upgrade tiers.
    PreferStrongerTier,
    /// Strictly select the first mutually supported group in server order (HRR if unoffered).
    ServerOrder,
}

impl TlsKeyExchangePreference {
    /// Parses a native JSON `keyExchangePreference` value.
    #[must_use]
    pub fn parse(token: &str) -> Option<Self> {
        match token {
            "offeredKeyShare" => Some(Self::OfferedKeyShare),
            "preferStrongerTier" => Some(Self::PreferStrongerTier),
            "serverOrder" => Some(Self::ServerOrder),
            _ => None,
        }
    }
}

/// Validated IANA TLS 1.2 cipher suites supported by the client TLS backend.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum Tls12CipherSuite {
    TlsEcdheEcdsaWithAes128GcmSha256,
    TlsEcdheEcdsaWithAes256GcmSha384,
    TlsEcdheEcdsaWithChacha20Poly1305Sha256,
    TlsEcdheRsaWithAes128GcmSha256,
    TlsEcdheRsaWithAes256GcmSha384,
    TlsEcdheRsaWithChacha20Poly1305Sha256,
    TlsEcdheEcdsaWithAes128CbcSha,
    TlsEcdheRsaWithAes128CbcSha,
    TlsEcdheEcdsaWithAes256CbcSha,
    TlsEcdheRsaWithAes256CbcSha,
    TlsRsaWithAes128GcmSha256,
    TlsRsaWithAes256GcmSha384,
    TlsRsaWithAes128CbcSha,
    TlsRsaWithAes256CbcSha,
    TlsEcdheRsaWith3desEdeCbcSha,
    TlsRsaWith3desEdeCbcSha,
}

impl Tls12CipherSuite {
    /// Parses a standard IANA TLS 1.2 cipher suite name.
    #[must_use]
    pub fn parse_iana(token: &str) -> Option<Self> {
        match token {
            "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256" => {
                Some(Self::TlsEcdheEcdsaWithAes128GcmSha256)
            }
            "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384" => {
                Some(Self::TlsEcdheEcdsaWithAes256GcmSha384)
            }
            "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256" => {
                Some(Self::TlsEcdheEcdsaWithChacha20Poly1305Sha256)
            }
            "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256" => Some(Self::TlsEcdheRsaWithAes128GcmSha256),
            "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384" => Some(Self::TlsEcdheRsaWithAes256GcmSha384),
            "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256" => {
                Some(Self::TlsEcdheRsaWithChacha20Poly1305Sha256)
            }
            "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA" => Some(Self::TlsEcdheEcdsaWithAes128CbcSha),
            "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA" => Some(Self::TlsEcdheRsaWithAes128CbcSha),
            "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA" => Some(Self::TlsEcdheEcdsaWithAes256CbcSha),
            "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA" => Some(Self::TlsEcdheRsaWithAes256CbcSha),
            "TLS_RSA_WITH_AES_128_GCM_SHA256" => Some(Self::TlsRsaWithAes128GcmSha256),
            "TLS_RSA_WITH_AES_256_GCM_SHA384" => Some(Self::TlsRsaWithAes256GcmSha384),
            "TLS_RSA_WITH_AES_128_CBC_SHA" => Some(Self::TlsRsaWithAes128CbcSha),
            "TLS_RSA_WITH_AES_256_CBC_SHA" => Some(Self::TlsRsaWithAes256CbcSha),
            "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA" => Some(Self::TlsEcdheRsaWith3desEdeCbcSha),
            "TLS_RSA_WITH_3DES_EDE_CBC_SHA" => Some(Self::TlsRsaWith3desEdeCbcSha),
            _ => None,
        }
    }

    /// Returns whether this suite is a modern TLS 1.2 `ECDHE-*` AEAD suite
    /// (excluding CBC-SHA1, static RSA, and 3DES).
    #[must_use]
    pub const fn is_modern_ecdhe_aead(self) -> bool {
        matches!(
            self,
            Self::TlsEcdheEcdsaWithAes128GcmSha256
                | Self::TlsEcdheEcdsaWithAes256GcmSha384
                | Self::TlsEcdheEcdsaWithChacha20Poly1305Sha256
                | Self::TlsEcdheRsaWithAes128GcmSha256
                | Self::TlsEcdheRsaWithAes256GcmSha384
                | Self::TlsEcdheRsaWithChacha20Poly1305Sha256
        )
    }

    /// Returns the TLS wire 16-bit cipher suite codepoint.
    #[must_use]
    pub const fn wire_code(self) -> u16 {
        match self {
            Self::TlsEcdheEcdsaWithAes128GcmSha256 => 0xc02b,
            Self::TlsEcdheEcdsaWithAes256GcmSha384 => 0xc02c,
            Self::TlsEcdheEcdsaWithChacha20Poly1305Sha256 => 0xcca9,
            Self::TlsEcdheRsaWithAes128GcmSha256 => 0xc02f,
            Self::TlsEcdheRsaWithAes256GcmSha384 => 0xc030,
            Self::TlsEcdheRsaWithChacha20Poly1305Sha256 => 0xcca8,
            Self::TlsEcdheEcdsaWithAes128CbcSha => 0xc009,
            Self::TlsEcdheRsaWithAes128CbcSha => 0xc013,
            Self::TlsEcdheEcdsaWithAes256CbcSha => 0xc00a,
            Self::TlsEcdheRsaWithAes256CbcSha => 0xc014,
            Self::TlsRsaWithAes128GcmSha256 => 0x009c,
            Self::TlsRsaWithAes256GcmSha384 => 0x009d,
            Self::TlsRsaWithAes128CbcSha => 0x002f,
            Self::TlsRsaWithAes256CbcSha => 0x0035,
            Self::TlsEcdheRsaWith3desEdeCbcSha => 0xc012,
            Self::TlsRsaWith3desEdeCbcSha => 0x000a,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct RawTlsClientFlags(u8);

impl RawTlsClientFlags {
    const TRUST_AUTO_RELOAD: u8 = 1 << 0;
    const INSECURE: u8 = 1 << 1;
    const DISABLE_SNI: u8 = 1 << 2;
    const FINGERPRINT_HTTP1_ONLY: u8 = 1 << 3;
    const DISABLE_PQ_KEY_EXCHANGE: u8 = 1 << 4;

    const fn has(self, bit: u8) -> bool {
        (self.0 & bit) != 0
    }

    const fn set(&mut self, bit: u8, enabled: bool) {
        if enabled {
            self.0 |= bit;
        } else {
            self.0 &= !bit;
        }
    }
}

/// Raw TLS client identity and explicit replacement roots. No verification bypass.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RawTlsClientPlan {
    server_name: Box<str>,
    alpn: Box<[Box<str>]>,
    root_certificates: Option<Box<[Box<str>]>>,
    client_cert: Option<Arc<StaticTlsMaterial>>,
    verify_server_names: Option<Box<[Box<str>]>>,
    trust: Option<RemoteTlsTrustExpr>,
    fingerprint: Option<BrowserFingerprint>,
    key_exchange_groups: Option<Box<[TlsKeyExchangeGroup]>>,
    tls12_cipher_suites: Option<Box<[Tls12CipherSuite]>>,
    options: RawTlsOptions,
    ech: Option<ClientEchPlan>,
    ktls: KtlsPlan,
    key_log_file: Option<Box<str>>,
    flags: RawTlsClientFlags,
}

impl RawTlsClientPlan {
    #[must_use]
    pub const fn options(&self) -> RawTlsOptions {
        self.options
    }

    /// Whether post-quantum hybrid key exchange groups are stripped.
    #[must_use]
    pub const fn disable_pq_key_exchange(&self) -> bool {
        self.flags.has(RawTlsClientFlags::DISABLE_PQ_KEY_EXCHANGE)
    }

    /// Explicit client key-exchange group preference override, if configured.
    #[must_use]
    pub fn key_exchange_groups(&self) -> Option<&[TlsKeyExchangeGroup]> {
        self.key_exchange_groups.as_deref()
    }

    /// Explicit TLS 1.2 IANA cipher suite override, if configured.
    #[must_use]
    pub fn tls12_cipher_suites(&self) -> Option<&[Tls12CipherSuite]> {
        self.tls12_cipher_suites.as_deref()
    }

    #[must_use]
    pub const fn fingerprint(&self) -> Option<BrowserFingerprint> {
        self.fingerprint
    }

    /// The raw HTTP/1.1, WebSocket and `HTTPUpgrade` browser handshake adapters replace
    /// the template ALPN with a single HTTP/1.1 offer. Go uses [`Self::alpn`]
    /// directly, including an empty offer for raw TLS and exactly h2 for gRPC.
    #[must_use]
    pub const fn fingerprint_http1_only(&self) -> bool {
        self.flags.has(RawTlsClientFlags::FINGERPRINT_HTTP1_ONLY)
    }

    #[must_use]
    pub fn server_name(&self) -> &str {
        &self.server_name
    }
    #[must_use]
    pub fn alpn(&self) -> &[Box<str>] {
        &self.alpn
    }
    /// Absent uses builtin `WebPKI` roots (or `general.trust`); present replaces them completely.
    #[must_use]
    pub fn root_certificates(&self) -> Option<&[Box<str>]> {
        self.root_certificates.as_deref()
    }

    /// Whether explicit `rootCertificates` CA files should hot-reload on disk changes.
    #[must_use]
    pub const fn trust_auto_reload(&self) -> bool {
        self.flags.has(RawTlsClientFlags::TRUST_AUTO_RELOAD)
    }

    /// Optional mTLS client certificate/key material presented to the remote server.
    #[must_use]
    pub fn client_cert(&self) -> Option<&Arc<StaticTlsMaterial>> {
        self.client_cert.as_ref()
    }

    /// Whether certificate chain and hostname verification is explicitly disabled.
    #[must_use]
    pub const fn insecure(&self) -> bool {
        self.flags.has(RawTlsClientFlags::INSECURE)
    }

    /// Whether the TLS `ClientHello` omits the SNI extension on the wire.
    #[must_use]
    pub const fn disable_sni(&self) -> bool {
        self.flags.has(RawTlsClientFlags::DISABLE_SNI)
    }

    /// Optional hostname overrides verified against the peer certificate SAN instead of `server_name`.
    #[must_use]
    pub fn verify_server_names(&self) -> Option<&[Box<str>]> {
        self.verify_server_names.as_deref()
    }

    /// Unified native TLS trust expression tree, if configured.
    #[must_use]
    pub const fn trust(&self) -> Option<&RemoteTlsTrustExpr> {
        self.trust.as_ref()
    }

    /// Optional client ECH policy, static/dynamic config source, and outer ALPN.
    #[must_use]
    pub const fn ech(&self) -> Option<&ClientEchPlan> {
        self.ech.as_ref()
    }

    #[must_use]
    pub const fn ktls(&self) -> KtlsPlan {
        self.ktls
    }

    #[must_use]
    pub fn key_log_file(&self) -> Option<&str> {
        self.key_log_file.as_deref()
    }

    /// Mutable access for resolving dynamic ECH `domainResolver` references in post-parse linking.
    pub(crate) fn set_ech_domain_resolver(&mut self, id: DnsResolverId) {
        if let Some(ech) = self.ech.as_mut()
            && let ClientEchSource::DynamicDns { domain_resolver, .. } = &mut ech.source
        {
            *domain_resolver = Some(id);
        }
    }
}

/// One configured certificate source in a server TLS listener's `certificates[]`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ServerCertEntryPlan {
    Static {
        material: Arc<StaticTlsMaterial>,
        ocsp_stapling: bool,
    },
    ProviderRef {
        tag: Box<str>,
    },
}

/// Multi-certificate server TLS identity and negotiation settings, loaded at prepare.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RawTlsServerPlan {
    alpn: Box<[Box<str>]>,
    entries: Box<[ServerCertEntryPlan]>,
    inplace_acme_tags: Box<[Box<str>]>,
    options: RawTlsOptions,
    client_auth: Option<Arc<TlsClientAuthPlan>>,
    reject_unknown_sni: bool,
    tls12_cipher_suites: Option<Box<[Tls12CipherSuite]>>,
    key_exchange_groups: Option<Box<[TlsKeyExchangeGroup]>>,
    key_exchange_preference: TlsKeyExchangePreference,
    ech: Option<Arc<ServerEchPlan>>,
    ktls: KtlsPlan,
    key_log_file: Option<Box<str>>,
}

/// Client certificate authentication for a prepared TLS listener.
#[derive(Debug, Eq, PartialEq)]
pub struct TlsClientAuthPlan {
    pub required: bool,
    pub trust: Option<TlsClientTrust>,
    pub auto_reload: bool,
}

/// Static trust expressions for presented TLS client certificates.
#[derive(Debug, Eq, PartialEq)]
pub enum TlsClientTrust {
    CaCertificates(Box<[TlsMaterial]>),
    CaDirectories(Box<[Box<str>]>),
    PinnedCertificate(Box<[[u8; 32]]>),
    PinnedCaCertificate(Box<[[u8; 32]]>),
    PinnedPublicKey(Box<[[u8; 32]]>),
    All(Box<[Self]>),
    Any(Box<[Self]>),
    Not(Box<Self>),
}

/// One PEM source from a static TLS configuration.
#[derive(Clone, Eq, PartialEq)]
pub enum TlsMaterial {
    File(Box<str>),
    Inline(Zeroizing<String>),
}

impl fmt::Debug for TlsMaterial {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::File(_) => "TlsMaterial::File",
            Self::Inline(_) => "TlsMaterial::Inline([redacted])",
        })
    }
}

/// An immutable certificate/key pair, shared across configuration references.
#[derive(Debug, Eq, PartialEq)]
pub struct StaticTlsMaterial {
    certificate: TlsMaterial,
    key: TlsMaterial,
    auto_reload: bool,
}

impl StaticTlsMaterial {
    pub(crate) const fn new(certificate: TlsMaterial, key: TlsMaterial) -> Self {
        Self {
            certificate,
            key,
            auto_reload: false,
        }
    }

    pub(crate) const fn with_auto_reload(mut self, auto_reload: bool) -> Self {
        self.auto_reload = auto_reload;
        self
    }

    #[must_use]
    pub const fn auto_reload(&self) -> bool {
        self.auto_reload
    }

    #[must_use]
    pub const fn certificate(&self) -> &TlsMaterial {
        &self.certificate
    }

    #[must_use]
    pub const fn key(&self) -> &TlsMaterial {
        &self.key
    }
}

impl RawTlsServerPlan {
    pub(crate) fn with_client_auth(mut self, client_auth: Option<TlsClientAuthPlan>) -> Self {
        self.client_auth = client_auth.map(Arc::new);
        self
    }

    #[must_use]
    pub const fn reject_unknown_sni(&self) -> bool {
        self.reject_unknown_sni
    }

    #[must_use]
    pub fn client_auth(&self) -> Option<&TlsClientAuthPlan> {
        self.client_auth.as_deref()
    }

    #[must_use]
    pub fn client_auth_arc(&self) -> Option<&Arc<TlsClientAuthPlan>> {
        self.client_auth.as_ref()
    }

    #[must_use]
    pub const fn options(&self) -> RawTlsOptions {
        self.options
    }

    #[must_use]
    pub fn alpn(&self) -> &[Box<str>] {
        &self.alpn
    }

    #[must_use]
    pub fn entries(&self) -> &[ServerCertEntryPlan] {
        &self.entries
    }

    #[must_use]
    pub fn inplace_acme_tags(&self) -> &[Box<str>] {
        &self.inplace_acme_tags
    }

    #[must_use]
    pub fn first_static_material(&self) -> Option<&Arc<StaticTlsMaterial>> {
        self.entries.iter().find_map(|entry| match entry {
            ServerCertEntryPlan::Static { material, .. } => Some(material),
            ServerCertEntryPlan::ProviderRef { .. } => None,
        })
    }

    #[must_use]
    pub fn certificate_file(&self) -> &str {
        match self.first_static_material().map(|m| m.certificate()) {
            Some(TlsMaterial::File(path)) => path,
            _ => "",
        }
    }

    #[must_use]
    pub fn key_file(&self) -> &str {
        match self.first_static_material().map(|m| m.key()) {
            Some(TlsMaterial::File(path)) => path,
            _ => "",
        }
    }

    #[must_use]
    pub fn tls12_cipher_suites(&self) -> Option<&[Tls12CipherSuite]> {
        self.tls12_cipher_suites.as_deref()
    }

    #[must_use]
    pub fn key_exchange_groups(&self) -> Option<&[TlsKeyExchangeGroup]> {
        self.key_exchange_groups.as_deref()
    }

    #[must_use]
    pub const fn key_exchange_preference(&self) -> TlsKeyExchangePreference {
        self.key_exchange_preference
    }

    #[must_use]
    pub fn ech(&self) -> Option<&ServerEchPlan> {
        self.ech.as_deref()
    }

    #[must_use]
    pub fn ech_arc(&self) -> Option<&Arc<ServerEchPlan>> {
        self.ech.as_ref()
    }

    #[must_use]
    pub const fn ktls(&self) -> KtlsPlan {
        self.ktls
    }

    pub(crate) fn clear_ktls(&mut self) -> bool {
        let was_enabled = self.ktls.is_enabled();
        self.ktls = KtlsPlan::default();
        was_enabled
    }

    #[must_use]
    pub fn key_log_file(&self) -> Option<&str> {
        self.key_log_file.as_deref()
    }
}

impl TlsPlan {
    pub(crate) fn with_raw_options(mut self, options: RawTlsOptions) -> Self {
        match self.raw.as_mut() {
            Some(RawTlsPlan::Server(plan)) => plan.options = options,
            Some(RawTlsPlan::Client(plan)) => plan.options = options,
            None => {}
        }
        self
    }

    pub(crate) fn set_raw_versions(&mut self, versions: TlsVersions) {
        match self.raw.as_mut() {
            Some(RawTlsPlan::Server(plan)) => plan.options.versions = versions,
            Some(RawTlsPlan::Client(plan)) => plan.options.versions = versions,
            None => {}
        }
    }

    pub(crate) fn raw_versions(&self) -> Option<TlsVersions> {
        match self.raw.as_ref() {
            Some(RawTlsPlan::Server(plan)) => Some(plan.options.versions),
            Some(RawTlsPlan::Client(plan)) => Some(plan.options.versions),
            None => None,
        }
    }

    pub(crate) fn with_client_auth(mut self, client_auth: Option<TlsClientAuthPlan>) -> Self {
        if let Some(RawTlsPlan::Server(plan)) = self.raw.as_mut() {
            plan.client_auth = client_auth.map(Arc::new);
        }
        self
    }

    pub(crate) fn with_reject_unknown_sni(mut self, reject: bool) -> Self {
        if let Some(RawTlsPlan::Server(plan)) = self.raw.as_mut() {
            plan.reject_unknown_sni = reject;
        }
        self
    }

    pub(crate) fn with_live_client_options(
        mut self,
        trust_auto_reload: bool,
        client_cert: Option<Arc<StaticTlsMaterial>>,
    ) -> Self {
        if let Some(RawTlsPlan::Client(plan)) = self.raw.as_mut() {
            plan.flags
                .set(RawTlsClientFlags::TRUST_AUTO_RELOAD, trust_auto_reload);
            plan.client_cert = client_cert;
        }
        self
    }

    pub(crate) fn with_client_verification(
        mut self,
        insecure: bool,
        disable_sni: bool,
        verify_server_names: Option<Box<[Box<str>]>>,
        trust: Option<RemoteTlsTrustExpr>,
    ) -> Self {
        if let Some(RawTlsPlan::Client(plan)) = self.raw.as_mut() {
            plan.flags.set(RawTlsClientFlags::INSECURE, insecure);
            plan.flags.set(RawTlsClientFlags::DISABLE_SNI, disable_sni);
            plan.verify_server_names = verify_server_names;
            plan.trust = trust;
        }
        self
    }

    pub(crate) fn native_client(
        server_name: Box<str>,
        alpn: Box<[Box<str>]>,
        fingerprint: Option<BrowserFingerprint>,
    ) -> Self {
        let server_name_opt = (!server_name.is_empty()).then(|| server_name.clone());
        let mut flags = RawTlsClientFlags::default();
        flags.set(
            RawTlsClientFlags::FINGERPRINT_HTTP1_ONLY,
            matches!(alpn.as_ref(), [single] if single.as_ref() == HTTP1_ALPN),
        );
        let raw = RawTlsPlan::Client(RawTlsClientPlan {
            server_name,
            alpn: alpn.clone(),
            root_certificates: None,
            client_cert: None,
            verify_server_names: None,
            trust: None,
            fingerprint,
            key_exchange_groups: None,
            tls12_cipher_suites: None,
            options: RawTlsOptions::compatibility(),
            ech: None,
            ktls: KtlsPlan::default(),
            key_log_file: None,
            flags,
        });
        Self {
            server_name: server_name_opt,
            alpn,
            capabilities: Box::new([]),
            fingerprint,
            raw: Some(raw),
        }
    }

    pub(crate) fn with_client_ech(mut self, ech: Option<ClientEchPlan>) -> Self {
        if let Some(RawTlsPlan::Client(plan)) = self.raw.as_mut() {
            plan.ech = ech;
        }
        self
    }

    pub(crate) fn with_client_hello_overrides(
        mut self,
        disable_pq_key_exchange: bool,
        key_exchange_groups: Option<Box<[TlsKeyExchangeGroup]>>,
        tls12_cipher_suites: Option<Box<[Tls12CipherSuite]>>,
    ) -> Self {
        if let Some(RawTlsPlan::Client(plan)) = self.raw.as_mut() {
            plan.flags.set(
                RawTlsClientFlags::DISABLE_PQ_KEY_EXCHANGE,
                disable_pq_key_exchange,
            );
            plan.key_exchange_groups = key_exchange_groups;
            plan.tls12_cipher_suites = tls12_cipher_suites;
        }
        self
    }

    pub(crate) fn with_client_ktls(mut self, ktls: KtlsPlan) -> Self {
        if let Some(RawTlsPlan::Client(plan)) = self.raw.as_mut() {
            plan.ktls = ktls;
        }
        self
    }

    pub(crate) fn with_client_key_log_file(mut self, key_log_file: Option<Box<str>>) -> Self {
        if let Some(RawTlsPlan::Client(plan)) = self.raw.as_mut() {
            plan.key_log_file = key_log_file;
        }
        self
    }

    pub(crate) fn with_server_crypto_overrides(
        mut self,
        key_exchange_groups: Option<Box<[TlsKeyExchangeGroup]>>,
        tls12_cipher_suites: Option<Box<[Tls12CipherSuite]>>,
        key_exchange_preference: TlsKeyExchangePreference,
    ) -> Self {
        if let Some(RawTlsPlan::Server(plan)) = self.raw.as_mut() {
            plan.key_exchange_groups = key_exchange_groups;
            plan.tls12_cipher_suites = tls12_cipher_suites;
            plan.key_exchange_preference = key_exchange_preference;
        }
        self
    }

    pub(crate) fn with_server_ech(mut self, ech: Option<ServerEchPlan>) -> Self {
        if let Some(RawTlsPlan::Server(plan)) = self.raw.as_mut() {
            plan.ech = ech.map(Arc::new);
        }
        self
    }

    pub(crate) fn with_server_ktls(mut self, ktls: KtlsPlan) -> Self {
        if let Some(RawTlsPlan::Server(plan)) = self.raw.as_mut() {
            plan.ktls = ktls;
        }
        self
    }

    pub(crate) fn with_server_key_log_file(mut self, key_log_file: Option<Box<str>>) -> Self {
        if let Some(RawTlsPlan::Server(plan)) = self.raw.as_mut() {
            plan.key_log_file = key_log_file;
        }
        self
    }

    pub(crate) fn clear_server_ktls(&mut self) -> bool {
        if let Some(RawTlsPlan::Server(plan)) = self.raw.as_mut() {
            return plan.clear_ktls();
        }
        false
    }

    pub(crate) fn native_server_entries(
        alpn: Box<[Box<str>]>,
        entries: Box<[ServerCertEntryPlan]>,
        inplace_acme_tags: Box<[Box<str>]>,
    ) -> Self {
        Self {
            server_name: None,
            alpn: alpn.clone(),
            capabilities: Box::new([]),
            fingerprint: None,
            raw: Some(RawTlsPlan::Server(RawTlsServerPlan {
                alpn,
                entries,
                inplace_acme_tags,
                options: RawTlsOptions::compatibility(),
                client_auth: None,
                reject_unknown_sni: false,
                tls12_cipher_suites: None,
                key_exchange_groups: None,
                key_exchange_preference: TlsKeyExchangePreference::OfferedKeyShare,
                ech: None,
                ktls: KtlsPlan::default(),
                key_log_file: None,
            })),
        }
    }

    #[cfg(feature = "experimental-h3")]
    pub(crate) fn with_h3_capability(mut self) -> Self {
        self.capabilities = Box::new([AlpnCapability::H3Experimental]);
        self
    }
    #[must_use]
    pub const fn fingerprint(&self) -> Option<BrowserFingerprint> {
        self.fingerprint
    }

    #[must_use]
    pub fn raw_client(&self) -> Option<&RawTlsClientPlan> {
        match &self.raw {
            Some(RawTlsPlan::Client(plan)) => Some(plan),
            _ => None,
        }
    }

    #[must_use]
    pub fn raw_server(&self) -> Option<&RawTlsServerPlan> {
        match &self.raw {
            Some(RawTlsPlan::Server(plan)) => Some(plan),
            _ => None,
        }
    }
    #[must_use]
    pub fn server_name(&self) -> Option<&str> {
        self.server_name.as_deref()
    }

    #[must_use]
    pub fn alpn(&self) -> &[Box<str>] {
        &self.alpn
    }

    /// One capability per `alpn` entry, in the same order.
    #[must_use]
    pub fn alpn_capabilities(&self) -> &[AlpnCapability] {
        &self.capabilities
    }

    /// Whether the plan declares H3 support. Requires `experimental-h3`.
    #[must_use]
    pub fn has_h3_capability(&self) -> bool {
        self.capabilities
            .iter()
            .any(|capability| is_h3_capability(*capability))
    }

    /// Consumes this plan to build an H3 outbound skeleton.
    ///
    /// The H3 outbound sink uses the fixed QUIC TLS settings below.
    /// The server name is required, ALPN is exactly `h3`, and both sides disable 0-RTT.
    ///
    /// # Errors
    ///
    /// Returns `ConfigErrorKind::InvalidValue` if the plan lacks H3 support.
    /// QUIC TLS verification requires an explicit `serverName`. Omitting it returns
    /// `ConfigErrorKind::MissingField`.
    #[cfg(feature = "experimental-h3")]
    pub fn into_h3_outbound(self) -> Result<H3OutboundSkeleton, ConfigError> {
        if !self.has_h3_capability() {
            return Err(ConfigError::new(
                "$.alpn".to_owned(),
                ConfigErrorKind::InvalidValue {
                    reason: "H3 outbound requires the h3 ALPN capability",
                },
            ));
        }
        let allow_empty_sni = self.raw_client().is_some_and(|c| {
            c.disable_sni() || c.insecure() || c.verify_server_names().is_some()
        });
        let server_name = match self.server_name {
            Some(name) => name,
            None if allow_empty_sni => Box::default(),
            None => {
                return Err(ConfigError::new(
                    "$.serverName".to_owned(),
                    ConfigErrorKind::MissingField {
                        field: "serverName".to_owned(),
                    },
                ));
            }
        };
        Ok(H3OutboundSkeleton {
            server_name,
            alpn: H3_ALPN.into(),
            early_data: false,
        })
    }
}

/// Fixed H3 outbound settings for QUIC TLS over UDP with `experimental-h3`.
/// Both directions disable 0-RTT.
#[cfg(feature = "experimental-h3")]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct H3OutboundSkeleton {
    server_name: Box<str>,
    alpn: Box<str>,
    early_data: bool,
}

#[cfg(feature = "experimental-h3")]
impl H3OutboundSkeleton {
    /// Server name for QUIC TLS verification.
    #[must_use]
    pub fn server_name(&self) -> &str {
        &self.server_name
    }

    /// Outbound ALPN, always `h3`.
    #[must_use]
    pub fn alpn(&self) -> &str {
        &self.alpn
    }

    /// Whether 0-RTT is enabled. Always `false` in both directions.
    #[must_use]
    pub fn early_data(&self) -> bool {
        self.early_data
    }
}

pub(crate) fn parse_raw_alpn_value(
    value: Option<Value>,
    path: &str,
) -> Result<Box<[Box<str>]>, ConfigError> {
    let values = match value {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(values)) if values.len() <= 16 => values,
        _ => {
            return Err(raw_invalid(
                path.to_owned(),
                "raw TLS ALPN requires at most 16 labels",
            ));
        }
    };
    let mut protocols: Vec<Box<str>> = Vec::with_capacity(values.len());
    for (index, value) in values.into_iter().enumerate() {
        let Value::String(protocol) = value else {
            return Err(raw_invalid(
                format!("{path}[{index}]"),
                "ALPN label must be a string",
            ));
        };
        if protocol.is_empty()
            || protocol.len() > 255
            || protocols.iter().any(|p| p.as_ref() == protocol)
        {
            return Err(raw_invalid(
                format!("{path}[{index}]"),
                "ALPN labels must be unique and contain 1..255 bytes",
            ));
        }
        protocols.push(protocol.into_boxed_str());
    }
    Ok(protocols.into_boxed_slice())
}

// Lexical validation only: the host must supply local files. Drive mappings,
// mounts and reparse targets cannot be proven local from path syntax alone.
pub(crate) fn supported_material_os_path(path: &std::path::Path) -> bool {
    let base_ok = !path.as_os_str().as_encoded_bytes().contains(&0) && path.is_absolute();
    #[cfg(windows)]
    {
        use std::path::{Component, Prefix};
        base_ok
            && matches!(path.components().next(), Some(Component::Prefix(prefix))
                if matches!(prefix.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_)))
    }
    #[cfg(not(windows))]
    {
        base_ok
    }
}

pub(crate) fn supported_material_path(value: &str) -> bool {
    supported_material_os_path(std::path::Path::new(value))
}

fn raw_invalid(path: String, reason: &'static str) -> ConfigError {
    ConfigError::new(path, ConfigErrorKind::InvalidValue { reason })
}

#[cfg(test)]
#[path = "unit_tests/tls_tests.rs"]
mod tests;
