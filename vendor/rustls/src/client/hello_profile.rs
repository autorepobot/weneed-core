//! Closed TCP ClientHello profiles from pinned uTLS, stock Go 1.26.8,
//! and C 223 per-connection CSPRNG randomization.
//!
//! Legacy advertisements do not add legacy cipher implementations or
//! delegated credentials to rustls. Chrome133, Firefox148, Golang1_26_8 and
//! Randomized can be combined with a real ECH configuration (C 226 route B):
//! the profile shapes `ClientHelloOuter`, and [`EchInnerPolicy`] describes how
//! the matching `ClientHelloInner` and its `ech_outer_extensions` are derived.
use alloc::boxed::Box;
use alloc::format;
use alloc::vec;
use alloc::vec::Vec;

use pki_types::ServerName;

use super::client_conn::{ClientConfig, ClientHelloProfile};
use super::ech::EchMode;
use crate::common_state::Protocol;
use crate::crypto::{ActiveKeyExchange, SecureRandom};
use crate::enums::{
    CertificateCompressionAlgorithm, CipherSuite, ProtocolVersion, SignatureScheme,
};
use crate::error::Error;
use crate::msgs::base::{PayloadU16, PayloadU8};
use crate::msgs::enums::{ExtensionType, HpkeAead, HpkeKdf, NamedGroup};
use crate::msgs::handshake::{
    ClientExtensionEncodingPlan, ClientExtensions, ClientExtensionsInput, ClientSessionTicket,
    EncryptedClientHello, EncryptedClientHelloOuter, HpkeSymmetricCipherSuite, KeyShareEntry,
    PskKeyExchangeModes, SupportedEcPointFormats,
};

const CHROME_ECH_PAYLOAD_LENGTHS: [usize; 4] = [144, 176, 208, 240];

/// ALPS (`0x44cd`) body advertising `["h2"]`, as sent by Chrome 133 / uTLS.
const ALPS_H2: [u8; 5] = [0, 3, 2, b'h', b'2'];

/// Firefox 148 `record_size_limit` advertisement (2^14 + 1, RFC 8449 TLS 1.3).
const FIREFOX_RECORD_SIZE_LIMIT: u16 = 0x4001;

/// The Go 1.26.8 `clientHelloMsg.marshalMsg` contiguous block that is
/// compressed into `ech_outer_extensions` for `ClientHelloInner`.
const GO_ECH_COMPRESSIBLE: [ExtensionType; 8] = [
    ExtensionType::StatusRequest,
    ExtensionType::EllipticCurves,
    ExtensionType::SignatureAlgorithms,
    ExtensionType::SignatureAlgorithmsCert,
    ExtensionType::ALProtocolNegotiation,
    ExtensionType::SupportedVersions,
    ExtensionType::Cookie,
    ExtensionType::KeyShare,
];

/// Chromium 122+ (`alpn_protos ∩ application_settings`): ALPS(h2) is only
/// offered when TLS 1.3 is enabled and the final ALPN offer contains `h2`.
fn alpn_offers_h2(protocols: Option<&[crate::msgs::handshake::ProtocolName]>) -> bool {
    protocols
        .unwrap_or_default()
        .iter()
        .any(|p| p.as_ref() == b"h2")
}

/// How a profile derives the inner `application_settings` (`0x44cd`) extension.
#[derive(Debug)]
pub(super) enum EchInnerAlps {
    /// Profile never sends ALPS.
    None,
    /// Fixed TCP Chrome/Randomized ALPS(`["h2"]`), offered only when inner ALPN contains `h2`.
    H2(Vec<u8>),
    /// Chrome-over-QUIC ALPS mirroring the inner hello's non-empty ALPN list.
    MirrorAlpn,
}

/// Encodes a non-empty ALPN protocol list into the wire body of ALPS (`0x44cd`).
fn encode_alps_protocols(protocols: &[crate::msgs::handshake::ProtocolName]) -> Option<Vec<u8>> {
    if protocols.is_empty() {
        return None;
    }
    let body_len: usize = protocols.iter().map(|p| 1 + p.as_ref().len()).sum();
    let total = u16::try_from(body_len).ok()?;
    let mut out = Vec::with_capacity(2 + body_len);
    out.extend_from_slice(&total.to_be_bytes());
    for proto in protocols {
        let bytes = proto.as_ref();
        let len = u8::try_from(bytes.len()).ok()?;
        out.push(len);
        out.extend_from_slice(bytes);
    }
    Some(out)
}

/// How a closed profile derives `ClientHelloInner` from its
/// `ClientHelloOuter` when real ECH is configured (RFC 9849 §5.1).
#[derive(Debug)]
pub(super) struct EchInnerPolicy {
    /// NSS writes the inner `encrypted_client_hello` marker first.
    pub(super) ech_marker_first: bool,
    /// Go only compresses its contiguous `GO_ECH_COMPRESSIBLE` block; the
    /// other profiles compress every outer extension with an identical
    /// inner value (BoringSSL / NSS behaviour).
    pub(super) compress_go_block_only: bool,
    /// Raw `supported_versions` body for `ClientHelloInner` when it differs
    /// from the outer (TLS 1.3 only); `None` reuses the outer value.
    pub(super) inner_supported_versions: Option<Vec<u8>>,
    /// ALPS policy offered by `ClientHelloInner`.
    pub(super) alps: EchInnerAlps,
    /// BoringSSL omits TLS 1.2 cipher suites from `ClientHelloInner`.
    pub(super) tls13_only_inner_cipher_suites: bool,
}

impl EchInnerPolicy {
    pub(super) fn compressible(&self, ext: ExtensionType) -> bool {
        if self.compress_go_block_only {
            return GO_ECH_COMPRESSIBLE.contains(&ext);
        }
        !matches!(
            ext,
            ExtensionType::ServerName
                | ExtensionType::EncryptedClientHello
                | ExtensionType::EncryptedClientHelloOuterExtensions
                | ExtensionType::PreSharedKey
                | ExtensionType::EarlyData
        )
    }

    pub(super) fn inner_alps(
        &self,
        inner_protocols: Option<&[crate::msgs::handshake::ProtocolName]>,
    ) -> Option<Vec<u8>> {
        match &self.alps {
            EchInnerAlps::None => None,
            EchInnerAlps::H2(body) => alpn_offers_h2(inner_protocols).then(|| body.clone()),
            EchInnerAlps::MirrorAlpn => inner_protocols.and_then(encode_alps_protocols),
        }
    }
}

const RANDOMIZED_TLS13_SUITES: [CipherSuite; 3] = [
    CipherSuite::TLS13_AES_128_GCM_SHA256,
    CipherSuite::TLS13_AES_256_GCM_SHA384,
    CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
];

const RANDOMIZED_TLS12_ECDSA_AEAD: [u16; 3] = [0xc02b, 0xc02c, 0xcca9];
const RANDOMIZED_TLS12_RSA_AEAD: [u16; 3] = [0xc02f, 0xc030, 0xcca8];

const RANDOMIZED_MODERN_PQ_GROUPS: [NamedGroup; 2] = [
    NamedGroup::X25519MLKEM768,
    NamedGroup::secp256r1MLKEM768,
];
const RANDOMIZED_MODERN_ECDHE_GROUPS: [NamedGroup; 4] = [
    NamedGroup::X25519,
    NamedGroup::secp256r1,
    NamedGroup::secp384r1,
    NamedGroup::secp521r1,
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

pub(super) struct ClientHelloProfileState {
    profile: ClientHelloProfile,
    is_quic: bool,
    grease_cipher_suite: Option<CipherSuite>,
    grease_group: Option<NamedGroup>,
    grease_version: Option<u16>,
    first_grease_extension: Option<ExtensionType>,
    second_grease_extension: Option<ExtensionType>,
    grease_key_share: bool,
    extension_order: Vec<ExtensionType>,
    grease_ech: Option<EncryptedClientHello>,
    random: &'static dyn SecureRandom,
    go_aes_gcm_preferred: bool,
    supports_tls12: bool,
    supports_tls13: bool,
    reuses_hybrid_component_group: Option<NamedGroup>,
    effective_named_groups: Option<Vec<NamedGroup>>,
    effective_cipher_suites: Option<Vec<CipherSuite>>,
    effective_signature_schemes: Option<Vec<SignatureScheme>>,
    effective_compression_algorithms: Option<Vec<CertificateCompressionAlgorithm>>,
    randomized_include_sct: bool,
    randomized_include_alps: bool,
    randomized_padding_len: usize,
    preferred_initial_group: Option<NamedGroup>,
    // Retain real exchanges until the server selects a share. Chrome/Safari
    // use independent X25519; Firefox reuses the hybrid and adds P-256.
    additional_key_shares: Vec<Box<dyn ActiveKeyExchange>>,
    /// A real ECH configuration owns the outer `encrypted_client_hello`.
    real_ech: bool,
}

impl ClientHelloProfileState {
    pub(super) fn new(
        profile: ClientHelloProfile,
        config: &ClientConfig,
        server_name: &ServerName<'_>,
        extra_exts: &ClientExtensionsInput<'_>,
        is_quic: bool,
        resuming_tls13_suite: Option<CipherSuite>,
    ) -> Result<Self, Error> {
        validate_profile(profile, config, server_name, extra_exts, is_quic)?;
        let random = config.provider.secure_random;
        let real_ech = matches!(config.ech_mode, Some(EchMode::Enable(_)));
        if is_quic && profile == ClientHelloProfile::Chrome133 {
            return build_chrome_quic_state(config, extra_exts, random, real_ech);
        }
        if profile == ClientHelloProfile::Randomized {
            return build_randomized_state(
                config,
                random,
                resuming_tls13_suite,
                real_ech,
            );
        }
        let supports_tls12 = config.supports_version(ProtocolVersion::TLSv1_2, Protocol::Tcp);
        let supports_tls13 = config.supports_version(ProtocolVersion::TLSv1_3, Protocol::Tcp);
        if profile == ClientHelloProfile::Golang1_26_8 {
            // Go has neither GREASE nor an independently generated fallback
            // exchange unless explicit overrides request classical/custom shares.
            // With ECH Go clones a TLS 1.3-only hello (handshake_client.go):
            // EMS, point formats and renegotiation_info are dropped and the
            // encrypted_client_hello extension is written right after SCT.
            let mut extension_order = extension_order(profile);
            if real_ech {
                let after_sct = extension_order
                    .iter()
                    .position(|ext| *ext == ExtensionType::SCT)
                    .map_or(extension_order.len(), |index| index + 1);
                extension_order.insert(after_sct, ExtensionType::EncryptedClientHello);
            }
            let mut state = Self {
                profile,
                is_quic: false,
                grease_cipher_suite: None,
                grease_group: None,
                grease_version: None,
                first_grease_extension: None,
                second_grease_extension: None,
                grease_key_share: false,
                extension_order,
                grease_ech: None,
                random,
                go_aes_gcm_preferred: config.effective_has_aes_hardware(),
                supports_tls12: supports_tls12 && !real_ech,
                supports_tls13,
                reuses_hybrid_component_group: Some(NamedGroup::X25519),
                effective_named_groups: None,
                effective_cipher_suites: None,
                effective_signature_schemes: None,
                effective_compression_algorithms: None,
                randomized_include_sct: false,
                randomized_include_alps: false,
                randomized_padding_len: 0,
                preferred_initial_group: None,
                additional_key_shares: Vec::new(),
                real_ech,
            };
            state.apply_fixed_profile_overrides(config)?;
            return Ok(state);
        }
        let mut seed_bytes = [0u8; 12];
        random.fill(&mut seed_bytes)?;
        let mut seeds = [0u16; 6];
        for (seed, bytes) in seeds.iter_mut().zip(seed_bytes.chunks_exact(2)) {
            *seed = u16::from_le_bytes([bytes[0], bytes[1]]);
        }
        let first_grease_ext_val = grease_value(seeds[2]);
        let mut second_grease_ext_val = grease_value(seeds[3]);
        if second_grease_ext_val == first_grease_ext_val {
            second_grease_ext_val ^= 0x1010;
        }
        let has_grease = profile != ClientHelloProfile::Firefox148;
        let first_grease_extension = has_grease.then_some(ExtensionType::Unknown(first_grease_ext_val));
        let second_grease_extension = has_grease.then_some(ExtensionType::Unknown(second_grease_ext_val));
        let mut extension_order = extension_order(profile);
        if profile == ClientHelloProfile::Chrome133 {
            secure_shuffle(random, &mut extension_order)?;
        }
        if let (Some(first), Some(second)) = (first_grease_extension, second_grease_extension) {
            extension_order.insert(0, first);
            extension_order.push(second);
        }
        let aes_hardware = config.effective_has_aes_hardware();
        // A real ECH configuration replaces the profile's GREASE ECH: the
        // same 0xfe0d slot then carries the genuine ClientHelloOuter ECH.
        let grease_ech = match profile {
            ClientHelloProfile::Chrome133 | ClientHelloProfile::Firefox148
                if config.ech_mode.is_none() =>
            {
                Some(grease_ech(profile, config, aes_hardware)?)
            }
            ClientHelloProfile::Chrome133
            | ClientHelloProfile::Firefox148
            | ClientHelloProfile::Safari26_3
            | ClientHelloProfile::Golang1_26_8
            | ClientHelloProfile::Randomized => None,
        };
        let mut state = Self {
            profile,
            is_quic: false,
            grease_cipher_suite: has_grease.then_some(CipherSuite::Unknown(grease_value(seeds[0]))),
            grease_group: has_grease.then_some(NamedGroup::Unknown(grease_value(seeds[1]))),
            grease_version: has_grease.then_some(grease_value(seeds[4])),
            first_grease_extension,
            second_grease_extension,
            grease_key_share: has_grease,
            extension_order,
            grease_ech,
            random,
            go_aes_gcm_preferred: aes_hardware,
            supports_tls12,
            supports_tls13,
            reuses_hybrid_component_group: (profile == ClientHelloProfile::Firefox148)
                .then_some(NamedGroup::X25519),
            effective_named_groups: None,
            effective_cipher_suites: None,
            effective_signature_schemes: None,
            effective_compression_algorithms: None,
            randomized_include_sct: false,
            randomized_include_alps: false,
            randomized_padding_len: 0,
            preferred_initial_group: None,
            additional_key_shares: Vec::new(),
            real_ech,
        };
        if !state.apply_fixed_profile_overrides(config)? {
            let additional_group = match profile {
                ClientHelloProfile::Firefox148 => NamedGroup::secp256r1,
                _ => NamedGroup::X25519,
            };
            let additional = config
                .find_kx_group(additional_group, ProtocolVersion::TLSv1_3)
                .ok_or_else(|| profile_error("provider is missing an additional key-share group"))?
                .start()?;
            state.additional_key_shares.push(additional);
        }
        Ok(state)
    }

    fn apply_fixed_profile_overrides(&mut self, config: &ClientConfig) -> Result<bool, Error> {
        if !self.is_quic {
            if let Some(explicit_ciphers) = &config.explicit_tls12_cipher_suites {
                let mut suites = self.base_cipher_suites();
                suites.retain(|suite| {
                    matches!(u16::from(*suite), 0x1301..=0x1303)
                        || u16::from(*suite) & 0x0f0f == 0x0a0a
                });
                suites.extend(explicit_ciphers.iter().copied());
                self.effective_cipher_suites = Some(suites);
            }
        }

        let has_group_override =
            config.explicit_key_exchange_groups.is_some() || config.disable_pq_key_exchange;
        if !has_group_override {
            return Ok(false);
        }

        let protocol = if self.is_quic {
            Protocol::Quic
        } else {
            Protocol::Tcp
        };
        let is_reality = config.client_hello_session_id_provider.is_some();
        let base_real_groups: Vec<NamedGroup> = self
            .base_named_groups()
            .into_iter()
            .filter(|g| Some(*g) != self.grease_group)
            .collect();
        let real_groups =
            resolve_overridden_groups(config, &base_real_groups, is_reality, protocol)?;
        let mut effective_groups = Vec::with_capacity(real_groups.len() + 1);
        if let Some(grease) = self.grease_group {
            effective_groups.push(grease);
        }
        effective_groups.extend(real_groups.iter().copied());
        self.effective_named_groups = Some(effective_groups);

        self.additional_key_shares.clear();
        let derived = derive_single_source_key_shares(
            config,
            &real_groups,
            is_reality,
            self.profile == ClientHelloProfile::Firefox148,
            !is_pq_hybrid_group(real_groups[0]) && real_groups.len() >= 2 && self.profile == ClientHelloProfile::Firefox148,
            protocol,
        )?;
        self.preferred_initial_group = Some(derived.preferred_initial);
        self.reuses_hybrid_component_group = derived.reuses_hybrid_component_group;
        self.additional_key_shares = derived.additional_key_shares;
        Ok(true)
    }

    pub(super) fn preferred_initial_key_share_group(&self) -> Option<NamedGroup> {
        self.preferred_initial_group
    }

    pub(super) fn reuses_hybrid_component(&self) -> bool {
        self.reuses_hybrid_component_group.is_some()
    }

    pub(super) fn reuses_hybrid_component_group(&self, group: NamedGroup) -> bool {
        self.reuses_hybrid_component_group == Some(group) && self.offers_named_group(group)
    }

    pub(super) fn append_additional_key_shares(&self, shares: &mut Vec<KeyShareEntry>) {
        shares.extend(
            self.additional_key_shares
                .iter()
                .map(|kx| KeyShareEntry::new(kx.group(), kx.pub_key())),
        );
    }

    pub(super) fn offered_additional_group(&self, group: NamedGroup) -> bool {
        self.additional_key_shares
            .iter()
            .any(|kx| kx.group() == group)
    }

    pub(super) fn offers_named_group(&self, group: NamedGroup) -> bool {
        self.named_groups().contains(&group)
    }

    fn base_named_groups(&self) -> Vec<NamedGroup> {
        if self.profile == ClientHelloProfile::Golang1_26_8 {
            return vec![
                NamedGroup::X25519MLKEM768,
                NamedGroup::secp256r1MLKEM768,
                NamedGroup::secp384r1MLKEM1024,
                NamedGroup::X25519,
                NamedGroup::secp256r1,
                NamedGroup::secp384r1,
                NamedGroup::secp521r1,
            ];
        }
        let mut groups = vec![
            NamedGroup::X25519MLKEM768,
            NamedGroup::X25519,
            NamedGroup::secp256r1,
            NamedGroup::secp384r1,
        ];
        if self.profile != ClientHelloProfile::Chrome133 {
            groups.push(NamedGroup::secp521r1);
        }
        if self.profile == ClientHelloProfile::Firefox148 {
            groups.extend([NamedGroup::FFDHE2048, NamedGroup::FFDHE3072]);
        } else if let Some(grease) = self.grease_group {
            groups.insert(0, grease);
        }
        groups
    }

    fn named_groups(&self) -> Vec<NamedGroup> {
        if let Some(groups) = &self.effective_named_groups {
            return groups.clone();
        }
        self.base_named_groups()
    }

    pub(super) fn take_additional_key_share(
        &mut self,
        group: NamedGroup,
    ) -> Option<Box<dyn ActiveKeyExchange>> {
        let index = self
            .additional_key_shares
            .iter()
            .position(|kx| kx.group() == group)?;
        Some(self.additional_key_shares.remove(index))
    }

    pub(super) fn discard_additional_key_shares(&mut self) {
        self.additional_key_shares.clear();
    }

    /// REALITY uses uTLS's first classical Ecdhe key, then MlkemEcdhe.
    pub(super) fn authentication_key_exchange<'a>(
        &'a self,
        primary: &'a dyn ActiveKeyExchange,
    ) -> &'a dyn ActiveKeyExchange {
        if self.reuses_hybrid_component() {
            primary
        } else {
            self.additional_key_shares
                .iter()
                .find(|kx| kx.group() == NamedGroup::X25519)
                .or_else(|| {
                    self.additional_key_shares
                        .iter()
                        .find(|kx| kx.group() == NamedGroup::X25519MLKEM768)
                })
                .map(|kx| kx.as_ref())
                .unwrap_or(primary)
        }
    }

    pub(super) fn apply_extensions(
        &self,
        exts: &mut ClientExtensions<'static>,
        initial_hello: bool,
        retry_changes_group: bool,
    ) -> Result<Option<EncryptedClientHello>, Error> {
        if self.is_quic && self.profile == ClientHelloProfile::Chrome133 {
            return self.apply_chrome_quic_extensions(exts, initial_hello);
        }
        if self.profile == ClientHelloProfile::Randomized {
            return self.apply_randomized_extensions(exts, initial_hello, retry_changes_group);
        }
        if self.profile == ClientHelloProfile::Golang1_26_8 {
            self.apply_go_extensions(exts)?;
            return Ok(None);
        }
        exts.certificate_status_request =
            Some(crate::msgs::handshake::CertificateStatusRequest::build_ocsp());
        exts.named_groups = Some(self.named_groups());
        exts.ec_point_formats = Some(SupportedEcPointFormats::default());
        exts.signature_schemes = Some(signature_schemes(self.profile));
        // Preserve the transport's final ALPN, after its WSS adjustment.
        exts.client_certificate_types = None;
        exts.server_certificate_types = None;
        exts.extended_master_secret_request = Some(());
        exts.certificate_compression_algorithms = Some(compression_algorithms(self.profile));
        exts.session_ticket =
            (self.profile == ClientHelloProfile::Chrome133).then_some(ClientSessionTicket::Request);
        exts.preshared_key_offer = None;
        exts.early_data_request = None;
        exts.supported_versions = None;
        exts.preshared_key_modes =
            (self.profile != ClientHelloProfile::Firefox148).then_some(PskKeyExchangeModes {
                psk: false,
                psk_dhe: true,
            });
        exts.certificate_authority_names = None;
        if self.grease_key_share && !retry_changes_group {
            if let (Some(grease), Some(shares)) = (self.grease_group, &mut exts.key_shares) {
                shares.insert(0, KeyShareEntry::new(grease, vec![0]));
            }
        }
        exts.transport_parameters = None;
        exts.ticket_request = None;
        exts.renegotiation_info = Some(PayloadU8::empty());
        exts.transport_parameters_draft = None;
        exts.encrypted_client_hello_outer = None;
        exts.contiguous_extensions.clear();

        let ech = initial_hello.then(|| self.grease_ech.clone()).flatten();
        exts.encrypted_client_hello = ech.clone();
        let mut raw = vec![
            (ExtensionType::SCT, Vec::new()),
            (ExtensionType::SupportedVersions, self.fixed_supported_versions(true)),
        ];
        if let (Some(first), Some(second)) = (self.first_grease_extension, self.second_grease_extension) {
            raw.push((first, Vec::new()));
            raw.push((second, vec![0]));
        }
        // P0-01: Chromium 122+ intersects alpn_protos with application
        // settings. ALPS(h2) is offered only when the final ALPN of this
        // hello contains h2 (["h2","http/1.1"] / ["h2"]), never for
        // ["http/1.1"] or an omitted ALPN. Under real ECH the outer and inner
        // hellos are gated independently by their own final ALPN.
        if self.profile == ClientHelloProfile::Chrome133
            && self.supports_tls13
            && alpn_offers_h2(exts.protocols.as_deref())
        {
            raw.push((ExtensionType::ApplicationSettings, ALPS_H2.to_vec()));
        }
        if self.profile == ClientHelloProfile::Firefox148 {
            // uTLS calls this FakeDelegatedCredentials: the wire advertisement
            // does not implement RFC 9345 (delegated credentials).
            raw.push((
                ExtensionType::Unknown(34),
                vec![0, 8, 4, 3, 5, 3, 6, 3, 2, 3],
            ));
            // P1-04: record_size_limit is a real RFC 8449 extension; the
            // server's EncryptedExtensions limit is applied to the fragmenter.
            exts.record_size_limit = Some(FIREFOX_RECORD_SIZE_LIMIT);
        }
        let mut order = self.extension_order.clone();
        if exts.cookie.is_some() {
            let index = match self.profile {
                // P1-01: NSS (Firefox 148, normal and private mode) writes the
                // HRR cookie immediately after signature_algorithms(13).
                ClientHelloProfile::Firefox148 => order
                    .iter()
                    .position(|ext| *ext == ExtensionType::SignatureAlgorithms)
                    .map_or(order.len(), |index| index + 1),
                // P1-02: BoringSSL permutes the cookie slot together with all
                // other extensions, so it may land at any position strictly
                // between the leading and trailing GREASE extensions
                // (observed CH2 index 16 of 18 on Chrome 133).
                ClientHelloProfile::Chrome133 => 1 + random_below(self.random, order.len() - 1)?,
                // uTLS: a random index before the last two existing
                // extensions; their relative order is preserved.
                _ => random_below(self.random, order.len() - 2)?,
            };
            order.insert(index, ExtensionType::Cookie);
        }
        exts.profile_encoding = Some(ClientExtensionEncodingPlan::new(order, raw));
        Ok(ech)
    }

    /// Applies Chrome's QUIC-over-TLS-1.3 ClientHello extension policy strictly aligned with
    /// `apernet-quic-go-fixed/internal/handshake/chrome_client_hello.go`.
    fn apply_chrome_quic_extensions(
        &self,
        exts: &mut ClientExtensions<'static>,
        initial_hello: bool,
    ) -> Result<Option<EncryptedClientHello>, Error> {
        exts.certificate_status_request = None;
        exts.named_groups = Some(self.named_groups());
        exts.ec_point_formats = None;
        exts.signature_schemes = Some(chrome_quic_signature_schemes());
        exts.client_certificate_types = None;
        exts.server_certificate_types = None;
        exts.extended_master_secret_request = None;
        exts.certificate_compression_algorithms = Some(vec![CertificateCompressionAlgorithm::Brotli]);
        exts.session_ticket = None;
        exts.preshared_key_offer = None;
        exts.early_data_request = None;
        exts.supported_versions = None;
        exts.preshared_key_modes = Some(PskKeyExchangeModes {
            psk: false,
            psk_dhe: true,
        });
        exts.certificate_authority_names = None;
        exts.ticket_request = None;
        exts.renegotiation_info = None;
        exts.record_size_limit = None;
        exts.encrypted_client_hello_outer = None;
        exts.contiguous_extensions.clear();

        let ech = initial_hello
            .then(|| self.grease_ech.clone())
            .flatten();
        exts.encrypted_client_hello = ech.clone();

        // TLS 1.3 only, with no GREASE version.
        let mut raw = vec![(ExtensionType::SupportedVersions, vec![2, 3, 4])];
        if let Some(alps) = exts
            .protocols
            .as_deref()
            .and_then(encode_alps_protocols)
        {
            raw.push((ExtensionType::ApplicationSettings, alps));
        }

        let mut order = self.extension_order.clone();
        if exts.cookie.is_some() {
            let index = random_below(self.random, order.len() + 1)?;
            order.insert(index, ExtensionType::Cookie);
        }
        exts.profile_encoding = Some(ClientExtensionEncodingPlan::new(order, raw));
        Ok(ech)
    }

    /// The fixed browser profiles' raw `supported_versions` body.
    /// `outer` advertises TLS 1.3 and TLS 1.2; a `ClientHelloInner` is
    /// TLS 1.3 only (RFC 9849 §6.1), keeping the profile's GREASE value.
    fn fixed_supported_versions(&self, outer: bool) -> Vec<u8> {
        let mut versions = Vec::with_capacity(7);
        if let Some(grease_version) = self.grease_version {
            versions.extend([(grease_version >> 8) as u8, grease_version as u8]);
        }
        versions.extend([3, 4]);
        if outer {
            versions.extend([3, 3]);
        }
        let mut encoded = Vec::with_capacity(1 + versions.len());
        encoded.push(versions.len() as u8);
        encoded.extend(versions);
        encoded
    }

    /// Describes how `ClientHelloInner` is derived from this profile's
    /// `ClientHelloOuter` under real ECH, per the 2026-12-01 version-aligned
    /// decryption captures (Chrome 133 / Firefox 148 / Go 1.26.8).
    pub(super) fn ech_inner_policy(&self) -> EchInnerPolicy {
        if self.is_quic && self.profile == ClientHelloProfile::Chrome133 {
            return EchInnerPolicy {
                ech_marker_first: false,
                compress_go_block_only: false,
                inner_supported_versions: None,
                alps: EchInnerAlps::MirrorAlpn,
                tls13_only_inner_cipher_suites: true,
            };
        }
        match self.profile {
            // BoringSSL: uncompressed extensions in permutation order, then
            // one contiguous compressed block (GREASE, ALPS, ALPN, ... GREASE).
            // Inner supported_versions is TLS 1.3 only and is not compressed;
            // inner cipher suites omit TLS 1.2.
            ClientHelloProfile::Chrome133 => EchInnerPolicy {
                ech_marker_first: false,
                compress_go_block_only: false,
                inner_supported_versions: Some(self.fixed_supported_versions(false)),
                alps: EchInnerAlps::H2(ALPS_H2.to_vec()),
                tls13_only_inner_cipher_suites: true,
            },
            // NSS: inner ECH marker, SNI, supported_versions, then every other
            // extension (incl. 34/28/27) referenced through 0xfd00.
            ClientHelloProfile::Firefox148 => EchInnerPolicy {
                ech_marker_first: true,
                compress_go_block_only: false,
                inner_supported_versions: Some(self.fixed_supported_versions(false)),
                alps: EchInnerAlps::None,
                tls13_only_inner_cipher_suites: false,
            },
            // Go clones the (already TLS 1.3-only) hello and compresses the
            // contiguous 5,10,13,50,16,43,(44),51 block.
            ClientHelloProfile::Golang1_26_8 => EchInnerPolicy {
                ech_marker_first: false,
                compress_go_block_only: true,
                inner_supported_versions: None,
                alps: EchInnerAlps::None,
                tls13_only_inner_cipher_suites: false,
            },
            // Randomized under ECH is TLS 1.3 only on both sides; identical
            // extensions are compressed and ALPS keeps its per-hello h2 gate.
            ClientHelloProfile::Randomized => EchInnerPolicy {
                ech_marker_first: false,
                compress_go_block_only: false,
                inner_supported_versions: None,
                alps: if self.randomized_include_alps && self.supports_tls13 {
                    EchInnerAlps::H2(ALPS_H2.to_vec())
                } else {
                    EchInnerAlps::None
                },
                tls13_only_inner_cipher_suites: true,
            },
            ClientHelloProfile::Safari26_3 => EchInnerPolicy {
                ech_marker_first: false,
                compress_go_block_only: false,
                inner_supported_versions: None,
                alps: EchInnerAlps::None,
                tls13_only_inner_cipher_suites: false,
            },
        }
    }

    fn apply_randomized_extensions(
        &self,
        exts: &mut ClientExtensions<'static>,
        initial_hello: bool,
        retry_changes_group: bool,
    ) -> Result<Option<EncryptedClientHello>, Error> {
        exts.certificate_status_request =
            Some(crate::msgs::handshake::CertificateStatusRequest::build_ocsp());
        exts.named_groups = Some(self.named_groups());
        exts.ec_point_formats = self
            .supports_tls12
            .then_some(SupportedEcPointFormats::default());
        exts.signature_schemes = self.effective_signature_schemes.clone();
        exts.client_certificate_types = None;
        exts.server_certificate_types = None;
        exts.extended_master_secret_request = self.supports_tls12.then_some(());
        exts.certificate_compression_algorithms = self
            .effective_compression_algorithms
            .as_ref()
            .filter(|algs| self.supports_tls13 && !algs.is_empty())
            .cloned();
        exts.session_ticket = None;
        exts.preshared_key_offer = None;
        exts.early_data_request = None;
        exts.supported_versions = None;
        exts.preshared_key_modes = self.supports_tls13.then_some(PskKeyExchangeModes {
            psk: false,
            psk_dhe: true,
        });
        exts.certificate_authority_names = None;
        if self.grease_key_share && !retry_changes_group {
            if let (Some(grease), Some(shares)) = (self.grease_group, &mut exts.key_shares) {
                shares.insert(0, KeyShareEntry::new(grease, vec![0]));
            }
        }
        exts.transport_parameters = None;
        exts.ticket_request = None;
        exts.renegotiation_info = self.supports_tls12.then_some(PayloadU8::empty());
        exts.transport_parameters_draft = None;
        exts.encrypted_client_hello_outer = None;
        exts.contiguous_extensions.clear();

        let ech = if self.supports_tls13 && initial_hello {
            self.grease_ech.clone()
        } else {
            None
        };
        exts.encrypted_client_hello = ech.clone();

        let mut raw = Vec::new();
        if self.randomized_include_sct {
            raw.push((ExtensionType::SCT, Vec::new()));
        }
        if self.supports_tls13 {
            let mut versions_inner = Vec::with_capacity(6);
            if let Some(gv) = self.grease_version {
                versions_inner.push((gv >> 8) as u8);
                versions_inner.push(gv as u8);
            }
            versions_inner.extend([3, 4]);
            if self.supports_tls12 {
                versions_inner.extend([3, 3]);
            }
            let mut versions_ext = Vec::with_capacity(1 + versions_inner.len());
            versions_ext.push(versions_inner.len() as u8);
            versions_ext.extend(versions_inner);
            raw.push((ExtensionType::SupportedVersions, versions_ext));
        }
        if let Some(first) = self.first_grease_extension {
            raw.push((first, Vec::new()));
        }
        if let Some(second) = self.second_grease_extension {
            raw.push((second, vec![0]));
        }
        if self.randomized_include_alps
            && self.supports_tls13
            && alpn_offers_h2(exts.protocols.as_deref())
        {
            raw.push((ExtensionType::ApplicationSettings, ALPS_H2.to_vec()));
        }
        if self.randomized_padding_len > 0 && self.supports_tls13 {
            raw.push((ExtensionType::Padding, vec![0u8; self.randomized_padding_len]));
        }

        exts.profile_encoding = Some(ClientExtensionEncodingPlan::new(
            self.extension_order.clone(),
            raw,
        ));
        Ok(ech)
    }

    fn base_cipher_suites(&self) -> Vec<CipherSuite> {
        if self.is_quic && self.profile == ClientHelloProfile::Chrome133 {
            return vec![
                CipherSuite::TLS13_AES_128_GCM_SHA256,
                CipherSuite::TLS13_AES_256_GCM_SHA384,
                CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
            ];
        }
        if self.profile == ClientHelloProfile::Golang1_26_8 {
            return go_cipher_suites(self.go_aes_gcm_preferred);
        }
        let mut suites = if self.profile == ClientHelloProfile::Chrome133 {
            chrome_cipher_suites(self.go_aes_gcm_preferred)
        } else {
            cipher_suites(self.profile)
        };
        if let Some(grease) = self.grease_cipher_suite {
            suites.insert(0, grease);
        }
        suites
    }

    pub(super) fn cipher_suites(&self) -> Vec<CipherSuite> {
        let mut suites = match &self.effective_cipher_suites {
            Some(suites) => suites.clone(),
            None => self.base_cipher_suites(),
        };
        if self.real_ech && self.profile == ClientHelloProfile::Golang1_26_8 {
            // Go with ECH offers only TLS 1.3: hello.cipherSuites is reset to
            // defaultCipherSuitesTLS13 (or its NoAES order).
            suites.retain(|suite| is_tls13_suite(*suite));
        }
        suites
    }

    /// Cipher suites for `ClientHelloInner` derived from the outer list.
    pub(super) fn ech_inner_cipher_suites(&self, outer: &[CipherSuite]) -> Vec<CipherSuite> {
        let tls13_only = self
            .ech_inner_policy()
            .tls13_only_inner_cipher_suites;
        outer
            .iter()
            .copied()
            .filter(|suite| {
                *suite != CipherSuite::TLS_EMPTY_RENEGOTIATION_INFO_SCSV
                    && (!tls13_only
                        || is_tls13_suite(*suite)
                        || u16::from(*suite) & 0x0f0f == 0x0a0a)
            })
            .collect()
    }

    fn apply_go_extensions(&self, exts: &mut ClientExtensions<'static>) -> Result<(), Error> {
        exts.certificate_status_request =
            Some(crate::msgs::handshake::CertificateStatusRequest::build_ocsp());
        exts.named_groups = Some(self.named_groups());
        // Go's ECH path clears the TLS 1.2-only fields on the cloned hello.
        exts.ec_point_formats = (!self.real_ech).then(SupportedEcPointFormats::default);
        exts.signature_schemes = Some(signature_schemes(self.profile));
        let mut cert_schemes = signature_schemes(self.profile);
        cert_schemes.extend([
            SignatureScheme::RSA_PKCS1_SHA1,
            SignatureScheme::ECDSA_SHA1_Legacy,
        ]);
        exts.certificate_signature_schemes = Some(cert_schemes);
        exts.client_certificate_types = None;
        exts.server_certificate_types = None;
        exts.extended_master_secret_request = (!self.real_ech).then_some(());
        exts.certificate_compression_algorithms = None;
        exts.session_ticket = None;
        exts.preshared_key_offer = None;
        exts.early_data_request = None;
        exts.preshared_key_modes = None;
        exts.certificate_authority_names = None;
        exts.transport_parameters = None;
        exts.ticket_request = None;
        exts.renegotiation_info = (!self.real_ech).then(PayloadU8::empty);
        exts.transport_parameters_draft = None;
        exts.encrypted_client_hello = None;
        exts.encrypted_client_hello_outer = None;
        exts.contiguous_extensions.clear();
        // The enclosing extension vector and each extension have u16 lengths.
        // Go's cryptobyte returns an error for oversize encodings. Check before
        // rustls' infallible codec, which assumes validated length bounds.
        let sni = match &exts.server_name {
            Some(crate::msgs::handshake::ServerNamePayload::SingleDnsName(name)) => {
                9 + name.as_ref().len()
            }
            _ => 0,
        };
        let alpn = exts.protocols.as_ref().map_or(0, |p| {
            6 + p.iter().map(|p| 1 + p.as_ref().len()).sum::<usize>()
        });
        let cookie = exts.cookie.as_ref().map_or(0, |c| 6 + c.0.len());
        let shares = exts.key_shares.as_ref().map_or(0, |s| {
            6 + s.iter().map(|s| 4 + s.payload.0.len()).sum::<usize>()
        });
        // points, renegotiation, EMS, SCT, OCSP, groups, sig, cert_sig, versions.
        let mut extensions_length = 6 + 5 + 4 + 4 + 9 + 20 + 26 + 30 + 9 + sni + alpn + cookie + shares;
        if self.real_ech {
            // The outer ECH payload seals a ClientHelloInner of comparable
            // size; bound it conservatively (enc, padding and AEAD tag).
            extensions_length += extensions_length + 512;
        }
        if extensions_length > usize::from(u16::MAX) {
            return Err(profile_error(
                "Go 1.26.8 ClientHello extensions exceed the u16 encoding limit",
            ));
        }
        // Both versions are required by validate_profile; the native encoder
        // already writes 0304 then 0303, with the one-byte vector length.
        exts.profile_encoding = Some(ClientExtensionEncodingPlan::new(
            self.extension_order.clone(),
            vec![(ExtensionType::SCT, Vec::new())],
        ));
        Ok(())
    }
}

struct DerivedKeyShares {
    preferred_initial: NamedGroup,
    reuses_hybrid_component_group: Option<NamedGroup>,
    additional_key_shares: Vec<Box<dyn ActiveKeyExchange>>,
}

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

fn is_pq_hybrid_group(group: NamedGroup) -> bool {
    matches!(
        group,
        NamedGroup::X25519MLKEM768
            | NamedGroup::secp256r1MLKEM768
            | NamedGroup::secp384r1MLKEM1024
            | NamedGroup::MLKEM512
            | NamedGroup::MLKEM768
            | NamedGroup::MLKEM1024
    )
}

fn is_randomized_modern_group(group: NamedGroup) -> bool {
    RANDOMIZED_MODERN_PQ_GROUPS.contains(&group) || RANDOMIZED_MODERN_ECDHE_GROUPS.contains(&group)
}

fn is_modern_tls12_ecdhe_aead(suite: CipherSuite) -> bool {
    let raw = u16::from(suite);
    RANDOMIZED_TLS12_ECDSA_AEAD.contains(&raw) || RANDOMIZED_TLS12_RSA_AEAD.contains(&raw)
}

fn hybrid_classical_component(group: NamedGroup) -> Option<NamedGroup> {
    match group {
        NamedGroup::X25519MLKEM768 => Some(NamedGroup::X25519),
        NamedGroup::secp256r1MLKEM768 => Some(NamedGroup::secp256r1),
        NamedGroup::secp384r1MLKEM1024 => Some(NamedGroup::secp384r1),
        _ => None,
    }
}

fn is_tls13_suite(suite: CipherSuite) -> bool {
    matches!(
        u16::from(suite),
        0x1301 | 0x1302 | 0x1303
    )
}

fn supported_backend_groups(
    config: &ClientConfig,
    supports_tls12: bool,
    supports_tls13: bool,
) -> Vec<NamedGroup> {
    let mut groups = Vec::new();
    for skxg in &config.provider.kx_groups {
        if skxg.ffdhe_group().is_some() {
            continue;
        }
        let usable = (supports_tls13 && skxg.usable_for_version(ProtocolVersion::TLSv1_3))
            || (supports_tls12 && skxg.usable_for_version(ProtocolVersion::TLSv1_2));
        if !usable {
            continue;
        }
        let name = skxg.name();
        if (config.disable_pq_key_exchange || !supports_tls13) && is_pq_hybrid_group(name) {
            continue;
        }
        if !groups.contains(&name) {
            groups.push(name);
        }
    }
    groups
}

fn resolve_overridden_groups(
    config: &ClientConfig,
    base_real_groups: &[NamedGroup],
    is_reality: bool,
    protocol: Protocol,
) -> Result<Vec<NamedGroup>, Error> {
    let supports_tls12 = config.supports_version(ProtocolVersion::TLSv1_2, protocol);
    let supports_tls13 = config.supports_version(ProtocolVersion::TLSv1_3, protocol);
    let supported = supported_backend_groups(config, supports_tls12, supports_tls13);

    let real_groups: Vec<NamedGroup> = if let Some(explicit) = &config.explicit_key_exchange_groups {
        let mut out = Vec::with_capacity(explicit.len());
        for group in explicit {
            if config.disable_pq_key_exchange && is_pq_hybrid_group(*group) {
                return Err(profile_error(
                    "disablePqKeyExchange conflicts with explicit PQ keyExchangeGroups",
                ));
            }
            if !supported.contains(group) {
                return Err(profile_error(
                    "explicit keyExchangeGroups entry is unsupported by active provider/version",
                ));
            }
            if !out.contains(group) {
                out.push(*group);
            }
        }
        out
    } else {
        base_real_groups
            .iter()
            .copied()
            .filter(|g| !(config.disable_pq_key_exchange && is_pq_hybrid_group(*g)))
            .collect()
    };

    if real_groups.is_empty() {
        return Err(profile_error(
            "keyExchangeGroups resolution left no usable key-exchange groups",
        ));
    }
    if is_reality {
        let has_x25519 = real_groups.contains(&NamedGroup::X25519)
            || (!config.disable_pq_key_exchange
                && real_groups.contains(&NamedGroup::X25519MLKEM768));
        if !has_x25519 {
            return Err(profile_error(
                "REALITY requires X25519 or X25519MLKEM768 in effectiveSupportedGroups",
            ));
        }
    }
    Ok(real_groups)
}

fn derive_single_source_key_shares(
    config: &ClientConfig,
    real_groups: &[NamedGroup],
    is_reality: bool,
    prefer_hybrid_reuse: bool,
    prefer_second_share: bool,
    protocol: Protocol,
) -> Result<DerivedKeyShares, Error> {
    if !config.supports_version(ProtocolVersion::TLSv1_3, protocol) {
        return Ok(DerivedKeyShares {
            preferred_initial: real_groups[0],
            reuses_hybrid_component_group: None,
            additional_key_shares: Vec::new(),
        });
    }

    let preferred_initial = real_groups[0];
    let mut reuses_hybrid_component_group = None;
    let mut additional_key_shares = Vec::new();

    if is_reality {
        if preferred_initial == NamedGroup::X25519MLKEM768 {
            if real_groups[1..].contains(&NamedGroup::X25519) {
                reuses_hybrid_component_group = Some(NamedGroup::X25519);
            }
        } else if preferred_initial == NamedGroup::X25519 {
            if prefer_second_share {
                if let Some(&second) = real_groups[1..]
                    .iter()
                    .find(|g| !is_pq_hybrid_group(**g) && config.find_kx_group(**g, ProtocolVersion::TLSv1_3).is_some())
                {
                    additional_key_shares.push(
                        config
                            .find_kx_group(second, ProtocolVersion::TLSv1_3)
                            .ok_or_else(|| profile_error("missing second KeyShare group"))?
                            .start()?,
                    );
                }
            }
        } else if real_groups[1..].contains(&NamedGroup::X25519) {
            additional_key_shares.push(
                config
                    .find_kx_group(NamedGroup::X25519, ProtocolVersion::TLSv1_3)
                    .ok_or_else(|| profile_error("REALITY requires X25519 provider support"))?
                    .start()?,
            );
        } else if !config.disable_pq_key_exchange
            && real_groups[1..].contains(&NamedGroup::X25519MLKEM768)
        {
            additional_key_shares.push(
                config
                    .find_kx_group(NamedGroup::X25519MLKEM768, ProtocolVersion::TLSv1_3)
                    .ok_or_else(|| {
                        profile_error("REALITY requires X25519MLKEM768 provider support")
                    })?
                    .start()?,
            );
        }
    } else if let Some(comp) = hybrid_classical_component(preferred_initial)
        .filter(|c| prefer_hybrid_reuse && real_groups[1..].contains(c))
    {
        reuses_hybrid_component_group = Some(comp);
    } else if prefer_second_share {
        if let Some(&next_classical) = real_groups[1..]
            .iter()
            .find(|g| !is_pq_hybrid_group(**g) && config.find_kx_group(**g, ProtocolVersion::TLSv1_3).is_some())
        {
            additional_key_shares.push(
                config
                    .find_kx_group(next_classical, ProtocolVersion::TLSv1_3)
                    .ok_or_else(|| profile_error("missing second KeyShare group"))?
                    .start()?,
            );
        }
    }

    Ok(DerivedKeyShares {
        preferred_initial,
        reuses_hybrid_component_group,
        additional_key_shares,
    })
}

fn select_randomized_groups(
    rng: &mut CsprngStream<'_>,
    config: &ClientConfig,
    is_reality: bool,
    supports_tls12: bool,
    supports_tls13: bool,
) -> Result<Vec<NamedGroup>, Error> {
    if config.explicit_key_exchange_groups.is_some() {
        let resolved = resolve_overridden_groups(config, &[], is_reality, Protocol::Tcp)?;
        if resolved.iter().any(|g| !is_randomized_modern_group(*g)) {
            return Err(profile_error(
                "randomized explicit keyExchangeGroups only permits modern ECDHE and X25519MLKEM768/secp256r1MLKEM768",
            ));
        }
        return Ok(resolved);
    }

    let mut available = supported_backend_groups(config, supports_tls12, supports_tls13);
    available.retain(|g| is_randomized_modern_group(*g));
    if available.is_empty() {
        return Err(profile_error(
            "randomized profile provider has no supported modern key-exchange groups",
        ));
    }

    let mut pq_pool: Vec<NamedGroup> = available
        .iter()
        .copied()
        .filter(|g| is_pq_hybrid_group(*g))
        .collect();
    let mut classical_pool: Vec<NamedGroup> = available
        .iter()
        .copied()
        .filter(|g| !is_pq_hybrid_group(*g) && !matches!(g, NamedGroup::Unknown(_)))
        .collect();

    if is_reality {
        if !classical_pool.contains(&NamedGroup::X25519) {
            return Err(profile_error("REALITY randomized profile requires X25519"));
        }
        let mut tail_classical: Vec<NamedGroup> = classical_pool
            .into_iter()
            .filter(|g| *g != NamedGroup::X25519)
            .collect();
        rng.shuffle(&mut tail_classical)?;
        let tail_len = rng.uniform_usize(tail_classical.len() + 1)?;
        tail_classical.truncate(tail_len);

        if supports_tls13
            && !config.disable_pq_key_exchange
            && pq_pool.contains(&NamedGroup::X25519MLKEM768)
            && rng.bool_pct(70)?
        {
            let mut extra: Vec<NamedGroup> = pq_pool
                .into_iter()
                .filter(|g| *g != NamedGroup::X25519MLKEM768)
                .collect();
            rng.shuffle(&mut extra)?;
            let extra_pq_len = rng.uniform_usize(extra.len() + 1)?;
            extra.truncate(extra_pq_len);
            extra.extend(tail_classical);
            rng.shuffle(&mut extra)?;
            let mut out = vec![NamedGroup::X25519MLKEM768, NamedGroup::X25519];
            out.extend(extra);
            return Ok(out);
        }

        let mut out = vec![NamedGroup::X25519];
        out.extend(tail_classical);
        return Ok(out);
    }

    rng.shuffle(&mut classical_pool)?;
    let classical_len = if classical_pool.len() >= 2 {
        2 + rng.uniform_usize(classical_pool.len() - 1)?
    } else {
        classical_pool.len()
    };
    let mut selected_classical: Vec<NamedGroup> = classical_pool.iter().copied().take(classical_len).collect();
    // Ensure at least one universally deployed ECDHE curve remains present.
    if !selected_classical
        .iter()
        .any(|g| matches!(g, NamedGroup::X25519 | NamedGroup::secp256r1))
    {
        if available.contains(&NamedGroup::X25519) {
            selected_classical.push(NamedGroup::X25519);
        } else if available.contains(&NamedGroup::secp256r1) {
            selected_classical.push(NamedGroup::secp256r1);
        }
    }

    let mut real_groups = if supports_tls13
        && !config.disable_pq_key_exchange
        && !pq_pool.is_empty()
        && rng.bool_pct(75)?
    {
        rng.shuffle(&mut pq_pool)?;
        let pq_len = 1 + rng.uniform_usize(pq_pool.len())?;
        let selected_pq = &pq_pool[..pq_len];
        if rng.bool_pct(80)? {
            let mut combined = selected_pq.to_vec();
            combined.extend(selected_classical);
            combined
        } else {
            let mut combined = selected_pq.to_vec();
            combined.extend(selected_classical);
            rng.shuffle(&mut combined)?;
            combined
        }
    } else {
        selected_classical
    };

    if config.disable_pq_key_exchange || !supports_tls13 {
        real_groups.retain(|g| !is_pq_hybrid_group(*g));
    }
    if real_groups.is_empty() {
        return Err(profile_error(
            "randomized group selection left no classical key-exchange groups",
        ));
    }
    Ok(real_groups)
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

fn build_randomized_state(
    config: &ClientConfig,
    random: &'static dyn SecureRandom,
    resuming_tls13_suite: Option<CipherSuite>,
    real_ech: bool,
) -> Result<ClientHelloProfileState, Error> {
    let mut rng = CsprngStream::new(random)?;
    // Real ECH requires TLS 1.3 on both hellos (RFC 9849 §6.1): no TLS 1.2
    // suites, EMS, point formats or renegotiation_info are offered.
    let supports_tls12 =
        config.supports_version(ProtocolVersion::TLSv1_2, Protocol::Tcp) && !real_ech;
    let supports_tls13 = config.supports_version(ProtocolVersion::TLSv1_3, Protocol::Tcp);
    let is_reality = config.client_hello_session_id_provider.is_some();

    let use_grease = rng.bool_pct(75)?;
    let grease_cipher_suite = use_grease
        .then(|| Ok::<_, Error>(CipherSuite::Unknown(grease_value(rng.next_u16()?))))
        .transpose()?;
    let grease_group = use_grease
        .then(|| Ok::<_, Error>(NamedGroup::Unknown(grease_value(rng.next_u16()?))))
        .transpose()?;
    let grease_version = use_grease
        .then(|| Ok::<_, Error>(grease_value(rng.next_u16()?)))
        .transpose()?;
    let (first_grease_extension, second_grease_extension) = if use_grease {
        let first = grease_value(rng.next_u16()?);
        let mut second = grease_value(rng.next_u16()?);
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

    let real_groups = select_randomized_groups(&mut rng, config, is_reality, supports_tls12, supports_tls13)?;
    let mut effective_named_groups = Vec::with_capacity(real_groups.len() + 1);
    if let Some(g) = grease_group {
        effective_named_groups.push(g);
    }
    effective_named_groups.extend(real_groups.iter().copied());

    let prefer_hybrid_reuse = rng.bool_pct(65)?;
    let prefer_second_share = rng.bool_pct(35)?;
    let derived_kx = derive_single_source_key_shares(
        config,
        &real_groups,
        is_reality,
        prefer_hybrid_reuse,
        prefer_second_share,
        Protocol::Tcp,
    )?;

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

    // Build GREASE ECH consistent with the outer first non-GREASE TLS 1.3 cipher suite (CVE-2026-27017).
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
    // ALPS is chosen per connection but only emitted by a hello whose final
    // ALPN contains h2 (outer and inner are gated independently under ECH).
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
        profile: ClientHelloProfile::Randomized,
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

fn build_chrome_quic_state(
    config: &ClientConfig,
    extra_exts: &ClientExtensionsInput<'_>,
    random: &'static dyn SecureRandom,
    real_ech: bool,
) -> Result<ClientHelloProfileState, Error> {
    let mut extension_order = chrome_quic_extension_order(extra_exts);
    secure_shuffle(random, &mut extension_order)?;
    let aes_hardware = config.effective_has_aes_hardware();
    let grease_ech = if config.ech_mode.is_none() {
        Some(grease_ech(
            ClientHelloProfile::Chrome133,
            config,
            aes_hardware,
        )?)
    } else {
        None
    };
    let mut state = ClientHelloProfileState {
        profile: ClientHelloProfile::Chrome133,
        is_quic: true,
        grease_cipher_suite: None,
        grease_group: None,
        grease_version: None,
        first_grease_extension: None,
        second_grease_extension: None,
        grease_key_share: false,
        extension_order,
        grease_ech,
        random,
        go_aes_gcm_preferred: aes_hardware,
        supports_tls12: false,
        supports_tls13: true,
        reuses_hybrid_component_group: None,
        effective_named_groups: None,
        effective_cipher_suites: None,
        effective_signature_schemes: None,
        effective_compression_algorithms: None,
        randomized_include_sct: false,
        randomized_include_alps: false,
        randomized_padding_len: 0,
        preferred_initial_group: None,
        additional_key_shares: Vec::new(),
        real_ech,
    };
    if !state.apply_fixed_profile_overrides(config)? {
        let additional = config
            .find_kx_group(NamedGroup::X25519, ProtocolVersion::TLSv1_3)
            .ok_or_else(|| profile_error("provider is missing X25519 for Chrome QUIC key share"))?
            .start()?;
        state.additional_key_shares.push(additional);
    }
    Ok(state)
}

fn chrome_quic_extension_order(extra_exts: &ClientExtensionsInput<'_>) -> Vec<ExtensionType> {
    let tp_ext = match extra_exts.transport_parameters {
        Some(crate::msgs::handshake::TransportParameters::QuicDraft(_)) => {
            ExtensionType::TransportParametersDraft
        }
        _ => ExtensionType::TransportParameters,
    };
    vec![
        ExtensionType::ServerName,
        ExtensionType::EllipticCurves,
        ExtensionType::SignatureAlgorithms,
        ExtensionType::ALProtocolNegotiation,
        ExtensionType::CompressCertificate,
        ExtensionType::SupportedVersions,
        ExtensionType::PSKKeyExchangeModes,
        ExtensionType::KeyShare,
        tp_ext,
        ExtensionType::ApplicationSettings,
        ExtensionType::EncryptedClientHello,
    ]
}

fn chrome_quic_signature_schemes() -> Vec<SignatureScheme> {
    // Matches apernet-quic-go-fixed/internal/handshake/chrome_client_hello.go (NO Ed25519).
    const IDS: [u16; 9] = [
        0x0403, // ECDSAWithP256AndSHA256
        0x0804, // PSSWithSHA256
        0x0401, // PKCS1WithSHA256
        0x0503, // ECDSAWithP384AndSHA384
        0x0805, // PSSWithSHA384
        0x0501, // PKCS1WithSHA384
        0x0806, // PSSWithSHA512
        0x0601, // PKCS1WithSHA512
        0x0201, // PKCS1WithSHA1
    ];
    IDS.into_iter().map(SignatureScheme::from).collect()
}

fn validate_chrome_quic_profile(
    config: &ClientConfig,
    extra_exts: &ClientExtensionsInput<'_>,
) -> Result<(), Error> {
    match &config.ech_mode {
        None => {}
        Some(EchMode::Grease(_)) => {
            return Err(profile_error(
                "Chrome QUIC profile owns GREASE ECH and cannot be combined with configured GREASE ECH",
            ));
        }
        Some(EchMode::Enable(_)) => {
            if config.client_hello_session_id_provider.is_some() {
                return Err(profile_error(
                    "custom ClientHello session IDs cannot be combined with real ECH",
                ));
            }
        }
    }
    if config.enable_early_data {
        return Err(profile_error(
            "Chrome QUIC profile does not enable 0-RTT early data",
        ));
    }
    if !config.supports_version(ProtocolVersion::TLSv1_3, Protocol::Quic) {
        return Err(profile_error("Chrome QUIC profile requires TLS 1.3"));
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
            "Chrome QUIC profile ALPN entries must be 1..255 bytes with total <=65535",
        ));
    }
    if !config
        .cert_decompressors
        .iter()
        .any(|d| d.algorithm() == CertificateCompressionAlgorithm::Brotli)
    {
        return Err(profile_error(
            "Chrome QUIC profile requires Brotli certificate decompression",
        ));
    }
    let groups: Vec<_> = config
        .provider
        .kx_groups
        .iter()
        .map(|group| group.name())
        .collect();
    if config.explicit_key_exchange_groups.is_none() && !config.disable_pq_key_exchange {
        if groups.first() != Some(&NamedGroup::X25519MLKEM768)
            || [
                NamedGroup::X25519,
                NamedGroup::secp256r1,
                NamedGroup::secp384r1,
            ]
            .iter()
            .any(|required| !groups.contains(required))
        {
            return Err(profile_error(
                "Chrome QUIC profile requires X25519MLKEM768 first and X25519/P-256/P-384 support",
            ));
        }
    }
    let supported_suites: Vec<_> = config
        .provider
        .cipher_suites
        .iter()
        .filter(|suite| suite.usable_for_protocol(Protocol::Quic))
        .map(|suite| suite.suite())
        .collect();
    if [
        CipherSuite::TLS13_AES_128_GCM_SHA256,
        CipherSuite::TLS13_AES_256_GCM_SHA384,
        CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
    ]
    .iter()
    .any(|required| !supported_suites.contains(required))
    {
        return Err(profile_error(
            "Chrome QUIC profile provider is missing a required TLS 1.3 QUIC cipher suite",
        ));
    }
    let supported_signatures = config.verifier.supported_verify_schemes();
    if chrome_quic_signature_schemes()
        .iter()
        .filter(|scheme| !matches!(scheme, SignatureScheme::RSA_PKCS1_SHA1))
        .any(|required| !supported_signatures.contains(required))
    {
        return Err(profile_error(
            "Chrome QUIC profile verifier is missing a required signature scheme",
        ));
    }
    Ok(())
}

fn extension_order(profile: ClientHelloProfile) -> Vec<ExtensionType> {
    let ids: &[u16] = match profile {
        ClientHelloProfile::Chrome133 => &[
            0, 23, 65281, 10, 11, 35, 16, 5, 13, 18, 51, 45, 43, 27, 0x44cd, 65037,
        ],
        ClientHelloProfile::Firefox148 => &[
            0, 23, 65281, 10, 11, 16, 5, 34, 18, 51, 43, 13, 28, 27, 65037,
        ],
        ClientHelloProfile::Safari26_3 => &[0, 23, 65281, 10, 11, 16, 5, 13, 18, 51, 45, 43, 27],
        // handshake_messages.go at go1.26.8. Absent SNI/ALPN/cookie are
        // omitted in place; the HRR cookie always precedes key_share.
        ClientHelloProfile::Golang1_26_8 | ClientHelloProfile::Randomized => {
            &[0, 11, 65281, 23, 18, 5, 10, 13, 50, 16, 43, 44, 51]
        }
    };
    ids.iter().copied().map(ExtensionType::from).collect()
}

fn grease_ech(
    profile: ClientHelloProfile,
    config: &ClientConfig,
    aes_hardware: bool,
) -> Result<EncryptedClientHello, Error> {
    let random = config.provider.secure_random;
    let mut config_id = [0u8; 1];
    random.fill(&mut config_id)?;
    // uTLS enc is a real ephemeral X25519 public key, not arbitrary bytes.
    let enc = config
        .find_kx_group(NamedGroup::X25519, ProtocolVersion::TLSv1_3)
        .ok_or_else(|| profile_error("GREASE ECH requires X25519"))?
        .start()?
        .pub_key()
        .to_vec();
    let (payload_length, aead_id) = match profile {
        ClientHelloProfile::Firefox148 => (
            239,
            if random_below(random, 2)? == 0 {
                HpkeAead::AES_128_GCM
            } else {
                HpkeAead::CHACHA20_POLY_1305
            },
        ),
        ClientHelloProfile::Chrome133 => (
            CHROME_ECH_PAYLOAD_LENGTHS[random_below(random, 4)?],
            if aes_hardware {
                HpkeAead::AES_128_GCM
            } else {
                HpkeAead::CHACHA20_POLY_1305
            },
        ),
        _ => (
            CHROME_ECH_PAYLOAD_LENGTHS[random_below(random, 4)?],
            HpkeAead::AES_128_GCM,
        ),
    };
    let mut payload = vec![0u8; payload_length];
    random.fill(&mut payload)?;
    Ok(EncryptedClientHello::Outer(EncryptedClientHelloOuter {
        cipher_suite: HpkeSymmetricCipherSuite {
            kdf_id: HpkeKdf::HKDF_SHA256,
            aead_id,
        },
        config_id: config_id[0],
        enc: PayloadU16::new(enc),
        payload: PayloadU16::new(payload),
    }))
}

fn validate_randomized_profile(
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
    let mut supported_groups = supported_backend_groups(config, supports_tls12, supports_tls13);
    supported_groups.retain(|g| is_randomized_modern_group(*g));
    if supported_groups.is_empty() {
        return Err(profile_error(
            "randomized profile provider has no supported modern key-exchange groups",
        ));
    }
    if config.explicit_key_exchange_groups.is_none() && is_reality && !supported_groups.contains(&NamedGroup::X25519) {
        return Err(profile_error("REALITY randomized profile requires X25519"));
    }
    if let Some(explicit) = &config.explicit_key_exchange_groups {
        if explicit.is_empty() {
            return Err(profile_error("explicit keyExchangeGroups must not be empty"));
        }
        let mut seen = Vec::with_capacity(explicit.len());
        for group in explicit {
            if config.disable_pq_key_exchange && is_pq_hybrid_group(*group) {
                return Err(profile_error(
                    "disablePqKeyExchange cannot be combined with explicit PQ keyExchangeGroups",
                ));
            }
            if !is_randomized_modern_group(*group) {
                return Err(profile_error(
                    "randomized explicit keyExchangeGroups only permits modern ECDHE and X25519MLKEM768/secp256r1MLKEM768",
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
        if is_reality
            && !seen.contains(&NamedGroup::X25519)
            && !( !config.disable_pq_key_exchange && seen.contains(&NamedGroup::X25519MLKEM768) )
        {
            return Err(profile_error(
                "REALITY keyExchangeGroups requires X25519 or X25519MLKEM768",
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

fn validate_profile(
    profile: ClientHelloProfile,
    config: &ClientConfig,
    _server_name: &ServerName<'_>,
    extra_exts: &ClientExtensionsInput<'_>,
    is_quic: bool,
) -> Result<(), Error> {
    if is_quic || extra_exts.transport_parameters.is_some() {
        if profile == ClientHelloProfile::Chrome133 {
            return validate_chrome_quic_profile(config, extra_exts);
        }
        return Err(profile_error(
            "only Chrome133 ClientHello profile is supported over QUIC",
        ));
    }
    match &config.ech_mode {
        None => {}
        Some(EchMode::Grease(_)) => {
            return Err(profile_error(
                "browser profile owns GREASE ECH and cannot be combined with configured GREASE ECH",
            ));
        }
        // No version-aligned real Safari ECH capture exists yet; fail closed
        // until a macOS Safari 26.3 capture defines the Outer/Inner split.
        Some(EchMode::Enable(_)) if profile == ClientHelloProfile::Safari26_3 => {
            return Err(profile_error(
                "Safari26_3 profile cannot be combined with real ECH",
            ));
        }
        Some(EchMode::Enable(_)) => {
            if !config.supports_version(ProtocolVersion::TLSv1_3, Protocol::Tcp) {
                return Err(profile_error("real ECH requires TLS 1.3"));
            }
            if config.client_hello_session_id_provider.is_some() {
                return Err(profile_error(
                    "custom ClientHello session IDs cannot be combined with real ECH",
                ));
            }
        }
    }
    if config.enable_early_data {
        return Err(profile_error("browser TCP profiles do not enable 0-RTT"));
    }
    if profile == ClientHelloProfile::Randomized {
        return validate_randomized_profile(config, extra_exts);
    }
    if profile == ClientHelloProfile::Golang1_26_8 {
        return validate_go_profile(config, extra_exts);
    }
    // uTLS hostnameInSNI omits the SNI extension for an IP identity. The
    // normal rustls SNI encoder already does that, while retaining the same
    // IP identity for certificate verification. Do not require a DNS name.
    let real_ech = matches!(config.ech_mode, Some(EchMode::Enable(_)));
    if !config.supports_version(ProtocolVersion::TLSv1_3, Protocol::Tcp)
        || (!real_ech && !config.supports_version(ProtocolVersion::TLSv1_2, Protocol::Tcp))
    {
        return Err(profile_error(
            "browser profile requires both TLS 1.2 and TLS 1.3",
        ));
    }
    // Explicit ALPN (spec L1573) is honoured on the frozen template: the
    // template keeps its structure, the ALPN slot carries the final offer
    // (including ["h2"] or an omitted extension) and ALPS follows P0-01.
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
            "browser profile ALPN entries must be 1..255 bytes with total <=65535",
        ));
    }
    // Legacy-only advertisements do not expand provider capabilities.
    if compression_algorithms(profile).iter().any(|algorithm| {
        !config
            .cert_decompressors
            .iter()
            .any(|decompressor| decompressor.algorithm() == *algorithm)
    }) {
        return Err(profile_error(match profile {
            ClientHelloProfile::Chrome133 => "Chrome133 requires Brotli certificate decompression",
            ClientHelloProfile::Firefox148 => {
                "Firefox148 requires Zlib, Brotli and Zstd certificate decompression"
            }
            ClientHelloProfile::Safari26_3 => "Safari26_3 requires Zlib certificate decompression",
            ClientHelloProfile::Golang1_26_8 | ClientHelloProfile::Randomized => {
                unreachable!("handled before browser check")
            }
        }));
    }
    let groups: Vec<_> = config
        .provider
        .kx_groups
        .iter()
        .map(|group| group.name())
        .collect();
    if config.explicit_key_exchange_groups.is_none() && !config.disable_pq_key_exchange {
        if groups.first() != Some(&NamedGroup::X25519MLKEM768)
            || [
                NamedGroup::X25519,
                NamedGroup::secp256r1,
                NamedGroup::secp384r1,
            ]
            .iter()
            .any(|required| !groups.contains(required))
        {
            return Err(profile_error(
                "browser profile requires X25519MLKEM768 first and X25519/P-256/P-384 support",
            ));
        }
    }
    let supported_suites: Vec<_> = config
        .provider
        .cipher_suites
        .iter()
        .map(|suite| suite.suite())
        .collect();
    if let Some(explicit) = &config.explicit_tls12_cipher_suites {
        if [0x1301_u16, 0x1302, 0x1303]
            .into_iter()
            .map(CipherSuite::from)
            .any(|s| !supported_suites.contains(&s))
            || explicit.iter().any(|s| !supported_suites.contains(s))
        {
            return Err(profile_error(
                "browser profile provider is missing a required or explicit cipher suite",
            ));
        }
    } else if cipher_suites(profile)
        .iter()
        .take(9)
        .any(|required| !supported_suites.contains(required))
    {
        return Err(profile_error(
            "browser profile provider is missing a required modern cipher suite",
        ));
    }
    let supported_signatures = config.verifier.supported_verify_schemes();
    if signature_schemes(profile)
        .iter()
        .filter(|scheme| {
            !matches!(
                scheme,
                SignatureScheme::ECDSA_SHA1_Legacy | SignatureScheme::RSA_PKCS1_SHA1
            )
        })
        .any(|required| !supported_signatures.contains(required))
    {
        return Err(profile_error(
            "browser profile verifier is missing a required modern signature scheme",
        ));
    }
    Ok(())
}

pub(super) fn compression_algorithms(
    profile: ClientHelloProfile,
) -> Vec<CertificateCompressionAlgorithm> {
    use CertificateCompressionAlgorithm::{Brotli, Zlib, Zstd};
    match profile {
        ClientHelloProfile::Chrome133 => vec![Brotli],
        ClientHelloProfile::Firefox148 => vec![Zlib, Brotli, Zstd],
        ClientHelloProfile::Safari26_3 => vec![Zlib],
        ClientHelloProfile::Golang1_26_8 | ClientHelloProfile::Randomized => Vec::new(),
    }
}

fn cipher_suites(profile: ClientHelloProfile) -> Vec<CipherSuite> {
    let ids: &[u16] = match profile {
        ClientHelloProfile::Chrome133 => {
            return chrome_cipher_suites(crate::crypto::has_aes_gcm_hardware());
        }
        ClientHelloProfile::Firefox148 => &[
            0x1301, 0x1303, 0x1302, 0xc02b, 0xc02f, 0xcca9, 0xcca8, 0xc02c, 0xc030, 0xc00a, 0xc009,
            0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035,
        ],
        ClientHelloProfile::Safari26_3 => &[
            0x1302, 0x1303, 0x1301, 0xc02c, 0xc02b, 0xcca9, 0xc030, 0xc02f, 0xcca8, 0xc00a, 0xc009,
            0xc014, 0xc013, 0x009d, 0x009c, 0x0035, 0x002f, 0xc008, 0xc012, 0x000a,
        ],
        ClientHelloProfile::Golang1_26_8 | ClientHelloProfile::Randomized => {
            return go_cipher_suites(crate::crypto::has_aes_gcm_hardware());
        }
    };
    ids.iter().copied().map(CipherSuite::from).collect()
}

fn signature_schemes(profile: ClientHelloProfile) -> Vec<SignatureScheme> {
    let ids: &[u16] = match profile {
        ClientHelloProfile::Chrome133 => &[
            0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601,
        ],
        ClientHelloProfile::Firefox148 => &[
            0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0203, 0x0201,
        ],
        ClientHelloProfile::Safari26_3 => &[
            0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0805, 0x0501, 0x0806, 0x0601, 0x0201,
        ],
        ClientHelloProfile::Golang1_26_8 | ClientHelloProfile::Randomized => &[
            0x0804, 0x0403, 0x0807, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0503, 0x0603,
        ],
    };
    ids.iter().copied().map(SignatureScheme::from).collect()
}

fn grease_value(seed: u16) -> u16 {
    let value = (seed & 0x00f0) | 0x000a;
    value | (value << 8)
}

fn secure_shuffle<T>(random: &dyn SecureRandom, values: &mut [T]) -> Result<(), Error> {
    for index in (1..values.len()).rev() {
        let swap_with = random_below(random, index + 1)?;
        values.swap(index, swap_with);
    }
    Ok(())
}

fn random_below(random: &dyn SecureRandom, upper: usize) -> Result<usize, Error> {
    debug_assert!((1..=256).contains(&upper));
    let acceptance_limit = 256 - (256 % upper);
    loop {
        let mut byte = [0u8; 1];
        random.fill(&mut byte)?;
        if usize::from(byte[0]) < acceptance_limit {
            return Ok(usize::from(byte[0]) % upper);
        }
    }
}

fn profile_error(message: &'static str) -> Error {
    Error::General(format!("ClientHello profile error: {message}"))
}

fn validate_go_profile(
    config: &ClientConfig,
    extra_exts: &ClientExtensionsInput<'_>,
) -> Result<(), Error> {
    if config.max_fragment_size.is_some() {
        return Err(profile_error(
            "Go 1.26.8 profile requires default TLS record fragmentation",
        ));
    }
    if cfg!(feature = "fips") || config.provider.secure_random.fips() || config.provider.fips() {
        return Err(profile_error(
            "Go 1.26.8 profile requires a non-FIPS provider",
        ));
    }
    if !cfg!(feature = "std")
        || !cfg!(any(
            target_arch = "x86",
            target_arch = "x86_64",
            target_arch = "aarch64",
            target_arch = "powerpc64",
            target_arch = "riscv64",
            target_arch = "arm",
            target_arch = "s390x",
            target_arch = "loongarch64"
        ))
    {
        return Err(profile_error(
            "Go 1.26.8 hardware selection is unavailable on this target",
        ));
    }
    let real_ech = matches!(config.ech_mode, Some(EchMode::Enable(_)));
    if !config.supports_version(ProtocolVersion::TLSv1_3, Protocol::Tcp)
        || (!real_ech && !config.supports_version(ProtocolVersion::TLSv1_2, Protocol::Tcp))
    {
        return Err(profile_error(
            "Go 1.26.8 profile requires both TLS 1.2 and TLS 1.3",
        ));
    }
    // Go permits any nonempty one-byte ALPN entry and a u16 total length.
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
            "Go 1.26.8 ALPN entries must be 1..255 bytes with total <=65535",
        ));
    }
    let groups: Vec<_> = config.provider.kx_groups.iter().map(|g| g.name()).collect();
    if config.explicit_key_exchange_groups.is_none() && !config.disable_pq_key_exchange {
        if groups.first() != Some(&NamedGroup::X25519MLKEM768)
            || [
                NamedGroup::secp256r1MLKEM768,
                NamedGroup::secp384r1MLKEM1024,
                NamedGroup::X25519,
                NamedGroup::secp256r1,
                NamedGroup::secp384r1,
                NamedGroup::secp521r1,
            ]
            .iter()
            .any(|g| !groups.contains(g))
        {
            return Err(profile_error(
                "Go 1.26.8 requires all seven real groups with X25519MLKEM768 first",
            ));
        }
    }
    let suites: Vec<_> = config
        .provider
        .cipher_suites
        .iter()
        .map(|s| s.suite())
        .collect();
    if let Some(explicit) = &config.explicit_tls12_cipher_suites {
        if [0x1301_u16, 0x1302, 0x1303]
            .into_iter()
            .map(CipherSuite::from)
            .any(|s| !suites.contains(&s))
            || explicit.iter().any(|s| !suites.contains(s))
        {
            return Err(profile_error(
                "Go 1.26.8 provider is missing a modern or explicit cipher suite",
            ));
        }
    } else if [
        0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0x1301, 0x1302, 0x1303,
    ]
    .into_iter()
    .map(CipherSuite::from)
    .any(|s| !suites.contains(&s))
    {
        return Err(profile_error(
            "Go 1.26.8 provider is missing a modern cipher suite",
        ));
    }
    let schemes = config.verifier.supported_verify_schemes();
    if signature_schemes(ClientHelloProfile::Golang1_26_8)
        .iter()
        .any(|s| !schemes.contains(s))
    {
        return Err(profile_error(
            "Go 1.26.8 verifier is missing a signature scheme",
        ));
    }
    Ok(())
}

fn chrome_cipher_suites(aes: bool) -> Vec<CipherSuite> {
    let ids: &[u16] = if aes {
        &[
            0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014,
            0x009c, 0x009d, 0x002f, 0x0035,
        ]
    } else {
        &[
            0x1303, 0x1301, 0x1302, 0xcca9, 0xcca8, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xc013, 0xc014,
            0x009c, 0x009d, 0x002f, 0x0035,
        ]
    };
    ids.iter().copied().map(CipherSuite::from).collect()
}

fn go_cipher_suites(aes: bool) -> Vec<CipherSuite> {
    let ids: &[u16] = if aes {
        &[
            0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc009, 0xc013, 0xc00a, 0xc014, 0x1301,
            0x1302, 0x1303,
        ]
    } else {
        &[
            0xcca9, 0xcca8, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xc009, 0xc013, 0xc00a, 0xc014, 0x1303,
            0x1301, 0x1302,
        ]
    };
    ids.iter().copied().map(CipherSuite::from).collect()
}

#[cfg(test)]
#[path = "go1268_tests.rs"]
mod go1268_tests;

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
    use crate::sync::Arc;
    use std::collections::HashSet;

    #[test]
    fn no_aes_hardware_weights_chacha20_first_frequently() {
        let random = crate::crypto::aws_lc_rs::randomized_provider().secure_random;
        let mut rng = CsprngStream::new(random).unwrap();
        let mut no_aes_chacha_first = 0usize;
        for _ in 0..200 {
            let mut suites = RANDOMIZED_TLS13_SUITES.to_vec();
            shuffle_tls13_suites(&mut rng, &mut suites, false).unwrap();
            assert_eq!(suites.len(), 3);
            if suites[0] == CipherSuite::TLS13_CHACHA20_POLY1305_SHA256 {
                no_aes_chacha_first += 1;
            }
        }
        assert!(no_aes_chacha_first >= 120, "expected >=60% ChaCha20 first without AES hw, got {no_aes_chacha_first}/200");
    }

    #[test]
    fn randomized_profile_enforces_single_source_keyshare_and_preserves_alpn() {
        let mut config = ClientConfig::builder_with_provider(Arc::new(
            crate::crypto::aws_lc_rs::randomized_provider(),
        ))
        .with_protocol_versions(&[&crate::version::TLS13, &crate::version::TLS12])
        .unwrap()
        .with_root_certificates(crate::RootCertStore::empty())
        .with_no_client_auth()
        .with_client_hello_profile(ClientHelloProfile::Randomized);
        config.alpn_protocols = vec![b"h2".to_vec()];
        let config = Arc::new(config);
        let server_name = ServerName::try_from("randomized.test").unwrap();

        let mut distinct_groups = HashSet::new();
        for _ in 0..128 {
            let mut conn = ClientConnection::new(Arc::clone(&config), server_name.clone()).unwrap();
            let mut wire = Vec::new();
            conn.write_tls(&mut wire).unwrap();
            assert!(&wire[..3] == &[22, 3, 1]);
            let mut acceptor = crate::server::Acceptor::default();
            acceptor.read_tls(&mut wire.as_slice()).unwrap();
            let accepted = acceptor.accept().unwrap().unwrap();
            let hello = accepted.client_hello();
            let alpn: Vec<&[u8]> = hello.alpn().map(Iterator::collect).unwrap_or_default();
            assert_eq!(alpn, vec![b"h2".as_slice()]);
            let sg = accepted
                .client_hello()
                .named_groups()
                .expect("named_groups present")
                .to_vec();
            distinct_groups.insert(sg);
        }
        assert!(distinct_groups.len() > 8);
    }
}
