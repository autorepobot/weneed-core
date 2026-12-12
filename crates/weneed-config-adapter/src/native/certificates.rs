// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde_json::Value;
use weneed_routing_core::DnsResolverId;
use zeroize::Zeroizing;

use super::dns::{DnsReferences, NativeDnsPlan};
use super::sni_router::{SniPattern, SniRouterInboundPlan, SniRouterRule, SniRouterTarget};
use super::{
    NativeApiListenEndpoint, NativeApiPlan, NativeDnsInboundPlan, NativeDnsInboundTransport,
    NativeStatePlan, invalid, missing, optional_string, required_string, take_object,
};
use crate::json::JsonObject;
use crate::{
    AddressPlan, ConfigError, ConfigWarning, InboundHandlerPlan, InboundProtocolPlan,
    OutboundHandlerPlan, OutboundProtocolPlan, RemoteOrigin, ServerCertEntryPlan,
    StaticTlsMaterial, StreamSecurityPlan, TlsMaterial,
};

mod providers;

pub(crate) use providers::decode_base64_any;
pub(super) use providers::material_path;
use providers::{parse_acme, parse_cloudflare_origin_ca, parse_local_ca, static_material};

/// Redacted secret wrapper (`Debug` never exposes raw material).
#[derive(Clone, Eq, PartialEq)]
pub struct RedactedSecret(Zeroizing<String>);

impl RedactedSecret {
    #[must_use]
    pub fn new(value: String) -> Self {
        Self(Zeroizing::new(value))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for RedactedSecret {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("[REDACTED]")
    }
}

/// Signing key algorithm configured on `acme.keyType` / `cloudflareOriginCa.keyType`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Hash)]
pub enum CertKeyType {
    #[default]
    P256,
    P384,
    Ed25519,
    Rsa2048,
    Rsa4096,
}

impl CertKeyType {
    fn parse(raw: &str, path: &str) -> Result<Self, ConfigError> {
        match raw {
            "p256" => Ok(Self::P256),
            "p384" => Ok(Self::P384),
            "ed25519" => Ok(Self::Ed25519),
            "rsa2048" => Ok(Self::Rsa2048),
            "rsa4096" => Ok(Self::Rsa4096),
            _ => Err(invalid(
                path,
                "supported keyType values are p256, p384, ed25519, rsa2048, and rsa4096",
            )),
        }
    }

    #[must_use]
    pub const fn cf_origin_request_type(self) -> Option<&'static str> {
        match self {
            Self::P256 => Some("origin-ecc"),
            Self::Rsa2048 => Some("origin-rsa"),
            Self::P384 | Self::Ed25519 | Self::Rsa4096 => None,
        }
    }
}

/// Exact DNS domain or single-label wildcard `*.example.com` pattern.
#[derive(Clone, Debug, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub enum DomainPatternPlan {
    Exact(String),
    WildcardSuffix(String),
}

impl DomainPatternPlan {
    #[must_use]
    pub fn matches(&self, normalized_domain: &str) -> bool {
        match self {
            Self::Exact(exact) => normalized_domain == exact,
            Self::WildcardSuffix(suffix) => {
                let Some(prefix) = normalized_domain.strip_suffix(suffix) else {
                    return false;
                };
                let Some(label) = prefix.strip_suffix('.') else {
                    return false;
                };
                !label.is_empty() && !label.contains('.')
            }
        }
    }

    #[must_use]
    pub fn as_pattern_string(&self) -> String {
        match self {
            Self::Exact(exact) => exact.clone(),
            Self::WildcardSuffix(suffix) => format!("*.{suffix}"),
        }
    }
}

/// One normalized SAN identifier managed by an `acme` provider (`L1641`).
#[derive(Clone, Debug, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub enum AcmeIdentifierPlan {
    DnsExact(String),
    DnsWildcard(String),
    Ip(IpAddr),
}

impl AcmeIdentifierPlan {
    #[must_use]
    pub fn as_display_string(&self) -> String {
        match self {
            Self::DnsExact(d) => d.clone(),
            Self::DnsWildcard(suffix) => format!("*.{suffix}"),
            Self::Ip(ip) => ip.to_string(),
        }
    }

    /// Returns the TLS-ALPN-01 SNI expected by the CA (RFC 8738 §6 reverses IPs into `.arpa`).
    #[must_use]
    pub fn tls_alpn_challenge_sni(&self) -> Option<String> {
        match self {
            Self::DnsExact(d) => Some(d.clone()),
            Self::DnsWildcard(_) => None,
            Self::Ip(ip) => Some(ip_to_acme_arpa(*ip)),
        }
    }
}

/// Converts an IPv4 or IPv6 literal to its RFC 8738 §6 `.in-addr.arpa` / `.ip6.arpa` SNI.
#[must_use]
pub fn ip_to_acme_arpa(ip: IpAddr) -> String {
    match ip.to_canonical() {
        IpAddr::V4(v4) => {
            let [a, b, c, d] = v4.octets();
            format!("{d}.{c}.{b}.{a}.in-addr.arpa")
        }
        IpAddr::V6(v6) => {
            let octets = v6.octets();
            let mut out = String::with_capacity(64 + 9);
            for &byte in octets.iter().rev() {
                let lo = byte & 0x0f;
                let hi = (byte >> 4) & 0x0f;
                out.push(char::from(hex_digit(lo)));
                out.push('.');
                out.push(char::from(hex_digit(hi)));
                out.push('.');
            }
            out.push_str("ip6.arpa");
            out
        }
    }
}

const fn hex_digit(nibble: u8) -> u8 {
    match nibble {
        0..=9 => b'0' + nibble,
        _ => b'a' + (nibble - 10),
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AcmeCaPlan {
    LetsEncrypt,
    LetsEncryptStaging,
    ZeroSsl,
    Google,
    CustomUrl {
        directory_url: Box<str>,
        origin: RemoteOrigin,
        is_loopback_http: bool,
    },
}

impl AcmeCaPlan {
    #[must_use]
    pub fn directory_url(&self) -> &str {
        match self {
            Self::LetsEncrypt => "https://acme-v02.api.letsencrypt.org/directory",
            Self::LetsEncryptStaging => "https://acme-staging-v02.api.letsencrypt.org/directory",
            Self::ZeroSsl => "https://acme.zerossl.com/v2/DV90",
            Self::Google => "https://dv.acme-v02.api.pki.goog/directory",
            Self::CustomUrl { directory_url, .. } => directory_url,
        }
    }

    #[must_use]
    pub const fn is_lets_encrypt(&self) -> bool {
        matches!(self, Self::LetsEncrypt | Self::LetsEncryptStaging)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AcmeEabPlan {
    pub key_id: Box<str>,
    pub mac_key: RedactedSecret,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AcmeDns01ProviderPlan {
    Cloudflare {
        api_token: RedactedSecret,
        zone_token: Option<RedactedSecret>,
    },
    AliDns {
        access_key_id: Box<str>,
        access_key_secret: RedactedSecret,
        region_id: Option<Box<str>>,
        security_token: Option<RedactedSecret>,
    },
    AcmeDns {
        username: Box<str>,
        password: RedactedSecret,
        subdomain: Box<str>,
        server_url: Box<str>,
        server_origin: RemoteOrigin,
        is_loopback_http: bool,
    },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AcmeDns01Plan {
    pub provider: AcmeDns01ProviderPlan,
    pub ttl_secs: u64,
    pub propagation_delay_secs: u64,
    pub propagation_timeout_secs: u64,
    pub resolvers: Box<[SocketAddr]>,
    pub override_domain: Option<Box<str>>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AcmeChallengePlan {
    TlsAlpn01 {
        listen: Box<[SocketAddr]>,
    },
    Http01 {
        listen: Box<[SocketAddr]>,
        default_port_80: bool,
    },
    Dns01(AcmeDns01Plan),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NativeLocalCaPlan {
    pub ca_cert: TlsMaterial,
    pub ca_key: TlsMaterial,
    pub auto_reload: bool,
    pub include_ca_in_chain: bool,
    pub validity_secs: u64,
    pub allowed_domains: Option<Box<[DomainPatternPlan]>>,
    pub max_cached_certs: usize,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CloudflareAuthPlan {
    ApiToken(RedactedSecret),
    OriginCaKey(RedactedSecret),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NativeCloudflareOriginCaPlan {
    pub domains: Box<[DomainPatternPlan]>,
    pub auth: CloudflareAuthPlan,
    pub key_type: CertKeyType,
    pub validity_days: u32,
    pub data_dir: PathBuf,
    pub detour: Option<Box<str>>,
    pub detour_index: Option<usize>,
    pub domain_resolver: Option<DnsResolverId>,
    pub detour_solely_self_dependent: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NativeAcmePlan {
    pub domains: Box<[AcmeIdentifierPlan]>,
    pub default_server_name: Box<str>,
    pub ca: AcmeCaPlan,
    pub email: Option<Box<str>>,
    pub account_key: Option<TlsMaterial>,
    pub data_dir: PathBuf,
    pub key_type: CertKeyType,
    pub profile: Box<str>,
    pub external_account: Option<AcmeEabPlan>,
    pub ocsp_stapling: bool,
    pub ca_cert: Option<TlsMaterial>,
    pub detour: Option<Box<str>>,
    pub detour_index: Option<usize>,
    pub domain_resolver: Option<DnsResolverId>,
    pub challenge: AcmeChallengePlan,
    pub detour_solely_self_dependent: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum NativeCertificateProviderKind {
    Static {
        material: Arc<StaticTlsMaterial>,
        ocsp_stapling: bool,
    },
    LocalCa(NativeLocalCaPlan),
    CloudflareOriginCa(NativeCloudflareOriginCaPlan),
    Acme(Box<NativeAcmePlan>),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NativeCertificateProviderPlan {
    pub tag: Box<str>,
    pub name: Option<Box<str>>,
    pub kind: NativeCertificateProviderKind,
}

struct ProviderSlot {
    order: usize,
    tag_path: String,
    ocsp_path: Option<String>,
    detour: Option<(String, String)>,
    domain_resolver: Option<(String, String)>,
    data_dir_path: Option<String>,
    plan: NativeCertificateProviderPlan,
}

pub(super) struct CertificateFinishCtx<'a> {
    pub(super) inbounds: &'a [InboundHandlerPlan],
    pub(super) dns_inbounds: &'a [NativeDnsInboundPlan],
    pub(super) api: &'a NativeApiPlan,
    pub(super) outbounds: &'a [OutboundHandlerPlan],
    pub(super) tcp_sockets: &'a HashSet<SocketAddr>,
    pub(super) dns_plan: &'a NativeDnsPlan,
}

pub(super) struct Certificates<'a> {
    directory: Option<&'a Path>,
    tun_platform: super::TunHostPlatform,
    providers: BTreeMap<String, ProviderSlot>,
    used_as_server: HashSet<String>,
    used_as_client: HashSet<String>,
}

impl<'a> Certificates<'a> {
    pub(super) const fn directory(&self) -> Option<&Path> {
        self.directory
    }

    pub(super) const fn tun_platform(&self) -> super::TunHostPlatform {
        self.tun_platform
    }

    #[allow(
        clippy::too_many_lines,
        reason = "certificate provider registry parser dispatches static, localCa, cloudflareOriginCa, and acme declarations in one pass"
    )]
    pub(super) fn parse(
        values: Vec<Value>,
        directory: Option<&'a Path>,
        state: Option<&NativeStatePlan>,
        tun_platform: super::TunHostPlatform,
        warnings: &mut Vec<ConfigWarning>,
    ) -> Result<Self, ConfigError> {
        let mut providers = BTreeMap::new();
        let mut used_data_dirs: HashSet<PathBuf> = HashSet::new();

        for (index, value) in values.into_iter().enumerate() {
            let mut entry = JsonObject::from_value(value, format!("$.certificates[{index}]"))?;
            let tag = required_string(&mut entry, "tag")?;
            let tag_path = entry.field_path("tag");
            if !super::rules::valid_rule_set_tag(&tag) || providers.contains_key(&tag) {
                return Err(invalid(
                    &tag_path,
                    "invalid or duplicate certificate provider tag",
                ));
            }
            let name = optional_string(&mut entry, "name")?;
            if name.as_deref().is_some_and(str::is_empty) {
                return Err(invalid(
                    entry.field_path("name"),
                    "certificate provider name must be non-empty when present",
                ));
            }
            let type_path = entry.field_path("type");
            let kind_str = required_string(&mut entry, "type")?;
            let settings =
                take_object(&mut entry, "settings")?.ok_or_else(|| missing(&entry, "settings"))?;
            entry.finish()?;

            let slot = match kind_str.as_str() {
                "static" => {
                    let (material, ocsp_path) = static_material(settings, directory)?;
                    let ocsp_stapling = ocsp_path.is_some();
                    ProviderSlot {
                        order: index,
                        tag_path,
                        ocsp_path,
                        detour: None,
                        domain_resolver: None,
                        data_dir_path: None,
                        plan: NativeCertificateProviderPlan {
                            tag: tag.clone().into_boxed_str(),
                            name: name.map(String::into_boxed_str),
                            kind: NativeCertificateProviderKind::Static {
                                material: Arc::new(material),
                                ocsp_stapling,
                            },
                        },
                    }
                }
                "localCa" => {
                    let local_ca = parse_local_ca(settings, directory, warnings)?;
                    ProviderSlot {
                        order: index,
                        tag_path,
                        ocsp_path: None,
                        detour: None,
                        domain_resolver: None,
                        data_dir_path: None,
                        plan: NativeCertificateProviderPlan {
                            tag: tag.clone().into_boxed_str(),
                            name: name.map(String::into_boxed_str),
                            kind: NativeCertificateProviderKind::LocalCa(local_ca),
                        },
                    }
                }
                "cloudflareOriginCa" => {
                    let parsed = parse_cloudflare_origin_ca(
                        &tag,
                        settings,
                        directory,
                        state,
                        &mut used_data_dirs,
                    )?;
                    ProviderSlot {
                        order: index,
                        tag_path,
                        ocsp_path: None,
                        detour: parsed.detour,
                        domain_resolver: parsed.domain_resolver,
                        data_dir_path: Some(parsed.data_dir_path),
                        plan: NativeCertificateProviderPlan {
                            tag: tag.clone().into_boxed_str(),
                            name: name.map(String::into_boxed_str),
                            kind: NativeCertificateProviderKind::CloudflareOriginCa(parsed.plan),
                        },
                    }
                }
                "acme" => {
                    let parsed = parse_acme(
                        &tag,
                        settings,
                        directory,
                        state,
                        &mut used_data_dirs,
                        warnings,
                    )?;
                    ProviderSlot {
                        order: index,
                        tag_path,
                        ocsp_path: None,
                        detour: parsed.detour,
                        domain_resolver: parsed.domain_resolver,
                        data_dir_path: Some(parsed.data_dir_path),
                        plan: NativeCertificateProviderPlan {
                            tag: tag.clone().into_boxed_str(),
                            name: name.map(String::into_boxed_str),
                            kind: NativeCertificateProviderKind::Acme(Box::new(parsed.plan)),
                        },
                    }
                }
                _ => {
                    return Err(invalid(
                        type_path,
                        "supported certificate provider types are static, acme, localCa, and cloudflareOriginCa",
                    ));
                }
            };
            providers.insert(tag, slot);
        }

        Ok(Self {
            directory,
            tun_platform,
            providers,
            used_as_server: HashSet::new(),
            used_as_client: HashSet::new(),
        })
    }

    /// Resolves one entry in `security.settings.certificates[]`, returning `(entry, opt_inplace_acme_tag)`.
    pub(super) fn server_entry(
        &mut self,
        mut entry: JsonObject,
    ) -> Result<(ServerCertEntryPlan, Option<Box<str>>), ConfigError> {
        if let Some(tag) = optional_string(&mut entry, "provider")? {
            let provider_path = entry.field_path("provider");
            let slot = self.providers.get(&tag).ok_or_else(|| {
                invalid(&provider_path, "certificate provider tag does not exist")
            })?;
            entry.finish()?;
            self.used_as_server.insert(tag.clone());
            let inplace_acme = match &slot.plan.kind {
                NativeCertificateProviderKind::Acme(acme)
                    if matches!(
                        acme.challenge,
                        AcmeChallengePlan::TlsAlpn01 { ref listen } if listen.is_empty()
                    ) =>
                {
                    Some(tag.clone().into_boxed_str())
                }
                _ => None,
            };
            Ok((
                ServerCertEntryPlan::ProviderRef {
                    tag: tag.into_boxed_str(),
                },
                inplace_acme,
            ))
        } else {
            let (material, ocsp_stapling) = static_material(entry, self.directory)?;
            Ok((
                ServerCertEntryPlan::Static {
                    material: Arc::new(material),
                    ocsp_stapling: ocsp_stapling.is_some(),
                },
                None,
            ))
        }
    }

    pub(super) fn client_material(
        &mut self,
        mut entry: JsonObject,
        warnings: &mut Vec<ConfigWarning>,
    ) -> Result<Arc<StaticTlsMaterial>, ConfigError> {
        if let Some(tag) = optional_string(&mut entry, "provider")? {
            let provider_path = entry.field_path("provider");
            let slot = self.providers.get(&tag).ok_or_else(|| {
                invalid(&provider_path, "certificate provider tag does not exist")
            })?;
            let NativeCertificateProviderKind::Static { material, .. } = &slot.plan.kind else {
                return Err(invalid(
                    &provider_path,
                    "clientCert provider reference only supports certificate providers of type \"static\"",
                ));
            };
            let result = Arc::clone(material);
            entry.finish()?;
            self.used_as_client.insert(tag);
            Ok(result)
        } else {
            let (material, ocsp_stapling) = static_material(entry, self.directory)?;
            if let Some(ocsp_path) = ocsp_stapling {
                warnings.push(ConfigWarning {
                    path: ocsp_path,
                    message: "ocspStapling is ignored when certificate material is used as clientCert"
                        .into(),
                });
            }
            Ok(Arc::new(material))
        }
    }

    /// Synthesizes transparent RFC 8738 §6 reverse `.in-addr.arpa` / `.ip6.arpa` routes
    /// into `sniRouter` tables when an internal TLS inbound uses in-place `tlsAlpn01` on IP literals (`L1660`).
    #[allow(
        clippy::too_many_lines,
        reason = "synthesizes RFC 8738 reverse-IP SNI routes across inbound TCP listeners, DNS listeners, and sniRouter tables"
    )]
    pub(super) fn apply_sni_router_acme_ip_mappings(
        &self,
        inbounds: &mut [InboundHandlerPlan],
        dns_inbounds: &[NativeDnsInboundPlan],
    ) {
        type ArpaCandidateEntry = ((bool, usize), String, String, String);
        let mut target_ip_arps: HashMap<(bool, usize), Vec<(String, String)>> = HashMap::new();
        for (idx, inbound) in inbounds.iter().enumerate() {
            if !inbound_supports_tcp_tls(inbound) {
                continue;
            }
            let Some(raw) = inbound_server_tls(inbound) else {
                continue;
            };
            for tag in raw.inplace_acme_tags() {
                if let Some(slot) = self.providers.get(tag.as_ref())
                    && let NativeCertificateProviderKind::Acme(acme) = &slot.plan.kind
                {
                    for id in &acme.domains {
                        if let AcmeIdentifierPlan::Ip(ip) = id {
                            let arpa = ip_to_acme_arpa(*ip);
                            target_ip_arps
                                .entry((false, idx))
                                .or_default()
                                .push((tag.to_string(), arpa));
                        }
                    }
                }
            }
        }
        for (idx, dns_inb) in dns_inbounds.iter().enumerate() {
            let tls_plan = match dns_inb.transport() {
                NativeDnsInboundTransport::Dot(t) => Some(t),
                NativeDnsInboundTransport::Doh(doh) => doh.tls(),
                _ => None,
            };
            let Some(raw) = tls_plan else {
                continue;
            };
            for tag in raw.inplace_acme_tags() {
                if let Some(slot) = self.providers.get(tag.as_ref())
                    && let NativeCertificateProviderKind::Acme(acme) = &slot.plan.kind
                {
                    for id in &acme.domains {
                        if let AcmeIdentifierPlan::Ip(ip) = id {
                            let arpa = ip_to_acme_arpa(*ip);
                            target_ip_arps
                                .entry((true, idx))
                                .or_default()
                                .push((tag.to_string(), arpa));
                        }
                    }
                }
            }
        }
        if target_ip_arps.is_empty() {
            return;
        }
        for inbound in inbounds.iter_mut() {
            let Some(sr) = inbound.sni_router() else {
                continue;
            };
            let mut arpa_candidates: HashMap<String, Vec<ArpaCandidateEntry>> = HashMap::new();
            let mut push_target = |key: (bool, usize), target_tag: &str, target_path: &str| {
                if let Some(items) = target_ip_arps.get(&key) {
                    for (prov_tag, arpa) in items {
                        arpa_candidates.entry(arpa.clone()).or_default().push((
                            key,
                            prov_tag.clone(),
                            target_tag.to_owned(),
                            target_path.to_owned(),
                        ));
                    }
                }
            };
            for rule in sr.rules() {
                match rule.target() {
                    SniRouterTarget::Inbound {
                        tag,
                        inbound_index,
                        path,
                    } => push_target((false, *inbound_index), tag, path),
                    SniRouterTarget::DnsInbound {
                        tag,
                        dns_index,
                        path,
                    } => push_target((true, *dns_index), tag, path),
                    SniRouterTarget::Dest(_) => {}
                }
            }
            match sr.default_target() {
                Some(SniRouterTarget::Inbound {
                    tag,
                    inbound_index,
                    path,
                }) => push_target((false, *inbound_index), tag, path),
                Some(SniRouterTarget::DnsInbound {
                    tag,
                    dns_index,
                    path,
                }) => push_target((true, *dns_index), tag, path),
                _ => {}
            }

            let mut rules_to_add = Vec::new();
            for (arpa, mut cands) in arpa_candidates {
                if sr.explicit_match_sni(&arpa).is_some() {
                    continue;
                }
                cands.sort_by_key(|c| c.0);
                cands.dedup_by(|a, b| a.0 == b.0 && a.1 == b.1);
                let distinct_targets: HashSet<(bool, usize)> = cands.iter().map(|c| c.0).collect();
                if distinct_targets.len() == 1
                    && let Some((key, _, target_tag, target_path)) = cands.into_iter().next()
                {
                    let synthetic_target = if key.0 {
                        SniRouterTarget::DnsInbound {
                            tag: target_tag,
                            dns_index: key.1,
                            path: target_path,
                        }
                    } else {
                        SniRouterTarget::Inbound {
                            tag: target_tag,
                            inbound_index: key.1,
                            path: target_path,
                        }
                    };
                    rules_to_add.push(SniRouterRule::synthetic(
                        vec![SniPattern::Exact(arpa)],
                        synthetic_target,
                    ));
                }
            }
            if !rules_to_add.is_empty()
                && let Some(sr_mut) = inbound.sni_router_mut()
            {
                for r in rules_to_add {
                    sr_mut.push_acme_ip_rule(r);
                }
            }
        }
    }

    #[allow(
        clippy::too_many_lines,
        reason = "certificate provider linker validates standalone challenge collisions, detour/DNS deadlocks, and ACME listener reachability"
    )]
    pub(super) fn finish(
        mut self,
        ctx: &CertificateFinishCtx<'_>,
        dns_references: &mut DnsReferences,
        warnings: &mut Vec<ConfigWarning>,
    ) -> Result<Box<[NativeCertificateProviderPlan]>, ConfigError> {
        let CertificateFinishCtx {
            inbounds,
            dns_inbounds,
            api,
            outbounds,
            tcp_sockets,
            dns_plan,
        } = *ctx;
        let mut all_tcp_sockets: Vec<SocketAddr> = tcp_sockets.iter().copied().collect();
        for ep in &api.listeners {
            if let NativeApiListenEndpoint::Tcp { address, .. } = &ep.endpoint {
                all_tcp_sockets.push(*address);
            }
        }

        // 1. Validate standalone challenge listeners against TCP sockets & cross-provider overlaps.
        validate_standalone_challenges(&self.providers, &all_tcp_sockets)?;

        // 2. Link detour / domainResolver and run L08-02 cold-start deadlock check.
        let mut ordered_tags: Vec<String> = self.providers.keys().cloned().collect();
        ordered_tags.sort();
        for tag in &ordered_tags {
            let Some(slot) = self.providers.get_mut(tag) else {
                continue;
            };
            let detour = slot.detour.clone();
            let resolver = slot.domain_resolver.clone();
            let data_dir_path = slot.data_dir_path.clone();

            let resolver_id = resolver
                .as_ref()
                .map(|(rtag, rpath)| {
                    let id = dns_references.link(rtag, rpath)?;
                    let _ = dns_plan.resolver(id.index());
                    Ok::<_, ConfigError>(id)
                })
                .transpose()?;

            let detour_idx = detour
                .as_ref()
                .map(|(dtag, dpath)| {
                    let Some(idx) = outbounds.iter().position(|o| o.tag() == dtag) else {
                        return Err(invalid(
                            dpath,
                            "certificate provider detour outbound does not exist",
                        ));
                    };
                    if !super::group::outbound_supports_tcp(idx, outbounds) {
                        return Err(invalid(
                            dpath,
                            "certificate provider detour outbound does not support TCP relay",
                        ));
                    }
                    Ok(idx)
                })
                .transpose()?;

            let data_dir_opt = match &mut slot.plan.kind {
                NativeCertificateProviderKind::Acme(acme) => {
                    acme.domain_resolver = resolver_id;
                    if let (Some((dtag, _)), Some(idx)) = (&detour, detour_idx) {
                        acme.detour = Some(dtag.clone().into_boxed_str());
                        acme.detour_index = Some(idx);
                    }
                    Some(acme.data_dir.clone())
                }
                NativeCertificateProviderKind::CloudflareOriginCa(cf) => {
                    cf.domain_resolver = resolver_id;
                    if let (Some((dtag, _)), Some(idx)) = (&detour, detour_idx) {
                        cf.detour = Some(dtag.clone().into_boxed_str());
                        cf.detour_index = Some(idx);
                    }
                    Some(cf.data_dir.clone())
                }
                _ => None,
            };

            if let (Some(idx), Some((_, dpath)), Some(data_dir)) =
                (detour_idx, detour.as_ref(), data_dir_opt.as_ref())
            {
                let _ = &data_dir_path;
                let self_dep =
                    check_l08_02_deadlock(tag, idx, dpath, data_dir, inbounds, outbounds, warnings)?;
                match &mut slot.plan.kind {
                    NativeCertificateProviderKind::Acme(acme) => {
                        acme.detour_solely_self_dependent = self_dep;
                    }
                    NativeCertificateProviderKind::CloudflareOriginCa(cf) => {
                        cf.detour_solely_self_dependent = self_dep;
                    }
                    _ => {}
                }
            }
        }

        // 3. L16-02 per-name reachability validation for in-place tlsAlpn01 providers.
        validate_l16_02_inplace_alpn_reachability(
            &self.providers,
            inbounds,
            dns_inbounds,
            api,
        )?;

        // 4. Emit unused / static-clientCert ocspStapling warnings (`L1630`, `L1636`).
        for (tag, slot) in &self.providers {
            let as_server = self.used_as_server.contains(tag);
            let as_client = self.used_as_client.contains(tag);
            if !as_server && !as_client {
                warnings.push(ConfigWarning {
                    path: slot.tag_path.clone(),
                    message: "certificate provider is declared but never referenced".into(),
                });
            } else if !as_server
                && as_client
                && let Some(ocsp_path) = &slot.ocsp_path
            {
                warnings.push(ConfigWarning {
                    path: ocsp_path.clone(),
                    message: "ocspStapling is ignored when certificate material is used as clientCert"
                        .into(),
                });
            }
        }

        let mut ordered_slots: Vec<ProviderSlot> = self.providers.into_values().collect();
        ordered_slots.sort_by_key(|slot| slot.order);
        let compiled = ordered_slots
            .into_iter()
            .map(|slot| slot.plan)
            .collect::<Vec<_>>()
            .into_boxed_slice();
        Ok(compiled)
    }
}

fn check_l08_02_deadlock(
    provider_tag: &str,
    detour_idx: usize,
    detour_path: &str,
    data_dir: &Path,
    inbounds: &[InboundHandlerPlan],
    outbounds: &[OutboundHandlerPlan],
    warnings: &mut Vec<ConfigWarning>,
) -> Result<bool, ConfigError> {
    let reachable = super::group::collect_reachable_outbounds(detour_idx, outbounds);
    let mut leaves = 0usize;
    let mut dependent_leaves = 0usize;

    for &member_idx in &reachable {
        let Some(member) = outbounds.get(member_idx) else {
            continue;
        };
        if matches!(member.protocol(), OutboundProtocolPlan::Group(_)) {
            continue;
        }
        leaves += 1;
        if outbound_depends_on_cert_provider(member, provider_tag, inbounds) {
            dependent_leaves += 1;
        }
    }

    if dependent_leaves == 0 {
        return Ok(false);
    }
    let solely_self = leaves > 0 && dependent_leaves == leaves;
    let has_cached = data_dir.join("cert.pem").is_file() && data_dir.join("cert.key").is_file();
    if solely_self && !has_cached {
        return Err(invalid(
            detour_path,
            "cold-start certificate bootstrap deadlock: detour relies solely on this uncached certificate",
        ));
    }
    warnings.push(ConfigWarning {
        path: detour_path.to_owned(),
        message: "certificate provider detour has a candidate path depending on its own local TLS listener".into(),
    });
    Ok(solely_self)
}

fn outbound_depends_on_cert_provider(
    outbound: &OutboundHandlerPlan,
    provider_tag: &str,
    inbounds: &[InboundHandlerPlan],
) -> bool {
    if let OutboundProtocolPlan::VlessReverse(rev) = outbound.protocol() {
        return inbounds
            .iter()
            .find(|i| i.tag() == rev.inbound_tag())
            .and_then(|vless_in| inbound_server_tls(vless_in))
            .is_some_and(|raw_tls| {
                raw_tls.entries().iter().any(|entry| {
                    matches!(entry, ServerCertEntryPlan::ProviderRef { tag } if tag.as_ref() == provider_tag)
                })
            });
    }
    let Some((target_addr, target_port)) = outbound_server_endpoint(outbound) else {
        return false;
    };
    let target_ip = match target_addr {
        AddressPlan::Ip(ip) => Some(ip.to_canonical()),
        AddressPlan::Domain(d) if d.eq_ignore_ascii_case("localhost") => {
            Some(IpAddr::V4(Ipv4Addr::LOCALHOST))
        }
        AddressPlan::Domain(_) => None,
    };
    let Some(dst_ip) = target_ip else {
        return false;
    };
    let Some(tls_stream) = outbound.stream() else {
        return false;
    };
    if !matches!(tls_stream.security(), StreamSecurityPlan::Tls(_)) {
        return false;
    }

    for inbound in inbounds {
        if !inbound.has_listener() {
            continue;
        }
        if !inbound_listens_on_tcp_endpoint(inbound, dst_ip, target_port) {
            continue;
        }
        if let Some(raw_tls) = inbound_server_tls(inbound)
            && raw_tls.entries().iter().any(|entry| {
                matches!(entry, ServerCertEntryPlan::ProviderRef { tag } if tag.as_ref() == provider_tag)
            })
        {
            return true;
        }
        if let Some(sr) = inbound.sni_router() {
            let mut dep = false;
            sr.for_each_inbound_tag(|target_tag| {
                if let Some(target_inb) = inbounds.iter().find(|i| i.tag() == target_tag)
                    && let Some(raw_tls) = inbound_server_tls(target_inb)
                    && raw_tls.entries().iter().any(|entry| {
                        matches!(entry, ServerCertEntryPlan::ProviderRef { tag } if tag.as_ref() == provider_tag)
                    })
                {
                    dep = true;
                }
            });
            if dep {
                return true;
            }
        }
    }
    false
}

fn outbound_server_endpoint(outbound: &OutboundHandlerPlan) -> Option<(&AddressPlan, u16)> {
    match outbound.protocol() {
        OutboundProtocolPlan::Vless(v) => Some((v.address(), v.port())),
        OutboundProtocolPlan::Vmess(v) => v.native_tcp_endpoint(),
        OutboundProtocolPlan::AnyTls(a) => a.native().and_then(|n| n.tcp_endpoint()).or_else(|| {
            a.native()
                .is_none()
                .then_some((a.address(), a.port()))
        }),
        OutboundProtocolPlan::Hysteria2(h) => h.direct_endpoint(),
        OutboundProtocolPlan::Tuic(t) => t.direct_endpoint(),
        OutboundProtocolPlan::Trojan(t) => t.native().and_then(|n| n.tcp_endpoint()).or_else(|| {
            t.native()
                .is_none()
                .then_some((t.address(), t.port()))
        }),
        OutboundProtocolPlan::Shadowsocks(ss) => ss.tcp_endpoint(),
        OutboundProtocolPlan::Http(h) => Some((h.address(), h.port())),
        OutboundProtocolPlan::Socks(s) => Some((s.address(), s.port())),
        _ => None,
    }
}

fn inbound_listens_on_tcp_endpoint(
    inbound: &InboundHandlerPlan,
    dst_ip: IpAddr,
    dst_port: u16,
) -> bool {
    if !inbound.has_ip_tcp_listener() {
        return false;
    }
    if inbound
        .additional_tcp_listeners()
        .iter()
        .any(|s| s.address.port() == dst_port && ips_could_connect(dst_ip, s.address.ip()))
    {
        return true;
    }
    if inbound.host_selections().iter().any(|hs| {
        hs.networks.contains(&weneed_routing_core::Network::Tcp)
            && hs
                .ports
                .iter()
                .any(|r| dst_port >= r.from() && dst_port <= r.to())
            && hs.terms.iter().any(|t| t.interval.contains(dst_ip))
    }) {
        return true;
    }
    if !inbound_supports_tcp_listener(inbound) {
        return false;
    }
    let port_match = inbound
        .ports()
        .iter()
        .any(|r| dst_port >= r.from() && dst_port <= r.to());
    if !port_match {
        return false;
    }
    match inbound.listen() {
        crate::InboundListenPlan::Ip(ip) => ips_could_connect(dst_ip, *ip),
        crate::InboundListenPlan::Localhost => dst_ip.is_loopback(),
        crate::InboundListenPlan::Any => true,
    }
}

fn ips_could_connect(client_dst: IpAddr, listener_ip: IpAddr) -> bool {
    let client_dst = client_dst.to_canonical();
    let listener_ip = listener_ip.to_canonical();
    client_dst == listener_ip
        || (listener_ip.is_unspecified() && client_dst.is_ipv4() == listener_ip.is_ipv4())
}

#[allow(
    clippy::too_many_lines,
    reason = "collects and cross-checks HTTP-01 and TLS-ALPN-01 standalone challenge claims against all TCP sockets"
)]
fn validate_standalone_challenges(
    providers: &BTreeMap<String, ProviderSlot>,
    all_tcp_sockets: &[SocketAddr],
) -> Result<(), ConfigError> {
    #[derive(Clone, Copy, Eq, PartialEq)]
    enum ChallengeKind {
        Http01,
        TlsAlpn01,
    }

    #[derive(Clone, Eq, PartialEq, Hash)]
    enum ChallengeEndpoint {
        Exact(SocketAddr),
        DefaultPort80,
    }

    impl ChallengeEndpoint {
        fn collides_with_socket(&self, sock: SocketAddr) -> bool {
            match self {
                Self::Exact(a) => tcp_addrs_collide(*a, sock),
                Self::DefaultPort80 => sock.port() == 80,
            }
        }

        fn collides_with(&self, other: &Self) -> bool {
            match (self, other) {
                (Self::Exact(a), Self::Exact(b)) => tcp_addrs_collide(*a, *b),
                (Self::DefaultPort80, Self::DefaultPort80) => true,
                (Self::DefaultPort80, Self::Exact(s)) | (Self::Exact(s), Self::DefaultPort80) => {
                    s.port() == 80
                }
            }
        }
    }

    struct Claim<'a> {
        kind: ChallengeKind,
        endpoint: ChallengeEndpoint,
        path: &'a str,
        domains: BTreeSet<AcmeIdentifierPlan>,
    }

    let mut claims: Vec<Claim<'_>> = Vec::new();
    for slot in providers.values() {
        let NativeCertificateProviderKind::Acme(acme) = &slot.plan.kind else {
            continue;
        };
        let domain_set: BTreeSet<AcmeIdentifierPlan> = acme.domains.iter().cloned().collect();
        match &acme.challenge {
            AcmeChallengePlan::TlsAlpn01 { listen } if !listen.is_empty() => {
                for addr in listen {
                    let ep = ChallengeEndpoint::Exact(*addr);
                    if all_tcp_sockets.iter().any(|s| ep.collides_with_socket(*s)) {
                        return Err(invalid(
                            &slot.tag_path,
                            "standalone tlsAlpn01 challenge listen port collides with inbound or API TCP listener",
                        ));
                    }
                    claims.push(Claim {
                        kind: ChallengeKind::TlsAlpn01,
                        endpoint: ep,
                        path: &slot.tag_path,
                        domains: domain_set.clone(),
                    });
                }
            }
            AcmeChallengePlan::Http01 {
                listen,
                default_port_80,
            } => {
                if *default_port_80 {
                    let ep = ChallengeEndpoint::DefaultPort80;
                    if all_tcp_sockets.iter().any(|s| ep.collides_with_socket(*s)) {
                        return Err(invalid(
                            &slot.tag_path,
                            "default http01 challenge port 80 collides with inbound or API TCP listener",
                        ));
                    }
                    claims.push(Claim {
                        kind: ChallengeKind::Http01,
                        endpoint: ep,
                        path: &slot.tag_path,
                        domains: domain_set.clone(),
                    });
                } else {
                    for addr in listen {
                        let ep = ChallengeEndpoint::Exact(*addr);
                        if all_tcp_sockets.iter().any(|s| ep.collides_with_socket(*s)) {
                            return Err(invalid(
                                &slot.tag_path,
                                "standalone http01 challenge listen port collides with inbound or API TCP listener",
                            ));
                        }
                        claims.push(Claim {
                            kind: ChallengeKind::Http01,
                            endpoint: ep,
                            path: &slot.tag_path,
                            domains: domain_set.clone(),
                        });
                    }
                }
            }
            _ => {}
        }
    }

    for (i, a) in claims.iter().enumerate() {
        for b in claims.get(i + 1..).unwrap_or_default() {
            if !a.endpoint.collides_with(&b.endpoint) {
                continue;
            }
            if a.kind != b.kind {
                return Err(invalid(
                    b.path,
                    "http01 and tlsAlpn01 standalone challenge listeners cannot share a port",
                ));
            }
            if !a.domains.is_disjoint(&b.domains) {
                return Err(invalid(
                    b.path,
                    "standalone challenge listener port conflicts between providers with overlapping domains",
                ));
            }
        }
    }
    Ok(())
}

#[allow(
    clippy::too_many_lines,
    reason = "ACME reachability verifier checks direct TCP listeners, DNS listeners, API listeners, and sniRouter routing for every ACME name"
)]
fn validate_l16_02_inplace_alpn_reachability(
    providers: &BTreeMap<String, ProviderSlot>,
    inbounds: &[InboundHandlerPlan],
    dns_inbounds: &[NativeDnsInboundPlan],
    api: &NativeApiPlan,
) -> Result<(), ConfigError> {
    let inbound_holds_provider = |idx: usize, ptag: &str| -> bool {
        inbounds.get(idx).is_some_and(|inb| {
            inbound_supports_tcp_tls(inb)
                && inbound_server_tls(inb).is_some_and(|raw| {
                    raw.entries().iter().any(
                        |e| matches!(e, ServerCertEntryPlan::ProviderRef { tag } if tag.as_ref() == ptag),
                    )
                })
        })
    };
    let dns_holds_provider = |dns_idx: usize, ptag: &str| -> bool {
        let tls_plan = dns_inbounds.get(dns_idx).and_then(|dns_inb| match dns_inb.transport() {
            NativeDnsInboundTransport::Dot(t) => Some(t),
            NativeDnsInboundTransport::Doh(doh) => doh.tls(),
            _ => None,
        });
        tls_plan.is_some_and(|raw| {
            raw.entries()
                .iter()
                .any(|e| matches!(e, ServerCertEntryPlan::ProviderRef { tag: t } if t.as_ref() == ptag))
        })
    };

    for (tag, slot) in providers {
        let NativeCertificateProviderKind::Acme(acme) = &slot.plan.kind else {
            continue;
        };
        if !matches!(
            acme.challenge,
            AcmeChallengePlan::TlsAlpn01 { ref listen } if listen.is_empty()
        ) {
            continue;
        }

        let mut direct_tcp_refs = 0usize;
        for (idx, inbound) in inbounds.iter().enumerate() {
            if inbound.has_ip_tcp_listener() && inbound_holds_provider(idx, tag) {
                direct_tcp_refs += 1;
            }
        }
        for (dns_idx, dns_inb) in dns_inbounds.iter().enumerate() {
            if dns_inb.has_ip_tcp_listener() && dns_holds_provider(dns_idx, tag) {
                direct_tcp_refs += 1;
            }
        }
        for ep in &api.listeners {
            if let NativeApiListenEndpoint::Tcp { tls: Some(raw), .. } = &ep.endpoint
                && raw
                    .entries()
                    .iter()
                    .any(|e| matches!(e, ServerCertEntryPlan::ProviderRef { tag: t } if t.as_ref() == tag))
            {
                direct_tcp_refs += 1;
            }
        }

        let sni_routers_reaching_provider: Vec<&SniRouterInboundPlan> = inbounds
            .iter()
            .filter_map(|inb| {
                if !inb.has_ip_tcp_listener() {
                    return None;
                }
                let sr = inb.sni_router()?;
                let mut reaches = false;
                for rule in sr.rules() {
                    match rule.target() {
                        SniRouterTarget::Inbound { inbound_index, .. }
                            if inbound_holds_provider(*inbound_index, tag) =>
                        {
                            reaches = true;
                        }
                        SniRouterTarget::DnsInbound { dns_index, .. }
                            if dns_holds_provider(*dns_index, tag) =>
                        {
                            reaches = true;
                        }
                        _ => {}
                    }
                }
                match sr.default_target() {
                    Some(SniRouterTarget::Inbound { inbound_index, .. })
                        if inbound_holds_provider(*inbound_index, tag) =>
                    {
                        reaches = true;
                    }
                    Some(SniRouterTarget::DnsInbound { dns_index, .. })
                        if dns_holds_provider(*dns_index, tag) =>
                    {
                        reaches = true;
                    }
                    _ => {}
                }
                reaches.then_some(sr)
            })
            .collect();

        if direct_tcp_refs == 0 && sni_routers_reaching_provider.is_empty() {
            return Err(invalid(
                &slot.tag_path,
                "in-place tlsAlpn01 ACME provider requires at least one external TCP TLS listener or sniRouter route",
            ));
        }

        // L16-02: validate every managed name / RFC 8738 reverse-IP SNI individually.
        for id in &acme.domains {
            let Some(c_sni) = id.tls_alpn_challenge_sni() else {
                continue;
            };
            let explicit_diverted = sni_routers_reaching_provider.iter().any(|sr| {
                match sr.explicit_match_sni(&c_sni) {
                    Some(SniRouterTarget::Dest(_)) => true,
                    Some(SniRouterTarget::Inbound { inbound_index, .. }) => {
                        !inbound_holds_provider(*inbound_index, tag)
                    }
                    Some(SniRouterTarget::DnsInbound { dns_index, .. }) => {
                        !dns_holds_provider(*dns_index, tag)
                    }
                    None => false,
                }
            });
            if explicit_diverted {
                return Err(ConfigError::new(
                    slot.tag_path.clone(),
                    crate::ConfigErrorKind::InvalidValue {
                        reason: Box::leak(
                            format!("in-place tlsAlpn01 challenge SNI '{c_sni}' is diverted by sniRouter to a target without this provider")
                                .into_boxed_str(),
                        ),
                    },
                ));
            }
            if direct_tcp_refs == 0 {
                let reached_via_sni_router = sni_routers_reaching_provider.iter().any(|sr| {
                    match sr.match_sni(&c_sni) {
                        Some(SniRouterTarget::Inbound { inbound_index, .. }) => {
                            inbound_holds_provider(*inbound_index, tag)
                        }
                        Some(SniRouterTarget::DnsInbound { dns_index, .. }) => {
                            dns_holds_provider(*dns_index, tag)
                        }
                        _ => false,
                    }
                });
                if !reached_via_sni_router {
                    return Err(ConfigError::new(
                        slot.tag_path.clone(),
                        crate::ConfigErrorKind::InvalidValue {
                            reason: Box::leak(
                                format!("in-place tlsAlpn01 challenge SNI '{c_sni}' is unreachable via sniRouter")
                                    .into_boxed_str(),
                            ),
                        },
                    ));
                }
            }
        }
    }
    Ok(())
}

fn stream_supports_tcp_listener(stream: Option<&crate::StreamPlan>) -> bool {
    if let Some(s) = stream {
        if matches!(
            s.network(),
            crate::StreamNetwork::Mkcp | crate::StreamNetwork::Quic
        ) {
            return false;
        }
        if let Some(super::NativeXhttpPlan::Inbound { versions, .. }) =
            s.xhttp().and_then(crate::XhttpPlan::native)
        {
            return versions.tcp_versions().is_some();
        }
    }
    true
}

fn inbound_supports_tcp_listener(inbound: &InboundHandlerPlan) -> bool {
    match inbound.protocol() {
        InboundProtocolPlan::SniRouter(_)
        | InboundProtocolPlan::Http(_)
        | InboundProtocolPlan::Mixed(_)
        | InboundProtocolPlan::Socks(_)
        | InboundProtocolPlan::AnyTls(_)
        | InboundProtocolPlan::HysteriaRealm(_) => true,
        InboundProtocolPlan::Direct(d) => d.owns_tcp(),
        InboundProtocolPlan::Trojan(_)
        | InboundProtocolPlan::Vless(_)
        | InboundProtocolPlan::Vmess(_)
        | InboundProtocolPlan::Shadowsocks(_) => stream_supports_tcp_listener(inbound.stream()),
        InboundProtocolPlan::Hysteria2(_)
        | InboundProtocolPlan::Tuic(_)
        | InboundProtocolPlan::VlessReverse(_)
        | InboundProtocolPlan::Redirect(_)
        | InboundProtocolPlan::Tproxy(_) => false,
    }
}

fn inbound_supports_tcp_tls(inbound: &InboundHandlerPlan) -> bool {
    inbound_supports_tcp_listener(inbound)
        && inbound
            .stream()
            .is_some_and(|s| matches!(s.security(), StreamSecurityPlan::Tls(_)))
}

fn inbound_server_tls(inbound: &InboundHandlerPlan) -> Option<&crate::RawTlsServerPlan> {
    inbound.stream().and_then(|s| match s.security() {
        StreamSecurityPlan::Tls(tls) => tls.raw_server(),
        _ => None,
    })
}

fn tcp_addrs_collide(a: SocketAddr, b: SocketAddr) -> bool {
    let a = SocketAddr::new(a.ip().to_canonical(), a.port());
    let b = SocketAddr::new(b.ip().to_canonical(), b.port());
    if a == b {
        return true;
    }
    if a.port() != b.port() {
        return false;
    }
    (a.ip() == IpAddr::V6(Ipv6Addr::UNSPECIFIED) || b.ip() == IpAddr::V6(Ipv6Addr::UNSPECIFIED))
        || (a.is_ipv4() == b.is_ipv4() && (a.ip().is_unspecified() || b.ip().is_unspecified()))
}

