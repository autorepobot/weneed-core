// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Certificate ownership, leaf identity and legacy import rules.
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use rustls::sign::CertifiedKey;
use weneed_config_adapter::{
    AcmeIdentifierPlan, CertKeyType, NativeAcmePlan, NativeCloudflareOriginCaPlan,
    parse_persisted_cert_metadata_json,
};
use x509_parser::extensions::GeneralName;
use zeroize::Zeroizing;

use super::{Active, Fault, Metadata, Result, files};
use crate::cert_crypto::{
    ManagedSigningKey, SanEntry, cert_validity_unix, compute_ari_cert_id, san_from_domain_pattern,
};
use crate::raw_tls_config::certificates;

pub(super) struct Owner {
    pub kind: &'static str,
    pub fingerprint: String,
    pub key_type: CertKeyType,
    pub names: Vec<SanEntry>,
}

impl Owner {
    pub fn acme(plan: &NativeAcmePlan, fingerprint: &str) -> Self {
        let names = plan
            .domains
            .iter()
            .map(|domain| match domain {
                AcmeIdentifierPlan::DnsExact(name) => SanEntry::Dns(name.clone()),
                AcmeIdentifierPlan::DnsWildcard(name) => SanEntry::Dns(format!("*.{name}")),
                AcmeIdentifierPlan::Ip(ip) => SanEntry::Ip(ip.to_canonical()),
            })
            .collect();
        Self {
            kind: "acme",
            fingerprint: fingerprint.to_owned(),
            key_type: plan.key_type,
            names,
        }
    }

    pub fn cloudflare(plan: &NativeCloudflareOriginCaPlan, fingerprint: &str) -> Self {
        Self {
            kind: "cloudflareOriginCa",
            fingerprint: fingerprint.to_owned(),
            key_type: plan.key_type,
            names: plan.domains.iter().map(san_from_domain_pattern).collect(),
        }
    }

    pub fn matches(&self, meta: &Metadata) -> bool {
        self.kind == meta.provider_kind && self.fingerprint == meta.domains_fingerprint
    }

    pub fn verify(&self, material: &Material, meta: &Metadata) -> Result<Active> {
        if !self.matches(meta) {
            return Err(Fault::Foreign);
        }
        let chain = certificates(&material.chain, 16).map_err(|_| Fault::Damaged)?;
        let (leaf, issuers) = chain.split_first().ok_or(Fault::Damaged)?;
        // PEM decoding alone does not establish that the remaining certificates
        // are complete. Trust evaluation stays with the TLS peer.
        for issuer in issuers {
            parse_certificate(issuer.as_ref())?;
        }
        let (start, end) = cert_validity_unix(leaf.as_ref()).ok_or(Fault::Damaged)?;
        if start >= end || meta.issued_at_unix != start || meta.expires_at_unix != end {
            return Err(Fault::Damaged);
        }
        if let Some(id) = &meta.ari_cert_id
            && (self.kind != "acme" || compute_ari_cert_id(leaf.as_ref()).as_ref() != Some(id))
        {
            return Err(Fault::Damaged);
        }
        if !covers(leaf.as_ref(), &self.names)? {
            return Err(Fault::Foreign);
        }
        let pem = std::str::from_utf8(&material.key).map_err(|_| Fault::Damaged)?;
        let key = ManagedSigningKey::from_pem_str(pem).map_err(|_| Fault::Damaged)?;
        if key.key_type() != self.key_type {
            return Err(Fault::Foreign);
        }
        let certified = CertifiedKey::new(
            chain,
            key.to_rustls_signing_key().map_err(|_| Fault::Damaged)?,
        );
        certified.keys_match().map_err(|_| Fault::Damaged)?;
        Ok(Active {
            key: certified,
            meta: meta.clone(),
        })
    }
}

fn ip_address(bytes: &[u8]) -> Option<IpAddr> {
    match bytes.len() {
        4 => Some(IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(bytes).ok()?))),
        16 => Some(IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(bytes).ok()?)).to_canonical()),
        _ => None,
    }
}

fn parse_certificate(der: &[u8]) -> Result<x509_parser::certificate::X509Certificate<'_>> {
    let (remaining, cert) = x509_parser::parse_x509_certificate(der).map_err(|_| Fault::Damaged)?;
    if !remaining.is_empty() {
        return Err(Fault::Damaged);
    }
    Ok(cert)
}

fn covers(leaf: &[u8], required: &[SanEntry]) -> Result<bool> {
    let cert = parse_certificate(leaf)?;
    let names = cert
        .subject_alternative_name()
        .map_err(|_| Fault::Damaged)?
        .ok_or(Fault::Damaged)?;
    Ok(required.iter().all(|name| {
        names
            .value
            .general_names
            .iter()
            .any(|value| match (name, value) {
                (SanEntry::Dns(wanted), GeneralName::DNSName(got)) => wanted
                    .trim_end_matches('.')
                    .eq_ignore_ascii_case(got.trim_end_matches('.')),
                (SanEntry::Ip(wanted), GeneralName::IPAddress(got)) => {
                    ip_address(got) == Some(wanted.to_canonical())
                }
                _ => false,
            })
    }))
}

pub(super) struct Material {
    pub chain: Zeroizing<Vec<u8>>,
    pub key: Zeroizing<Vec<u8>>,
}

impl Material {
    pub fn new(chain: &str, key: &str) -> Self {
        Self {
            chain: Zeroizing::new(chain.as_bytes().to_vec()),
            key: Zeroizing::new(key.as_bytes().to_vec()),
        }
    }

    pub fn read(chain: &std::path::Path, key: &std::path::Path) -> Result<Self> {
        Ok(Self {
            chain: files::bytes(chain)?.ok_or(Fault::Damaged)?,
            key: files::bytes(key)?.ok_or(Fault::Damaged)?,
        })
    }
}

pub(super) struct Legacy {
    pub material: Material,
    pub active: Active,
}

impl Legacy {
    pub fn read(dir: &std::path::Path, owner: &Owner, now: u64) -> Result<Option<Self>> {
        let Some(json) = files::bytes(&dir.join("cert.meta.json"))? else {
            return Ok(None);
        };
        Self::decode(owner, now, &json, || {
            Material::read(&dir.join("cert.pem"), &dir.join("cert.key"))
        })
    }

    pub(super) fn decode(
        owner: &Owner,
        now: u64,
        json: &[u8],
        load: impl FnOnce() -> Result<Material>,
    ) -> Result<Option<Self>> {
        let Ok(text) = std::str::from_utf8(json) else {
            return Ok(None);
        };
        let Ok(meta) = parse_persisted_cert_metadata_json(text) else {
            return Ok(None);
        };
        // The old layout has no independent receipt. Matching dates, names,
        // a key and a provider fingerprint cannot establish a generation.
        if !owner.matches(&meta) || meta.ari_cert_id.is_none() || !super::usable(&meta, now) {
            return Ok(None);
        }
        let material = match load() {
            Ok(material) => material,
            Err(Fault::Damaged) => return Ok(None),
            Err(e) => return Err(e),
        };
        match owner.verify(&material, &meta) {
            Ok(active) => Ok(Some(Self { material, active })),
            Err(Fault::Damaged | Fault::Foreign) => Ok(None),
            Err(e) => Err(e),
        }
    }
}
