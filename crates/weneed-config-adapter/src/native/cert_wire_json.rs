// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use serde::{Deserialize, Serialize};

/// Typed ACME directory response (RFC 8555 Section 7.1.1 + RFC 9773 `renewalInfo`).
#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
pub struct AcmeDirectoryWire {
    #[serde(rename = "newNonce")]
    pub new_nonce: String,
    #[serde(rename = "newAccount")]
    pub new_account: String,
    #[serde(rename = "newOrder")]
    pub new_order: String,
    #[serde(rename = "renewalInfo", default)]
    pub renewal_info: Option<String>,
    #[serde(default)]
    pub meta: Option<AcmeDirectoryMetaWire>,
}

/// Optional ACME directory `meta` object.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
pub struct AcmeDirectoryMetaWire {
    #[serde(rename = "externalAccountRequired", default)]
    pub external_account_required: Option<bool>,
}

/// Typed ACME problem document (RFC 7807 / RFC 8555 Section 6.7).
#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
pub struct AcmeProblemWire {
    #[serde(rename = "type", default)]
    pub problem_type: Option<String>,
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub detail: Option<String>,
    #[serde(default)]
    pub status: Option<u16>,
}

/// Typed ACME account response object.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
pub struct AcmeAccountWire {
    pub status: String,
    #[serde(default)]
    pub orders: Option<String>,
}

/// Typed ACME identifier in an order or authorization.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
pub struct AcmeIdentifierWire {
    #[serde(rename = "type")]
    pub identifier_type: String,
    pub value: String,
}

/// Typed ACME order response object.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
pub struct AcmeOrderWire {
    pub status: String,
    #[serde(default)]
    pub finalize: Option<String>,
    #[serde(default)]
    pub certificate: Option<String>,
    #[serde(default)]
    pub authorizations: Vec<String>,
    #[serde(default)]
    pub error: Option<AcmeProblemWire>,
}

/// Typed ACME challenge inside an authorization object.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
pub struct AcmeChallengeWire {
    #[serde(rename = "type")]
    pub challenge_type: String,
    pub url: String,
    pub status: String,
    #[serde(default)]
    pub token: Option<String>,
    #[serde(default)]
    pub error: Option<AcmeProblemWire>,
}

/// Typed ACME authorization response object.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
pub struct AcmeAuthorizationWire {
    pub identifier: AcmeIdentifierWire,
    pub status: String,
    #[serde(default)]
    pub wildcard: Option<bool>,
    #[serde(default)]
    pub challenges: Vec<AcmeChallengeWire>,
}

/// RFC 9773 ARI suggested renewal window.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
pub struct AcmeSuggestedWindowWire {
    pub start: String,
    pub end: String,
}

/// RFC 9773 ARI response payload.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
pub struct AcmeRenewalInfoWire {
    #[serde(rename = "suggestedWindow")]
    pub suggested_window: AcmeSuggestedWindowWire,
    #[serde(rename = "explanationURL", default)]
    pub explanation_url: Option<String>,
}

/// `ZeroSSL` EAB credential endpoint response.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
pub struct ZeroSslEabWire {
    #[serde(default)]
    pub success: Option<bool>,
    #[serde(default)]
    pub eab_kid: Option<String>,
    #[serde(default)]
    pub eab_hmac_key: Option<String>,
}

/// Cloudflare API error item.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
pub struct CloudflareApiErrorWire {
    #[serde(default)]
    pub code: Option<i64>,
    #[serde(default)]
    pub message: Option<String>,
}

/// Cloudflare Origin CA certificate result.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
pub struct CloudflareOriginCaResultWire {
    #[serde(default)]
    pub id: String,
    pub certificate: String,
    #[serde(default)]
    pub expires_on: String,
    #[serde(default)]
    pub hostnames: Vec<String>,
}

/// Cloudflare Origin CA issuance response.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
pub struct CloudflareOriginCaResponseWire {
    pub success: bool,
    #[serde(default)]
    pub result: Option<CloudflareOriginCaResultWire>,
    #[serde(default)]
    pub errors: Vec<CloudflareApiErrorWire>,
}

/// Cloudflare DNS zone entry.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
pub struct CloudflareZoneWire {
    pub id: String,
    pub name: String,
}

/// Cloudflare DNS zone lookup response.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
pub struct CloudflareZonesResponseWire {
    pub success: bool,
    #[serde(default)]
    pub result: Vec<CloudflareZoneWire>,
    #[serde(default)]
    pub errors: Vec<CloudflareApiErrorWire>,
}

/// Cloudflare DNS record entry.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
pub struct CloudflareDnsRecordWire {
    pub id: String,
    #[serde(default)]
    pub name: Option<String>,
}

/// Cloudflare DNS record creation response.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
pub struct CloudflareDnsRecordCreateResponseWire {
    pub success: bool,
    #[serde(default)]
    pub result: Option<CloudflareDnsRecordWire>,
    #[serde(default)]
    pub errors: Vec<CloudflareApiErrorWire>,
}

/// Cloudflare generic success response (e.g., DELETE record).
#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
pub struct CloudflareGenericResponseWire {
    pub success: bool,
    #[serde(default)]
    pub errors: Vec<CloudflareApiErrorWire>,
}

/// Alidns single TXT record entry.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
pub struct AlidnsRecordWire {
    #[serde(rename = "RecordId")]
    pub record_id: String,
    #[serde(rename = "RR")]
    pub rr: String,
    #[serde(rename = "Type")]
    pub record_type: String,
    #[serde(rename = "Value")]
    pub value: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
struct AlidnsDomainRecordsContainerWire {
    #[serde(rename = "Record", default)]
    record: Vec<AlidnsRecordWire>,
}

/// Alidns `DescribeDomainRecords` response.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
pub struct AlidnsDescribeDomainRecordsWire {
    #[serde(rename = "DomainRecords", default)]
    domain_records: Option<AlidnsDomainRecordsContainerWire>,
    #[serde(rename = "Code", default)]
    pub code: Option<String>,
    #[serde(rename = "Message", default)]
    pub message: Option<String>,
}

impl AlidnsDescribeDomainRecordsWire {
    /// Returns the parsed record list, or an empty slice if none were returned.
    #[must_use]
    pub fn records(&self) -> &[AlidnsRecordWire] {
        self.domain_records
            .as_ref()
            .map_or(&[], |c| c.record.as_slice())
    }
}

/// Alidns `AddDomainRecord` / `DeleteDomainRecord` response.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
pub struct AlidnsRecordMutationWire {
    #[serde(rename = "RecordId", default)]
    pub record_id: Option<String>,
    #[serde(rename = "Code", default)]
    pub code: Option<String>,
    #[serde(rename = "Message", default)]
    pub message: Option<String>,
}

/// acme-dns `/update` response.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
pub struct AcmeDnsUpdateResponseWire {
    #[serde(default)]
    pub txt: Option<String>,
    #[serde(default)]
    pub error: Option<String>,
}

/// Persisted ACME account metadata stored beside `account.key` (non-secret metadata only).
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
pub struct PersistedAcmeAccountWire {
    pub account_url: String,
    pub directory_url: String,
    pub key_type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_thumbprint: Option<String>,
}

/// Persisted certificate & RFC 9773 ARI state stored in `cert.meta.json`.
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
pub struct PersistedCertMetadataWire {
    pub provider_kind: String,
    pub issued_at_unix: u64,
    pub expires_at_unix: u64,
    #[serde(default)]
    pub domains_fingerprint: String,
    #[serde(default)]
    pub ari_cert_id: Option<String>,
    #[serde(default)]
    pub ari_next_check_unix: Option<u64>,
    #[serde(default)]
    pub ari_window_start_unix: Option<u64>,
    #[serde(default)]
    pub ari_window_end_unix: Option<u64>,
    #[serde(default)]
    pub ari_selected_renew_unix: Option<u64>,
    #[serde(default)]
    pub ari_last_replaced_cert_id: Option<String>,
}

/// Parses an ACME directory JSON response.
///
/// # Errors
/// Returns an error string if the JSON payload cannot be deserialized.
pub fn parse_acme_directory_json(raw: &str) -> Result<AcmeDirectoryWire, String> {
    serde_json::from_str(raw).map_err(|err| err.to_string())
}

/// Parses an RFC 7807 ACME problem details JSON object, returning `None` if malformed.
#[must_use]
pub fn parse_acme_problem_json(raw: &str) -> Option<AcmeProblemWire> {
    serde_json::from_str(raw).ok()
}

/// Parses an ACME account JSON response.
///
/// # Errors
/// Returns an error string if the JSON payload cannot be deserialized.
pub fn parse_acme_account_json(raw: &str) -> Result<AcmeAccountWire, String> {
    serde_json::from_str(raw).map_err(|err| err.to_string())
}

/// Parses an ACME order JSON response.
///
/// # Errors
/// Returns an error string if the JSON payload cannot be deserialized.
pub fn parse_acme_order_json(raw: &str) -> Result<AcmeOrderWire, String> {
    serde_json::from_str(raw).map_err(|err| err.to_string())
}

/// Parses an ACME authorization JSON response.
///
/// # Errors
/// Returns an error string if the JSON payload cannot be deserialized.
pub fn parse_acme_authorization_json(raw: &str) -> Result<AcmeAuthorizationWire, String> {
    serde_json::from_str(raw).map_err(|err| err.to_string())
}

/// Parses an RFC 9773 ACME Renewal Information (ARI) JSON response.
///
/// # Errors
/// Returns an error string if the JSON payload cannot be deserialized.
pub fn parse_acme_renewal_info_json(raw: &str) -> Result<AcmeRenewalInfoWire, String> {
    serde_json::from_str(raw).map_err(|err| err.to_string())
}

/// Parses a `ZeroSSL` EAB credential JSON response.
///
/// # Errors
/// Returns an error string if the JSON payload cannot be deserialized.
pub fn parse_zerossl_eab_json(raw: &str) -> Result<ZeroSslEabWire, String> {
    serde_json::from_str(raw).map_err(|err| err.to_string())
}

/// Parses a Cloudflare Origin CA issuance JSON response.
///
/// # Errors
/// Returns an error string if the JSON payload cannot be deserialized.
pub fn parse_cloudflare_origin_ca_json(raw: &str) -> Result<CloudflareOriginCaResponseWire, String> {
    serde_json::from_str(raw).map_err(|err| err.to_string())
}

/// Parses a Cloudflare DNS zone lookup JSON response.
///
/// # Errors
/// Returns an error string if the JSON payload cannot be deserialized.
pub fn parse_cloudflare_zones_json(raw: &str) -> Result<CloudflareZonesResponseWire, String> {
    serde_json::from_str(raw).map_err(|err| err.to_string())
}

/// Parses a Cloudflare DNS record creation JSON response.
///
/// # Errors
/// Returns an error string if the JSON payload cannot be deserialized.
pub fn parse_cloudflare_dns_record_create_json(
    raw: &str,
) -> Result<CloudflareDnsRecordCreateResponseWire, String> {
    serde_json::from_str(raw).map_err(|err| err.to_string())
}

/// Parses a generic Cloudflare API JSON response.
///
/// # Errors
/// Returns an error string if the JSON payload cannot be deserialized.
pub fn parse_cloudflare_generic_json(raw: &str) -> Result<CloudflareGenericResponseWire, String> {
    serde_json::from_str(raw).map_err(|err| err.to_string())
}

/// Parses an Alidns `DescribeDomainRecords` JSON response.
///
/// # Errors
/// Returns an error string if the JSON payload cannot be deserialized.
pub fn parse_alidns_describe_domain_records_json(
    raw: &str,
) -> Result<AlidnsDescribeDomainRecordsWire, String> {
    serde_json::from_str(raw).map_err(|err| err.to_string())
}

/// Parses an Alidns `AddDomainRecord` or `DeleteDomainRecord` JSON response.
///
/// # Errors
/// Returns an error string if the JSON payload cannot be deserialized.
pub fn parse_alidns_record_mutation_json(raw: &str) -> Result<AlidnsRecordMutationWire, String> {
    serde_json::from_str(raw).map_err(|err| err.to_string())
}

/// Parses an `acme-dns` `/update` JSON response.
///
/// # Errors
/// Returns an error string if the JSON payload cannot be deserialized.
pub fn parse_acme_dns_update_json(raw: &str) -> Result<AcmeDnsUpdateResponseWire, String> {
    serde_json::from_str(raw).map_err(|err| err.to_string())
}

/// Parses persisted ACME account metadata JSON.
///
/// # Errors
/// Returns an error string if the JSON payload cannot be deserialized.
pub fn parse_persisted_acme_account_json(raw: &str) -> Result<PersistedAcmeAccountWire, String> {
    serde_json::from_str(raw).map_err(|err| err.to_string())
}

/// Serializes persisted ACME account metadata as pretty-printed JSON.
///
/// # Errors
/// Returns an error string if serialization fails.
pub fn serialize_persisted_acme_account_json(
    value: &PersistedAcmeAccountWire,
) -> Result<String, String> {
    serde_json::to_string_pretty(value).map_err(|err| err.to_string())
}

/// Parses persisted certificate & ARI metadata JSON.
///
/// # Errors
/// Returns an error string if the JSON payload cannot be deserialized.
pub fn parse_persisted_cert_metadata_json(raw: &str) -> Result<PersistedCertMetadataWire, String> {
    serde_json::from_str(raw).map_err(|err| err.to_string())
}

/// Serializes persisted certificate & ARI metadata as pretty-printed JSON.
///
/// # Errors
/// Returns an error string if serialization fails.
pub fn serialize_persisted_cert_metadata_json(
    value: &PersistedCertMetadataWire,
) -> Result<String, String> {
    serde_json::to_string_pretty(value).map_err(|err| err.to_string())
}
