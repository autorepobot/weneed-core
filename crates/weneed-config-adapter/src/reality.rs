// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::{fmt, time::Duration};

use serde_json::Value;
use weneed_routing_core::DnsResolverId;
use zeroize::Zeroizing;

use crate::fingerprint::parse_native_browser_fingerprint;
use crate::json::{JsonObject, field_path};
use crate::{ConfigError, ConfigErrorKind};

const X25519_KEY_LEN: usize = 32;
const MLDSA65_VERIFY_LEN: usize = 1_952;
const SHORT_ID_LEN: usize = 8;

/// Backwards-compatible name for the shared TLS/REALITY frozen TCP identity.
pub type RealityFingerprint = crate::BrowserFingerprint;

/// Validated Reality fallback target.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RealityTargetPlan {
    Tcp { host: String, port: u16 },
    Unix { path: Box<str>, is_abstract: bool },
}

impl RealityTargetPlan {
    #[must_use]
    pub const fn is_unix(&self) -> bool {
        matches!(self, Self::Unix { .. })
    }
}

/// Per-direction fallback rate limit for REALITY (`bytesPerSec > 0`, `burstBytes >= bytesPerSec`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RealityDirectionLimit {
    pub after_bytes: u64,
    pub bytes_per_sec: u64,
    pub burst_bytes: u64,
}

/// Validated `fallbackLimits` for a REALITY server.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RealityFallbackLimits {
    pub upload: Option<RealityDirectionLimit>,
    pub download: Option<RealityDirectionLimit>,
    /// Optional cap on concurrent unauthenticated REALITY `dest` fallback
    /// relays on this inbound (`None` = built-in bulkhead default, `Some(0)` =
    /// no separate fallback cap, `Some(n)` = exact cap of `n`).
    pub max_connections: Option<u32>,
}

/// Validated official Reality client configuration for the implemented Rust path.
#[derive(Clone, Eq, PartialEq)]
pub struct RealityClientPlan {
    fingerprint: Option<RealityFingerprint>,
    disable_pq_key_exchange: bool,
    server_name: String,
    public_key: [u8; X25519_KEY_LEN],
    short_id: [u8; SHORT_ID_LEN],
    mldsa65_verify: Option<Box<[u8]>>,
    spider_x: String,
    crawl_webpki_fallback: bool,
    client_version: Option<[u8; 3]>,
    ktls: crate::tls::KtlsPlan,
    key_log_file: Option<Box<str>>,
}

impl fmt::Debug for RealityClientPlan {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RealityClientPlan")
            .field("fingerprint", &self.fingerprint)
            .field("disable_pq_key_exchange", &self.disable_pq_key_exchange)
            .field("server_name", &self.server_name)
            .field("public_key", &"[redacted]")
            .field("short_id", &"[redacted]")
            .field(
                "mldsa65_verify",
                &self.mldsa65_verify.as_ref().map(|value| value.len()),
            )
            .field("spider_x", &self.spider_x)
            .field("crawl_webpki_fallback", &self.crawl_webpki_fallback)
            .field("client_version", &self.client_version)
            .field("ktls", &self.ktls)
            .field("key_log_file", &self.key_log_file)
            .finish()
    }
}

impl RealityClientPlan {
    /// Returns the selected TCP profile, or `None` for native rustls.
    #[must_use]
    pub const fn fingerprint(&self) -> Option<RealityFingerprint> {
        self.fingerprint
    }

    /// Returns whether post-quantum hybrid key exchange groups are stripped.
    #[must_use]
    pub const fn disable_pq_key_exchange(&self) -> bool {
        self.disable_pq_key_exchange
    }

    #[must_use]
    pub const fn with_disable_pq_key_exchange(mut self, disable: bool) -> Self {
        self.disable_pq_key_exchange = disable;
        self
    }

    #[must_use]
    pub fn server_name(&self) -> &str {
        &self.server_name
    }

    #[must_use]
    pub const fn public_key(&self) -> &[u8; X25519_KEY_LEN] {
        &self.public_key
    }

    #[must_use]
    pub const fn short_id(&self) -> &[u8; SHORT_ID_LEN] {
        &self.short_id
    }

    #[must_use]
    pub fn mldsa65_verify(&self) -> Option<&[u8]> {
        self.mldsa65_verify.as_deref()
    }

    #[must_use]
    pub fn spider_x(&self) -> &str {
        &self.spider_x
    }

    /// Returns whether verified `WebPKI` fallback streams trigger active `spiderX` HTTP crawling.
    #[must_use]
    pub const fn crawl_webpki_fallback(&self) -> bool {
        self.crawl_webpki_fallback
    }

    /// Enables or disables active `spiderX` HTTP crawling on verified `WebPKI` fallback streams.
    #[must_use]
    pub const fn with_crawl_webpki_fallback(mut self, crawl: bool) -> Self {
        self.crawl_webpki_fallback = crawl;
        self
    }

    #[must_use]
    pub const fn client_version(&self) -> Option<[u8; 3]> {
        self.client_version
    }

    #[must_use]
    pub const fn with_client_version(mut self, client_version: Option<[u8; 3]>) -> Self {
        self.client_version = client_version;
        self
    }

    #[must_use]
    pub const fn ktls(&self) -> crate::tls::KtlsPlan {
        self.ktls
    }

    #[must_use]
    pub const fn with_ktls(mut self, ktls: crate::tls::KtlsPlan) -> Self {
        self.ktls = ktls;
        self
    }

    #[must_use]
    pub fn key_log_file(&self) -> Option<&str> {
        self.key_log_file.as_deref()
    }

    #[must_use]
    pub fn with_key_log_file(mut self, key_log_file: Option<Box<str>>) -> Self {
        self.key_log_file = key_log_file;
        self
    }
}

/// Heap-allocated details of [`RealityServerPlan`] keeping `RealityPlan` compact.
struct RealityServerDetails {
    server_names: Vec<String>,
    private_key: Zeroizing<[u8; X25519_KEY_LEN]>,
    mldsa65_seed: Option<Zeroizing<[u8; X25519_KEY_LEN]>>,
    short_ids: Vec<[u8; SHORT_ID_LEN]>,
    detour: Option<Box<str>>,
    detour_path: Option<String>,
    domain_resolver_tag: Option<(Box<str>, String)>,
    key_log_file: Option<Box<str>>,
}

/// Validated official Reality server configuration for the implemented Rust path.
pub struct RealityServerPlan {
    target: RealityTargetPlan,
    minimum_client_version: Option<[u8; 3]>,
    maximum_client_version: Option<[u8; 3]>,
    maximum_time_difference: Option<Duration>,
    proxy_protocol: u8,
    fallback_limits: RealityFallbackLimits,
    detour_index: Option<usize>,
    domain_resolver: Option<DnsResolverId>,
    ktls: crate::tls::KtlsPlan,
    require_pq_key_exchange: bool,
    details: Box<RealityServerDetails>,
}

impl RealityServerPlan {
    #[must_use]
    pub const fn target(&self) -> &RealityTargetPlan {
        &self.target
    }

    #[must_use]
    pub fn server_names(&self) -> &[String] {
        &self.details.server_names
    }

    /// Borrows the secret only for constructing the one-shot Reality runtime.
    #[must_use]
    pub fn private_key(&self) -> &[u8; X25519_KEY_LEN] {
        &self.details.private_key
    }

    /// Borrows the ML-DSA-65 seed only during server startup expansion.
    #[must_use]
    pub fn mldsa65_seed(&self) -> Option<&[u8; X25519_KEY_LEN]> {
        self.details.mldsa65_seed.as_deref()
    }

    #[must_use]
    pub const fn minimum_client_version(&self) -> Option<[u8; 3]> {
        self.minimum_client_version
    }

    #[must_use]
    pub const fn maximum_client_version(&self) -> Option<[u8; 3]> {
        self.maximum_client_version
    }

    #[must_use]
    pub const fn maximum_time_difference(&self) -> Option<Duration> {
        self.maximum_time_difference
    }

    #[must_use]
    pub fn short_ids(&self) -> &[[u8; SHORT_ID_LEN]] {
        &self.details.short_ids
    }

    #[must_use]
    pub const fn ktls(&self) -> crate::tls::KtlsPlan {
        self.ktls
    }

    #[must_use]
    pub const fn require_pq_key_exchange(&self) -> bool {
        self.require_pq_key_exchange
    }

    #[must_use]
    pub const fn with_require_pq_key_exchange(mut self, require_pq_key_exchange: bool) -> Self {
        self.require_pq_key_exchange = require_pq_key_exchange;
        self
    }

    #[must_use]
    pub const fn proxy_protocol(&self) -> u8 {
        self.proxy_protocol
    }

    #[must_use]
    pub(crate) fn with_target(mut self, target: RealityTargetPlan) -> Self {
        self.target = target;
        self
    }

    #[must_use]
    pub const fn with_proxy_protocol(mut self, proxy_protocol: u8) -> Self {
        self.proxy_protocol = proxy_protocol;
        self
    }

    #[must_use]
    pub const fn fallback_limits(&self) -> RealityFallbackLimits {
        self.fallback_limits
    }

    #[must_use]
    pub const fn with_fallback_limits(mut self, fallback_limits: RealityFallbackLimits) -> Self {
        self.fallback_limits = fallback_limits;
        self
    }

    #[must_use]
    pub fn detour(&self) -> Option<&str> {
        self.details.detour.as_deref()
    }

    #[must_use]
    pub const fn detour_index(&self) -> Option<usize> {
        self.detour_index
    }

    #[must_use]
    pub const fn domain_resolver(&self) -> Option<DnsResolverId> {
        self.domain_resolver
    }

    #[must_use]
    pub(crate) fn with_native_routing(
        mut self,
        detour: Option<(Box<str>, String)>,
        domain_resolver_tag: Option<(Box<str>, String)>,
    ) -> Self {
        if let Some((tag, path)) = detour {
            self.details.detour = Some(tag);
            self.details.detour_path = Some(path);
        }
        self.details.domain_resolver_tag = domain_resolver_tag;
        self
    }

    pub(crate) fn detour_path(&self) -> Option<&str> {
        self.details.detour_path.as_deref()
    }

    pub(crate) const fn set_detour_index(&mut self, index: usize) {
        self.detour_index = Some(index);
    }

    pub(crate) fn domain_resolver_tag(&self) -> Option<(&str, &str)> {
        self.details
            .domain_resolver_tag
            .as_ref()
            .map(|(tag, path)| (tag.as_ref(), path.as_str()))
    }

    pub(crate) const fn set_domain_resolver(&mut self, id: DnsResolverId) {
        self.domain_resolver = Some(id);
    }

    #[must_use]
    pub const fn with_ktls(mut self, ktls: crate::tls::KtlsPlan) -> Self {
        self.ktls = ktls;
        self
    }

    pub(crate) fn clear_ktls(&mut self) -> bool {
        let was_enabled = self.ktls.is_enabled();
        self.ktls = crate::tls::KtlsPlan::default();
        was_enabled
    }

    #[must_use]
    pub fn key_log_file(&self) -> Option<&str> {
        self.details.key_log_file.as_deref()
    }

    #[must_use]
    pub fn with_key_log_file(mut self, key_log_file: Option<Box<str>>) -> Self {
        self.details.key_log_file = key_log_file;
        self
    }
}

impl fmt::Debug for RealityServerPlan {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RealityServerPlan")
            .field("target", &self.target)
            .field("server_names", &self.details.server_names)
            .field("private_key", &"[redacted]")
            .field("mldsa65_seed", &self.details.mldsa65_seed.is_some())
            .field("minimum_client_version", &self.minimum_client_version)
            .field("maximum_client_version", &self.maximum_client_version)
            .field("maximum_time_difference", &self.maximum_time_difference)
            .field("short_ids", &"[redacted]")
            .field("proxy_protocol", &self.proxy_protocol)
            .field("fallback_limits", &self.fallback_limits)
            .field("detour", &self.details.detour)
            .field("detour_index", &self.detour_index)
            .field("domain_resolver", &self.domain_resolver)
            .field("ktls", &self.ktls)
            .field("require_pq_key_exchange", &self.require_pq_key_exchange)
            .field("key_log_file", &self.details.key_log_file)
            .finish_non_exhaustive()
    }
}

/// Role-separated Reality configuration.
#[derive(Debug)]
pub enum RealityPlan {
    Client(RealityClientPlan),
    Server(RealityServerPlan),
}

pub(crate) fn parse_reality_value(value: Value, path: String) -> Result<RealityPlan, ConfigError> {
    parse_reality_object(JsonObject::from_value(value, path)?)
}

#[derive(Default)]
struct LimitFallback {
    after_bytes: u64,
    bytes_per_sec: u64,
    burst_bytes_per_sec: u64,
}

struct RawReality {
    source_path: String,
    master_key_log: String,
    show: bool,
    target: Option<LocatedValue>,
    dest: Option<LocatedValue>,
    target_type: String,
    xver: u64,
    server_names: Vec<String>,
    private_key: Zeroizing<String>,
    min_client_ver: String,
    max_client_ver: String,
    max_time_diff: u64,
    short_ids: Vec<String>,
    mldsa65_seed: Zeroizing<String>,
    limit_fallback_upload: LimitFallback,
    limit_fallback_download: LimitFallback,
    fingerprint: String,
    server_name: String,
    password: String,
    public_key: String,
    short_id: String,
    mldsa65_verify: String,
    spider_x: String,
}

struct LocatedValue {
    path: String,
    value: Value,
}

fn parse_reality_object(mut object: JsonObject) -> Result<RealityPlan, ConfigError> {
    let source_path = object.path().to_owned();
    let raw = RawReality {
        source_path,
        master_key_log: take_string_or_empty(&mut object, "masterKeyLog")?,
        show: take_bool_or_false(&mut object, "show")?,
        target: take_optional_value(&mut object, "target")?,
        dest: take_optional_value(&mut object, "dest")?,
        target_type: take_string_or_empty(&mut object, "type")?,
        xver: take_u64_or_zero(&mut object, "xver")?,
        server_names: take_string_array_or_empty(&mut object, "serverNames")?,
        private_key: Zeroizing::new(take_string_or_empty(&mut object, "privateKey")?),
        min_client_ver: take_string_or_empty(&mut object, "minClientVer")?,
        max_client_ver: take_string_or_empty(&mut object, "maxClientVer")?,
        max_time_diff: take_u64_or_zero(&mut object, "maxTimeDiff")?,
        short_ids: take_string_array_or_empty(&mut object, "shortIds")?,
        mldsa65_seed: Zeroizing::new(take_string_or_empty(&mut object, "mldsa65Seed")?),
        limit_fallback_upload: take_limit_fallback(&mut object, "limitFallbackUpload")?,
        limit_fallback_download: take_limit_fallback(&mut object, "limitFallbackDownload")?,
        fingerprint: take_string_or_empty(&mut object, "fingerprint")?,
        server_name: take_string_or_empty(&mut object, "serverName")?,
        password: take_string_or_empty(&mut object, "password")?,
        public_key: take_string_or_empty(&mut object, "publicKey")?,
        short_id: take_string_or_empty(&mut object, "shortId")?,
        mldsa65_verify: take_string_or_empty(&mut object, "mldsa65Verify")?,
        spider_x: take_string_or_empty(&mut object, "spiderX")?,
    };
    object.finish()?;

    if raw.target.is_some() || raw.dest.is_some() {
        validate_server(raw)
    } else {
        validate_client(raw)
    }
}

#[allow(
    clippy::too_many_lines,
    reason = "REALITY server validation checks role separation, key material, targets, and version constraints cohesively"
)]
fn validate_server(mut raw: RawReality) -> Result<RealityPlan, ConfigError> {
    reject_common_unsupported(&raw)?;
    reject_client_fields(&raw)?;

    let proxy_protocol = u8::try_from(raw.xver)
        .ok()
        .filter(|&v| v <= 2)
        .ok_or_else(|| invalid_field(&raw.source_path, "xver", "xver must be 0, 1, or 2"))?;
    if !raw.target_type.is_empty() && !raw.target_type.eq_ignore_ascii_case("tcp") {
        return Err(unsupported_field(&raw.source_path, "type"));
    }
    if raw.server_names.is_empty() {
        return Err(missing_field(&raw.source_path, "serverNames"));
    }
    if raw.server_names.iter().any(String::is_empty) {
        return Err(invalid_field(
            &raw.source_path,
            "serverNames",
            "serverNames entries must not be empty",
        ));
    }
    if raw.private_key.is_empty() {
        return Err(missing_field(&raw.source_path, "privateKey"));
    }
    reject_limit_fallback(
        &raw.source_path,
        "limitFallbackUpload",
        &raw.limit_fallback_upload,
    )?;
    reject_limit_fallback(
        &raw.source_path,
        "limitFallbackDownload",
        &raw.limit_fallback_download,
    )?;

    let target_value = raw
        .target
        .take()
        .or(raw.dest.take())
        .ok_or_else(|| missing_field(&raw.source_path, "target"))?;
    let target = parse_target(target_value.value, &target_value.path)?;
    let private_key = decode_secret_fixed_base64url::<X25519_KEY_LEN>(
        &raw.private_key,
        &field_path(&raw.source_path, "privateKey"),
    )?;
    let mldsa65_seed = decode_optional_mldsa65_seed(&raw.mldsa65_seed, &raw.source_path)?;
    if mldsa65_seed
        .as_deref()
        .is_some_and(|seed| seed == &*private_key)
    {
        return Err(invalid_field(
            &raw.source_path,
            "mldsa65Seed",
            "mldsa65Seed must not decode to the same key bytes as privateKey",
        ));
    }
    let minimum_client_version = parse_version(
        &raw.min_client_ver,
        &field_path(&raw.source_path, "minClientVer"),
    )?;
    let maximum_client_version = parse_version(
        &raw.max_client_ver,
        &field_path(&raw.source_path, "maxClientVer"),
    )?;
    if minimum_client_version
        .zip(maximum_client_version)
        .is_some_and(|(minimum, maximum)| minimum > maximum)
    {
        return Err(invalid_field(
            &raw.source_path,
            "maxClientVer",
            "maxClientVer must not be lower than minClientVer",
        ));
    }
    if raw.short_ids.is_empty() {
        return Err(missing_field(&raw.source_path, "shortIds"));
    }
    let short_ids = raw
        .short_ids
        .iter()
        .enumerate()
        .map(|(index, value)| {
            decode_short_id(
                value,
                &format!("{}[{index}]", field_path(&raw.source_path, "shortIds")),
            )
        })
        .collect::<Result<Vec<_>, _>>()?;

    Ok(RealityPlan::Server(RealityServerPlan {
        target,
        minimum_client_version,
        maximum_client_version,
        maximum_time_difference: (raw.max_time_diff != 0)
            .then(|| Duration::from_millis(raw.max_time_diff)),
        proxy_protocol,
        fallback_limits: RealityFallbackLimits::default(),
        detour_index: None,
        domain_resolver: None,
        ktls: crate::tls::KtlsPlan::default(),
        require_pq_key_exchange: false,
        details: Box::new(RealityServerDetails {
            server_names: raw.server_names,
            private_key,
            mldsa65_seed,
            short_ids,
            detour: None,
            detour_path: None,
            domain_resolver_tag: None,
            key_log_file: None,
        }),
    }))
}

fn decode_optional_mldsa65_seed(
    encoded_seed: &str,
    source_path: &str,
) -> Result<Option<Zeroizing<[u8; X25519_KEY_LEN]>>, ConfigError> {
    if encoded_seed.is_empty() {
        return Ok(None);
    }
    decode_secret_fixed_base64url(encoded_seed, &field_path(source_path, "mldsa65Seed")).map(Some)
}

fn validate_client(raw: RawReality) -> Result<RealityPlan, ConfigError> {
    reject_common_unsupported(&raw)?;
    reject_server_fields(&raw)?;

    let fingerprint = if raw.fingerprint.is_empty() {
        None
    } else {
        parse_native_browser_fingerprint(
            &raw.fingerprint,
            field_path(&raw.source_path, "fingerprint"),
        )?
    };
    if raw.server_name.is_empty() {
        return Err(missing_field(&raw.source_path, "serverName"));
    }
    let effective_public_key = if raw.password.is_empty() {
        &raw.public_key
    } else {
        &raw.password
    };
    if effective_public_key.is_empty() {
        return Err(missing_field(&raw.source_path, "password"));
    }
    let public_key = decode_fixed_base64url::<X25519_KEY_LEN>(
        effective_public_key,
        &field_path(
            &raw.source_path,
            if raw.password.is_empty() {
                "publicKey"
            } else {
                "password"
            },
        ),
    )?;
    let short_id = decode_short_id(&raw.short_id, &field_path(&raw.source_path, "shortId"))?;
    let mldsa65_verify = if raw.mldsa65_verify.is_empty() {
        None
    } else {
        Some(
            decode_base64url(
                &raw.mldsa65_verify,
                MLDSA65_VERIFY_LEN,
                &field_path(&raw.source_path, "mldsa65Verify"),
            )?
            .into_boxed_slice(),
        )
    };
    let spider_x = if raw.spider_x.is_empty() {
        "/".to_owned()
    } else if raw.spider_x.starts_with('/') && !raw.spider_x.bytes().any(|b| b.is_ascii_control()) {
        raw.spider_x
    } else {
        return Err(invalid_field(
            &raw.source_path,
            "spiderX",
            "spiderX must start with '/' and contain no control characters",
        ));
    };

    Ok(RealityPlan::Client(RealityClientPlan {
        fingerprint,
        disable_pq_key_exchange: false,
        server_name: raw.server_name,
        public_key,
        short_id,
        mldsa65_verify,
        spider_x,
        crawl_webpki_fallback: false,
        client_version: None,
        ktls: crate::tls::KtlsPlan::default(),
        key_log_file: None,
    }))
}

fn reject_common_unsupported(raw: &RawReality) -> Result<(), ConfigError> {
    if !raw.master_key_log.is_empty() {
        return Err(unsupported_field(&raw.source_path, "masterKeyLog"));
    }
    if raw.show {
        return Err(unsupported_field(&raw.source_path, "show"));
    }
    Ok(())
}

fn reject_client_fields(raw: &RawReality) -> Result<(), ConfigError> {
    for (field, is_effective) in [
        ("fingerprint", !raw.fingerprint.is_empty()),
        ("serverName", !raw.server_name.is_empty()),
        ("password", !raw.password.is_empty()),
        ("publicKey", !raw.public_key.is_empty()),
        ("shortId", !raw.short_id.is_empty()),
        ("mldsa65Verify", !raw.mldsa65_verify.is_empty()),
        ("spiderX", !raw.spider_x.is_empty()),
    ] {
        if is_effective {
            return Err(unsupported_field(&raw.source_path, field));
        }
    }
    Ok(())
}

fn reject_server_fields(raw: &RawReality) -> Result<(), ConfigError> {
    for (field, is_effective) in [
        ("type", !raw.target_type.is_empty()),
        ("xver", raw.xver != 0),
        ("serverNames", !raw.server_names.is_empty()),
        ("privateKey", !raw.private_key.is_empty()),
        ("minClientVer", !raw.min_client_ver.is_empty()),
        ("maxClientVer", !raw.max_client_ver.is_empty()),
        ("maxTimeDiff", raw.max_time_diff != 0),
        ("shortIds", !raw.short_ids.is_empty()),
        ("mldsa65Seed", !raw.mldsa65_seed.is_empty()),
    ] {
        if is_effective {
            return Err(unsupported_field(&raw.source_path, field));
        }
    }
    reject_limit_fallback(
        &raw.source_path,
        "limitFallbackUpload",
        &raw.limit_fallback_upload,
    )?;
    reject_limit_fallback(
        &raw.source_path,
        "limitFallbackDownload",
        &raw.limit_fallback_download,
    )
}

fn parse_target(value: Value, path: &str) -> Result<RealityTargetPlan, ConfigError> {
    let source = match value {
        Value::String(value) => value,
        Value::Number(value) => value
            .as_u64()
            .and_then(|value| u16::try_from(value).ok())
            .map(|value| value.to_string())
            .ok_or_else(|| {
                ConfigError::new(path, ConfigErrorKind::IntegerOutOfRange { target: "u16" })
            })?,
        _ => {
            return Err(ConfigError::new(
                path,
                ConfigErrorKind::WrongType {
                    expected: "string or unsigned 16-bit integer",
                },
            ));
        }
    };
    if source.starts_with(['@', '/']) {
        return Err(ConfigError::new(
            path,
            ConfigErrorKind::UnsupportedField {
                field: "target".to_owned(),
            },
        ));
    }
    if let Ok(port) = source.parse::<u16>() {
        return target_with_port("localhost", port, path);
    }
    let (host, port) = if let Some(rest) = source.strip_prefix('[') {
        let (host, port) = rest
            .split_once("]:")
            .ok_or_else(|| invalid_value(path, "target must use host:port syntax"))?;
        (host, port)
    } else {
        let (host, port) = source
            .rsplit_once(':')
            .filter(|(host, _)| !host.contains(':'))
            .ok_or_else(|| invalid_value(path, "target must use host:port syntax"))?;
        (if host.is_empty() { "localhost" } else { host }, port)
    };
    let port = port
        .parse::<u16>()
        .map_err(|_| invalid_value(path, "target port must be an unsigned 16-bit integer"))?;
    target_with_port(host, port, path)
}

fn target_with_port(host: &str, port: u16, path: &str) -> Result<RealityTargetPlan, ConfigError> {
    if host.is_empty() || port == 0 {
        return Err(invalid_value(
            path,
            "target host must be non-empty and target port must be non-zero",
        ));
    }
    Ok(RealityTargetPlan::Tcp {
        host: host.to_owned(),
        port,
    })
}

fn parse_version(value: &str, path: &str) -> Result<Option<[u8; 3]>, ConfigError> {
    if value.is_empty() {
        return Ok(None);
    }
    let parts = value.split('.').collect::<Vec<_>>();
    if parts.len() > 3 || parts.iter().any(|part| part.is_empty()) {
        return Err(invalid_value(
            path,
            "version must contain one to three u8 components",
        ));
    }
    let mut version = [0_u8; 3];
    for (slot, part) in version.iter_mut().zip(parts) {
        *slot = part
            .parse::<u8>()
            .map_err(|_| invalid_value(path, "version components must be less than 256"))?;
    }
    Ok(Some(version))
}

fn decode_fixed_base64url<const N: usize>(input: &str, path: &str) -> Result<[u8; N], ConfigError> {
    decode_base64url(input, N, path)?
        .try_into()
        .map_err(|_| invalid_value(path, "decoded base64url length is invalid"))
}

pub(crate) fn decode_secret_fixed_base64url<const N: usize>(
    input: &str,
    path: &str,
) -> Result<Zeroizing<[u8; N]>, ConfigError> {
    validate_base64url_length(input, N, path)?;
    let mut values = Zeroizing::new(Vec::with_capacity(input.len()));
    for value in input.bytes() {
        values.push(
            base64url_value(value).ok_or_else(|| {
                invalid_value(path, "value contains an invalid base64url character")
            })?,
        );
    }

    let mut output = Zeroizing::new([0_u8; N]);
    let written = decode_base64url_values(&values, output.as_mut_slice(), path)?;
    if written != N {
        return Err(invalid_value(path, "decoded base64url length is invalid"));
    }
    Ok(output)
}

pub(crate) fn decode_base64url(
    input: &str,
    expected_len: usize,
    path: &str,
) -> Result<Vec<u8>, ConfigError> {
    validate_base64url_length(input, expected_len, path)?;
    let values = input
        .bytes()
        .map(base64url_value)
        .collect::<Option<Vec<_>>>()
        .ok_or_else(|| invalid_value(path, "value contains an invalid base64url character"))?;
    let mut output = vec![0; expected_len];
    let written = decode_base64url_values(&values, &mut output, path)?;
    if written != expected_len {
        return Err(invalid_value(path, "decoded base64url length is invalid"));
    }
    Ok(output)
}

fn validate_base64url_length(
    input: &str,
    expected_len: usize,
    path: &str,
) -> Result<(), ConfigError> {
    let encoded_len = (expected_len / 3) * 4
        + match expected_len % 3 {
            0 => 0,
            1 => 2,
            _ => 3,
        };
    if input.len() != encoded_len || input.len() % 4 == 1 {
        return Err(invalid_value(
            path,
            "value must be unpadded base64url with the required decoded length",
        ));
    }
    Ok(())
}

fn decode_base64url_values(
    values: &[u8],
    output: &mut [u8],
    path: &str,
) -> Result<usize, ConfigError> {
    let mut written = 0;
    let (chunks, remainder) = values.as_chunks::<4>();
    for &[c0, c1, c2, c3] in chunks {
        let Some(dst) = output.get_mut(written..written + 3) else {
            return Err(invalid_value(path, "decoded base64url length is invalid"));
        };
        if let [o0, o1, o2] = dst {
            *o0 = (c0 << 2) | (c1 >> 4);
            *o1 = (c1 << 4) | (c2 >> 2);
            *o2 = (c2 << 6) | c3;
        }
        written += 3;
    }
    match remainder {
        [] => {}
        &[first, second] => {
            let Some(slot) = output.get_mut(written) else {
                return Err(invalid_value(path, "decoded base64url length is invalid"));
            };
            *slot = (first << 2) | (second >> 4);
            written += 1;
        }
        &[first, second, third] => {
            let Some(dst) = output.get_mut(written..written + 2) else {
                return Err(invalid_value(path, "decoded base64url length is invalid"));
            };
            if let [o0, o1] = dst {
                *o0 = (first << 2) | (second >> 4);
                *o1 = (second << 4) | (third >> 2);
            }
            written += 2;
        }
        _ => return Err(invalid_value(path, "base64url length is invalid")),
    }
    Ok(written)
}

const fn base64url_value(value: u8) -> Option<u8> {
    match value {
        b'A'..=b'Z' => Some(value - b'A'),
        b'a'..=b'z' => Some(value - b'a' + 26),
        b'0'..=b'9' => Some(value - b'0' + 52),
        b'-' => Some(62),
        b'_' => Some(63),
        _ => None,
    }
}

pub(crate) fn decode_short_id(input: &str, path: &str) -> Result<[u8; SHORT_ID_LEN], ConfigError> {
    if input.len() > SHORT_ID_LEN * 2 || !input.len().is_multiple_of(2) {
        return Err(invalid_value(
            path,
            "short ID must contain an even number of at most 16 hexadecimal digits",
        ));
    }
    let mut output = [0_u8; SHORT_ID_LEN];
    let (pairs, _) = input.as_bytes().as_chunks::<2>();
    for (slot, &[hi, lo]) in output.iter_mut().zip(pairs) {
        let high = hex_value(hi)
            .ok_or_else(|| invalid_value(path, "short ID contains non-hexadecimal digits"))?;
        let low = hex_value(lo)
            .ok_or_else(|| invalid_value(path, "short ID contains non-hexadecimal digits"))?;
        *slot = (high << 4) | low;
    }
    Ok(output)
}

const fn hex_value(value: u8) -> Option<u8> {
    match value {
        b'0'..=b'9' => Some(value - b'0'),
        b'a'..=b'f' => Some(value - b'a' + 10),
        b'A'..=b'F' => Some(value - b'A' + 10),
        _ => None,
    }
}

fn take_optional_value(
    object: &mut JsonObject,
    field: &str,
) -> Result<Option<LocatedValue>, ConfigError> {
    let path = object.field_path(field);
    Ok(object
        .take(field)?
        .filter(|value| !value.is_null())
        .map(|value| LocatedValue { path, value }))
}

fn take_string_or_empty(object: &mut JsonObject, field: &str) -> Result<String, ConfigError> {
    let path = object.field_path(field);
    match object.take(field)? {
        None | Some(Value::Null) => Ok(String::new()),
        Some(Value::String(value)) => Ok(value),
        Some(_) => Err(ConfigError::new(
            path,
            ConfigErrorKind::WrongType { expected: "string" },
        )),
    }
}

fn take_bool_or_false(object: &mut JsonObject, field: &str) -> Result<bool, ConfigError> {
    let path = object.field_path(field);
    match object.take(field)? {
        None | Some(Value::Null) => Ok(false),
        Some(Value::Bool(value)) => Ok(value),
        Some(_) => Err(ConfigError::new(
            path,
            ConfigErrorKind::WrongType {
                expected: "boolean",
            },
        )),
    }
}

fn take_u64_or_zero(object: &mut JsonObject, field: &str) -> Result<u64, ConfigError> {
    let path = object.field_path(field);
    match object.take(field)? {
        None | Some(Value::Null) => Ok(0),
        Some(Value::Number(value)) => value.as_u64().ok_or_else(|| {
            ConfigError::new(path, ConfigErrorKind::IntegerOutOfRange { target: "u64" })
        }),
        Some(_) => Err(ConfigError::new(
            path,
            ConfigErrorKind::WrongType {
                expected: "unsigned integer",
            },
        )),
    }
}

fn take_string_array_or_empty(
    object: &mut JsonObject,
    field: &str,
) -> Result<Vec<String>, ConfigError> {
    let path = object.field_path(field);
    let Some(value) = object.take(field)? else {
        return Ok(Vec::new());
    };
    let Value::Array(values) = value else {
        if value.is_null() {
            return Ok(Vec::new());
        }
        return Err(ConfigError::new(
            path,
            ConfigErrorKind::WrongType { expected: "array" },
        ));
    };
    values
        .into_iter()
        .enumerate()
        .map(|(index, value)| match value {
            Value::String(value) => Ok(value),
            _ => Err(ConfigError::new(
                format!("{path}[{index}]"),
                ConfigErrorKind::WrongType { expected: "string" },
            )),
        })
        .collect()
}

fn take_limit_fallback(object: &mut JsonObject, field: &str) -> Result<LimitFallback, ConfigError> {
    let path = object.field_path(field);
    let Some(value) = object.take(field)? else {
        return Ok(LimitFallback::default());
    };
    if value.is_null() {
        return Ok(LimitFallback::default());
    }
    let mut nested = JsonObject::from_value(value, path)?;
    let limit = LimitFallback {
        after_bytes: take_u64_or_zero(&mut nested, "afterBytes")?,
        bytes_per_sec: take_u64_or_zero(&mut nested, "bytesPerSec")?,
        burst_bytes_per_sec: take_u64_or_zero(&mut nested, "burstBytesPerSec")?,
    };
    nested.finish()?;
    Ok(limit)
}

fn reject_limit_fallback(
    parent: &str,
    field: &str,
    limit: &LimitFallback,
) -> Result<(), ConfigError> {
    for (nested, is_effective) in [
        ("afterBytes", limit.after_bytes != 0),
        ("bytesPerSec", limit.bytes_per_sec != 0),
        ("burstBytesPerSec", limit.burst_bytes_per_sec != 0),
    ] {
        if is_effective {
            return Err(ConfigError::new(
                field_path(&field_path(parent, field), nested),
                ConfigErrorKind::UnsupportedField {
                    field: nested.to_owned(),
                },
            ));
        }
    }
    Ok(())
}

fn missing_field(parent: &str, field: &str) -> ConfigError {
    ConfigError::new(
        field_path(parent, field),
        ConfigErrorKind::MissingField {
            field: field.to_owned(),
        },
    )
}

fn unsupported_field(parent: &str, field: &str) -> ConfigError {
    ConfigError::new(
        field_path(parent, field),
        ConfigErrorKind::UnsupportedField {
            field: field.to_owned(),
        },
    )
}

fn invalid_field(parent: &str, field: &str, reason: &'static str) -> ConfigError {
    invalid_value(&field_path(parent, field), reason)
}

fn invalid_value(path: &str, reason: &'static str) -> ConfigError {
    ConfigError::new(path, ConfigErrorKind::InvalidValue { reason })
}

#[cfg(test)]
mod tests {
    use super::*;

    const ZERO_KEY: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    const ONE_KEY: &str = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE";

    fn parse_reality_doc(input: &str) -> Result<RealityPlan, ConfigError> {
        let value: Value = serde_json::from_str(input).unwrap();
        parse_reality_value(value, "$".to_owned())
    }

    #[test]
    fn parses_client_aliases_and_redacts_no_secrets() {
        let plan = parse_reality_doc(&format!(
            r#"{{
                "fingerprint":"chrome",
                "serverName":"example.com",
                "publicKey":"ignored",
                "password":"{ZERO_KEY}",
                "shortId":"01aB",
                "spiderX":"/"
            }}"#
        ))
        .unwrap();
        let RealityPlan::Client(plan) = plan else {
            panic!("expected client plan");
        };
        assert_eq!(plan.fingerprint(), Some(RealityFingerprint::Chrome133));
        assert_eq!(plan.server_name(), "example.com");
        assert_eq!(plan.public_key(), &[0; X25519_KEY_LEN]);
        assert_eq!(plan.short_id()[..4], [1, 0xab, 0, 0]);
        assert_eq!(plan.spider_x(), "/");
        let debug = format!("{plan:?}");
        assert!(debug.contains("[redacted]"));
        assert!(!debug.contains("public_key: [0"));
        assert!(!debug.contains("short_id: [1"));
    }

    #[test]
    fn parses_server_target_versions_and_short_ids() {
        let plan = parse_reality_doc(&format!(
            r#"{{
                "target":"origin.example:443",
                "serverNames":["origin.example"],
                "privateKey":"{ZERO_KEY}",
                "minClientVer":"26.6.27",
                "maxClientVer":"26.6.30",
                "maxTimeDiff":60,
                "shortIds":["","0102"]
            }}"#
        ))
        .unwrap();
        let RealityPlan::Server(plan) = plan else {
            panic!("expected server plan");
        };
        assert_eq!(
            plan.target(),
            &RealityTargetPlan::Tcp {
                host: "origin.example".to_owned(),
                port: 443
            }
        );
        assert_eq!(plan.minimum_client_version(), Some([26, 6, 27]));
        assert_eq!(plan.maximum_client_version(), Some([26, 6, 30]));
        assert_eq!(
            plan.maximum_time_difference(),
            Some(Duration::from_millis(60))
        );
        assert_eq!(plan.short_ids(), &[[0; 8], [1, 2, 0, 0, 0, 0, 0, 0]]);
        assert!(format!("{plan:?}").contains("[redacted]"));
        assert!(!format!("{plan:?}").contains(ZERO_KEY));
        assert!(!format!("{plan:?}").contains("short_ids: [["));
    }

    #[test]
    fn parses_bracketed_ipv6_server_target() {
        let plan = parse_reality_doc(&format!(
            r#"{{
                "target":"[2001:db8::1]:443",
                "serverNames":["origin.example"],
                "privateKey":"{ZERO_KEY}",
                "shortIds":[""]
            }}"#
        ))
        .unwrap();
        let RealityPlan::Server(plan) = plan else {
            panic!("expected server plan");
        };
        assert_eq!(
            plan.target(),
            &RealityTargetPlan::Tcp {
                host: "2001:db8::1".to_owned(),
                port: 443
            }
        );
    }

    #[test]
    fn reports_dest_validation_at_the_dest_field() {
        let error = parse_reality_doc(&format!(
            r#"{{
                "dest":{{}},
                "serverNames":["origin.example"],
                "privateKey":"{ZERO_KEY}",
                "shortIds":[""]
            }}"#
        ))
        .unwrap_err();
        assert_eq!(error.path(), "$.dest");
        assert!(matches!(error.kind(), ConfigErrorKind::WrongType { .. }));
    }

    #[test]
    fn reports_unsupported_target_type_at_the_type_field() {
        let error = parse_reality_doc(&format!(
            r#"{{
                "target":"origin.example:443",
                "type":"unix",
                "serverNames":["origin.example"],
                "privateKey":"{ZERO_KEY}",
                "shortIds":[""]
            }}"#
        ))
        .unwrap_err();
        assert_eq!(error.path(), "$.type");
        assert!(matches!(
            error.kind(),
            ConfigErrorKind::UnsupportedField { field } if field == "type"
        ));
    }

    #[test]
    fn rejects_inverted_version_range() {
        let error = parse_reality_doc(&format!(
            r#"{{
                "target":443,
                "serverNames":["origin.example"],
                "privateKey":"{ZERO_KEY}",
                "minClientVer":"26.6.30",
                "maxClientVer":"26.6.27",
                "shortIds":[""]
            }}"#
        ))
        .unwrap_err();
        assert_eq!(error.path(), "$.maxClientVer");
        assert!(matches!(error.kind(), ConfigErrorKind::InvalidValue { .. }));
    }

    #[test]
    fn accepts_exact_length_server_mldsa_seed() {
        let RealityPlan::Server(plan) = parse_reality_doc(&format!(
            r#"{{
                "target":"origin.example:443",
                "serverNames":["origin.example"],
                "privateKey":"{ZERO_KEY}",
                "shortIds":[""],
                "mldsa65Seed":"{ONE_KEY}"
            }}"#
        ))
        .unwrap() else {
            panic!("expected server plan");
        };
        let debug = format!("{plan:?}");
        assert!(debug.contains("mldsa65_seed: true"));
        assert!(!debug.contains(ONE_KEY));
    }

    #[test]
    fn rejects_server_mldsa_seed_identical_to_private_key_encoding() {
        let error = parse_reality_doc(&format!(
            r#"{{
                "target":"origin.example:443",
                "serverNames":["origin.example"],
                "privateKey":"{ZERO_KEY}",
                "shortIds":[""],
                "mldsa65Seed":"{ZERO_KEY}"
            }}"#
        ))
        .unwrap_err();
        assert_eq!(error.path(), "$.mldsa65Seed");
        assert!(matches!(error.kind(), ConfigErrorKind::InvalidValue { .. }));
    }

    #[test]
    fn rejects_wrong_length_server_mldsa_seed() {
        let error = parse_reality_doc(&format!(
            r#"{{
                "target":"origin.example:443",
                "serverNames":["origin.example"],
                "privateKey":"{ZERO_KEY}",
                "shortIds":[""],
                "mldsa65Seed":"AQE"
            }}"#
        ))
        .unwrap_err();
        assert_eq!(error.path(), "$.mldsa65Seed");
        assert!(matches!(error.kind(), ConfigErrorKind::InvalidValue { .. }));
    }

    #[test]
    fn server_mldsa_seed_errors_are_redacted() {
        let secret = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQ*";
        let error = parse_reality_doc(&format!(
            r#"{{
                "target":"origin.example:443",
                "serverNames":["origin.example"],
                "privateKey":"{ZERO_KEY}",
                "shortIds":[""],
                "mldsa65Seed":"{secret}"
            }}"#
        ))
        .unwrap_err();
        assert_eq!(error.path(), "$.mldsa65Seed");
        assert!(matches!(error.kind(), ConfigErrorKind::InvalidValue { .. }));
        assert!(!format!("{error}").contains(secret));
        assert!(!format!("{error:?}").contains(secret));
    }

    #[test]
    fn accepts_exact_length_mldsa_client_verifier() {
        let encoded = "A".repeat((MLDSA65_VERIFY_LEN / 3) * 4 + 3);
        let plan = parse_reality_doc(&format!(
            r#"{{
                "serverName":"example.com",
                "password":"{ZERO_KEY}",
                "shortId":"",
                "mldsa65Verify":"{encoded}"
            }}"#
        ))
        .unwrap();
        let RealityPlan::Client(plan) = plan else {
            panic!("expected client plan");
        };
        assert_eq!(plan.mldsa65_verify().map(<[u8]>::len), Some(1_952));
    }

    #[test]
    fn rejects_effective_fields_from_the_other_role() {
        let error = parse_reality_doc(&format!(
            r#"{{
                "target":"origin.example:443",
                "serverNames":["origin.example"],
                "privateKey":"{ZERO_KEY}",
                "shortIds":[""],
                "serverName":"wrong-role.example"
            }}"#
        ))
        .unwrap_err();
        assert_eq!(error.path(), "$.serverName");
    }
}
