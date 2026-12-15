// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::{fmt, time::Duration};

use weneed_routing_core::DnsResolverId;
use zeroize::Zeroizing;

use crate::json::field_path;
use crate::{BrowserFingerprint, ConfigError, ConfigErrorKind};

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

pub(crate) struct NativeRealityServer {
    pub source_path: String,
    pub target: RealityTargetPlan,
    pub proxy_protocol: u64,
    pub server_names: Vec<String>,
    pub private_key: Zeroizing<String>,
    pub minimum_client_version: String,
    pub maximum_client_version: String,
    pub maximum_time_difference_ms: u64,
    pub short_ids: Vec<String>,
    pub mldsa65_seed: Zeroizing<String>,
}

pub(crate) struct NativeRealityClient {
    pub source_path: String,
    pub fingerprint: Option<BrowserFingerprint>,
    pub server_name: String,
    pub public_key: String,
    pub short_id: Option<String>,
    pub mldsa65_verify: Option<String>,
    pub spider_x: Option<String>,
}

#[derive(Default)]
struct RawReality {
    source_path: String,
    proxy_protocol: u64,
    server_names: Vec<String>,
    private_key: Zeroizing<String>,
    min_client_ver: String,
    max_client_ver: String,
    max_time_diff: u64,
    short_ids: Vec<String>,
    mldsa65_seed: Zeroizing<String>,
    server_name: String,
    public_key: String,
    short_id: String,
    mldsa65_verify: String,
    spider_x: String,
}

#[allow(
    clippy::too_many_lines,
    reason = "REALITY server validation checks key material, targets, and version constraints cohesively"
)]
fn validate_server(
    raw: RawReality,
    target: RealityTargetPlan,
) -> Result<RealityServerPlan, ConfigError> {
    let proxy_protocol = u8::try_from(raw.proxy_protocol)
        .ok()
        .filter(|&v| v <= 2)
        .ok_or_else(|| invalid_field(&raw.source_path, "proxyProtocol", "proxyProtocol must be 0, 1, or 2"))?;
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

    Ok(RealityServerPlan {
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
    })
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

fn validate_client(
    raw: RawReality,
    fingerprint: Option<BrowserFingerprint>,
) -> Result<RealityClientPlan, ConfigError> {
    if raw.server_name.is_empty() {
        return Err(missing_field(&raw.source_path, "serverName"));
    }
    if raw.public_key.is_empty() {
        return Err(missing_field(&raw.source_path, "publicKey"));
    }
    let public_key = decode_fixed_base64url::<X25519_KEY_LEN>(
        &raw.public_key,
        &field_path(&raw.source_path, "publicKey"),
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

    Ok(RealityClientPlan {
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
    })
}

pub(crate) fn validate_native_server(
    input: NativeRealityServer,
) -> Result<RealityServerPlan, ConfigError> {
    let NativeRealityServer {
        source_path,
        target,
        proxy_protocol,
        server_names,
        private_key,
        minimum_client_version,
        maximum_client_version,
        maximum_time_difference_ms,
        short_ids,
        mldsa65_seed,
    } = input;
    validate_server(
        RawReality {
            source_path,
            proxy_protocol,
            server_names,
            private_key,
            min_client_ver: minimum_client_version,
            max_client_ver: maximum_client_version,
            max_time_diff: maximum_time_difference_ms,
            short_ids,
            mldsa65_seed,
            ..RawReality::default()
        },
        target,
    )
}

pub(crate) fn validate_native_client(
    input: NativeRealityClient,
) -> Result<RealityClientPlan, ConfigError> {
    let NativeRealityClient {
        source_path,
        fingerprint,
        server_name,
        public_key,
        short_id,
        mldsa65_verify,
        spider_x,
    } = input;
    validate_client(
        RawReality {
            source_path,
            server_name,
            public_key,
            short_id: short_id.unwrap_or_default(),
            mldsa65_verify: mldsa65_verify.unwrap_or_default(),
            spider_x: spider_x.unwrap_or_default(),
            ..RawReality::default()
        },
        fingerprint,
    )
}

pub(crate) fn parse_reality_target(
    source: &str,
    path: &str,
) -> Result<RealityTargetPlan, ConfigError> {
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

fn missing_field(parent: &str, field: &str) -> ConfigError {
    ConfigError::new(
        field_path(parent, field),
        ConfigErrorKind::MissingField {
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

    fn server_input() -> NativeRealityServer {
        NativeRealityServer {
            source_path: "$".to_owned(),
            target: RealityTargetPlan::Tcp {
                host: "origin.example".to_owned(),
                port: 443,
            },
            proxy_protocol: 0,
            server_names: vec!["origin.example".to_owned()],
            private_key: Zeroizing::new(ZERO_KEY.to_owned()),
            minimum_client_version: String::new(),
            maximum_client_version: String::new(),
            maximum_time_difference_ms: 0,
            short_ids: vec![String::new()],
            mldsa65_seed: Zeroizing::new(String::new()),
        }
    }

    fn client_input() -> NativeRealityClient {
        NativeRealityClient {
            source_path: "$".to_owned(),
            fingerprint: Some(RealityFingerprint::Chrome133),
            server_name: "example.com".to_owned(),
            public_key: ZERO_KEY.to_owned(),
            short_id: Some("01aB".to_owned()),
            mldsa65_verify: None,
            spider_x: Some("/".to_owned()),
        }
    }

    #[test]
    fn native_client_plan_redacts_secret_material() {
        let plan = validate_native_client(client_input()).unwrap();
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
    fn native_server_plan_preserves_target_versions_and_short_ids() {
        let mut input = server_input();
        input.minimum_client_version = "26.6.27".to_owned();
        input.maximum_client_version = "26.6.30".to_owned();
        input.maximum_time_difference_ms = 60;
        input.short_ids = vec![String::new(), "0102".to_owned()];
        let plan = validate_native_server(input).unwrap();
        assert_eq!(
            plan.target(),
            &RealityTargetPlan::Tcp {
                host: "origin.example".to_owned(),
                port: 443,
            }
        );
        assert_eq!(plan.minimum_client_version(), Some([26, 6, 27]));
        assert_eq!(plan.maximum_client_version(), Some([26, 6, 30]));
        assert_eq!(plan.maximum_time_difference(), Some(Duration::from_millis(60)));
        assert_eq!(plan.short_ids(), &[[0; 8], [1, 2, 0, 0, 0, 0, 0, 0]]);
        let debug = format!("{plan:?}");
        assert!(debug.contains("[redacted]"));
        assert!(!debug.contains(ZERO_KEY));
        assert!(!debug.contains("short_ids: [["));
    }

    #[test]
    fn parses_bracketed_ipv6_server_target() {
        let mut input = server_input();
        input.target = parse_reality_target("[2001:db8::1]:443", "$.dest").unwrap();
        let plan = validate_native_server(input).unwrap();
        assert_eq!(
            plan.target(),
            &RealityTargetPlan::Tcp {
                host: "2001:db8::1".to_owned(),
                port: 443,
            }
        );
    }

    #[test]
    fn reports_target_syntax_at_the_dest_field() {
        let error = parse_reality_target("not-an-authority", "$.dest").unwrap_err();
        assert_eq!(error.path(), "$.dest");
        assert!(matches!(error.kind(), ConfigErrorKind::InvalidValue { .. }));
    }

    #[test]
    fn rejects_inverted_version_range() {
        let mut input = server_input();
        input.minimum_client_version = "26.6.30".to_owned();
        input.maximum_client_version = "26.6.27".to_owned();
        let error = validate_native_server(input).unwrap_err();
        assert_eq!(error.path(), "$.maxClientVer");
        assert!(matches!(error.kind(), ConfigErrorKind::InvalidValue { .. }));
    }

    #[test]
    fn accepts_exact_length_server_mldsa_seed() {
        let mut input = server_input();
        input.mldsa65_seed = Zeroizing::new(ONE_KEY.to_owned());
        let plan = validate_native_server(input).unwrap();
        let debug = format!("{plan:?}");
        assert!(debug.contains("mldsa65_seed: true"));
        assert!(!debug.contains(ONE_KEY));
    }

    #[test]
    fn rejects_server_mldsa_seed_identical_to_private_key_encoding() {
        let mut input = server_input();
        input.mldsa65_seed = Zeroizing::new(ZERO_KEY.to_owned());
        let error = validate_native_server(input).unwrap_err();
        assert_eq!(error.path(), "$.mldsa65Seed");
        assert!(matches!(error.kind(), ConfigErrorKind::InvalidValue { .. }));
    }

    #[test]
    fn rejects_wrong_length_server_mldsa_seed() {
        let mut input = server_input();
        input.mldsa65_seed = Zeroizing::new("AQE".to_owned());
        let error = validate_native_server(input).unwrap_err();
        assert_eq!(error.path(), "$.mldsa65Seed");
        assert!(matches!(error.kind(), ConfigErrorKind::InvalidValue { .. }));
    }

    #[test]
    fn server_mldsa_seed_errors_are_redacted() {
        let secret = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQ*";
        let mut input = server_input();
        input.mldsa65_seed = Zeroizing::new(secret.to_owned());
        let error = validate_native_server(input).unwrap_err();
        assert_eq!(error.path(), "$.mldsa65Seed");
        assert!(matches!(error.kind(), ConfigErrorKind::InvalidValue { .. }));
        assert!(!format!("{error}").contains(secret));
        assert!(!format!("{error:?}").contains(secret));
    }

    #[test]
    fn accepts_exact_length_mldsa_client_verifier() {
        let encoded = "A".repeat((MLDSA65_VERIFY_LEN / 3) * 4 + 3);
        let mut input = client_input();
        input.short_id = Some(String::new());
        input.mldsa65_verify = Some(encoded);
        let plan = validate_native_client(input).unwrap();
        assert_eq!(plan.mldsa65_verify().map(<[u8]>::len), Some(1_952));
    }
}
