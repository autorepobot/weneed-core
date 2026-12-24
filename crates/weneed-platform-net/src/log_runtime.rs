// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fmt::Write as _;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write as _};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use weneed_config_adapter::{
    NativeDomainMask, NativeIpMask, NativeLogFormat, NativeLogLevel, NativeLogOutputPlan,
    NativeLogOutputTarget, NativeLogPlan, NativeLogRotationPlan,
};
use weneed_routing_core::{Destination, Host, Network};

static OPEN_LOG_FILES: Mutex<BTreeMap<String, Weak<SharedLogFile>>> = Mutex::new(BTreeMap::new());
static ACTIVE_LOG_RUNTIME: Mutex<Option<Weak<LogRuntime>>> = Mutex::new(None);

pub fn set_active_log_runtime(runtime: &Arc<LogRuntime>) {
    *ACTIVE_LOG_RUNTIME
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(Arc::downgrade(runtime));
}

pub fn emit_global_runtime_warn(module: &str, message: &str) {
    let active = ACTIVE_LOG_RUNTIME
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .as_ref()
        .and_then(Weak::upgrade);
    if let Some(logger) = active {
        logger.emit_runtime(NativeLogLevel::Warn, module, message);
    } else {
        let canonical = canonicalize_runtime_module(module);
        let _ = writeln!(io::stderr().lock(), "WARN [{canonical}] {message}");
    }
}

/// Access log payload emitted at routing admission / rejection boundaries.
pub struct AccessLogRecord<'a> {
    pub inbound_tag: &'a str,
    pub outbound_tag: &'a str,
    pub network: Network,
    pub source: Option<SocketAddr>,
    pub target: &'a Destination,
    pub action: &'a str,
    pub audit_tags: &'a [Box<str>],
    pub matched_asn: Option<&'a str>,
    pub result: &'a str,
}

/// DNS query log payload emitted once per logical lookup completion.
pub struct DnsQueryLogRecord<'a> {
    pub source_ip: Option<IpAddr>,
    pub domain: &'a str,
    pub qtype: &'a str,
    pub upstream: &'a str,
    pub rcode: &'a str,
    pub cached: bool,
    pub elapsed: Duration,
}

struct LogFileState {
    file: Option<File>,
    written_bytes: u64,
    opened_at: Instant,
}

struct SharedLogFile {
    path: PathBuf,
    rotation: Mutex<Option<NativeLogRotationPlan>>,
    inner: Mutex<LogFileState>,
}

impl SharedLogFile {
    fn open_initial(
        path: &Path,
        rotation: Option<NativeLogRotationPlan>,
    ) -> io::Result<Arc<Self>> {
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent)?;
        }
        let file = OpenOptions::new().create(true).append(true).open(path)?;
        let written_bytes = file.metadata().map_or(0, |m| m.len());
        Ok(Arc::new(Self {
            path: path.to_path_buf(),
            rotation: Mutex::new(rotation),
            inner: Mutex::new(LogFileState {
                file: Some(file),
                written_bytes,
                opened_at: Instant::now(),
            }),
        }))
    }

    fn update_rotation(&self, rotation: Option<NativeLogRotationPlan>) {
        *self
            .rotation
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = rotation;
    }

    fn write_line(&self, line: &[u8]) -> io::Result<()> {
        let rotation = *self
            .rotation
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut state = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(rot) = rotation
            && state.written_bytes > 0
            && should_rotate(&state, rot, line.len())
        {
            rotate_locked(&self.path, &mut state, rot)?;
        }
        let file = if let Some(file) = state.file.as_mut() {
            file
        } else {
            if let Some(parent) = self.path.parent().filter(|p| !p.as_os_str().is_empty()) {
                fs::create_dir_all(parent)?;
            }
            let opened = OpenOptions::new()
                .create(true)
                .append(true)
                .open(&self.path)?;
            state.written_bytes = opened.metadata().map_or(0, |m| m.len());
            state.opened_at = Instant::now();
            state.file.insert(opened)
        };
        file.write_all(line)?;
        file.flush()?;
        state.written_bytes = state.written_bytes.saturating_add(line.len() as u64);
        Ok(())
    }
}

fn should_rotate(state: &LogFileState, rot: NativeLogRotationPlan, next_len: usize) -> bool {
    let size_hit = rot
        .max_bytes
        .is_some_and(|max| state.written_bytes.saturating_add(next_len as u64) > max.get());
    let time_hit = rot
        .interval_secs
        .is_some_and(|iv| state.opened_at.elapsed() >= Duration::from_secs(iv.get()));
    size_hit || time_hit
}

fn suffixed_log_path(base: &Path, index: usize) -> PathBuf {
    let mut os: OsString = base.as_os_str().to_os_string();
    os.push(format!(".{index}"));
    PathBuf::from(os)
}

fn rotate_locked(
    base: &Path,
    state: &mut LogFileState,
    rot: NativeLogRotationPlan,
) -> io::Result<()> {
    // Close our active handle before renaming so Windows does not reject rename on an open file.
    if let Some(mut existing) = state.file.take() {
        let _ = existing.flush();
    }
    let max_files = rot.max_files.get();
    if max_files <= 1 {
        if fs::symlink_metadata(base).is_ok() {
            let _ = fs::remove_file(base);
        }
    } else {
        let max_archives = max_files - 1;
        let oldest = suffixed_log_path(base, max_archives);
        if fs::symlink_metadata(&oldest).is_ok() {
            let _ = fs::remove_file(&oldest);
        }
        for idx in (2..=max_archives).rev() {
            let src = suffixed_log_path(base, idx - 1);
            if fs::symlink_metadata(&src).is_ok() {
                let dst = suffixed_log_path(base, idx);
                if fs::symlink_metadata(&dst).is_ok() {
                    let _ = fs::remove_file(&dst);
                }
                let _ = fs::rename(&src, &dst);
            }
        }
        let first = suffixed_log_path(base, 1);
        if fs::symlink_metadata(&first).is_ok() {
            let _ = fs::remove_file(&first);
        }
        if fs::symlink_metadata(base).is_ok() {
            fs::rename(base, &first)?;
        }
    }
    for idx in max_files..=(max_files.saturating_add(4)) {
        let extra = suffixed_log_path(base, idx);
        if fs::symlink_metadata(&extra).is_ok() {
            let _ = fs::remove_file(&extra);
        }
    }
    let new_file = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(base)?;
    state.file = Some(new_file);
    state.written_bytes = 0;
    state.opened_at = Instant::now();
    Ok(())
}

fn acquire_shared_log_file(
    path: &Path,
    canonical_key: &str,
    rotation: Option<NativeLogRotationPlan>,
) -> io::Result<(Arc<SharedLogFile>, bool)> {
    let mut registry = OPEN_LOG_FILES
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    registry.retain(|_, weak| weak.strong_count() > 0);
    if let Some(weak) = registry.get(canonical_key)
        && let Some(shared) = weak.upgrade()
    {
        return Ok((shared, true));
    }
    let shared = SharedLogFile::open_initial(path, rotation)?;
    registry.insert(canonical_key.to_owned(), Arc::downgrade(&shared));
    Ok((shared, false))
}

/// Process-local runtime/access/dnsQuery logger constructed from a validated `NativeLogPlan`.
///
/// Construction via [`Self::new_prepared`] has zero filesystem side effects so `--check` never
/// creates log directories or files; [`Self::activate`] opens active file sinks lazily on start
/// while deferring rotation updates on already-open shared files until [`Self::commit_activated`].
pub struct LogRuntime {
    plan: NativeLogPlan,
    files: Mutex<BTreeMap<String, Arc<SharedLogFile>>>,
    pending_rotations: Mutex<Vec<(Arc<SharedLogFile>, Option<NativeLogRotationPlan>)>>,
}

impl LogRuntime {
    #[must_use]
    pub fn new_prepared(plan: &NativeLogPlan) -> Arc<Self> {
        Arc::new(Self {
            plan: plan.clone(),
            files: Mutex::new(BTreeMap::new()),
            pending_rotations: Mutex::new(Vec::new()),
        })
    }

    #[must_use]
    pub fn disabled() -> Arc<Self> {
        let mut plan = NativeLogPlan::default();
        plan.runtime.level = NativeLogLevel::Off;
        Self::new_prepared(&plan)
    }

    /// Opens and acquires shared writers for every enabled channel's file outputs.
    ///
    /// # Errors
    /// Returns an `io::Error` if parent directories cannot be created or a log file cannot be opened.
    pub fn activate(&self) -> io::Result<()> {
        let mut requested: BTreeMap<String, (&PathBuf, Option<NativeLogRotationPlan>)> =
            BTreeMap::new();
        for (enabled, outputs) in [
            (
                self.plan.runtime.level != NativeLogLevel::Off,
                &self.plan.runtime.outputs,
            ),
            (self.plan.access.enabled, &self.plan.access.outputs),
            (self.plan.dns_query.enabled, &self.plan.dns_query.outputs),
        ] {
            if !enabled {
                continue;
            }
            for output in outputs {
                if let NativeLogOutputTarget::File {
                    path,
                    canonical_key,
                    rotation,
                } = &output.target
                {
                    requested
                        .entry(canonical_key.clone())
                        .or_insert((path, *rotation));
                }
            }
        }
        if requested.is_empty() {
            self.pending_rotations
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clear();
            return Ok(());
        }
        let mut opened = BTreeMap::new();
        let mut staged_rotations = Vec::new();
        for (key, (path, rotation)) in requested {
            let (file, reused) = acquire_shared_log_file(path, &key, rotation)?;
            if reused {
                staged_rotations.push((Arc::clone(&file), rotation));
            }
            opened.insert(key, file);
        }
        *self
            .files
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = opened;
        *self
            .pending_rotations
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = staged_rotations;
        Ok(())
    }

    /// Commits deferred rotation updates on reused shared log files after the
    /// owning generation starts and publishes cleanly.
    ///
    /// Leaving rotation updates staged until commit ensures that a rolled-back
    /// candidate startup never mutates an active generation's rotation policy.
    pub fn commit_activated(&self) {
        let staged = std::mem::take(
            &mut *self
                .pending_rotations
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        );
        for (file, rotation) in staged {
            file.update_rotation(rotation);
        }
    }

    #[must_use]
    pub fn runtime_enabled(&self, module: &str, level: NativeLogLevel) -> bool {
        if level == NativeLogLevel::Off {
            return false;
        }
        let module = canonicalize_runtime_module(module);
        let effective = self.plan.runtime.effective_level_for(module);
        effective != NativeLogLevel::Off && level >= effective
    }

    #[must_use]
    pub const fn runtime_ip_mask(&self) -> NativeIpMask {
        self.plan.runtime.ip_mask
    }

    #[must_use]
    pub const fn access_enabled(&self) -> bool {
        self.plan.access.enabled
    }

    #[must_use]
    pub const fn access_ip_mask(&self) -> NativeIpMask {
        self.plan.access.ip_mask
    }

    #[must_use]
    pub const fn dns_query_enabled(&self) -> bool {
        self.plan.dns_query.enabled
    }

    pub fn emit_runtime(&self, level: NativeLogLevel, module: &str, message: &str) {
        let module = canonicalize_runtime_module(module);
        if !self.runtime_enabled(module, level) {
            return;
        }
        let cred_scrubbed = scrub_credentials_in_message(message);
        let ip_scrubbed = scrub_ips_in_message(cred_scrubbed.as_ref(), self.plan.runtime.ip_mask);
        let message = ip_scrubbed.as_ref();
        let mut ts_buf = None::<String>;
        for output in &self.plan.runtime.outputs {
            let ts = output.timestamp.then(|| {
                ts_buf
                    .get_or_insert_with(|| format_rfc3339_utc(SystemTime::now()))
                    .as_str()
            });
            let line = match output.format {
                NativeLogFormat::Text => {
                    let mut s = String::with_capacity(32 + module.len() + message.len());
                    if let Some(ts) = ts {
                        s.push_str(ts);
                        s.push(' ');
                    }
                    s.push_str(level.as_str().to_ascii_uppercase().as_str());
                    s.push_str(" [");
                    s.push_str(module);
                    s.push_str("] ");
                    s.push_str(message);
                    s.push('\n');
                    s
                }
                NativeLogFormat::Json => {
                    let mut s = String::with_capacity(96 + module.len() + message.len());
                    s.push('{');
                    if let Some(ts) = ts {
                        s.push_str("\"ts\":");
                        push_json_str(&mut s, ts);
                        s.push(',');
                    }
                    s.push_str("\"channel\":\"runtime\",\"level\":");
                    push_json_str(&mut s, level.as_str());
                    s.push_str(",\"module\":");
                    push_json_str(&mut s, module);
                    s.push_str(",\"msg\":");
                    push_json_str(&mut s, message);
                    s.push_str("}\n");
                    s
                }
            };
            self.write_to_output(output, line.as_bytes());
        }
    }

    pub fn emit_access(&self, record: &AccessLogRecord<'_>) {
        if !self.access_enabled() {
            return;
        }
        let mask = self.plan.access.ip_mask;
        let masked_source = record
            .source
            .map_or_else(|| "-".to_owned(), |addr| mask_socket_addr(addr, mask));
        let masked_target = mask_destination(record.target, mask);
        let masked_target = scrub_credentials_in_message(&masked_target);
        let scrubbed_result = scrub_credentials_in_message(record.result);
        let network = match record.network {
            Network::Tcp => "tcp",
            Network::Udp => "udp",
        };
        let mut ts_buf = None::<String>;
        for output in &self.plan.access.outputs {
            let ts = output.timestamp.then(|| {
                ts_buf
                    .get_or_insert_with(|| format_rfc3339_utc(SystemTime::now()))
                    .as_str()
            });
            let line = match output.format {
                NativeLogFormat::Text => {
                    let mut s = String::with_capacity(128);
                    if let Some(ts) = ts {
                        s.push_str(ts);
                        s.push(' ');
                    }
                    let _ = write!(
                        s,
                        "ACCESS network={network} inbound={} outbound={} source={masked_source} target={} action={} result={}",
                        record.inbound_tag,
                        record.outbound_tag,
                        masked_target.as_ref(),
                        record.action,
                        scrubbed_result.as_ref()
                    );
                    if !record.audit_tags.is_empty() {
                        s.push_str(" auditTags=");
                        for (idx, tag) in record.audit_tags.iter().enumerate() {
                            if idx > 0 {
                                s.push(',');
                            }
                            s.push_str(tag);
                        }
                    }
                    if let Some(asn) = record.matched_asn.filter(|v| !v.is_empty()) {
                        s.push_str(" matchedAsn=");
                        for ch in asn.chars() {
                            if ch == '\r' || ch == '\n' {
                                s.push(' ');
                            } else {
                                s.push(ch);
                            }
                        }
                    }
                    s.push('\n');
                    s
                }
                NativeLogFormat::Json => {
                    let mut s = String::with_capacity(160);
                    s.push('{');
                    if let Some(ts) = ts {
                        s.push_str("\"ts\":");
                        push_json_str(&mut s, ts);
                        s.push(',');
                    }
                    s.push_str("\"channel\":\"access\",\"network\":");
                    push_json_str(&mut s, network);
                    s.push_str(",\"inbound\":");
                    push_json_str(&mut s, record.inbound_tag);
                    s.push_str(",\"outbound\":");
                    push_json_str(&mut s, record.outbound_tag);
                    s.push_str(",\"source\":");
                    push_json_str(&mut s, &masked_source);
                    s.push_str(",\"target\":");
                    push_json_str(&mut s, masked_target.as_ref());
                    s.push_str(",\"action\":");
                    push_json_str(&mut s, record.action);
                    s.push_str(",\"result\":");
                    push_json_str(&mut s, scrubbed_result.as_ref());
                    s.push_str(",\"auditTags\":[");
                    for (idx, tag) in record.audit_tags.iter().enumerate() {
                        if idx > 0 {
                            s.push(',');
                        }
                        push_json_str(&mut s, tag);
                    }
                    s.push_str("],\"matchedAsn\":");
                    if let Some(asn) = record.matched_asn.filter(|v| !v.is_empty()) {
                        push_json_str(&mut s, asn);
                    } else {
                        s.push_str("null");
                    }
                    s.push_str("}\n");
                    s
                }
            };
            self.write_to_output(output, line.as_bytes());
        }
    }

    pub fn emit_dns_query(&self, record: &DnsQueryLogRecord<'_>) {
        if !self.dns_query_enabled() {
            return;
        }
        let masked_source = record
            .source_ip
            .map_or_else(|| "-".to_owned(), |ip| mask_ip(ip, self.plan.dns_query.ip_mask));
        let masked_domain = mask_domain(record.domain, self.plan.dns_query.domain_mask);
        let scrubbed_upstream = scrub_credentials_in_message(record.upstream);
        let elapsed_ms = u64::try_from(record.elapsed.as_millis()).unwrap_or(u64::MAX);
        let mut ts_buf = None::<String>;
        for output in &self.plan.dns_query.outputs {
            let ts = output.timestamp.then(|| {
                ts_buf
                    .get_or_insert_with(|| format_rfc3339_utc(SystemTime::now()))
                    .as_str()
            });
            let line = match output.format {
                NativeLogFormat::Text => {
                    let mut s = String::with_capacity(128);
                    if let Some(ts) = ts {
                        s.push_str(ts);
                        s.push(' ');
                    }
                    let _ = writeln!(
                        s,
                        "DNS source={masked_source} domain={masked_domain} qtype={} upstream={} rcode={} cached={} elapsedMs={elapsed_ms}",
                        record.qtype,
                        scrubbed_upstream.as_ref(),
                        record.rcode,
                        record.cached
                    );
                    s
                }
                NativeLogFormat::Json => {
                    let mut s = String::with_capacity(160);
                    s.push('{');
                    if let Some(ts) = ts {
                        s.push_str("\"ts\":");
                        push_json_str(&mut s, ts);
                        s.push(',');
                    }
                    s.push_str("\"channel\":\"dnsQuery\",\"source\":");
                    push_json_str(&mut s, &masked_source);
                    s.push_str(",\"domain\":");
                    push_json_str(&mut s, &masked_domain);
                    s.push_str(",\"qtype\":");
                    push_json_str(&mut s, record.qtype);
                    s.push_str(",\"upstream\":");
                    push_json_str(&mut s, scrubbed_upstream.as_ref());
                    s.push_str(",\"rcode\":");
                    push_json_str(&mut s, record.rcode);
                    let _ = writeln!(
                        s,
                        ",\"cached\":{},\"elapsedMs\":{elapsed_ms}}}",
                        record.cached
                    );
                    s
                }
            };
            self.write_to_output(output, line.as_bytes());
        }
    }

    fn write_to_output(&self, output: &NativeLogOutputPlan, bytes: &[u8]) {
        match &output.target {
            NativeLogOutputTarget::Stderr => {
                let mut err = io::stderr().lock();
                let _ = err.write_all(bytes);
                let _ = err.flush();
            }
            NativeLogOutputTarget::Stdout => {
                let mut out = io::stdout().lock();
                let _ = out.write_all(bytes);
                let _ = out.flush();
            }
            NativeLogOutputTarget::File { canonical_key, .. } => {
                let maybe_file = self
                    .files
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .get(canonical_key)
                    .cloned();
                if let Some(file) = maybe_file {
                    let _ = file.write_line(bytes);
                }
            }
        }
    }
}

fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        IpAddr::V4(v4) => IpAddr::V4(v4),
    }
}

fn canonicalize_runtime_module(module: &str) -> &str {
    match module {
        "reload" => "core.reload",
        "systemProxy" => "core.systemProxy",
        "tun" => "network.tun",
        "sniRouter" => "inbound.sniRouter",
        "hysteriaRealm" => "inbound.hysteriaRealm",
        _ => module,
    }
}

const SENSITIVE_CREDENTIAL_KEYS: &[&str] = &[
    "password",
    "passwd",
    "pass",
    "secret",
    "api_secret",
    "apisecret",
    "token",
    "api_token",
    "apitoken",
    "access_token",
    "accesstoken",
    "refresh_token",
    "refreshtoken",
    "auth_token",
    "authtoken",
    "private_key",
    "privatekey",
    "preshared_key",
    "presharedkey",
    "psk",
    "mac_key",
    "mackey",
    "short_id",
    "shortid",
    "session_id",
    "sessionid",
    "x_session",
    "x-session",
    "x-api-key",
    "x-auth-token",
    "hysteria-auth",
    "cookie",
    "set-cookie",
    "client_secret",
    "clientsecret",
    "cloudflare_api_token",
    "alidns_access_key_secret",
];

fn is_cred_boundary(b: u8) -> bool {
    matches!(
        b,
        b' ' | b'\t'
            | b'\n'
            | b'\r'
            | b'?'
            | b'&'
            | b';'
            | b','
            | b'('
            | b'{'
            | b'['
            | b'"'
            | b'\''
            | b'`'
    )
}

fn is_cred_value_delim(b: u8) -> bool {
    matches!(
        b,
        b' ' | b'\t'
            | b'\n'
            | b'\r'
            | b'&'
            | b';'
            | b','
            | b')'
            | b'}'
            | b']'
            | b'"'
            | b'\''
            | b'`'
            | b'<'
            | b'>'
    )
}

fn eq_ascii_ci(bytes: &[u8], lower_ascii: &[u8]) -> bool {
    bytes.len() == lower_ascii.len()
        && bytes
            .iter()
            .zip(lower_ascii.iter())
            .all(|(a, b)| a.to_ascii_lowercase() == *b)
}

fn starts_with_ascii_ci(haystack: &[u8], lower_needle: &[u8]) -> bool {
    haystack
        .get(..lower_needle.len())
        .is_some_and(|head| eq_ascii_ci(head, lower_needle))
}

fn try_redact_pem_private_key(message: &str, bytes: &[u8], idx: usize) -> Option<usize> {
    if bytes.get(idx).copied() != Some(b'-')
        || !starts_with_ascii_ci(bytes.get(idx..)?, b"-----begin ")
    {
        return None;
    }
    let after_begin = idx + 11;
    let rest_end = message.get(after_begin..)?.find("-----")?;
    let label = message.get(after_begin..after_begin + rest_end)?;
    if !label.to_ascii_uppercase().contains("PRIVATE KEY") {
        return None;
    }
    let tail_start = after_begin + rest_end + 5;
    let block_end = if let Some(end_pos) = message.get(tail_start..)?.find("-----END ") {
        let end_start = tail_start + end_pos + 9;
        message
            .get(end_start..)?
            .find("-----")
            .map_or(bytes.len(), |tail| end_start + tail + 5)
    } else {
        bytes.len()
    };
    Some(block_end)
}

fn try_redact_url_userinfo(bytes: &[u8], idx: usize) -> Option<(usize, usize)> {
    if bytes.get(idx..idx.checked_add(3)?) != Some(b"://") {
        return None;
    }
    let mut s = idx;
    while s > 0
        && bytes
            .get(s - 1)
            .is_some_and(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
    {
        s -= 1;
    }
    let scheme = bytes.get(s..idx)?;
    let known_scheme = matches!(scheme.len(), 2..=10)
        && [
            b"http".as_slice(),
            b"https",
            b"socks5",
            b"socks5h",
            b"socks4",
            b"socks4a",
            b"ws",
            b"wss",
            b"quic",
            b"vless",
            b"vmess",
            b"trojan",
            b"ss",
            b"hysteria2",
            b"hy2",
            b"tuic",
        ]
        .iter()
        .any(|cand| eq_ascii_ci(scheme, cand));
    if !known_scheme {
        return None;
    }
    let auth_start = idx + 3;
    let mut scan = auth_start;
    let mut at_pos = None;
    while let Some(&b) = bytes.get(scan) {
        if matches!(
            b,
            b'/' | b'?' | b'#' | b' ' | b'\t' | b'\r' | b'\n' | b'"' | b'\''
        ) {
            break;
        }
        if b == b'@' {
            at_pos = Some(scan);
            break;
        }
        scan += 1;
    }
    at_pos.filter(|&at| at > auth_start).map(|at| (auth_start, at))
}

fn try_redact_auth_header(message: &str, bytes: &[u8], idx: usize) -> Option<(usize, usize)> {
    let tail = bytes.get(idx..)?;
    let hlen = if starts_with_ascii_ci(tail, b"proxy-authorization:") {
        "proxy-authorization:".len()
    } else if starts_with_ascii_ci(tail, b"authorization:") {
        "authorization:".len()
    } else {
        return None;
    };
    let mut val_start = idx + hlen;
    while bytes
        .get(val_start)
        .is_some_and(|b| matches!(b, b' ' | b'\t'))
    {
        val_start += 1;
    }
    // Preserve optional scheme word (`Bearer `, `Basic `, `Digest `, `Token `).
    let mut tok_start = val_start;
    let mut single_token_scheme = false;
    let val_tail = bytes.get(val_start..).unwrap_or_default();
    for (scheme, is_single) in [
        (b"bearer ".as_slice(), true),
        (b"basic ", true),
        (b"token ", true),
        (b"digest ", false),
    ] {
        if starts_with_ascii_ci(val_tail, scheme) {
            tok_start = val_start + scheme.len();
            single_token_scheme = is_single;
            while bytes
                .get(tok_start)
                .is_some_and(|b| matches!(b, b' ' | b'\t'))
            {
                tok_start += 1;
            }
            break;
        }
    }
    let mut tok_end = tok_start;
    while let Some(&b) = bytes.get(tok_end) {
        if matches!(b, b'\r' | b'\n' | b';' | b',' | b'"' | b'\'' | b'}' | b')')
            || (single_token_scheme && matches!(b, b' ' | b'\t'))
        {
            break;
        }
        tok_end += 1;
    }
    while tok_end > tok_start
        && bytes
            .get(tok_end - 1)
            .is_some_and(|b| matches!(b, b' ' | b'\t'))
    {
        tok_end -= 1;
    }
    (tok_end > tok_start && message.get(tok_start..tok_end) != Some("***"))
        .then_some((tok_start, tok_end))
}

fn try_redact_bearer_token(message: &str, bytes: &[u8], idx: usize) -> Option<(usize, usize)> {
    if !starts_with_ascii_ci(bytes.get(idx..)?, b"bearer ") {
        return None;
    }
    let mut tok_start = idx + 7;
    while bytes
        .get(tok_start)
        .is_some_and(|b| matches!(b, b' ' | b'\t'))
    {
        tok_start += 1;
    }
    let mut tok_end = tok_start;
    while bytes
        .get(tok_end)
        .is_some_and(|&b| !is_cred_value_delim(b))
    {
        tok_end += 1;
    }
    (tok_end.saturating_sub(tok_start) >= 6 && message.get(tok_start..tok_end) != Some("***"))
        .then_some((tok_start, tok_end))
}

fn try_redact_sensitive_kv(message: &str, bytes: &[u8], idx: usize) -> Option<(usize, usize)> {
    let mut key_end = idx;
    while bytes
        .get(key_end)
        .is_some_and(|&b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        key_end += 1;
    }
    if key_end == idx || key_end >= bytes.len() {
        return None;
    }
    let key_slice = bytes.get(idx..key_end)?;
    if !SENSITIVE_CREDENTIAL_KEYS
        .iter()
        .any(|cand| eq_ascii_ci(key_slice, cand.as_bytes()))
    {
        return None;
    }
    let mut sep = key_end;
    let key_quoted = idx > 0
        && bytes.get(idx - 1).copied() == Some(b'"')
        && bytes.get(sep).copied() == Some(b'"');
    if key_quoted {
        sep += 1;
    }
    while bytes.get(sep).is_some_and(|b| matches!(b, b' ' | b'\t')) {
        sep += 1;
    }
    if !bytes.get(sep).is_some_and(|b| matches!(b, b'=' | b':')) {
        return None;
    }
    let mut val_start = sep + 1;
    while bytes
        .get(val_start)
        .is_some_and(|b| matches!(b, b' ' | b'\t'))
    {
        val_start += 1;
    }
    let first = *bytes.get(val_start)?;
    let (red_start, red_end) = if matches!(first, b'"' | b'\'') {
        let inner_start = val_start + 1;
        let mut inner_end = inner_start;
        while let Some(&b) = bytes.get(inner_end) {
            if b == first {
                break;
            }
            if b == b'\\' && inner_end + 1 < bytes.len() {
                inner_end += 2;
            } else {
                inner_end += 1;
            }
        }
        (inner_start, inner_end)
    } else {
        let mut ve = val_start;
        while bytes.get(ve).is_some_and(|&b| !is_cred_value_delim(b)) {
            ve += 1;
        }
        (val_start, ve)
    };
    (red_end > red_start && message.get(red_start..red_end) != Some("***"))
        .then_some((red_start, red_end))
}

fn push_redacted_span(
    out: &mut String,
    changed: &mut bool,
    message: &str,
    copied: &mut usize,
    start: usize,
    end: usize,
    replacement: &str,
) {
    if !*changed {
        out.reserve(message.len());
        *changed = true;
    }
    if let Some(prefix) = message.get(*copied..start) {
        out.push_str(prefix);
    }
    out.push_str(replacement);
    *copied = end;
}

/// Centralized credential redaction fallback applied to runtime/access/DNS logs before emission.
///
/// Redacts PEM private keys, `Authorization` / `Proxy-Authorization` headers, standalone `Bearer`
/// tokens, URL `userinfo@` credentials, and sensitive key/value/JSON/query parameters without
/// allocating when no sensitive pattern is present.
#[must_use]
pub fn scrub_credentials_in_message(message: &str) -> std::borrow::Cow<'_, str> {
    if message.is_empty() {
        return std::borrow::Cow::Borrowed(message);
    }
    let bytes = message.as_bytes();
    let mut out = String::new();
    let mut copied = 0usize;
    let mut changed = false;
    let mut idx = 0usize;

    while idx < bytes.len() {
        if let Some(block_end) = try_redact_pem_private_key(message, bytes, idx) {
            push_redacted_span(
                &mut out,
                &mut changed,
                message,
                &mut copied,
                idx,
                block_end,
                "[REDACTED_PRIVATE_KEY]",
            );
            idx = block_end;
            continue;
        }

        if let Some((auth_start, at)) = try_redact_url_userinfo(bytes, idx) {
            push_redacted_span(&mut out, &mut changed, message, &mut copied, auth_start, at, "***");
            idx = at;
            continue;
        }

        let at_boundary = idx == 0 || bytes.get(idx - 1).copied().is_some_and(is_cred_boundary);
        if at_boundary
            && let Some((red_start, red_end)) = try_redact_auth_header(message, bytes, idx)
                .or_else(|| try_redact_bearer_token(message, bytes, idx))
                .or_else(|| try_redact_sensitive_kv(message, bytes, idx))
        {
            push_redacted_span(
                &mut out,
                &mut changed,
                message,
                &mut copied,
                red_start,
                red_end,
                "***",
            );
            idx = red_end;
            continue;
        }

        idx += 1;
    }

    if changed {
        if let Some(tail) = message.get(copied..) {
            out.push_str(tail);
        }
        std::borrow::Cow::Owned(out)
    } else {
        std::borrow::Cow::Borrowed(message)
    }
}

fn is_ip_token_delim(b: u8) -> bool {
    matches!(
        b,
        b' ' | b'\t'
            | b'\n'
            | b'\r'
            | b','
            | b';'
            | b'('
            | b')'
            | b'<'
            | b'>'
            | b'"'
            | b'\''
            | b'`'
            | b'='
            | b'{'
            | b'}'
            | b'@'
            | b'/'
    )
}

#[must_use]
pub fn scrub_ips_in_message(message: &str, mask: NativeIpMask) -> std::borrow::Cow<'_, str> {
    if mask == NativeIpMask::None || message.is_empty() {
        return std::borrow::Cow::Borrowed(message);
    }
    let mut out = String::new();
    let mut copied = 0usize;
    let mut changed = false;
    let bytes = message.as_bytes();
    let mut idx = 0usize;
    while let Some(&b) = bytes.get(idx) {
        if is_ip_token_delim(b) {
            idx += 1;
            continue;
        }
        let start = idx;
        while bytes.get(idx).copied().is_some_and(|ch| !is_ip_token_delim(ch)) {
            idx += 1;
        }
        let Some(tok) = message.get(start..idx) else {
            break;
        };
        let replaced = mask_ip_token(tok, mask).or_else(|| {
            if tok.ends_with('.') || tok.ends_with(':') {
                let (head, tail) = tok.split_at_checked(tok.len().saturating_sub(1))?;
                mask_ip_token(head, mask).map(|masked| format!("{masked}{tail}"))
            } else {
                None
            }
        });
        if let Some(masked) = replaced {
            if !changed {
                out.reserve(message.len());
                changed = true;
            }
            if let Some(prefix) = message.get(copied..start) {
                out.push_str(prefix);
            }
            out.push_str(&masked);
            copied = idx;
        }
    }
    if changed {
        if let Some(tail) = message.get(copied..) {
            out.push_str(tail);
        }
        std::borrow::Cow::Owned(out)
    } else {
        std::borrow::Cow::Borrowed(message)
    }
}

fn mask_ip_token(tok: &str, mask: NativeIpMask) -> Option<String> {
    if let Ok(sa) = tok.parse::<SocketAddr>() {
        return Some(mask_socket_addr(sa, mask));
    }
    if let Ok(ip) = tok.parse::<IpAddr>() {
        return Some(mask_ip(ip, mask));
    }
    if let Some(inner) = tok.strip_prefix('[').and_then(|s| s.strip_suffix(']'))
        && let Ok(ip) = inner.parse::<IpAddr>()
    {
        return Some(format!("[{}]", mask_ip(ip, mask)));
    }
    None
}

#[must_use]
pub fn mask_ip(ip: IpAddr, mask: NativeIpMask) -> String {
    let ip = normalize_ip(ip);
    match mask {
        NativeIpMask::None => ip.to_string(),
        NativeIpMask::Partial => match ip {
            IpAddr::V4(v4) => {
                let o = v4.octets();
                Ipv4Addr::new(o[0], o[1], 0, 0).to_string()
            }
            IpAddr::V6(v6) => {
                let s = v6.segments();
                Ipv6Addr::new(s[0], s[1], 0, 0, 0, 0, 0, 0).to_string()
            }
        },
        NativeIpMask::Full => "***".to_owned(),
    }
}

#[must_use]
pub fn mask_socket_addr(addr: SocketAddr, mask: NativeIpMask) -> String {
    let ip = normalize_ip(addr.ip());
    match mask {
        NativeIpMask::Full => format!("***:{}", addr.port()),
        NativeIpMask::None | NativeIpMask::Partial => {
            let masked = mask_ip(ip, mask);
            match ip {
                IpAddr::V4(_) => format!("{masked}:{}", addr.port()),
                IpAddr::V6(_) => format!("[{masked}]:{}", addr.port()),
            }
        }
    }
}

#[must_use]
pub fn mask_destination(dest: &Destination, ip_mask: NativeIpMask) -> String {
    match dest.host() {
        Host::Domain(domain) => format!("{}:{}", domain.as_str(), dest.port()),
        Host::Ip(ip) => mask_socket_addr(SocketAddr::new(*ip, dest.port()), ip_mask),
    }
}

#[must_use]
pub fn mask_domain(domain: &str, mask: NativeDomainMask) -> String {
    match mask {
        NativeDomainMask::None => domain.to_owned(),
        NativeDomainMask::Full => "***".to_owned(),
    }
}

pub fn push_json_str(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

#[must_use]
pub fn format_rfc3339_utc(now: SystemTime) -> String {
    let dur = now.duration_since(UNIX_EPOCH).unwrap_or_default();
    let secs = dur.as_secs();
    let millis = dur.subsec_millis();
    let days = i64::try_from(secs / 86_400).unwrap_or(0);
    let rem = u32::try_from(secs % 86_400).unwrap_or(0);
    let hh = rem / 3600;
    let mm = (rem % 3600) / 60;
    let ss = rem % 60;
    // Howard Hinnant civil-from-days algorithm in pure integer arithmetic.
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = u32::try_from(z - era * 146_097).unwrap_or(0);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = i64::from(yoe) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = y + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}.{millis:03}Z")
}

#[cfg(test)]
mod tests {
    use std::num::{NonZeroU64, NonZeroUsize};

    use serde_json::Value;
    use weneed_config_adapter::load_core_config_json_at;
    use weneed_routing_core::DomainName;

    use super::*;

    #[test]
    fn log_runtime_prepared_has_no_fs_side_effects_until_activate() {
        let uniq = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let temp_root = std::env::temp_dir().join(format!("weneed-log-prep-{uniq}"));
        let log_dir = temp_root.join("nested-logs");
        let cfg = serde_json::json!({
            "general": {
                "schema": {"major": 1, "minor": 0},
                "log": {
                    "runtime": {
                        "level": "info",
                        "outputs": [{"type": "file", "path": "nested-logs/core.log", "format": "json"}]
                    },
                    "access": {
                        "enabled": false,
                        "outputs": [{"type": "file", "path": "nested-logs/disabled-access.log"}]
                    }
                }
            },
            "inbound": [{"tag": "s", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": 10920}, "settings": {"versions": ["5"], "udpRelay": false}}],
            "outbound": [{"tag": "d", "protocol": "direct"}],
            "route": {"final": "d"}
        });
        let plan = load_core_config_json_at(&cfg.to_string(), &temp_root).unwrap();
        let rt = LogRuntime::new_prepared(plan.log());
        assert!(!log_dir.exists(), "new_prepared must not create log directory");

        rt.activate().unwrap();
        assert!(log_dir.join("core.log").exists());
        assert!(!log_dir.join("disabled-access.log").exists());
        drop(rt);
        let _ = fs::remove_dir_all(&temp_root);
    }

    #[test]
    fn log_runtime_shared_file_across_channels_and_reload_generations() {
        let uniq = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let temp_root = std::env::temp_dir().join(format!("weneed-log-shared-{uniq}"));
        #[cfg(any(windows, target_os = "macos"))]
        let third_shared_path = "SHARED.JSONL";
        #[cfg(not(any(windows, target_os = "macos")))]
        let third_shared_path = "sub/../shared.jsonl";
        let cfg = serde_json::json!({
            "general": {
                "schema": {"major": 1, "minor": 0},
                "log": {
                    "runtime": {
                        "level": "info",
                        "outputs": [{"type": "file", "path": "shared.jsonl", "format": "json"}]
                    },
                    "access": {
                        "enabled": true,
                        "ipMask": "partial",
                        "outputs": [{"type": "file", "path": "./shared.jsonl", "format": "json"}]
                    },
                    "dnsQuery": {
                        "enabled": true,
                        "ipMask": "full",
                        "domainMask": "full",
                        "outputs": [{"type": "file", "path": third_shared_path, "format": "json"}]
                    }
                }
            },
            "inbound": [{"tag": "s", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": 10921}, "settings": {"versions": ["5"], "udpRelay": false}}],
            "outbound": [{"tag": "d", "protocol": "direct"}],
            "route": {"final": "d"}
        });
        let plan1 = load_core_config_json_at(&cfg.to_string(), &temp_root).unwrap();
        let plan2 = load_core_config_json_at(&cfg.to_string(), &temp_root).unwrap();
        let rt1 = LogRuntime::new_prepared(plan1.log());
        let rt2 = LogRuntime::new_prepared(plan2.log());
        rt1.activate().unwrap();
        rt2.activate().unwrap();

        rt1.emit_runtime(NativeLogLevel::Info, "core", "gen1 \"started\"\nline2");
        let dest = Destination::new(
            Network::Tcp,
            Host::Domain(DomainName::new("example.com").unwrap()),
            443,
        );
        rt2.emit_access(&AccessLogRecord {
            inbound_tag: "s",
            outbound_tag: "d",
            network: Network::Tcp,
            source: Some("192.0.2.55:51000".parse().unwrap()),
            target: &dest,
            action: "route",
            audit_tags: &["audit-a".into(), "audit-b".into()],
            matched_asn: None,
            result: "accepted",
        });
        // Drop generation 1 while generation 2 keeps shared handle open.
        drop(rt1);
        rt2.emit_dns_query(&DnsQueryLogRecord {
            source_ip: Some("2001:db8:cafe:1234::1".parse().unwrap()),
            domain: "secret.example.org",
            qtype: "AAAA",
            upstream: "udp-up",
            rcode: "NOERROR",
            cached: false,
            elapsed: Duration::from_millis(7),
        });
        drop(rt2);

        let contents = fs::read_to_string(temp_root.join("shared.jsonl")).unwrap();
        let lines: Vec<Value> = contents
            .lines()
            .map(|l| serde_json::from_str(l).expect("valid JSON log line"))
            .collect();
        assert_eq!(lines.len(), 3);
        assert_eq!(lines[0]["channel"], "runtime");
        assert_eq!(lines[0]["msg"], "gen1 \"started\"\nline2");
        assert_eq!(lines[1]["channel"], "access");
        assert_eq!(lines[1]["source"], "192.0.0.0:51000");
        assert_eq!(lines[1]["target"], "example.com:443");
        assert_eq!(lines[1]["auditTags"], serde_json::json!(["audit-a", "audit-b"]));
        assert_eq!(lines[2]["channel"], "dnsQuery");
        assert_eq!(lines[2]["source"], "***");
        assert_eq!(lines[2]["domain"], "***");

        let _ = fs::remove_dir_all(&temp_root);
    }

    fn assert_log_time_and_mask_helpers() {
        assert_eq!(format_rfc3339_utc(UNIX_EPOCH), "1970-01-01T00:00:00.000Z");
        assert_eq!(
            mask_ip("198.51.100.77".parse().unwrap(), NativeIpMask::Partial),
            "198.51.0.0"
        );
        assert_eq!(
            mask_ip("::ffff:198.51.100.77".parse().unwrap(), NativeIpMask::Partial),
            "198.51.0.0"
        );
        assert_eq!(
            mask_ip("2001:db8:abcd:1234::9".parse().unwrap(), NativeIpMask::Partial),
            "2001:db8::"
        );
        assert_eq!(
            mask_socket_addr("[2001:db8:abcd:1::1]:8443".parse().unwrap(), NativeIpMask::Partial),
            "[2001:db8::]:8443"
        );
        assert_eq!(
            mask_socket_addr("198.51.100.77:8443".parse().unwrap(), NativeIpMask::Full),
            "***:8443"
        );
        assert_eq!(mask_domain("a.example.com", NativeDomainMask::Full), "***");
    }

    #[test]
    fn log_runtime_masks_module_levels_and_size_rotation_on_windows() {
        assert_log_time_and_mask_helpers();

        let uniq = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let temp_root = std::env::temp_dir().join(format!("weneed-log-rot-{uniq}"));
        let log_path = temp_root.join("rot.log");
        let plan = NativeLogPlan {
            runtime: weneed_config_adapter::NativeRuntimeLogPlan {
                level: NativeLogLevel::Warn,
                ip_mask: NativeIpMask::Partial,
                modules: BTreeMap::from([
                    ("outbound".into(), NativeLogLevel::Debug),
                    ("network.tun".into(), NativeLogLevel::Warn),
                ]),
                outputs: Box::new([NativeLogOutputPlan {
                    target: NativeLogOutputTarget::File {
                        path: log_path.clone(),
                        canonical_key: format!("rot-test-{uniq}"),
                        rotation: Some(NativeLogRotationPlan {
                            max_bytes: NonZeroU64::new(60),
                            interval_secs: None,
                            max_files: NonZeroUsize::new(2).unwrap(),
                        }),
                    },
                    format: NativeLogFormat::Text,
                    timestamp: false,
                }]),
            },
            ..NativeLogPlan::default()
        };
        let rt = LogRuntime::new_prepared(&plan);
        rt.activate().unwrap();

        // Suppressed by global `warn`:
        assert!(!rt.runtime_enabled("route", NativeLogLevel::Info));
        // Enabled by `outbound: debug`:
        assert!(rt.runtime_enabled("outbound.vless", NativeLogLevel::Debug));
        // Module canonicalization maps legacy `tun` -> `network.tun`:
        assert!(rt.runtime_enabled("tun", NativeLogLevel::Warn));
        for idx in 0..8 {
            rt.emit_runtime(
                NativeLogLevel::Debug,
                "outbound.vless",
                &format!("connection attempt message number {idx:02} 198.51.100.77:8443"),
            );
        }
        drop(rt);

        // `max_files: 2` keeps active `rot.log` + 1 archive (`rot.log.1`), never `rot.log.2`.
        assert!(log_path.exists());
        assert!(suffixed_log_path(&log_path, 1).exists());
        assert!(!suffixed_log_path(&log_path, 2).exists());
        let active_text = fs::read_to_string(&log_path).unwrap();
        assert!(active_text.contains("198.51.0.0:8443"), "runtime ipMask must redact runtime message: {active_text}");
        assert!(!active_text.contains("198.51.100.77"), "{active_text}");

        // Verify `max_files: 1` keeps strictly the active file (0 archives) and scrubs Full IPv6 literals.
        let one_path = temp_root.join("single.log");
        let one_plan = NativeLogPlan {
            runtime: weneed_config_adapter::NativeRuntimeLogPlan {
                level: NativeLogLevel::Info,
                ip_mask: NativeIpMask::Full,
                modules: BTreeMap::new(),
                outputs: Box::new([NativeLogOutputPlan {
                    target: NativeLogOutputTarget::File {
                        path: one_path.clone(),
                        canonical_key: format!("rot-single-{uniq}"),
                        rotation: Some(NativeLogRotationPlan {
                            max_bytes: NonZeroU64::new(32),
                            interval_secs: None,
                            max_files: NonZeroUsize::new(1).unwrap(),
                        }),
                    },
                    format: NativeLogFormat::Json,
                    timestamp: false,
                }]),
            },
            ..NativeLogPlan::default()
        };
        let rt_one = LogRuntime::new_prepared(&one_plan);
        rt_one.activate().unwrap();
        rt_one.emit_runtime(NativeLogLevel::Warn, "reload", "peer [2001:db8:abcd::1]:443 reset");
        let pre_rot = fs::read_to_string(&one_path).unwrap();
        assert!(pre_rot.contains("\"module\":\"core.reload\""), "{pre_rot}");
        rt_one.emit_runtime(NativeLogLevel::Error, "tun", "next line for rotation trigger 10.20.30.40");
        drop(rt_one);
        assert!(one_path.exists());
        assert!(!suffixed_log_path(&one_path, 1).exists());
        let one_json = fs::read_to_string(&one_path).unwrap();
        assert!(one_json.contains("\"module\":\"network.tun\""), "{one_json}");
        assert!(one_json.contains("***") && !one_json.contains("10.20.30.40"), "{one_json}");

        let _ = fs::remove_dir_all(&temp_root);
    }

    #[test]
    fn log_runtime_centralized_credential_redaction_scrubs_secrets_and_preserves_benign_text() {
        // Positive cases: PEM private keys, Authorization headers, Bearer, URL userinfo, kv/JSON/query secrets.
        let pem_msg = "failed loading key -----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBg==\n-----END PRIVATE KEY----- for inbound";
        let scrubbed_pem = scrub_credentials_in_message(pem_msg);
        assert!(scrubbed_pem.contains("[REDACTED_PRIVATE_KEY]"), "{scrubbed_pem}");
        assert!(!scrubbed_pem.contains("MIIEvQIBADANBg=="), "{scrubbed_pem}");
        assert!(scrubbed_pem.ends_with(" for inbound"), "{scrubbed_pem}");

        let auth_msg = "Authorization: Bearer super_secret_api_token_12345, Proxy-Authorization: Basic dXNlcjpwYXNz";
        let scrubbed_auth = scrub_credentials_in_message(auth_msg);
        assert!(scrubbed_auth.contains("Authorization: Bearer ***"), "{scrubbed_auth}");
        assert!(scrubbed_auth.contains("Proxy-Authorization: Basic ***"), "{scrubbed_auth}");
        assert!(!scrubbed_auth.contains("super_secret_api_token_12345"), "{scrubbed_auth}");
        assert!(!scrubbed_auth.contains("dXNlcjpwYXNz"), "{scrubbed_auth}");

        let url_msg = "dialing https://alice:myS3cr3t@proxy.example:443/dns-query?token=abc999&sessionId=sess777";
        let scrubbed_url = scrub_credentials_in_message(url_msg);
        assert!(scrubbed_url.contains("https://***@proxy.example:443/dns-query"), "{scrubbed_url}");
        assert!(scrubbed_url.contains("token=***"), "{scrubbed_url}");
        assert!(scrubbed_url.contains("sessionId=***"), "{scrubbed_url}");
        assert!(!scrubbed_url.contains("myS3cr3t"), "{scrubbed_url}");
        assert!(!scrubbed_url.contains("abc999"), "{scrubbed_url}");
        assert!(!scrubbed_url.contains("sess777"), "{scrubbed_url}");

        let json_msg = r#"payload {"password":"p@ss","privateKey":"priv123","preSharedKey":"psk456","x-session":"xs999","hysteria-auth":"hyauth"}"#;
        let scrubbed_json = scrub_credentials_in_message(json_msg);
        for leaked in ["p@ss", "priv123", "psk456", "xs999", "hyauth"] {
            assert!(!scrubbed_json.contains(leaked), "leaked `{leaked}` in {scrubbed_json}");
        }
        assert!(scrubbed_json.contains(r#""password":"***""#), "{scrubbed_json}");
        assert!(scrubbed_json.contains(r#""privateKey":"***""#), "{scrubbed_json}");

        // End-to-end through LogRuntime::emit_runtime (even with ipMask: None!)
        let uniq = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let temp_root = std::env::temp_dir().join(format!("weneed-log-redact-{uniq}"));
        let log_path = temp_root.join("redact.log");
        let plan = NativeLogPlan {
            runtime: weneed_config_adapter::NativeRuntimeLogPlan {
                level: NativeLogLevel::Info,
                ip_mask: NativeIpMask::None,
                modules: BTreeMap::new(),
                outputs: Box::new([NativeLogOutputPlan {
                    target: NativeLogOutputTarget::File {
                        path: log_path.clone(),
                        canonical_key: format!("redact-test-{uniq}"),
                        rotation: None,
                    },
                    format: NativeLogFormat::Text,
                    timestamp: false,
                }]),
            },
            ..NativeLogPlan::default()
        };
        let rt = LogRuntime::new_prepared(&plan);
        rt.activate().unwrap();
        rt.emit_runtime(
            NativeLogLevel::Warn,
            "api",
            "rejected request Authorization: Bearer live_token_xyz987 apiToken=topsecret99",
        );
        drop(rt);
        let written = fs::read_to_string(&log_path).unwrap();
        assert!(written.contains("Authorization: Bearer ***"), "{written}");
        assert!(written.contains("apiToken=***"), "{written}");
        assert!(!written.contains("live_token_xyz987"), "{written}");
        assert!(!written.contains("topsecret99"), "{written}");
        let _ = fs::remove_dir_all(&temp_root);

        // Negative cases: benign messages must remain untouched and zero-copy (Cow::Borrowed).
        for benign in [
            "connection attempt message number 01 198.51.100.77:8443",
            "passed 4096 bytes via bypass rule compass=north",
            "peer [2001:db8:abcd::1]:443 reset token_count=3",
        ] {
            let out = scrub_credentials_in_message(benign);
            assert!(
                matches!(out, std::borrow::Cow::Borrowed(_)),
                "benign message should not allocate: {benign} -> {out}"
            );
            assert_eq!(out.as_ref(), benign);
        }
    }

    #[test]
    #[allow(
        clippy::too_many_lines,
        reason = "G-23 test verifies text/json matchedAsn output, None omission, newline sanitization, and disabled channel"
    )]
    fn access_log_outputs_matched_asn_in_text_and_json_formats() {
        let uniq = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let temp_root = std::env::temp_dir().join(format!("weneed-log-g23-{uniq}"));
        let text_path = temp_root.join("access.log");
        let json_path = temp_root.join("access.jsonl");
        let disabled_path = temp_root.join("disabled.jsonl");

        let plan = NativeLogPlan {
            access: weneed_config_adapter::NativeAccessLogPlan {
                enabled: true,
                ip_mask: NativeIpMask::None,
                outputs: Box::new([
                    NativeLogOutputPlan {
                        target: NativeLogOutputTarget::File {
                            path: text_path.clone(),
                            canonical_key: format!("g23-text-{uniq}"),
                            rotation: None,
                        },
                        format: NativeLogFormat::Text,
                        timestamp: false,
                    },
                    NativeLogOutputPlan {
                        target: NativeLogOutputTarget::File {
                            path: json_path.clone(),
                            canonical_key: format!("g23-json-{uniq}"),
                            rotation: None,
                        },
                        format: NativeLogFormat::Json,
                        timestamp: false,
                    },
                ]),
            },
            ..NativeLogPlan::default()
        };
        let rt = LogRuntime::new_prepared(&plan);
        rt.activate().unwrap();
        let dest = Destination::new(Network::Udp, Host::Ip("1.1.1.1".parse().unwrap()), 53);

        // Positive: matched_asn emitted in both text and json.
        rt.emit_access(&AccessLogRecord {
            inbound_tag: "tun-in",
            outbound_tag: "direct",
            network: Network::Udp,
            source: Some("198.18.0.1:41000".parse().unwrap()),
            target: &dest,
            action: "route",
            audit_tags: &["asn-tag".into()],
            matched_asn: Some("AS13335 Cloudflare, Inc."),
            result: "accepted",
        });

        // Negative: matched_asn = None omits text token and emits JSON null.
        rt.emit_access(&AccessLogRecord {
            inbound_tag: "tun-in",
            outbound_tag: "",
            network: Network::Udp,
            source: Some("198.18.0.1:41001".parse().unwrap()),
            target: &dest,
            action: "reject",
            audit_tags: &[],
            matched_asn: None,
            result: "rejected",
        });

        // Edge: newline inside matched_asn is sanitized in text single-line output and escaped in JSON.
        rt.emit_access(&AccessLogRecord {
            inbound_tag: "tun-in",
            outbound_tag: "direct",
            network: Network::Tcp,
            source: None,
            target: &dest,
            action: "route",
            audit_tags: &[],
            matched_asn: Some("AS64512 Line1\nLine2"),
            result: "accepted",
        });
        drop(rt);

        let text_lines: Vec<String> = fs::read_to_string(&text_path)
            .unwrap()
            .lines()
            .map(str::to_owned)
            .collect();
        assert_eq!(text_lines.len(), 3, "text lines: {text_lines:?}");
        assert!(
            text_lines[0].contains("network=udp")
                && text_lines[0].contains("matchedAsn=AS13335 Cloudflare, Inc."),
            "missing matchedAsn in text: {}",
            text_lines[0]
        );
        assert!(
            !text_lines[1].contains("matchedAsn="),
            "None matchedAsn must be omitted in text: {}",
            text_lines[1]
        );
        assert!(
            text_lines[2].contains("matchedAsn=AS64512 Line1 Line2"),
            "newline must be sanitized in text: {}",
            text_lines[2]
        );

        let json_lines: Vec<Value> = fs::read_to_string(&json_path)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).expect("valid JSON access line"))
            .collect();
        assert_eq!(json_lines.len(), 3);
        assert_eq!(json_lines[0]["matchedAsn"], "AS13335 Cloudflare, Inc.");
        assert_eq!(json_lines[0]["network"], "udp");
        assert!(json_lines[1]["matchedAsn"].is_null());
        assert_eq!(json_lines[1]["action"], "reject");
        assert_eq!(json_lines[2]["matchedAsn"], "AS64512 Line1\nLine2");

        // Negative: access.enabled = false must not create or write the access log file.
        let disabled_plan = NativeLogPlan {
            access: weneed_config_adapter::NativeAccessLogPlan {
                enabled: false,
                ip_mask: NativeIpMask::None,
                outputs: Box::new([NativeLogOutputPlan {
                    target: NativeLogOutputTarget::File {
                        path: disabled_path.clone(),
                        canonical_key: format!("g23-disabled-{uniq}"),
                        rotation: None,
                    },
                    format: NativeLogFormat::Json,
                    timestamp: false,
                }]),
            },
            ..NativeLogPlan::default()
        };
        let disabled_rt = LogRuntime::new_prepared(&disabled_plan);
        disabled_rt.activate().unwrap();
        disabled_rt.emit_access(&AccessLogRecord {
            inbound_tag: "tun-in",
            outbound_tag: "direct",
            network: Network::Udp,
            source: None,
            target: &dest,
            action: "route",
            audit_tags: &[],
            matched_asn: Some("AS13335 Cloudflare, Inc."),
            result: "accepted",
        });
        drop(disabled_rt);
        assert!(!disabled_path.exists());

        let _ = fs::remove_dir_all(&temp_root);
    }

    #[test]
    fn log_runtime_two_phase_activate_preserves_active_rotation_until_commit() {
        use std::num::{NonZeroU64, NonZeroUsize};

        let uniq = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock after unix epoch")
            .as_nanos();
        let temp_root = std::env::temp_dir().join(format!("weneed-log-2pc-{uniq}"));
        let shared_path = temp_root.join("runtime.log");
        let canonical_key = format!("two-phase-commit-{uniq}");

        let make_plan = |max_bytes: u64, max_files: usize| NativeLogPlan {
            runtime: weneed_config_adapter::NativeRuntimeLogPlan {
                level: NativeLogLevel::Warn,
                ip_mask: NativeIpMask::None,
                modules: BTreeMap::new(),
                outputs: Box::new([NativeLogOutputPlan {
                    target: NativeLogOutputTarget::File {
                        path: shared_path.clone(),
                        canonical_key: canonical_key.clone(),
                        rotation: Some(NativeLogRotationPlan {
                            max_bytes: NonZeroU64::new(max_bytes),
                            interval_secs: None,
                            max_files: NonZeroUsize::new(max_files).expect("nonzero max_files"),
                        }),
                    },
                    format: NativeLogFormat::Text,
                    timestamp: false,
                }]),
            },
            ..NativeLogPlan::default()
        };

        let rot1 = NativeLogRotationPlan {
            max_bytes: NonZeroU64::new(4096),
            interval_secs: None,
            max_files: NonZeroUsize::new(3).expect("nonzero max_files"),
        };
        let rot3 = NativeLogRotationPlan {
            max_bytes: NonZeroU64::new(128),
            interval_secs: None,
            max_files: NonZeroUsize::new(4).expect("nonzero max_files"),
        };

        let gen1 = LogRuntime::new_prepared(&make_plan(4096, 3));
        gen1.activate().expect("activate gen1");
        gen1.commit_activated();
        set_active_log_runtime(&gen1);

        let inspect_rotation = || {
            let reg = OPEN_LOG_FILES
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let shared = reg
                .get(&canonical_key)
                .and_then(Weak::upgrade)
                .expect("shared log file still open");
            *shared
                .rotation
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
        };
        assert_eq!(inspect_rotation(), Some(rot1));

        // Rolled-back candidate activates with tighter rotation and drops without commit.
        let gen2_rolled_back = LogRuntime::new_prepared(&make_plan(64, 2));
        gen2_rolled_back.activate().expect("activate gen2");
        assert_eq!(
            inspect_rotation(),
            Some(rot1),
            "activate() alone must not mutate existing generation rotation"
        );
        drop(gen2_rolled_back);
        assert_eq!(
            inspect_rotation(),
            Some(rot1),
            "dropping uncommitted candidate must preserve active rotation"
        );
        emit_global_runtime_warn("core", "still-gen1-after-rollback");

        // Committed candidate stages rotation on activate() and applies it on commit_activated().
        let gen3_committed = LogRuntime::new_prepared(&make_plan(128, 4));
        gen3_committed.activate().expect("activate gen3");
        assert_eq!(
            inspect_rotation(),
            Some(rot1),
            "rotation must remain unchanged until commit_activated()"
        );
        gen3_committed.commit_activated();
        set_active_log_runtime(&gen3_committed);
        assert_eq!(
            inspect_rotation(),
            Some(rot3),
            "commit_activated() must atomically apply new rotation"
        );

        drop(gen3_committed);
        drop(gen1);
        let content = fs::read_to_string(&shared_path).expect("read shared log");
        assert!(
            content.contains("still-gen1-after-rollback"),
            "global runtime warn must still route to gen1: {content}"
        );
        let _ = fs::remove_dir_all(&temp_root);
    }
}
