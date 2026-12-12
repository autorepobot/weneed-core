// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Live-reloadable normalized DNS hosts table, hosts file parser, and alias cycle validation.

use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::fs::File;
use std::io::Read;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

use serde_json::Value;

use super::parse::qname;
use super::super::certificates::material_path;
use super::super::rules::string;
use super::super::tun::TunHostPlatform;
use super::super::{integer, invalid, optional_bool, take_array, wrong_type};
use crate::json::{JsonObject, field_path};
use crate::ConfigError;

const MAX_HOSTS_FILE_BYTES: u64 = 4 * 1024 * 1024;

/// A static hosts value after normalization.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum NativeHostEntry {
    Addresses(Box<[IpAddr]>),
    Alias(String),
}

/// Live-reloadable normalized hosts table backed by inline entries and hosts files.
pub struct LiveHostsTable {
    inline_entries: BTreeMap<String, NativeHostEntry>,
    files: Box<[PathBuf]>,
    user_file_count: usize,
    use_system_hosts: bool,
    ttl_secs: u32,
    auto_reload: bool,
    config_path: Box<str>,
    entries: RwLock<Arc<BTreeMap<String, NativeHostEntry>>>,
    generation: AtomicU64,
}

struct LiveHostsSpec {
    inline_entries: BTreeMap<String, NativeHostEntry>,
    user_files: Vec<PathBuf>,
    system_file: Option<PathBuf>,
    use_system_hosts: bool,
    ttl_secs: u32,
    auto_reload: bool,
    config_path: String,
    merged: BTreeMap<String, NativeHostEntry>,
}

impl LiveHostsTable {
    fn new(spec: LiveHostsSpec) -> Self {
        let user_file_count = spec.user_files.len();
        let mut all_files = spec.user_files;
        if let Some(sys) = spec.system_file {
            all_files.push(sys);
        }
        Self {
            inline_entries: spec.inline_entries,
            files: all_files.into_boxed_slice(),
            user_file_count,
            use_system_hosts: spec.use_system_hosts,
            ttl_secs: spec.ttl_secs,
            auto_reload: spec.auto_reload,
            config_path: spec.config_path.into_boxed_str(),
            entries: RwLock::new(Arc::new(spec.merged)),
            generation: AtomicU64::new(1),
        }
    }

    /// Configured answer TTL in seconds (`hosts.settings.ttlSecs`, default 600).
    #[must_use]
    pub const fn ttl_secs(&self) -> u32 {
        self.ttl_secs
    }

    /// Whether OS system hosts integration is enabled (`hosts.settings.useSystemHosts`).
    #[must_use]
    pub const fn use_system_hosts(&self) -> bool {
        self.use_system_hosts
    }

    /// Snapshot of currently active hosts entries.
    #[must_use]
    pub fn snapshot(&self) -> Arc<BTreeMap<String, NativeHostEntry>> {
        self.entries
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Current generation counter incremented on each changing file reload.
    #[must_use]
    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    /// Whether backing files should be watched and live-reloaded.
    #[must_use]
    pub const fn auto_reload(&self) -> bool {
        self.auto_reload
    }

    /// Resolved hosts files on disk.
    #[must_use]
    pub fn files(&self) -> &[PathBuf] {
        &self.files
    }

    /// Whether the active hosts table has zero entries.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.snapshot().is_empty()
    }

    /// Re-reads backing hosts files and atomically swaps the table if changed.
    /// Returns `Ok(true)` if the normalized hosts map changed.
    ///
    /// # Errors
    ///
    /// Returns a [`ConfigError`] if any configured user hosts file cannot be read,
    /// contains invalid UTF-8 or malformed entries, or introduces an alias cycle.
    pub fn reload(&self) -> Result<bool, ConfigError> {
        let mut merged = self.inline_entries.clone();
        for (idx, file) in self.files.iter().enumerate() {
            let is_user_file = idx < self.user_file_count;
            let entries = if is_user_file {
                read_hosts_file(file, &self.config_path)?
            } else {
                read_system_hosts_file(file)
            };
            for (name, addresses) in entries {
                merged
                    .entry(name)
                    .or_insert_with(|| NativeHostEntry::Addresses(addresses.into_boxed_slice()));
            }
        }
        validate_aliases(&merged, &self.config_path)?;
        let mut guard = self
            .entries
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if **guard == merged {
            return Ok(false);
        }
        *guard = Arc::new(merged);
        self.generation.fetch_add(1, Ordering::AcqRel);
        Ok(true)
    }
}

impl fmt::Debug for LiveHostsTable {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("LiveHostsTable")
            .field("files", &self.files)
            .field("use_system_hosts", &self.use_system_hosts)
            .field("ttl_secs", &self.ttl_secs)
            .field("auto_reload", &self.auto_reload)
            .field("generation", &self.generation())
            .field("entries", &self.snapshot())
            .finish_non_exhaustive()
    }
}

impl PartialEq for LiveHostsTable {
    fn eq(&self, other: &Self) -> bool {
        self.inline_entries == other.inline_entries
            && self.files == other.files
            && self.user_file_count == other.user_file_count
            && self.use_system_hosts == other.use_system_hosts
            && self.ttl_secs == other.ttl_secs
            && self.auto_reload == other.auto_reload
            && *self.snapshot() == *other.snapshot()
    }
}

impl Eq for LiveHostsTable {}


#[allow(
    clippy::too_many_lines,
    reason = "parses hosts inline entries, file sources, system hosts integration, and alias validation"
)]
pub(super) fn parse_hosts(
    mut settings: JsonObject,
    directory: Option<&Path>,
    tun_platform: TunHostPlatform,
) -> Result<Arc<LiveHostsTable>, ConfigError> {
    let use_system_hosts = optional_bool(&mut settings, "useSystemHosts")?.unwrap_or(false);
    let ttl_path = settings.field_path("ttlSecs");
    let ttl_secs = match settings.take_exact("ttlSecs") {
        Some(val) => {
            let raw = integer(&ttl_path, &val)?;
            if raw == 0 || raw > i32::MAX as u64 {
                return Err(invalid(
                    &ttl_path,
                    "hosts ttlSecs must be in 1..=2147483647",
                ));
            }
            u32::try_from(raw)
                .map_err(|_| invalid(&ttl_path, "hosts ttlSecs must be in 1..=2147483647"))?
        }
        None => 600,
    };
    let path = settings.field_path("entries");
    let mut entries = BTreeMap::new();
    if let Some(value) = settings.take_exact("entries") {
        let Value::Object(fields) = value else {
            return Err(wrong_type(&path, "object"));
        };
        for (name, value) in fields {
            let entry_path = field_path(&path, &name);
            let name = qname(&name, &entry_path)?;
            let values = match value {
                Value::Array(values) if !values.is_empty() => values,
                value @ Value::String(_) => vec![value],
                _ => return Err(wrong_type(&entry_path, "string or non-empty string array")),
            };
            let values = values
                .into_iter()
                .map(|value| string(value, &entry_path))
                .collect::<Result<Vec<_>, _>>()?;
            let record = match values.as_slice() {
                [alias] if alias.parse::<IpAddr>().is_err() => {
                    NativeHostEntry::Alias(qname(alias, &entry_path)?)
                }
                _ => {
                    let mut addresses = Vec::with_capacity(values.len());
                    for address in values {
                        let ip = address
                            .parse::<IpAddr>()
                            .map_err(|_| {
                                invalid(&entry_path, "expected addresses or one host alias")
                            })?
                            .to_canonical();
                        if !addresses.contains(&ip) {
                            addresses.push(ip);
                        }
                    }
                    NativeHostEntry::Addresses(addresses.into_boxed_slice())
                }
            };
            if entries.insert(name, record).is_some() {
                return Err(invalid(&entry_path, "duplicate normalized hosts entry"));
            }
        }
    }
    let files_path = settings.field_path("files");
    let files = take_array(&mut settings, "files")?;
    let reload_path = settings.field_path("autoReload");
    let has_file_source = !files.is_empty() || use_system_hosts;
    let auto_reload = optional_bool(&mut settings, "autoReload")?.unwrap_or(has_file_source);
    if auto_reload && !has_file_source {
        return Err(invalid(
            reload_path,
            "hosts autoReload requires files or useSystemHosts: true",
        ));
    }
    settings.finish()?;
    let inline_entries = entries.clone();
    let mut resolved_files = Vec::with_capacity(files.len());
    for (index, value) in files.into_iter().enumerate() {
        let item_path = format!("{files_path}[{index}]");
        let file = PathBuf::from(material_path(&string(value, &item_path)?, &item_path, directory)?.as_ref());
        for (name, addresses) in read_hosts_file(&file, &item_path)? {
            entries
                .entry(name)
                .or_insert_with(|| NativeHostEntry::Addresses(addresses.into_boxed_slice()));
        }
        resolved_files.push(file);
    }
    let system_file = use_system_hosts.then(|| system_hosts_file_path(tun_platform));
    if let Some(sys) = &system_file {
        for (name, addresses) in read_system_hosts_file(sys) {
            entries
                .entry(name)
                .or_insert_with(|| NativeHostEntry::Addresses(addresses.into_boxed_slice()));
        }
    }
    validate_aliases(&entries, &path)?;
    Ok(Arc::new(LiveHostsTable::new(LiveHostsSpec {
        inline_entries,
        user_files: resolved_files,
        system_file,
        use_system_hosts,
        ttl_secs,
        auto_reload,
        config_path: path,
        merged: entries,
    })))
}

fn system_hosts_file_path(tun_platform: TunHostPlatform) -> PathBuf {
    if tun_platform == TunHostPlatform::Windows {
        let root = std::env::var_os("SystemRoot")
            .filter(|v| !v.is_empty())
            .map_or_else(|| PathBuf::from(r"C:\Windows"), PathBuf::from);
        root.join("System32").join("drivers").join("etc").join("hosts")
    } else {
        PathBuf::from("/etc/hosts")
    }
}

fn read_system_hosts_file(file: &Path) -> BTreeMap<String, Vec<IpAddr>> {
    if !std::fs::metadata(file).is_ok_and(|metadata| metadata.is_file()) {
        return BTreeMap::new();
    }
    let mut bytes = Vec::new();
    if File::open(file)
        .and_then(|file| file.take(MAX_HOSTS_FILE_BYTES + 1).read_to_end(&mut bytes))
        .is_err()
        || bytes.len() as u64 > MAX_HOSTS_FILE_BYTES
    {
        return BTreeMap::new();
    }
    let Ok(text) = std::str::from_utf8(&bytes) else {
        return BTreeMap::new();
    };
    let mut result = BTreeMap::<String, Vec<IpAddr>>::new();
    for line in text.trim_start_matches('\u{feff}').lines() {
        let mut fields = line
            .split('#')
            .next()
            .unwrap_or_default()
            .split_ascii_whitespace();
        let Some(addr_raw) = fields.next() else {
            continue;
        };
        let Ok(address) = addr_raw.parse::<IpAddr>() else {
            continue;
        };
        let address = address.to_canonical();
        for name in fields {
            if let Ok(normalized) = qname(name, "$.dns.hosts.systemHosts") {
                let bucket = result.entry(normalized).or_default();
                if !bucket.contains(&address) {
                    bucket.push(address);
                }
            }
        }
    }
    result
}

fn read_hosts_file(file: &Path, path: &str) -> Result<BTreeMap<String, Vec<IpAddr>>, ConfigError> {
    if !std::fs::metadata(file).is_ok_and(|metadata| metadata.is_file()) {
        return Err(invalid(path, "hosts source must be a readable file"));
    }
    let mut bytes = Vec::new();
    File::open(file)
        .and_then(|file| file.take(MAX_HOSTS_FILE_BYTES + 1).read_to_end(&mut bytes))
        .map_err(|_| invalid(path, "cannot read hosts file"))?;
    if bytes.len() as u64 > MAX_HOSTS_FILE_BYTES {
        return Err(invalid(path, "hosts file exceeds the 4 MiB read limit"));
    }
    let text = std::str::from_utf8(&bytes).map_err(|_| invalid(path, "hosts file is not UTF-8"))?;
    let mut result = BTreeMap::<String, Vec<IpAddr>>::new();
    for line in text.trim_start_matches('\u{feff}').lines() {
        let mut fields = line
            .split('#')
            .next()
            .unwrap_or_default()
            .split_ascii_whitespace();
        let Some(address) = fields.next() else {
            continue;
        };
        let address = address
            .parse::<IpAddr>()
            .map_err(|_| invalid(path, "hosts file contains an invalid IP"))?
            .to_canonical();
        for name in fields {
            let bucket = result.entry(qname(name, path)?).or_default();
            if !bucket.contains(&address) {
                bucket.push(address);
            }
        }
    }
    Ok(result)
}

fn validate_aliases(
    entries: &BTreeMap<String, NativeHostEntry>,
    path: &str,
) -> Result<(), ConfigError> {
    let mut validated = HashSet::new();
    for name in entries.keys() {
        let mut visiting = HashSet::new();
        let mut current = name;
        while !validated.contains(current) {
            if !visiting.insert(current) {
                return Err(invalid(field_path(path, name), "hosts alias cycle"));
            }
            let Some(NativeHostEntry::Alias(target)) = entries.get(current) else {
                break;
            };
            current = target;
        }
        validated.extend(visiting);
    }
    Ok(())
}

