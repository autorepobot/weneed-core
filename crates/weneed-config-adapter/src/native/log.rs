// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::{BTreeMap, HashMap};
use std::num::{NonZeroU64, NonZeroUsize};
use std::path::{Component, Path, PathBuf};

use serde_json::Value;

use crate::json::JsonObject;
use crate::{ConfigError, ConfigWarning};

use super::{
    integer, invalid, optional_bool, optional_string, required_string, take_object, wrong_type,
};

pub const DEFAULT_ROTATION_MAX_BYTES: u64 = 10 * 1024 * 1024;
pub const DEFAULT_ROTATION_INTERVAL_SECS: u64 = 86_400;
pub const DEFAULT_ROTATION_MAX_FILES: usize = 3;
const DEFAULT_ROTATION_MAX_FILES_NONZERO: NonZeroUsize =
    NonZeroUsize::MIN.saturating_add(DEFAULT_ROTATION_MAX_FILES - 1);

const KNOWN_MODULE_ROOTS: &[&str] = &[
    "core",
    "inbound",
    "outbound",
    "endpoints",
    "route",
    "dns",
    "protocol",
    "transport",
    "security",
    "certificates",
    "ruleSets",
    "api",
    "ntp",
    "network",
];

/// Minimum severity threshold for `general.log.runtime` and `modules`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum NativeLogLevel {
    Trace,
    Debug,
    #[default]
    Info,
    Warn,
    Error,
    Off,
}

impl NativeLogLevel {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Trace => "trace",
            Self::Debug => "debug",
            Self::Info => "info",
            Self::Warn => "warn",
            Self::Error => "error",
            Self::Off => "off",
        }
    }
}

/// IP redaction policy per log channel.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Hash)]
pub enum NativeIpMask {
    #[default]
    None,
    Partial,
    Full,
}

/// Domain redaction policy for `general.log.dnsQuery`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Hash)]
pub enum NativeDomainMask {
    #[default]
    None,
    Full,
}

/// Output wire encoding per sink.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Hash)]
pub enum NativeLogFormat {
    #[default]
    Text,
    Json,
}

/// Size/time rotation policy for a file output sink.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct NativeLogRotationPlan {
    pub max_bytes: Option<NonZeroU64>,
    pub interval_secs: Option<NonZeroU64>,
    pub max_files: NonZeroUsize,
}

impl Default for NativeLogRotationPlan {
    fn default() -> Self {
        Self {
            max_bytes: NonZeroU64::new(DEFAULT_ROTATION_MAX_BYTES),
            interval_secs: NonZeroU64::new(DEFAULT_ROTATION_INTERVAL_SECS),
            max_files: DEFAULT_ROTATION_MAX_FILES_NONZERO,
        }
    }
}

/// Physical sink destination.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum NativeLogOutputTarget {
    Stderr,
    Stdout,
    File {
        path: PathBuf,
        canonical_key: String,
        rotation: Option<NativeLogRotationPlan>,
    },
}

/// Single output entry shared by runtime, access, and dnsQuery channels.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NativeLogOutputPlan {
    pub target: NativeLogOutputTarget,
    pub format: NativeLogFormat,
    pub timestamp: bool,
}

fn default_outputs() -> Box<[NativeLogOutputPlan]> {
    Box::new([NativeLogOutputPlan {
        target: NativeLogOutputTarget::Stderr,
        format: NativeLogFormat::Text,
        timestamp: true,
    }])
}

/// Validated `general.log.runtime` configuration.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NativeRuntimeLogPlan {
    pub level: NativeLogLevel,
    pub ip_mask: NativeIpMask,
    pub modules: BTreeMap<Box<str>, NativeLogLevel>,
    pub outputs: Box<[NativeLogOutputPlan]>,
}

impl Default for NativeRuntimeLogPlan {
    fn default() -> Self {
        Self {
            level: NativeLogLevel::Info,
            ip_mask: NativeIpMask::None,
            modules: BTreeMap::new(),
            outputs: default_outputs(),
        }
    }
}

impl NativeRuntimeLogPlan {
    /// Resolves effective level by walking exact module name -> ancestor groups -> `level`.
    #[must_use]
    pub fn effective_level_for(&self, module: &str) -> NativeLogLevel {
        if self.level == NativeLogLevel::Off {
            return NativeLogLevel::Off;
        }
        let mut cursor = module;
        loop {
            if let Some(&level) = self.modules.get(cursor) {
                return level;
            }
            let Some((parent, _)) = cursor.rsplit_once('.') else {
                return self.level;
            };
            cursor = parent;
        }
    }
}

/// Validated `general.log.access` configuration.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NativeAccessLogPlan {
    pub enabled: bool,
    pub ip_mask: NativeIpMask,
    pub outputs: Box<[NativeLogOutputPlan]>,
}

impl Default for NativeAccessLogPlan {
    fn default() -> Self {
        Self {
            enabled: false,
            ip_mask: NativeIpMask::None,
            outputs: default_outputs(),
        }
    }
}

/// Validated `general.log.dnsQuery` configuration.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NativeDnsQueryLogPlan {
    pub enabled: bool,
    pub ip_mask: NativeIpMask,
    pub domain_mask: NativeDomainMask,
    pub outputs: Box<[NativeLogOutputPlan]>,
}

impl Default for NativeDnsQueryLogPlan {
    fn default() -> Self {
        Self {
            enabled: false,
            ip_mask: NativeIpMask::None,
            domain_mask: NativeDomainMask::None,
            outputs: default_outputs(),
        }
    }
}

/// Complete validated `general.log` plan.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct NativeLogPlan {
    pub runtime: NativeRuntimeLogPlan,
    pub access: NativeAccessLogPlan,
    pub dns_query: NativeDnsQueryLogPlan,
}

#[derive(Clone, Copy, Eq, PartialEq)]
struct FileWriterSignature {
    format: NativeLogFormat,
    rotation: Option<NativeLogRotationPlan>,
}

type FileWriters = HashMap<String, (FileWriterSignature, PathBuf, String)>;

pub(super) fn parse(
    general: &mut JsonObject,
    directory: Option<&Path>,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<NativeLogPlan, ConfigError> {
    let Some(mut obj) = take_object(general, "log")? else {
        return Ok(NativeLogPlan::default());
    };
    let mut file_signatures = FileWriters::new();

    let runtime = if let Some(rt_obj) = take_object(&mut obj, "runtime")? {
        parse_runtime(rt_obj, directory, &mut file_signatures, warnings)?
    } else {
        NativeRuntimeLogPlan::default()
    };

    let access = if let Some(acc_obj) = take_object(&mut obj, "access")? {
        parse_access(acc_obj, directory, &mut file_signatures, warnings)?
    } else {
        NativeAccessLogPlan::default()
    };

    let dns_query = if let Some(dns_obj) = take_object(&mut obj, "dnsQuery")? {
        parse_dns_query(dns_obj, directory, &mut file_signatures, warnings)?
    } else {
        NativeDnsQueryLogPlan::default()
    };

    obj.finish()?;
    validate_rotation_paths(&file_signatures)?;
    Ok(NativeLogPlan {
        runtime,
        access,
        dns_query,
    })
}

fn validate_rotation_paths(writers: &FileWriters) -> Result<(), ConfigError> {
    let entry_key = |path: &Path| {
        let parent = best_effort_canonicalize(path.parent().unwrap_or_else(|| Path::new("")));
        log_path_key(&parent.join(path.file_name().unwrap_or_default()))
    };
    let archives: HashMap<_, _> = writers
        .values()
        .filter_map(|(sig, path, _)| {
            // Rotation also cleans up maxFiles through maxFiles + 4.
            sig.rotation
                .map(|r| (entry_key(path), r.max_files.get().saturating_add(4)))
        })
        .collect();
    if archives.is_empty() {
        return Ok(());
    }
    for (key, (_, path, field)) in writers {
        // A normal new file is fine; an unresolved link is not safe to classify.
        if path
            .ancestors()
            .find(|p| p.symlink_metadata().is_ok())
            .is_some_and(|p| p.is_symlink() && p.canonicalize().is_err())
        {
            return Err(invalid(
                field,
                "unresolved log symlink with rotation enabled",
            ));
        }
        let entry = entry_key(path);
        for candidate in [entry.as_str(), key] {
            if let Some((base, suffix)) = candidate.rsplit_once('.')
                && matches!(suffix.as_bytes().first(), Some(b'1'..=b'9'))
                && let Ok(n) = suffix.parse::<usize>()
                && archives.get(base).is_some_and(|&last| n <= last)
            {
                return Err(invalid(
                    field,
                    "log file path conflicts with a rotation archive",
                ));
            }
        }
    }
    Ok(())
}

fn parse_runtime(
    mut obj: JsonObject,
    directory: Option<&Path>,
    signatures: &mut FileWriters,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<NativeRuntimeLogPlan, ConfigError> {
    let level_path = obj.field_path("level");
    let level = match optional_string(&mut obj, "level")? {
        Some(raw) => parse_level(&raw, &level_path)?,
        None => NativeLogLevel::Info,
    };
    let ip_mask_explicit = obj.get_exact("ipMask").is_some();
    let ip_mask = parse_ip_mask(&mut obj)?;

    let mut modules = BTreeMap::new();
    let modules_explicit = obj.get_exact("modules").is_some();
    if let Some(mod_obj) = take_object(&mut obj, "modules")? {
        let (mod_path, fields) = mod_obj.into_fields();
        for (name, value) in fields {
            let entry_path = crate::json::field_path(&mod_path, &name);
            let Value::String(raw_lvl) = value else {
                return Err(wrong_type(&entry_path, "string"));
            };
            let mod_level = parse_level(&raw_lvl, &entry_path)?;
            if !is_known_module(&name) {
                warnings.push(ConfigWarning {
                    path: entry_path,
                    message: format!("unknown runtime log module '{name}'").into(),
                });
            }
            modules.insert(name.into_boxed_str(), mod_level);
        }
    }

    let outputs_explicit = obj.get_exact("outputs").is_some();
    let outputs = parse_outputs(
        &mut obj,
        directory,
        (level != NativeLogLevel::Off).then_some(signatures),
    )?;
    obj.finish()?;

    if level == NativeLogLevel::Off && (ip_mask_explicit || modules_explicit || outputs_explicit) {
        warnings.push(ConfigWarning {
            path: level_path,
            message: "runtime log level is off; sibling runtime log settings are ignored".into(),
        });
    }

    Ok(NativeRuntimeLogPlan {
        level,
        ip_mask,
        modules,
        outputs,
    })
}

fn parse_access(
    mut obj: JsonObject,
    directory: Option<&Path>,
    signatures: &mut FileWriters,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<NativeAccessLogPlan, ConfigError> {
    let enabled_path = obj.field_path("enabled");
    let enabled = optional_bool(&mut obj, "enabled")?.unwrap_or(false);
    let has_siblings = obj.get_exact("ipMask").is_some() || obj.get_exact("outputs").is_some();
    let ip_mask = parse_ip_mask(&mut obj)?;
    let outputs = parse_outputs(&mut obj, directory, enabled.then_some(signatures))?;
    obj.finish()?;

    if !enabled && has_siblings {
        warnings.push(ConfigWarning {
            path: enabled_path,
            message: "access log is disabled; sibling access log settings are ignored".into(),
        });
    }

    Ok(NativeAccessLogPlan {
        enabled,
        ip_mask,
        outputs,
    })
}

fn parse_dns_query(
    mut obj: JsonObject,
    directory: Option<&Path>,
    signatures: &mut FileWriters,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<NativeDnsQueryLogPlan, ConfigError> {
    let enabled_path = obj.field_path("enabled");
    let enabled = optional_bool(&mut obj, "enabled")?.unwrap_or(false);
    let has_siblings = obj.get_exact("ipMask").is_some()
        || obj.get_exact("domainMask").is_some()
        || obj.get_exact("outputs").is_some();
    let ip_mask = parse_ip_mask(&mut obj)?;
    let domain_mask_path = obj.field_path("domainMask");
    let domain_mask = match optional_string(&mut obj, "domainMask")? {
        Some(raw) => match raw.as_str() {
            "none" => NativeDomainMask::None,
            "full" => NativeDomainMask::Full,
            _ => {
                return Err(invalid(
                    &domain_mask_path,
                    "domainMask must be \"none\" or \"full\"",
                ));
            }
        },
        None => NativeDomainMask::None,
    };
    let outputs = parse_outputs(&mut obj, directory, enabled.then_some(signatures))?;
    obj.finish()?;

    if !enabled && has_siblings {
        warnings.push(ConfigWarning {
            path: enabled_path,
            message: "dnsQuery log is disabled; sibling dnsQuery log settings are ignored".into(),
        });
    }

    Ok(NativeDnsQueryLogPlan {
        enabled,
        ip_mask,
        domain_mask,
        outputs,
    })
}

fn parse_level(raw: &str, path: &str) -> Result<NativeLogLevel, ConfigError> {
    match raw {
        "trace" => Ok(NativeLogLevel::Trace),
        "debug" => Ok(NativeLogLevel::Debug),
        "info" => Ok(NativeLogLevel::Info),
        "warn" => Ok(NativeLogLevel::Warn),
        "error" => Ok(NativeLogLevel::Error),
        "off" => Ok(NativeLogLevel::Off),
        _ => Err(invalid(
            path,
            "log level must be trace, debug, info, warn, error or off",
        )),
    }
}

fn parse_ip_mask(obj: &mut JsonObject) -> Result<NativeIpMask, ConfigError> {
    let path = obj.field_path("ipMask");
    match optional_string(obj, "ipMask")? {
        Some(raw) => match raw.as_str() {
            "none" => Ok(NativeIpMask::None),
            "partial" => Ok(NativeIpMask::Partial),
            "full" => Ok(NativeIpMask::Full),
            _ => Err(invalid(&path, "ipMask must be none, partial or full")),
        },
        None => Ok(NativeIpMask::None),
    }
}

fn is_known_module(module: &str) -> bool {
    if module.is_empty() || module.split('.').any(str::is_empty) {
        return false;
    }
    let root = module.split('.').next().unwrap_or("");
    KNOWN_MODULE_ROOTS.contains(&root)
}

fn parse_outputs(
    channel: &mut JsonObject,
    directory: Option<&Path>,
    mut signatures: Option<&mut FileWriters>,
) -> Result<Box<[NativeLogOutputPlan]>, ConfigError> {
    let outputs_path = channel.field_path("outputs");
    let Some(raw) = channel.take_exact("outputs") else {
        return Ok(default_outputs());
    };
    let Value::Array(items) = raw else {
        return Err(wrong_type(&outputs_path, "non-empty array"));
    };
    if items.is_empty() {
        return Err(invalid(&outputs_path, "outputs must contain at least one sink"));
    }

    let mut out = Vec::with_capacity(items.len());
    for (idx, value) in items.into_iter().enumerate() {
        let mut obj = JsonObject::from_value(value, format!("{outputs_path}[{idx}]"))?;
        let type_path = obj.field_path("type");
        let kind = required_string(&mut obj, "type")?;
        let format_path = obj.field_path("format");
        let format = match optional_string(&mut obj, "format")? {
            Some(raw_fmt) => match raw_fmt.as_str() {
                "text" => NativeLogFormat::Text,
                "json" => NativeLogFormat::Json,
                _ => return Err(invalid(&format_path, "log output format must be text or json")),
            },
            None => NativeLogFormat::Text,
        };
        let timestamp = optional_bool(&mut obj, "timestamp")?.unwrap_or(true);

        let target = match kind.as_str() {
            "stderr" | "stdout" => {
                if obj.get_exact("path").is_some() {
                    return Err(invalid(
                        obj.field_path("path"),
                        "path is only valid when output type is \"file\"",
                    ));
                }
                if obj.get_exact("rotation").is_some() {
                    return Err(invalid(
                        obj.field_path("rotation"),
                        "rotation is only valid when output type is \"file\"",
                    ));
                }
                if kind == "stderr" {
                    NativeLogOutputTarget::Stderr
                } else {
                    NativeLogOutputTarget::Stdout
                }
            }
            "file" => {
                parse_file_output_target(&mut obj, directory, format, signatures.as_deref_mut())?
            }
            _ => {
                return Err(invalid(
                    &type_path,
                    "log output type must be stderr, stdout or file",
                ));
            }
        };

        obj.finish()?;
        out.push(NativeLogOutputPlan {
            target,
            format,
            timestamp,
        });
    }
    Ok(out.into_boxed_slice())
}

fn parse_file_output_target(
    obj: &mut JsonObject,
    directory: Option<&Path>,
    format: NativeLogFormat,
    signatures: Option<&mut FileWriters>,
) -> Result<NativeLogOutputTarget, ConfigError> {
    let file_path_field = obj.field_path("path");
    let raw_path = required_string(obj, "path")?;
    // Check the original suffix before normalization can turn a directory into a file name.
    let leaf = raw_path
        .rsplit(std::path::is_separator)
        .next()
        .unwrap_or_default();
    if raw_path.contains('\0') || matches!(leaf, "" | "." | "..") {
        return Err(invalid(
            &file_path_field,
            "log file path must be a non-empty file path",
        ));
    }
    let rotation = if let Some(rot_obj) = take_object(obj, "rotation")? {
        Some(parse_rotation(rot_obj)?)
    } else {
        None
    };
    let (resolved, canonical_key) = resolve_log_path(&raw_path, directory, &file_path_field)?;
    if let Some(signatures) = signatures {
        let sig = FileWriterSignature { format, rotation };
        if let Some((existing, ..)) = signatures.get(&canonical_key) {
            if *existing != sig {
                return Err(invalid(
                    &file_path_field,
                    "multiple log outputs targeting the same file must use identical format and rotation",
                ));
            }
        } else {
            signatures.insert(
                canonical_key.clone(),
                (sig, resolved.clone(), file_path_field),
            );
        }
    }
    Ok(NativeLogOutputTarget::File {
        path: resolved,
        canonical_key,
        rotation,
    })
}

fn parse_rotation(mut obj: JsonObject) -> Result<NativeLogRotationPlan, ConfigError> {
    let max_bytes = if let Some(val) = obj.take_exact("maxBytes") {
        let p = obj.field_path("maxBytes");
        let n = integer(&p, &val)?;
        Some(NonZeroU64::new(n).ok_or_else(|| invalid(&p, "rotation maxBytes must be positive"))?)
    } else {
        None
    };

    let interval_secs = if let Some(val) = obj.take_exact("intervalSecs") {
        let p = obj.field_path("intervalSecs");
        let n = integer(&p, &val)?;
        Some(
            NonZeroU64::new(n)
                .ok_or_else(|| invalid(&p, "rotation intervalSecs must be positive"))?,
        )
    } else {
        None
    };

    let max_files = if let Some(val) = obj.take_exact("maxFiles") {
        let p = obj.field_path("maxFiles");
        let n = integer(&p, &val)?;
        usize::try_from(n)
            .ok()
            .and_then(NonZeroUsize::new)
            .ok_or_else(|| invalid(&p, "rotation maxFiles must be positive"))?
    } else {
        DEFAULT_ROTATION_MAX_FILES_NONZERO
    };

    obj.finish()?;

    // When both triggers are omitted (including `"rotation": {}`), enable both defaults.
    let (max_bytes, interval_secs) = if max_bytes.is_none() && interval_secs.is_none() {
        (
            NonZeroU64::new(DEFAULT_ROTATION_MAX_BYTES),
            NonZeroU64::new(DEFAULT_ROTATION_INTERVAL_SECS),
        )
    } else {
        (max_bytes, interval_secs)
    };

    Ok(NativeLogRotationPlan {
        max_bytes,
        interval_secs,
        max_files,
    })
}

fn normalize_lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => out.push(p.as_os_str()),
            Component::RootDir => out.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    out.push("..");
                }
            }
            Component::Normal(s) => out.push(s),
        }
    }
    out
}

fn resolve_log_path(
    raw: &str,
    directory: Option<&Path>,
    field_path: &str,
) -> Result<(PathBuf, String), ConfigError> {
    let input = PathBuf::from(raw);
    let combined = if input.is_absolute() {
        input
    } else if let Some(dir) = directory {
        dir.join(input)
    } else if let Ok(cwd) = std::env::current_dir() {
        cwd.join(input)
    } else {
        input
    };
    let normalized = normalize_lexical(&combined);
    if normalized.file_name().is_none_or(std::ffi::OsStr::is_empty) {
        return Err(invalid(field_path, "log file path must end with a file name"));
    }

    let key = log_path_key(&best_effort_canonicalize(&normalized));
    Ok((normalized, key))
}

fn log_path_key(path: &Path) -> String {
    let key = path.to_string_lossy();
    if cfg!(any(windows, target_os = "macos")) {
        key.to_lowercase()
    } else {
        key.into_owned()
    }
}

fn best_effort_canonicalize(path: &Path) -> PathBuf {
    if let Ok(exact) = std::fs::canonicalize(path) {
        return exact;
    }
    let mut tail = Vec::new();
    let mut cur = path;
    while let Some(name) = cur.file_name() {
        tail.push(name.to_os_string());
        let Some(parent) = cur.parent() else {
            break;
        };
        if parent.as_os_str().is_empty() {
            break;
        }
        if let Ok(canon_parent) = std::fs::canonicalize(parent) {
            let mut full = canon_parent;
            for seg in tail.into_iter().rev() {
                full.push(seg);
            }
            return full;
        }
        cur = parent;
    }
    path.to_path_buf()
}

#[cfg(test)]
mod tests {
    use super::{
        ConfigError, JsonObject, NativeLogFormat, NativeLogOutputTarget, parse_file_output_target,
    };
    use std::ffi::OsStr;

    fn parse_file(raw: &str) -> Result<NativeLogOutputTarget, ConfigError> {
        let mut output = JsonObject::from_value(
            serde_json::json!({ "path": raw }),
            "$.general.log.runtime.outputs[0]".to_owned(),
        )?;
        parse_file_output_target(&mut output, None, NativeLogFormat::Text, None)
    }

    fn reject(raw: &str) {
        let Err(error) = parse_file(raw) else {
            panic!("unexpectedly accepted log path {raw:?}");
        };
        assert_eq!(error.path(), "$.general.log.runtime.outputs[0].path", "{raw:?}");
    }

    fn accept(raw: &str, name: &str) {
        let target = parse_file(raw).expect("valid log file path");
        let NativeLogOutputTarget::File { path, .. } = target else {
            panic!("expected a file output for {raw:?}");
        };
        assert_eq!(path.file_name(), Some(OsStr::new(name)), "{raw:?}");
    }

    #[test]
    fn log_file_requires_a_name_before_normalization() {
        for raw in [
            "", ".", "..", "bad\0file", "logs/", "logs//", "logs/.", "logs/..",
            "logs/sub/..", "logs/sub//..", "logs/../.", "/tmp/logs/..",
        ] {
            reject(raw);
        }
        accept("logs/../out/app.log", "app.log");
        accept("logs/./.hidden", ".hidden");
        accept("logs/foo..log", "foo..log");
    }

    fn parse_archive_log(
        path: &str,
        directory: Option<&std::path::Path>,
        enabled: bool,
    ) -> Result<super::NativeLogPlan, ConfigError> {
        let mut general = JsonObject::from_value(
            serde_json::json!({"log": {
                "runtime": {"outputs": [{"type": "file", "path": path}]},
                "access": {"enabled": enabled, "outputs": [{"type": "file", "path": "app.log", "rotation": {"maxFiles": 1}}]}
            }}),
            "$.general".to_owned(),
        )?;
        super::parse(&mut general, directory, &mut Vec::new())
    }

    #[test]
    fn log_rotation_reserves_only_active_archive_names() {
        for (path, allowed) in [
            ("app.log.1", false),
            ("./app.log.5", false),
            ("app.log.6", true),
            ("app.log.01", true),
            ("other.log", true),
        ] {
            assert_eq!(
                parse_archive_log(path, None, true).is_ok(),
                allowed,
                "{path}"
            );
        }
        assert!(parse_archive_log("app.log.1", None, false).is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn log_rotation_rejects_unresolved_symlinks_but_not_missing_files() {
        use std::{fs, os::unix::fs::symlink, time::SystemTime};
        let nonce = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("weneed-log-{nonce}"));
        fs::create_dir(&dir).unwrap();
        symlink("app.log.1", dir.join("alias.log")).unwrap();
        fs::write(dir.join("existing.log"), b"").unwrap();
        symlink("existing.log", dir.join("valid.log")).unwrap();
        let valid = parse_archive_log("valid.log", Some(&dir), true);
        let dangling = parse_archive_log("alias.log", Some(&dir), true);
        let unused_rotation = parse_archive_log("alias.log", Some(&dir), false);
        let ordinary = parse_archive_log("new.log", Some(&dir), true);
        assert!(!dir.join("app.log.1").exists());
        fs::write(dir.join("app.log.1"), b"existing log").unwrap();
        symlink("app.log.1", dir.join("app.log")).unwrap();
        let own_archive = parse_archive_log("new.log", Some(&dir), true);
        fs::remove_dir_all(dir).unwrap();
        assert_eq!(
            dangling.unwrap_err().path(),
            "$.general.log.runtime.outputs[0].path"
        );
        assert_eq!(
            own_archive.unwrap_err().path(),
            "$.general.log.access.outputs[0].path"
        );
        assert!(valid.is_ok());
        assert!(unused_rotation.is_ok());
        assert!(ordinary.is_ok());
    }

    #[cfg(windows)]
    #[test]
    fn log_file_rejects_windows_directory_suffixes_and_roots() {
        for raw in [
            r"logs\", r"logs\.", r"logs\..", r"logs/sub\..", r"logs\sub/..",
            "C:", "C:.", "C:..", r"C:\", r"\\server\share", r"\\server\share\",
        ] {
            reject(raw);
        }
        accept(r"logs\..\out/app.log", "app.log");
    }

    #[cfg(unix)]
    #[test]
    fn log_file_preserves_unix_backslashes_and_trailing_dots() {
        for name in [r"logs\", r"logs\.", r"logs\..", "foo.."] {
            accept(&format!("a/b/{name}"), name);
        }
    }
}
