// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Client TLS certificate verification, SNI, trust expression tree, and mTLS credential parsers.

use std::collections::HashSet;
use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;

use serde_json::Value;

use super::ech::hostname;
use super::super::certificates::{Certificates, material_path};
use super::super::dns_client_auth::parse_pin;
use super::super::rules::{array_entries, string};
use super::super::{invalid, optional_bool, optional_string, take_object};
use crate::json::JsonObject;
use crate::{ConfigError, ConfigWarning, RemoteTlsTrustExpr, StaticTlsMaterial, TlsMaterial};

const MAX_CLIENT_TRUST_DEPTH: usize = 100;

pub(in crate::native) struct ClientVerificationParsed {
    pub(in crate::native) insecure: bool,
    pub(in crate::native) disable_sni: bool,
    pub(in crate::native) server_name: Option<Box<str>>,
    pub(in crate::native) verify_server_names: Option<Box<[Box<str>]>>,
    pub(in crate::native) trust: Option<RemoteTlsTrustExpr>,
    pub(in crate::native) trust_auto_reload: bool,
    pub(in crate::native) client_cert: Option<Arc<StaticTlsMaterial>>,
}

pub(in crate::native) fn parse_client_trust_expr(
    value: Value,
    path: &str,
    directory: Option<&Path>,
    depth: usize,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<RemoteTlsTrustExpr, ConfigError> {
    if depth > MAX_CLIENT_TRUST_DEPTH {
        return Err(invalid(path, "TLS trust expression exceeds 100 levels"));
    }
    let object = JsonObject::from_value(value, path.to_owned())?;
    let (key, value) = object.into_single_field()?;
    let field = crate::json::field_path(path, &key);
    match key.as_str() {
        "systemRoots" => {
            if value == Value::Bool(true) {
                Ok(RemoteTlsTrustExpr::SystemRoots)
            } else {
                Err(invalid(&field, "systemRoots must be true when present"))
            }
        }
        "caCerts" => Ok(RemoteTlsTrustExpr::CaCertificates(Arc::from(array_entries(
            value,
            &field,
            |v, p| Ok(TlsMaterial::Inline(zeroize::Zeroizing::new(string(v, p)?))),
        )?))),
        "caCertFiles" => Ok(RemoteTlsTrustExpr::CaCertificates(Arc::from(array_entries(
            value,
            &field,
            |v, p| material_path(&string(v, p)?, p, directory).map(TlsMaterial::File),
        )?))),
        "caCertDirs" => Ok(RemoteTlsTrustExpr::CaDirectories(array_entries(
            value,
            &field,
            |v, p| {
                let resolved = material_path(&string(v, p)?, p, directory)?;
                validate_ca_dir(resolved.as_ref(), p, warnings)?;
                Ok(resolved)
            },
        )?)),
        "pinnedCertSha256" => Ok(RemoteTlsTrustExpr::PinnedCertificate(array_entries(
            value, &field, parse_pin,
        )?)),
        "pinnedCertSha256Only" => Ok(RemoteTlsTrustExpr::PinnedCertificateOnly(array_entries(
            value, &field, parse_pin,
        )?)),
        "pinnedCaCertSha256" => Ok(RemoteTlsTrustExpr::PinnedCaCertificate(array_entries(
            value, &field, parse_pin,
        )?)),
        "pinnedPublicKeySha256" => Ok(RemoteTlsTrustExpr::PinnedPublicKey(array_entries(
            value, &field, parse_pin,
        )?)),
        "all" => Ok(RemoteTlsTrustExpr::All(array_entries(value, &field, |v, p| {
            parse_client_trust_expr(v, p, directory, depth + 1, warnings)
        })?)),
        "any" => Ok(RemoteTlsTrustExpr::Any(array_entries(value, &field, |v, p| {
            parse_client_trust_expr(v, p, directory, depth + 1, warnings)
        })?)),
        "not" => Ok(RemoteTlsTrustExpr::Not(Box::new(parse_client_trust_expr(
            value,
            &field,
            directory,
            depth + 1,
            warnings,
        )?))),
        _ => Err(invalid(&field, "unknown TLS trust condition")),
    }
}

fn validate_ca_dir(
    dir: &str,
    path: &str,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<(), ConfigError> {
    let meta = std::fs::metadata(dir)
        .map_err(|_| invalid(path, "CA certificate directory does not exist or is unreadable"))?;
    if !meta.is_dir() {
        return Err(invalid(path, "CA certificate directory path is not a directory"));
    }
    let entries = std::fs::read_dir(dir)
        .map_err(|_| invalid(path, "failed to read CA certificate directory"))?;
    let mut has_cert_file = false;
    for (idx, entry) in entries.enumerate() {
        if idx >= 1024 {
            return Err(invalid(path, "CA certificate directory exceeds 1024 entries"));
        }
        let entry =
            entry.map_err(|_| invalid(path, "failed to read CA certificate directory entry"))?;
        let entry_path = entry.path();
        if super::super::trust::is_trust_dir_cert_filename(&entry_path) {
            has_cert_file = true;
            break;
        }
    }
    if !has_cert_file {
        warnings.push(ConfigWarning {
            path: path.to_owned(),
            message: "CA certificate directory is empty; no CA certificates loaded".into(),
        });
    }
    Ok(())
}

fn normalize_verify_name(raw: &str, path: &str) -> Result<String, ConfigError> {
    let stripped = raw
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(raw);
    if let Ok(ip) = stripped.parse::<IpAddr>() {
        return Ok(ip.to_string());
    }
    hostname(raw, path)
}

pub(in crate::native) struct ClientVerificationOptions<'a> {
    pub(in crate::native) directory_override: Option<&'a Path>,
    pub(in crate::native) default_server_name: Option<&'a str>,
    pub(in crate::native) fallback_verify_address: Option<&'a str>,
    pub(in crate::native) allow_disable_sni: bool,
    pub(in crate::native) insecure_warning_message: Option<&'static str>,
}

#[allow(
    clippy::too_many_lines,
    reason = "parses all client TLS verification, SNI, trust expression, reload, and mTLS fields together"
)]
pub(in crate::native) fn parse_client_verification_fields(
    settings: &mut JsonObject,
    certificates: &mut Certificates<'_>,
    opts: &ClientVerificationOptions<'_>,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<ClientVerificationParsed, ConfigError> {
    let ClientVerificationOptions {
        directory_override,
        default_server_name,
        fallback_verify_address,
        allow_disable_sni,
        insecure_warning_message,
    } = *opts;
    let directory = directory_override
        .or_else(|| certificates.directory())
        .map(Path::to_path_buf);
    let insecure_path = settings.field_path("insecure");
    let insecure = optional_bool(settings, "insecure")?.unwrap_or(false);
    if insecure && let Some(msg) = insecure_warning_message {
        warnings.push(ConfigWarning {
            path: insecure_path,
            message: msg.into(),
        });
    }

    let disable_sni_path = settings.field_path("disableSni");
    let disable_sni =
        allow_disable_sni && optional_bool(settings, "disableSni")?.unwrap_or(false);
    let sni_path = settings.field_path("serverName");
    let explicit_server_name = optional_string(settings, "serverName")?
        .map(|s| hostname(&s, &sni_path).map(String::into_boxed_str))
        .transpose()?;
    if disable_sni && explicit_server_name.is_some() {
        return Err(invalid(
            disable_sni_path,
            "disableSni and serverName are mutually exclusive",
        ));
    }
    let server_name = if disable_sni {
        None
    } else {
        explicit_server_name.or_else(|| {
            default_server_name
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .map(String::into_boxed_str)
        })
    };

    let verify_path = settings.field_path("verifyServerNames");
    let explicit_verify_server_names = settings.get_exact("verifyServerNames").is_some();
    let mut verify_server_names = if let Some(val) = settings.take_exact("verifyServerNames") {
        if insecure {
            return Err(invalid(
                &verify_path,
                "verifyServerNames cannot be used with insecure: true",
            ));
        }
        if val.as_array().is_some_and(Vec::is_empty) {
            return Err(invalid(&verify_path, "verifyServerNames must be non-empty"));
        }
        let mut seen_verify = HashSet::new();
        Some(array_entries(val, &verify_path, |entry, ep| {
            let host_norm = normalize_verify_name(&string(entry, ep)?, ep)?;
            if !seen_verify.insert(host_norm.clone()) {
                return Err(invalid(ep, "duplicate hostname in verifyServerNames"));
            }
            Ok(host_norm.into_boxed_str())
        })?)
    } else {
        None
    };
    if disable_sni
        && !insecure
        && verify_server_names.is_none()
        && let Some(addr) = fallback_verify_address.filter(|s| !s.is_empty())
    {
        let norm = normalize_verify_name(addr, settings.path())?;
        verify_server_names = Some(Box::new([norm.into_boxed_str()]));
    }

    let trust_path = settings.field_path("trust");
    let trust = if let Some(val) = settings.take_exact("trust") {
        if insecure {
            return Err(invalid(
                &trust_path,
                "trust cannot be used with insecure: true",
            ));
        }
        let expr = parse_client_trust_expr(val, &trust_path, directory.as_deref(), 1, warnings)?;
        if !expr.has_anchor() {
            return Err(invalid(
                &trust_path,
                "TLS trust expression requires a positive trust anchor",
            ));
        }
        Some(expr)
    } else {
        None
    };

    if explicit_verify_server_names
        && trust
            .as_ref()
            .is_some_and(RemoteTlsTrustExpr::is_pinned_certificate_only)
    {
        warnings.push(ConfigWarning {
            path: verify_path,
            message: "verifyServerNames has no effect when trust only uses pinnedCertSha256Only, which skips hostname and SAN verification".into(),
        });
    }

    let reload_path = settings.field_path("trustAutoReload");
    let trust_auto_reload = optional_bool(settings, "trustAutoReload")?;
    if insecure && trust_auto_reload.is_some() {
        return Err(invalid(
            reload_path,
            "trustAutoReload cannot be used with insecure: true",
        ));
    }
    let trust_files = trust.as_ref().is_some_and(RemoteTlsTrustExpr::has_file_sources);
    if trust_auto_reload == Some(true) && !trust_files {
        return Err(invalid(
            reload_path,
            "trustAutoReload requires caCertFiles or caCertDirs in trust",
        ));
    }
    let trust_auto_reload = trust_auto_reload.unwrap_or(trust_files);

    let client_cert = take_object(settings, "clientCert")?
        .map(|obj| certificates.client_material(obj, warnings))
        .transpose()?;

    Ok(ClientVerificationParsed {
        insecure,
        disable_sni,
        server_name,
        verify_server_names,
        trust,
        trust_auto_reload,
        client_cert,
    })
}

/// Checks whether a raw unparsed JSON `trust` object contains a nameless positive
/// trust anchor (`pinnedCertSha256Only`), allowing `hopping.ips` or `server.unixPath`
/// TLS outbounds to omit `serverName` and `verifyServerNames` before full TLS parsing.
pub(in crate::native) fn json_trust_has_nameless_anchor(value: Option<&Value>) -> bool {
    fn is_nameless_predicate(val: &Value, depth: usize) -> bool {
        if depth > MAX_CLIENT_TRUST_DEPTH {
            return false;
        }
        let Some(obj) = val.as_object() else {
            return false;
        };
        if obj.len() != 1 {
            return false;
        }
        let Some((key, inner)) = obj.iter().next() else {
            return false;
        };
        match key.as_str() {
            "pinnedCertSha256Only" => inner.as_array().is_some_and(|arr| !arr.is_empty()),
            "any" | "all" => inner.as_array().is_some_and(|arr| {
                !arr.is_empty() && arr.iter().all(|item| is_nameless_predicate(item, depth + 1))
            }),
            "not" => is_nameless_predicate(inner, depth + 1),
            _ => false,
        }
    }

    fn walk(val: &Value, depth: usize) -> bool {
        if depth > MAX_CLIENT_TRUST_DEPTH {
            return false;
        }
        let Some(obj) = val.as_object() else {
            return false;
        };
        if obj.len() != 1 {
            return false;
        }
        let Some((key, inner)) = obj.iter().next() else {
            return false;
        };
        match key.as_str() {
            "pinnedCertSha256Only" => inner.as_array().is_some_and(|arr| !arr.is_empty()),
            "any" => inner
                .as_array()
                .is_some_and(|arr| !arr.is_empty() && arr.iter().any(|item| walk(item, depth + 1))),
            "all" => inner.as_array().is_some_and(|arr| {
                arr.iter().any(|item| walk(item, depth + 1))
                    && arr.iter().all(|item| {
                        item.as_object()
                            .filter(|o| o.len() == 1)
                            .and_then(|o| o.get("not"))
                            .is_some_and(|neg| is_nameless_predicate(neg, depth + 1))
                            || walk(item, depth + 1)
                    })
            }),
            _ => false,
        }
    }

    value.is_some_and(|v| walk(v, 1))
}

#[cfg(test)]
mod tests {
    use super::json_trust_has_nameless_anchor;
    use serde_json::json;

    #[test]
    fn json_nameless_anchor_requires_pure_nameless_inner_for_not() {
        let pin_a = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let pin_b = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

        let pure_nameless = json!({
            "all": [
                {"pinnedCertSha256Only": [pin_a]},
                {"not": {"pinnedCertSha256Only": [pin_b]}}
            ]
        });
        assert!(json_trust_has_nameless_anchor(Some(&pure_nameless)));

        for denied in [
            json!({"systemRoots": true}),
            json!({"caCertFiles": ["/etc/ssl/ca.pem"]}),
            json!({"pinnedCertSha256": [pin_b]}),
            json!({"pinnedPublicKeySha256": [pin_b]}),
            json!({"pinnedCaCertSha256": [pin_b]}),
            json!({"any": [{"pinnedCertSha256Only": [pin_b]}, {"systemRoots": true}]}),
        ] {
            let trust = json!({
                "all": [
                    {"pinnedCertSha256Only": [pin_a]},
                    {"not": denied}
                ]
            });
            assert!(
                !json_trust_has_nameless_anchor(Some(&trust)),
                "JSON Not({trust}) must not qualify as a nameless anchor"
            );
        }
    }
}

