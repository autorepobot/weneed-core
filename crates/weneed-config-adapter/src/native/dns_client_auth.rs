// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::path::Path;

use base64ct::{Base64, Base64Unpadded, Base64Url, Base64UrlUnpadded, Encoding};
use serde_json::Value;
use zeroize::Zeroizing;

use crate::json::JsonObject;
use crate::{ConfigError, ConfigWarning, TlsClientAuthPlan, TlsClientTrust, TlsMaterial};

use super::certificates::material_path;
use super::rules::{array_entries, string};
use super::{invalid, missing, optional_bool, take_object};

const MAX_TRUST_DEPTH: usize = 100;

pub(super) fn parse(
    settings: &mut JsonObject,
    directory: Option<&Path>,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<Option<TlsClientAuthPlan>, ConfigError> {
    let Some(mut auth) = take_object(settings, "clientAuth")? else {
        return Ok(None);
    };
    let enabled = optional_bool(&mut auth, "enabled")?.unwrap_or(false);
    let required = optional_bool(&mut auth, "required")?;
    let verify = optional_bool(&mut auth, "verify")?;
    let reload = optional_bool(&mut auth, "autoReload")?;
    let trust = auth.take_exact("trust");
    let path = auth.field_path("trust");
    let reload_path = auth.field_path("autoReload");
    if !enabled {
        if required.is_some() || verify.is_some() || reload.is_some() || trust.is_some() {
            warnings.push(ConfigWarning {
                path: auth.path().to_owned(),
                message: "client authentication is disabled".into(),
            });
        }
        auth.finish()?;
        return Ok(None);
    }
    let (trust, file_sources) = if verify.unwrap_or(true) {
        let value = trust.ok_or_else(|| missing(&auth, "trust"))?;
        let trust = parse_trust(value, &path, directory, 1)?;
        if !has_anchor(&trust) {
            return Err(invalid(
                &path,
                "client certificate trust requires a positive anchor",
            ));
        }
        let file_sources = has_file_sources(&trust);
        (Some(trust), file_sources)
    } else {
        if trust.is_some() {
            return Err(invalid(&path, "trust requires certificate verification"));
        }
        (None, false)
    };
    let auto_reload = reload.unwrap_or(file_sources);
    if auto_reload && !file_sources {
        return Err(invalid(
            reload_path,
            "clientAuth autoReload requires file or directory trust sources",
        ));
    }
    auth.finish()?;
    Ok(Some(TlsClientAuthPlan {
        required: required.unwrap_or(true),
        trust,
        auto_reload,
    }))
}

pub(super) fn parse_trust(
    value: Value,
    path: &str,
    directory: Option<&Path>,
    depth: usize,
) -> Result<TlsClientTrust, ConfigError> {
    if depth > MAX_TRUST_DEPTH {
        return Err(invalid(path, "client certificate trust exceeds 100 levels"));
    }
    let object = JsonObject::from_value(value, path.to_owned())?;
    let (key, value) = object.into_single_field()?;
    let field = crate::json::field_path(path, &key);
    let trust = match key.as_str() {
        "caCerts" => {
            TlsClientTrust::CaCertificates(array_entries(value, &field, |value, path| {
                Ok(TlsMaterial::Inline(Zeroizing::new(string(value, path)?)))
            })?)
        }
        "caCertFiles" => {
            TlsClientTrust::CaCertificates(array_entries(value, &field, |value, path| {
                material_path(&string(value, path)?, path, directory).map(TlsMaterial::File)
            })?)
        }
        "caCertDirs" => {
            TlsClientTrust::CaDirectories(array_entries(value, &field, |value, path| {
                material_path(&string(value, path)?, path, directory)
            })?)
        }
        "pinnedCertSha256" => {
            TlsClientTrust::PinnedCertificate(array_entries(value, &field, parse_pin)?)
        }
        "pinnedCaCertSha256" => {
            TlsClientTrust::PinnedCaCertificate(array_entries(value, &field, parse_pin)?)
        }
        "pinnedPublicKeySha256" => {
            TlsClientTrust::PinnedPublicKey(array_entries(value, &field, parse_pin)?)
        }
        "all" | "any" => {
            let children = array_entries(value, &field, |value, path| {
                parse_trust(value, path, directory, depth + 1)
            })?;
            if key == "all" {
                TlsClientTrust::All(children)
            } else {
                TlsClientTrust::Any(children)
            }
        }
        "not" => TlsClientTrust::Not(Box::new(parse_trust(value, &field, directory, depth + 1)?)),
        _ => {
            return Err(invalid(
                &field,
                "unknown client certificate trust condition",
            ));
        }
    };
    Ok(trust)
}

pub(super) fn has_anchor(trust: &TlsClientTrust) -> bool {
    match trust {
        TlsClientTrust::All(items) => items.iter().any(has_anchor),
        TlsClientTrust::Any(items) => items.iter().all(has_anchor),
        TlsClientTrust::Not(_) => false,
        _ => true,
    }
}

pub(super) fn has_file_sources(trust: &TlsClientTrust) -> bool {
    match trust {
        TlsClientTrust::CaCertificates(sources) => sources
            .iter()
            .any(|source| matches!(source, TlsMaterial::File(_))),
        TlsClientTrust::CaDirectories(_) => true,
        TlsClientTrust::All(items) | TlsClientTrust::Any(items) => {
            items.iter().any(has_file_sources)
        }
        TlsClientTrust::Not(inner) => has_file_sources(inner),
        _ => false,
    }
}

pub(super) fn parse_pin(value: Value, path: &str) -> Result<[u8; 32], ConfigError> {
    let value = string(value, path)?;
    let text = value
        .get(..7)
        .filter(|prefix| {
            prefix.eq_ignore_ascii_case("sha256:") || prefix.eq_ignore_ascii_case("sha256/")
        })
        .and_then(|_| value.get(7..))
        .unwrap_or(&value);
    let hexadecimal = text.replace(':', "");
    if hexadecimal.len() == 64 && hexadecimal.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        let mut bytes = [0u8; 32];
        let (pairs, _) = hexadecimal.as_bytes().as_chunks::<2>();
        for (dst, pair) in bytes.iter_mut().zip(pairs) {
            let pair_str = std::str::from_utf8(pair)
                .map_err(|_| invalid(path, "expected a 32-byte SHA-256 pin"))?;
            *dst = u8::from_str_radix(pair_str, 16)
                .map_err(|_| invalid(path, "expected a 32-byte SHA-256 pin"))?;
        }
        return Ok(bytes);
    }
    Base64::decode_vec(text)
        .or_else(|_| Base64Unpadded::decode_vec(text))
        .or_else(|_| Base64Url::decode_vec(text))
        .or_else(|_| Base64UrlUnpadded::decode_vec(text))
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or_else(|| invalid(path, "expected a 32-byte SHA-256 pin"))
}
