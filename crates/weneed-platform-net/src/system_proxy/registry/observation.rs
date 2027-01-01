// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! A failed delete is idempotent only after an independent, exact read.

use super::{ProxyAttr, WinInetProxyState};
use std::io;

pub(super) fn verify_absence(
    name: &str,
    stderr: &[u8],
    absent: io::Result<bool>,
) -> io::Result<()> {
    if matches!(absent, Ok(true)) {
        return Ok(());
    }
    let msg = format!(
        "reg delete {name} failed: {}",
        String::from_utf8_lossy(stderr).trim()
    );
    if let Err(err) = absent {
        return Err(io::Error::other(format!(
            "{msg}; absence check failed: {err}"
        )));
    }
    Err(io::Error::other(msg))
}

pub(super) fn verify_delete(
    attr: ProxyAttr,
    stderr: &[u8],
    query: io::Result<Option<WinInetProxyState>>,
) -> io::Result<()> {
    let absent = query.map(|state| {
        state.is_none_or(|current| match attr {
            ProxyAttr::ProxyEnable => current.proxy_enable.is_none(),
            ProxyAttr::ProxyServer => current.proxy_server.is_none(),
            ProxyAttr::ProxyOverride => current.proxy_override.is_none(),
        })
    });
    verify_absence(attr.registry_name(), stderr, absent)
}

#[test]
fn failed_registry_delete_requires_proven_absence() {
    let original = WinInetProxyState {
        proxy_enable: Some(0),
        proxy_server: Some(String::new()),
        proxy_override: Some("localhost".into()),
    };
    for attr in [
        ProxyAttr::ProxyEnable,
        ProxyAttr::ProxyServer,
        ProxyAttr::ProxyOverride,
    ] {
        let check = |query| verify_delete(attr, b"delete failed", query);
        assert!(check(Ok(None)).is_ok());
        assert!(check(Ok(Some(original.clone()))).is_err());
        let mut missing = original.clone();
        match attr {
            ProxyAttr::ProxyEnable => missing.proxy_enable = None,
            ProxyAttr::ProxyServer => missing.proxy_server = None,
            ProxyAttr::ProxyOverride => missing.proxy_override = None,
        }
        assert!(check(Ok(Some(missing))).is_ok());
        let msg = check(Err(io::Error::other("query denied")))
            .expect_err("both failures")
            .to_string();
        assert!(msg.contains("delete failed") && msg.contains("query denied"));
        assert!(check(Err(io::ErrorKind::InvalidData.into())).is_err());
    }
}

#[test]
fn deleting_an_entire_key_requires_key_absence_even_without_managed_values() {
    for result in [Ok(false), Err(io::ErrorKind::PermissionDenied.into())] {
        assert!(verify_absence("key", b"failure", result).is_err());
    }
    assert!(verify_absence("key", b"failure", Ok(true)).is_ok());
}
