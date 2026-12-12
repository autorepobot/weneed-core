// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Frozen TCP `ClientHello` identities shared by ordinary TLS and REALITY.

use crate::{ConfigError, ConfigErrorKind};

/// TCP `ClientHello` identity profile shared by ordinary TLS and REALITY.
///
/// The unversioned and `*_auto` aliases select the frozen profile for their
/// series in this Core version. The Go aliases select the standard-library
/// template. `Randomized` enables per-connection CSPRNG randomization.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BrowserFingerprint {
    Chrome133,
    Firefox148,
    Safari26_3,
    /// Original Go 1.26.8 `crypto/tls`, under the documented reference conditions.
    Golang1_26_8,
    /// Per-connection CSPRNG `ClientHello` randomization.
    Randomized,
}

impl BrowserFingerprint {
    /// Returns whether this fingerprint uses a fixed frozen browser/Go template
    /// rather than per-connection randomization.
    #[must_use]
    pub const fn is_frozen_template(self) -> bool {
        !matches!(self, Self::Randomized)
    }
}

pub(crate) fn parse_browser_fingerprint(
    value: &str,
    path: String,
) -> Result<Option<BrowserFingerprint>, ConfigError> {
    let profile = match value.to_ascii_lowercase().as_str() {
        "" | "rustls" => return Ok(None),
        "chrome" | "hellochrome" | "hellochrome_auto" | "hellochrome_133" => {
            BrowserFingerprint::Chrome133
        }
        "firefox" | "hellofirefox" | "hellofirefox_auto" | "hellofirefox_148" => {
            BrowserFingerprint::Firefox148
        }
        "safari" | "hellosafari" | "hellosafari_auto" | "hellosafari_26_3" => {
            BrowserFingerprint::Safari26_3
        }
        "golang" | "hellogolang" | "hellogolang_auto" | "hellogolang_1_26_8" => {
            BrowserFingerprint::Golang1_26_8
        }
        "randomized" | "hellorandomized" | "hellorandomized_auto" => {
            BrowserFingerprint::Randomized
        }
        _ => {
            return Err(ConfigError::new(
                path,
                ConfigErrorKind::UnsupportedField {
                    field: "fingerprint".to_owned(),
                },
            ));
        }
    };
    Ok(Some(profile))
}

pub(crate) fn parse_native_browser_fingerprint(
    value: &str,
    path: String,
) -> Result<Option<BrowserFingerprint>, ConfigError> {
    match value {
        "rustls" => Ok(None),
        "golang" => Ok(Some(BrowserFingerprint::Golang1_26_8)),
        "chrome" => Ok(Some(BrowserFingerprint::Chrome133)),
        "firefox" => Ok(Some(BrowserFingerprint::Firefox148)),
        "safari" => Ok(Some(BrowserFingerprint::Safari26_3)),
        "randomized" => Ok(Some(BrowserFingerprint::Randomized)),
        _ => Err(ConfigError::new(
            path,
            ConfigErrorKind::InvalidValue {
                reason: "unknown native TLS fingerprint",
            },
        )),
    }
}
