// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! `ClientHello` fingerprint profiles shared by ordinary TLS and REALITY.

use crate::{ConfigError, ConfigErrorKind};

/// `ClientHello` fingerprint profile shared by ordinary TLS and REALITY.
///
/// The unversioned series names select the pinned template for this Core
/// version (`helloChrome_133`, `helloFirefox_148`, `helloSafari_26_3`,
/// `helloGolang_1_26_8`). `Randomized` (`"randomized"` / `"randomizedHardened"`)
/// enables per-connection CSPRNG randomization with hardened initial key shares,
/// and `RandomizedStrongShare` (`"randomizedStrongShare"`) enforces strictly
/// `>= P-384` ordinary-TLS shares and single `[X25519MLKEM768]` REALITY shares.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BrowserFingerprint {
    Chrome133,
    Firefox148,
    Safari26_3,
    /// Original Go 1.26.8 `crypto/tls`, under the documented reference conditions.
    Golang1_26_8,
    /// Per-connection CSPRNG `ClientHello` randomization (`"randomized"` / `"randomizedHardened"`).
    Randomized,
    /// Per-connection CSPRNG `ClientHello` randomization with strictly strong initial `key_share`.
    RandomizedStrongShare,
}

impl BrowserFingerprint {
    /// Returns whether this fingerprint uses a fixed frozen browser/Go template
    /// rather than per-connection randomization.
    #[must_use]
    pub const fn is_frozen_template(self) -> bool {
        !self.is_randomized()
    }

    /// Returns whether this fingerprint uses per-connection CSPRNG randomization.
    #[must_use]
    pub const fn is_randomized(self) -> bool {
        matches!(self, Self::Randomized | Self::RandomizedStrongShare)
    }
}

/// Parses the 13 exact native JSON Schema v1.0 `fingerprint` values.
pub(crate) fn parse_native_browser_fingerprint(
    value: &str,
    path: String,
) -> Result<Option<BrowserFingerprint>, ConfigError> {
    match value {
        "rustls" | "helloRustls_0_23_46" => Ok(None),
        "chrome" | "helloChrome_133" => Ok(Some(BrowserFingerprint::Chrome133)),
        "firefox" | "helloFirefox_148" => Ok(Some(BrowserFingerprint::Firefox148)),
        "safari" | "helloSafari_26_3" => Ok(Some(BrowserFingerprint::Safari26_3)),
        "golang" | "helloGolang_1_26_8" => Ok(Some(BrowserFingerprint::Golang1_26_8)),
        "randomized" | "randomizedHardened" => Ok(Some(BrowserFingerprint::Randomized)),
        "randomizedStrongShare" => Ok(Some(BrowserFingerprint::RandomizedStrongShare)),
        _ => Err(ConfigError::new(
            path,
            ConfigErrorKind::InvalidValue {
                reason: "unknown native TLS fingerprint",
            },
        )),
    }
}
