// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Cross-architecture CPU crypto capability reporting for TLS 1.2 CBC/3DES benchmarks.

/// Detected CPU crypto capabilities reported in benchmark config JSON.
///
/// A `false` value indicates either that the feature is absent or that this
/// target architecture does not expose an equivalent x86/AArch64 detection probe.
/// Detection reports hardware capability only and does not prove the crypto
/// backend dispatched to those instructions.
#[allow(
    clippy::struct_excessive_bools,
    reason = "mirrors the four independent benchmark JSON hardware-capability fields"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct CpuCryptoFeatures {
    pub(crate) target_arch: &'static str,
    pub(crate) aes_hardware: bool,
    pub(crate) pclmulqdq: bool,
    pub(crate) avx2: bool,
    pub(crate) sha_hardware: bool,
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[must_use]
pub(crate) fn detect_cpu_crypto_features() -> CpuCryptoFeatures {
    CpuCryptoFeatures {
        target_arch: std::env::consts::ARCH,
        aes_hardware: std::arch::is_x86_feature_detected!("aes"),
        pclmulqdq: std::arch::is_x86_feature_detected!("pclmulqdq"),
        avx2: std::arch::is_x86_feature_detected!("avx2"),
        sha_hardware: std::arch::is_x86_feature_detected!("sha"),
    }
}

#[cfg(target_arch = "aarch64")]
#[must_use]
pub(crate) fn detect_cpu_crypto_features() -> CpuCryptoFeatures {
    CpuCryptoFeatures {
        target_arch: std::env::consts::ARCH,
        aes_hardware: std::arch::is_aarch64_feature_detected!("aes"),
        pclmulqdq: false,
        avx2: false,
        sha_hardware: std::arch::is_aarch64_feature_detected!("sha2"),
    }
}

#[cfg(not(any(
    target_arch = "x86",
    target_arch = "x86_64",
    target_arch = "aarch64"
)))]
#[must_use]
pub(crate) fn detect_cpu_crypto_features() -> CpuCryptoFeatures {
    CpuCryptoFeatures {
        target_arch: std::env::consts::ARCH,
        aes_hardware: false,
        pclmulqdq: false,
        avx2: false,
        sha_hardware: false,
    }
}
