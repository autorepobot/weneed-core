// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! These functions also guard Cargo's line-oriented build script output.

pub(super) fn target(value: &str) -> Option<&str> {
    (value.len() <= 128
        && value.contains('-')
        && value.split('-').all(|part| {
            !part.is_empty()
                && part
                    .as_bytes()
                    .first()
                    .is_some_and(u8::is_ascii_alphanumeric)
        })
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-_.".contains(&byte)))
    .then_some(value)
}

/// The public export uses SHA-256 object identifiers. Never fall back to
/// reading a working tree, a short ambiguous ID or a build service variable.
pub(super) fn revision(value: &str) -> Option<&str> {
    (value.len() == 64
        && value.bytes().all(|byte| byte.is_ascii_hexdigit())
        && value.bytes().any(|byte| byte != b'0'))
    .then_some(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepted_target_names_preserve_the_complete_abi() {
        for input in [
            "x86_64-unknown-linux-musl",
            "x86_64-unknown-linux-gnu",
            "armv7-unknown-linux-musleabihf",
            "s390x-unknown-linux-gnu",
            "aarch64-linux-android",
            "i686-pc-windows-msvc",
            "powerpc64le-unknown-linux-gnu",
            "aarch64-apple-darwin",
            "x86_64-unknown-freebsd",
        ] {
            assert_eq!(target(input), Some(input));
        }
        for input in [
            "",
            "local",
            "target-",
            "target--host",
            "unit/path.json",
            "target-host\ninjected",
            "unit:host",
            "target-..",
        ] {
            assert_eq!(target(input), None);
        }
    }

    #[test]
    fn only_explicit_full_public_revisions_are_eligible() {
        let public = "a13b".repeat(16);
        assert_eq!(revision(&public), Some(public.as_str()));
        for invalid in [
            "",
            "v1.0",
            "release",
            &public[..12],
            &public[..40],
            &"0".repeat(64),
            &"x".repeat(64),
            &format!("{public}\nnext"),
            &format!(" {public}"),
        ] {
            assert_eq!(revision(invalid), None);
        }
    }
}
