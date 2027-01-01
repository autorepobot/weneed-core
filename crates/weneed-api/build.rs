// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Publish only the target name and a revision explicitly supplied by a
//! public source export. Local repository and machine metadata stay private.
#![forbid(unsafe_code)]

use std::io::{self, Write};
#[path = "build_support/metadata.rs"]
mod metadata;

fn main() -> io::Result<()> {
    let mut out = io::stdout().lock();
    writeln!(out, "cargo:rerun-if-changed=build.rs")?;
    writeln!(out, "cargo:rerun-if-changed=build_support/metadata.rs")?;
    // Cargo fingerprints the target itself. Declare both environment
    // inputs so a changed release revision cannot reuse a stale stamp.
    writeln!(out, "cargo:rerun-if-env-changed=TARGET")?;
    writeln!(out, "cargo:rerun-if-env-changed=WENEED_PUBLIC_REVISION")?;
    let target = std::env::var("TARGET").unwrap_or_default();
    let revision = std::env::var("WENEED_PUBLIC_REVISION").unwrap_or_default();
    writeln!(
        out,
        "cargo:rustc-env=WENEED_COMPILED_TARGET={}",
        metadata::target(&target).unwrap_or_default()
    )?;
    writeln!(
        out,
        "cargo:rustc-env=WENEED_COMPILED_REVISION={}",
        metadata::revision(&revision).unwrap_or_default()
    )?;
    Ok(())
}
