// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Injectable desktop commands. Only Linux and FreeBSD use a process runner by default.
use std::io;
#[cfg(any(target_os = "linux", target_os = "freebsd"))]
use std::process::Command;
use weneed_config_adapter::NativeSystemProxyPlan;

/// Output captured from invoking a desktop configuration CLI tool (`networksetup`, `gsettings`, KDE).
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct CmdOutput {
    pub success: bool,
    pub stdout: String,
    pub stderr: String,
}

/// Injectable command/env abstraction enabling deterministic tests of macOS, Linux and FreeBSD proxy backends.
pub trait CommandRunner: Send + Sync {
    /// Stable storage identity across wrapper instances. No backend I/O is permitted.
    #[doc(hidden)]
    fn store_identity(&self) -> super::ProxyStore<'_> {
        super::ProxyStore::instance(self)
    }

    /// Runs `program` with `args` and returns captured exit status and streams.
    ///
    /// # Errors
    /// Propagates any process spawn or I/O error.
    fn run(&self, program: &str, args: &[&str]) -> io::Result<CmdOutput>;
    fn env_var(&self, name: &str) -> Option<String>;
}

#[cfg(any(target_os = "linux", target_os = "freebsd"))]
pub(super) struct SystemCommandRunner;

#[cfg(any(target_os = "linux", target_os = "freebsd"))]
impl CommandRunner for SystemCommandRunner {
    fn store_identity(&self) -> super::ProxyStore<'_> {
        super::ProxyStore::desktop_session()
    }

    fn run(&self, program: &str, args: &[&str]) -> io::Result<CmdOutput> {
        let mut cmd = Command::new(program);
        cmd.args(args);
        let out = cmd.output()?;
        Ok(CmdOutput {
            success: out.status.success(),
            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        })
    }

    fn env_var(&self, name: &str) -> Option<String> {
        std::env::var(name).ok()
    }
}

pub(super) fn resolved_bypass_list(
    plan: &NativeSystemProxyPlan,
    default_entries: &'static [&'static str],
) -> Vec<String> {
    match plan.bypass() {
        Some(list) => list.to_vec(),
        None => default_entries.iter().map(|s| (*s).to_owned()).collect(),
    }
}
