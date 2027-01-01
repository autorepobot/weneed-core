// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! A state transition that requires advance notice must observe a successful
//! write. A process-wide logger cannot vouch for an unrelated owner.

use std::io;

use weneed_config_adapter::{NativeLogLevel, NativeLogOutputTarget};

use super::{
    LogRuntime, active_logger, canonicalize_runtime_module, scrub_credentials_in_message,
    write_stderr,
};

#[cfg(windows)]
fn connected(stream: &(impl io::IsTerminal + std::os::windows::io::AsRawHandle)) -> bool {
    stream.is_terminal() || weneed_network_source::pinned_file::is_disk_or_pipe(stream)
}

#[cfg(unix)]
fn connected(stream: &(impl io::IsTerminal + std::os::fd::AsFd)) -> bool {
    use std::os::unix::fs::FileTypeExt as _;
    if stream.is_terminal() {
        return true;
    }
    stream
        .as_fd()
        .try_clone_to_owned()
        .and_then(|fd| std::fs::File::from(fd).metadata())
        .is_ok_and(|meta| {
            meta.is_file() || meta.file_type().is_fifo() || meta.file_type().is_socket()
        })
}

#[cfg(not(any(windows, unix)))]
fn connected(stream: &impl io::IsTerminal) -> bool {
    stream.is_terminal()
}

pub(super) fn observable(target: &NativeLogOutputTarget) -> bool {
    match target {
        NativeLogOutputTarget::Stderr => connected(&io::stderr()),
        NativeLogOutputTarget::Stdout => connected(&io::stdout()),
        NativeLogOutputTarget::File { .. } => true,
    }
}

/// Return true only after a configured owner output accepts and flushes the
/// warning, or a usable, unambiguous standalone stderr fallback does so.
#[must_use]
pub fn emit_owner_warning(owner: Option<&LogRuntime>, module: &str, message: &str) -> bool {
    if let Some(log) = owner {
        return log.write_runtime(NativeLogLevel::Warn, module, message, true);
    }
    if active_logger().is_some() || !connected(&io::stderr()) {
        return false;
    }
    let module = canonicalize_runtime_module(module);
    let message = scrub_credentials_in_message(message);
    write_stderr(&format!("WARN [{module}] {message}\n"))
}
