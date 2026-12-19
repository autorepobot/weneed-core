// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! A named Unix listener owns the path it created. Observers can verify
//! the socket identity, but cannot release or take over that path.

use std::io;
use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _, PermissionsExt as _};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::sync::Arc;

#[cfg(any(target_os = "linux", target_os = "android"))]
use super::build_abstract_sun_path;
use super::unix_acl_mode_is_safe;
use socket2::SockRef;

/// Bound filesystem `unixPath` `(dev, ino, owner, mode)` anchor for runtime ACL verification.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UnixAclAnchor {
    socket: (u64, u64),
    parent: PathBuf,
    directory: (u64, u64),
    expected_uid: u32,
    allowed_mode: u32,
    strict_owner_only: bool,
}

impl UnixAclAnchor {
    fn matches(&self, metadata: &std::fs::Metadata) -> bool {
        metadata.file_type().is_socket()
            && metadata.uid() == self.expected_uid
            && (metadata.dev(), metadata.ino()) == self.socket
    }

    fn parent_metadata(&self) -> io::Result<Option<std::fs::Metadata>> {
        let metadata = std::fs::symlink_metadata(&self.parent)?;
        Ok((metadata.is_dir()
            && (metadata.dev(), metadata.ino()) == self.directory
            && (metadata.uid() == self.expected_uid || metadata.uid() == 0))
            .then_some(metadata))
    }

    /// Stage a policy change without widening access to the old listener.
    ///
    /// # Errors
    /// Returns an error when the identity changed, a rebind is needed, or the
    /// requested mode or parent directory does not meet the new policy.
    pub fn stage_acl(
        &self,
        path: &Path,
        mode: u32,
        strict_owner_only: bool,
    ) -> io::Result<Option<UnixAclChange>> {
        let mode = mode & 0o777;
        if mode == self.allowed_mode && strict_owner_only == self.strict_owner_only {
            return Ok(None);
        }
        if mode & !self.allowed_mode != 0 {
            return Err(permission_error("widening Unix socket permissions requires a rebind"));
        }
        let meta = std::fs::symlink_metadata(path)?;
        let Some(parent) = self.parent_metadata()? else {
            return Err(permission_error("Unix socket parent identity changed"));
        };
        let prior = meta.mode() & 0o777;
        // Do not re-enable any bit removed externally since the bind.
        let staged_mode = prior & mode;
        if !self.matches(&meta)
            || !unix_acl_mode_is_safe(prior, self.allowed_mode, self.strict_owner_only, Some(parent.mode()))
            || !unix_acl_mode_is_safe(staged_mode, mode, strict_owner_only, Some(parent.mode()))
        {
            return Err(permission_error("Unix socket ACL cannot be tightened safely"));
        }
        let mut change = UnixAclChange {
            path: path.to_owned(),
            previous: self.clone(),
            next: Self { allowed_mode: mode, strict_owner_only, ..self.clone() },
            prior,
            staged_mode,
            pending: false,
        };
        if prior != staged_mode {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(staged_mode))?;
            change.pending = true;
        }
        if !change.next.verify_runtime(path) {
            return Err(permission_error("staged Unix socket ACL verification failed"));
        }
        Ok(Some(change))
    }

    /// Verify the bound inode, owner, permissions and parent directory.
    #[must_use]
    pub fn verify_runtime(&self, path: &Path) -> bool {
        let Ok(meta) = std::fs::symlink_metadata(path) else {
            return false;
        };
        let Ok(Some(parent)) = self.parent_metadata() else {
            return false;
        };
        self.matches(&meta)
            && unix_acl_mode_is_safe(
                meta.mode(),
                self.allowed_mode,
                self.strict_owner_only,
                Some(parent.mode()),
            )
    }
}

/// A narrowing policy staged on the same inode. Dropping an uncommitted
/// change restores only this change, without overwriting a later chmod.
#[must_use]
pub struct UnixAclChange {
    path: PathBuf,
    previous: UnixAclAnchor,
    next: UnixAclAnchor,
    prior: u32,
    staged_mode: u32,
    pending: bool,
}

impl UnixAclChange {
    #[must_use]
    pub const fn anchor(&self) -> &UnixAclAnchor {
        &self.next
    }

    pub fn commit(mut self) {
        self.pending = false;
    }
}

impl Drop for UnixAclChange {
    fn drop(&mut self) {
        if self.pending
            && self.previous.verify_runtime(&self.path)
            && std::fs::symlink_metadata(&self.path).is_ok_and(|meta| {
                self.previous.matches(&meta) && meta.mode() & 0o777 == self.staged_mode
            })
            && let Err(error) = std::fs::set_permissions(
                &self.path, std::fs::Permissions::from_mode(self.prior),
            )
        {
            eprintln!("Unix socket ACL rollback failed ({:?})", error.kind());
        }
    }
}

#[derive(Debug)]
#[must_use = "the listener must retain the only cleanup lease"]
pub struct UnixPathLease {
    path: PathBuf,
    anchor: Arc<UnixAclAnchor>,
}

impl UnixPathLease {
    #[must_use]
    pub fn anchor(&self) -> &Arc<UnixAclAnchor> {
        &self.anchor
    }

    fn release(&self) -> io::Result<()> {
        let metadata = match std::fs::symlink_metadata(&self.path) {
            Ok(meta) => meta,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(error),
        };
        if !self.anchor.matches(&metadata) || self.anchor.parent_metadata()?.is_none() {
            return Ok(());
        }
        match std::fs::remove_file(&self.path) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            result => result,
        }
    }
}

impl Drop for UnixPathLease {
    fn drop(&mut self) {
        if let Err(error) = self.release() {
            crate::log_runtime::emit_global_runtime_warn(
                "inbound",
                &format!(
                    "unable to release an owned Unix socket path ({:?})",
                    error.kind()
                ),
            );
        }
    }
}

fn permission_error(reason: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, reason)
}

fn bind_named(
    path: &Path,
    mode: u32,
    strict_owner_only: bool,
) -> io::Result<(UnixListener, UnixPathLease)> {
    let euid = weneed_network_source::effective_uid();
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let pmeta = std::fs::symlink_metadata(parent)?;
    if !pmeta.is_dir() || (pmeta.uid() != euid && pmeta.uid() != 0) {
        return Err(permission_error(
            "unixPath parent directory owner/type invalid",
        ));
    }
    if !unix_acl_mode_is_safe(mode, mode, strict_owner_only, Some(pmeta.mode())) {
        return Err(permission_error(
            "unixPath permissions or parent directory ACL insecure",
        ));
    }
    // Bind is the kernel's exclusive name reservation. An existing path
    // (even a socket owned by this UID) may belong to a different service.
    let listener = UnixListener::bind(path)?;
    let meta = std::fs::symlink_metadata(path)?;
    if !meta.file_type().is_socket() || meta.uid() != euid {
        return Err(permission_error("bound unixPath identity changed"));
    }
    let lease = UnixPathLease {
        path: path.to_owned(),
        anchor: Arc::new(UnixAclAnchor {
            socket: (meta.dev(), meta.ino()),
            parent: parent.to_owned(),
            directory: (pmeta.dev(), pmeta.ino()),
            expected_uid: euid,
            allowed_mode: mode & 0o777,
            strict_owner_only,
        }),
    };
    listener.set_nonblocking(true)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))?;
    if !lease.anchor.verify_runtime(path) {
        return Err(permission_error("bound unixPath ACL verification failed"));
    }
    Ok((listener, lease))
}

/// Binds a Unix domain socket listener (filesystem or `@`/`@@` abstract) and enforces socket ACLs.
///
/// # Errors
/// Returns an `io::Error` if the abstract path is invalid, parent/socket ACL checks fail,
/// or binding/configuring the listener fails. Existing paths are never removed.
pub fn bind_unix_listener_with_acl(
    path_str: &str,
    mode: Option<u32>,
    is_abstract: bool,
    strict_owner_only: bool,
    rx_buffer_bytes: Option<u64>,
    tx_buffer_bytes: Option<u64>,
) -> io::Result<(UnixListener, Option<UnixPathLease>)> {
    if is_abstract || path_str.starts_with('@') {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            let sun = build_abstract_sun_path(path_str).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidInput, "invalid abstract unixPath")
            })?;
            let listener = weneed_network_source::linux::bind_abstract_unix_listener(&sun, 128)?;
            apply_unix_buf_sizes(&listener, rx_buffer_bytes, tx_buffer_bytes);
            return Ok((listener, None));
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "abstract unixPath is only supported on Linux and Android",
            ));
        }
    }
    let (listener, lease) = bind_named(
        Path::new(path_str),
        mode.unwrap_or(0o600),
        strict_owner_only,
    )?;
    apply_unix_buf_sizes(&listener, rx_buffer_bytes, tx_buffer_bytes);
    Ok((listener, Some(lease)))
}

/// Connects an async Unix domain stream socket, supporting both filesystem paths and
/// Linux/Android `@`/`@@` abstract namespace sockets.
///
/// # Errors
/// Returns an `io::Error` if the abstract socket path is invalid or unsupported, or if connecting fails.
pub async fn connect_unix_stream(path: &str) -> io::Result<tokio::net::UnixStream> {
    if path.starts_with('@') {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            let sun = build_abstract_sun_path(path).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidInput, "invalid abstract unixPath")
            })?;
            let std_stream =
                weneed_network_source::linux::connect_abstract_unix_stream(&sun, None, None)?;
            let stream = tokio::net::UnixStream::from_std(std_stream)?;
            stream.writable().await?;
            if let Some(err) = stream.take_error()? {
                return Err(err);
            }
            return Ok(stream);
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "abstract unixPath is only supported on Linux and Android",
            ));
        }
    }
    tokio::net::UnixStream::connect(path).await
}

fn apply_unix_buf_sizes(
    listener: &std::os::unix::net::UnixListener,
    rx_buffer_bytes: Option<u64>,
    tx_buffer_bytes: Option<u64>,
) {
    let sock = SockRef::from(listener);
    for (size, receive) in [(rx_buffer_bytes, true), (tx_buffer_bytes, false)] {
        let Some(bytes) = size.filter(|&v| v > 0) else {
            continue;
        };
        let bytes = usize::try_from(bytes).unwrap_or(i32::MAX as usize);
        let result = if receive {
            sock.set_recv_buffer_size(bytes)
        } else {
            sock.set_send_buffer_size(bytes)
        };
        if let Err(error) = result {
            crate::log_runtime::emit_global_runtime_warn(
                "inbound",
                &format!(
                    "unable to configure a Unix listener buffer ({:?})",
                    error.kind()
                ),
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tightening_a_named_socket_is_reversible_until_publication() {
        let base = super::super::create_socket_test_dir().expect("socket directory");
        let path = base.join("api.sock");
        let (listener, lease) = bind_named(&path, 0o660, false).expect("bind test socket");
        let mode = || std::fs::symlink_metadata(&path).expect("bound socket").mode() & 0o777;
        let staged = lease.anchor().stage_acl(&path, 0o600, true)
            .expect("stage tighter policy").expect("policy changed");
        assert_eq!(mode(), 0o600);
        assert!(staged.anchor().verify_runtime(&path));
        drop(staged);
        assert_eq!(mode(), 0o660, "rollback must restore the prior permissions");
        let staged = lease.anchor().stage_acl(&path, 0o600, true)
            .expect("stage tighter policy").expect("policy changed");
        staged.commit();
        assert_eq!(mode(), 0o600);
        drop((listener, lease));
        std::fs::remove_dir(base).expect("the same socket inode was released");
    }

    #[test]
    fn a_named_socket_rejects_a_symlink_for_its_direct_parent() {
        let base = super::super::create_socket_test_dir().expect("socket directory");
        let link = base.join("link");
        std::os::unix::fs::symlink(&base, &link).expect("symlink fixture");
        assert_eq!(
            bind_named(&link.join("api.sock"), 0o600, true).expect_err("direct parent is a symlink").kind(),
            io::ErrorKind::PermissionDenied,
        );
        std::fs::remove_file(link).expect("remove symlink fixture");
        std::fs::remove_dir(base).expect("remove socket directory");
    }
}
