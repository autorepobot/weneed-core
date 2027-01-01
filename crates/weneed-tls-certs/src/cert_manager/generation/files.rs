// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! The two permits have different lifetimes. Issuance is a nonblocking
//! OS lease across the CA operation. A storage guard never crosses an await.
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Write};
use std::path::Path;

use serde::{Serialize, de::DeserializeOwned};
use zeroize::Zeroizing;

use super::{Fault, Result};
use crate::cert_crypto::sha256_hex;
use crate::cert_manager::store::atomic_write_bytes;

const STORE_LOCK: &str = "storage.lock";
const ISSUE_LOCK: &str = "issuance.lock";

pub(super) fn regular(path: &Path) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(m) if m.is_file() => Ok(true),
        Ok(_) => Err(Fault::Unrecognized),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
        Err(_) => Err(Fault::Read),
    }
}

fn directory(path: &Path) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(m) if m.is_dir() => Ok(true),
        Ok(_) => Err(Fault::Unrecognized),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
        Err(_) => Err(Fault::Read),
    }
}

fn create_directory(path: &Path) -> Result<()> {
    if directory(path)? {
        return Ok(());
    }
    let mut builder = fs::DirBuilder::new();
    builder.recursive(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    match builder.create(path) {
        Ok(()) => sync_parent(path),
        Err(e) if e.kind() == ErrorKind::AlreadyExists && directory(path)? => Ok(()),
        Err(_) => Err(Fault::Write),
    }
}

pub(super) fn sync_parent(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        let parent = path.parent().ok_or(Fault::Write)?;
        File::open(parent)
            .and_then(|file| file.sync_all())
            .map_err(|_| Fault::Write)?;
    }
    #[cfg(not(unix))]
    if path.parent().is_none() {
        return Err(Fault::Write);
    }
    Ok(())
}

pub(super) struct Guard {
    _file: File,
}

impl Guard {
    fn open(path: &Path, reader: bool) -> Result<Self> {
        if !regular(path)? && reader {
            return Err(Fault::Busy);
        }
        let mut options = OpenOptions::new();
        options
            .read(true)
            .write(!reader)
            .create(!reader)
            .truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let file = options.open(path).map_err(|_| Fault::Lock)?;
        let result = if reader {
            file.try_lock_shared()
        } else {
            file.try_lock()
        };
        result.map_err(|error| match error {
            std::fs::TryLockError::WouldBlock => Fault::Busy,
            std::fs::TryLockError::Error(_) => Fault::Lock,
        })?;
        Ok(Self { _file: file })
    }

    pub(super) fn inspect(root: &Path) -> Result<Option<Self>> {
        if !directory(root)? {
            return Ok(None);
        }
        let path = root.join(STORE_LOCK);
        if !regular(&path)? {
            // The issuer can be interrupted between creating the root
            // and opening the first storage lock. Do not read any
            // published index without the corresponding shared lock.
            if regular(&root.join("current"))? || regular(&root.join("pending"))? {
                return Err(Fault::Lock);
            }
            return Ok(None);
        }
        Self::open(&path, true).map(Some)
    }

    pub(super) fn storage(root: &Path) -> Result<Self> {
        create_directory(root)?;
        Self::open(&root.join(STORE_LOCK), false)
    }

    pub(super) fn issue(root: &Path) -> Result<Self> {
        create_directory(root)?;
        Self::open(&root.join(ISSUE_LOCK), false)
    }
}

pub(super) fn bytes(path: &Path) -> Result<Option<Zeroizing<Vec<u8>>>> {
    if !regular(path)? {
        return Ok(None);
    }
    fs::read(path)
        .map(Zeroizing::new)
        .map(Some)
        .map_err(|_| Fault::Read)
}

pub(super) fn remove(path: &Path) -> Result<()> {
    if regular(path)? {
        fs::remove_file(path).map_err(|_| Fault::Write)?;
    }
    Ok(())
}

// Slot files have no names supplied by a record or caller. Only write an
// unreferenced slot, exclusively, with no transient copies of the private key.
pub(super) fn stage(path: &Path, content: &[u8]) -> Result<()> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path).map_err(|_| Fault::Write)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|_| Fault::Write)?;
    }
    file.write_all(content)
        .and_then(|()| file.sync_all())
        .map_err(|_| Fault::Write)
}

// State files never contain private keys. The digest detects partial or
// damaged records inside the trusted provider directory, not hostile writes.
pub(super) fn write_record(path: &Path, data: &impl Serialize) -> Result<()> {
    let json = serde_json::to_vec(data).map_err(|_| Fault::Write)?;
    let mut content = format!("issued-v1 {}\n", sha256_hex(&json)).into_bytes();
    content.extend_from_slice(&json);
    regular(path)?;
    atomic_write_bytes(path, &content).map_err(|_| Fault::Write)?;
    #[cfg(test)]
    super::tests::before_record_sync(path)?;
    sync_parent(path)
}

pub(super) fn read_record<T: DeserializeOwned>(path: &Path) -> Result<Option<T>> {
    let Some(content) = bytes(path)? else {
        return Ok(None);
    };
    let end = content
        .iter()
        .position(|b| *b == b'\n')
        .ok_or(Fault::Damaged)?;
    let (prefix, body) = content.split_at(end);
    let json = &body[1..];
    if prefix != format!("issued-v1 {}", sha256_hex(json)).as_bytes() {
        return Err(Fault::Damaged);
    }
    serde_json::from_slice(json)
        .map(Some)
        .map_err(|_| Fault::Damaged)
}
