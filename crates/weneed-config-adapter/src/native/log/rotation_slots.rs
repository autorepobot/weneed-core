// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Inspect the directory entries a rotation will touch without opening their targets.

use super::NativeLogRotationPlan;
use std::collections::BTreeSet;
use std::io;
use std::path::{Path, PathBuf};

impl NativeLogRotationPlan {
    #[must_use]
    pub fn archive_path(base: &Path, index: usize) -> PathBuf {
        let mut name = base.as_os_str().to_os_string();
        name.push(format!(".{index}"));
        PathBuf::from(name)
    }

    /// Inspect a single rotation entry without following a final link.
    ///
    /// # Errors
    /// Refuses directories, links, devices, sockets and Windows reparse points.
    pub fn regular_entry(path: &Path) -> io::Result<bool> {
        let metadata = match path.symlink_metadata() {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(error) => return Err(error),
        };
        #[cfg(windows)]
        let regular = {
            use std::os::windows::fs::MetadataExt as _;
            const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
            metadata.is_file() && metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0
        };
        #[cfg(not(windows))]
        let regular = metadata.is_file();
        if !regular {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "refusing to rotate non-regular log entry {}",
                    path.display()
                ),
            ));
        }
        Ok(true)
    }

    /// Validate the active name and the entire shift and pruning range before
    /// the first mutation. Return existing numbered slots in ascending order.
    ///
    /// # Errors
    /// Fails on non-regular entries or incomplete directory information.
    pub fn existing_archives(self, base: &Path) -> io::Result<Vec<usize>> {
        Self::regular_entry(base)?;
        let last = self.last_archive_index();
        let mut slots = Vec::new();
        let mut inspect = |i| -> io::Result<()> {
            if Self::regular_entry(&Self::archive_path(base, i))? {
                slots.push(i);
            }
            Ok(())
        };
        if self.max_files.get() <= 257 {
            (1..=last).try_for_each(inspect)?;
        } else {
            // A sparse window can be as large as usize::MAX. Enumerate only
            // candidate indices, then rebuild each path from our own base so
            // case-folding filesystems and numeric lookalikes remain safe.
            let parent = base
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."));
            let entries = match std::fs::read_dir(parent) {
                Ok(entries) => entries,
                Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
                Err(error) => return Err(error),
            };
            let mut indices = BTreeSet::new();
            for entry in entries {
                if let Some(i) = entry?
                    .path()
                    .extension()
                    .and_then(std::ffi::OsStr::to_str)
                    .filter(|s| matches!(s.as_bytes().first(), Some(b'1'..=b'9')))
                    .and_then(|s| s.parse::<usize>().ok())
                    .filter(|&n| n <= last)
                {
                    indices.insert(i);
                }
            }
            indices.into_iter().try_for_each(&mut inspect)?;
        }
        Ok(slots)
    }
}
