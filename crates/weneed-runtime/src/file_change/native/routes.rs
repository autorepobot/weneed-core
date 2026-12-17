// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Map exact file names and deployment links to non-recursive registrations.
//! Ordinary ancestors and filesystem roots are never subscribed.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use super::Hint;

#[derive(Clone, Debug, PartialEq, Eq)]
struct Directory {
    path: PathBuf,
    #[cfg(unix)]
    identity: (u64, u64),
    #[cfg(not(unix))]
    created: Option<std::time::SystemTime>,
}

impl Directory {
    fn parent_of(name: &Path) -> Option<Self> {
        #[cfg(unix)]
        use std::os::unix::fs::MetadataExt as _;

        let path = name.parent()?.canonicalize().ok()?;
        path.parent()?;
        let metadata = fs::metadata(&path).ok()?;
        if !metadata.is_dir() {
            return None;
        }
        Some(Self {
            path,
            #[cfg(unix)]
            identity: (metadata.dev(), metadata.ino()),
            #[cfg(not(unix))]
            created: metadata.created().ok(),
        })
    }
}

fn link(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt as _;
        // Directory junctions also need an interest on the deployment name.
        const REPARSE_POINT: u32 = 0x400;
        meta.file_attributes() & REPARSE_POINT != 0
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Route {
    file: PathBuf,
    #[cfg(unix)]
    file_identity: (u64, u64),
    #[cfg(not(unix))]
    file_identity: Option<std::time::SystemTime>,
    names: BTreeMap<PathBuf, Directory>,
}

impl Route {
    pub(super) fn resolve(configured: &Path) -> Option<Self> {
        #[cfg(unix)]
        use std::os::unix::fs::MetadataExt as _;

        let file = configured.canonicalize().ok()?;
        let metadata = fs::metadata(&file).ok()?;
        if !metadata.is_file() {
            return None;
        }
        let mut names = BTreeMap::new();
        names.insert(file.clone(), Directory::parent_of(&file)?);
        for name in configured
            .ancestors()
            .take_while(|name| name.file_name().is_some())
        {
            let metadata = fs::symlink_metadata(name).ok()?;
            if link(&metadata) {
                let dir = Directory::parent_of(name)?;
                names.insert(dir.path.join(name.file_name()?), dir);
            }
        }
        Some(Self {
            file,
            #[cfg(unix)]
            file_identity: (metadata.dev(), metadata.ino()),
            #[cfg(not(unix))]
            file_identity: metadata.created().ok(),
            names,
        })
    }

    pub(super) fn same_registration(&self, other: &Self, watch_file: bool) -> bool {
        self.file == other.file
            && self.names == other.names
            && (!watch_file || self.file_identity == other.file_identity)
    }
}

fn key(name: &Path) -> PathBuf {
    let mut normalized = name.to_path_buf();
    if cfg!(windows) {
        normalized.as_mut_os_str().make_ascii_lowercase();
    }
    normalized
}

#[derive(Default)]
pub(super) struct Interests {
    files: BTreeMap<PathBuf, Vec<usize>>,
    directories: BTreeMap<PathBuf, BTreeSet<usize>>,
    registrations: BTreeMap<PathBuf, BTreeSet<usize>>,
}

impl Interests {
    pub(super) fn add(&mut self, id: usize, route: &Route, watch_file: bool) {
        for (name, dir) in &route.names {
            self.files.entry(key(name)).or_default().push(id);
            self.directories
                .entry(key(&dir.path))
                .or_default()
                .insert(id);
            self.registrations
                .entry(dir.path.clone())
                .or_default()
                .insert(id);
        }
        // kqueue may only report a directory entry change. Subscribe to
        // the file too for in-place writes.
        if watch_file {
            self.registrations
                .entry(route.file.clone())
                .or_default()
                .insert(id);
        }
    }

    pub(super) fn registrations(&self) -> &BTreeMap<PathBuf, BTreeSet<usize>> {
        &self.registrations
    }

    pub(super) fn visit(&self, path: &Path, mut emit: impl FnMut(usize, Hint)) {
        let key = key(path);
        if let Some(ids) = self.files.get(&key) {
            for id in ids {
                emit(*id, Hint::Content);
            }
        }
        if let Some(ids) = self.directories.get(&key) {
            for id in ids {
                emit(*id, Hint::Metadata);
            }
        }
    }
}
