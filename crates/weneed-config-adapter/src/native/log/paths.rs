// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! A writer's identity follows links. Rotation operates on directory entries.
//! Keep both identities, including aliases that share an already registered writer.
use std::collections::{HashMap, HashSet};
use std::io;
use std::path::{Path, PathBuf};

use super::{NativeLogPlan, NativeLogRotationPlan, best_effort_canonicalize, log_path_key};

impl NativeLogPlan {
    /// Identity used for process-local file sharing, including files not yet created.
    #[must_use]
    pub fn file_key(path: &Path) -> String {
        log_path_key(&best_effort_canonicalize(path))
    }
}

impl NativeLogRotationPlan {
    /// The runtime prunes four extra archive slots in addition to the retention limit.
    #[must_use]
    pub const fn last_archive_index(self) -> usize {
        self.max_files.get().saturating_add(4)
    }

    /// Check every enabled path, including aliases and writers from other generations.
    /// This check neither creates directories nor opens log files.
    ///
    /// # Errors
    /// Returns the conflicting input index and the reason it cannot safely rotate.
    pub fn validate_paths<'a>(
        entries: impl IntoIterator<Item = (&'a Path, Option<Self>)>,
    ) -> Result<(), (usize, &'static str)> {
        let paths: Vec<_> = entries.into_iter().collect();
        Self::validate_reservations(paths.iter().copied())?;
        for (index, (path, rotation)) in paths.into_iter().enumerate() {
            if let Some(policy) = rotation {
                policy.existing_archives(path).map_err(|_| {
                    (
                        index,
                        "rotation requires accessible regular log and archive files",
                    )
                })?;
            }
        }
        Ok(())
    }

    /// Check directory entry ownership across generations. An unrelated
    /// active writer may be recovering from a failed filesystem operation.
    /// Its own writer validates the entries before each rotation attempt.
    ///
    /// # Errors
    /// Returns the input index and reason for any conflicting reservation.
    pub fn validate_reservations<'a>(
        entries: impl IntoIterator<Item = (&'a Path, Option<Self>)>,
    ) -> Result<(), (usize, &'static str)> {
        let paths: Vec<_> = entries.into_iter().collect();
        let mut archives = HashMap::<String, usize>::new();
        for (index, &(path, rotation)) in paths.iter().enumerate() {
            let Some(rotation) = rotation else { continue };
            match path.symlink_metadata() {
                Ok(meta) if meta.is_symlink() => {
                    return Err((index, "a rotating log file cannot be a symbolic link"));
                }
                Err(error) if error.kind() != io::ErrorKind::NotFound => {
                    return Err((index, "cannot inspect rotating log file"));
                }
                _ => {}
            }
            let last = rotation.last_archive_index();
            archives
                .entry(entry_key(path))
                .and_modify(|n| *n = (*n).max(last))
                .or_insert(last);
        }
        if archives.is_empty() {
            return Ok(());
        }
        for (index, (path, _)) in paths.into_iter().enumerate() {
            check_path(path, &archives).map_err(|reason| (index, reason))?;
        }
        Ok(())
    }
}

fn entry_key(path: &Path) -> String {
    let parent = best_effort_canonicalize(path.parent().unwrap_or_else(|| Path::new("")));
    log_path_key(&parent.join(path.file_name().unwrap_or_default()))
}

fn reserved(key: &str, archives: &HashMap<String, usize>) -> bool {
    let Some((base, suffix)) = key.rsplit_once('.') else {
        return false;
    };
    matches!(suffix.as_bytes().first(), Some(b'1'..=b'9'))
        && suffix
            .parse::<usize>()
            .is_ok_and(|n| archives.get(base).is_some_and(|&last| n <= last))
}

fn check_path(path: &Path, archives: &HashMap<String, usize>) -> Result<(), &'static str> {
    const CONFLICT: &str = "log file path conflicts with a rotation archive";
    const UNRESOLVED: &str = "unresolved log symlink with rotation enabled";
    let mut pending = vec![path.to_path_buf()];
    let mut visited = HashSet::<PathBuf>::new();
    while let Some(candidate) = pending.pop() {
        // A relative link target may contain "..". Walking must continue past it,
        // since resolving it still depends on the preceding directory entry.
        for entry in candidate.ancestors().filter(|p| p.file_name().is_some()) {
            if !visited.insert(entry.to_path_buf()) {
                break;
            }
            // Ordinary Win32 paths can lose trailing periods and spaces or name a stream.
            #[cfg(windows)]
            if entry.file_name().is_some_and(|name| {
                let name = name.to_string_lossy();
                name.ends_with([' ', '.']) || name.contains(':')
            }) {
                return Err("ambiguous Windows log file path with rotation enabled");
            }
            if reserved(&entry_key(entry), archives) {
                return Err(CONFLICT);
            }
            match entry.symlink_metadata() {
                Ok(meta) if meta.is_symlink() => {
                    let target = entry.canonicalize().map_err(|_| UNRESOLVED)?;
                    if reserved(&log_path_key(&target), archives) {
                        return Err(CONFLICT);
                    }
                    // A link can traverse an archive entry on its way to another live writer.
                    let link = entry.read_link().map_err(|_| UNRESOLVED)?;
                    let parent = entry.parent().unwrap_or_else(|| Path::new(""));
                    pending.push(parent.join(link));
                }
                Ok(_) => {}
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(_) => return Err("cannot inspect log path with rotation enabled"),
            }
        }
    }
    Ok(())
}
