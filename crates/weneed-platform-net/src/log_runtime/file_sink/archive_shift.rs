// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Progress belongs to the open writer, across failed writes and reloads.

use std::fs;
use std::io;
use std::path::Path;
use weneed_config_adapter::NativeLogRotationPlan as Rotation;

#[derive(Default)]
pub(super) struct ArchiveShift {
    prepared_for: Option<usize>,
    // Only indices at or below this cursor still hold unshifted input.
    // Zero means the final rename of the live file is the only step left.
    next_source: usize,
}

fn require_regular(path: &Path) -> io::Result<()> {
    if Rotation::regular_entry(path)? {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::NotFound,
            "log entry disappeared during rotation",
        ))
    }
}

fn move_entry(src: &Path, dest: &Path) -> io::Result<()> {
    require_regular(src)?;
    if Rotation::regular_entry(dest)? {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "rotation destination is occupied",
        ));
    }
    fs::rename(src, dest)
}

impl ArchiveShift {
    pub(super) fn rotate(&mut self, base: &Path, policy: Rotation) -> io::Result<()> {
        require_regular(base)?;
        let slots = policy.existing_archives(base)?;
        let limit = policy.max_files.get();
        let last = limit - 1;
        if self.prepared_for != Some(limit) {
            // A smaller limit may discard previously shifted history outside
            // its new window. A larger one never re-ages a completed prefix.
            let fresh = self.prepared_for.is_none();
            for &index in &slots {
                if index > last || (index == last && (fresh || index <= self.next_source)) {
                    let expired = Rotation::archive_path(base, index);
                    require_regular(&expired)?;
                    fs::remove_file(expired)?;
                }
            }
            let top = last.saturating_sub(1);
            self.next_source = if fresh {
                top
            } else {
                self.next_source.min(top)
            };
            self.prepared_for = Some(limit);
        }
        for index in slots.into_iter().rev() {
            if index > self.next_source {
                continue;
            }
            self.next_source = index;
            move_entry(
                &Rotation::archive_path(base, index),
                &Rotation::archive_path(base, index + 1),
            )?;
            self.next_source = index - 1;
        }
        self.next_source = 0;
        // The live handle is still owned and flushed. Keep it on any sharing
        // violation so shorter writes and a later retry use the same writer.
        if last == 0 {
            require_regular(base)?;
            fs::remove_file(base)?;
        } else {
            move_entry(base, &Rotation::archive_path(base, 1))?;
        }
        *self = Self::default();
        Ok(())
    }
}
