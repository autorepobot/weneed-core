// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Keep the validated index and its original file description together. An
//! atomic package replacement cannot pair an old index with a new payload.

use super::index::{Index, Span};
use std::fs::{File, Metadata};
use std::io;
use std::path::Path;
use std::time::SystemTime;

const MAX_ARCHIVE_BYTES: u64 = 16 * 1024 * 1024;

#[derive(Debug, Eq, PartialEq)]
struct Stamp {
    length: u64,
    modified: SystemTime,
}

impl Stamp {
    fn read(meta: &Metadata) -> io::Result<Self> {
        Ok(Self {
            length: meta.len(),
            modified: meta.modified()?,
        })
    }
}

pub(super) struct Archive {
    file: File,
    stamp: Stamp,
    index: Index,
    #[cfg(not(unix))]
    cursor: std::sync::Mutex<()>,
}

impl Archive {
    pub fn open(path: &Path) -> io::Result<Self> {
        let (mut file, meta) = super::super::open_bounded(path, MAX_ARCHIVE_BYTES)?;
        let stamp = Stamp::read(&meta)?;
        let index = Index::read(&mut file, stamp.length)?;
        let archive = Self {
            file,
            stamp,
            index,
            #[cfg(not(unix))]
            cursor: std::sync::Mutex::new(()),
        };
        archive.check_stamp()?;
        Ok(archive)
    }

    fn check_stamp(&self) -> io::Result<()> {
        if self.stamp != Stamp::read(&self.file.metadata()?)? {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Android tzdata changed in place",
            ));
        }
        Ok(())
    }

    pub fn find(&self, name: &str) -> Option<Span> {
        self.index.find(name)
    }

    pub fn read(&self, entry: Span) -> io::Result<Vec<u8>> {
        let size = usize::try_from(entry.length).map_err(|_| io::ErrorKind::InvalidData)?;
        let mut bytes = vec![0; size];
        let offset = u64::from(entry.offset);
        #[cfg(unix)]
        {
            use std::os::unix::fs::FileExt;
            self.file.read_exact_at(&mut bytes, offset)?;
        }
        #[cfg(not(unix))]
        {
            // Exercise the same source logic in non-Unix host tests. Serialize
            // seek/read together on platforms without Unix positioned reads.
            use std::io::{Read, Seek, SeekFrom};
            let _cursor = self
                .cursor
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let mut file = &self.file;
            file.seek(SeekFrom::Start(offset))?;
            file.read_exact(&mut bytes)?;
        }
        self.check_stamp()?;
        Ok(bytes)
    }
}
