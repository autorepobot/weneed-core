// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Windows handles for identifying a local object and retiring the very same
//! open file. The disposition acts on the verified handle.

use std::fs::{File, OpenOptions};
use std::io::{self, ErrorKind};
use std::os::windows::{fs::OpenOptionsExt, io::AsRawHandle};
use std::path::Path;

use windows_sys::Win32::Foundation::GENERIC_READ;
use windows_sys::Win32::Storage::FileSystem::{
    DELETE, FILE_ATTRIBUTE_OFFLINE, FILE_ATTRIBUTE_READONLY, FILE_ATTRIBUTE_REPARSE_POINT,
    FILE_BASIC_INFO, FILE_DISPOSITION_INFO, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_FLAG_OPEN_REPARSE_POINT, FILE_ID_INFO, FILE_SHARE_NONE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    FILE_STANDARD_INFO, FileBasicInfo, FileDispositionInfo, FileIdInfo, FileStandardInfo,
    GetFileInformationByHandleEx, SetFileInformationByHandle,
};

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Identity {
    pub volume: u64,
    pub identifier: [u8; 16],
    pub created: i64,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Revision {
    pub identity: Identity,
    pub attributes: u32,
    pub written: i64,
    pub changed: i64,
    pub length: u64,
}

fn buffer_size<T>() -> io::Result<u32> {
    u32::try_from(size_of::<T>()).map_err(|_| ErrorKind::InvalidData.into())
}

fn query(file: &File, directory: bool) -> io::Result<Revision> {
    let handle = file.as_raw_handle();
    macro_rules! information {
        ($class:ident, $value:ty) => {{
            let class = $class;
            let mut data = <$value>::default();
            let size = buffer_size::<$value>()?;
            // SAFETY: The borrowed file keeps the handle live. The three calls
            // below pair each info class with its documented, sized output.
            let ok = unsafe {
                GetFileInformationByHandleEx(handle, class, (&raw mut data).cast(), size)
            };
            if ok == 0 {
                return Err(io::Error::last_os_error());
            }
            data
        }};
    }
    let basic = information!(FileBasicInfo, FILE_BASIC_INFO);
    let standard = information!(FileStandardInfo, FILE_STANDARD_INFO);
    let id = information!(FileIdInfo, FILE_ID_INFO);
    if basic.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
        || standard.Directory != directory
        || standard.DeletePending
        || (!directory
            && (standard.NumberOfLinks != 1
                || basic.FileAttributes & (FILE_ATTRIBUTE_READONLY | FILE_ATTRIBUTE_OFFLINE) != 0))
        || basic.CreationTime <= 0
        || basic.LastWriteTime <= 0
        || basic.ChangeTime <= 0
        || id.VolumeSerialNumber == 0
        || id.FileId.Identifier == [0; 16]
    {
        return Err(ErrorKind::InvalidData.into());
    }
    Ok(Revision {
        identity: Identity {
            volume: id.VolumeSerialNumber,
            identifier: id.FileId.Identifier,
            created: basic.CreationTime,
        },
        attributes: basic.FileAttributes,
        written: basic.LastWriteTime,
        changed: basic.ChangeTime,
        length: u64::try_from(standard.EndOfFile).map_err(|_| ErrorKind::InvalidData)?,
    })
}

/// Keep a directory open without delete sharing while checking its children.
pub struct PinnedDirectory {
    handle: File,
}

impl PinnedDirectory {
    /// # Errors
    /// Fails when the last component is a link or cannot be pinned and identified.
    pub fn open(path: &Path) -> io::Result<Self> {
        let handle = OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)?;
        let pinned = Self { handle };
        pinned.identity()?;
        Ok(pinned)
    }

    /// # Errors
    /// Rejects an unidentifiable directory or an outstanding delete request.
    pub fn identity(&self) -> io::Result<Identity> {
        query(&self.handle, true).map(|r| r.identity)
    }
}

/// An open ordinary file, excluding writers and any concurrent name change.
pub struct PinnedFile {
    handle: File,
    revision: Revision,
    removable: bool,
}

impl PinnedFile {
    /// # Errors
    /// Sharing conflicts and unsupported file identities prevent capture.
    pub fn capture(path: &Path) -> io::Result<Self> {
        Self::open(path, false)
    }

    /// # Errors
    /// Refuses to proceed if another reader, writer or deletion holds the file.
    pub fn for_removal(path: &Path) -> io::Result<Self> {
        Self::open(path, true)
    }

    fn open(path: &Path, removable: bool) -> io::Result<Self> {
        let handle = OpenOptions::new()
            .access_mode(if removable {
                GENERIC_READ | DELETE
            } else {
                GENERIC_READ
            })
            .share_mode(if removable {
                FILE_SHARE_NONE
            } else {
                FILE_SHARE_READ
            })
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)?;
        let revision = query(&handle, false)?;
        Ok(Self {
            handle,
            revision,
            removable,
        })
    }

    #[must_use]
    pub const fn revision(&self) -> Revision {
        self.revision
    }

    /// # Errors
    /// Rejects any change or uncertainty since opening the file.
    pub fn recheck(&self) -> io::Result<()> {
        if self.revision != query(&self.handle, false)? {
            return Err(ErrorKind::InvalidData.into());
        }
        Ok(())
    }

    /// Remove the object selected by the open handle, without re-resolving its name.
    ///
    /// # Errors
    /// A read-only capture, a changed object, or a failed disposition is retained.
    pub fn remove(self) -> io::Result<()> {
        if !self.removable {
            return Err(ErrorKind::PermissionDenied.into());
        }
        self.recheck()?;
        let disposition = FILE_DISPOSITION_INFO { DeleteFile: true };
        let size = buffer_size::<FILE_DISPOSITION_INFO>()?;
        // SAFETY: A live, exclusively opened handle with DELETE access is
        // paired with the matching fixed-size FILE_DISPOSITION_INFO buffer.
        let ok = unsafe {
            SetFileInformationByHandle(
                self.handle.as_raw_handle(),
                FileDispositionInfo,
                (&raw const disposition).cast(),
                size,
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

impl io::Read for PinnedFile {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        self.handle.read(bytes)
    }
}

/// Identify redirected standard streams without counting the null device
/// or a missing standard handle as a successful notification destination.
#[must_use]
pub fn is_disk_or_pipe(stream: &impl AsRawHandle) -> bool {
    use windows_sys::Win32::Storage::FileSystem::{FILE_TYPE_DISK, FILE_TYPE_PIPE, GetFileType};

    let handle = stream.as_raw_handle();
    if handle.is_null() || handle.addr() == usize::MAX {
        return false;
    }
    // SAFETY: The standard stream remains borrowed for this read-only query.
    // GetFileType does not take ownership or write to the supplied handle.
    let kind = unsafe { GetFileType(handle) };
    matches!(kind, FILE_TYPE_DISK | FILE_TYPE_PIPE)
}
