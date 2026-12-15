// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::fs::{File, OpenOptions};
use std::io;
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_ACCESS_DENIED, ERROR_INVALID_PARAMETER, ERROR_LOCK_VIOLATION,
    ERROR_SHARING_VIOLATION, FILETIME, GetLastError, HANDLE, INVALID_HANDLE_VALUE, STILL_ACTIVE,
};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ,
    MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, MoveFileExW,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetExitCodeProcess, GetProcessTimes, OpenProcess,
    PROCESS_QUERY_LIMITED_INFORMATION,
};

/// Hold exclusive write/delete access to a stable regular-file guard path.
/// The file remains after release so contenders always open the same object.
///
/// # Errors
/// Returns validation, sharing, access, or filesystem errors.
pub fn exclusive_file(path: &Path) -> io::Result<File> {
    wide(path)?;
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .share_mode(FILE_SHARE_READ)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "guard must be a regular file",
        ));
    }
    Ok(file)
}

fn wide(path: &Path) -> io::Result<Vec<u16>> {
    use std::os::windows::ffi::OsStrExt;
    if !path.is_absolute() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "control path must be absolute",
        ));
    }
    let values: Vec<u16> = path.as_os_str().encode_wide().collect();
    if values.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "control path contains NUL",
        ));
    }
    Ok(values.into_iter().chain(Some(0)).collect())
}

/// Atomically replace a control file on the same volume and flush the move.
/// The caller writes and syncs the temporary file before this operation.
///
/// # Errors
/// Returns path validation or Windows move/flush failures.
pub fn atomic_replace(existing: &Path, replacement: &Path) -> io::Result<()> {
    move_file(existing, replacement, existing.exists())
}

/// Publish a synchronized temporary file only when the target is absent.
///
/// # Errors
/// Returns path, sharing, or existing-target errors.
pub fn atomic_create(existing: &Path, replacement: &Path) -> io::Result<()> {
    move_file(existing, replacement, false)
}

fn move_file(existing: &Path, replacement: &Path, replace_existing: bool) -> io::Result<()> {
    if existing.parent() != replacement.parent() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "atomic replacement crosses directories",
        ));
    }
    let existing = wide(existing)?;
    let replacement = wide(replacement)?;
    let flags = MOVEFILE_WRITE_THROUGH
        | if replace_existing {
            MOVEFILE_REPLACE_EXISTING
        } else {
            0
        };
    for attempt in 0..100 {
        // SAFETY: both strings are terminated and live for this synchronous call.
        let result = unsafe { MoveFileExW(replacement.as_ptr(), existing.as_ptr(), flags) };
        if result != 0 {
            return Ok(());
        }
        // SAFETY: capture this attempt's native error before any other operation.
        let code = unsafe { GetLastError() };
        if code != ERROR_SHARING_VIOLATION
            && code != ERROR_LOCK_VIOLATION
            && code != ERROR_ACCESS_DENIED
        {
            return Err(io::Error::from_raw_os_error(code.cast_signed()));
        }
        if attempt == 99 {
            return Err(io::Error::from_raw_os_error(code.cast_signed()));
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    Err(io::Error::other(
        "bounded atomic replacement retry loop exhausted",
    ))
}

fn filetime_to_system(time: FILETIME) -> io::Result<SystemTime> {
    let raw = (u64::from(time.dwHighDateTime) << 32) | u64::from(time.dwLowDateTime);
    let epoch = 116_444_736_000_000_000u64;
    let ticks = raw
        .checked_sub(epoch)
        .ok_or_else(|| io::Error::other("process creation predates Unix epoch"))?;
    let secs = ticks / 10_000_000;
    let subsec_nanos = u32::try_from((ticks % 10_000_000) * 100).unwrap_or(0);
    UNIX_EPOCH
        .checked_add(Duration::new(secs, subsec_nanos))
        .ok_or_else(|| io::Error::other("process creation time exceeds SystemTime range"))
}

struct OwnedProcessHandle(HANDLE);

impl Drop for OwnedProcessHandle {
    fn drop(&mut self) {
        // SAFETY: `self.0` is a unique non-null, non-INVALID_HANDLE_VALUE handle from `OpenProcess`.
        unsafe {
            let _ = CloseHandle(self.0);
        }
    }
}

fn process_start(handle: HANDLE) -> io::Result<SystemTime> {
    let mut creation = FILETIME::default();
    let mut exit = FILETIME::default();
    let mut kernel = FILETIME::default();
    let mut user = FILETIME::default();
    // SAFETY: the handle remains live for the call and all output pointers are valid.
    let result = unsafe {
        GetProcessTimes(
            handle,
            &raw mut creation,
            &raw mut exit,
            &raw mut kernel,
            &raw mut user,
        )
    };
    if result == 0 {
        return Err(io::Error::last_os_error());
    }
    filetime_to_system(creation)
}

/// # Errors
/// Returns the Windows process-time query failure.
pub fn current_process_start() -> io::Result<SystemTime> {
    // SAFETY: GetCurrentProcess returns a pseudo-handle which requires no close.
    process_start(unsafe { GetCurrentProcess() })
}

/// Match PID, exact creation time and still-active status to reject PID reuse.
/// Query denial is returned as an error and must fail recovery closed.
///
/// # Errors
/// Returns access, query, or process-time conversion failures.
pub fn process_matches(pid: u32, expected_start: SystemTime) -> io::Result<bool> {
    // SAFETY: OpenProcess does not transfer ownership unless it returns a valid handle.
    let raw = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if raw.is_null() || raw == INVALID_HANDLE_VALUE {
        // SAFETY: reads the current thread's last error immediately after the call.
        let code = unsafe { GetLastError() };
        if code == ERROR_INVALID_PARAMETER {
            return Ok(false);
        }
        return Err(io::Error::from_raw_os_error(code.cast_signed()));
    }
    let handle = OwnedProcessHandle(raw);
    if process_start(handle.0)? != expected_start {
        return Ok(false);
    }
    let mut exit_code = 0u32;
    // SAFETY: `handle.0` is live until `handle` drops and `exit_code` is writable.
    if unsafe { GetExitCodeProcess(handle.0, &raw mut exit_code) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(exit_code == STILL_ACTIVE.cast_unsigned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::FILE_SHARE_READ;
    #[test]
    fn guard_excludes_other_writers_and_stale_path_removal() {
        let path = std::env::temp_dir().join(format!(
            "weneed-guard-{}-{}",
            std::process::id(),
            current_process_start()
                .unwrap()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let first = exclusive_file(&path).unwrap();
        assert!(exclusive_file(&path).is_err());
        assert!(std::fs::remove_file(&path).is_err());
        drop(first);
        let second = exclusive_file(&path).unwrap();
        assert!(exclusive_file(&path).is_err());
        drop(second);
        std::fs::remove_file(path).unwrap();
    }
    #[test]
    fn atomic_replace_and_process_identity_are_explicit() {
        let unique = format!(
            "weneed-control-{}-{}",
            std::process::id(),
            current_process_start()
                .unwrap()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let directory = std::env::temp_dir().join(unique);
        std::fs::create_dir(&directory).expect("create isolated atomic replacement directory");
        let existing = directory.join("state.json");
        let replacement = directory.join("state.next");
        std::fs::write(&existing, b"old").unwrap();
        std::fs::write(&replacement, b"new").unwrap();
        atomic_replace(&existing, &replacement).unwrap();
        assert_eq!(std::fs::read(&existing).unwrap(), b"new");
        assert!(!replacement.exists());
        let initial = directory.join("initial.json");
        let initial_next = directory.join("initial.next");
        std::fs::write(&initial_next, b"first").unwrap();
        atomic_replace(&initial, &initial_next).unwrap();
        assert_eq!(std::fs::read(&initial).unwrap(), b"first");
        std::fs::write(&initial_next, b"replacement").unwrap();
        assert!(atomic_create(&initial, &initial_next).is_err());
        assert_eq!(std::fs::read(&initial).unwrap(), b"first");
        std::fs::remove_file(initial_next).unwrap();
        std::fs::remove_file(initial).unwrap();
        let blocked = directory.join("blocked.json");
        let blocked_next = directory.join("blocked.next");
        std::fs::write(&blocked, b"old").unwrap();
        std::fs::write(&blocked_next, b"new").unwrap();
        let reader = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ)
            .open(&blocked)
            .unwrap();
        let release = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(100));
            drop(reader);
        });
        atomic_replace(&blocked, &blocked_next).unwrap();
        release.join().unwrap();
        assert_eq!(std::fs::read(&blocked).unwrap(), b"new");
        std::fs::remove_file(blocked).unwrap();
        let started = current_process_start().unwrap();
        assert!(process_matches(std::process::id(), started).unwrap());
        assert!(!process_matches(std::process::id(), started + Duration::from_secs(1)).unwrap());
        std::fs::remove_file(existing).unwrap();
        std::fs::remove_dir(directory).unwrap();
    }
}
