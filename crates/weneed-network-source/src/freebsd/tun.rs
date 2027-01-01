// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! A devfs open can acquire an idle persistent tunnel. Only SIOCIFCREATE2
//! grants a teardown right, and only while the kernel identity still matches.

use std::ffi::{CStr, CString, c_ulong};
use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt};
use std::time::Instant;

use super::{
    IfReq, IfReqData, configure_freebsd_tun, if_nametoindex, ioctl, open_freebsd_inet_ioctl_socket,
    query_freebsd_tun_ifname, validate_freebsd_tun_name,
};

// FreeBSD sys/sockio.h: _IOWR('i', 124, struct ifreq) and _IOW('i', 121, struct ifreq).
const SIOCIFCREATE2: c_ulong = 0xc020_697c;
const SIOCIFDESTROY: c_ulong = 0x8020_6979;
// FreeBSD sys/fcntl.h. A path descriptor observes a devfs vnode without
// opening the TUN for packet I/O or keeping that unit administratively busy.
const O_PATH: i32 = 0x0040_0000;
const O_NOFOLLOW: i32 = 0x0100;

fn request(name: &str) -> IfReq {
    let mut ifr = IfReq {
        ifr_name: [0; 16],
        ifr_ifru: IfReqData { _pad: [0; 16] },
    };
    // Both callers accept only validated tun units or the auto-assignment stem.
    ifr.ifr_name[..name.len()].copy_from_slice(name.as_bytes());
    ifr
}

fn changed() -> io::Error {
    io::Error::new(io::ErrorKind::NotFound, "FreeBSD TUN ownership changed")
}

fn index(name: &str) -> io::Result<u32> {
    let name = CString::new(name).map_err(|_| changed())?;
    // SAFETY: name is NUL-terminated and the call does not retain its pointer.
    let value = unsafe { if_nametoindex(name.as_ptr()) };
    if value == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(value)
}

#[derive(Debug, Eq, PartialEq)]
struct Node {
    dev: u64,
    inode: u64,
    rdev: u64,
}

impl Node {
    fn from_metadata(meta: &fs::Metadata) -> io::Result<Self> {
        if !meta.file_type().is_char_device() {
            return Err(changed());
        }
        Ok(Self {
            dev: meta.dev(),
            inode: meta.ino(),
            rdev: meta.rdev(),
        })
    }
}

struct Identity {
    name: String,
    index: u32,
    node: Node,
    witness: File,
}

impl Identity {
    fn for_clone(ifr: &IfReq, requested: Option<&str>) -> io::Result<Self> {
        let name = CStr::from_bytes_until_nul(&ifr.ifr_name)
            .map_err(|_| changed())?
            .to_str()
            .map_err(|_| changed())?;
        if requested.is_some_and(|expected| expected != name) {
            return Err(changed());
        }
        Self::observe(name)
    }

    fn observe(name: &str) -> io::Result<Self> {
        validate_freebsd_tun_name(Some(name))
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        // Check the interface before touching devfs. A cold lookup of an
        // absent tun unit can cause kernel device cloning.
        let number = index(name)?;
        let witness = OpenOptions::new()
            .read(true)
            .custom_flags(O_PATH | O_NOFOLLOW)
            .open(format!("/dev/{name}"))?;
        let identity = Self {
            name: name.to_owned(),
            index: number,
            node: Node::from_metadata(&witness.metadata()?)?,
            witness,
        };
        identity.check_node()?;
        Ok(identity)
    }

    fn check_node(&self) -> io::Result<()> {
        if index(&self.name)? != self.index
            || Node::from_metadata(&fs::symlink_metadata(format!("/dev/{}", self.name))?)?
                != self.node
            // FreeBSD can reuse the index, inode and rdev together. A revoked
            // path descriptor must never authenticate the replacement.
            || Node::from_metadata(&self.witness.metadata()?)? != self.node
        {
            return Err(changed());
        }
        Ok(())
    }

    fn verify(&self, file: &File) -> io::Result<()> {
        if Node::from_metadata(&file.metadata()?)? != self.node
            || query_freebsd_tun_ifname(file.as_raw_fd())? != self.name
        {
            return Err(changed());
        }
        self.check_node()
    }

    fn open(&self) -> io::Result<File> {
        OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(O_NOFOLLOW)
            .open(format!("/dev/{}", self.name))
    }
}

/// Attaches to a pre-existing named tunnel without granting destruction rights.
///
/// # Errors
/// Returns an error if the interface is absent, busy, replaced or not a TUN.
pub fn attach_freebsd_tun(name: &str) -> io::Result<File> {
    let identity = Identity::observe(name)?;
    let file = identity.open()?;
    identity.verify(&file)?;
    configure_freebsd_tun(file.as_raw_fd())?;
    identity.verify(&file)?;
    Ok(file)
}

/// A clone was accepted by the kernel before creation failed. Preserve
/// both the I/O cause and the first local rollback result for the host.
#[derive(Debug)]
pub struct FreeBsdTunCreationFailure {
    pub primary: io::Error,
    pub started_at: Instant,
    pub cleanup: Option<io::Error>,
}

impl FreeBsdTunCreationFailure {
    fn rollback(primary: io::Error, release: impl FnOnce() -> io::Result<()>) -> io::Error {
        let started_at = Instant::now();
        let cleanup = release().err();
        io::Error::new(
            primary.kind(),
            Self {
                primary,
                started_at,
                cleanup,
            },
        )
    }

    fn unconfirmed(primary: io::Error) -> io::Error {
        Self::rollback(primary, || {
            Err(io::Error::other(
                "FreeBSD TUN release skipped without exclusive identity",
            ))
        })
    }
}

impl std::fmt::Display for FreeBsdTunCreationFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.primary.fmt(f)?;
        if let Some(error) = &self.cleanup {
            write!(f, " (FreeBSD TUN rollback incomplete: {error})")?;
        }
        Ok(())
    }
}

impl std::error::Error for FreeBsdTunCreationFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.primary)
    }
}

/// Exclusive owner of one cloned tunnel. Keep this alive until all packet
/// descriptors have been dropped and system rollback has finished.
pub struct CreatedFreeBsdTun {
    identity: Identity,
    control: OwnedFd,
    file: Option<File>,
}

impl CreatedFreeBsdTun {
    /// Clone a new unit, optionally with a specified number.
    ///
    /// # Errors
    /// Reports name collisions without opening or modifying the existing device.
    /// After a successful clone, the inner error is a [`FreeBsdTunCreationFailure`].
    pub fn create(requested: Option<&str>) -> io::Result<Self> {
        validate_freebsd_tun_name(requested)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        let control = open_freebsd_inet_ioctl_socket()?;
        // Avoid creating a unit when even the path witness cannot fit.
        // Concurrent allocation can still win the slot after it is dropped.
        let observation_slot = control.try_clone()?;
        let mut ifr = request(requested.unwrap_or("tun"));
        // SAFETY: the control socket is live, the name is NUL-terminated,
        // and the initialized ifreq has a null clone parameter pointer.
        if unsafe { ioctl(control.as_raw_fd(), SIOCIFCREATE2, &raw mut ifr) } < 0 {
            return Err(io::Error::last_os_error());
        }
        drop(observation_slot);
        let identity =
            Identity::for_clone(&ifr, requested).map_err(FreeBsdTunCreationFailure::unconfirmed)?;
        let file = match identity.open() {
            Ok(file) => file,
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::ResourceBusy | io::ErrorKind::NotFound
                ) =>
            {
                // The new unit has another opener or the node disappeared.
                // Neither case grants permission to destroy by name.
                return Err(FreeBsdTunCreationFailure::unconfirmed(error));
            }
            Err(error) => {
                return Err(FreeBsdTunCreationFailure::rollback(error, || {
                    Self::destroy_clone(&identity, &control)
                }));
            }
        };
        // A successful open alone cannot authorize setup, even if the
        // pathname was valid at observation time.
        identity
            .verify(&file)
            .map_err(FreeBsdTunCreationFailure::unconfirmed)?;
        let owner = Self {
            identity,
            control,
            file: Some(file),
        };
        let configured = owner
            .file()
            .and_then(|file| configure_freebsd_tun(file.as_raw_fd()))
            .and_then(|()| owner.verify());
        if let Err(error) = configured {
            return Err(FreeBsdTunCreationFailure::rollback(error, || {
                owner.destroy()
            }));
        }
        Ok(owner)
    }

    #[must_use]
    pub fn name(&self) -> &str {
        &self.identity.name
    }

    fn file(&self) -> io::Result<&File> {
        self.file.as_ref().ok_or_else(changed)
    }

    /// # Errors
    /// Returns an error if the original unit is no longer bound to this name.
    pub fn verify(&self) -> io::Result<()> {
        self.identity.verify(self.file()?)
    }

    /// Duplicate the packet descriptor without transferring teardown rights.
    ///
    /// # Errors
    /// Fails on identity drift or descriptor exhaustion.
    pub fn packet_file(&self) -> io::Result<File> {
        self.verify()?;
        self.file()?.try_clone()
    }

    /// Release the final descriptor, then destroy only the original device.
    ///
    /// # Errors
    /// Returns an error if ownership cannot be verified or destruction fails.
    pub fn destroy(mut self) -> io::Result<()> {
        self.release()
    }

    fn release(&mut self) -> io::Result<()> {
        let Some(file) = self.file.take() else {
            return Ok(());
        };
        self.identity.verify(&file)?;
        drop(file);
        Self::destroy_clone(&self.identity, &self.control)
    }

    fn destroy_clone(identity: &Identity, control: &OwnedFd) -> io::Result<()> {
        let mut ifr = request(&identity.name);
        // The ioctl accepts a name only. Keep the path witness through
        // this final check, and require serialized administrative changes.
        identity.check_node()?;
        // SAFETY: this is a live control socket with the verified, bounded
        // clone name in a complete ifreq. No packet descriptors are retained.
        if unsafe { ioctl(control.as_raw_fd(), SIOCIFDESTROY, &raw mut ifr) } < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

impl Drop for CreatedFreeBsdTun {
    fn drop(&mut self) {
        if let Err(error) = self.release() {
            eprintln!(
                "WARN [freebsd-tun] cleanup of {} failed: {error}",
                self.name()
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn require_guest() {
        assert_eq!(
            fs::read("/tun-ownership-guest").expect("disposable guest marker"),
            b"isolated-disposable-device-test\n"
        );
    }

    #[test]
    #[ignore = "requires an isolated privileged FreeBSD TUN guest"]
    fn external_lookup_does_not_materialize_an_absent_node() {
        require_guest();
        let name = "tun73";
        assert!(index(name).is_err());
        assert!(attach_freebsd_tun(name).is_err());
        assert!(index(name).is_err());
    }

    #[test]
    #[ignore = "requires an isolated privileged FreeBSD TUN guest"]
    fn stale_identity_rejects_recreated_unit_even_when_index_is_recycled() {
        require_guest();
        let name = "tun74";
        let mut previous = Vec::<Identity>::new();
        for _ in 0..6 {
            let current = CreatedFreeBsdTun::create(Some(name)).expect("fresh clone");
            // The index and devfs numbers can both recur after an intervening
            // unit. No particular allocation or timestamp order is required.
            for old in &previous {
                assert!(old.check_node().is_err(), "stale identity matched {name}");
            }
            previous.push(Identity::observe(name).expect("current identity"));
            current.verify().expect("fresh clone remains valid");
            current.destroy().expect("release current clone");
            assert!(index(name).is_err());
        }
    }

    #[test]
    #[ignore = "requires an isolated privileged FreeBSD TUN guest"]
    fn concurrent_clones_have_a_single_owner() {
        use std::sync::{Arc, Barrier};
        require_guest();
        let gate = Arc::new(Barrier::new(4));
        let attempts = (0..4)
            .map(|_| {
                let gate = Arc::clone(&gate);
                std::thread::spawn(move || {
                    gate.wait();
                    CreatedFreeBsdTun::create(Some("tun75"))
                })
            })
            .collect::<Vec<_>>();
        let results = attempts
            .into_iter()
            .map(|worker| worker.join().expect("clone worker"))
            .collect::<Vec<_>>();
        assert_eq!(results.iter().filter(|res| res.is_ok()).count(), 1);
        for res in &results {
            if let Err(err) = res {
                assert_eq!(err.kind(), io::ErrorKind::AlreadyExists, "{err:?}");
            }
        }
        drop(results);
        assert!(index("tun75").is_err());
    }
}
