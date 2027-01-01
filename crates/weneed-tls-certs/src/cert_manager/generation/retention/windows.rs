// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Windows file identity and handle-based disposal of a verified legacy set.
use std::io::{self, ErrorKind, Read};
use std::os::windows::ffi::OsStrExt;
use std::path::Path;

use weneed_network_source::pinned_file::{Identity, PinnedDirectory, PinnedFile, Revision};
use zeroize::Zeroizing;

use super::evidence::{Location, Object, Originals, SourceFile, Version};
use super::{Fault, Import, Legacy, Maintenance, Part, Progress, Result, Store, Window, files};
use crate::cert_crypto::sha256_hex;
use crate::cert_manager::generation::material::Material;

const PARTS: [Part; 3] = [Part::Metadata, Part::Key, Part::Chain];

fn identity(value: Identity) -> Object {
    Object {
        volume: value.volume,
        identifier: value.identifier,
        created: value.created,
    }
}

fn version(value: Revision) -> Version {
    Version {
        object: identity(value.identity),
        attributes: value.attributes,
        written: value.written,
        changed: value.changed,
        length: value.length,
    }
}

struct DirectoryPair {
    directory: PinnedDirectory,
    managed: PinnedDirectory,
}

impl DirectoryPair {
    fn open(store: &Store<'_>) -> io::Result<Self> {
        Ok(Self {
            directory: PinnedDirectory::open(store.directory)?,
            managed: PinnedDirectory::open(&store.root)?,
        })
    }

    fn identify(&self, path: &Path) -> io::Result<Location> {
        let canonical = std::fs::canonicalize(path)?;
        let bytes: Vec<_> = canonical
            .as_os_str()
            .encode_wide()
            .flat_map(u16::to_le_bytes)
            .collect();
        Ok(Location {
            directory: identity(self.directory.identity()?),
            managed: identity(self.managed.identity()?),
            path_digest: sha256_hex(&bytes),
        })
    }
}

fn read(file: &mut PinnedFile) -> io::Result<(Zeroizing<Vec<u8>>, SourceFile)> {
    let version = version(file.revision());
    let mut bytes = Zeroizing::new(Vec::new());
    let limit = version
        .length
        .checked_add(1)
        .ok_or(ErrorKind::InvalidData)?;
    file.by_ref().take(limit).read_to_end(&mut bytes)?;
    file.recheck()?;
    if u64::try_from(bytes.len()) != Ok(version.length) {
        return Err(ErrorKind::InvalidData.into());
    }
    let digest = sha256_hex(&bytes);
    Ok((bytes, SourceFile { version, digest }))
}

pub(super) struct Capture {
    location: Location,
    _pair: DirectoryPair,
    metadata: PinnedFile,
    key: PinnedFile,
    chain: PinnedFile,
}

impl Capture {
    pub(super) fn open(store: &Store<'_>) -> io::Result<Self> {
        let file = |part: Part| PinnedFile::capture(&store.directory.join(part.name()));
        let pair = DirectoryPair::open(store)?;
        let location = pair.identify(store.directory)?;
        Ok(Self {
            location,
            _pair: pair,
            metadata: file(Part::Metadata)?,
            key: file(Part::Key)?,
            chain: file(Part::Chain)?,
        })
    }

    pub(super) fn load(
        mut self,
        store: &Store<'_>,
        now: u64,
    ) -> Result<Option<(Legacy, Option<Import>)>> {
        let location = self.location;
        let (json, metadata) = read(&mut self.metadata).map_err(|_| Fault::Read)?;
        let mut originals = None;
        let source = Legacy::decode(&store.owner, now, &json, || {
            let (chain, cert) = read(&mut self.chain).map_err(|_| Fault::Read)?;
            let (key, private) = read(&mut self.key).map_err(|_| Fault::Read)?;
            originals = Some(Box::new(Originals {
                location,
                metadata,
                key: private,
                chain: cert,
            }));
            Ok(Material { chain, key })
        })?;
        Ok(source.map(|legacy| (legacy, Some(Import { originals }))))
    }
}

fn classify(error: &io::Error) -> Fault {
    match error.raw_os_error() {
        // ERROR_SHARING_VIOLATION and ERROR_LOCK_VIOLATION are transient.
        Some(32 | 33) => Fault::Busy,
        _ => Fault::Unrecognized,
    }
}

fn bind(path: &Path, proof: &SourceFile, in_flight: bool) -> Result<Option<PinnedFile>> {
    let mut file = match PinnedFile::for_removal(path) {
        Ok(file) => file,
        Err(error) if error.kind() == ErrorKind::NotFound && in_flight => return Ok(None),
        Err(error) => return Err(classify(&error)),
    };
    // Do not load bytes from an unrelated replacement, even if its name matches.
    if version(file.revision()) != proof.version {
        return Err(Fault::Changed);
    }
    let (_, now) = read(&mut file).map_err(|error| classify(&error))?;
    if &now != proof {
        return Err(Fault::Changed);
    }
    Ok(Some(file))
}

struct Removal {
    pair: DirectoryPair,
    pending: Vec<(Part, Option<PinnedFile>)>,
}

impl Removal {
    fn prepare(store: &Store<'_>, proof: &Originals, progress: Progress) -> Result<Self> {
        let pair = DirectoryPair::open(store).map_err(|error| classify(&error))?;
        if pair
            .identify(store.directory)
            .map_err(|error| classify(&error))?
            != proof.location
        {
            return Err(Fault::Changed);
        }
        let mut resume = match progress {
            Progress::Scheduled => None,
            Progress::Removing(at) => Some(at),
            _ => return Err(Fault::Changed),
        };
        let mut pending = Vec::with_capacity(PARTS.len());
        for part in PARTS {
            let path = store.directory.join(part.name());
            if resume.is_some_and(|next| next != part) {
                if files::regular(&path)? {
                    return Err(Fault::Changed);
                }
                continue;
            }
            let file = match part {
                Part::Metadata => &proof.metadata,
                Part::Key => &proof.key,
                Part::Chain => &proof.chain,
            };
            let verified = bind(&path, file, resume.is_some())?;
            pending.push((part, verified));
            resume = None;
        }
        Ok(Self { pair, pending })
    }
}

pub(super) fn retire(
    ctx: &Maintenance<'_>,
    window: Window,
    proof: &Originals,
    persist: &mut impl FnMut(Progress) -> Result<()>,
) -> Result<()> {
    let removal = Removal::prepare(ctx.store, proof, window.state)?;
    #[cfg(test)]
    super::super::tests::checkpoint("legacy-pinned");
    for (part, slot) in removal.pending {
        if ctx.now()? < window.deadline_ms {
            return Ok(());
        }
        // The intent names one fixed role. After a crash only this role
        // may be missing without a completed predecessor in the receipt.
        persist(Progress::Removing(part))?;
        #[cfg(test)]
        super::super::tests::checkpoint("legacy-removing");
        if ctx.now()? < window.deadline_ms {
            return Ok(());
        }
        if removal
            .pair
            .identify(ctx.store.directory)
            .map_err(|error| classify(&error))?
            != proof.location
        {
            return Err(Fault::Changed);
        }
        if let Some(file) = slot {
            file.remove().map_err(|error| classify(&error))?;
        }
        #[cfg(test)]
        super::super::tests::checkpoint(match part {
            Part::Metadata => "legacy-metadata-removed",
            Part::Key => "legacy-key-removed",
            Part::Chain => "legacy-chain-removed",
        });
        let path = ctx.store.directory.join(part.name());
        files::sync_parent(&path)?;
        if files::regular(&path)? {
            return Err(Fault::Changed);
        }
    }
    persist(Progress::Removed)
}
