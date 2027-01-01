// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Reserve reload directories atomically. Admission tests remove only owned log paths.
use super::UdpReloadFixture;
use crate::CoreReloadHost;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

fn reserve_directory(
    root: &Path,
    label: &str,
    mut next: impl FnMut() -> u128,
) -> io::Result<PathBuf> {
    for _ in 0..16 {
        let dir = root.join(format!("reload-{label}-{:032x}", next()));
        match fs::create_dir(&dir) {
            Ok(()) => return Ok(dir),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error),
        }
    }
    Err(io::ErrorKind::AlreadyExists.into())
}

pub(super) fn private_directory(label: &str) -> PathBuf {
    reserve_directory(&std::env::temp_dir(), label, || {
        let mut bytes = [0; 16];
        aws_lc_rs::rand::fill(&mut bytes).expect("independent reload directory");
        u128::from_be_bytes(bytes)
    })
    .expect("create an exclusive reload directory")
}

pub(super) fn fixture() -> UdpReloadFixture {
    UdpReloadFixture::new("mixed")
}

#[derive(Clone, Copy)]
pub(super) enum Extra {
    CandidateLog,
    ManagedRules,
}

impl Extra {
    pub(super) const fn name(self) -> &'static str {
        match self {
            Self::CandidateLog => "candidate.log",
            Self::ManagedRules => "managed-rules.txt",
        }
    }
}

pub(super) fn stop(
    host: CoreReloadHost,
    owner: UdpReloadFixture,
    extra: Option<Extra>,
) -> io::Result<()> {
    let (control, result) = host.shutdown_and_take_control();
    let report = result.expect("join supervisor").expect("active host");
    assert!(report.is_clean(), "{report:?}");
    drop((control, report));
    fs::remove_file(owner.log_path)?;
    if let Some(file) = extra {
        fs::remove_file(owner.dir.join(file.name()))?;
    }
    fs::remove_dir(owner.dir)
}

#[test]
fn mixed_directory_collision_does_not_reuse_a_previous_owner() {
    let parent = private_directory("collision");
    let existing = reserve_directory(&parent, "reserved", || 1).expect("initial directory");
    let marker = existing.join("retained");
    fs::write(&marker, b"existing").expect("retain state");
    let mut next = 0;
    let fresh = reserve_directory(&parent, "reserved", || {
        next += 1;
        next
    })
    .expect("independent owner");
    assert_ne!(fresh, existing);
    assert_eq!(fs::read(&marker).expect("original marker"), b"existing");
    fs::remove_dir(fresh).expect("release fresh directory");
    fs::remove_file(marker).expect("release initial marker");
    fs::remove_dir(existing).expect("release initial directory");
    fs::remove_dir(parent).expect("release private parent");
}
