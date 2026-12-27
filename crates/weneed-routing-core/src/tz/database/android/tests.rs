// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::{Archive, Catalog, index::Index, select, sources};
use crate::tz::{TimeZoneDatabase, bundle};
use std::fs;
use std::io::{self, Cursor};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

mod generation;
mod layout;
mod validation;

const EAST: &str = "Asia/Tokyo";
const WEST: &str = "America/New_York";
const SAMPLE: i64 = 1_782_864_000;
const RIGHT: &[u8] = include_bytes!("../../../../data/fixtures/new_york_right_2025b.tzif");
const FACTORY: &[u8] = include_bytes!("../../../../data/fixtures/factory_2026f.tzif");

struct Fixture(PathBuf);

impl Fixture {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let root = std::env::temp_dir().join(format!(
            "weneed-android-tzdata-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&root).expect("exclusive Android timezone fixture");
        Self(root)
    }

    fn write(&self, name: &str, bytes: &[u8]) -> PathBuf {
        let file = self.0.join(name);
        fs::write(&file, bytes).expect("write timezone fixture");
        file
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        if let Err(e) = fs::remove_dir_all(&self.0)
            && !std::thread::panicking()
        {
            panic!("cannot retire Android timezone fixture: {e}");
        }
    }
}

fn database(paths: Vec<PathBuf>) -> TimeZoneDatabase {
    let mut db = TimeZoneDatabase::new(None);
    db.android = Some(Catalog {
        // Tests must not consult an unrelated host /usr/share/zoneinfo.
        loose_roots: std::sync::OnceLock::from(Vec::new()),
        paths: Some(paths),
        ..Catalog::default()
    });
    db
}

fn zone(name: &str) -> &'static [u8] {
    bundle::lookup(name).expect("embedded zone")
}

fn write_number(bytes: &mut [u8], at: usize, n: usize) {
    bytes[at..at + 4].copy_from_slice(&u32::try_from(n).expect("sample offset").to_be_bytes());
}

// Each entry refers to a payload by index. Aliases may share an index.
fn archive(entries: &[(&str, usize)], payloads: &[&[u8]]) -> Vec<u8> {
    let start = 24 + entries.len() * 52;
    let mut data = b"tzdata2026f\0".to_vec();
    data.resize(start, 0);
    write_number(&mut data, 12, 24);
    write_number(&mut data, 16, start);
    let mut offsets = Vec::new();
    for payload in payloads {
        offsets.push(data.len() - start);
        data.extend_from_slice(payload);
    }
    let end = data.len();
    write_number(&mut data, 20, end);
    for (n, &(id, which)) in entries.iter().enumerate() {
        let row = 24 + n * 52;
        assert!(id.len() <= 40);
        data[row..row + id.len()].copy_from_slice(id.as_bytes());
        write_number(&mut data, row + 40, offsets[which]);
        write_number(&mut data, row + 44, payloads[which].len());
    }
    data
}

fn single(name: &str) -> Vec<u8> {
    archive(&[("Test/Zone", 0)], &[zone(name)])
}
