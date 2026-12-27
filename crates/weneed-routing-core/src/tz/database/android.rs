// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Lazily select one Android archive per configuration compile or local
//! refresh. Only immutable, decoded zones survive the database.

mod archive;
mod index;
mod sources;

#[cfg(test)]
mod tests;

use super::CompiledTimeZone;
use archive::Archive;
use index::Span;
use std::collections::HashMap;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

#[derive(Default)]
pub(super) struct Catalog {
    loose_roots: OnceLock<Vec<&'static str>>,
    selection: OnceLock<io::Result<Option<Archive>>>,
    by_payload: HashMap<Span, Arc<CompiledTimeZone>>,
    #[cfg(test)]
    paths: Option<Vec<PathBuf>>,
}

impl std::fmt::Debug for Catalog {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Catalog")
            .field("initialized", &self.selection.get().is_some())
            .field("cached_payloads", &self.by_payload.len())
            .finish_non_exhaustive()
    }
}

impl Catalog {
    // Android normally has no loose zoneinfo directories. Probe those
    // optional roots once per generation, preserving the Unix search order.
    // Explicit TZDIR is checked separately and never filtered here.
    pub(super) fn loose_roots(&self) -> &[&'static str] {
        self.loose_roots.get_or_init(|| {
            super::ROOTS
                .iter()
                .copied()
                .filter(|root| Path::new(root).is_dir())
                .collect()
        })
    }

    fn record(&self, name: &str) -> Result<(&Archive, Span), String> {
        let selected = self.selection.get_or_init(|| {
            #[cfg(test)]
            if let Some(paths) = &self.paths {
                return select(paths.clone(), Archive::open);
            }
            #[cfg(target_os = "android")]
            let paths = sources::device_paths();
            #[cfg(not(target_os = "android"))]
            let paths = Vec::new();
            select(paths, Archive::open)
        });
        let archive = selected
            .as_ref()
            .map_err(|e| format!("Android timezone archive: {e}"))?;
        // Bionic does not search an older system database when the selected
        // archive lacks an ID. The embedded snapshot can still supply it.
        archive
            .as_ref()
            .and_then(|file| file.find(name).map(|span| (file, span)))
            .ok_or_else(|| format!("unknown IANA timezone {name:?}"))
    }

    pub(super) fn named(&mut self, name: &str) -> Result<Arc<CompiledTimeZone>, String> {
        let (file, span) = self.record(name)?;
        if let Some(zone) = self.by_payload.get(&span) {
            return zone.for_alias(name);
        }
        let zone = Arc::new(decode(file, span, name)?);
        self.by_payload.insert(span, Arc::clone(&zone));
        Ok(zone)
    }

    pub(super) fn host(&self, name: &str) -> Result<CompiledTimeZone, String> {
        let (file, span) = self.record(name)?;
        decode(file, span, name)
    }
}

fn decode(file: &Archive, span: Span, name: &str) -> Result<CompiledTimeZone, String> {
    let bytes = file
        .read(span)
        .map_err(|e| format!("cannot read Android TZif: {e}"))?;
    CompiledTimeZone::from_tzif(&bytes, Some(name))
}

fn select(
    paths: Vec<PathBuf>,
    mut open: impl FnMut(&Path) -> io::Result<Archive>,
) -> io::Result<Option<Archive>> {
    let mut failure = None;
    for path in paths {
        match open(&path) {
            Ok(file) => return Ok(Some(file)),
            Err(e) if super::absent(&e) => {}
            Err(e) => {
                if failure.is_none() {
                    failure = Some(e);
                }
            }
        }
    }
    failure.map_or(Ok(None), Err)
}
