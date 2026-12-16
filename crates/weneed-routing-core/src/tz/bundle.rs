// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! The frozen database is a sorted, big-endian index over deduplicated `TZif` files.
//! Each entry contains the start and length of its ASCII name and its `TZif` data.
const DATA: &[u8] = include_bytes!("../../data/tzdb.bin");
const HEADER: usize = 8;
const ENTRY: usize = 16;

fn number(bytes: &[u8]) -> Option<usize> {
    usize::try_from(u32::from_be_bytes(bytes.try_into().ok()?)).ok()
}

fn field(entry: &[u8]) -> Option<&'static [u8]> {
    let start = number(entry.get(..4)?)?;
    let size = number(entry.get(4..8)?)?;
    DATA.get(start..start.checked_add(size)?)
}

fn entries() -> Option<&'static [[u8; ENTRY]]> {
    let count = number(DATA.strip_prefix(b"TZDB")?.get(..4)?)?;
    DATA.get(HEADER..)?.as_chunks::<ENTRY>().0.get(..count)
}

pub(super) fn lookup(name: &str) -> Option<&'static [u8]> {
    let table = entries()?;
    let index = table
        .binary_search_by(|entry| field(entry).cmp(&Some(name.as_bytes())))
        .ok()?;
    field(&table.get(index)?[8..])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tz::tzif::TzifZone;

    #[test]
    fn every_frozen_zone_is_ordered_and_decodable() {
        let mut previous = "";
        let table = entries().expect("timezone index");
        assert!(table.len() >= 597);
        for entry in table {
            let name = std::str::from_utf8(field(entry).expect("zone name")).expect("ASCII name");
            assert!(previous < name, "{previous} before {name}");
            previous = name;
            let zone = TzifZone::parse(lookup(name).expect("indexed data"))
                .unwrap_or_else(|err| panic!("{name}: {err}"));
            assert!(zone.offset_secs_at(1_797_413_400).is_some(), "{name}");
        }
    }
}
