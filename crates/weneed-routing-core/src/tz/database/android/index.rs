// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Android's "tzdata" concatenation format. Entries are sorted by ID, not
//! by payload offset. Link names may share an entire `TZif` range.

use std::io::{self, Read, Seek, SeekFrom};

const HEADER: usize = 24;
const NAME: usize = 40;
const ROW: usize = 52;
// Current Android packages have about 600 names. Limit index allocation
// separately from the archive size, even when the header is untrusted.
const MAX_ROWS: usize = 4096;
const MIN_TZIF_BYTES: u32 = 44;
type Row = [u8; ROW];

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub(super) struct Span {
    pub offset: u32,
    pub length: u32,
}

pub(super) struct Index {
    rows: Box<[Row]>,
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn number(bytes: &[u8]) -> u32 {
    u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}

fn span(row: &Row) -> Span {
    Span {
        offset: number(&row[40..44]),
        length: number(&row[44..48]),
    }
}

impl Index {
    pub fn read(input: &mut (impl Read + Seek), file_len: u64) -> io::Result<Self> {
        let mut header = [0; HEADER];
        input.read_exact(&mut header)?;
        if !header.starts_with(b"tzdata")
            || !header[6..11].iter().all(u8::is_ascii_alphanumeric)
            || header[11] != 0
        {
            return Err(invalid("invalid Android tzdata signature"));
        }
        let index = number(&header[12..16]);
        let data = number(&header[16..20]);
        let end = number(&header[20..24]);
        if u64::from(index) < HEADER as u64
            || index >= data
            || data >= end
            || u64::from(end) > file_len
        {
            return Err(invalid("invalid Android tzdata sections"));
        }
        let bytes = usize::try_from(data - index).map_err(|_| invalid("tzdata index too large"))?;
        if !bytes.is_multiple_of(ROW) || bytes / ROW > MAX_ROWS {
            return Err(invalid("invalid Android tzdata index length"));
        }
        if u64::from(index) != HEADER as u64 {
            input.seek(SeekFrom::Start(u64::from(index)))?;
        }
        let count = bytes / ROW;
        let mut rows = vec![[0; ROW]; count].into_boxed_slice();
        input.read_exact(rows.as_flattened_mut())?;
        validate(&mut rows, data, end)?;
        Ok(Self { rows })
    }

    pub fn find(&self, name: &str) -> Option<Span> {
        let mut key = [0; NAME];
        key.get_mut(..name.len())?.copy_from_slice(name.as_bytes());
        let index = self
            .rows
            .binary_search_by(|row| row[..NAME].cmp(&key))
            .ok()?;
        Some(span(&self.rows[index]))
    }
}

fn validate(rows: &mut [Row], data: u32, end: u32) -> io::Result<()> {
    let mut previous = None;
    let mut spans = Vec::with_capacity(rows.len());
    for row in rows {
        let id = &row[..NAME];
        let len = id.iter().position(|&b| b == 0).unwrap_or(NAME);
        if id[len..].iter().any(|&b| b != 0)
            || !std::str::from_utf8(&id[..len]).is_ok_and(super::super::is_safe_iana_zone_name)
            || previous.is_some_and(|last| last >= id)
        {
            return Err(invalid("invalid or unordered Android timezone ID"));
        }
        let entry = span(row);
        let offset = data
            .checked_add(entry.offset)
            .ok_or_else(|| invalid("tzdata offset overflow"))?;
        if entry.length < MIN_TZIF_BYTES
            || u64::from(entry.length) > super::super::MAX_ZONE_BYTES
            || offset
                .checked_add(entry.length)
                .is_none_or(|limit| limit > end)
        {
            return Err(invalid("Android TZif outside data section"));
        }
        // Retain absolute offsets in the same allocation. All numbers in
        // the index remain big-endian on every host.
        row[40..44].copy_from_slice(&offset.to_be_bytes());
        spans.push(Span {
            offset,
            length: entry.length,
        });
        previous = Some(&row[..NAME]);
    }
    spans.sort_unstable();
    if spans
        .windows(2)
        .any(|pair| pair[0] != pair[1] && pair[0].offset + pair[0].length > pair[1].offset)
    {
        return Err(invalid("overlapping Android TZif ranges"));
    }
    Ok(())
}
