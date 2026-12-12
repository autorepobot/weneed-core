// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::fmt;

/// An uncompressed resource record independent of DNS transaction offsets.
#[derive(Clone, Eq, PartialEq)]
pub struct DnsResourceRecord {
    pub owner: Box<[u8]>,
    pub kind: u16,
    pub class: u16,
    pub ttl: u32,
    pub rdata: Box<[u8]>,
}

impl fmt::Debug for DnsResourceRecord {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("DnsResourceRecord")
            .field("kind", &self.kind)
            .field("class", &self.class)
            .field("ttl", &self.ttl)
            .field("rdata_length", &self.rdata.len())
            .finish_non_exhaustive()
    }
}

impl DnsResourceRecord {
    /// Expands a configured wildcard owner to the current uncompressed question name.
    #[must_use]
    pub fn owner_for<'a>(&'a self, question: &'a [u8]) -> &'a [u8] {
        let Some(suffix) = self.owner.strip_prefix(&[1, b'*']) else {
            return &self.owner;
        };
        let mut rest = question;
        while let Some(&label) = rest.first().filter(|&&label| (1..=63).contains(&label)) {
            let Some(next) = rest.get(usize::from(label) + 1..) else {
                break;
            };
            if next.eq_ignore_ascii_case(suffix) {
                return question;
            }
            rest = next;
        }
        &self.owner
    }

    /// Compares a response record with a configured matcher, ignoring TTL.
    #[must_use]
    pub fn matches_record(&self, other: &Self) -> bool {
        self.kind == other.kind
            && self.class == other.class
            && self.owner.eq_ignore_ascii_case(&other.owner)
            && equal_rdata(self.kind, &self.rdata, &other.rdata)
    }
}

/// The three resource-record sections of a DNS response.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DnsRecordSection {
    Answer,
    Authority,
    Additional,
}

fn equal_rdata(kind: u16, left: &[u8], right: &[u8]) -> bool {
    if left == right {
        return true;
    }
    let Some((left_start, names)) = name_fields(kind, left) else {
        return false;
    };
    let Some((right_start, _)) = name_fields(kind, right) else {
        return false;
    };
    let Some((left_fields, mut left)) = left.split_at_checked(left_start) else {
        return false;
    };
    let Some((right_fields, mut right)) = right.split_at_checked(right_start) else {
        return false;
    };
    if left_fields != right_fields {
        return false;
    }
    for _ in 0..names {
        let Some((left_name, next_left)) = split_name(left) else {
            return false;
        };
        let Some((right_name, next_right)) = split_name(right) else {
            return false;
        };
        if !left_name.eq_ignore_ascii_case(right_name) {
            return false;
        }
        left = next_left;
        right = next_right;
    }
    left == right
}

fn name_fields(kind: u16, data: &[u8]) -> Option<(usize, usize)> {
    Some(match kind {
        2..=5 | 7..=9 | 12 | 39 | 47 => (0, 1),
        6 | 14 | 17 => (0, 2),
        15 | 18 | 21 | 36 | 64 | 65 => (2, 1),
        26 => (2, 2),
        24 | 46 => (18, 1),
        33 => (6, 1),
        35 => {
            let mut offset = 4;
            for _ in 0..3 {
                offset += 1 + usize::from(*data.get(offset)?);
            }
            (offset, 1)
        }
        _ => return None,
    })
}

fn split_name(data: &[u8]) -> Option<(&[u8], &[u8])> {
    let mut offset = 0;
    loop {
        let length = usize::from(*data.get(offset)?);
        if length == 0 {
            return data.split_at_checked(offset + 1);
        }
        if length > 63 || offset + length + 1 >= 255 {
            return None;
        }
        offset += length + 1;
    }
}
