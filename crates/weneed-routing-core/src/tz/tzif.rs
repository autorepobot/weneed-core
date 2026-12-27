// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! RFC 9636 `TZif` decoding. Keep v1, an empty footer and a rule distinct.
use super::leap::{self, Coverage};
use super::posix::{ParsedRule, PosixTzRule, TransitionHours};

type LocalType<'a> = (i32, bool, &'a [u8]);

#[derive(Clone, Debug, Eq, PartialEq)]
enum Footer {
    Legacy,
    Empty,
    Rule(PosixTzRule),
}

impl Footer {
    fn parse(version: u8, data: &[u8], last: Option<(i64, LocalType<'_>)>) -> Result<Self, String> {
        if version == 0 {
            return Ok(Self::Legacy);
        }
        let inner = data
            .strip_prefix(b"\n")
            .and_then(|rest| rest.strip_suffix(b"\n"))
            .ok_or("missing or malformed TZif footer")?;
        if inner.is_empty() {
            return Ok(Self::Empty);
        }
        let text = std::str::from_utf8(inner).map_err(|_| "non-UTF8 TZif footer")?;
        let hours = if version == b'2' {
            TransitionHours::Posix
        } else {
            TransitionHours::Extended
        };
        let parsed =
            ParsedRule::parse(text, hours).map_err(|err| format!("bad TZif footer: {err}"))?;
        // RFC 9636 section 3.3 compares the full time type at the last
        // transition itself, after converting UNIX leap time to POSIX time.
        if let Some((posix, expected)) = last
            && parsed.type_at(posix) != expected
        {
            return Err("TZif footer disagrees with the last transition type".into());
        }
        Ok(Self::Rule(parsed.rule))
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct TzifZone {
    transitions: Vec<i64>,
    transition_types: Vec<u8>,
    offsets: Vec<Option<i32>>,
    coverage: Coverage,
    footer: Footer,
}

impl TzifZone {
    pub(super) fn parse(data: &[u8]) -> Result<Self, String> {
        let (header, cursor) = parse_tzif_header(data, 0)?;
        let wide = header.version != 0;
        let (selected, start) = if wide {
            let next = cursor
                .checked_add(tzif_body_len(&header, false)?)
                .ok_or("TZif compatibility block overflow")?;
            let (second, start) = parse_tzif_header(data, next)?;
            if second.version != header.version {
                return Err("inconsistent TZif header versions".into());
            }
            (second, start)
        } else {
            (header, cursor)
        };
        let end = start
            .checked_add(tzif_body_len(&selected, wide)?)
            .filter(|&end| end <= data.len())
            .ok_or("truncated TZif body")?;
        parse_body(&data[start..end], &selected, &data[end..])
    }

    pub(super) fn partial(&self) -> bool {
        self.coverage != Coverage::default()
    }

    pub(super) fn covers(&self, posix: i64) -> bool {
        self.coverage.start.is_none_or(|start| posix >= start)
            && self.coverage.end.is_none_or(|end| posix < end)
    }

    pub(super) fn offset_secs_at(&self, posix: i64) -> Option<i32> {
        if !self.covers(posix) {
            return None;
        }
        self.offset_in_coverage(posix)
    }

    // Used only for an unbounded zone or after selecting a covering table.
    pub(super) fn offset_in_coverage(&self, posix: i64) -> Option<i32> {
        let index = self.transitions.partition_point(|&time| time <= posix);
        if index == self.transitions.len()
            && let Footer::Rule(rule) = &self.footer
        {
            return rule.tzif_offset_at(posix);
        }
        // With transitions, type zero applies strictly before the first.
        let kind = index
            .checked_sub(1)
            .map_or(0, |i| usize::from(self.transition_types[i]));
        self.offsets[kind]
    }
}

struct TzifHeader {
    version: u8,
    isut_cnt: usize,
    isstd_cnt: usize,
    leap_cnt: usize,
    time_cnt: usize,
    type_cnt: usize,
    char_cnt: usize,
}

fn parse_tzif_header(data: &[u8], offset: usize) -> Result<(TzifHeader, usize), String> {
    let hdr: &[u8; 44] = data
        .get(offset..offset.saturating_add(44))
        .and_then(|s| s.try_into().ok())
        .ok_or_else(|| "TZif header shorter than 44 bytes".to_owned())?;
    if &hdr[..4] != b"TZif" {
        return Err("missing TZif magic header".to_owned());
    }
    let version = hdr[4];
    if !matches!(version, 0 | b'2' | b'3' | b'4') {
        return Err(format!("unsupported TZif version byte 0x{version:02x}"));
    }

    let read_u32 = |idx: usize| -> Result<usize, String> {
        let start = 20 + idx * 4;
        let bytes: [u8; 4] = hdr
            .get(start..start + 4)
            .and_then(|s| s.try_into().ok())
            .ok_or_else(|| "bad header slice".to_owned())?;
        let val = u32::from_be_bytes(bytes);
        usize::try_from(val).map_err(|_| "count overflows usize".to_owned())
    };

    let isut_cnt = read_u32(0)?;
    let isstd_cnt = read_u32(1)?;
    let leap_cnt = read_u32(2)?;
    let time_cnt = read_u32(3)?;
    let type_cnt = read_u32(4)?;
    let char_cnt = read_u32(5)?;

    if type_cnt == 0
        || time_cnt > 65_536
        || type_cnt > 256
        || leap_cnt > 4096
        || char_cnt == 0
        || char_cnt > 65_536
        || (isstd_cnt != 0 && isstd_cnt != type_cnt)
        || (isut_cnt != 0 && isut_cnt != type_cnt)
    {
        return Err("TZif header counts out of bounds".to_owned());
    }

    Ok((
        TzifHeader {
            version,
            isut_cnt,
            isstd_cnt,
            leap_cnt,
            time_cnt,
            type_cnt,
            char_cnt,
        },
        offset + 44,
    ))
}

fn tzif_body_len(hdr: &TzifHeader, is_v2: bool) -> Result<usize, String> {
    let time_bytes = if is_v2 { 8 } else { 4 };
    let leap_bytes = if is_v2 { 12 } else { 8 };
    hdr.time_cnt
        .checked_mul(time_bytes + 1)
        .and_then(|v| v.checked_add(hdr.type_cnt * 6))
        .and_then(|v| v.checked_add(hdr.char_cnt))
        .and_then(|v| v.checked_add(hdr.leap_cnt * leap_bytes))
        .and_then(|v| v.checked_add(hdr.isstd_cnt))
        .and_then(|v| v.checked_add(hdr.isut_cnt))
        .ok_or_else(|| "TZif section length overflow".to_owned())
}

pub(super) fn decode_time(bytes: &[u8]) -> Result<i64, String> {
    if let Ok(value) = <[u8; 8]>::try_from(bytes) {
        Ok(i64::from_be_bytes(value))
    } else {
        Ok(i64::from(i32::from_be_bytes(
            bytes.try_into().map_err(|_| "bad TZif time")?,
        )))
    }
}

// Section lengths were checked against the input before slicing, and the
// header limits keep individual section products representable on 32-bit.
fn parse_body(data: &[u8], hdr: &TzifHeader, tail: &[u8]) -> Result<TzifZone, String> {
    let wide = hdr.version != 0;
    let width = if wide { 8 } else { 4 };
    let (times, rest) = data.split_at(hdr.time_cnt * width);
    let (kinds, rest) = rest.split_at(hdr.time_cnt);
    let (entries, rest) = rest.split_at(hdr.type_cnt * 6);
    let (names, rest) = rest.split_at(hdr.char_cnt);
    let (leaps, indicators) = rest.split_at(hdr.leap_cnt * (width + 4));
    if indicators.iter().any(|&flag| flag > 1) {
        return Err("invalid TZif indicator".into());
    }
    let (standard, ut) = indicators.split_at(hdr.isstd_cnt);
    if ut
        .iter()
        .enumerate()
        .any(|(i, &flag)| flag == 1 && standard.get(i) != Some(&1))
    {
        return Err("TZif UT indicator requires a standard-time indicator".into());
    }
    let mut transitions = times
        .chunks_exact(width)
        .map(decode_time)
        .collect::<Result<Vec<_>, _>>()?;
    if transitions.windows(2).any(|pair| pair[0] >= pair[1]) {
        return Err("unordered TZif transitions".into());
    }
    if kinds.iter().any(|&kind| usize::from(kind) >= hdr.type_cnt) {
        return Err("TZif transition type index out of range".into());
    }
    let mut coverage = leap::normalize(&mut transitions, hdr.version, leaps, wide)?;
    let mut offsets = Vec::with_capacity(hdr.type_cnt);
    let mut last_type = None;
    for (index, entry) in entries.as_chunks::<6>().0.iter().enumerate() {
        let seconds = i32::from_be_bytes([entry[0], entry[1], entry[2], entry[3]]);
        if seconds == i32::MIN || entry[4] > 1 {
            return Err("invalid TZif offset or daylight indicator".into());
        }
        let name = names
            .get(usize::from(entry[5])..)
            .ok_or("invalid TZif designation index")?;
        let end = name
            .iter()
            .position(|&b| b == 0)
            .ok_or("unterminated TZif designation")?;
        let designation = &name[..end];
        if kinds.last().is_some_and(|&kind| usize::from(kind) == index) {
            last_type = Some((seconds, entry[4] == 1, designation));
        }
        offsets.push((designation != b"-00").then_some(seconds));
    }
    let footer = Footer::parse(
        hdr.version,
        tail,
        transitions.last().copied().zip(last_type),
    )?;
    // RFC 9636 section 6.1 marks the start of a truncated file with a
    // placeholder before its first transition. An explicit unknown type
    // elsewhere (including Factory with no transitions) is authoritative.
    if wide
        && offsets[0].is_none()
        && let Some(&first) = transitions.first()
    {
        coverage.start = Some(coverage.start.map_or(first, |start| start.max(first)));
    }
    if matches!(footer, Footer::Empty)
        && let Some(&last) = transitions.last()
    {
        coverage.end = Some(coverage.end.map_or(last, |end| end.min(last)));
    }
    Ok(TzifZone {
        transitions,
        transition_types: kinds.to_vec(),
        offsets,
        coverage,
        footer,
    })
}
