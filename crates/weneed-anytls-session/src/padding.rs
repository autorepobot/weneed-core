// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::BTreeMap;

use aws_lc_rs::rand::{SecureRandom as _, SystemRandom as AwsSystemRandom};

use crate::md5::{lower_hex, md5};
use crate::{Command, Error, FrameHeader, RandomError, Result};

/// The byte-for-byte default scheme from the `AnyTLS` Go implementation.
pub const DEFAULT_PADDING_SCHEME: &str = "stop=8\n0=30-30\n1=100-400\n2=400-500,c,500-1000,c,500-1000,c,500-1000,c,500-1000\n3=9-9,500-1000\n4=500-1000\n5=500-1000\n6=500-1000\n7=500-1000";

/// Largest padding value representable by a `cmdWaste` data-length field.
pub const MAX_PADDING_LEN: usize = u16::MAX as usize;
/// Maximum value allowed for `stop=` in `AnyTLS` padding schemes.
pub const MAX_STOP: u64 = 256;
/// Maximum single padding range endpoint allowed on packet `>= 1`.
pub const MAX_PACKET_SIZE_RANGE: usize = 1_048_576;
/// Maximum serialized byte length allowed for `UpdatePaddingScheme` (`u16::MAX`).
pub const MAX_RAW_SCHEME_LEN: usize = u16::MAX as usize;
const MAX_WIRE_ACTIONS_PER_LINE: usize = 256;

/// A source of random words used to choose padding lengths.
pub trait RandomSource {
    /// Returns the next random word.
    ///
    /// # Errors
    ///
    /// Returns [`RandomError`] if the underlying random source fails.
    fn next_u64(&mut self) -> std::result::Result<u64, RandomError>;
}

impl<F> RandomSource for F
where
    F: FnMut() -> u64,
{
    fn next_u64(&mut self) -> std::result::Result<u64, RandomError> {
        Ok(self())
    }
}

/// Production random source backed by `aws-lc-rs`'s `SystemRandom`.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemRandom;

impl SystemRandom {
    /// Creates an operating-system random source.
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

impl RandomSource for SystemRandom {
    fn next_u64(&mut self) -> std::result::Result<u64, RandomError> {
        let mut bytes = [0_u8; 8];
        AwsSystemRandom::new()
            .fill(&mut bytes)
            .map_err(|_| RandomError)?;
        Ok(u64::from_le_bytes(bytes))
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Action {
    Check,
    Size { min: usize, max: usize },
}

/// A parsed padding scheme and its exact original bytes.
///
/// Parsing is transactional: malformed server updates never alter an existing
/// scheme. Reversed range endpoints are swapped, matching `AnyTLS` Go. Unlike Go,
/// malformed rules are rejected rather than silently skipped.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PaddingScheme {
    raw: Vec<u8>,
    md5: [u8; 16],
    md5_hex: String,
    stop: u64,
    entries: BTreeMap<u64, Vec<Action>>,
}

impl PaddingScheme {
    /// Parses and validates a scheme, preserving its exact bytes for MD5.
    ///
    /// Empty lines are ignored like Go's settings parser, while their original
    /// bytes still affect the MD5. Packet zero must contain exactly one size
    /// range because authentication padding cannot be fragmented.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid UTF-8, syntax, duplicates, missing `stop`,
    /// nonpositive sizes, or sizes that cannot fit in a `cmdWaste` frame.
    pub fn parse(raw: &[u8]) -> Result<Self> {
        parse_wire_scheme(raw, false)
    }

    /// Parses and strictly validates configured `paddingScheme` string lines.
    ///
    /// Line indices stored in [`Error::InvalidScheme::line`] are 0-based to align
    /// directly with JSON `paddingScheme[index]` paths.
    ///
    /// # Errors
    ///
    /// Returns an error for empty line arrays, control characters, duplicate keys,
    /// leading-zero decimals, reversed or out-of-range bounds, missing `stop`, or
    /// serialized byte length exceeding 65,535 bytes.
    pub fn parse_strict_lines<S: AsRef<str>>(lines: &[S]) -> Result<Self> {
        if lines.is_empty() {
            return Err(Error::EmptyScheme);
        }
        let mut stop = None;
        let mut entries = BTreeMap::new();
        let mut raw_len = 0usize;

        for (index, item) in lines.iter().enumerate() {
            let line = item.as_ref();
            if index > 0 {
                raw_len = raw_len.saturating_add(1);
            }
            raw_len = raw_len.saturating_add(line.len());
            if line.bytes().any(|b| b < 0x20 || b == 0x7f) {
                return Err(scheme_error(
                    index,
                    "padding scheme line cannot contain control characters",
                ));
            }
            let (key, value) = line
                .split_once('=')
                .ok_or_else(|| scheme_error(index, "missing '=' separator"))?;
            if key.is_empty() {
                return Err(scheme_error(index, "empty key"));
            }
            if key == "stop" {
                if stop.is_some() {
                    return Err(scheme_error(index, "duplicate stop rule"));
                }
                let parsed = parse_canonical_decimal(value, index, "invalid stop value")?;
                if parsed > MAX_STOP {
                    return Err(scheme_error(index, "stop exceeds maximum 256"));
                }
                stop = Some(parsed);
                continue;
            }
            let packet = parse_canonical_decimal(key, index, "rule key must be a packet number")?;
            let actions = parse_strict_actions(packet, value, index)?;
            if entries.insert(packet, actions).is_some() {
                return Err(scheme_error(index, "duplicate packet rule"));
            }
        }

        if raw_len > MAX_RAW_SCHEME_LEN {
            return Err(Error::SchemeTooLarge { len: raw_len });
        }
        let stop = stop.ok_or(Error::MissingSchemeStop)?;
        let joined = lines
            .iter()
            .map(AsRef::as_ref)
            .collect::<Vec<_>>()
            .join("\n");
        let raw = joined.into_bytes();
        let digest = md5(&raw);
        Ok(Self {
            raw,
            md5: digest,
            md5_hex: lower_hex(&digest),
            stop,
            entries,
        })
    }

    /// Parses and bounds-checks a server `UpdatePaddingScheme` wire payload.
    ///
    /// Empty lines and reversed endpoint pairs from third-party peers are accepted
    /// while preserving exact wire bytes for MD5, enforcing safety upper bounds on
    /// payload length, `stop`, packet ranges, and control characters.
    ///
    /// # Errors
    ///
    /// Returns an error if `raw` is empty, exceeds 65,535 bytes, is invalid UTF-8,
    /// contains control bytes other than `\n`, or violates wire safety bounds.
    pub fn from_wire_update(raw: &[u8]) -> Result<Self> {
        parse_wire_scheme(raw, true)
    }

    /// Parses the built-in `AnyTLS` default scheme.
    ///
    /// # Errors
    ///
    /// This returns a parse error if the built-in constant is ever changed to
    /// an invalid value.
    pub fn default_scheme() -> Result<Self> {
        Self::parse(DEFAULT_PADDING_SCHEME.as_bytes())
    }

    /// Atomically replaces this scheme with a valid bounded server update.
    ///
    /// # Errors
    ///
    /// Returns the validation error and leaves `self` unchanged if `raw` is invalid.
    pub fn update_from_server(&mut self, raw: &[u8]) -> Result<()> {
        let updated = Self::from_wire_update(raw)?;
        *self = updated;
        Ok(())
    }

    /// Exact bytes from which this scheme and its fingerprint were computed.
    #[must_use]
    pub fn raw_scheme(&self) -> &[u8] {
        &self.raw
    }

    /// Binary MD5 fingerprint used by the `AnyTLS` protocol.
    #[must_use]
    pub const fn md5(&self) -> &[u8; 16] {
        &self.md5
    }

    /// Lowercase hexadecimal MD5 for the client `padding-md5` setting.
    #[must_use]
    pub fn md5_hex(&self) -> &str {
        &self.md5_hex
    }

    /// The first packet number that bypasses session padding.
    #[must_use]
    pub const fn stop(&self) -> u64 {
        self.stop
    }

    /// Chooses the authentication padding length from packet-zero's first size.
    ///
    /// Returns zero if the scheme has no packet-zero rule.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Random`] if the injected random source fails.
    pub fn padding0_len<R: RandomSource>(&self, random: &mut R) -> Result<usize> {
        let Some(actions) = self.entries.get(&0) else {
            return Ok(0);
        };
        match actions.first().copied() {
            Some(Action::Size { min, max }) => random_size(min, max, random),
            Some(Action::Check) | None => Ok(0),
        }
    }

    /// Splits one already encoded session write into TLS plaintext chunks.
    ///
    /// `pkt` is the value after incrementing the per-connection write counter.
    /// Packet zero is rejected: authentication is written separately. For
    /// `pkt >= stop`, the input is returned unchanged as one chunk. The caller
    /// must concatenate each chunk's bytes exactly and perform one TLS write per
    /// chunk, in order.
    ///
    /// # Errors
    ///
    /// Returns [`Error::AuthenticationPacket`] for packet zero,
    /// [`Error::FrameDataTooLong`] if a waste length cannot be encoded, or
    /// [`Error::Random`] if the random source fails.
    pub fn tls_plaintext_chunks<R: RandomSource>(
        &self,
        pkt: u64,
        encoded_frames: &[u8],
        random: &mut R,
    ) -> Result<Vec<Vec<u8>>> {
        if pkt == 0 {
            return Err(Error::AuthenticationPacket);
        }
        if pkt >= self.stop {
            return Ok(vec![encoded_frames.to_vec()]);
        }

        let sizes = self
            .entries
            .get(&pkt)
            .map(|actions| generate_sizes(actions, random))
            .transpose()?
            .unwrap_or_default();
        let mut payload = encoded_frames;
        let mut chunks = Vec::new();

        for size in sizes {
            match size {
                GeneratedSize::Check => {
                    if payload.is_empty() {
                        break;
                    }
                }
                GeneratedSize::Size(size) => {
                    if payload.len() > size
                        && let Some((head, tail)) = payload.split_at_checked(size)
                    {
                        chunks.push(head.to_vec());
                        payload = tail;
                    } else if !payload.is_empty() {
                        let avail = size - payload.len();
                        let mut chunk = Vec::with_capacity(size);
                        chunk.extend_from_slice(payload);
                        if avail > crate::FRAME_HEADER_LEN {
                            append_waste_wire_bytes(&mut chunk, avail)?;
                        }
                        chunks.push(chunk);
                        payload = &[];
                    } else if size > MAX_PADDING_LEN {
                        let mut chunk = Vec::new();
                        let mut remaining = size;
                        while remaining > 0 {
                            let step = remaining.min(MAX_PADDING_LEN);
                            chunk.extend_from_slice(&waste_frame(step)?);
                            remaining -= step;
                        }
                        chunks.push(chunk);
                    } else {
                        chunks.push(waste_frame(size)?);
                    }
                }
            }
        }

        if !payload.is_empty() {
            chunks.push(payload.to_vec());
        }
        Ok(chunks)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum GeneratedSize {
    Check,
    Size(usize),
}

fn generate_sizes<R: RandomSource>(
    actions: &[Action],
    random: &mut R,
) -> Result<Vec<GeneratedSize>> {
    actions
        .iter()
        .map(|action| match *action {
            Action::Check => Ok(GeneratedSize::Check),
            Action::Size { min, max } => random_size(min, max, random).map(GeneratedSize::Size),
        })
        .collect()
}

fn random_size<R: RandomSource>(min: usize, max: usize, random: &mut R) -> Result<usize> {
    if min == max {
        return Ok(min);
    }
    let span = (max - min) as u64 + 1;
    // Accept a prefix whose length is divisible by `span`, rejecting only the
    // short suffix. This preserves uniform closed-interval `[min, max]` selection.
    let zone = u64::MAX - (u64::MAX % span);
    loop {
        let value = random.next_u64()?;
        if value < zone {
            let offset = usize::try_from(value % span).unwrap_or(0);
            return Ok(min + offset);
        }
    }
}

fn append_waste_wire_bytes(out: &mut Vec<u8>, mut wire_bytes: usize) -> Result<()> {
    let max_frame_wire = crate::FRAME_HEADER_LEN + MAX_PADDING_LEN;
    while wire_bytes > crate::FRAME_HEADER_LEN {
        let data_len = if wire_bytes <= max_frame_wire {
            wire_bytes - crate::FRAME_HEADER_LEN
        } else if wire_bytes - max_frame_wire <= crate::FRAME_HEADER_LEN {
            MAX_PADDING_LEN - crate::FRAME_HEADER_LEN
        } else {
            MAX_PADDING_LEN
        };
        out.extend_from_slice(&waste_frame(data_len)?);
        wire_bytes -= crate::FRAME_HEADER_LEN + data_len;
    }
    Ok(())
}

fn waste_frame(data_len: usize) -> Result<Vec<u8>> {
    let header = FrameHeader::for_data(Command::Waste, 0, data_len)?;
    let mut output = Vec::with_capacity(crate::FRAME_HEADER_LEN + data_len);
    output.extend_from_slice(&header.encode());
    output.resize(crate::FRAME_HEADER_LEN + data_len, 0);
    Ok(output)
}

fn parse_wire_scheme(raw: &[u8], wire_update: bool) -> Result<PaddingScheme> {
    if wire_update && raw.is_empty() {
        return Err(Error::EmptyScheme);
    }
    if raw.len() > MAX_RAW_SCHEME_LEN {
        return Err(Error::SchemeTooLarge { len: raw.len() });
    }
    let text = std::str::from_utf8(raw).map_err(|_| Error::InvalidUtf8 {
        context: "padding scheme",
    })?;
    if wire_update
        && text
            .bytes()
            .any(|b| (b < 0x20 && b != b'\n') || b == 0x7f)
    {
        return Err(scheme_error(1, "control character in padding scheme"));
    }
    let mut stop = None;
    let mut entries = BTreeMap::new();
    let lines = text.split('\n').collect::<Vec<_>>();

    for (index, line) in lines.iter().enumerate() {
        let line_number = index + 1;
        if line.is_empty() {
            // Go's StringMap parser ignores empty lines. Preserve the raw
            // bytes for MD5 even though they do not produce a rule.
            continue;
        }
        let (key, value) = line
            .split_once('=')
            .ok_or_else(|| scheme_error(line_number, "missing '=' separator"))?;
        if key.is_empty() {
            return Err(scheme_error(line_number, "empty key"));
        }
        if key == "stop" {
            if stop.is_some() {
                return Err(scheme_error(line_number, "duplicate stop rule"));
            }
            let parsed = parse_decimal(value, line_number, "invalid stop value")?;
            if wire_update && parsed > MAX_STOP {
                return Err(scheme_error(line_number, "stop exceeds maximum 256"));
            }
            stop = Some(parsed);
            continue;
        }

        let packet = parse_decimal(key, line_number, "rule key must be a packet number")?;
        let actions = parse_wire_actions(packet, value, line_number, wire_update)?;
        if entries.insert(packet, actions).is_some() {
            return Err(scheme_error(line_number, "duplicate packet rule"));
        }
    }

    let stop = stop.ok_or(Error::MissingSchemeStop)?;
    let digest = md5(raw);
    Ok(PaddingScheme {
        raw: raw.to_vec(),
        md5: digest,
        md5_hex: lower_hex(&digest),
        stop,
        entries,
    })
}

fn parse_wire_actions(packet: u64, value: &str, line: usize, wire_update: bool) -> Result<Vec<Action>> {
    if value.is_empty() {
        if wire_update && packet > 0 {
            return Ok(Vec::new());
        }
        return Err(scheme_error(line, "empty packet rule"));
    }
    let max_limit = if wire_update && packet > 0 {
        MAX_PACKET_SIZE_RANGE as u64
    } else {
        MAX_PADDING_LEN as u64
    };
    let mut actions = Vec::new();
    for item in value.split(',') {
        if wire_update && actions.len() >= MAX_WIRE_ACTIONS_PER_LINE {
            return Err(scheme_error(line, "too many padding actions in packet rule"));
        }
        if item == "c" {
            actions.push(Action::Check);
            continue;
        }
        let (min, max) = item
            .split_once('-')
            .ok_or_else(|| scheme_error(line, "expected 'c' or min-max"))?;
        if max.contains('-') {
            return Err(scheme_error(line, "size range has too many endpoints"));
        }
        let mut min = parse_decimal(min, line, "invalid range minimum")?;
        let mut max = parse_decimal(max, line, "invalid range maximum")?;
        if min > max {
            std::mem::swap(&mut min, &mut max);
        }
        if packet == 0 && min == 0 && max == 0 && wire_update {
            actions.push(Action::Size { min: 0, max: 0 });
            continue;
        }
        if min == 0 || max == 0 {
            return Err(scheme_error(line, "range endpoints must be positive"));
        }
        if min > max_limit || max > max_limit {
            return Err(scheme_error(
                line,
                "generated padding length exceeds safe scheme limit",
            ));
        }
        let min = usize::try_from(min)
            .map_err(|_| scheme_error(line, "generated padding length exceeds safe scheme limit"))?;
        let max = usize::try_from(max)
            .map_err(|_| scheme_error(line, "generated padding length exceeds safe scheme limit"))?;
        actions.push(Action::Size { min, max });
    }
    if packet == 0 && !matches!(actions.as_slice(), [Action::Size { .. }]) {
        return Err(scheme_error(
            line,
            "packet zero must have exactly one size range",
        ));
    }
    Ok(actions)
}

fn parse_strict_actions(packet: u64, value: &str, line: usize) -> Result<Vec<Action>> {
    if packet == 0 {
        if value.is_empty() || value.contains(',') || value == "c" {
            return Err(scheme_error(
                line,
                "packet zero must have exactly one min-max range without 'c'",
            ));
        }
        let (min_s, max_s) = value
            .split_once('-')
            .ok_or_else(|| scheme_error(line, "expected min-max range for packet zero"))?;
        if max_s.contains('-') {
            return Err(scheme_error(line, "size range has too many endpoints"));
        }
        let min = parse_canonical_decimal(min_s, line, "invalid packet zero minimum")?;
        let max = parse_canonical_decimal(max_s, line, "invalid packet zero maximum")?;
        if min > max {
            return Err(scheme_error(
                line,
                "padding range minimum must not exceed maximum",
            ));
        }
        if (min == 0 && max == 0) || (min >= 1 && max <= MAX_PADDING_LEN as u64) {
            let min = usize::try_from(min).map_err(|_| {
                scheme_error(line, "packet zero range must be 0-0 or within 1..=65535")
            })?;
            let max = usize::try_from(max).map_err(|_| {
                scheme_error(line, "packet zero range must be 0-0 or within 1..=65535")
            })?;
            return Ok(vec![Action::Size { min, max }]);
        }
        return Err(scheme_error(
            line,
            "packet zero range must be 0-0 or within 1..=65535",
        ));
    }

    if value.is_empty() {
        return Ok(Vec::new());
    }

    let mut actions = Vec::new();
    for item in value.split(',') {
        if item == "c" {
            actions.push(Action::Check);
            continue;
        }
        let (min_s, max_s) = item
            .split_once('-')
            .ok_or_else(|| scheme_error(line, "expected 'c' or min-max"))?;
        if max_s.contains('-') {
            return Err(scheme_error(line, "size range has too many endpoints"));
        }
        let min = parse_canonical_decimal(min_s, line, "invalid range minimum")?;
        let max = parse_canonical_decimal(max_s, line, "invalid range maximum")?;
        if min > max {
            return Err(scheme_error(
                line,
                "padding range minimum must not exceed maximum",
            ));
        }
        if min == 0 || max > MAX_PACKET_SIZE_RANGE as u64 {
            return Err(scheme_error(
                line,
                "packet padding range must satisfy 0 < min <= max <= 1048576",
            ));
        }
        let min = usize::try_from(min).map_err(|_| {
            scheme_error(line, "packet padding range must satisfy 0 < min <= max <= 1048576")
        })?;
        let max = usize::try_from(max).map_err(|_| {
            scheme_error(line, "packet padding range must satisfy 0 < min <= max <= 1048576")
        })?;
        actions.push(Action::Size { min, max });
    }
    Ok(actions)
}

fn parse_canonical_decimal(value: &str, line: usize, reason: &'static str) -> Result<u64> {
    if value.is_empty()
        || !value.bytes().all(|byte| byte.is_ascii_digit())
        || (value.len() > 1 && value.starts_with('0'))
    {
        return Err(scheme_error(line, reason));
    }
    value.parse().map_err(|_| scheme_error(line, reason))
}

fn parse_decimal(value: &str, line: usize, reason: &'static str) -> Result<u64> {
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(scheme_error(line, reason));
    }
    value.parse().map_err(|_| scheme_error(line, reason))
}

fn scheme_error(line: usize, reason: &'static str) -> Error {
    Error::InvalidScheme { line, reason }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;

    use super::*;
    use crate::{FRAME_HEADER_LEN, Settings};

    #[derive(Debug)]
    struct SequenceRandom {
        values: VecDeque<u64>,
        calls: usize,
    }

    impl SequenceRandom {
        fn new(values: impl IntoIterator<Item = u64>) -> Self {
            Self {
                values: values.into_iter().collect(),
                calls: 0,
            }
        }
    }

    impl RandomSource for SequenceRandom {
        fn next_u64(&mut self) -> std::result::Result<u64, RandomError> {
            self.calls += 1;
            self.values.pop_front().ok_or(RandomError)
        }
    }

    fn waste_len(chunk: &[u8], offset: usize) -> usize {
        let header = FrameHeader::decode(&chunk[offset..offset + FRAME_HEADER_LEN]).unwrap();
        assert_eq!(header.command, Command::Waste);
        assert_eq!(header.stream_id, 0);
        assert_eq!(
            chunk.len(),
            offset + FRAME_HEADER_LEN + usize::from(header.data_len)
        );
        assert!(
            chunk[offset + FRAME_HEADER_LEN..]
                .iter()
                .all(|byte| *byte == 0)
        );
        usize::from(header.data_len)
    }

    #[test]
    fn default_scheme_md5_matches_go_bytes() {
        let scheme = PaddingScheme::default_scheme().unwrap();
        assert_eq!(scheme.raw_scheme(), DEFAULT_PADDING_SCHEME.as_bytes());
        assert_eq!(scheme.raw_scheme().len(), 137);
        assert_eq!(scheme.md5_hex(), "75cff2ad89aadf5e257059ee571ebe11");
        assert_eq!(scheme.stop(), 8);
        assert_eq!(lower_hex(scheme.md5()), scheme.md5_hex());
        assert_eq!(scheme.padding0_len(&mut || 0).unwrap(), 30);

        let settings = Settings::new(DEFAULT_TEST_CLIENT, &scheme).unwrap();
        assert_eq!(settings.padding_md5, scheme.md5_hex());
    }

    const DEFAULT_TEST_CLIENT: &str = "weneed-test/1.0";

    #[test]
    fn default_packets_one_through_eight_match_go_layout() {
        let scheme = PaddingScheme::default_scheme().unwrap();
        let input = vec![0x5a; 60];
        let expected_lengths: &[&[usize]] = &[
            &[100],
            &[400],
            &[9, 500],
            &[500],
            &[500],
            &[500],
            &[500],
            &[60],
        ];

        for (index, expected) in expected_lengths.iter().enumerate() {
            let pkt = index as u64 + 1;
            let chunks = scheme.tls_plaintext_chunks(pkt, &input, &mut || 0).unwrap();
            let lengths = chunks.iter().map(Vec::len).collect::<Vec<_>>();
            assert_eq!(&lengths, expected, "pkt={pkt}");
        }

        let pkt1 = scheme.tls_plaintext_chunks(1, &input, &mut || 0).unwrap();
        assert_eq!(&pkt1[0][..60], &input);
        assert_eq!(waste_len(&pkt1[0], 60), 33);

        let pkt3 = scheme.tls_plaintext_chunks(3, &input, &mut || 0).unwrap();
        assert_eq!(&pkt3[0], &input[..9]);
        assert_eq!(&pkt3[1][..51], &input[9..]);
        assert_eq!(waste_len(&pkt3[1], 51), 442);

        let pkt8 = scheme.tls_plaintext_chunks(8, &input, &mut || 0).unwrap();
        assert_eq!(pkt8, vec![input]);
    }

    #[test]
    fn packet_zero_is_not_session_padding() {
        let scheme = PaddingScheme::default_scheme().unwrap();
        assert_eq!(
            scheme.tls_plaintext_chunks(0, b"authentication", &mut || 0),
            Err(Error::AuthenticationPacket)
        );
    }

    #[test]
    fn check_mark_stops_only_after_payload_is_exhausted() {
        let scheme = PaddingScheme::default_scheme().unwrap();
        let chunks = scheme
            .tls_plaintext_chunks(2, &[0x11; 60], &mut || 0)
            .unwrap();
        assert_eq!(chunks.len(), 1);
        assert_eq!(chunks[0].len(), 400);
        assert_eq!(waste_len(&chunks[0], 60), 333);

        // A 400-byte payload fills the first size exactly. The following `c`
        // observes no payload and suppresses all four 500-byte actions.
        let exact = scheme
            .tls_plaintext_chunks(2, &[0x22; 400], &mut || 0)
            .unwrap();
        assert_eq!(exact, vec![vec![0x22; 400]]);
    }

    #[test]
    fn pure_padding_is_a_waste_frame() {
        let scheme = PaddingScheme::default_scheme().unwrap();
        let chunks = scheme.tls_plaintext_chunks(1, &[], &mut || 0).unwrap();
        assert_eq!(chunks.len(), 1);
        assert_eq!(chunks[0].len(), FRAME_HEADER_LEN + 100);
        assert_eq!(waste_len(&chunks[0], 0), 100);
    }

    #[test]
    fn remaining_payload_is_sent_directly() {
        let scheme = PaddingScheme::parse(b"0=1-1\nstop=3\n1=5-5").unwrap();
        let input = b"abcdefghijkl";
        let chunks = scheme.tls_plaintext_chunks(1, input, &mut || 0).unwrap();
        assert_eq!(chunks, vec![b"abcde".to_vec(), b"fghijkl".to_vec()]);

        let no_rule = PaddingScheme::parse(b"0=1-1\nstop=3").unwrap();
        assert_eq!(
            no_rule.tls_plaintext_chunks(1, input, &mut || 0).unwrap(),
            vec![input.to_vec()]
        );
        assert_eq!(
            no_rule.tls_plaintext_chunks(3, input, &mut || 0).unwrap(),
            vec![input.to_vec()]
        );
    }

    #[test]
    fn fixed_range_does_not_call_random_and_closed_range_includes_max() {
        let fixed = PaddingScheme::parse(b"stop=2\n0=30-30\n1=40-40").unwrap();
        let mut random = SequenceRandom::new([]);
        let chunks = fixed.tls_plaintext_chunks(1, b"x", &mut random).unwrap();
        assert_eq!(chunks[0].len(), 40);
        assert_eq!(random.calls, 0);

        let ranged = PaddingScheme::parse(b"stop=2\n0=30-30\n1=10-12").unwrap();
        for (draw, expected) in [(0, 10), (1, 11), (2, 12)] {
            let chunks = ranged.tls_plaintext_chunks(1, &[], &mut || draw).unwrap();
            assert_eq!(waste_len(&chunks[0], 0), expected);
        }
    }

    #[test]
    fn random_selection_rejects_modulo_bias_suffix() {
        // For closed span four (10..=13), u64::MAX - 2..=u64::MAX are rejected.
        let scheme = PaddingScheme::parse(b"stop=2\n0=30-30\n1=10-13").unwrap();
        let mut random = SequenceRandom::new([u64::MAX, 5]);
        let chunks = scheme.tls_plaintext_chunks(1, &[], &mut random).unwrap();
        assert_eq!(waste_len(&chunks[0], 0), 11);
        assert_eq!(random.calls, 2);
    }

    #[test]
    fn reversed_ranges_match_go_and_stop_bypasses_random() {
        let scheme = PaddingScheme::parse(b"0=30-30\nstop=2\n1=12-10").unwrap();
        let chunks = scheme.tls_plaintext_chunks(1, &[], &mut || 0).unwrap();
        assert_eq!(waste_len(&chunks[0], 0), 10);

        let mut random = SequenceRandom::new([]);
        assert_eq!(
            scheme.tls_plaintext_chunks(2, b"raw", &mut random).unwrap(),
            vec![b"raw".to_vec()]
        );
        assert_eq!(random.calls, 0);
    }

    #[test]
    fn server_update_changes_raw_md5_and_is_transactional() {
        let mut scheme = PaddingScheme::default_scheme().unwrap();
        let original = scheme.clone();
        let raw = b"0=40-40\n1=20-20\nstop=2";
        scheme.update_from_server(raw).unwrap();
        assert_eq!(scheme.raw_scheme(), raw);
        assert_ne!(scheme.md5(), original.md5());
        assert_eq!(scheme.padding0_len(&mut || 0).unwrap(), 40);
        assert_eq!(scheme.stop(), 2);

        let updated = scheme.clone();
        assert!(scheme.update_from_server(b"not a scheme").is_err());
        assert_eq!(scheme, updated);
    }

    #[test]
    fn empty_lines_are_ignored_without_normalizing_md5_bytes() {
        let compact = PaddingScheme::parse(b"stop=8\n0=30-30\n1=100-400").unwrap();
        let spaced = PaddingScheme::parse(b"stop=8\n\n0=30-30\n1=100-400\n\n").unwrap();
        assert_eq!(spaced.stop(), compact.stop());
        assert_eq!(spaced.padding0_len(&mut || 0).unwrap(), 30);
        assert_eq!(
            spaced.tls_plaintext_chunks(1, b"x", &mut || 0).unwrap(),
            compact.tls_plaintext_chunks(1, b"x", &mut || 0).unwrap()
        );
        assert_ne!(spaced.md5(), compact.md5());
        assert_eq!(spaced.raw_scheme(), b"stop=8\n\n0=30-30\n1=100-400\n\n");
    }

    #[test]
    fn malformed_schemes_are_errors_not_panics() {
        let invalid: &[&[u8]] = &[
            b"",
            b"0=30-30",
            b"stop=x\n0=30-30",
            b"stop=8\n0=c",
            b"stop=8\n0=1-1,c",
            b"stop=8\n0=30-30\n1=",
            b"stop=8\n0=30-30\n1=0-2",
            b"stop=8\n0=30-30\n1=1-2-3",
            b"stop=8\n0=30-30\n1=65536-65536",
            b"stop=8\nstop=9\n0=30-30",
            b"stop=8\n0=30-30\n1=1-1\n1=2-2",
            b"stop=8\n0=30-30\nunknown=1-1",
            &[0xff, 0xfe],
        ];
        for raw in invalid {
            assert!(
                matches!(
                    PaddingScheme::parse(raw),
                    Err(Error::InvalidScheme { .. }
                        | Error::MissingSchemeStop
                        | Error::InvalidUtf8 { .. })
                ),
                "{}",
                String::from_utf8_lossy(raw)
            );
        }
    }

    #[test]
    fn maximum_waste_length_is_accepted_and_oversized_chunks_split() {
        let scheme = PaddingScheme::parse(b"stop=2\n0=30-30\n1=65535-65535").unwrap();
        let chunks = scheme.tls_plaintext_chunks(1, &[], &mut || 0).unwrap();
        assert_eq!(chunks[0].len(), FRAME_HEADER_LEN + MAX_PADDING_LEN);
        assert_eq!(waste_len(&chunks[0], 0), MAX_PADDING_LEN);

        let large = PaddingScheme::parse_strict_lines(&[
            "stop=3",
            "0=0-0",
            "1=140000-140000",
            "2=",
        ])
        .unwrap();
        assert_eq!(large.padding0_len(&mut || 0).unwrap(), 0);
        // Empty packet rule passes payload through unpadded.
        assert_eq!(
            large.tls_plaintext_chunks(2, b"hello", &mut || 0).unwrap(),
            vec![b"hello".to_vec()]
        );
        // With payload: multiple Waste frames sum exactly to target chunk size.
        let padded = large.tls_plaintext_chunks(1, b"abc", &mut || 0).unwrap();
        assert_eq!(padded.len(), 1);
        assert_eq!(padded[0].len(), 140_000);
        // Pure waste > 65535 emits multiple valid Waste frames.
        let pure = large.tls_plaintext_chunks(1, &[], &mut || 0).unwrap();
        assert_eq!(pure.len(), 1);
        let mut offset = 0usize;
        let mut data_total = 0usize;
        while offset < pure[0].len() {
            let hdr = FrameHeader::decode(&pure[0][offset..offset + FRAME_HEADER_LEN]).unwrap();
            assert_eq!(hdr.command, Command::Waste);
            data_total += usize::from(hdr.data_len);
            offset += FRAME_HEADER_LEN + usize::from(hdr.data_len);
        }
        assert_eq!(offset, pure[0].len());
        assert_eq!(data_total, 140_000);
    }

    #[test]
    fn strict_padding_scheme_rejects_invalid_lines_and_matches_default_md5() {
        let default_lines = DEFAULT_PADDING_SCHEME.split('\n').collect::<Vec<_>>();
        let strict = PaddingScheme::parse_strict_lines(&default_lines).unwrap();
        assert_eq!(strict.md5_hex(), "75cff2ad89aadf5e257059ee571ebe11");

        let bad_cases: &[&[&str]] = &[
            &[],
            &["0=30-30"],
            &["stop=257", "0=30-30"],
            &["stop=02", "0=30-30"],
            &["stop=2", "0=00-0"],
            &["stop=2", "0=30-20"],
            &["stop=2", "0=c"],
            &["stop=2", "0=65536-65536"],
            &["stop=2", "0=0-0", "1=20-10"],
            &["stop=2", "0=0-0", "1=0-10"],
            &["stop=2", "0=0-0", "1=1-1048577"],
            &["stop=2\r", "0=0-0"],
        ];
        for lines in bad_cases {
            assert!(
                PaddingScheme::parse_strict_lines(lines).is_err(),
                "{lines:?}"
            );
        }

        // Wire update safely accepts Mihomo empty lines/trailing newline and rejects huge bounds.
        let mut scheme = PaddingScheme::default_scheme().unwrap();
        assert!(scheme.update_from_server(b"stop=2\n0=0-0\n1=\n").is_ok());
        assert!(scheme.update_from_server(b"stop=257\n0=0-0").is_err());
        assert!(scheme.update_from_server(b"stop=2\n0=0-0\n1=1-1048577").is_err());
    }
}
