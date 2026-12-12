// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::fmt;

use crate::WireError;

pub(crate) const MAX_ADDONS_LEN: usize = u8::MAX as usize;
const MAX_GROUP_DEPTH: usize = MAX_ADDONS_LEN / 2;

/// VLESS header addons carried in the one-byte-length protobuf envelope.
#[derive(Clone, Default, Eq, PartialEq)]
pub struct HeaderAddons {
    /// Optional flow name, notably `xtls-rprx-vision`.
    pub flow: String,
    /// Optional flow seed.
    pub seed: Vec<u8>,
}

impl fmt::Debug for HeaderAddons {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("HeaderAddons")
            .field("flow", &self.flow)
            .field("seed_len", &self.seed.len())
            .finish()
    }
}

pub(crate) fn encode(addons: &HeaderAddons) -> Result<Vec<u8>, WireError> {
    if addons.flow != crate::VISION_FLOW {
        return Ok(Vec::new());
    }

    let flow_len = encoded_bytes_field_len(addons.flow.len())?;
    let seed_len = if addons.seed.is_empty() {
        0
    } else {
        encoded_bytes_field_len(addons.seed.len())?
    };
    let encoded_len = flow_len
        .checked_add(seed_len)
        .ok_or(WireError::AddonsTooLong(usize::MAX))?;
    if encoded_len > MAX_ADDONS_LEN {
        return Err(WireError::AddonsTooLong(encoded_len));
    }

    let mut output = Vec::new();
    output
        .try_reserve_exact(encoded_len)
        .map_err(|_| WireError::AllocationFailed)?;
    output.push(0x0a);
    put_varint(addons.flow.len() as u64, &mut output);
    output.extend_from_slice(addons.flow.as_bytes());
    if !addons.seed.is_empty() {
        output.push(0x12);
        put_varint(addons.seed.len() as u64, &mut output);
        output.extend_from_slice(&addons.seed);
    }
    debug_assert_eq!(output.len(), encoded_len);
    Ok(output)
}

pub(crate) fn decode(input: &[u8]) -> Result<HeaderAddons, WireError> {
    let mut addons = HeaderAddons::default();
    let mut position = 0;
    while position < input.len() {
        let key = read_varint(input, &mut position)?;
        let field = key >> 3;
        let wire_type = (key & 0x07) as u8;
        if !valid_field_number(field) {
            return Err(WireError::MalformedProtobuf);
        }
        match (field, wire_type) {
            (1, 2) => {
                let bytes = read_length_delimited(input, &mut position)?;
                let value = std::str::from_utf8(bytes).map_err(|_| WireError::InvalidUtf8)?;
                let mut flow = String::new();
                flow.try_reserve_exact(value.len())
                    .map_err(|_| WireError::AllocationFailed)?;
                flow.push_str(value);
                addons.flow = flow;
            }
            (2, 2) => {
                let bytes = read_length_delimited(input, &mut position)?;
                let mut seed = Vec::new();
                seed.try_reserve_exact(bytes.len())
                    .map_err(|_| WireError::AllocationFailed)?;
                seed.extend_from_slice(bytes);
                addons.seed = seed;
            }
            _ => skip_field(input, &mut position, field, wire_type)?,
        }
    }
    Ok(addons)
}

fn encoded_bytes_field_len(value_len: usize) -> Result<usize, WireError> {
    1usize
        .checked_add(varint_len(value_len as u64))
        .and_then(|length| length.checked_add(value_len))
        .ok_or(WireError::AddonsTooLong(usize::MAX))
}

fn varint_len(mut value: u64) -> usize {
    let mut length = 1;
    while value >= 0x80 {
        value >>= 7;
        length += 1;
    }
    length
}

fn put_varint(mut value: u64, output: &mut Vec<u8>) {
    while value >= 0x80 {
        let [low, ..] = value.to_le_bytes();
        output.push((low & 0x7f) | 0x80);
        value >>= 7;
    }
    let [last, ..] = value.to_le_bytes();
    output.push(last);
}

fn read_varint(input: &[u8], position: &mut usize) -> Result<u64, WireError> {
    let mut value = 0u64;
    for index in 0..10 {
        let byte = *input.get(*position).ok_or(WireError::MalformedProtobuf)?;
        *position += 1;
        if index == 9 && byte > 1 {
            return Err(WireError::MalformedProtobuf);
        }
        value |= u64::from(byte & 0x7f) << (index * 7);
        if byte & 0x80 == 0 {
            return Ok(value);
        }
    }
    Err(WireError::MalformedProtobuf)
}

fn read_length_delimited<'a>(input: &'a [u8], position: &mut usize) -> Result<&'a [u8], WireError> {
    let length =
        usize::try_from(read_varint(input, position)?).map_err(|_| WireError::MalformedProtobuf)?;
    let end = position
        .checked_add(length)
        .ok_or(WireError::MalformedProtobuf)?;
    let bytes = input
        .get(*position..end)
        .ok_or(WireError::MalformedProtobuf)?;
    *position = end;
    Ok(bytes)
}

fn skip_field(
    input: &[u8],
    position: &mut usize,
    field: u64,
    wire_type: u8,
) -> Result<(), WireError> {
    match wire_type {
        0 => {
            read_varint(input, position)?;
        }
        1 => advance(input, position, 8)?,
        2 => {
            let length = usize::try_from(read_varint(input, position)?)
                .map_err(|_| WireError::MalformedProtobuf)?;
            advance(input, position, length)?;
        }
        3 => skip_group(input, position, field)?,
        5 => advance(input, position, 4)?,
        _ => return Err(WireError::MalformedProtobuf),
    }
    Ok(())
}

fn skip_group(input: &[u8], position: &mut usize, field: u64) -> Result<(), WireError> {
    // Every nested group needs at least one start and one end byte. The
    // one-byte VLESS addons envelope therefore bounds the maximum possible
    // nesting without imposing an unrelated compatibility limit.
    let mut expected_end = [0u64; MAX_GROUP_DEPTH];
    expected_end[0] = field;
    let mut depth = 1usize;

    while depth != 0 {
        let key = read_varint(input, position)?;
        let nested_field = key >> 3;
        let nested_wire = (key & 0x07) as u8;
        if !valid_field_number(nested_field) {
            return Err(WireError::MalformedProtobuf);
        }

        match nested_wire {
            3 => {
                let slot = expected_end
                    .get_mut(depth)
                    .ok_or(WireError::MalformedProtobuf)?;
                *slot = nested_field;
                depth += 1;
            }
            4 => {
                if depth
                    .checked_sub(1)
                    .and_then(|index| expected_end.get(index))
                    .copied()
                    != Some(nested_field)
                {
                    return Err(WireError::MalformedProtobuf);
                }
                depth -= 1;
            }
            _ => skip_field(input, position, nested_field, nested_wire)?,
        }
    }
    Ok(())
}

fn valid_field_number(field: u64) -> bool {
    (1..=0x1fff_ffff).contains(&field)
}

fn advance(input: &[u8], position: &mut usize, length: usize) -> Result<(), WireError> {
    let end = position
        .checked_add(length)
        .ok_or(WireError::MalformedProtobuf)?;
    if end > input.len() {
        return Err(WireError::MalformedProtobuf);
    }
    *position = end;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vision_addons_round_trip_and_ignore_unknown_fields() {
        let expected = HeaderAddons {
            flow: crate::VISION_FLOW.to_owned(),
            seed: vec![1, 2, 3],
        };
        let mut encoded = encode(&expected).unwrap();
        encoded.extend_from_slice(&[0x18, 0x96, 0x01]);
        assert_eq!(decode(&encoded).unwrap(), expected);
    }

    #[test]
    fn duplicate_fields_use_the_last_value() {
        let encoded = [
            0x0a, 0x01, b'a', 0x0a, 0x01, b'b', 0x12, 0x01, 1, 0x12, 0x01, 2,
        ];
        assert_eq!(
            decode(&encoded).unwrap(),
            HeaderAddons {
                flow: "b".to_owned(),
                seed: vec![2],
            }
        );
    }

    #[test]
    fn unknown_group_is_skipped_without_accepting_mismatched_end_group() {
        let valid = [0x1b, 0x20, 0x01, 0x1c];
        assert_eq!(decode(&valid).unwrap(), HeaderAddons::default());
        let invalid = [0x1b, 0x24];
        assert!(matches!(
            decode(&invalid),
            Err(WireError::MalformedProtobuf)
        ));
    }

    #[test]
    fn known_fields_with_wrong_wire_types_are_skipped() {
        assert_eq!(decode(&[0x08, 1]).unwrap(), HeaderAddons::default());
        assert_eq!(decode(&[0x10, 1]).unwrap(), HeaderAddons::default());
    }

    #[test]
    fn envelope_bounded_group_nesting_is_accepted_without_recursion() {
        let mut wire = vec![0x1b; MAX_GROUP_DEPTH];
        wire.extend(std::iter::repeat_n(0x1c, MAX_GROUP_DEPTH));
        assert_eq!(wire.len(), MAX_ADDONS_LEN - 1);
        assert_eq!(decode(&wire).unwrap(), HeaderAddons::default());
    }

    #[test]
    fn malformed_varints_and_lengths_fail_closed() {
        assert!(matches!(
            decode(&[0x0a, 0x80]),
            Err(WireError::MalformedProtobuf)
        ));
        assert!(matches!(
            decode(&[0x0a, 0x02, b'a']),
            Err(WireError::MalformedProtobuf)
        ));
        assert!(matches!(
            decode(&[0x0a, 0x01, 0xff]),
            Err(WireError::InvalidUtf8)
        ));
    }

    #[test]
    fn non_vision_flow_encodes_as_the_official_empty_envelope() {
        let addons = HeaderAddons {
            flow: "future-flow".to_owned(),
            seed: vec![1, 2, 3],
        };
        assert_eq!(encode(&addons).unwrap(), [] as [u8; 0]);
    }

    #[test]
    fn oversized_vision_addons_fail_before_encoding() {
        let addons = HeaderAddons {
            flow: crate::VISION_FLOW.to_owned(),
            seed: vec![0; MAX_ADDONS_LEN],
        };
        assert!(matches!(encode(&addons), Err(WireError::AddonsTooLong(_))));
    }

    #[test]
    fn invalid_protobuf_field_numbers_fail_closed() {
        assert!(matches!(decode(&[0]), Err(WireError::MalformedProtobuf)));
        assert!(matches!(
            decode(&[0x80, 0x80, 0x80, 0x80, 0x10]),
            Err(WireError::MalformedProtobuf)
        ));
    }

    #[test]
    fn golden_addons_decode_vectors_match() {
        for line in include_str!("../fixtures/golden-addons-decode.txt").lines() {
            let (name, fixture) = line.split_once('=').expect("fixture has a name");
            let (wire, expected) = fixture.split_once('|').expect("fixture has an outcome");
            let wire = decode_fixture_wire(wire);

            if expected == "error" {
                assert!(decode(&wire).is_err(), "{name} unexpectedly decoded");
                continue;
            }

            let values = expected
                .strip_prefix("ok:")
                .expect("successful fixture starts with ok");
            let (flow, seed) = values.split_once(':').expect("fixture has both fields");
            assert_eq!(
                decode(&wire).unwrap(),
                HeaderAddons {
                    flow: String::from_utf8(decode_hex(flow)).unwrap(),
                    seed: decode_hex(seed),
                },
                "{name} decoded differently from golden vector"
            );
        }
    }

    fn decode_hex(hex: &str) -> Vec<u8> {
        assert_eq!(hex.len() % 2, 0);
        (0..hex.len())
            .step_by(2)
            .map(|offset| u8::from_str_radix(&hex[offset..offset + 2], 16).unwrap())
            .collect()
    }

    fn decode_fixture_wire(fixture: &str) -> Vec<u8> {
        if let Some(depth) = fixture.strip_prefix("@group:") {
            let depth = depth.parse::<usize>().unwrap();
            let mut wire = vec![0x1b; depth];
            wire.extend(std::iter::repeat_n(0x1c, depth));
            return wire;
        }
        decode_hex(fixture)
    }
}
