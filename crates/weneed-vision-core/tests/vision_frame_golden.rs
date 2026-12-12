// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::fmt::Write;

use weneed_vision_core::{
    EncoderEffect, FrameEncoder, PaddingEntropy, PaddingKind, PaddingParameters, VisionCommand,
};

const ORACLE: &str = include_str!("../fixtures/golden-vision.txt");
const USER_ID: [u8; 16] = *b"0123456789abcdef";

#[derive(Debug)]
struct ZeroEntropy;

impl PaddingEntropy for ZeroEntropy {
    type Error = &'static str;

    fn below(&mut self, upper_exclusive: u32) -> Result<u32, Self::Error> {
        assert_eq!(upper_exclusive, 1);
        Ok(0)
    }
}

fn oracle_value(key: &str) -> &'static str {
    let prefix = format!("{key}|");
    let mut matches = ORACLE.lines().filter_map(|line| line.strip_prefix(&prefix));
    let value = matches
        .next()
        .unwrap_or_else(|| panic!("missing oracle key {key}"));
    assert!(matches.next().is_none(), "duplicate oracle key {key}");
    value
}

fn to_hex(bytes: &[u8]) -> String {
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(&mut output, "{byte:02x}").unwrap();
    }
    output
}

fn encode(
    encoder: &mut FrameEncoder,
    parameters: PaddingParameters,
    content: &[u8],
    kind: PaddingKind,
    command: VisionCommand,
) -> (String, EncoderEffect) {
    let padding = parameters
        .padding_length(content.len(), kind, &mut ZeroEntropy)
        .unwrap();
    let frame = encoder.prepare(content, padding, command).unwrap();
    let operation = frame.operation();
    let wire = to_hex(frame.bytes());
    let effect = encoder.complete_write(operation).unwrap();
    (wire, effect)
}

#[test]
fn frame_bytes_match_golden_vectors() {
    let parameters = PaddingParameters::new(900, 1, 900, 1).unwrap();
    let mut encoder = FrameEncoder::new(USER_ID);
    let (first, first_effect) = encode(
        &mut encoder,
        parameters,
        &[],
        PaddingKind::Long,
        VisionCommand::Continue,
    );
    assert_eq!(oracle_value("frame|first_empty_long_continue"), first);
    assert_eq!(first_effect, EncoderEffect::ContinueFraming);

    let (second, second_effect) = encode(
        &mut encoder,
        parameters,
        b"abc",
        PaddingKind::Short,
        VisionCommand::End,
    );
    assert_eq!(oracle_value("frame|second_abc_short_end"), second);
    assert_eq!(second_effect, EncoderEffect::FramingEnded);

    for (name, length, kind, command, effect) in [
        (
            "first_500_long_direct",
            500,
            PaddingKind::Long,
            VisionCommand::Direct,
            EncoderEffect::SwitchToRawAfterWrite,
        ),
        (
            "first_900_long_end",
            900,
            PaddingKind::Long,
            VisionCommand::End,
            EncoderEffect::FramingEnded,
        ),
        (
            "first_max_short_continue",
            8_171,
            PaddingKind::Short,
            VisionCommand::Continue,
            EncoderEffect::ContinueFraming,
        ),
    ] {
        let mut encoder = FrameEncoder::new(USER_ID);
        let (wire, actual_effect) =
            encode(&mut encoder, parameters, &vec![0; length], kind, command);
        assert_eq!(oracle_value(&format!("frame|{name}")), wire);
        assert_eq!(actual_effect, effect);
    }
}
