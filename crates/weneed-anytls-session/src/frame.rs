// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use crate::{Error, Result, Settings, TargetAddress};

/// Number of bytes in an `AnyTLS` frame header.
pub const FRAME_HEADER_LEN: usize = 7;
/// Maximum data carried by one `AnyTLS` frame.
pub const MAX_DATA_LEN: usize = u16::MAX as usize;

/// An `AnyTLS` session command.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[repr(u8)]
pub enum Command {
    Waste = 0,
    Syn = 1,
    Psh = 2,
    Fin = 3,
    Settings = 4,
    Alert = 5,
    UpdatePaddingScheme = 6,
    SynAck = 7,
    HeartRequest = 8,
    HeartResponse = 9,
    ServerSettings = 10,
}

impl Command {
    /// All commands defined by protocol versions 1 and 2.
    pub const ALL: [Self; 11] = [
        Self::Waste,
        Self::Syn,
        Self::Psh,
        Self::Fin,
        Self::Settings,
        Self::Alert,
        Self::UpdatePaddingScheme,
        Self::SynAck,
        Self::HeartRequest,
        Self::HeartResponse,
        Self::ServerSettings,
    ];

    /// Returns the on-wire command byte.
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

impl TryFrom<u8> for Command {
    type Error = Error;

    fn try_from(value: u8) -> Result<Self> {
        match value {
            0 => Ok(Self::Waste),
            1 => Ok(Self::Syn),
            2 => Ok(Self::Psh),
            3 => Ok(Self::Fin),
            4 => Ok(Self::Settings),
            5 => Ok(Self::Alert),
            6 => Ok(Self::UpdatePaddingScheme),
            7 => Ok(Self::SynAck),
            8 => Ok(Self::HeartRequest),
            9 => Ok(Self::HeartResponse),
            10 => Ok(Self::ServerSettings),
            other => Err(Error::InvalidCommand(other)),
        }
    }
}

impl From<Command> for u8 {
    fn from(value: Command) -> Self {
        value.as_u8()
    }
}

/// The fixed-size `AnyTLS` frame header.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FrameHeader {
    pub command: Command,
    pub stream_id: u32,
    pub data_len: u16,
}

impl FrameHeader {
    /// Creates a header for a data slice.
    ///
    /// # Errors
    ///
    /// Returns [`Error::FrameDataTooLong`] if the data does not fit in one frame.
    pub fn for_data(command: Command, stream_id: u32, data_len: usize) -> Result<Self> {
        let data_len =
            u16::try_from(data_len).map_err(|_| Error::FrameDataTooLong { len: data_len })?;
        Ok(Self {
            command,
            stream_id,
            data_len,
        })
    }

    /// Encodes the seven-byte big-endian header.
    #[must_use]
    pub const fn encode(self) -> [u8; FRAME_HEADER_LEN] {
        let stream_id = self.stream_id.to_be_bytes();
        let data_len = self.data_len.to_be_bytes();
        [
            self.command.as_u8(),
            stream_id[0],
            stream_id[1],
            stream_id[2],
            stream_id[3],
            data_len[0],
            data_len[1],
        ]
    }

    /// Decodes exactly one seven-byte header.
    ///
    /// # Errors
    ///
    /// Returns an error for a non-seven-byte input or an unknown command.
    pub fn decode(input: &[u8]) -> Result<Self> {
        let Ok([cmd, s0, s1, s2, s3, d0, d1]) = <[u8; FRAME_HEADER_LEN]>::try_from(input) else {
            return Err(Error::InvalidFrameHeaderLength {
                actual: input.len(),
            });
        };
        Ok(Self {
            command: Command::try_from(cmd)?,
            stream_id: u32::from_be_bytes([s0, s1, s2, s3]),
            data_len: u16::from_be_bytes([d0, d1]),
        })
    }
}

/// Encodes one complete `AnyTLS` frame.
///
/// # Errors
///
/// Returns [`Error::FrameDataTooLong`] when `data` exceeds 65,535 bytes.
pub fn encode_frame(command: Command, stream_id: u32, data: &[u8]) -> Result<Vec<u8>> {
    let header = FrameHeader::for_data(command, stream_id, data.len())?;
    let mut output = Vec::with_capacity(FRAME_HEADER_LEN + data.len());
    output.extend_from_slice(&header.encode());
    output.extend_from_slice(data);
    Ok(output)
}

/// Encodes data into consecutive frames of at most 65,535 data bytes.
///
/// Empty data produces one empty frame so control-frame writes are preserved.
#[must_use]
pub fn encode_frames(command: Command, stream_id: u32, data: &[u8]) -> Vec<Vec<u8>> {
    encode_frames_with_max_payload(command, stream_id, data, MAX_DATA_LEN)
}

/// Encodes data into consecutive frames whose payload does not exceed `max_payload`
/// (clamped to `1..=MAX_DATA_LEN`) for stream-data `Command::Psh` frames.
///
/// Control commands carry discrete protocol messages and are never sub-split
/// below `MAX_DATA_LEN` even when `max_payload` is smaller than `MAX_DATA_LEN`.
/// Empty data produces one empty frame so control-frame writes are preserved.
#[must_use]
pub fn encode_frames_with_max_payload(
    command: Command,
    stream_id: u32,
    data: &[u8],
    max_payload: usize,
) -> Vec<Vec<u8>> {
    if data.is_empty() {
        return vec![
            FrameHeader {
                command,
                stream_id,
                data_len: 0,
            }
            .encode()
            .to_vec(),
        ];
    }

    let chunk_limit = if command == Command::Psh {
        max_payload.clamp(1, MAX_DATA_LEN)
    } else {
        MAX_DATA_LEN
    };
    data.chunks(chunk_limit)
        .map(|chunk| {
            let data_len = u16::try_from(chunk.len()).unwrap_or(u16::MAX);
            let header = FrameHeader {
                command,
                stream_id,
                data_len,
            };
            let mut output = Vec::with_capacity(FRAME_HEADER_LEN + chunk.len());
            output.extend_from_slice(&header.encode());
            output.extend_from_slice(chunk);
            output
        })
        .collect()
}

/// Encodes the mandatory first session packet: Settings, the first SYN, and
/// the target address PSH share one padding packet (`pkt = 1`).
///
/// Keeping this composition in the protocol crate prevents callers from
/// accidentally assigning separate packet numbers to these three frames.
///
/// # Errors
///
/// Returns a settings, address-validation, or frame-encoding error.
pub fn encode_initial_packet(
    settings: &Settings,
    stream_id: u32,
    target: &TargetAddress,
) -> Result<Vec<u8>> {
    let mut output = encode_frame(Command::Settings, 0, &settings.encode()?)?;
    output.extend_from_slice(&encode_frame(Command::Syn, stream_id, &[])?);
    output.extend_from_slice(&encode_frame(Command::Psh, stream_id, &target.encode()?)?);
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_command_round_trips() {
        for (index, command) in Command::ALL.into_iter().enumerate() {
            let byte = u8::try_from(index).unwrap();
            assert_eq!(command.as_u8(), byte);
            assert_eq!(Command::try_from(byte), Ok(command));
            assert_eq!(u8::from(command), byte);
        }
        assert_eq!(Command::try_from(11), Err(Error::InvalidCommand(11)));
        assert_eq!(Command::try_from(255), Err(Error::InvalidCommand(255)));
    }

    #[test]
    fn header_is_big_endian_and_round_trips() {
        let header = FrameHeader {
            command: Command::Psh,
            stream_id: 0x0123_4567,
            data_len: 0x89ab,
        };
        assert_eq!(header.encode(), [2, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab]);
        assert_eq!(FrameHeader::decode(&header.encode()), Ok(header));
    }

    #[test]
    fn header_rejects_bad_lengths_and_commands() {
        for len in [0, 1, 6, 8] {
            let input = vec![0; len];
            assert_eq!(
                FrameHeader::decode(&input),
                Err(Error::InvalidFrameHeaderLength { actual: len })
            );
        }
        assert_eq!(
            FrameHeader::decode(&[11, 0, 0, 0, 0, 0, 0]),
            Err(Error::InvalidCommand(11))
        );
    }

    #[test]
    fn frame_boundary_and_fragmentation() {
        let data = vec![0x5a; MAX_DATA_LEN];
        let frame = encode_frame(Command::Psh, 42, &data).unwrap();
        assert_eq!(frame.len(), FRAME_HEADER_LEN + MAX_DATA_LEN);
        assert_eq!(&frame[..FRAME_HEADER_LEN], &[2, 0, 0, 0, 42, 0xff, 0xff]);
        assert_eq!(&frame[FRAME_HEADER_LEN..], data);

        assert_eq!(
            encode_frame(Command::Psh, 42, &vec![0; MAX_DATA_LEN + 1]).unwrap_err(),
            Error::FrameDataTooLong {
                len: MAX_DATA_LEN + 1
            }
        );

        let long_data = vec![0xA5; MAX_DATA_LEN * 2 + 9];
        let frames = encode_frames(Command::Psh, 7, &long_data);
        assert_eq!(frames.len(), 3);
        assert_eq!(frames[0].len(), FRAME_HEADER_LEN + MAX_DATA_LEN);
        assert_eq!(frames[1].len(), FRAME_HEADER_LEN + MAX_DATA_LEN);
        assert_eq!(frames[2].len(), FRAME_HEADER_LEN + 9);
        let reconstructed = frames
            .iter()
            .flat_map(|frame| &frame[FRAME_HEADER_LEN..])
            .copied()
            .collect::<Vec<_>>();
        assert_eq!(reconstructed, long_data);
    }

    #[test]
    fn empty_long_data_still_encodes_one_frame() {
        assert_eq!(
            encode_frames(Command::Fin, 9, &[]),
            vec![vec![3, 0, 0, 0, 9, 0, 0]]
        );
    }

    #[test]
    fn initial_packet_keeps_settings_syn_and_target_in_one_padding_packet() {
        let scheme = crate::PaddingScheme::default_scheme().unwrap();
        let settings = Settings::new("weneed/test", &scheme).unwrap();
        let target = TargetAddress::domain("example.com.", 443).unwrap();
        let packet = encode_initial_packet(&settings, 1, &target).unwrap();
        let settings_frame =
            encode_frame(Command::Settings, 0, &settings.encode().unwrap()).unwrap();
        let syn_frame = encode_frame(Command::Syn, 1, &[]).unwrap();
        let target_frame = encode_frame(Command::Psh, 1, &target.encode().unwrap()).unwrap();
        let mut expected = settings_frame;
        expected.extend_from_slice(&syn_frame);
        expected.extend_from_slice(&target_frame);
        assert_eq!(packet, expected);
        assert_eq!(
            FrameHeader::decode(&packet[..FRAME_HEADER_LEN])
                .unwrap()
                .command,
            Command::Settings
        );
    }

    #[test]
    fn encode_frames_with_max_payload_aligns_without_lowering_protocol_limit() {
        assert_eq!(MAX_DATA_LEN, u16::MAX as usize);
        let data = vec![0x33_u8; 16_377 + 16_377 + 5];
        let frames = encode_frames_with_max_payload(Command::Psh, 11, &data, 16_377);
        assert_eq!(frames.len(), 3);
        assert_eq!(frames[0].len(), FRAME_HEADER_LEN + 16_377);
        assert_eq!(frames[1].len(), FRAME_HEADER_LEN + 16_377);
        assert_eq!(frames[2].len(), FRAME_HEADER_LEN + 5);
        assert_eq!(frames[0].len(), 16_384);
        let rebuilt = frames
            .iter()
            .flat_map(|frame| &frame[FRAME_HEADER_LEN..])
            .copied()
            .collect::<Vec<_>>();
        assert_eq!(rebuilt, data);
    }

    #[test]
    fn encode_frames_with_max_payload_preserves_control_frame_boundaries() {
        let control_payload = vec![b'x'; 20_000];
        let frames = encode_frames_with_max_payload(
            Command::UpdatePaddingScheme,
            0,
            &control_payload,
            16_377,
        );
        assert_eq!(
            frames.len(),
            1,
            "control commands must never be split below MAX_DATA_LEN"
        );
        assert_eq!(frames[0].len(), FRAME_HEADER_LEN + control_payload.len());
        let hdr = FrameHeader::decode(&frames[0][..FRAME_HEADER_LEN])
            .expect("decode control frame header");
        assert_eq!(hdr.command, Command::UpdatePaddingScheme);
        assert_eq!(hdr.stream_id, 0);
        assert_eq!(usize::from(hdr.data_len), control_payload.len());
        assert_eq!(&frames[0][FRAME_HEADER_LEN..], control_payload.as_slice());
    }
}
