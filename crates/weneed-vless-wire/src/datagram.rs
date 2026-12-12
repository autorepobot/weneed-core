// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::io::{Read, Write};

use crate::WireError;

/// Writes one VLESS UDP packet with its unsigned 16-bit length prefix.
///
/// # Errors
///
/// Returns an error when the payload exceeds 65,535 bytes or the stream fails.
pub fn encode_datagram<W: Write>(writer: &mut W, payload: &[u8]) -> Result<(), WireError> {
    let length =
        u16::try_from(payload.len()).map_err(|_| WireError::PacketTooLong(payload.len()))?;
    writer.write_all(&length.to_be_bytes())?;
    writer.write_all(payload)?;
    Ok(())
}

/// Reads one VLESS UDP packet from its unsigned 16-bit length frame.
///
/// Zero-length packets are preserved as an empty vector.
///
/// # Errors
///
/// Returns an error for a truncated stream or bounded allocation failure.
pub fn decode_datagram<R: Read>(reader: &mut R) -> Result<Vec<u8>, WireError> {
    let mut length = [0u8; 2];
    reader.read_exact(&mut length)?;
    let length = usize::from(u16::from_be_bytes(length));
    let mut payload = Vec::new();
    payload
        .try_reserve_exact(length)
        .map_err(|_| WireError::AllocationFailed)?;
    payload.resize(length, 0);
    reader.read_exact(&mut payload)?;
    Ok(payload)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io;

    struct OneByteReader<R>(R);

    impl<R: Read> Read for OneByteReader<R> {
        fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
            let length = output.len().min(1);
            self.0.read(&mut output[..length])
        }
    }

    struct OneByteWriter(Vec<u8>);

    impl Write for OneByteWriter {
        fn write(&mut self, input: &[u8]) -> io::Result<usize> {
            let length = input.len().min(1);
            self.0.extend_from_slice(&input[..length]);
            Ok(length)
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn zero_and_maximum_length_packets_round_trip() {
        for payload in [Vec::new(), vec![0x5a; usize::from(u16::MAX)]] {
            let mut wire = Vec::new();
            encode_datagram(&mut wire, &payload).unwrap();
            assert_eq!(decode_datagram(&mut wire.as_slice()).unwrap(), payload);
        }
    }

    #[test]
    fn oversized_packet_is_rejected_before_writing() {
        let payload = vec![0; usize::from(u16::MAX) + 1];
        let mut output = Vec::new();
        assert!(matches!(
            encode_datagram(&mut output, &payload),
            Err(WireError::PacketTooLong(_))
        ));
        assert_eq!(output, [] as [u8; 0]);
    }

    #[test]
    fn short_writes_are_completed_without_duplication() {
        let mut writer = OneByteWriter(Vec::new());
        encode_datagram(&mut writer, b"packet").unwrap();
        assert_eq!(writer.0, b"\x00\x06packet");
    }

    #[test]
    fn fragmented_reads_are_completed_without_losing_bytes() {
        let mut reader = OneByteReader(b"\x00\x06packet".as_slice());
        assert_eq!(decode_datagram(&mut reader).unwrap(), b"packet");
    }

    #[test]
    fn truncated_payload_is_rejected_without_partial_output() {
        assert!(decode_datagram(&mut b"\x00\x04a".as_slice()).is_err());
    }
}
