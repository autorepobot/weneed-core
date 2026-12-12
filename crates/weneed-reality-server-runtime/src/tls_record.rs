// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::io::{self, Read, Write};

/// Bounds public Rustls input to the current TLS record without reading ahead.
///
/// Keep this state from the first socket read until the TLS reader is retired.
/// A successful application-data read leaves it at a record boundary, so a
/// caller can drain Rustls plaintext and then read the original socket without
/// recovering any private TLS buffers. Short reads and retryable errors retain
/// the partial header/payload position. The record length never allocates.
#[derive(Debug, Default)]
pub struct TlsRecordBoundary {
    header: [u8; 5],
    header_read: usize,
    payload_remaining: usize,
}

impl TlsRecordBoundary {
    /// Reports whether all bytes of the last started record were delivered.
    #[must_use]
    pub const fn is_at_record_boundary(&self) -> bool {
        self.header_read == 0 && self.payload_remaining == 0
    }

    /// Borrows an input source through the current record boundary.
    #[must_use]
    pub fn reader<'a, R: Read + ?Sized>(&'a mut self, inner: &'a mut R) -> TlsRecordReader<'a, R> {
        TlsRecordReader {
            boundary: self,
            inner,
        }
    }
}

/// A borrowed record-bounded reader. Writes, when supported, pass through.
pub struct TlsRecordReader<'a, R: ?Sized> {
    boundary: &'a mut TlsRecordBoundary,
    inner: &'a mut R,
}

impl<R: Read + ?Sized> Read for TlsRecordReader<'_, R> {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        let boundary = &mut *self.boundary;
        let header = boundary.header_read < boundary.header.len();
        let remaining = if header {
            boundary.header.len() - boundary.header_read
        } else {
            boundary.payload_remaining
        };
        let limit = output.len().min(remaining);
        if limit == 0 {
            return Ok(0);
        }
        let Some(dest) = output.get_mut(..limit) else {
            return Ok(0);
        };
        let read = self.inner.read(dest)?;
        if header {
            let start = boundary.header_read;
            let end = start + read;
            if let (Some(header_slot), Some(src)) =
                (boundary.header.get_mut(start..end), output.get(..read))
            {
                header_slot.copy_from_slice(src);
            }
            boundary.header_read = end;
            if end == boundary.header.len() {
                boundary.payload_remaining =
                    usize::from(u16::from_be_bytes([boundary.header[3], boundary.header[4]]));
            }
        } else {
            boundary.payload_remaining = boundary.payload_remaining.saturating_sub(read);
        }
        if boundary.header_read == boundary.header.len() && boundary.payload_remaining == 0 {
            boundary.header_read = 0;
        }
        Ok(read)
    }
}

impl<R: Write + ?Sized> Write for TlsRecordReader<'_, R> {
    fn write(&mut self, input: &[u8]) -> io::Result<usize> {
        self.inner.write(input)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    #[test]
    fn final_tls_record_leaves_direct_suffix_in_original_reader() {
        let wire = b"\x17\x03\x03\x00\x03oldraw-after-direct";
        let mut source = Cursor::new(wire.as_slice());
        let mut boundary = TlsRecordBoundary::default();
        let mut output = [0; 64];
        assert_eq!(boundary.reader(&mut source).read(&mut output).unwrap(), 5);
        assert!(!boundary.is_at_record_boundary());
        assert_eq!(boundary.reader(&mut source).read(&mut output).unwrap(), 3);
        assert_eq!(&output[..3], b"old");
        assert!(boundary.is_at_record_boundary());
        let mut raw = Vec::new();
        source.read_to_end(&mut raw).unwrap();
        assert_eq!(raw, b"raw-after-direct");
    }

    struct InterruptedFragments {
        source: Cursor<Vec<u8>>,
        interrupt: bool,
    }

    impl Read for InterruptedFragments {
        fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
            self.interrupt = !self.interrupt;
            if self.interrupt {
                return Err(io::ErrorKind::Interrupted.into());
            }
            let limit = output.len().min(2);
            self.source.read(&mut output[..limit])
        }
    }

    #[test]
    fn fragmented_headers_and_payloads_preserve_boundary_across_retries() {
        let expected = b"\x17\x03\x03\x00\x03one\x17\x03\x03\x00\x03two";
        let mut source = InterruptedFragments {
            source: Cursor::new(expected.to_vec()),
            interrupt: false,
        };
        let mut boundary = TlsRecordBoundary::default();
        let mut collected = Vec::new();
        let mut boundaries = 0;
        while collected.len() < expected.len() {
            let mut output = [0; 31];
            match boundary.reader(&mut source).read(&mut output) {
                Ok(read) => {
                    assert!(read > 0);
                    collected.extend_from_slice(&output[..read]);
                    boundaries += usize::from(boundary.is_at_record_boundary());
                }
                Err(error) => assert_eq!(error.kind(), io::ErrorKind::Interrupted),
            }
        }
        assert_eq!(collected, expected);
        assert_eq!(boundaries, 2);
    }

    #[test]
    fn partial_record_eof_never_claims_a_safe_handoff() {
        for wire in [b"\x17\x03".as_slice(), b"\x17\x03\x03\x00\x03x"] {
            let mut source = Cursor::new(wire);
            let mut boundary = TlsRecordBoundary::default();
            let mut output = [0; 16];
            while boundary.reader(&mut source).read(&mut output).unwrap() > 0 {}
            assert!(!boundary.is_at_record_boundary());
        }
    }
}
