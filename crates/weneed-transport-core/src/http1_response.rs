// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! HTTP/1 response sequencing for outbound clients. This layer consumes
//! informational heads only. Each caller still owns its stream, deadline,
//! final header policy and any bytes already received after the final head.

use std::fmt;

const TERMINATOR: &[u8; 4] = b"\r\n\r\n";
const MAX_INFORMATIONAL: usize = 16;

/// A complete final header block, or the terminal protocol switch.
#[derive(Debug, Eq, PartialEq)]
pub struct ResponseHead {
    /// Three-digit HTTP status, including 101 when switching protocols.
    pub status: u16,
    /// Number of bytes up to, but not including, the first CRLF of the terminator.
    pub boundary: usize,
}

/// Reason the response sequence cannot be used by the caller.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ResponseHeadError {
    /// A single response head exceeds the caller's limit.
    TooLarge,
    /// Too many provisional responses preceded the final status.
    TooManyInformational,
    /// The HTTP version is missing or not HTTP/1.x.
    Version,
    /// The response does not contain a three-digit status code.
    Status,
}

impl ResponseHeadError {
    /// Fixed text suitable for callers with a static error representation.
    #[must_use]
    pub const fn message(self) -> &'static str {
        match self {
            Self::TooLarge => "HTTP response headers exceed limit",
            Self::TooManyInformational => "too many interim 1xx HTTP responses",
            Self::Version => "expected HTTP/1.x status line",
            Self::Status => "invalid HTTP status code",
        }
    }
}

impl fmt::Display for ResponseHeadError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.message())
    }
}

impl std::error::Error for ResponseHeadError {}

/// Incremental scanner for one response sequence. Append to the same buffer
/// between calls. No text decoding is needed for discarded informational fields.
pub struct ResponseHeads {
    limit: usize,
    scanned: usize,
    skipped: usize,
}

impl ResponseHeads {
    /// The per-head limit excludes the four-byte header terminator.
    #[must_use]
    pub const fn new(limit: usize) -> Self {
        Self {
            limit,
            scanned: 0,
            skipped: 0,
        }
    }

    /// Removes complete interim heads, retaining the final head and any body
    /// prefix. Returns None until enough input is available.
    ///
    /// # Errors
    /// Fails on an oversized head, a malformed status or more than sixteen
    /// informational responses. A 101 ends HTTP parsing (RFC 9110, 15.2.2).
    pub fn scan(&mut self, buf: &mut Vec<u8>) -> Result<Option<ResponseHead>, ResponseHeadError> {
        loop {
            let start = self.scanned.min(buf.len());
            let found = buf[start..]
                .windows(TERMINATOR.len())
                .position(|chunk| chunk == TERMINATOR);
            let Some(offset) = found else {
                // A later read can complete a terminator spanning the last three bytes.
                self.scanned = buf.len().saturating_sub(TERMINATOR.len() - 1);
                if self.scanned > self.limit {
                    return Err(ResponseHeadError::TooLarge);
                }
                return Ok(None);
            };
            let boundary = start + offset;
            if boundary > self.limit {
                return Err(ResponseHeadError::TooLarge);
            }
            let status = status_code(&buf[..boundary])?;
            if !matches!(status, 100 | 102..=199) {
                return Ok(Some(ResponseHead { status, boundary }));
            }
            if self.skipped == MAX_INFORMATIONAL {
                return Err(ResponseHeadError::TooManyInformational);
            }
            self.skipped += 1;
            buf.drain(..boundary + TERMINATOR.len());
            self.scanned = 0;
        }
    }
}

fn status_code(head: &[u8]) -> Result<u16, ResponseHeadError> {
    let line = head
        .windows(2)
        .position(|pair| pair == b"\r\n")
        .map_or(head, |end| &head[..end]);
    if line.iter().any(|&b| matches!(b, b'\r' | b'\n')) {
        return Err(ResponseHeadError::Status);
    }
    let mut fields = line.split(|&b| b == b' ' || b == b'\t');
    if !matches!(
        fields.next().and_then(|v| v.strip_prefix(b"HTTP/1.")),
        Some([b'0'..=b'9'])
    ) {
        return Err(ResponseHeadError::Version);
    }
    let Some([a @ b'1'..=b'9', b @ b'0'..=b'9', c @ b'0'..=b'9']) =
        fields.find(|field| !field.is_empty())
    else {
        return Err(ResponseHeadError::Status);
    };
    Ok(u16::from(a - b'0') * 100 + u16::from(b - b'0') * 10 + u16::from(c - b'0'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_split_preserves_the_final_head_and_body_prefix() {
        let interim = b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 103 \x80\r\nX-Test: \xff\r\n\r\n";
        let head = b"HTTP/1.1 200 OK\r\nContent-Length: 4";
        let tail = b"\r\n\r\nbody";
        let all = [interim.as_slice(), head, tail].concat();
        for split in 0..=all.len() {
            let mut reader = ResponseHeads::new(head.len());
            let mut buf = all[..split].to_vec();
            let initial = reader.scan(&mut buf).expect("first fragment");
            assert_eq!(initial.is_some(), split >= all.len() - 4);
            buf.extend_from_slice(&all[split..]);
            let observed = initial.or_else(|| reader.scan(&mut buf).expect("second fragment"));
            assert_eq!(
                observed,
                Some(ResponseHead {
                    status: 200,
                    boundary: head.len()
                })
            );
            assert_eq!(buf, &all[interim.len()..]);
        }
    }

    #[test]
    fn limits_are_independent_of_delivery_boundaries() {
        for wire in [b"HTTP/1.1 103 Early Hints".as_slice(), b"HTTP/1.1 200 OK"] {
            let mut buf = Vec::new();
            let mut state = ResponseHeads::new(wire.len());
            for &byte in wire.iter().chain(b"\r\n\r") {
                buf.push(byte);
                assert_eq!(state.scan(&mut buf), Ok(None));
            }
            buf.push(b'\n');
            let end = state.scan(&mut buf).expect("split terminator");
            assert_eq!(end.is_some(), wire.ends_with(b"OK"));
            let mut oversized = [wire, b"x\r\n\r\n"].concat();
            assert_eq!(
                ResponseHeads::new(wire.len()).scan(&mut oversized),
                Err(ResponseHeadError::TooLarge)
            );
        }
    }

    #[test]
    fn counts_across_reads_and_stops_on_a_switch() {
        let mut reader = ResponseHeads::new(128);
        let mut buf = Vec::new();
        for _ in 0..MAX_INFORMATIONAL {
            buf.extend_from_slice(b"HTTP/1.1 103 Early Hints\r\n\r\n");
            assert_eq!(reader.scan(&mut buf), Ok(None));
            assert_eq!(buf.as_slice(), b"");
        }
        buf.extend_from_slice(b"HTTP/1.1 100 Continue\r\n\r\n");
        assert_eq!(
            reader.scan(&mut buf),
            Err(ResponseHeadError::TooManyInformational)
        );
        let mut buf =
            b"HTTP/1.1 101 Switching Protocols\r\n\r\nHTTP/1.1 204 No Content\r\n\r\n".to_vec();
        let terminal = ResponseHeads::new(128)
            .scan(&mut buf)
            .expect("switch")
            .expect("complete");
        assert_eq!(terminal.status, 101);
        assert_eq!(
            &buf[terminal.boundary + TERMINATOR.len()..],
            b"HTTP/1.1 204 No Content\r\n\r\n"
        );
    }

    #[test]
    fn informational_and_final_status_require_an_intact_line() {
        for code in ["103", "200"] {
            for break_char in ["\r", "\n"] {
                let line = format!("HTTP/1.1 {code}{break_char}");
                let mut buf = line.into_bytes();
                let mut heads = ResponseHeads::new(1024);
                assert_eq!(heads.scan(&mut buf), Ok(None));
                buf.extend_from_slice(b"X\r\n\r\nHTTP/1.1 200 OK\r\n\r\n");
                assert_eq!(heads.scan(&mut buf), Err(ResponseHeadError::Status));
            }
        }
    }

    #[test]
    fn version_and_code_must_be_complete() {
        for (status, error) in [
            ("HTTP/1. 200", ResponseHeadError::Version),
            ("HTTP/1.10 103", ResponseHeadError::Version),
            ("HTTP/1.1 0103", ResponseHeadError::Status),
            ("HTTP/1.1 20", ResponseHeadError::Status),
            ("HTTP/1.1 10x", ResponseHeadError::Status),
        ] {
            let mut buf = format!("{status}\r\n\r\n").into_bytes();
            assert_eq!(ResponseHeads::new(128).scan(&mut buf), Err(error));
        }
    }
}
