// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Outer TLS record plaintext budget query and aligned read-length helper.

/// Queries the outer TLS/REALITY record maximum plaintext payload per record, if any.
/// Plaintext TCP/Unix streams return `None`.
pub trait RecordPlaintextBudget {
    #[must_use]
    fn effective_max_plaintext(&self) -> Option<usize> {
        None
    }

    /// Returns the preferred aligned payload write chunk size for framing
    /// carriers (e.g. `16_375` for HTTP/2 over default TLS, `16_376` for
    /// chunked HTTP/1.1 or masked WebSocket), or `None` if unaligned.
    #[must_use]
    fn preferred_write_chunk(&self) -> Option<usize> {
        None
    }
}

impl<T: RecordPlaintextBudget + ?Sized> RecordPlaintextBudget for &T {
    fn effective_max_plaintext(&self) -> Option<usize> {
        (**self).effective_max_plaintext()
    }

    fn preferred_write_chunk(&self) -> Option<usize> {
        (**self).preferred_write_chunk()
    }
}

impl<T: RecordPlaintextBudget + ?Sized> RecordPlaintextBudget for &mut T {
    fn effective_max_plaintext(&self) -> Option<usize> {
        (**self).effective_max_plaintext()
    }

    fn preferred_write_chunk(&self) -> Option<usize> {
        (**self).preferred_write_chunk()
    }
}

impl<T: RecordPlaintextBudget + ?Sized> RecordPlaintextBudget for Box<T> {
    fn effective_max_plaintext(&self) -> Option<usize> {
        (**self).effective_max_plaintext()
    }

    fn preferred_write_chunk(&self) -> Option<usize> {
        (**self).preferred_write_chunk()
    }
}

impl RecordPlaintextBudget for tokio::net::TcpStream {}

#[cfg(unix)]
impl RecordPlaintextBudget for tokio::net::UnixStream {}

impl RecordPlaintextBudget for tokio::io::DuplexStream {}

impl<T: tokio::io::AsyncRead + RecordPlaintextBudget> RecordPlaintextBudget
    for tokio::io::BufReader<T>
{
    fn effective_max_plaintext(&self) -> Option<usize> {
        self.get_ref().effective_max_plaintext()
    }

    fn preferred_write_chunk(&self) -> Option<usize> {
        self.get_ref().preferred_write_chunk()
    }
}

impl<R, W> RecordPlaintextBudget for tokio::io::Join<R, W> {}

/// Rounds a read buffer length down to an integer multiple of `aligned_payload`
/// when `buf_len >= p`, eliminating residual tail frames while preserving
/// user-configured buffer sizes smaller than `p` (e.g. `4096 -> 4096`) or larger
/// than `p` (e.g. `32768 -> 2 * p`).
#[must_use]
pub const fn aligned_read_len(buf_len: usize, aligned_payload: Option<usize>) -> usize {
    match aligned_payload {
        Some(p) if p > 0 && buf_len >= p => (buf_len / p) * p,
        _ => buf_len,
    }
}

#[cfg(test)]
mod tests {
    use super::aligned_read_len;

    #[test]
    fn aligned_read_len_rounds_down_to_multiple_and_preserves_small_buffers() {
        assert_eq!(aligned_read_len(16_384, None), 16_384);
        assert_eq!(aligned_read_len(16_384, Some(0)), 16_384);
        assert_eq!(aligned_read_len(16_384, Some(16_375)), 16_375);
        assert_eq!(aligned_read_len(32_768, Some(16_375)), 32_750);
        assert_eq!(aligned_read_len(4_096, Some(16_375)), 4_096);
        assert_eq!(aligned_read_len(16_384, Some(16_384)), 16_384);
        assert_eq!(aligned_read_len(16_384, Some(16_367)), 16_367);
    }
}
