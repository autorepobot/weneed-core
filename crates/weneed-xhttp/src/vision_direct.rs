// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Explicit ownership contract for the layer that Vision Direct may bypass.
use std::io;

use weneed_vision_core::RawBypassCapability;

/// Direct changes a direction's physical framing, independently of zero-copy.
/// Implementations must retain any required outer carrier and XOR state.
/// Retryable failures must retain the old layer and its buffered state. A
/// completed transition is idempotent so delivery confirmation can be retried
/// without discarding bytes or advancing a masking offset a second time.
pub trait VisionDirectIo {
    /// The concrete framing owner, rather than the Vision codec, grants bypass.
    fn direct_capability(&self) -> RawBypassCapability;
    /// Called only after the final framed plaintext was delivered to the reader.
    ///
    /// # Errors
    /// Fails if this owner cannot safely switch the current read boundary.
    fn enter_direct_read(&mut self) -> io::Result<()>;
    /// Called after the final framed write has been accepted and flushed.
    ///
    /// # Errors
    /// Fails while old framing remains pending, or if bypass is unsupported.
    fn enter_direct_write(&mut self) -> io::Result<()>;
}

// The standalone lifecycle fixture keeps TLS for the entire session.
// Direct-capable tests use the authenticated async stream and its own control.
#[cfg(any(test, feature = "test-support"))]
impl VisionDirectIo for weneed_reality_server_runtime::CancellationAwareAuthenticatedSession {
    fn direct_capability(&self) -> RawBypassCapability {
        RawBypassCapability::Unavailable
    }

    fn enter_direct_read(&mut self) -> io::Result<()> {
        Err(io::ErrorKind::Unsupported.into())
    }

    fn enter_direct_write(&mut self) -> io::Result<()> {
        Err(io::ErrorKind::Unsupported.into())
    }
}

impl VisionDirectIo for std::net::TcpStream {
    fn direct_capability(&self) -> RawBypassCapability {
        RawBypassCapability::BufferedCopy
    }
    fn enter_direct_read(&mut self) -> io::Result<()> {
        Ok(())
    }
    fn enter_direct_write(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl<T> VisionDirectIo for std::io::Cursor<T> {
    fn direct_capability(&self) -> RawBypassCapability {
        RawBypassCapability::BufferedCopy
    }
    fn enter_direct_read(&mut self) -> io::Result<()> {
        Ok(())
    }
    fn enter_direct_write(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl VisionDirectIo for Vec<u8> {
    fn direct_capability(&self) -> RawBypassCapability {
        RawBypassCapability::BufferedCopy
    }
    fn enter_direct_read(&mut self) -> io::Result<()> {
        Err(io::ErrorKind::Unsupported.into())
    }
    fn enter_direct_write(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl<T: VisionDirectIo + ?Sized> VisionDirectIo for &mut T {
    fn direct_capability(&self) -> RawBypassCapability {
        (**self).direct_capability()
    }
    fn enter_direct_read(&mut self) -> io::Result<()> {
        (**self).enter_direct_read()
    }
    fn enter_direct_write(&mut self) -> io::Result<()> {
        (**self).enter_direct_write()
    }
}

fn unsupported_xhttp_direct() -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "Vision cannot bypass the logical XHTTP carrier",
    ))
}

impl VisionDirectIo for crate::xhttp_h2_legacy::XhttpH2LegacyApplicationUpload {
    fn direct_capability(&self) -> RawBypassCapability {
        RawBypassCapability::Unavailable
    }

    fn enter_direct_read(&mut self) -> io::Result<()> {
        unsupported_xhttp_direct()
    }

    fn enter_direct_write(&mut self) -> io::Result<()> {
        unsupported_xhttp_direct()
    }
}

impl VisionDirectIo for crate::xhttp_h2_legacy::LegacyDownlinkWriter {
    fn direct_capability(&self) -> RawBypassCapability {
        RawBypassCapability::Unavailable
    }

    fn enter_direct_read(&mut self) -> io::Result<()> {
        unsupported_xhttp_direct()
    }

    fn enter_direct_write(&mut self) -> io::Result<()> {
        unsupported_xhttp_direct()
    }
}
