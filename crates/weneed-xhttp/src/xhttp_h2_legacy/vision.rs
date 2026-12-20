// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Vision must retain the HTTP framing owner for both logical directions.

use std::io;
use weneed_stream_transport::VisionDirectIo;
use weneed_vision_core::RawBypassCapability;

fn unsupported_xhttp_direct() -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "Vision cannot bypass the logical XHTTP carrier",
    ))
}

impl VisionDirectIo for super::XhttpH2LegacyApplicationUpload {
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

impl VisionDirectIo for super::LegacyDownlinkWriter {
    fn direct_capability(&self) -> RawBypassCapability {
        RawBypassCapability::Unavailable
    }

    fn enter_direct_read(&mut self) -> io::Result<()> {
        unsupported_xhttp_direct()
    }

    fn enter_direct_write(&mut self) -> io::Result<()> {
        unsupported_xhttp_direct()
    }

    fn preferred_write_chunk(&self) -> Option<usize> {
        Self::preferred_write_chunk(self)
    }
}
