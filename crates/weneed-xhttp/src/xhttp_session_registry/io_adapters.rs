// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

#[cfg(feature = "transport-xhttp")]
use super::SocketAddr;
use super::policy_types::{
    RegistrySelectedUploadReader, RegistrySessionState, RegistryUploadSource,
    RegistryUploadTerminal,
};
#[cfg(any(feature = "experimental-h1-async", feature = "transport-xhttp"))]
use super::Arc;
use super::{
    LegacySessionControl, PacketInboxError, PacketUpServerError, Read, XhttpH2LegacySessionLease,
    XhttpH2UnifiedUploadReader, io,
};

impl XhttpH2UnifiedUploadReader {
    #[cfg(feature = "transport-xhttp")]
    pub fn first_data_peer(&self) -> Option<SocketAddr> {
        match self.reader.as_ref()? {
            RegistrySelectedUploadReader::Packet(reader) => reader.first_data_peer(),
            RegistrySelectedUploadReader::Stream(reader) => reader.peer(),
        }
    }


    pub(super) fn take_selected_reader(
        state: &mut RegistrySessionState,
    ) -> Result<RegistrySelectedUploadReader, RegistryUploadTerminal> {
        let reader = match state.upload.source {
            RegistryUploadSource::Packet => state
                .upload
                .packet_reader
                .take()
                .map(RegistrySelectedUploadReader::Packet),
            RegistryUploadSource::Stream => state
                .upload
                .stream_reader
                .take()
                .map(RegistrySelectedUploadReader::Stream),
            RegistryUploadSource::Closed => {
                return Err(RegistryUploadTerminal::Eof);
            }
            RegistryUploadSource::Unresolved => {
                unreachable!("source selection must complete before transferring its reader")
            }
        };
        reader.ok_or_else(|| RegistryUploadTerminal::Error {
            kind: io::ErrorKind::BrokenPipe,
            message: "XHTTP upload reader ownership was lost".into(),
        })
    }

    pub(super) fn install_reader(
        &mut self,
        selected: Result<RegistrySelectedUploadReader, RegistryUploadTerminal>,
    ) {
        match selected {
            Ok(reader) => self.reader = Some(reader),
            Err(terminal) => {
                self.terminal = Some(terminal);
            }
        }
    }

    pub(super) fn finish_read(&mut self, result: io::Result<usize>) -> io::Result<usize> {
        match result {
            Ok(0) => {
                self.terminal = Some(RegistryUploadTerminal::Eof);
                Ok(0)
            }
            Err(error) => {
                let kind = error.kind();
                let message = error.to_string().into_boxed_str();
                self.terminal = Some(RegistryUploadTerminal::Error {
                    kind,
                    message: message.clone(),
                });
                Err(io::Error::new(kind, message.into_string()))
            }
            Ok(length) => Ok(length),
        }
    }

    #[cfg(any(feature = "experimental-h1-async", feature = "transport-xhttp"))]
    /// # Errors
    ///
    /// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
    pub async fn read_async(
        &mut self,
        output: &mut [u8],
        #[cfg(feature = "transport-xhttp")] allow_stream: bool,
    ) -> io::Result<usize> {
        if output.is_empty() {
            return Ok(0);
        }
        if let Some(terminal) = &self.terminal {
            return terminal.read_result();
        }
        while self.reader.is_none() && self.terminal.is_none() {
            let transition = Arc::clone(&self.transition);
            let notified = transition.selected_async.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let selected = {
                let mut state = transition
                    .state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                (state.upload.source != RegistryUploadSource::Unresolved)
                    .then(|| Self::take_selected_reader(&mut state))
            };
            if let Some(selected) = selected {
                self.install_reader(selected);
                break;
            }
            tokio::select! {
                () = &mut notified => {}
                () = transition.cancellation.cancelled() => {
                    self.terminal = Some(RegistryUploadTerminal::Error {
                        kind: io::ErrorKind::ConnectionAborted,
                        message: "XHTTP packet-up application stream was cancelled".into(),
                    });
                }
            }
        }
        let result = match self.reader.as_mut() {
            Some(RegistrySelectedUploadReader::Packet(reader)) => reader.read_async(output).await,
            #[cfg(feature = "transport-xhttp")]
            Some(RegistrySelectedUploadReader::Stream(reader)) if allow_stream => {
                reader.read_async(output).await
            }
            Some(RegistrySelectedUploadReader::Stream(_)) => Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "async application requires packet-up",
            )),
            None => self.terminal.as_ref().map_or_else(
                || Err(io::Error::other("resolved upload reader missing terminal state")),
                RegistryUploadTerminal::read_result,
            ),
        };
        self.finish_read(result)
    }
}

impl Read for XhttpH2UnifiedUploadReader {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        self.read_inner(output)
    }
}


impl XhttpH2UnifiedUploadReader {
    fn read_inner(&mut self, output: &mut [u8]) -> io::Result<usize> {
        if output.is_empty() {
            return Ok(0);
        }
        if let Some(terminal) = &self.terminal {
            return terminal.read_result();
        }
        if self.reader.is_none() {
            let selected = {
                let mut state = self
                    .transition
                    .state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                while state.upload.source == RegistryUploadSource::Unresolved {
                    state = self
                        .transition
                        .selected
                        .wait(state)
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                }
                Self::take_selected_reader(&mut state)
            };
            self.install_reader(selected);
        }
        let result = match self.reader.as_mut() {
            Some(RegistrySelectedUploadReader::Packet(reader)) => reader.read(output),
            Some(RegistrySelectedUploadReader::Stream(reader)) => reader.read(output),
            None => self.terminal.as_ref().map_or_else(
                || Err(io::Error::other("resolved upload reader missing terminal state")),
                RegistryUploadTerminal::read_result,
            ),
        };
        self.finish_read(result)
    }
}

impl XhttpH2LegacySessionLease {
    #[must_use]
    pub fn control(&self) -> &LegacySessionControl {
        &self.session.legacy_control
    }

    pub fn mark_stream_up_payload(&self) {
        self.session.mark_stream_up_anchored();
    }

    /// A successful response end relinquishes only the download. The
    /// application's cancellation guard retains authority over the session.
    pub fn finish_download(&self) {
        self.session.finish_download();
    }

    pub fn cancel(&self) {
        self.session.close_application();
        if let Some(registry) = self.registry.upgrade() {
            registry.remove_if_same(&self.session_id, &self.session);
        }
    }
}

pub(super) const fn packet_up_error_is_terminal(error: &PacketUpServerError) -> bool {
    matches!(
        error,
        PacketUpServerError::Cancelled
            | PacketUpServerError::Closed
            | PacketUpServerError::Inbox(
                PacketInboxError::Closed | PacketInboxError::InvariantViolation
            )
    )
}
