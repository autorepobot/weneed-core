// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::fmt;
use std::io::{self, Read, Write};

use aws_lc_rs::constant_time;
use weneed_vless_encryption::{
    AEAD_TAG_LEN, CryptoError, DirectHeaderMasker, EstablishedCrypto, HeaderMasker, InboundBootstrap,
    MAX_RECORD_PLAINTEXT_LEN, RECORD_HEADER_LEN, RecordOpener, RecordSealer, decode_record_header,
};
use zeroize::{Zeroize, Zeroizing};

#[cfg(feature = "experimental-vless-raw-async")]
use crate::encryption_direct::EncryptionDirectControl;

/// Failure while materializing authenticated VLESS encryption record state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EncryptedVlessStreamBuildError(CryptoError);

impl fmt::Display for EncryptedVlessStreamBuildError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("failed to initialize VLESS encryption record state")
    }
}

impl std::error::Error for EncryptedVlessStreamBuildError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.0)
    }
}

impl From<CryptoError> for EncryptedVlessStreamBuildError {
    fn from(error: CryptoError) -> Self {
        Self(error)
    }
}

struct PendingWrite {
    plaintext: Zeroizing<Vec<u8>>,
    wire: Zeroizing<Vec<u8>>,
    offset: usize,
}

enum ReadState {
    ServerRandom {
        crypto: EstablishedCrypto,
        bytes: Zeroizing<[u8; 16]>,
        filled: usize,
        mask_headers: bool,
    },
    PendingPadding {
        crypto: EstablishedCrypto,
        bytes: Zeroizing<Vec<u8>>,
        filled: usize,
    },
    Header {
        bytes: [u8; RECORD_HEADER_LEN],
        filled: usize,
    },
    Body {
        header: [u8; RECORD_HEADER_LEN],
        bytes: Zeroizing<Vec<u8>>,
        filled: usize,
    },
    Direct {
        masker: Option<DirectHeaderMasker>,
    },
    CleanEof,
    Failed(io::ErrorKind),
    Transition,
}

/// Synchronous authenticated record adapter for an established VLESS encryption session.
///
/// The adapter is deliberately independent of sockets, deadlines, and cancellation.
/// Those behaviors remain properties of the wrapped `Read + Write` transport.
pub struct EncryptedVlessStream<S> {
    inner: S,
    sealer: Option<RecordSealer>,
    opener: Option<RecordOpener>,
    outbound_masker: Option<HeaderMasker>,
    inbound_masker: Option<HeaderMasker>,
    outbound_prefix: Zeroizing<Vec<u8>>,
    read_state: ReadState,
    plaintext: Zeroizing<Vec<u8>>,
    plaintext_offset: usize,
    pending_write: Option<PendingWrite>,
    write_failed: Option<io::ErrorKind>,
    write_direct: bool,
    direct_allowed: bool,
    outbound_direct_masker: Option<DirectHeaderMasker>,
    /// Optional metadata sink; never supplies Direct requests or changes IO.
    #[cfg(feature = "experimental-vless-raw-async")]
    direct_observation: Option<EncryptionDirectControl>,
}

impl<S> EncryptedVlessStream<S> {
    /// Preferred plaintext prefix for the next carrier write. A committed
    /// retry owns its original prefix even if the caller's hint changes.
    /// If a carrier cannot contain a single record it must fragment it.
    #[must_use]
    pub fn write_limit(&self, carrier: Option<usize>) -> usize {
        if let Some(pending) = &self.pending_write {
            return pending.plaintext.len();
        }
        if self.write_direct {
            // Only the inner record layer has ended. A retained carrier
            // still owns its entire payload budget. Without it, allow one
            // complete TLS wire record while keeping retry storage bounded.
            let maximum = weneed_vision_core::MAX_TLS_RECORD_WIRE_BYTES;
            return carrier.map_or(maximum, |limit| limit.clamp(1, maximum));
        }
        carrier
            .and_then(|limit| limit.checked_sub(self.outbound_prefix.len()))
            .and_then(|limit| limit.checked_sub(RECORD_HEADER_LEN + AEAD_TAG_LEN))
            .filter(|&limit| limit != 0)
            .map_or(MAX_RECORD_PLAINTEXT_LEN, |limit| limit.min(MAX_RECORD_PLAINTEXT_LEN))
    }

    /// Observe actual inner-record transitions and successful Direct IO only.
    /// The caller installs this before driving the client body. No request is
    /// issued and the existing XOR/outer transport objects remain in place.
    #[cfg(feature = "experimental-vless-raw-async")]
    pub fn install_direct_observation(&mut self, observation: EncryptionDirectControl) {
        if matches!(self.read_state, ReadState::Direct { .. }) {
            observation.commit_read();
        }
        if self.write_direct {
            observation.commit_write();
        }
        self.direct_observation = Some(observation);
    }

    #[cfg(feature = "experimental-vless-raw-async")]
    fn observe_direct_write(&self, accepted: usize) {
        if self.write_direct
            && let Some(observation) = &self.direct_observation
        {
            observation.raw_write_accepted_add(accepted);
        }
    }

    /// Sum of the record codec's own heap buffer capacities: inbound wire,
    /// decrypted plaintext, outbound prefix and any pending record buffers.
    /// Read-only registration support for the async server driver; the
    /// sync engine never calls this.
    #[cfg(feature = "experimental-vless-raw-async")]
    pub fn registered_buffer_capacity(&self) -> usize {
        let mut total = self.outbound_prefix.capacity() + self.plaintext.capacity();
        if let Some(pending) = &self.pending_write {
            total += pending.plaintext.capacity() + pending.wire.capacity();
        }
        match &self.read_state {
            ReadState::PendingPadding { bytes, .. } | ReadState::Body { bytes, .. } => {
                total += bytes.capacity();
            }
            ReadState::ServerRandom { .. }
            | ReadState::Header { .. }
            | ReadState::Direct { .. }
            | ReadState::CleanEof
            | ReadState::Failed(_)
            | ReadState::Transition => {}
        }
        total
    }

    /// Read-side Direct committed and every already-decrypted plaintext byte
    /// delivered: the next `read` returns raw carrier bytes. Read-only
    /// accounting support for the async server driver; the sync
    /// engine never calls this.
    #[cfg(feature = "experimental-vless-raw-async")]
    pub fn direct_raw_read_ready(&self) -> bool {
        matches!(self.read_state, ReadState::Direct { .. })
            && self.plaintext_offset == self.plaintext.len()
    }

    /// Whether the write side ended AEAD records. Read-only accounting
    /// support for the async server driver; the sync engine never
    /// calls this.
    #[cfg(feature = "experimental-vless-raw-async")]
    pub const fn is_direct_write(&self) -> bool {
        self.write_direct
    }
    /// Wraps an already-authenticated transport without performing any I/O.
    ///
    /// # Errors
    ///
    /// Returns an error when the negotiated record parameters cannot initialize
    /// the authenticated record state.
    pub fn new(
        inner: S,
        crypto: EstablishedCrypto,
    ) -> Result<Self, EncryptedVlessStreamBuildError> {
        let sealer = RecordSealer::new_with_sequence(
            crypto.cipher(),
            crypto.outbound_context(),
            crypto.united_key(),
            crypto.outbound_sequence(),
        )?;
        let outbound_masker = crypto
            .outbound_mask_iv()
            .map(|iv| HeaderMasker::new(crypto.united_key(), iv));
        let outbound_prefix = Zeroizing::new(crypto.outbound_prefix().to_vec());

        let (opener, inbound_masker, read_state) = match crypto.inbound() {
            InboundBootstrap::Ready {
                context,
                sequence,
                mask_iv,
                pending_padding_len: None,
            } => (
                Some(RecordOpener::new_with_sequence(
                    crypto.cipher(),
                    context,
                    crypto.united_key(),
                    *sequence,
                )?),
                mask_iv.map(|iv| HeaderMasker::new(crypto.united_key(), &iv)),
                empty_header_state(),
            ),
            InboundBootstrap::Ready {
                pending_padding_len: Some(length),
                ..
            } => {
                let length = *length;
                (
                    None,
                    None,
                    ReadState::PendingPadding {
                        crypto,
                        bytes: Zeroizing::new(vec![0_u8; length]),
                        filled: 0,
                    },
                )
            }
            InboundBootstrap::ServerRandom => {
                let mask_headers = crypto.outbound_mask_iv().is_some();
                (
                    None,
                    None,
                    ReadState::ServerRandom {
                        crypto,
                        bytes: Zeroizing::new([0_u8; 16]),
                        filled: 0,
                        mask_headers,
                    },
                )
            }
        };

        Ok(Self {
            inner,
            sealer: Some(sealer),
            opener,
            outbound_masker,
            inbound_masker,
            outbound_prefix,
            read_state,
            plaintext: Zeroizing::new(Vec::new()),
            plaintext_offset: 0,
            pending_write: None,
            write_failed: None,
            write_direct: false,
            direct_allowed: true,
            outbound_direct_masker: None,
            #[cfg(feature = "experimental-vless-raw-async")]
            direct_observation: None,
        })
    }

    /// Wraps an already-authenticated transport with Vision Direct bypass disabled
    /// (for carried/multiplexed streams such as Mux and Reverse).
    ///
    /// # Errors
    ///
    /// Returns an error when the negotiated record parameters cannot initialize
    /// the authenticated record state.
    pub fn new_no_direct(
        inner: S,
        crypto: EstablishedCrypto,
    ) -> Result<Self, EncryptedVlessStreamBuildError> {
        Self::new(inner, crypto).map(|stream| stream.with_direct_allowed(false))
    }

    /// Configures whether Vision Direct bypass is permitted on this encrypted stream.
    #[must_use]
    pub const fn with_direct_allowed(mut self, allowed: bool) -> Self {
        self.direct_allowed = allowed;
        self
    }

    /// Returns a shared reference to the wrapped transport.
    #[must_use]
    pub const fn get_ref(&self) -> &S {
        &self.inner
    }

    /// Returns a mutable reference to the wrapped transport.
    pub const fn get_mut(&mut self) -> &mut S {
        &mut self.inner
    }

    /// Ends inbound AEAD records after delivery of the last framed Vision bytes.
    ///
    /// Already authenticated plaintext is delivered before direct carrier bytes.
    /// The underlying transport and full-random header-mask offset remain owned
    /// here; this transition never bypasses an outer Reality or XHTTP layer.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` if a handshake or encrypted record is incomplete,
    /// or the recorded read failure if the direction has already failed.
    pub fn enter_direct_read(&mut self) -> io::Result<()> {
        if !self.direct_allowed {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "VLESS encrypted Direct read is disabled on this carrier",
            ));
        }
        match self.read_state {
            ReadState::Direct { .. } | ReadState::CleanEof => return Ok(()),
            ReadState::Header { filled: 0, .. } if self.opener.is_some() => {}
            ReadState::Failed(kind) => {
                return Err(io::Error::new(kind, "VLESS encrypted read side failed"));
            }
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "VLESS Direct read requires a complete encrypted record",
                ));
            }
        }
        self.read_state = ReadState::Direct {
            masker: self.inbound_masker.take().map(HeaderMasker::into_direct),
        };
        self.opener = None;
        #[cfg(feature = "experimental-vless-raw-async")]
        if let Some(observation) = &self.direct_observation {
            observation.commit_read();
        }
        Ok(())
    }

    /// Ends outbound AEAD records after the final Vision frame is committed.
    ///
    /// The caller must finish the accepted plaintext write and flush the carrier
    /// before calling this method. The underlying write direction stays wrapped,
    /// including its shutdown behavior and full-random header-mask offset.
    ///
    /// # Errors
    ///
    /// Returns `WouldBlock` while a plaintext write still needs its exact retry,
    /// `InvalidInput` before an outbound handshake prefix is written, or the
    /// recorded write failure when the direction cannot write.
    pub fn enter_direct_write(&mut self) -> io::Result<()> {
        if !self.direct_allowed {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "VLESS encrypted Direct write is disabled on this carrier",
            ));
        }
        if let Some(kind) = self.write_failed {
            return Err(io::Error::new(kind, "VLESS encrypted write side failed"));
        }
        if self.write_direct {
            return Ok(());
        }
        if self.pending_write.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "retry the pending VLESS plaintext before Direct",
            ));
        }
        if !self.outbound_prefix.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "VLESS Direct write requires a committed handshake prefix",
            ));
        }
        self.outbound_direct_masker = self.outbound_masker.take().map(HeaderMasker::into_direct);
        self.write_direct = true;
        self.sealer = None;
        #[cfg(feature = "experimental-vless-raw-async")]
        if let Some(observation) = &self.direct_observation {
            observation.commit_write();
        }
        Ok(())
    }

    /// Recovers the wrapped transport only when no accepted state would be discarded.
    ///
    /// # Errors
    ///
    /// Returns the boxed stream unchanged when plaintext or a partial encrypted
    /// write remains buffered.
    pub fn into_inner(self) -> Result<S, Box<Self>> {
        let read_idle = self.plaintext_offset == self.plaintext.len()
            && matches!(
                self.read_state,
                ReadState::Header { filled: 0, .. }
                    | ReadState::Direct { masker: None }
                    | ReadState::CleanEof
            );
        if self.pending_write.is_none() && read_idle && self.outbound_direct_masker.is_none() {
            Ok(self.inner)
        } else {
            Err(Box::new(self))
        }
    }

    /// Splits the wrapped duplex while preserving independent authenticated
    /// read and write state, plus caller-owned transport metadata.
    ///
    /// # Errors
    ///
    /// Returns the error produced by `split` without partially constructing
    /// either encrypted half.
    pub fn try_split_with<R, W, T, E>(
        self,
        split: impl FnOnce(S) -> Result<(R, W, T), E>,
    ) -> Result<(EncryptedVlessStream<R>, EncryptedVlessStream<W>, T), E> {
        let Self {
            inner,
            sealer,
            opener,
            outbound_masker,
            inbound_masker,
            outbound_prefix,
            read_state,
            plaintext,
            plaintext_offset,
            pending_write,
            write_failed,
            write_direct,
            direct_allowed,
            outbound_direct_masker,
            #[cfg(feature = "experimental-vless-raw-async")]
            direct_observation,
        } = self;
        let (reader, writer, metadata) = split(inner)?;
        let read_half = EncryptedVlessStream {
            inner: reader,
            sealer: None,
            opener,
            outbound_masker: None,
            inbound_masker,
            outbound_prefix: Zeroizing::new(Vec::new()),
            read_state,
            plaintext,
            plaintext_offset,
            pending_write: None,
            write_failed: Some(io::ErrorKind::Unsupported),
            write_direct: false,
            direct_allowed,
            outbound_direct_masker: None,
            #[cfg(feature = "experimental-vless-raw-async")]
            direct_observation: direct_observation.clone(),
        };
        let write_half = EncryptedVlessStream {
            inner: writer,
            sealer,
            opener: None,
            outbound_masker,
            inbound_masker: None,
            outbound_prefix,
            read_state: ReadState::Failed(io::ErrorKind::Unsupported),
            plaintext: Zeroizing::new(Vec::new()),
            plaintext_offset: 0,
            pending_write,
            write_failed,
            write_direct,
            direct_allowed,
            outbound_direct_masker,
            #[cfg(feature = "experimental-vless-raw-async")]
            direct_observation,
        };
        Ok((read_half, write_half, metadata))
    }

    fn set_read_failure(&mut self, kind: io::ErrorKind, message: &'static str) -> io::Error {
        self.read_state = ReadState::Failed(kind);
        io::Error::new(kind, message)
    }

    fn set_write_failure(&mut self, kind: io::ErrorKind, message: &'static str) -> io::Error {
        self.write_failed = Some(kind);
        io::Error::new(kind, message)
    }

    fn expose_plaintext(&mut self, output: &mut [u8]) -> usize {
        let remaining = self.plaintext.get(self.plaintext_offset..).unwrap_or(&[]);
        let copied = remaining.len().min(output.len());
        if let (Some(dst), Some(src)) = (output.get_mut(..copied), remaining.get(..copied)) {
            dst.copy_from_slice(src);
        }
        self.plaintext_offset += copied;
        if self.plaintext_offset == self.plaintext.len() {
            self.plaintext.clear();
            self.plaintext_offset = 0;
        }
        copied
    }

    fn install_ready_after_padding(
        &mut self,
        crypto: &EstablishedCrypto,
    ) -> Result<(), CryptoError> {
        let InboundBootstrap::Ready {
            context,
            sequence,
            mask_iv,
            pending_padding_len: Some(_),
        } = crypto.inbound()
        else {
            return Err(CryptoError::InvalidInput);
        };
        let next_sequence = sequence.checked_add(1).ok_or(CryptoError::InvalidInput)?;
        self.opener = Some(RecordOpener::new_with_sequence(
            crypto.cipher(),
            context,
            crypto.united_key(),
            next_sequence,
        )?);
        self.inbound_masker = mask_iv.map(|iv| HeaderMasker::new(crypto.united_key(), &iv));
        self.read_state = empty_header_state();
        Ok(())
    }

    fn install_ready_after_server_random(
        &mut self,
        crypto: &EstablishedCrypto,
        server_random: &[u8; 16],
        mask_headers: bool,
    ) -> Result<(), CryptoError> {
        self.opener = Some(RecordOpener::new_with_sequence(
            crypto.cipher(),
            server_random,
            crypto.united_key(),
            0,
        )?);
        self.inbound_masker =
            mask_headers.then(|| HeaderMasker::new(crypto.united_key(), server_random));
        self.read_state = empty_header_state();
        Ok(())
    }
}

impl<S> crate::vision_direct::VisionDirectIo for EncryptedVlessStream<S> {
    fn direct_capability(&self) -> weneed_vision_core::RawBypassCapability {
        if self.direct_allowed {
            weneed_vision_core::RawBypassCapability::BufferedCopy
        } else {
            weneed_vision_core::RawBypassCapability::Unavailable
        }
    }

    fn enter_direct_read(&mut self) -> io::Result<()> {
        Self::enter_direct_read(self)
    }

    fn enter_direct_write(&mut self) -> io::Result<()> {
        Self::enter_direct_write(self)
    }
}

impl<S: Read> Read for EncryptedVlessStream<S> {
    #[allow(
        clippy::too_many_lines,
        reason = "Linear state transitions keep retry-state ownership auditable in one loop"
    )]
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        if output.is_empty() {
            return Ok(0);
        }
        if self.plaintext_offset < self.plaintext.len() {
            return Ok(self.expose_plaintext(output));
        }

        loop {
            let state = std::mem::replace(&mut self.read_state, ReadState::Transition);
            match state {
                ReadState::ServerRandom {
                    crypto,
                    mut bytes,
                    mut filled,
                    mask_headers,
                } => match fill_from(&mut self.inner, bytes.as_mut(), &mut filled) {
                    Ok(FillOutcome::Complete) => {
                        if self
                            .install_ready_after_server_random(&crypto, &bytes, mask_headers)
                            .is_err()
                        {
                            return Err(self.set_read_failure(
                                io::ErrorKind::InvalidData,
                                "invalid VLESS server-random record state",
                            ));
                        }
                    }
                    Ok(FillOutcome::Eof) => {
                        return Err(self.set_read_failure(
                            io::ErrorKind::UnexpectedEof,
                            "truncated VLESS server-random prefix",
                        ));
                    }
                    Err(error) if is_retryable(error.kind()) => {
                        self.read_state = ReadState::ServerRandom {
                            crypto,
                            bytes,
                            filled,
                            mask_headers,
                        };
                        return Err(error);
                    }
                    Err(error) => {
                        self.read_state = ReadState::Failed(error.kind());
                        return Err(error);
                    }
                },
                ReadState::PendingPadding {
                    crypto,
                    mut bytes,
                    mut filled,
                } => match fill_from(&mut self.inner, bytes.as_mut(), &mut filled) {
                    Ok(FillOutcome::Complete) => {
                        if crypto.authenticate_pending_padding(&bytes).is_err() {
                            return Err(self.set_read_failure(
                                io::ErrorKind::InvalidData,
                                "VLESS handshake padding authentication failed",
                            ));
                        }
                        if self.install_ready_after_padding(&crypto).is_err() {
                            return Err(self.set_read_failure(
                                io::ErrorKind::InvalidData,
                                "invalid VLESS post-padding record state",
                            ));
                        }
                    }
                    Ok(FillOutcome::Eof) => {
                        return Err(self.set_read_failure(
                            io::ErrorKind::UnexpectedEof,
                            "truncated VLESS handshake padding",
                        ));
                    }
                    Err(error) if is_retryable(error.kind()) => {
                        self.read_state = ReadState::PendingPadding {
                            crypto,
                            bytes,
                            filled,
                        };
                        return Err(error);
                    }
                    Err(error) => {
                        self.read_state = ReadState::Failed(error.kind());
                        return Err(error);
                    }
                },
                ReadState::Header {
                    mut bytes,
                    mut filled,
                } => match fill_from(&mut self.inner, &mut bytes, &mut filled) {
                    Ok(FillOutcome::Complete) => {
                        if let Some(masker) = self.inbound_masker.as_mut()
                            && masker.apply(&mut bytes).is_err()
                        {
                            return Err(self.set_read_failure(
                                io::ErrorKind::InvalidData,
                                "invalid VLESS encrypted record header mask",
                            ));
                        }
                        let Ok(length) = decode_record_header(&bytes) else {
                            return Err(self.set_read_failure(
                                io::ErrorKind::InvalidData,
                                "invalid VLESS encrypted record header",
                            ));
                        };
                        self.read_state = ReadState::Body {
                            header: bytes,
                            bytes: Zeroizing::new(vec![0_u8; length]),
                            filled: 0,
                        };
                    }
                    Ok(FillOutcome::Eof) if filled == 0 => {
                        self.read_state = ReadState::CleanEof;
                        return Ok(0);
                    }
                    Ok(FillOutcome::Eof) => {
                        return Err(self.set_read_failure(
                            io::ErrorKind::UnexpectedEof,
                            "truncated VLESS encrypted record header",
                        ));
                    }
                    Err(error) if is_retryable(error.kind()) => {
                        self.read_state = ReadState::Header { bytes, filled };
                        return Err(error);
                    }
                    Err(error) => {
                        self.read_state = ReadState::Failed(error.kind());
                        return Err(error);
                    }
                },
                ReadState::Body {
                    header,
                    mut bytes,
                    mut filled,
                } => match fill_from(&mut self.inner, bytes.as_mut(), &mut filled) {
                    Ok(FillOutcome::Complete) => {
                        let mut record =
                            Zeroizing::new(Vec::with_capacity(RECORD_HEADER_LEN + bytes.len()));
                        record.extend_from_slice(&header);
                        record.extend_from_slice(&bytes);
                        let Some(opener) = self.opener.as_mut() else {
                            return Err(self.set_read_failure(
                                io::ErrorKind::InvalidData,
                                "missing VLESS encrypted record opener",
                            ));
                        };
                        let Ok(plaintext) = opener.open_next(&record) else {
                            return Err(self.set_read_failure(
                                io::ErrorKind::InvalidData,
                                "VLESS encrypted record authentication failed",
                            ));
                        };
                        self.plaintext = Zeroizing::new(plaintext);
                        self.plaintext_offset = 0;
                        self.read_state = empty_header_state();
                        return Ok(self.expose_plaintext(output));
                    }
                    Ok(FillOutcome::Eof) => {
                        return Err(self.set_read_failure(
                            io::ErrorKind::UnexpectedEof,
                            "truncated VLESS encrypted record body",
                        ));
                    }
                    Err(error) if is_retryable(error.kind()) => {
                        self.read_state = ReadState::Body {
                            header,
                            bytes,
                            filled,
                        };
                        return Err(error);
                    }
                    Err(error) => {
                        self.read_state = ReadState::Failed(error.kind());
                        return Err(error);
                    }
                },
                ReadState::Direct { mut masker } => match self.inner.read(output) {
                    Ok(0) => {
                        self.read_state = ReadState::CleanEof;
                        return Ok(0);
                    }
                    Ok(read) => {
                        if let Some(masker) = masker.as_mut()
                            && output
                                .get_mut(..read)
                                .is_none_or(|chunk| masker.unmask(chunk).is_err())
                        {
                            return Err(self.set_read_failure(
                                io::ErrorKind::InvalidData,
                                "failed to unmask VLESS Direct record headers",
                            ));
                        }
                        self.read_state = ReadState::Direct { masker };
                        #[cfg(feature = "experimental-vless-raw-async")]
                        if let Some(observation) = &self.direct_observation {
                            observation.raw_read_add(read);
                        }
                        return Ok(read);
                    }
                    Err(error)
                        if is_retryable(error.kind())
                            || error.kind() == io::ErrorKind::Interrupted =>
                    {
                        self.read_state = ReadState::Direct { masker };
                        return Err(error);
                    }
                    Err(error) => {
                        self.read_state = ReadState::Failed(error.kind());
                        return Err(error);
                    }
                },
                ReadState::CleanEof => {
                    self.read_state = ReadState::CleanEof;
                    return Ok(0);
                }
                ReadState::Failed(kind) => {
                    self.read_state = ReadState::Failed(kind);
                    return Err(io::Error::new(kind, "VLESS encrypted read side failed"));
                }
                ReadState::Transition => {
                    return Err(self.set_read_failure(
                        io::ErrorKind::InvalidData,
                        "invalid VLESS encrypted read transition",
                    ));
                }
            }
        }
    }
}

impl<S: Write> EncryptedVlessStream<S> {
    /// Send one bounded prefix under the current carrier's payload hint.
    /// Direct writes have no inner record header or authentication tag.
    ///
    /// # Errors
    /// Propagates the same transport, retry and codec errors as a normal write.
    pub fn write_for_carrier(&mut self, input: &[u8], carrier: Option<usize>) -> io::Result<usize> {
        if let Some(kind) = self.write_failed {
            return Err(io::Error::new(kind, "VLESS encrypted write side failed"));
        }
        if input.is_empty() {
            return Ok(0);
        }

        if let Some(pending) = self.pending_write.as_ref() {
            let accepted = pending.plaintext.len();
            if input.get(..accepted).is_none_or(|prefix| {
                constant_time::verify_slices_are_equal(prefix, pending.plaintext.as_slice())
                    .is_err()
            }) {
                return Err(self.set_write_failure(
                    io::ErrorKind::InvalidInput,
                    "retry changed a partially written VLESS plaintext record",
                ));
            }
            self.drain_pending()?;
            #[cfg(feature = "experimental-vless-raw-async")]
            self.observe_direct_write(accepted);
            return Ok(accepted);
        }

        let accepted = input.len().min(self.write_limit(carrier));
        let plaintext = Zeroizing::new(input.get(..accepted).unwrap_or(input).to_vec());
        if self.write_direct {
            let mut wire = Zeroizing::new(plaintext.to_vec());
            if let Some(masker) = self.outbound_direct_masker.as_mut()
                && masker.mask(&mut wire).is_err()
            {
                return Err(self.set_write_failure(
                    io::ErrorKind::InvalidData,
                    "failed to mask VLESS Direct record headers",
                ));
            }
            self.pending_write = Some(PendingWrite {
                plaintext,
                wire,
                offset: 0,
            });
            self.drain_pending()?;
            #[cfg(feature = "experimental-vless-raw-async")]
            self.observe_direct_write(accepted);
            return Ok(accepted);
        }
        let Some(record_sealer) = self.sealer.as_mut() else {
            return Err(self.set_write_failure(
                io::ErrorKind::Unsupported,
                "VLESS encrypted read half cannot write",
            ));
        };
        let sealed_record = record_sealer.seal_next(&plaintext);
        let Ok(mut record) = sealed_record else {
            return Err(self.set_write_failure(
                io::ErrorKind::InvalidData,
                "failed to seal VLESS encrypted record",
            ));
        };
        if let Some(masker) = self.outbound_masker.as_mut() {
            let Some(header) = record.first_chunk_mut::<RECORD_HEADER_LEN>() else {
                return Err(self.set_write_failure(
                    io::ErrorKind::InvalidData,
                    "invalid sealed VLESS record header",
                ));
            };
            if masker.apply(header).is_err() {
                return Err(self.set_write_failure(
                    io::ErrorKind::InvalidData,
                    "failed to mask VLESS encrypted record header",
                ));
            }
        }
        let mut wire = Zeroizing::new(Vec::with_capacity(
            self.outbound_prefix.len() + record.len(),
        ));
        wire.extend_from_slice(&self.outbound_prefix);
        self.outbound_prefix.clear();
        wire.extend_from_slice(&record);
        record.zeroize();
        self.pending_write = Some(PendingWrite {
            plaintext,
            wire,
            offset: 0,
        });
        self.drain_pending()?;
        Ok(accepted)
    }
}

impl<S: Write> Write for EncryptedVlessStream<S> {
    fn write(&mut self, input: &[u8]) -> io::Result<usize> {
        self.write_for_carrier(input, None)
    }

    fn flush(&mut self) -> io::Result<()> {
        if let Some(kind) = self.write_failed {
            return Err(io::Error::new(kind, "VLESS encrypted write side failed"));
        }
        if self.pending_write.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "retry the pending VLESS plaintext before flushing",
            ));
        }
        self.inner.flush()
    }
}

impl<S: Write> EncryptedVlessStream<S> {
    fn drain_pending(&mut self) -> io::Result<()> {
        loop {
            let Some(pending) = self.pending_write.as_mut() else {
                return Ok(());
            };
            let Some(remaining) = pending.wire.get(pending.offset..) else {
                self.pending_write = None;
                return Ok(());
            };
            match self.inner.write(remaining) {
                Ok(0) => {
                    return Err(self.set_write_failure(
                        io::ErrorKind::WriteZero,
                        "transport stopped during a VLESS encrypted record",
                    ));
                }
                Ok(written) => {
                    pending.offset += written;
                    if pending.offset == pending.wire.len() {
                        self.pending_write = None;
                        return Ok(());
                    }
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) if is_retryable(error.kind()) => return Err(error),
                Err(error) => {
                    self.write_failed = Some(error.kind());
                    return Err(error);
                }
            }
        }
    }
}

impl<S> fmt::Debug for EncryptedVlessStream<S> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let read_state = match self.read_state {
            ReadState::ServerRandom { .. } => "server-random",
            ReadState::PendingPadding { .. } => "pending-padding",
            ReadState::Header { .. } => "record-header",
            ReadState::Body { .. } => "record-body",
            ReadState::Direct { .. } => "direct",
            ReadState::CleanEof => "clean-eof",
            ReadState::Failed(_) => "failed",
            ReadState::Transition => "transition",
        };
        formatter
            .debug_struct("EncryptedVlessStream")
            .field("inner", &"[redacted]")
            .field("record_keys", &"[redacted]")
            .field("read_state", &read_state)
            .field("buffered_plaintext_bytes", &self.plaintext.len())
            .field(
                "pending_write_bytes",
                &self
                    .pending_write
                    .as_ref()
                    .map(|pending| pending.wire.len()),
            )
            .field("write_failed", &self.write_failed)
            .field("write_direct", &self.write_direct)
            .finish_non_exhaustive()
    }
}

enum FillOutcome {
    Complete,
    Eof,
}

fn fill_from(
    reader: &mut impl Read,
    bytes: &mut [u8],
    filled: &mut usize,
) -> io::Result<FillOutcome> {
    while let Some(remaining) = bytes.get_mut(*filled..)
        && !remaining.is_empty()
    {
        match reader.read(remaining) {
            Ok(0) => return Ok(FillOutcome::Eof),
            Ok(read) => *filled += read,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    Ok(FillOutcome::Complete)
}

const fn empty_header_state() -> ReadState {
    ReadState::Header {
        bytes: [0_u8; RECORD_HEADER_LEN],
        filled: 0,
    }
}

const fn is_retryable(kind: io::ErrorKind) -> bool {
    matches!(kind, io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut)
}

#[cfg(test)]
#[path = "unit_tests/inline/vless_encryption_stream_tests.rs"]
mod tests;
