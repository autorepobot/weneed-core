// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use crate::vision_direct::VisionDirectIo;
use std::error::Error;
use std::fmt;
use std::io::{self, Read, Write};

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
#[cfg(test)]
use weneed_vision_core::RawBypassCapability;
#[cfg(all(any(test, feature = "test-support"), feature = "experimental-vless-raw-async"))]
use weneed_vision_core::ServerHelloClassifier;
use weneed_vision_core::{
    ClientHelloClassifier, EncoderEffect, PaddingEntropy, PaddingParameters, PreparedFrame,
    TlsClassification, TlsClassifierLimits, VisionDeliveryId, VisionReadEffect, VisionReader,
    VisionReaderError, VisionWriteProgress, VisionWriteStart, VisionWriter, VisionWriterError,
    VisionWriterLimits, vision_tls_classifiers,
};

const VISION_READ_BUFFER_BYTES: usize = 16 * 1024;

/// Production entropy source for Vision padding.
///
/// Sampling uses rejection rather than modulo reduction, so every value in
/// `0..upper_exclusive` has the same probability.
pub struct SystemPaddingEntropy {
    random: SystemRandom,
}

impl SystemPaddingEntropy {
    #[must_use]
    pub fn new() -> Self {
        Self {
            random: SystemRandom::new(),
        }
    }
}

impl Default for SystemPaddingEntropy {
    fn default() -> Self {
        Self::new()
    }
}

/// Failure to sample production Vision padding.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SystemPaddingEntropyError {
    /// A caller requested an empty sampling range.
    EmptyRange,
    /// The operating-system random source was unavailable.
    Unavailable,
}

impl fmt::Display for SystemPaddingEntropyError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyRange => formatter.write_str("Vision padding range is empty"),
            Self::Unavailable => formatter.write_str("system entropy is unavailable"),
        }
    }
}

impl Error for SystemPaddingEntropyError {}

impl PaddingEntropy for SystemPaddingEntropy {
    type Error = SystemPaddingEntropyError;

    fn below(&mut self, upper_exclusive: u32) -> Result<u32, Self::Error> {
        if upper_exclusive == 0 {
            return Err(SystemPaddingEntropyError::EmptyRange);
        }

        // `threshold` is 2^32 modulo the requested range. Rejecting values
        // below it leaves an exact multiple of the range in the sample space.
        let threshold = upper_exclusive.wrapping_neg() % upper_exclusive;
        loop {
            let mut bytes = [0_u8; 4];
            self.random
                .fill(&mut bytes)
                .map_err(|_| SystemPaddingEntropyError::Unavailable)?;
            let sample = u32::from_ne_bytes(bytes);
            if sample >= threshold {
                return Ok(sample % upper_exclusive);
            }
        }
    }
}

/// Blocking Vision body adapter for one already-established VLESS stream.
///
/// Client and server constructors install opposite uplink/downlink roles while
/// sharing only the TLS classification summary. Direct explicitly hands each
/// direction to its framing owner; no private TLS buffers are inspected.
pub struct VisionStream<S, E = SystemPaddingEntropy> {
    inner: S,
    reader: VisionReader,
    writer: VisionWriter,
    classification: TlsClassification,
    entropy: E,
    read_buffer: Vec<u8>,
    read_offset: usize,
    pending_direct: Option<VisionDeliveryId>,
    read_finished: bool,
    deferred_read_error: Option<io::Error>,
    write_batch_bytes: usize,
    pending_direct_write: bool,
}

/// Direction-local client downlink decoder. It shares only the atomic nested
/// TLS classification summary with the corresponding writer.
pub struct VisionClientReadHalf<R> {
    inner: R,
    reader: VisionReader,
    read_buffer: Vec<u8>,
    read_offset: usize,
    pending_direct: Option<VisionDeliveryId>,
    read_finished: bool,
    deferred_read_error: Option<io::Error>,
}

impl<R: VisionDirectIo> VisionClientReadHalf<R> {
    /// Attach bounded metadata observation before the first Vision input.
    /// The ordinary constructors leave this experiment disabled.
    #[cfg(feature = "experimental-vision-observation")]
    #[must_use]
    pub fn enable_observation(&mut self, session: weneed_vision_core::VisionObservationSession) -> bool {
        self.reader.enable_observation(session)
    }

    #[cfg(feature = "experimental-vision-observation")]
    #[must_use]
    pub fn with_observation(
        mut self,
        session: Option<weneed_vision_core::VisionObservationSession>,
    ) -> Self {
        if let Some(session) = session {
            let enabled = self.enable_observation(session);
            debug_assert!(enabled, "fresh Native Vision read half");
        }
        self
    }

    pub fn inner_mut(&mut self) -> &mut R {
        &mut self.inner
    }

    /// Recovers the reader only after buffered content and its Direct handoff
    /// have been delivered, including any deferred handoff failure.
    ///
    /// # Errors
    ///
    /// Returns the wrapper unchanged while content, a Direct delivery token,
    /// or an unreported read error is retained. Continue reading the returned
    /// wrapper before retrying extraction.
    pub fn into_inner(self) -> Result<R, Box<Self>> {
        if self.read_offset < self.read_buffer.len()
            || self.pending_direct.is_some()
            || self.deferred_read_error.is_some()
        {
            Err(Box::new(self))
        } else {
            Ok(self.inner)
        }
    }

    fn finish_direct_read(&mut self) -> io::Result<()> {
        if let Some(delivery) = self.pending_direct {
            debug_assert_eq!(self.read_buffer, [] as [u8; 0]);
            self.inner.enter_direct_read()?;
            self.reader
                .confirm_direct_delivery(delivery)
                .map_err(reader_error)?;
            self.pending_direct = None;
        }
        Ok(())
    }

    fn buffered_read(&mut self, output: &mut [u8]) -> Option<usize> {
        let available = self.read_buffer.get(self.read_offset..).unwrap_or(&[]);
        if available.is_empty() {
            self.read_buffer.clear();
            self.read_offset = 0;
            return None;
        }
        let copied = available.len().min(output.len());
        let (dst, src) = (output.get_mut(..copied)?, available.get(..copied)?);
        dst.copy_from_slice(src);
        #[cfg(feature = "experimental-vision-observation")]
        self.reader.observe_read_delivery(dst);
        self.read_offset += copied;
        if self.read_offset == self.read_buffer.len() {
            self.read_buffer.clear();
            self.read_offset = 0;
            if let Err(error) = self.finish_direct_read() {
                self.deferred_read_error = Some(error);
            }
        }
        Some(copied)
    }

    fn install_read_output(
        &mut self,
        content: Vec<u8>,
        effect: Option<VisionReadEffect>,
    ) -> io::Result<()> {
        debug_assert_eq!(self.read_buffer, [] as [u8; 0]);
        self.read_buffer = content;
        self.read_offset = 0;
        if let Some(VisionReadEffect::SwitchToRawAfterDelivery { delivery, .. }) = effect {
            self.pending_direct = Some(delivery);
            if self.read_buffer.is_empty() {
                self.finish_direct_read()?;
            }
        }
        Ok(())
    }
}

impl<R: Read + VisionDirectIo> Read for VisionClientReadHalf<R> {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        if output.is_empty() {
            return Ok(0);
        }
        if let Some(error) = self.deferred_read_error.take() {
            return Err(error);
        }
        loop {
            if let Some(copied) = self.buffered_read(output) {
                return Ok(copied);
            }
            if let Some(error) = self.deferred_read_error.take() {
                return Err(error);
            }
            self.finish_direct_read()?;
            if self.read_finished {
                return Ok(0);
            }
            let mut input = [0_u8; VISION_READ_BUFFER_BYTES];
            let read = self.inner.read(&mut input)?;
            let decoded = if read == 0 {
                let decoded = self.reader.finish().map_err(reader_error)?;
                self.read_finished = true;
                decoded
            } else {
                let slice = input.get(..read).unwrap_or(&input);
                self.reader.push(slice).map_err(reader_error)?
            };
            self.install_read_output(decoded.content, decoded.effect)?;
        }
    }
}

/// Direction-local client uplink encoder. No decoder or transport read state
/// is placed behind its write path.
pub struct VisionClientWriteHalf<W, E = SystemPaddingEntropy> {
    inner: W,
    writer: VisionWriter,
    entropy: E,
    write_batch_bytes: usize,
    pending_direct_write: bool,
}

impl<W: VisionDirectIo> VisionClientWriteHalf<W, SystemPaddingEntropy> {
    #[must_use]
    pub fn new(inner: W, user_id: [u8; 16], classifier: ClientHelloClassifier) -> Self {
        Self::new_with_padding(inner, user_id, classifier, PaddingParameters::default())
    }

    #[must_use]
    pub fn new_with_padding(
        inner: W,
        user_id: [u8; 16],
        classifier: ClientHelloClassifier,
        padding: PaddingParameters,
    ) -> Self {
        Self::with_entropy_and_padding(
            inner,
            user_id,
            classifier,
            padding,
            SystemPaddingEntropy::new(),
        )
    }
    /// Server downlink mirror of `VisionClientWriteHalf::new` (test fixtures).
    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-vless-raw-async"))]
    #[must_use]
    pub fn new_server_downlink(
        inner: W,
        user_id: [u8; 16],
        classifier: ServerHelloClassifier,
    ) -> Self {
        let limits = VisionWriterLimits::default();
        let capability = inner.direct_capability();
        Self {
            inner,
            writer: VisionWriter::downlink(
                user_id,
                classifier,
                PaddingParameters::default(),
                limits,
                capability,
            ),
            entropy: SystemPaddingEntropy::new(),
            write_batch_bytes: limits.batch_bytes(),
            pending_direct_write: false,
        }
    }
}

impl<W: VisionDirectIo, E> VisionClientWriteHalf<W, E> {
    #[cfg(all(test, feature = "experimental-vless-raw-async"))]
    fn with_entropy(
        inner: W,
        user_id: [u8; 16],
        classifier: ClientHelloClassifier,
        entropy: E,
    ) -> Self {
        Self::with_entropy_and_padding(
            inner,
            user_id,
            classifier,
            PaddingParameters::default(),
            entropy,
        )
    }

    fn with_entropy_and_padding(
        inner: W,
        user_id: [u8; 16],
        classifier: ClientHelloClassifier,
        padding: PaddingParameters,
        entropy: E,
    ) -> Self {
        let limits = VisionWriterLimits::default();
        let capability = inner.direct_capability();
        Self {
            inner,
            writer: VisionWriter::uplink(user_id, classifier, padding, limits, capability),
            entropy,
            write_batch_bytes: limits.batch_bytes(),
            pending_direct_write: false,
        }
    }

    /// Writes a zero-content padded Vision batch (Long padding `[16B marker][5B hdr][pad]`)
    /// when a first write must coalesce without initial application payload.
    ///
    /// # Errors
    ///
    /// Returns any Vision encoder or underlying transport write failure.
    pub fn write_initial_empty_frame(&mut self) -> io::Result<()>
    where
        W: Write,
        E: PaddingEntropy,
        E::Error: Error + Send + Sync + 'static,
    {
        self.finish_direct_write()?;
        let start = self
            .writer
            .start_batch(&[&[]], &mut self.entropy)
            .map_err(writer_error)?;
        let mut frame = match start {
            VisionWriteStart::Transparent => return Ok(()),
            VisionWriteStart::Frame(frame) => frame,
        };
        loop {
            match self.write_prepared_frame(&frame)? {
                VisionWriteProgress::NextFrame(next) => frame = next,
                VisionWriteProgress::BatchComplete(effect) => {
                    self.pending_direct_write = effect == EncoderEffect::SwitchToRawAfterWrite;
                    self.try_finish_direct_write_after_commit();
                    return Ok(());
                }
            }
        }
    }

    /// Recovers the writer after every accepted Direct handoff has completed.
    ///
    /// # Errors
    ///
    /// Returns the entire wrapper unchanged while a successful framed write
    /// still needs its flush and Direct hook. Call `flush` on the returned
    /// wrapper, then retry extraction; accepted plaintext must not be replayed.
    pub fn into_inner(self) -> Result<W, Box<Self>> {
        if self.pending_direct_write {
            Err(Box::new(self))
        } else {
            Ok(self.inner)
        }
    }

    /// Returns whether a completed `VisionCommand::Direct` frame still awaits
    /// flushing and `enter_direct_write()` on the inner writer.
    #[must_use]
    pub const fn has_pending_direct_write(&self) -> bool {
        self.pending_direct_write
    }

    /// Returns a mutable reference to the inner writer only after committing
    /// any accepted write-side Direct transition.
    ///
    /// # Errors
    ///
    /// Returns any flush or `enter_direct_write` failure if a pending Direct
    /// transition cannot yet be committed, preventing callers from operating on
    /// the inner writer while it is still in old-layer TLS framing.
    pub fn try_inner_mut(&mut self) -> io::Result<&mut W>
    where
        W: Write,
    {
        self.finish_direct_write()?;
        Ok(&mut self.inner)
    }

    pub const fn inner(&self) -> &W {
        &self.inner
    }

    fn finish_direct_write(&mut self) -> io::Result<()>
    where
        W: Write,
    {
        if self.pending_direct_write {
            self.inner.flush()?;
            self.inner.enter_direct_write()?;
            self.pending_direct_write = false;
        }
        Ok(())
    }

    fn try_finish_direct_write_after_commit(&mut self)
    where
        W: Write,
    {
        // Plaintext bytes for this batch are already committed to `self.inner`.
        // Commit Direct eagerly so a last-write Direct frame (with zero
        // subsequent writes) never leaves `self.inner` in old-layer framing;
        // on transient/flush failure keep `pending_direct_write = true` so
        // `flush`, `try_inner_mut`, `into_inner`, or the next write surfaces it.
        if self.pending_direct_write && self.finish_direct_write().is_err() {
            debug_assert!(self.pending_direct_write);
        }
    }

    fn write_prepared_frame(&mut self, frame: &PreparedFrame) -> io::Result<VisionWriteProgress>
    where
        W: Write,
        E: PaddingEntropy,
        E::Error: Error + Send + Sync + 'static,
    {
        let operation = frame.operation();
        if let Err(error) = self.inner.write_all(frame.bytes()) {
            let _ignored = self.writer.fail_frame::<E::Error>(operation);
            return Err(error);
        }
        self.writer
            .complete_frame::<E::Error>(operation)
            .map_err(writer_error)
    }
}

impl<W, E> Write for VisionClientWriteHalf<W, E>
where
    W: Write + VisionDirectIo,
    E: PaddingEntropy,
    E::Error: Error + Send + Sync + 'static,
{
    fn write(&mut self, input: &[u8]) -> io::Result<usize> {
        if input.is_empty() {
            return Ok(0);
        }
        self.finish_direct_write()?;
        let consumed = input.len().min(self.write_batch_bytes);
        let chunk = input.get(..consumed).unwrap_or(input);
        let start = self
            .writer
            .start_batch(&[chunk], &mut self.entropy)
            .map_err(writer_error)?;
        let mut frame = match start {
            VisionWriteStart::Transparent => return self.inner.write(input),
            VisionWriteStart::Frame(frame) => frame,
        };
        loop {
            match self.write_prepared_frame(&frame)? {
                VisionWriteProgress::NextFrame(next) => frame = next,
                VisionWriteProgress::BatchComplete(effect) => {
                    self.pending_direct_write = effect == EncoderEffect::SwitchToRawAfterWrite;
                    self.try_finish_direct_write_after_commit();
                    return Ok(consumed);
                }
            }
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        self.finish_direct_write()?;
        self.inner.flush()
    }
}

/// Builds independent client Vision directions over already split transport
/// halves. The returned classification is the only shared state.
#[must_use]
pub fn vision_client_halves<R: VisionDirectIo, W: VisionDirectIo>(
    reader: R,
    writer: W,
    user_id: [u8; 16],
) -> (
    VisionClientReadHalf<R>,
    VisionClientWriteHalf<W>,
    TlsClassification,
) {
    vision_client_halves_with_options(reader, writer, user_id, PaddingParameters::default(), false)
}

#[must_use]
pub fn vision_client_halves_with_options<R: VisionDirectIo, W: VisionDirectIo>(
    reader: R,
    writer: W,
    user_id: [u8; 16],
    padding: PaddingParameters,
    strict_marker_check: bool,
) -> (
    VisionClientReadHalf<R>,
    VisionClientWriteHalf<W>,
    TlsClassification,
) {
    let (classification, client, server) = vision_tls_classifiers(TlsClassifierLimits::default());
    let read_capability = reader.direct_capability();
    let read_half = VisionClientReadHalf {
        inner: reader,
        reader: VisionReader::downlink(user_id, server, read_capability)
            .with_strict_marker_check(strict_marker_check),
        read_buffer: Vec::new(),
        read_offset: 0,
        pending_direct: None,
        read_finished: false,
        deferred_read_error: None,
    };
    let write_half = VisionClientWriteHalf::new_with_padding(writer, user_id, client, padding);
    (read_half, write_half, classification)
}
/// Server-role mirror of `vision_client_halves` for Direct-transition test
/// fixtures: uplink reader + downlink writer over split transport halves,
/// sharing the same TLS classification summary as the paired Vision transforms.
#[cfg(all(any(test, feature = "test-support"), feature = "experimental-vless-raw-async"))]
#[must_use]
pub fn vision_server_halves<R: VisionDirectIo, W: VisionDirectIo>(
    reader: R,
    writer: W,
    user_id: [u8; 16],
) -> (
    VisionClientReadHalf<R>,
    VisionClientWriteHalf<W>,
    TlsClassification,
) {
    let (classification, client, server) = vision_tls_classifiers(TlsClassifierLimits::default());
    let read_capability = reader.direct_capability();
    let read_half = VisionClientReadHalf {
        inner: reader,
        reader: VisionReader::uplink(user_id, client, read_capability),
        read_buffer: Vec::new(),
        read_offset: 0,
        pending_direct: None,
        read_finished: false,
        deferred_read_error: None,
    };
    let write_half = VisionClientWriteHalf::new_server_downlink(writer, user_id, server);
    (read_half, write_half, classification)
}

impl<S: VisionDirectIo> VisionStream<S, SystemPaddingEntropy> {
    /// Creates the client side of one Vision body stream.
    #[must_use]
    pub fn client(inner: S, user_id: [u8; 16]) -> Self {
        Self::client_with_entropy(inner, user_id, SystemPaddingEntropy::new())
    }

    /// Creates the server side of one Vision body stream.
    #[must_use]
    pub fn server(inner: S, user_id: [u8; 16]) -> Self {
        Self::server_with_entropy(inner, user_id, SystemPaddingEntropy::new())
    }

    /// Creates the server side of one Vision body stream with explicit padding and strict marker options.
    #[must_use]
    pub fn server_with_options(
        inner: S,
        user_id: [u8; 16],
        padding: PaddingParameters,
        strict_marker_check: bool,
    ) -> Self {
        Self::new_with_options(
            inner,
            user_id,
            SystemPaddingEntropy::new(),
            VisionRole::Server,
            padding,
            strict_marker_check,
        )
    }
}

impl<S: VisionDirectIo, E> VisionStream<S, E> {
    /// Creates a client adapter with an injected entropy source.
    #[must_use]
    pub fn client_with_entropy(inner: S, user_id: [u8; 16], entropy: E) -> Self {
        Self::new(inner, user_id, entropy, VisionRole::Client)
    }

    /// Creates a server adapter with an injected entropy source.
    #[must_use]
    pub fn server_with_entropy(inner: S, user_id: [u8; 16], entropy: E) -> Self {
        Self::new(inner, user_id, entropy, VisionRole::Server)
    }

    fn new(inner: S, user_id: [u8; 16], entropy: E, role: VisionRole) -> Self {
        Self::new_with_options(
            inner,
            user_id,
            entropy,
            role,
            PaddingParameters::default(),
            false,
        )
    }

    fn new_with_options(
        inner: S,
        user_id: [u8; 16],
        entropy: E,
        role: VisionRole,
        padding: PaddingParameters,
        strict_marker_check: bool,
    ) -> Self {
        let writer_limits = VisionWriterLimits::default();
        let (classification, client, server) =
            vision_tls_classifiers(TlsClassifierLimits::default());
        let raw_capability = inner.direct_capability();
        let (reader, writer) = match role {
            VisionRole::Client => (
                VisionReader::downlink(user_id, server, raw_capability)
                    .with_strict_marker_check(strict_marker_check),
                VisionWriter::uplink(user_id, client, padding, writer_limits, raw_capability),
            ),
            VisionRole::Server => (
                VisionReader::uplink(user_id, client, raw_capability)
                    .with_strict_marker_check(strict_marker_check),
                VisionWriter::downlink(user_id, server, padding, writer_limits, raw_capability),
            ),
        };
        Self {
            inner,
            reader,
            writer,
            classification,
            entropy,
            read_buffer: Vec::new(),
            read_offset: 0,
            pending_direct: None,
            read_finished: false,
            deferred_read_error: None,
            write_batch_bytes: writer_limits.batch_bytes(),
            pending_direct_write: false,
        }
    }

    /// Returns the shared nested-TLS classification summary.
    #[must_use]
    pub const fn classification(&self) -> &TlsClassification {
        &self.classification
    }

    /// Returns whether a completed `VisionCommand::Direct` frame still awaits
    /// flushing and `enter_direct_write()` on the inner stream.
    #[must_use]
    pub const fn has_pending_direct_write(&self) -> bool {
        self.pending_direct_write
    }

    /// Returns a mutable reference to the inner stream only after committing
    /// any accepted write-side Direct transition.
    ///
    /// # Errors
    ///
    /// Returns any flush or `enter_direct_write` failure if a pending Direct
    /// transition cannot yet be committed, preventing callers from operating on
    /// the inner stream while it is still in old-layer TLS framing.
    pub fn try_inner_mut(&mut self) -> io::Result<&mut S>
    where
        S: Write,
    {
        self.finish_direct_write()?;
        Ok(&mut self.inner)
    }

    pub const fn inner_ref(&self) -> &S {
        &self.inner
    }

    fn finish_direct_write(&mut self) -> io::Result<()>
    where
        S: Write,
    {
        if self.pending_direct_write {
            self.inner.flush()?;
            self.inner.enter_direct_write()?;
            self.pending_direct_write = false;
        }
        Ok(())
    }

    fn try_finish_direct_write_after_commit(&mut self)
    where
        S: Write,
    {
        if self.pending_direct_write && self.finish_direct_write().is_err() {
            debug_assert!(self.pending_direct_write);
        }
    }

    fn finish_direct_read(&mut self) -> io::Result<()> {
        if let Some(delivery) = self.pending_direct {
            debug_assert_eq!(self.read_buffer, [] as [u8; 0]);
            self.inner.enter_direct_read()?;
            self.reader
                .confirm_direct_delivery(delivery)
                .map_err(reader_error)?;
            self.pending_direct = None;
        }
        Ok(())
    }

    fn buffered_read(&mut self, output: &mut [u8]) -> Option<usize> {
        let available = self.read_buffer.get(self.read_offset..).unwrap_or(&[]);
        if available.is_empty() {
            self.read_buffer.clear();
            self.read_offset = 0;
            return None;
        }

        let copied = available.len().min(output.len());
        output
            .get_mut(..copied)?
            .copy_from_slice(available.get(..copied)?);
        self.read_offset += copied;
        if self.read_offset == self.read_buffer.len() {
            self.read_buffer.clear();
            self.read_offset = 0;
            if let Err(error) = self.finish_direct_read() {
                self.deferred_read_error = Some(error);
            }
        }
        Some(copied)
    }

    fn install_read_output(
        &mut self,
        content: Vec<u8>,
        effect: Option<VisionReadEffect>,
    ) -> io::Result<()> {
        debug_assert_eq!(self.read_buffer, [] as [u8; 0]);
        self.read_buffer = content;
        self.read_offset = 0;
        if let Some(VisionReadEffect::SwitchToRawAfterDelivery { delivery, .. }) = effect {
            self.pending_direct = Some(delivery);
            if self.read_buffer.is_empty() {
                self.finish_direct_read()?;
            }
        }
        Ok(())
    }

    fn write_prepared_frame(&mut self, frame: &PreparedFrame) -> io::Result<VisionWriteProgress>
    where
        S: Write,
        E: PaddingEntropy,
        E::Error: Error + Send + Sync + 'static,
    {
        let operation = frame.operation();
        if let Err(error) = self.inner.write_all(frame.bytes()) {
            let _ignored = self.writer.fail_frame::<E::Error>(operation);
            return Err(error);
        }
        self.writer
            .complete_frame::<E::Error>(operation)
            .map_err(writer_error)
    }
}

impl<E> VisionStream<crate::reality_client::RealityClientStream, E>
where
    E: PaddingEntropy,
    E::Error: Error + Send + Sync + 'static,
{
    /// Gracefully finishes Vision uplink and the outer Reality write side.
    ///
    /// Every `write` commits its complete prepared Vision transaction before
    /// returning, so flushing here establishes the only safe boundary before
    /// queuing TLS `close_notify` and half-closing the physical socket.
    ///
    /// # Errors
    ///
    /// Returns the first pending outer-stream flush or write-half close error.
    pub fn close_write(&mut self) -> io::Result<()> {
        self.flush()?;
        self.inner.close_write()
    }
}

impl<E> VisionStream<crate::vless::VlessTransport<crate::reality_client::RealityClientStream>, E>
where
    E: PaddingEntropy,
    E::Error: Error + Send + Sync + 'static,
{
    /// Gracefully commits Vision and VLESS encryption before Reality half-close.
    ///
    /// # Errors
    ///
    /// Returns the first Vision/VLESS flush or Reality write-half close error.
    pub fn close_write(&mut self) -> io::Result<()> {
        self.flush()?;
        self.inner.close_write()
    }
}

impl<S: Read + Write + VisionDirectIo, E> Read for VisionStream<S, E> {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        if output.is_empty() {
            return Ok(0);
        }
        // A peer may already have retired its TLS read layer after our last
        // accepted Direct frame. Complete that write handoff before reverse
        // input processing can generate any old-layer automatic response.
        self.finish_direct_write()?;
        if let Some(error) = self.deferred_read_error.take() {
            return Err(error);
        }

        loop {
            if let Some(copied) = self.buffered_read(output) {
                return Ok(copied);
            }
            if let Some(error) = self.deferred_read_error.take() {
                return Err(error);
            }
            self.finish_direct_read()?;
            if self.read_finished {
                return Ok(0);
            }

            let mut input = [0_u8; VISION_READ_BUFFER_BYTES];
            let read = self.inner.read(&mut input)?;
            let decoded = if read == 0 {
                let decoded = self.reader.finish().map_err(reader_error)?;
                self.read_finished = true;
                decoded
            } else {
                let slice = input.get(..read).unwrap_or(&input);
                self.reader.push(slice).map_err(reader_error)?
            };
            self.install_read_output(decoded.content, decoded.effect)?;
        }
    }
}

impl<S, E> Write for VisionStream<S, E>
where
    S: Write + VisionDirectIo,
    E: PaddingEntropy,
    E::Error: Error + Send + Sync + 'static,
{
    fn write(&mut self, input: &[u8]) -> io::Result<usize> {
        if input.is_empty() {
            return Ok(0);
        }
        self.finish_direct_write()?;
        let consumed = input.len().min(self.write_batch_bytes);
        let chunk = input.get(..consumed).unwrap_or(input);
        let start = self
            .writer
            .start_batch(&[chunk], &mut self.entropy)
            .map_err(writer_error)?;
        let mut frame = match start {
            VisionWriteStart::Transparent => return self.inner.write(input),
            VisionWriteStart::Frame(frame) => frame,
        };
        loop {
            match self.write_prepared_frame(&frame)? {
                VisionWriteProgress::NextFrame(next) => frame = next,
                VisionWriteProgress::BatchComplete(effect) => {
                    self.pending_direct_write = effect == EncoderEffect::SwitchToRawAfterWrite;
                    self.try_finish_direct_write_after_commit();
                    return Ok(consumed);
                }
            }
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        self.finish_direct_write()?;
        self.inner.flush()
    }
}

#[derive(Clone, Copy)]
enum VisionRole {
    Client,
    Server,
}

fn reader_error(error: VisionReaderError) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error)
}

fn writer_error<E>(error: VisionWriterError<E>) -> io::Error
where
    E: Error + Send + Sync + 'static,
{
    io::Error::new(io::ErrorKind::InvalidData, error)
}

#[cfg(test)]
#[path = "unit_tests/inline/vision_stream_tests.rs"]
mod tests;
