#![forbid(unsafe_code)]
// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

#![cfg_attr(
    not(test),
    forbid(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::todo,
        clippy::unimplemented,
        clippy::allow_attributes_without_reason,
    )
)]

//! Runtime-independent XTLS Vision framing, classification, and transition
//! state machines.

mod frame;
#[cfg(feature = "experimental-observation")]
mod observation;
mod padding;
mod reader;
mod tls;
mod writer;

pub use frame::{
    DecoderEffect, DecoderError, DecoderOutput, EncoderEffect, EncoderError, FRAME_HEADER_LEN,
    FrameEncoder, MAX_FRAME_BODY_LEN, PreparedFrame, USER_ID_LEN, VisionCommand,
    VisionFrameDecoder, VisionOperationId,
};
#[cfg(feature = "experimental-observation")]
pub use observation::{
    VISION_OBSERVATION_RECORD_LIMIT, VisionObservation, VisionObservationDirection,
    VisionObservationEvent, VisionObservationRecord, VisionObservationSession,
    VisionObservationSnapshot,
};
pub use padding::{
    PaddingEntropy, PaddingError, PaddingKind, PaddingParameters, PaddingParametersError,
};
pub use reader::{
    VisionDeliveryId, VisionReadEffect, VisionReadOutput, VisionReader, VisionReaderError,
};
pub use tls::{
    ClientHelloClassifier, ClientHelloState, ServerHelloClassifier, ServerHelloState,
    TlsClassification, TlsClassifierLimits, TlsClassifierLimitsError, vision_tls_classifiers,
};
pub use writer::{
    MAX_TLS_RECORD_WIRE_BYTES, RawBypassCapability, VisionWriteProgress, VisionWriteStart,
    VisionWriter, VisionWriterError, VisionWriterLimits, VisionWriterLimitsError,
};
