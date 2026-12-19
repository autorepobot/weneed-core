// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Pure protocol wire framing, key derivation, Morph obfuscation, `UoT` framing,
//! and QUIC UDP fragmentation/reassembly primitives for Nowhere (NW3).

pub mod auth;
#[cfg(feature = "crypto")]
pub mod morph;
pub mod pure_sha256;
#[cfg(feature = "crypto")]
pub mod quic_frames;
#[cfg(feature = "crypto")]
pub mod reassembly;
#[cfg(feature = "crypto")]
pub mod uot;
#[cfg(feature = "crypto")]
pub mod wire;

pub use auth::{
    AUTH_FRAME_LEN, AuthError, AuthFrame, AuthKeys, AuthRole, AuthTransport, EXPORTER_LABEL,
    EXPORTER_LABEL_STR, EXPORTER_LEN, SHARED_KEY_ASCII_LEN, SharedKey, SharedKeyError, account_id,
    account_id_from_ascii, derive_handshake_timeout, derive_handshake_timeout_from_ascii,
};
#[cfg(feature = "crypto")]
pub use morph::{
    AES128_CTR_TCP_MAX_BYTES, CHACHA20_TCP_MAX_BYTES, ClientHelloError, ClientHelloInspector,
    ClientHelloStatus, MORPH_MAX_COUNTER, MORPH_REPLAY_MAX_IDENTITIES, MORPH_REPLAY_WINDOW_BITS,
    MORPH_TCP_CLIENT_HEADER_LEN, MORPH_TCP_CORE_PASSTHROUGH_MAX_LEN, MORPH_TCP_NONCE_LEN,
    MORPH_TCP_PRELUDE_LEN, MORPH_UDP_CORE_FULL_MASK_MAX_LEN, MORPH_UDP_CORE_HEAD_MASK_LEN,
    MORPH_UDP_CORE_TAIL_MASK_LEN, MORPH_UDP_NONCE_LEN, MORPH_UDP_PRELUDE_LEN, MorphCipher,
    MorphCipherError, MorphDatagramCipher, MorphGrade, MorphKeys, MorphPreludeError,
    MorphPreludePolicy, MorphReplayError, MorphReplayRegistry, MorphSequence, MorphStreamCipher,
    MorphTcpCodec, MorphTransformMode, MorphUdpCodec, MorphUdpError, QUIC_VERSION_1,
    is_supported_quic_ingress_packet,
};
pub use pure_sha256::{PureSha256, constant_time_eq_pure, hmac_sha256_pure, sha256_pure};
#[cfg(feature = "crypto")]
pub use quic_frames::{
    FLOW_ID_MAX, FlowId, MAX_CLIENT_BIDI_STREAM_ID, MAX_FRAGMENT_COUNT, MAX_SERVER_BIDI_STREAM_ID,
    MAX_UDP_ADDRESSED_BODY_LEN, MIN_FRAGMENT_COUNT, NextPacketId, QUIC_BASE_WORD_LEN,
    QUIC_FRAGMENT_HEADER_LEN, QuicFrameError, QuicStreamInitiator, QuicUdpFrame,
    decode_addressed_udp_body, encode_addressed_udp_body, split_quic_udp_datagram,
};
#[cfg(feature = "crypto")]
pub use reassembly::{
    DEFAULT_UDP_QUEUE_BYTES, MAX_UDP_QUEUE_BYTES, MIN_UDP_QUEUE_BYTES,
    REASSEMBLY_MAX_PARTIAL_PACKETS, REASSEMBLY_TTL, ReassembledDatagram, ReassemblyOutcome,
    ReassemblyPool, UdpByteBudget, UdpByteLease,
};
#[cfg(feature = "crypto")]
pub use uot::{
    UOT_MAX_BODY_LEN, UotBridgedFrame, UotDatagram, UotDecoder, UotError,
    encode_uot_addressed_body, encode_uot_datagram, encode_uot_datagram_vec,
};
#[cfg(feature = "crypto")]
pub use wire::{
    ADDRESS_TYPE_DOMAIN, ADDRESS_TYPE_IPV4, ADDRESS_TYPE_IPV6, FlowStart, MAX_DOMAIN_LABEL_LEN,
    MAX_DOMAIN_LEN, NowhereAddress, NowhereDomain, RegistrationResult, Request, SetupResult,
    WireError,
};
