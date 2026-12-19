// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! NW3 Morph transport obfuscation primitives: key derivation, TCP/UDP preludes,
//! two-phase replay window, stream/datagram ciphers, and `Core`/`Full` codecs.

pub mod cipher;
pub mod client_hello;
pub mod keys;
pub mod prelude;
pub mod replay;
pub mod tcp;
pub mod udp;

pub use cipher::{
    AES128_CTR_TCP_MAX_BYTES, CHACHA20_TCP_MAX_BYTES, MorphCipherError, MorphDatagramCipher,
    MorphStreamCipher,
};
pub use client_hello::{ClientHelloError, ClientHelloInspector, ClientHelloStatus};
pub use keys::{MorphCipher, MorphGrade, MorphKeys, MorphPreludePolicy};
pub use prelude::{
    MORPH_MAX_COUNTER, MORPH_TCP_CLIENT_HEADER_LEN, MORPH_TCP_NONCE_LEN, MORPH_TCP_PRELUDE_LEN,
    MORPH_UDP_PRELUDE_LEN, MorphPreludeError, MorphSequence, encode_tcp_prelude_with_base,
    extract_tail_high_bits, generate_morph_nonce, generate_tcp_client_header, generate_tcp_prelude,
    generate_tcp_prelude_base, generate_udp_prelude, verify_and_decode_tcp_prelude,
};
pub use replay::{
    MORPH_REPLAY_MAX_IDENTITIES, MORPH_REPLAY_WINDOW_BITS, MorphReplayError, MorphReplayRegistry,
};
pub use tcp::{
    MORPH_TCP_CORE_PASSTHROUGH_MAX_LEN, MorphTcpCodec, MorphTransformMode,
    TLS_CONTENT_TYPE_APPLICATION_DATA, TLS_LEGACY_RECORD_VERSION,
};
pub use udp::{
    MORPH_UDP_CORE_FULL_MASK_MAX_LEN, MORPH_UDP_CORE_HEAD_MASK_LEN, MORPH_UDP_CORE_TAIL_MASK_LEN,
    MORPH_UDP_NONCE_LEN, MorphUdpCodec, MorphUdpError, QUIC_VERSION_1,
    is_supported_quic_ingress_packet,
};
