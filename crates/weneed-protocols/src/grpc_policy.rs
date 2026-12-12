// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Core-local gRPC policy. Peer JSON never silently enables compatibility.
use std::time::{Duration, Instant};

/// Checked only after the carrier's original authentication contract.
/// Per Spec L1589, REALITY skips post-auth `negotiated_alpn` enforcement (REALITY
/// mirrors the target site's ALPN); ordinary TLS strictly requires `h2`.
#[cfg(feature = "transport-grpc")]
#[must_use]
pub fn grpc_carrier_alpn_is_compatible(
    security: crate::VlessRawSecurity,
    protocol: Option<&[u8]>,
) -> bool {
    match security {
        crate::VlessRawSecurity::Plain | crate::VlessRawSecurity::Reality => true,
        crate::VlessRawSecurity::Tls => protocol == Some(b"h2".as_slice()),
    }
}

#[cfg(all(test, feature = "transport-grpc"))]
#[test]
fn grpc_carrier_alpn_keeps_tls_strict_and_original_reality_h2_contract() {
    use crate::VlessRawSecurity::{Plain, Reality, Tls};
    assert!(grpc_carrier_alpn_is_compatible(Plain, None));
    for (protocol, tls, reality) in [
        (None, false, true),
        (Some(b"".as_slice()), false, true),
        (Some(b"h2".as_slice()), true, true),
        (Some(b"http/1.1".as_slice()), false, true),
        (Some(b"h3".as_slice()), false, true),
    ] {
        assert_eq!(grpc_carrier_alpn_is_compatible(Tls, protocol), tls);
        assert_eq!(grpc_carrier_alpn_is_compatible(Reality, protocol), reality);
    }
}

/// Interpretation of a complete response that ended without gRPC status.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum GrpcResponsePolicy {
    /// Require a valid, successful final `grpc-status`.
    #[default]
    Strict,
    /// Only ordinary Tun may accept a clean, complete response with no status.
    TunLegacyMissingStatus,
}

/// Observed final response result; compatibility EOF never claims status zero.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GrpcResponseCompletion {
    GrpcStatusOk,
    LegacyMissingStatus,
}

/// How the request side actually ended. The timestamp is the local API
/// submission/validation time, never a claimed peer receive time.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GrpcRequestEnd {
    /// This owner successfully submitted DATA with `END_STREAM` to H2.
    LocalEndSubmitted { at: Instant },
    /// A complete strict status-zero response preceded a real remote `NO_ERROR`;
    /// all accepted upload data drained and this owner did not submit END.
    PeerStoppedAfterCompleteResponse { at: Instant },
}

/// First actual same-stream remote `RST_STREAM` and its protocol ordering.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GrpcRemoteReset {
    pub code: u32,
    pub response_end_stream_received: bool,
}

/// Bounded outbound ownership facts. A carrier flush does not prove delivery
/// or acknowledgement by the peer; discarded bytes are retained monotonically.
/// Codec-pending DATA has no observed successful complete carrier flush and
/// may include an already-written prefix. These counters must not be summed
/// into an exact count of TCP-unsent bytes; discard history remains distinct.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GrpcSendSnapshot {
    pub stream_id: u32,
    pub grpc_output_bytes: usize,
    pub h2_queued_data_bytes: usize,
    pub h2_codec_pending_data_bytes: usize,
    pub h2_discarded_data_bytes: usize,
    pub remote_reset: Option<GrpcRemoteReset>,
}

/// Stable Core report categories. The underlying IO error retains its source.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GrpcFailureKind {
    HttpStatus(u16),
    GrpcStatus(u32),
    MissingStatus,
    InvalidResponse,
    UnsupportedCompression,
    Message,
    Reset(u32),
    GoAway(u32),
    Connection,
    LocalH2,
    PendingUpload,
    StreamClosed,
    RpcDeadline,
    EstablishmentDeadline,
    ResponseDrainDeadline,
    LocalReadDeadline,
    LocalWriteDeadline,
    Cancelled,
}

/// Per-Core gRPC lifecycle bounds, distinct from the establishment budget.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GrpcCorePolicy {
    pub response: GrpcResponsePolicy,
    /// An immutable total RPC deadline; `None` permits long lived tunnels.
    pub rpc_timeout: Option<Duration>,
    /// Idle reusable parent retention. Active streams do not count as idle.
    pub idle_retention: Duration,
    pub max_connections: usize,
    pub max_streams_per_connection: usize,
}

impl Default for GrpcCorePolicy {
    fn default() -> Self {
        Self::strict()
    }
}

impl GrpcCorePolicy {
    /// Bounded defaults; explicit legacy use changes only `response`.
    #[must_use]
    pub const fn strict() -> Self {
        Self {
            response: GrpcResponsePolicy::Strict,
            rpc_timeout: None,
            idle_retention: Duration::from_secs(30),
            max_connections: 2,
            max_streams_per_connection: 128,
        }
    }

    #[must_use]
    pub fn valid(self) -> bool {
        !self.idle_retention.is_zero()
            && self.max_connections > 0
            && self.max_connections <= 16
            && self.max_streams_per_connection > 0
            && self.max_streams_per_connection <= 1024
            && self.rpc_timeout.is_none_or(|timeout| !timeout.is_zero())
            && Instant::now().checked_add(self.idle_retention).is_some()
            && self
                .rpc_timeout
                .is_none_or(|timeout| Instant::now().checked_add(timeout).is_some())
    }
}
