// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::time::Instant;

/// An observed upload/request terminal, never a claim about target EOF or
/// physical parent closure. Local submission and peer termination stay distinct.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StreamUploadEnd {
    /// HTTP/2 request or CONNECT upload ended independently of its carrier.
    Http2UploadClosed {
        at: Instant,
    },
    /// Queued gRPC request DATA drained and request `END_STREAM` submitted.
    /// The response and reusable HTTP/2 parent remain independent owners.
    GrpcRequestEndStream {
        at: Instant,
    },
    /// A complete strict response and a verified remote `NO_ERROR` ended the
    /// request after all accepted data drained. No local END was submitted.
    /// `at` is when this terminal outcome was accepted, not a peer wire time.
    GrpcPeerStopped {
        at: Instant,
    },
    /// The local stream-one or stream-up HTTP request body finished.
    XhttpRequestBodyFinished {
        at: Instant,
    },
    /// All accepted packet-up POSTs finished under the HTTP delivery policy.
    XhttpPacketUploadsDrained {
        at: Instant,
    },
    TcpWriteShutdown {
        at: Instant,
    },
    TlsCloseNotifyFlushed {
        at: Instant,
    },
    /// The framed request is complete. The reverse direction may still carry bytes.
    RequestTerminalFlushed {
        at: Instant,
    },
    /// The WebSocket closing handshake has completed in both directions.
    WebSocketConnectionClosed {
        at: Instant,
    },
    /// Local upload retirement of an mKCP stream. The UDP close exchange is
    /// observed separately by the Core's driver owner.
    #[cfg(feature = "transport-mkcp")]
    MkcpUploadClosed {
        at: Instant,
    },
    /// `AnyTLS` FIN closes the complete logical stream, not a TCP write half.
    /// This observation never claims a physical TCP shutdown or TLS `close_notify`.
    #[cfg(feature = "transport-anytls")]
    AnyTlsStreamClosed {
        at: Instant,
    },
    /// Local Hysteria 2 request stream finish accepted by the transport.
    #[cfg(feature = "transport-hysteria2")]
    Hysteria2StreamClosed {
        at: Instant,
    },
    /// Local TUIC v5 request stream finish accepted by the transport.
    #[cfg(feature = "transport-tuic")]
    TuicStreamClosed {
        at: Instant,
    },
}
