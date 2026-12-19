// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Server security material and post-handshake transport checks.

use super::{InboundTransport, InboundTransportError, TransportRequirements};
use crate::inbound::InboundSecurity;
use crate::inbound_reality::InboundRealitySlot;
use std::sync::Arc;
use weneed_config_adapter::{StreamNetwork, StreamPlan, StreamSecurityPlan, TlsPlan};
use weneed_tls_certs::raw_tls_config::{PreparedServerTls, prepared_server_with_admission};

pub(super) fn server_tls(plan: &TlsPlan) -> Result<PreparedServerTls, InboundTransportError> {
    let raw = plan
        .raw_server()
        .ok_or("missing inbound server TLS material")?;
    prepared_server_with_admission(raw).map_err(InboundTransportError::Tls)
}

pub(super) fn prepare_security(
    stream: &StreamPlan,
    requirements: TransportRequirements,
    h2_only: bool,
) -> Result<InboundSecurity, InboundTransportError> {
    match stream.security() {
        StreamSecurityPlan::None => Ok(InboundSecurity::None),
        StreamSecurityPlan::Tls(plan) => {
            let raw = plan
                .raw_server()
                .ok_or("missing inbound server TLS material")?;
            let mut tls = server_tls(plan)?;
            if h2_only {
                if tls
                    .config
                    .alpn_protocols
                    .iter()
                    .any(|p| p.as_slice() != b"h2")
                {
                    return Err("HTTP/2 TLS ALPN must select h2".into());
                }
                tls = tls.with_alpn(vec![b"h2".to_vec()]);
            }
            if requirements.vision {
                weneed_tls_certs::raw_tls_config::mark_server_config_vision(&tls.config);
            }
            Ok(InboundSecurity::Tls {
                tls,
                reject_unknown_sni: raw.reject_unknown_sni(),
            })
        }
        StreamSecurityPlan::Reality(weneed_config_adapter::RealityPlan::Server(plan)) => {
            let fallback = stream.network() == StreamNetwork::Tcp && requirements.alpn_fallback;
            let slot =
                InboundRealitySlot::prepare(plan, fallback)?.with_vision_flow(requirements.vision);
            Ok(InboundSecurity::Reality(Arc::new(slot)))
        }
        StreamSecurityPlan::Reality(_) => {
            Err("REALITY inbound requires server security parameters".into())
        }
    }
}

/// Validates TLS ALPN requirements for transports whose negotiated ALPN must match after TLS.
///
/// # Errors
///
/// Returns a static error description if the negotiated TLS ALPN is incompatible with the transport
/// or if a UDP-only transport is invoked over TCP.
pub fn validate_tls_transport_alpn(
    transport: &InboundTransport,
    negotiated_alpn: Option<&[u8]>,
) -> Result<(), &'static str> {
    let _ = negotiated_alpn;
    match transport {
        InboundTransport::Tcp(_) => Ok(()),
        #[cfg(feature = "transport-ws")]
        InboundTransport::Ws(_) => {
            if negotiated_alpn.is_some_and(|a| a != b"http/1.1") {
                return Err("WSS requires HTTP/1.1 ALPN");
            }
            Ok(())
        }
        #[cfg(feature = "transport-httpupgrade")]
        InboundTransport::HttpUpgrade(_) => {
            if negotiated_alpn.is_some_and(|a| a != b"http/1.1") {
                return Err("HTTPUpgrade TLS requires HTTP/1.1 ALPN");
            }
            Ok(())
        }
        #[cfg(feature = "transport-legacy-http")]
        InboundTransport::Http1(_) => {
            if negotiated_alpn.is_some_and(|a| !a.is_empty() && a != b"http/1.1") {
                return Err("HTTP/1.1 TLS requires HTTP/1.1 ALPN");
            }
            Ok(())
        }
        #[cfg(feature = "transport-legacy-http")]
        InboundTransport::H2(plan) => {
            let valid = match plan.versions() {
                weneed_config_adapter::LegacyHttpVersions::H1Only => {
                    negotiated_alpn.is_none_or(|a| a.is_empty() || a == b"http/1.1")
                }
                weneed_config_adapter::LegacyHttpVersions::H2Only => negotiated_alpn == Some(b"h2"),
                weneed_config_adapter::LegacyHttpVersions::H1AndH2 => {
                    negotiated_alpn.is_none_or(|a| a.is_empty() || a == b"http/1.1" || a == b"h2")
                }
            };
            if !valid {
                return Err("HTTP/2 TLS requires matching ALPN");
            }
            Ok(())
        }
        #[cfg(feature = "transport-grpc")]
        InboundTransport::Grpc { .. } => {
            if negotiated_alpn != Some(b"h2") {
                return Err("gRPC TLS requires h2 ALPN");
            }
            Ok(())
        }
        #[cfg(feature = "transport-xhttp")]
        InboundTransport::Xhttp(_) => Ok(()),
        #[cfg(feature = "transport-mkcp")]
        InboundTransport::Mkcp(_) => Err("mKCP cannot run over TCP"),
        #[cfg(feature = "transport-quic")]
        InboundTransport::Quic(_) => Err("QUIC cannot run over TCP"),
    }
}

/// Validates REALITY ALPN requirements after REALITY authentication.
///
/// # Errors
///
/// Returns a static error description if the negotiated REALITY ALPN is incompatible with the transport
/// or if a UDP-only transport is invoked over TCP.
pub fn validate_reality_transport_alpn(
    transport: &InboundTransport,
    negotiated_alpn: Option<&[u8]>,
) -> Result<(), &'static str> {
    let _ = negotiated_alpn;
    match transport {
        InboundTransport::Tcp(_) => Ok(()),
        #[cfg(feature = "transport-ws")]
        InboundTransport::Ws(_) => {
            if negotiated_alpn.is_some_and(|a| a != b"http/1.1") {
                return Err("WS REALITY cannot select h2");
            }
            Ok(())
        }
        #[cfg(feature = "transport-httpupgrade")]
        InboundTransport::HttpUpgrade(_) => {
            // Mirrors the dedicated HTTPUpgrade REALITY listener: no ALPN is accepted,
            // a negotiated ALPN must be HTTP/1.1.
            if negotiated_alpn.is_some_and(|a| a != b"http/1.1") {
                return Err("HTTPUpgrade REALITY requires HTTP/1.1 when ALPN is negotiated");
            }
            Ok(())
        }
        #[cfg(feature = "transport-legacy-http")]
        InboundTransport::Http1(_) => Ok(()),
        #[cfg(feature = "transport-legacy-http")]
        InboundTransport::H2(plan) => {
            if plan.versions() == weneed_config_adapter::LegacyHttpVersions::H2Only
                && negotiated_alpn.is_some_and(|a| a != b"h2")
            {
                return Err("HTTP/2 REALITY cannot select non-h2 ALPN");
            }
            Ok(())
        }
        #[cfg(feature = "transport-grpc")]
        InboundTransport::Grpc { .. } => {
            if !crate::grpc_policy::grpc_carrier_alpn_is_compatible(
                crate::VlessRawSecurity::Reality,
                negotiated_alpn,
            ) {
                return Err("gRPC REALITY requires compatible h2 ALPN");
            }
            Ok(())
        }
        #[cfg(feature = "transport-xhttp")]
        InboundTransport::Xhttp(xhttp) => {
            if !crate::xhttp_server::accepts_reality_alpn(
                negotiated_alpn,
                xhttp.options.has_h1,
                xhttp.options.allows_h2,
            ) {
                return Err("XHTTP REALITY requires compatible HTTP ALPN");
            }
            Ok(())
        }
        #[cfg(feature = "transport-mkcp")]
        InboundTransport::Mkcp(_) => Err("mKCP cannot run over TCP"),
        #[cfg(feature = "transport-quic")]
        InboundTransport::Quic(_) => Err("QUIC cannot run over TCP"),
    }
}
