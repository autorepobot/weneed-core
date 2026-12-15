// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

#[cfg(feature = "transport-xhttp-h3")]
use std::sync::Mutex;
use std::sync::Arc;
use weneed_config_adapter::{InboundHandlerPlan, StreamNetwork, StreamPlan, StreamSecurityPlan};
use crate::CoreHostPolicy;
use super::types::VmessInboundTransport;
#[cfg(feature = "transport-quic")]
use super::types::VmessQuicInbound;
#[cfg(feature = "transport-xhttp")]
use super::types::{VmessXhttpTcpMode, VmessXhttpInbound};
#[cfg(feature = "transport-xhttp-h3")]
use super::types::VmessXhttpH3Config;

/// Prepares `VmessInboundTransport` and configures transport-specific TLS/REALITY ALPN rules.
///
/// # Errors
///
/// Returns a static error description if transport or security settings are missing, unsupported,
/// require a disabled feature, or fail TLS/REALITY configuration preparation.
pub fn prepare_transport_and_security(
    handler: &InboundHandlerPlan,
    unix_listen: bool,
    policy: CoreHostPolicy,
    quic: weneed_config_adapter::NativeQuicGeneralPlan,
    quic_limits: weneed_config_adapter::GeneralQuicLimits,
) -> Result<(crate::vmess_inbound::VmessInboundSecurity, VmessInboundTransport), &'static str> {
    prepare_transport_and_security_with_options(
        handler,
        unix_listen,
        policy,
        quic,
        quic_limits,
        false,
        false,
    ).map_err(|error| match error {
        InboundTransportError::Unsupported(reason) => reason,
        InboundTransportError::Tls(_) => "inbound TLS server configuration failed",
    })
}

/// A shared carrier configuration failure before any socket is bound.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InboundTransportError {
    Unsupported(&'static str),
    Tls(crate::raw_tls_config::RawTlsConfigError),
}

impl From<&'static str> for InboundTransportError {
    fn from(reason: &'static str) -> Self {
        Self::Unsupported(reason)
    }
}

/// Prepares `VmessInboundTransport` and outer security with explicit Vision and ALPN fallback flags.
///
/// # Errors
///
/// Returns a typed TLS failure or the unsupported carrier configuration.
#[allow(
    clippy::too_many_lines,
    reason = "transport preparation validates all 8 stream carriers and their security/feature gates cohesively"
)]
pub fn prepare_transport_and_security_with_options(
    handler: &InboundHandlerPlan,
    unix_listen: bool,
    policy: CoreHostPolicy,
    quic: weneed_config_adapter::NativeQuicGeneralPlan,
    quic_limits: weneed_config_adapter::GeneralQuicLimits,
    has_vision: bool,
    has_alpn_fallback: bool,
) -> Result<(crate::vmess_inbound::VmessInboundSecurity, VmessInboundTransport), InboundTransportError> {
    let Some(stream) = handler.stream() else {
        return Ok((
            crate::vmess_inbound::VmessInboundSecurity::None,
            VmessInboundTransport::Tcp(None),
        ));
    };
    let limits = crate::plain_vless_server::PlainVlessServerPolicy::new(
        policy.listener().max_active_sessions(),
        policy.listener().max_pending_handshakes(),
        policy.connect_poll_interval(),
    )
    .and_then(|l| l.with_handshake_timeout(policy.listener().session().establishment_timeout()))
    .map_err(|_| "invalid VMess inbound server policy limits")?;
    #[cfg(any(feature = "transport-grpc", feature = "transport-mkcp", feature = "transport-quic"))]
    let drain_budget = policy.listener().shutdown_timeout();
    // Keep policy validation identical for TCP-only builds. These are validated
    // values, not fallible operations, and only optional carriers consume them.
    #[cfg(not(any(
        feature = "transport-grpc", feature = "transport-mkcp",
        feature = "transport-quic", feature = "transport-xhttp"
    )))]
    let _ = limits;
    #[cfg(not(any(feature = "transport-xhttp", feature = "transport-quic")))]
    let _ = quic;
    #[cfg(not(feature = "transport-xhttp"))]
    let _ = quic_limits;

    match stream.network() {
        StreamNetwork::Tcp => {
            let sec = prepare_standard_security(
                stream,
                unix_listen,
                None,
                has_vision,
                has_alpn_fallback,
            )?;
            Ok((
                sec,
                VmessInboundTransport::Tcp(stream.tcp_header().cloned().map(Arc::new)),
            ))
        }
        StreamNetwork::Ws => {
            #[cfg(not(feature = "transport-ws"))]
            return Err("VMess WS inbound requires transport-ws feature".into());
            #[cfg(feature = "transport-ws")]
            {
                let ws_plan = stream.ws().ok_or("VMess WS inbound requires ws settings")?;
                let sec =
                    prepare_standard_security(stream, unix_listen, None, has_vision, false)?;
                Ok((
                    sec,
                    VmessInboundTransport::Ws(crate::ws_core::options(ws_plan, "")),
                ))
            }
        }
        StreamNetwork::HttpUpgrade => {
            #[cfg(not(feature = "transport-httpupgrade"))]
            return Err("VMess HTTPUpgrade inbound requires transport-httpupgrade feature".into());
            #[cfg(feature = "transport-httpupgrade")]
            {
                let hu_plan = stream
                    .http_upgrade()
                    .ok_or("VMess HTTPUpgrade inbound requires httpupgrade settings")?;
                let sec =
                    prepare_standard_security(stream, unix_listen, None, has_vision, false)?;
                Ok((sec, VmessInboundTransport::HttpUpgrade(Arc::new(hu_plan.clone()))))
            }
        }
        StreamNetwork::Http1 | StreamNetwork::H2 => {
            #[cfg(not(feature = "transport-legacy-http"))]
            return Err("VMess HTTP inbound requires transport-legacy-http feature".into());
            #[cfg(feature = "transport-legacy-http")]
            {
                let http_plan = stream
                    .legacy_http()
                    .ok_or("VMess HTTP inbound requires http settings")?;
                let sec = if http_plan.versions() == weneed_config_adapter::LegacyHttpVersions::H2Only
                {
                    prepare_h2_security(stream, unix_listen)?
                } else {
                    prepare_standard_security(stream, unix_listen, None, has_vision, false)?
                };
                Ok((
                    sec,
                    if http_plan.versions() == weneed_config_adapter::LegacyHttpVersions::H1Only {
                        VmessInboundTransport::Http1(Arc::new(http_plan.clone()))
                    } else {
                        VmessInboundTransport::H2(Arc::new(http_plan.clone()))
                    },
                ))
            }
        }
        StreamNetwork::Grpc => {
            #[cfg(not(feature = "transport-grpc"))]
            return Err("VMess gRPC inbound requires transport-grpc feature".into());
            #[cfg(feature = "transport-grpc")]
            {
                let grpc_plan = stream
                    .grpc()
                    .ok_or("VMess gRPC inbound requires grpc settings")?;
                if !policy.grpc().valid() {
                    return Err("VMess gRPC inbound has invalid policy bounds".into());
                }
                let sec = prepare_h2_security(stream, unix_listen)?;
                let options = crate::grpc_server::GrpcServerOptions::from_plan(
                    grpc_plan,
                    limits,
                    drain_budget,
                );
                Ok((
                    sec,
                    VmessInboundTransport::Grpc {
                        options,
                        limits,
                        drain_budget,
                    },
                ))
            }
        }
        StreamNetwork::Mkcp => {
            #[cfg(not(feature = "transport-mkcp"))]
            return Err("VMess mKCP inbound requires transport-mkcp feature".into());
            #[cfg(feature = "transport-mkcp")]
            {
                if unix_listen {
                    return Err("VMess Unix listener does not support mKCP".into());
                }
                let security =
                    prepare_standard_security(stream, unix_listen, None, has_vision, false)?;
                if matches!(security, crate::vmess_inbound::VmessInboundSecurity::Reality(_)) {
                    return Err("VMess mKCP inbound does not support REALITY".into());
                }
                let mkcp_plan = stream
                    .mkcp()
                    .ok_or("VMess mKCP inbound requires mkcp settings")?;
                Ok((
                    security,
                    VmessInboundTransport::Mkcp {
                        options: crate::mkcp::Options::from_plan(mkcp_plan),
                        max_active_sessions: limits.max_active_connections(),
                        drain_budget,
                    },
                ))
            }
        }
        StreamNetwork::Quic => {
            #[cfg(not(feature = "transport-quic"))]
            return Err("VMess QUIC inbound requires transport-quic feature".into());
            #[cfg(feature = "transport-quic")]
            {
                if unix_listen {
                    return Err("VMess Unix listener does not support QUIC".into());
                }
                let quic_plan = stream
                    .quic()
                    .ok_or("VMess QUIC inbound requires quic settings")?;
                let StreamSecurityPlan::Tls(tls_plan) = stream.security() else {
                    return Err("VMess QUIC inbound requires TLS security".into());
                };
                let raw_tls = tls_plan
                    .raw_server()
                    .ok_or("VMess QUIC inbound requires static server TLS certificate")?;
                let tls = crate::raw_tls_config::prepared_server_with_admission(raw_tls)
                    .map_err(InboundTransportError::Tls)?;
                Ok((
                    crate::vmess_inbound::VmessInboundSecurity::None,
                    VmessInboundTransport::Quic(Arc::new(VmessQuicInbound {
                        tls,
                        quic_plan: quic_plan.clone(),
                        limits,
                        general_quic: quic,
                        drain_budget,
                    })),
                ))
            }
        }
        StreamNetwork::Xhttp => {
            #[cfg(not(feature = "transport-xhttp"))]
            return Err("VMess XHTTP inbound requires transport-xhttp feature".into());
            #[cfg(feature = "transport-xhttp")]
            {
                prepare_xhttp(stream, unix_listen, policy, limits, quic, quic_limits)
            }
        }
    }
}

pub(super) fn prepare_standard_security(
    stream: &StreamPlan,
    unix_listen: bool,
    forced_alpn: Option<Vec<Vec<u8>>>,
    has_vision: bool,
    has_alpn_fallback: bool,
) -> Result<crate::vmess_inbound::VmessInboundSecurity, InboundTransportError> {
    match stream.security() {
        StreamSecurityPlan::None => Ok(crate::vmess_inbound::VmessInboundSecurity::None),
        StreamSecurityPlan::Tls(tls_plan) => {
            let raw_tls = tls_plan
                .raw_server()
                .ok_or("VMess TLS inbound requires server TLS material")?;
            let mut prepared = crate::raw_tls_config::prepared_server_with_admission(raw_tls)
                .map_err(InboundTransportError::Tls)?;
            if let Some(alpn) = forced_alpn {
                prepared = prepared.with_alpn(alpn);
            }
            if has_vision {
                crate::raw_tls_config::mark_server_config_vision(&prepared.config);
            }
            Ok(crate::vmess_inbound::VmessInboundSecurity::Tls {
                tls: prepared,
                reject_unknown_sni: raw_tls.reject_unknown_sni(),
            })
        }
        StreamSecurityPlan::Reality(weneed_config_adapter::RealityPlan::Server(real_plan)) => {
            let _ = unix_listen;
            Ok(crate::vmess_inbound::VmessInboundSecurity::Reality(Arc::new(
                crate::inbound_reality::InboundRealitySlot::prepare(real_plan, has_alpn_fallback)?
                    .with_vision_flow(has_vision),
            )))
        }
        StreamSecurityPlan::Reality(_) => {
            Err("VMess inbound REALITY requires server security parameters".into())
        }
    }
}

#[cfg(any(feature = "transport-legacy-http", feature = "transport-grpc"))]
pub(super) fn prepare_h2_security(
    stream: &StreamPlan,
    unix_listen: bool,
) -> Result<crate::vmess_inbound::VmessInboundSecurity, InboundTransportError> {
    match stream.security() {
        StreamSecurityPlan::None => Ok(crate::vmess_inbound::VmessInboundSecurity::None),
        StreamSecurityPlan::Tls(tls_plan) => {
            let raw_tls = tls_plan
                .raw_server()
                .ok_or("VMess HTTP/2 TLS inbound requires server TLS material")?;
            let prepared = crate::raw_tls_config::prepared_server_with_admission(raw_tls)
                .map_err(InboundTransportError::Tls)?;
            if prepared
                .config
                .alpn_protocols
                .iter()
                .any(|alpn| alpn.as_slice() != b"h2")
            {
                return Err("VMess HTTP/2 TLS ALPN must select h2".into());
            }
            let prepared = prepared.with_alpn(vec![b"h2".to_vec()]);
            Ok(crate::vmess_inbound::VmessInboundSecurity::Tls {
                tls: prepared,
                reject_unknown_sni: raw_tls.reject_unknown_sni(),
            })
        }
        StreamSecurityPlan::Reality(weneed_config_adapter::RealityPlan::Server(real_plan)) => {
            let _ = unix_listen;
            Ok(crate::vmess_inbound::VmessInboundSecurity::Reality(Arc::new(
                crate::inbound_reality::InboundRealitySlot::prepare_with_alpn(
                    real_plan,
                    weneed_reality_server_runtime::RealityServerAlpnProfile::None,
                )?,
            )))
        }
        StreamSecurityPlan::Reality(_) => {
            Err("VMess inbound REALITY requires server security parameters".into())
        }
    }
}

#[cfg(feature = "transport-xhttp")]
#[allow(
    clippy::too_many_lines,
    reason = "XHTTP preparation coordinates H1/H2/H3 version negotiation, QUIC budgets, and TLS/REALITY ALPN setup"
)]
pub(super) fn prepare_xhttp(
    stream: &StreamPlan,
    unix_listen: bool,
    policy: CoreHostPolicy,
    limits: crate::plain_vless_server::PlainVlessServerPolicy,
    quic: weneed_config_adapter::NativeQuicGeneralPlan,
    quic_limits: weneed_config_adapter::GeneralQuicLimits,
) -> Result<(crate::vmess_inbound::VmessInboundSecurity, VmessInboundTransport), InboundTransportError> {
    use weneed_config_adapter::{NativeXhttpPlan, XhttpHttpVersion, XhttpMode, XhttpVersions};

    let handshake = policy.listener().session().establishment_timeout();
    let drain = policy.listener().shutdown_timeout();

    let plan = stream.xhttp().ok_or("VMess XHTTP inbound requires xhttp settings")?;
    let native_versions = match plan.native() {
        Some(NativeXhttpPlan::Inbound { versions, .. }) => Some(versions),
        _ => None,
    };
    let quic_tls = match stream.security() {
        StreamSecurityPlan::Tls(tls)
            if native_versions.map_or_else(
                || tls.alpn().iter().any(|alpn| alpn.as_ref() == "h3"),
                |versions| versions.includes(XhttpHttpVersion::H3),
            ) =>
        {
            Some(tls)
        }
        _ => None,
    };
    #[cfg(not(feature = "transport-xhttp-h3"))]
    if quic_tls.is_some() {
        return Err("VMess XHTTP HTTP/3 inbound requires transport-xhttp-h3 feature".into());
    }
    let tcp_versions = native_versions.and_then(XhttpVersions::tcp_versions);
    if unix_listen && quic_tls.is_some() && tcp_versions.is_none() {
        return Err("VMess pure H3 Unix listener does not support HTTP/3".into());
    }
    let allows_h1 = matches!(plan.mode(), XhttpMode::Auto | XhttpMode::PacketUp);
    let options = crate::xhttp_server::Options::new(plan, limits, allows_h1, handshake, drain)?
        .with_trusted_proxies(stream.trusted_proxies().cloned());

    #[cfg(feature = "transport-xhttp-h3")]
    let (mixed_tls, h3_config, owns_tcp) = if let Some(tls_plan) = quic_tls {
        let raw_tls = tls_plan
            .raw_server()
            .ok_or("VMess XHTTP HTTP/3 requires static server TLS certificate")?;
        let base = crate::raw_tls_config::prepared_server_with_admission(raw_tls)
            .map_err(InboundTransportError::Tls)?;
        let mixed = tcp_versions.is_some();
        let memory_budget = crate::connection_budget::current_resource_budgets().map_or_else(
            || crate::quic_shared::QuicMemoryBudget::new(quic_limits.max_memory_bytes),
            |budgets| Arc::clone(&budgets.quic_memory),
        );
        let h3_opts = crate::xhttp_h3_server::inbound::Options::new(plan, limits, policy.listener())
            .with_quic(quic)
            .with_quic_limits(quic_limits)
            .with_memory_budget(memory_budget)
            .with_trusted_proxies(stream.trusted_proxies().cloned());
        let h3_tls = base
            .for_h3(mixed)
            .map_err(|_| "VMess XHTTP H3 TLS config setup failed")?;
        let h3_quinn = h3_opts
            .quinn_config((*h3_tls.current_config()).clone())
            .map_err(|_| "VMess XHTTP H3 QUIC TLS setup failed")?;
        let raw_observer = crate::raw_server_async_observe::RawServerAsyncObserver::new(
            limits.max_active_connections(),
            limits.max_pending_handshakes(),
        );
        let h3_cfg = VmessXhttpH3Config {
            tls: h3_quinn,
            prepared_tls: h3_tls,
            options: Arc::new(Mutex::new(Some(h3_opts))),
            listener_policy: policy.listener(),
            raw_observer,
        };
        if mixed {
            let mut tcp_alpn = base.config.alpn_protocols.clone();
            tcp_alpn.retain(|a| a != b"h3");
            let tcp_tls = base.with_alpn(tcp_alpn);
            (Some((tcp_tls, raw_tls.reject_unknown_sni())), Some(h3_cfg), true)
        } else {
            (None, Some(h3_cfg), false)
        }
    } else {
        (None, None, true)
    };
    #[cfg(not(feature = "transport-xhttp-h3"))]
    let (mixed_tls, owns_tcp): (
        Option<(crate::raw_tls_config::PreparedServerTls, bool)>,
        bool,
    ) = (None, true);

    let _ = (&policy, &quic, &quic_limits);
    let (security, tcp_mode) = if !owns_tcp {
        (
            crate::vmess_inbound::VmessInboundSecurity::None,
            VmessXhttpTcpMode::H3Only,
        )
    } else if let Some((tls, reject_unknown_sni)) = mixed_tls {
        (
            crate::vmess_inbound::VmessInboundSecurity::Tls {
                tls,
                reject_unknown_sni,
            },
            VmessXhttpTcpMode::Tls,
        )
    } else {
        match stream.security() {
            StreamSecurityPlan::None => {
                if tcp_versions == Some(XhttpVersions::H1AndH2) {
                    (
                        crate::vmess_inbound::VmessInboundSecurity::None,
                        VmessXhttpTcpMode::PlainBoth,
                    )
                } else if tcp_versions == Some(XhttpVersions::Single(XhttpHttpVersion::H2)) {
                    (
                        crate::vmess_inbound::VmessInboundSecurity::None,
                        VmessXhttpTcpMode::PlainH2,
                    )
                } else if allows_h1 {
                    (
                        crate::vmess_inbound::VmessInboundSecurity::None,
                        VmessXhttpTcpMode::PlainH1,
                    )
                } else {
                    return Err("VMess XHTTP stream-up and stream-one require HTTP/2".into());
                }
            }
            StreamSecurityPlan::Tls(tls_plan) => {
                let raw_tls = tls_plan
                    .raw_server()
                    .ok_or("VMess XHTTP TLS requires static server TLS certificate")?;
                let tls = crate::raw_tls_config::prepared_server_with_admission(raw_tls)
                    .map_err(InboundTransportError::Tls)?;
                (
                    crate::vmess_inbound::VmessInboundSecurity::Tls {
                        tls,
                        reject_unknown_sni: raw_tls.reject_unknown_sni(),
                    },
                    VmessXhttpTcpMode::Tls,
                )
            }
            StreamSecurityPlan::Reality(weneed_config_adapter::RealityPlan::Server(real_plan)) => {
                let _ = unix_listen;
                (
                    crate::vmess_inbound::VmessInboundSecurity::Reality(Arc::new(
                        crate::inbound_reality::InboundRealitySlot::prepare_with_alpn(
                            real_plan,
                            weneed_reality_server_runtime::RealityServerAlpnProfile::None,
                        )?,
                    )),
                    VmessXhttpTcpMode::Reality,
                )
            }
            StreamSecurityPlan::Reality(_) => {
                return Err("VMess XHTTP inbound requires server REALITY parameters".into());
            }
        }
    };

    Ok((
        security,
        VmessInboundTransport::Xhttp(Arc::new(VmessXhttpInbound {
            tcp_mode,
            owns_tcp,
            options,
            #[cfg(feature = "transport-xhttp-h3")]
            h3_config,
            live: std::sync::OnceLock::new(),
        })),
    ))
}

/// Validates TLS ALPN requirements for transports whose negotiated ALPN must match after TLS.
///
/// # Errors
///
/// Returns a static error description if the negotiated TLS ALPN is incompatible with the transport
/// or if a UDP-only transport is invoked over TCP.
pub fn validate_tls_transport_alpn(
    transport: &VmessInboundTransport,
    negotiated_alpn: Option<&[u8]>,
) -> Result<(), &'static str> {
    let _ = negotiated_alpn;
    match transport {
        VmessInboundTransport::Tcp(_) => Ok(()),
        #[cfg(feature = "transport-ws")]
        VmessInboundTransport::Ws(_) => {
            if negotiated_alpn.is_some_and(|a| a != b"http/1.1") {
                return Err("VMess WSS requires HTTP/1.1 ALPN");
            }
            Ok(())
        }
        #[cfg(feature = "transport-httpupgrade")]
        VmessInboundTransport::HttpUpgrade(_) => {
            if negotiated_alpn.is_some_and(|a| a != b"http/1.1") {
                return Err("VMess HTTPUpgrade TLS requires HTTP/1.1 ALPN");
            }
            Ok(())
        }
        #[cfg(feature = "transport-legacy-http")]
        VmessInboundTransport::Http1(_) => {
            if negotiated_alpn.is_some_and(|a| !a.is_empty() && a != b"http/1.1") {
                return Err("VMess HTTP/1.1 TLS requires HTTP/1.1 ALPN");
            }
            Ok(())
        }
        #[cfg(feature = "transport-legacy-http")]
        VmessInboundTransport::H2(plan) => {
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
                return Err("VMess HTTP/2 TLS requires matching ALPN");
            }
            Ok(())
        }
        #[cfg(feature = "transport-grpc")]
        VmessInboundTransport::Grpc { .. } => {
            if negotiated_alpn != Some(b"h2") {
                return Err("VMess gRPC TLS requires h2 ALPN");
            }
            Ok(())
        }
        #[cfg(feature = "transport-xhttp")]
        VmessInboundTransport::Xhttp(_) => Ok(()),
        #[cfg(feature = "transport-mkcp")]
        VmessInboundTransport::Mkcp { .. } => Err("VMess mKCP cannot run over TCP"),
        #[cfg(feature = "transport-quic")]
        VmessInboundTransport::Quic(_) => Err("VMess QUIC cannot run over TCP"),
    }
}

/// Validates REALITY ALPN requirements after REALITY authentication.
///
/// # Errors
///
/// Returns a static error description if the negotiated REALITY ALPN is incompatible with the transport
/// or if a UDP-only transport is invoked over TCP.
pub fn validate_reality_transport_alpn(
    transport: &VmessInboundTransport,
    negotiated_alpn: Option<&[u8]>,
) -> Result<(), &'static str> {
    let _ = negotiated_alpn;
    match transport {
        VmessInboundTransport::Tcp(_) => Ok(()),
        #[cfg(feature = "transport-ws")]
        VmessInboundTransport::Ws(_) => {
            if negotiated_alpn.is_some_and(|a| a != b"http/1.1") {
                return Err("VMess WS REALITY cannot select h2");
            }
            Ok(())
        }
        #[cfg(feature = "transport-httpupgrade")]
        VmessInboundTransport::HttpUpgrade(_) => Ok(()),
        #[cfg(feature = "transport-legacy-http")]
        VmessInboundTransport::Http1(_) => Ok(()),
        #[cfg(feature = "transport-legacy-http")]
        VmessInboundTransport::H2(plan) => {
            if plan.versions() == weneed_config_adapter::LegacyHttpVersions::H2Only
                && negotiated_alpn.is_some_and(|a| a != b"h2")
            {
                return Err("VMess HTTP/2 REALITY cannot select non-h2 ALPN");
            }
            Ok(())
        }
        #[cfg(feature = "transport-grpc")]
        VmessInboundTransport::Grpc { .. } => {
            if !crate::grpc_policy::grpc_carrier_alpn_is_compatible(
                crate::VlessRawSecurity::Reality,
                negotiated_alpn,
            ) {
                return Err("VMess gRPC REALITY requires compatible h2 ALPN");
            }
            Ok(())
        }
        #[cfg(feature = "transport-xhttp")]
        VmessInboundTransport::Xhttp(xhttp) => {
            if !crate::xhttp_server::accepts_reality_alpn(
                negotiated_alpn,
                xhttp.options.has_h1,
                xhttp.options.allows_h2,
            ) {
                return Err("VMess XHTTP REALITY requires compatible HTTP ALPN");
            }
            Ok(())
        }
        #[cfg(feature = "transport-mkcp")]
        VmessInboundTransport::Mkcp { .. } => Err("VMess mKCP cannot run over TCP"),
        #[cfg(feature = "transport-quic")]
        VmessInboundTransport::Quic(_) => Err("VMess QUIC cannot run over TCP"),
    }
}

