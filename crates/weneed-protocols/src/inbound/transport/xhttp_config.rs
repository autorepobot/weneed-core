// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Prepare a single HTTP application for all configured XHTTP versions.

#[cfg(test)]
mod tests;

use super::prepare::Parameters;
use super::xhttp::{XhttpInbound, XhttpTcpMode};
use super::{InboundTransport, InboundTransportError};
use crate::inbound::InboundSecurity;
use std::sync::Arc;
use std::time::Duration;
use weneed_config_adapter::{
    NativeXhttpPlan, StreamSecurityPlan, XhttpHttpVersion as Version, XhttpMode, XhttpVersions,
};

pub(super) fn prepare(
    params: &Parameters<'_>,
) -> Result<(InboundSecurity, InboundTransport), InboundTransportError> {
    let stream = params.stream;
    let plan = stream.xhttp().ok_or("missing inbound XHTTP settings")?;
    let versions = match plan.native() {
        Some(NativeXhttpPlan::Inbound { versions, .. }) => Some(versions),
        _ => None,
    };
    let h3 = match stream.security() {
        StreamSecurityPlan::Tls(tls) => versions.map_or_else(
            || tls.alpn().iter().any(|alpn| alpn.as_ref() == "h3"),
            |v| v.includes(Version::H3),
        ),
        _ => false,
    };
    #[cfg(not(feature = "transport-xhttp-h3"))]
    if h3 {
        return Err("XHTTP HTTP/3 inbound requires transport-xhttp-h3".into());
    }
    let tcp = versions.and_then(XhttpVersions::tcp_versions);
    let owns_tcp = !h3 || tcp.is_some();
    if params.unix && !owns_tcp {
        return Err("a Unix listener cannot serve HTTP/3 without TCP".into());
    }
    let fallback_h1 = matches!(plan.mode(), XhttpMode::Auto | XhttpMode::PacketUp);
    let mut options = crate::xhttp_server::Options::new(
        plan,
        params.limits,
        fallback_h1,
        params.establishment_timeout,
        params.policy.listener().shutdown_timeout(),
    )?
    .with_trusted_proxies(stream.trusted_proxies().cloned());
    options.h2 = options.h2.with_cancellation_limit(cancellation_budget(params.policy));
    let security = super::security::prepare_security(stream, params.requirements, false)?;
    #[cfg(feature = "transport-xhttp-h3")]
    let h3_config = if h3 {
        let InboundSecurity::Tls { tls, .. } = &security else {
            return Err("XHTTP HTTP/3 requires TLS".into());
        };
        Some(prepare_h3(params, plan, tls, owns_tcp)?)
    } else {
        None
    };
    let (security, tcp_mode) = match security {
        _ if !owns_tcp => (InboundSecurity::None, XhttpTcpMode::H3Only),
        InboundSecurity::Tls {
            tls,
            reject_unknown_sni,
        } => {
            let alpn = tls
                .config
                .alpn_protocols
                .iter()
                .filter(|id| id.as_slice() != b"h3")
                .cloned()
                .collect();
            let tls = if tls.config.alpn_protocols == alpn {
                tls
            } else {
                tls.with_alpn(alpn)
            };
            (
                InboundSecurity::Tls {
                    tls,
                    reject_unknown_sni,
                },
                XhttpTcpMode::Tls,
            )
        }
        security @ InboundSecurity::Reality(_) => (security, XhttpTcpMode::Reality),
        InboundSecurity::None => {
            let mode = match tcp {
                Some(XhttpVersions::H1AndH2) => XhttpTcpMode::PlainBoth,
                Some(XhttpVersions::Single(Version::H2)) => XhttpTcpMode::PlainH2,
                _ if options.has_h1 => XhttpTcpMode::PlainH1,
                _ => return Err("XHTTP stream-up and stream-one require HTTP/2".into()),
            };
            (InboundSecurity::None, mode)
        }
    };
    let transport = XhttpInbound {
        tcp_mode,
        options,
        #[cfg(feature = "transport-xhttp-h3")]
        h3_config,
        live: std::sync::OnceLock::new(),
    };
    Ok((security, InboundTransport::Xhttp(Arc::new(transport))))
}

// The host can spend the entire configured grace period before cancelling
// sessions. Reserve time inside both owner bounds to join the cancelled tasks.
fn cancellation_budget(policy: crate::CoreHostPolicy) -> Duration {
    let remaining = policy
        .shutdown_timeout()
        .saturating_sub(policy.shutdown_drain().unwrap_or_default())
        .min(policy.listener().shutdown_timeout());
    remaining.saturating_sub((remaining / 4).min(Duration::from_secs(2)))
}

#[cfg(feature = "transport-xhttp-h3")]
fn prepare_h3(
    params: &Parameters<'_>,
    plan: &weneed_config_adapter::XhttpPlan,
    tls: &weneed_tls_certs::raw_tls_config::PreparedServerTls,
    mixed: bool,
) -> Result<super::xhttp::XhttpH3Config, InboundTransportError> {
    let memory = weneed_platform_net::connection_budget::current_resource_budgets().map_or_else(
        || weneed_quic_transport::QuicMemoryBudget::new(params.quic_limits.max_memory_bytes),
        |b| Arc::clone(&b.quic_memory),
    );
    let options = crate::xhttp_h3_server::inbound::Options::new(
        plan,
        params.limits,
        params.policy.listener(),
    )
    .with_quic(params.quic)
    .with_quic_limits(params.quic_limits)
    .with_memory_budget(memory)
    .with_trusted_proxies(params.stream.trusted_proxies().cloned());
    let prepared_tls = tls
        .for_h3(mixed)
        .map_err(|_| "XHTTP HTTP/3 TLS setup failed")?;
    let tls = options
        .quinn_config((*prepared_tls.current_config()).clone())
        .map_err(|_| "XHTTP HTTP/3 QUIC TLS setup failed")?;
    Ok(super::xhttp::XhttpH3Config {
        tls,
        prepared_tls,
        options,
    })
}
