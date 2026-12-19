// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Compile a single direct or remote node. Groups and reverse portals have
//! their own configuration contracts and never enter this dial path.

use weneed_routing_core::DnsResolverId;

use super::{
    OutboundCompileCtx, OutboundCompileDefaults, OutboundSecurityCtx,
    validate_outbound_hopping_ip_strategy,
};
use crate::handler::{DirectDialSources, OutboundDialOptions};
use crate::json::JsonObject;
use crate::native::dial::{
    OutboundDialExplicit, finalize_outbound_dial_for_node, parse_outbound_dial,
};
use crate::native::{
    anytls, egress, hysteria2, integer, invalid, nowhere, proxy_outbound, quic, shadowsocks,
    take_object, trojan, tuic, vless, vmess, xhttp, xhttp_download,
};
use crate::{
    ConfigError, ConfigWarning, OutboundHandlerPlan, OutboundProtocolPlan as Protocol, StreamPlan,
    StreamSecurityPlan,
};

struct NodeDial {
    unix: bool,
    resolver: Option<DnsResolverId>,
    sources: DirectDialSources,
    timeout: Option<u64>,
    options: OutboundDialOptions,
    explicit: OutboundDialExplicit,
    explicit_resolver: bool,
    explicit_detour: bool,
}

impl NodeDial {
    fn parse(
        input: &mut JsonObject,
        defaults: &OutboundCompileDefaults<'_>,
        context: &mut OutboundCompileCtx<'_, '_>,
    ) -> Result<Self, ConfigError> {
        let unix = input
            .get_exact("server")
            .and_then(|v| v.get("unixPath"))
            .is_some();
        let base = defaults.default_dial;
        let mut explicit_detour = false;
        let (mut resolver, sources, timeout, options, explicit, explicit_resolver) =
            if let Some(dial) = take_object(input, "dial")? {
                explicit_detour = dial.get_exact("detour").is_some();
                parse_outbound_dial(
                    dial,
                    context.dns,
                    base,
                    defaults.tun_platform,
                    context.warnings,
                )?
            } else {
                (
                    base.0,
                    base.1,
                    None,
                    base.2.clone(),
                    OutboundDialExplicit::default(),
                    false,
                )
            };
        if (explicit_detour || unix) && !explicit_resolver {
            resolver = None;
        }
        Ok(Self {
            unix,
            resolver,
            sources,
            timeout,
            options,
            explicit,
            explicit_resolver,
            explicit_detour,
        })
    }

    fn direct(
        &mut self,
        tag: String,
        input: &mut JsonObject,
        ctx: &mut OutboundCompileCtx<'_, '_>,
    ) -> Result<OutboundHandlerPlan, ConfigError> {
        if self.explicit_detour {
            return Err(invalid(
                self.options
                    .detour_path
                    .as_deref()
                    .unwrap_or("$.outbound[].dial.detour"),
                "direct outbound cannot specify dial.detour",
            ));
        }
        self.options.detour = None;
        self.options.detour_index = None;
        self.options.detour_path = None;
        let (egress, proxy_protocol) = if let Some(mut settings) = take_object(input, "settings")? {
            let path = settings.field_path("proxyProtocol");
            let version = match settings.take_exact("proxyProtocol") {
                None => 0,
                Some(value) => {
                    let number = integer(&path, &value)?;
                    u8::try_from(number)
                        .ok()
                        .filter(|&n| n <= 2)
                        .ok_or_else(|| invalid(&path, "proxyProtocol must be 0, 1, or 2"))?
                }
            };
            let filter = take_object(&mut settings, "egressFilter")?
                .map(|object| egress::parse(object, &tag, ctx.rule_sets, ctx.warnings))
                .transpose()?;
            settings.finish()?;
            (filter, version)
        } else {
            (None, 0)
        };
        Ok(OutboundHandlerPlan::direct_with_proxy_protocol(
            tag,
            self.resolver,
            self.sources,
            egress,
            proxy_protocol,
        ))
    }

    fn proxy(
        &self,
        input: &mut JsonObject,
        kind: &str,
        reverse_bound: bool,
        defaults: &OutboundCompileDefaults<'_>,
        ctx: &mut OutboundCompileCtx<'_, '_>,
    ) -> Result<(Protocol, Option<StreamPlan>), ConfigError> {
        let parent_options = if self.unix {
            &defaults.default_dial.2
        } else {
            &self.options
        };
        let mut security = OutboundSecurityCtx {
            certificates: ctx.certificates,
            dns: ctx.dns,
            limits: defaults.limits,
            general_quic: defaults.general_quic,
            domain_resolver: self.resolver,
            dial_sources: self.sources,
            default_fingerprint: defaults.default_fingerprint,
            has_detour: if matches!(kind, "hysteria2" | "tuic" | "nowhere") {
                self.options.detour.is_some()
            } else {
                parent_options.detour.is_some()
            },
            tun_platform: defaults.tun_platform,
            warnings: ctx.warnings,
        };
        match kind {
            "http" => {
                let (plan, stream, _timeout) = proxy_outbound::http_outbound(input, &mut security)?;
                Ok((Protocol::Http(plan), stream))
            }
            "socks" => {
                let (plan, stream, _timeout) =
                    proxy_outbound::socks_outbound(input, &mut security)?;
                Ok((Protocol::Socks(plan), stream))
            }
            "anytls" => {
                let (plan, stream, _timeout) = anytls::parse_outbound(input, &mut security)?;
                Ok((Protocol::AnyTls(plan), stream))
            }
            "hysteria2" => Ok((
                Protocol::Hysteria2(hysteria2::parse_outbound(input, &mut security)?),
                None,
            )),
            "tuic" => Ok((
                Protocol::Tuic(tuic::parse_outbound(input, &mut security)?),
                None,
            )),
            "nowhere" => {
                let (plan, stream) = nowhere::parse_outbound(input, reverse_bound, &mut security)?;
                Ok((Protocol::Nowhere(plan), Some(stream)))
            }
            _ => self.stream_proxy(input, kind, reverse_bound, defaults, ctx),
        }
    }

    fn stream_proxy(
        &self,
        input: &mut JsonObject,
        kind: &str,
        reverse_bound: bool,
        defaults: &OutboundCompileDefaults<'_>,
        ctx: &mut OutboundCompileCtx<'_, '_>,
    ) -> Result<(Protocol, Option<StreamPlan>), ConfigError> {
        let base = defaults.default_dial;
        let platform = defaults.tun_platform;
        let limits = defaults.limits;
        let general_quic = defaults.general_quic;
        // A Unix server has no physical source/DNS context to pass to an
        // independent download socket. Use the global dial there.
        let parent_options = if self.unix { &base.2 } else { &self.options };
        let download = xhttp_download::Dial {
            dns: ctx.dns,
            parent: if self.unix {
                (base.0, base.1)
            } else {
                (self.resolver, self.sources)
            },
            parent_options: parent_options.clone(),
            parent_explicit_resolver: !self.unix && self.explicit_resolver,
            default_fingerprint: defaults.default_fingerprint,
            tun_platform: platform,
        };
        let certificates = &mut *ctx.certificates;
        let warnings = &mut *ctx.warnings;
        let (protocol, stream) = match kind {
            "vless" => {
                let (plan, stream) = vless::outbound(
                    input,
                    certificates,
                    limits,
                    general_quic,
                    download,
                    reverse_bound,
                    warnings,
                )?;
                (
                    Protocol::Vless(plan.with_physical_dial(self.resolver, self.sources)),
                    stream,
                )
            }
            "trojan" => {
                let (plan, stream) = trojan::parse_outbound(
                    input,
                    certificates,
                    limits,
                    general_quic,
                    download,
                    platform,
                    warnings,
                )?;
                (
                    Protocol::Trojan(plan.with_physical_dial(self.resolver, self.sources)),
                    stream,
                )
            }
            "vmess" => {
                let (plan, stream) = vmess::parse_outbound(
                    input,
                    certificates,
                    limits,
                    general_quic,
                    download,
                    platform,
                    warnings,
                )?;
                (
                    Protocol::Vmess(plan.with_physical_dial(self.resolver, self.sources)),
                    stream,
                )
            }
            "shadowsocks" => {
                let (plan, stream) = shadowsocks::parse_outbound(
                    input,
                    certificates,
                    limits,
                    general_quic,
                    download,
                    platform,
                    warnings,
                )?;
                (
                    Protocol::Shadowsocks(plan.with_physical_dial(self.resolver, self.sources)),
                    stream,
                )
            }
            _ => {
                return Err(invalid(
                    input.field_path("protocol"),
                    "supported outbound protocols are direct, vless, vmess, vlessReverse, http, socks, anytls, hysteria2, tuic, nowhere, nowhereEgress, trojan, and shadowsocks",
                ));
            }
        };
        Ok((protocol, Some(stream)))
    }
}

pub(super) fn compile(
    mut outbound: JsonObject,
    tag: String,
    kind: &str,
    reverse_bound: bool,
    defaults: &OutboundCompileDefaults<'_>,
    context: &mut OutboundCompileCtx<'_, '_>,
) -> Result<OutboundHandlerPlan, ConfigError> {
    let path = outbound.path().to_owned();
    let mut dial = NodeDial::parse(&mut outbound, defaults, context)?;
    let handler = if kind == "direct" {
        dial.direct(tag, &mut outbound, context)?
    } else {
        let (protocol, stream) =
            dial.proxy(&mut outbound, kind, reverse_bound, defaults, context)?;
        OutboundHandlerPlan::native(tag, protocol, stream)
    };
    outbound.finish()?;
    let mut handler = handler
        .with_dial_options(dial.options)
        .with_connect_timeout_secs(dial.timeout);
    finalize_outbound_dial_for_node(
        &mut handler,
        dial.unix,
        dial.explicit_resolver,
        dial.explicit,
        &path,
        defaults.tun_platform,
        context.warnings,
    )?;
    validate_outbound_hopping_ip_strategy(&handler, &path)?;
    check_transport(&mut handler, &path, defaults.limits, context.warnings)?;
    Ok(handler)
}

fn check_transport(
    handler: &mut OutboundHandlerPlan,
    outbound_base_path: &str,
    limits: crate::config::GeneralLimits,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<(), ConfigError> {
    {
        let has_detour = handler.dial_options().detour.is_some();
        if let Some(stream) = handler.stream_mut() {
            let has_dl = stream.xhttp_download().is_some();
            if let Some(xhttp) = stream.xhttp_mut() {
                xhttp::enforce_single_socket_feasibility(
                    xhttp, has_dl, has_detour, limits, warnings,
                )?;
            }
        }
    }
    if let Some(stream) = handler.stream() {
        if let StreamSecurityPlan::Tls(tls) = stream.security()
            && tls.fingerprint() == Some(crate::BrowserFingerprint::Chrome133)
            && let Some(nq) = stream.xhttp().and_then(crate::XhttpPlan::native_quic)
            && let Some(message) =
                quic::chrome_parrot_overridden_warning_message(nq.chrome_parrot_override_mask)
        {
            warnings.push(ConfigWarning {
                path: format!("{outbound_base_path}.transport.settings.quic"),
                message: message.into(),
            });
        }
        if let Some(dl) = stream.xhttp_download()
            && let StreamSecurityPlan::Tls(tls) = &dl.security
            && tls.fingerprint() == Some(crate::BrowserFingerprint::Chrome133)
            && let Some(nq) = dl.transport.native_quic()
            && let Some(message) =
                quic::chrome_parrot_overridden_warning_message(nq.chrome_parrot_override_mask)
        {
            warnings.push(ConfigWarning {
                path: format!("{outbound_base_path}.transport.settings.download.quic"),
                message: message.into(),
            });
        }
    }
    Ok(())
}
