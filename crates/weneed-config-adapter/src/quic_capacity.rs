// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Capacity diagnostics from the validated plan. No socket, TLS or filesystem work.
use std::collections::BTreeMap;

use crate::{
    BrowserFingerprint, CHROME_PARROT_CONN_RECEIVE_WINDOW, CHROME_PARROT_STREAM_RECEIVE_WINDOW,
    CoreConfigPlan, EffectiveQuicWindows, GeneralQuicLimits, InboundProtocolPlan,
    NativeDnsInboundTransport, NativeDnsResolverKind, NativeLogLevel, NativeXhttpPlan,
    OutboundProtocolPlan, QuicDatagrams, StreamPlan, StreamSecurityPlan, XhttpHttpVersion,
    XhttpPlan,
};

#[derive(Default)]
struct Capacity {
    limits: GeneralQuicLimits,
    by_cost: BTreeMap<u64, Vec<String>>,
    pinned: Vec<String>,
}

fn chrome(security: &StreamSecurityPlan) -> bool {
    matches!(security, StreamSecurityPlan::Tls(tls)
        if tls.fingerprint() == Some(BrowserFingerprint::Chrome133))
}

fn mib(bytes: u64) -> String {
    // Keep threshold checks in bytes. The secondary display is rounded.
    let thousandths = (u128::from(bytes) * 1000 + 524_288) / 1_048_576;
    if bytes != 0 && thousandths == 0 {
        return "<0.001 MiB".to_owned();
    }
    format!("{}.{:03} MiB", thousandths / 1000, thousandths % 1000)
}

impl Capacity {
    fn add(
        &mut self,
        name: String,
        windows: EffectiveQuicWindows,
        pinned: bool,
        datagrams: QuicDatagrams,
    ) {
        self.add_with_extra(name, windows, pinned, datagrams, 0);
    }

    fn add_with_extra(
        &mut self,
        name: String,
        windows: EffectiveQuicWindows,
        pinned: bool,
        datagrams: QuicDatagrams,
        extra_bytes: u64,
    ) {
        let cost = windows.reservation_with_extra(pinned, datagrams, extra_bytes);
        if pinned {
            self.pinned.push(name.clone());
        }
        self.by_cost.entry(cost).or_default().push(name);
    }

    fn h3(&mut self, name: String, plan: &XhttpPlan, security: &StreamSecurityPlan, server: bool) {
        let enabled = match plan.native() {
            Some(NativeXhttpPlan::Inbound { versions, .. }) => {
                versions.includes(XhttpHttpVersion::H3)
            }
            Some(NativeXhttpPlan::Outbound { version, .. }) => version == XhttpHttpVersion::H3,
            Some(NativeXhttpPlan::Negotiated { .. }) => false,
            None => matches!(security, StreamSecurityPlan::Tls(tls) if tls.has_h3_capability()),
        };
        if enabled {
            let windows = plan.native_quic().map_or_default(|q| q.windows);
            self.add(
                name,
                windows.proxy_windows(server, self.limits),
                !server && chrome(security),
                QuicDatagrams::Disabled,
            );
        }
    }

    fn stream(&mut self, tag: &str, stream: &StreamPlan, server: bool) {
        let role = if server { "inbound" } else { "outbound" };
        if let Some(quic) = stream.quic() {
            self.add(
                format!("{role} {tag:?} QUIC"),
                quic.windows().proxy_windows(server, self.limits),
                !server && chrome(stream.security()),
                QuicDatagrams::Disabled,
            );
        }
        if let Some(h3) = stream.xhttp() {
            self.h3(
                format!("{role} {tag:?} XHTTP/H3"),
                h3,
                stream.security(),
                server,
            );
        }
        if let Some(download) = stream.xhttp_download() {
            self.h3(
                format!("{role} {tag:?} XHTTP/H3 download"),
                &download.transport,
                &download.security,
                false,
            );
        }
    }

    fn dns(&mut self, config: &CoreConfigPlan) {
        for inbound in config.dns_inbounds() {
            let doq = match inbound.transport() {
                NativeDnsInboundTransport::Doq(_) => true,
                NativeDnsInboundTransport::Doh3(_) => false,
                _ => continue,
            };
            let protocol = if doq { "DoQ" } else { "DoH3" };
            self.add(
                format!("inbound {:?} {protocol}", inbound.tag()),
                EffectiveQuicWindows::dns(doq, true, self.limits),
                false,
                QuicDatagrams::Disabled,
            );
        }
        if let Some(dns) = config.dns().and_then(crate::DnsPlan::native) {
            for (index, resolver) in dns.resolvers().enumerate() {
                let (doq, tls) = match resolver {
                    NativeDnsResolverKind::Quic { tls, .. } => (true, tls.as_ref()),
                    NativeDnsResolverKind::Http3(plan) => (false, &plan.tls),
                    _ => continue,
                };
                let protocol = if doq { "DoQ" } else { "DoH3" };
                self.add(
                    format!("resolver {:?} {protocol}", dns.resolver_tag(index)),
                    EffectiveQuicWindows::dns(doq, false, self.limits),
                    tls.fingerprint() == Some(BrowserFingerprint::Chrome133),
                    QuicDatagrams::Disabled,
                );
            }
        }
    }

    fn messages(self) -> Vec<(NativeLogLevel, String)> {
        let mut messages = Vec::new();
        let limits = self.limits;
        if !self.pinned.is_empty() {
            let mut ignored = Vec::new();
            if (1..CHROME_PARROT_CONN_RECEIVE_WINDOW).contains(&limits.receive_window_bytes) {
                ignored.push("receiveWindowBytes");
            }
            if (1..CHROME_PARROT_STREAM_RECEIVE_WINDOW)
                .contains(&limits.stream_receive_window_bytes)
            {
                ignored.push("streamReceiveWindowBytes");
            }
            if !ignored.is_empty() {
                messages.push((NativeLogLevel::Warn, format!(
                    "Chrome QUIC pins connection/stream receive windows to 15/6 MiB, overriding {} for {}. Its transport-only minimum datagram buffer is excluded.",
                    ignored.join(" and "), self.pinned.join(", ")
                )));
            }
        }
        let limit = limits.max_memory_bytes;
        if limit == 0 || self.by_cost.is_empty() {
            return messages;
        }
        let count: usize = self.by_cost.values().map(Vec::len).sum();
        let mut single = Vec::new();
        for (cost, names) in self.by_cost {
            let nodes = names.join(", ");
            match limit / cost {
                0 => messages.push((NativeLogLevel::Warn, format!(
                    "general.limits.quic.maxMemoryBytes={limit} ({}) cannot admit {nodes} even when idle (requires {cost} bytes per connection, {}). Raise the budget or lower applicable receiveWindowBytes or sendWindowBytes caps.",
                    mib(limit), mib(cost)
                ))),
                1 => single.push(format!("{nodes} ({cost} bytes each)")),
                _ => {}
            }
        }
        if count > 1 || !single.is_empty() {
            let mut summary = format!(
                "general.limits.quic.maxMemoryBytes={limit} is shared across {count} configured QUIC paths. Retiring connections retain reservations until released."
            );
            if !single.is_empty() {
                summary.push_str(" Only one connection fits when used alone for ");
                summary.push_str(&single.join(", "));
                summary.push_str(". Overlapping connections may wait or be refused.");
            }
            messages.push((NativeLogLevel::Info, summary));
        }
        messages
    }
}

impl CoreConfigPlan {
    /// Non-fatal capacity hints for startup, configuration checks and reloads.
    #[must_use]
    pub fn quic_capacity_diagnostics(&self) -> Vec<(NativeLogLevel, String)> {
        let limits = self.quic_limits();
        if limits.max_memory_bytes == 0
            && limits.receive_window_bytes == 0
            && limits.stream_receive_window_bytes == 0
        {
            return Vec::new();
        }
        let mut capacity = Capacity {
            limits,
            ..Capacity::default()
        };
        for handler in self.inbounds() {
            let tag = handler.tag();
            match handler.protocol() {
                InboundProtocolPlan::Hysteria2(plan) => capacity.add(
                    format!("inbound {tag:?} HY2"),
                    plan.quic().windows.proxy_windows(true, limits),
                    false,
                    plan.datagram_queues(),
                ),
                InboundProtocolPlan::Tuic(plan) => capacity.add(
                    format!("inbound {tag:?} TUIC"),
                    plan.quic().windows.proxy_windows(true, limits),
                    false,
                    plan.datagram_queues(),
                ),
                InboundProtocolPlan::Nowhere(plan) => {
                    if let Some(quic) = plan.quic() {
                        capacity.add_with_extra(
                            format!("inbound {tag:?} Nowhere"),
                            quic.windows.proxy_windows(true, limits),
                            false,
                            plan.datagram_queues(),
                            plan.effective_udp_queue_bytes(),
                        );
                    }
                }
                _ => {
                    if let Some(stream) = handler.stream() {
                        capacity.stream(tag, stream, true);
                    }
                }
            }
        }
        for handler in self.outbounds() {
            let tag = handler.tag();
            match handler.protocol() {
                OutboundProtocolPlan::Hysteria2(plan) => capacity.add(
                    format!("outbound {tag:?} HY2"),
                    plan.quic().windows.proxy_windows(false, limits),
                    plan.tls().fingerprint == Some(BrowserFingerprint::Chrome133),
                    plan.datagram_queues(),
                ),
                OutboundProtocolPlan::Tuic(plan) => capacity.add(
                    format!("outbound {tag:?} TUIC"),
                    plan.quic().windows.proxy_windows(false, limits),
                    plan.tls().fingerprint == Some(BrowserFingerprint::Chrome133),
                    plan.datagram_queues(),
                ),
                OutboundProtocolPlan::Nowhere(plan) => {
                    if let Some(quic) = plan.quic() {
                        capacity.add_with_extra(
                            format!("outbound {tag:?} Nowhere"),
                            quic.windows.proxy_windows(false, limits),
                            false,
                            plan.datagram_queues(),
                            plan.effective_udp_queue_bytes(),
                        );
                    }
                }
                _ => {
                    if let Some(stream) = handler.stream() {
                        capacity.stream(tag, stream, false);
                    }
                }
            }
        }
        capacity.dns(self);
        capacity.messages()
    }

    /// Startup and `--check` diagnostics reporting effective Nowhere Morph TCP handshake timeouts.
    #[must_use]
    pub fn nowhere_handshake_diagnostics(&self) -> Vec<(NativeLogLevel, String)> {
        let mut out = Vec::new();
        for handler in self.inbounds() {
            let InboundProtocolPlan::Nowhere(plan) = handler.protocol() else {
                continue;
            };
            if !plan.has_tls_carrier() || !plan.morph().enabled {
                continue;
            }
            let millis = u64::try_from(plan.tcp_handshake_timeout().as_millis()).unwrap_or(u64::MAX);
            let source = if plan.uses_derived_tcp_handshake_timeout() {
                "derived from SharedKey"
            } else {
                "explicit override"
            };
            out.push((
                NativeLogLevel::Info,
                format!(
                    "inbound {:?} Nowhere Morph TCP effective handshakeTimeout={}.{:01}s ({millis}ms, {source})",
                    handler.tag(),
                    millis / 1000,
                    (millis % 1000) / 100,
                ),
            ));
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn diagnostics(limits: &serde_json::Value) -> Vec<(NativeLogLevel, String)> {
        let config = json!({
            "general":{"schema":{"major":1,"minor":0},"limits":{"quic":limits}},
            "inbound":[{"tag":"local","protocol":"socks","listen":{"address":"127.0.0.1","port":1080}}],
            "outbound":[{"tag":"proxy","protocol":"hysteria2",
                "server":{"address":"127.0.0.1","port":443},
                "security":{"type":"tls","settings":{"serverName":"local.test","fingerprint":"chrome","insecure":true}},
                "settings":{"password":"test"}}],
            "dns":{"resolvers":[{"tag":"small","type":"quic","server":{"address":"127.0.0.1","port":853},
                "tls":{"serverName":"localhost","fingerprint":"rustls","insecure":true}}],"final":"small"},
            "route":{"final":"proxy"}
        });
        crate::parse_native_config_json(&config.to_string())
            .unwrap()
            .quic_capacity_diagnostics()
    }

    #[test]
    fn quic_capacity_is_advisory_and_uses_exact_per_path_thresholds() {
        assert_eq!(diagnostics(&json!({"maxMemoryBytes":0})), []);
        let too_small = diagnostics(&json!({"maxMemoryBytes":28_311_551}));
        assert!(
            too_small
                .iter()
                .any(|(level, message)| *level == NativeLogLevel::Warn
                    && message.contains("28311552")
                    && message.contains("proxy")
                    && !message.contains("small"))
        );
        let exact = diagnostics(&json!({"maxMemoryBytes":28_311_552}));
        assert_eq!(exact.len(), 1);
        assert_eq!(exact[0].0, NativeLogLevel::Info);
        assert!(exact[0].1.contains("Only one"));
        assert!(
            !diagnostics(&json!({"maxMemoryBytes":56_623_104}))[0]
                .1
                .contains("Only one")
        );
        let tiny = diagnostics(&json!({"maxMemoryBytes":1}));
        assert!(tiny[0].1.contains("<0.001 MiB"));
        assert!(
            tiny.iter()
                .any(|(_, message)| message.contains("small") && message.contains("2097152"))
        );
    }

    #[test]
    fn quic_capacity_warns_for_both_overridden_caps_even_without_a_byte_limit() {
        let messages =
            diagnostics(&json!({"receiveWindowBytes":524_288,"streamReceiveWindowBytes":131_072}));
        assert_eq!(messages.len(), 1);
        assert_eq!(messages[0].0, NativeLogLevel::Warn);
        assert!(messages[0].1.contains("receiveWindowBytes"));
        assert!(messages[0].1.contains("streamReceiveWindowBytes"));
        assert!(!messages[0].1.contains("small"));
    }
}
