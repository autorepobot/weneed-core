// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Cold-start and live background lifecycle manager for `remote` and `local.autoReload` rule sets.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::net::IpAddr;
use std::sync::Arc;

use weneed_config_adapter::{CoreConfigPlan, NativeTunDnsMode};
use weneed_routing_core::{IpSet, IpSetDiffSummary, LiveRuleSet};

use crate::log_runtime::push_json_str;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RuleSetStartupError {
    KeyPermissions,
    StateLock,
    StateBusy,
    StateDirectory,
    WorkerThread,
    Runtime,
    StartupChannelClosed,
    ColdStartFetchFailed,
    ColdStartPayloadInvalid,
    SafetyPolicyRejected,
    DetourUnavailable,
}

impl std::fmt::Display for RuleSetStartupError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::KeyPermissions => "ruleset-hmac.key has insecure permissions or symlink",
            Self::StateLock => "Core state lock is unavailable for rule sets",
            Self::StateBusy => "Core state profile is already locked by another instance",
            Self::StateDirectory => "Core state directory is unavailable for rule sets",
            Self::WorkerThread => "failed to spawn rule-set lifecycle worker thread",
            Self::Runtime => "failed to build rule-set Tokio runtime",
            Self::StartupChannelClosed => "rule-set worker exited before cold-start completed",
            Self::ColdStartFetchFailed => "cold-start remote rule-set download failed without fallback",
            Self::ColdStartPayloadInvalid => "cold-start remote rule-set payload failed validation",
            Self::SafetyPolicyRejected => "cold-start rule-set payload violated safety bounds",
            Self::DetourUnavailable => "remote rule-set detour outbound is unsupported or unavailable",
        })
    }
}

impl std::error::Error for RuleSetStartupError {}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct RuleSetManagerSnapshot {
    pub cold_cache_hits: usize,
    pub cold_initial_fallbacks: usize,
    pub cold_fetches: usize,
    pub reload_commits: usize,
    pub reload_failures: usize,
    pub local_reloads: usize,
    pub safety_rejects: usize,
    pub warning_count: usize,
    pub watch_cleanup_failures: usize,
    pub detour_cleanup_failed: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum RuleSetRuntimeEvent {
    ReloadCommitted {
        tag: Box<str>,
        source: &'static str,
    },
    ReloadFailed {
        tag: Box<str>,
        source: &'static str,
        reason: Box<str>,
        retained_previous: bool,
    },
    SafetySetUpdated {
        tag: Box<str>,
        consumer: Box<str>,
        interval_count: usize,
        diff: IpSetDiffSummary,
    },
    SafetySetRejected {
        tag: Box<str>,
        consumer: Box<str>,
        reason: Box<str>,
        diff: IpSetDiffSummary,
        previous_hash: Option<[u8; 32]>,
        candidate_hash: [u8; 32],
        retained_previous: bool,
    },
    TunExcludeDnsEncroached {
        tag: Box<str>,
        dns_ip: IpAddr,
    },
}

pub(crate) trait RuleSetEventSink: Send + Sync {
    fn on_event(&self, event: &RuleSetRuntimeEvent);
}

pub(crate) struct EventBusRuleSetSink {
    bus: Arc<crate::event_bus::EventBus>,
}

impl EventBusRuleSetSink {
    pub(crate) fn new(bus: Arc<crate::event_bus::EventBus>) -> Self {
        Self { bus }
    }
}

fn push_hex32(out: &mut String, bytes: &[u8; 32]) {
    out.push('"');
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out.push('"');
}

fn push_diff_json_fields(out: &mut String, diff: &IpSetDiffSummary) {
    let _ = write!(
        out,
        ",\"addedIntervals\":{},\"removedIntervals\":{},\"addedSample\":[",
        diff.added_intervals, diff.removed_intervals
    );
    for (i, sample) in diff.added_sample.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        push_json_str(out, sample);
    }
    out.push_str("],\"removedSample\":[");
    for (i, sample) in diff.removed_sample.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        push_json_str(out, sample);
    }
    out.push(']');
}

impl RuleSetEventSink for EventBusRuleSetSink {
    fn on_event(&self, event: &RuleSetRuntimeEvent) {
        let mut s = String::with_capacity(192);
        match event {
            RuleSetRuntimeEvent::ReloadCommitted { tag, source } => {
                s.push_str("{\"tag\":");
                push_json_str(&mut s, tag);
                s.push_str(",\"source\":");
                push_json_str(&mut s, source);
                s.push('}');
                self.bus.publish("ruleSetReloadCommitted", s);
            }
            RuleSetRuntimeEvent::ReloadFailed {
                tag,
                source,
                reason,
                retained_previous,
            } => {
                s.push_str("{\"tag\":");
                push_json_str(&mut s, tag);
                s.push_str(",\"source\":");
                push_json_str(&mut s, source);
                s.push_str(",\"reason\":");
                push_json_str(&mut s, reason);
                let _ = write!(&mut s, ",\"retainedPrevious\":{retained_previous}}}");
                self.bus.publish("ruleSetReloadFailed", s);
            }
            RuleSetRuntimeEvent::SafetySetUpdated {
                tag,
                consumer,
                interval_count,
                diff,
            } => {
                s.push_str("{\"tag\":");
                push_json_str(&mut s, tag);
                s.push_str(",\"consumer\":");
                push_json_str(&mut s, consumer);
                let _ = write!(&mut s, ",\"intervalCount\":{interval_count}");
                push_diff_json_fields(&mut s, diff);
                s.push('}');
                self.bus.publish("ruleSetSafetyUpdated", s);
            }
            RuleSetRuntimeEvent::SafetySetRejected {
                tag,
                consumer,
                reason,
                diff,
                previous_hash,
                candidate_hash,
                retained_previous,
            } => {
                s.push_str("{\"tag\":");
                push_json_str(&mut s, tag);
                s.push_str(",\"consumer\":");
                push_json_str(&mut s, consumer);
                s.push_str(",\"reason\":");
                push_json_str(&mut s, reason);
                push_diff_json_fields(&mut s, diff);
                s.push_str(",\"previousHash\":");
                match previous_hash {
                    Some(prev) => push_hex32(&mut s, prev),
                    None => s.push_str("null"),
                }
                s.push_str(",\"candidateHash\":");
                push_hex32(&mut s, candidate_hash);
                let _ = write!(&mut s, ",\"retainedPrevious\":{retained_previous}}}");
                self.bus.publish("ruleSetSafetyRejected", s);
            }
            RuleSetRuntimeEvent::TunExcludeDnsEncroached { tag, dns_ip } => {
                s.push_str("{\"tag\":");
                push_json_str(&mut s, tag);
                s.push_str(",\"dnsIp\":");
                push_json_str(&mut s, &dns_ip.to_string());
                s.push('}');
                self.bus.publish("ruleSetTunDnsEncroached", s);
            }
        }
    }
}

pub(super) fn emit_event(sink: Option<&dyn RuleSetEventSink>, event: &RuleSetRuntimeEvent) {
    if let Some(sink) = sink {
        sink.on_event(event);
    }
}

#[derive(Clone, Default)]
pub(super) struct TunExcludeDnsMonitor {
    entries: Vec<TunExcludeDnsMonitorEntry>,
}

#[derive(Clone)]
struct TunExcludeDnsMonitorEntry {
    published_dns_ips: Box<[IpAddr]>,
    exclude_rule_set_tags: BTreeSet<Box<str>>,
}

impl TunExcludeDnsMonitor {
    pub(super) fn from_config(config: &CoreConfigPlan) -> Self {
        let mut entries = Vec::new();
        for tun in config.tuns() {
            if !matches!(
                tun.dns_mode(),
                NativeTunDnsMode::Native | NativeTunDnsMode::SystemAndHijack
            ) || tun.published_dns_ips().is_empty()
            {
                continue;
            }
            let exclude_rule_set_tags: BTreeSet<Box<str>> = tun
                .route()
                .exclude_rule_set_sources()
                .iter()
                .filter(|src| src.is_live())
                .map(|src| Box::from(src.tag()))
                .collect();
            if !exclude_rule_set_tags.is_empty() {
                entries.push(TunExcludeDnsMonitorEntry {
                    published_dns_ips: tun.published_dns_ips().to_vec().into_boxed_slice(),
                    exclude_rule_set_tags,
                });
            }
        }
        Self { entries }
    }
}

pub(super) fn check_tun_dns_encroachment(
    monitor: &TunExcludeDnsMonitor,
    tag: &str,
    live: &LiveRuleSet,
    event_sink: Option<&dyn RuleSetEventSink>,
    snapshot: &mut RuleSetManagerSnapshot,
    mut warnings: Option<&mut Vec<String>>,
) {
    if monitor.entries.is_empty() {
        return;
    }
    let relevant: Vec<&TunExcludeDnsMonitorEntry> = monitor
        .entries
        .iter()
        .filter(|entry| entry.exclude_rule_set_tags.contains(tag))
        .collect();
    if relevant.is_empty() {
        return;
    }
    let Some(cond) = live.snapshot_condition() else {
        return;
    };
    let Some(ip_set) = IpSet::from_condition(&cond) else {
        return;
    };
    for entry in relevant {
        for &dns_ip in &entry.published_dns_ips {
            if ip_set.contains(dns_ip) {
                emit_event(
                    event_sink,
                    &RuleSetRuntimeEvent::TunExcludeDnsEncroached {
                        tag: Box::from(tag),
                        dns_ip,
                    },
                );
                let msg = format!(
                    "high severity warning: TUN excludeRuleSets `{tag}` encroaches published TUN DNS IP {dns_ip}"
                );
                eprintln!("{msg}");
                if let Some(w) = warnings.as_deref_mut() {
                    w.push(msg);
                } else {
                    snapshot.warning_count += 1;
                }
            }
        }
    }
}


mod authority;
mod control;
mod detour_backend;
mod detour_prepare;
mod worker;

pub(crate) use authority::{PausedUpdates, UpdateLease};
pub(crate) use control::attach_management;
pub(crate) use detour_backend::PreparedRuleSets;
pub(crate) use detour_prepare::{prepare_detours_map, prepare_dns_detours_from_outbounds};
pub(crate) use worker::RuleSetManager;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event_bus::{EventBus, EventDelivery};

    #[test]
    fn event_bus_rule_set_sink_publishes_reload_events() {
        let bus = Arc::new(EventBus::new());
        let mut sub = bus.subscribe(None);
        let sink = EventBusRuleSetSink::new(Arc::clone(&bus));
        sink.on_event(&RuleSetRuntimeEvent::ReloadCommitted {
            tag: Box::from("geo"),
            source: "remote_refresh",
        });
        sink.on_event(&RuleSetRuntimeEvent::ReloadFailed {
            tag: Box::from("bad"),
            source: "local_auto_reload",
            reason: Box::from("invalid json"),
            retained_previous: true,
        });
        let Some(EventDelivery::Event(e1)) = sub.try_next() else {
            panic!("expected ruleSetReloadCommitted event");
        };
        assert_eq!(e1.kind, "ruleSetReloadCommitted");
        assert!(e1.data_json.contains("\"tag\":\"geo\""));
        let Some(EventDelivery::Event(e2)) = sub.try_next() else {
            panic!("expected ruleSetReloadFailed event");
        };
        assert_eq!(e2.kind, "ruleSetReloadFailed");
        assert!(e2.data_json.contains("\"retainedPrevious\":true"));
    }
}
