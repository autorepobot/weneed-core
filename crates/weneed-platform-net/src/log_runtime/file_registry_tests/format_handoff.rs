// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::{directory, fs, logger, new_registry};
use crate::LogRuntime;
use weneed_config_adapter::{NativeLogFormat, NativeLogLevel};

#[test]
fn log_format_handoff_is_staged_per_writer_and_updates_old_handles() {
    let registry = new_registry();
    let dir = directory();
    let old = logger(&registry, &dir, "live", None);
    old.activate().expect("open shared writer");
    old.commit_activated();
    let mut plan = old.plan.clone();
    plan.runtime.outputs[0].format = NativeLogFormat::Json;
    let pending = LogRuntime::new_prepared_in(&plan, &registry);
    pending.activate().expect("stage JSON");
    let warn = NativeLogLevel::Warn;
    pending.emit_runtime(warn, "core", "uncommitted");
    old.emit_runtime(warn, "core", "old-before");
    drop(pending);
    old.emit_runtime(warn, "core", "old-after-rollback");
    let next = LogRuntime::new_prepared_in(&plan, &registry);
    next.activate().expect("stage JSON again");
    next.commit_activated();
    old.emit_runtime(warn, "core", "retained");
    next.emit_runtime(warn, "core", "new");
    drop(next);
    old.emit_runtime(warn, "core", "last");
    let data = fs::read_to_string(dir.join("live")).expect("read shared log");
    let lines: Vec<_> = data.lines().collect();
    assert_eq!(lines.len(), 6, "{data}");
    for line in &lines[..3] {
        assert!(line.contains(" [core] "), "{data}");
    }
    for line in &lines[3..] {
        let record: serde_json::Value =
            serde_json::from_str(line).unwrap_or_else(|e| panic!("{e}: {data}"));
        assert_eq!(record["channel"], "runtime");
    }
    drop(old);
    fs::remove_dir_all(dir).expect("remove format fixture");
}

#[test]
fn log_format_handoff_updates_every_channel_without_changing_old_masks() {
    use super::super::{AccessLogRecord, DnsQueryLogRecord};
    use weneed_config_adapter::{NativeDomainMask, NativeIpMask};
    use weneed_routing_core::{Destination, Host, Network};
    let registry = new_registry();
    let dir = directory();
    let mut plan = logger(&registry, &dir, "shared", None).plan.clone();
    plan.access.enabled = true;
    plan.access.ip_mask = NativeIpMask::Full;
    plan.access.outputs.clone_from(&plan.runtime.outputs);
    plan.dns_query.enabled = true;
    plan.dns_query.domain_mask = NativeDomainMask::Full;
    plan.dns_query.outputs.clone_from(&plan.runtime.outputs);
    let retained = LogRuntime::new_prepared_in(&plan, &registry);
    retained.activate().expect("open text writer");
    retained.commit_activated();
    plan.runtime.outputs[0].format = NativeLogFormat::Json;
    plan.access.enabled = false;
    plan.dns_query.enabled = false;
    let next = LogRuntime::new_prepared_in(&plan, &registry);
    next.activate().expect("stage runtime-only JSON writer");
    next.commit_activated();

    let dest = Destination::new(
        Network::Tcp,
        Host::Ip(std::net::Ipv4Addr::LOCALHOST.into()),
        443,
    );
    retained.emit_access(&AccessLogRecord {
        inbound_tag: "in",
        outbound_tag: "direct",
        network: Network::Tcp,
        source: Some("192.0.2.55:51000".parse().expect("log source")),
        target: &dest,
        action: "route",
        audit_tags: &[],
        matched_asn: None,
        result: "accepted",
    });
    retained.emit_dns_query(&DnsQueryLogRecord {
        source_ip: None,
        domain: "private.example",
        qtype: "AAAA",
        upstream: "upstream",
        rcode: "NOERROR",
        cached: false,
        elapsed: std::time::Duration::from_millis(7),
    });
    next.emit_runtime(NativeLogLevel::Warn, "core", "new runtime");
    let text = fs::read_to_string(dir.join("shared")).expect("shared log");
    let records = text
        .lines()
        .map(|line| {
            serde_json::from_str::<serde_json::Value>(line)
                .unwrap_or_else(|error| panic!("{error}: {line}"))
        })
        .collect::<Vec<_>>();
    assert_eq!(records.len(), 3, "{text}");
    assert_eq!(records[0]["channel"], "access");
    assert_eq!(records[0]["source"], "***:51000");
    assert_eq!(records[1]["channel"], "dnsQuery");
    assert_eq!(records[1]["domain"], "***");
    assert_eq!(records[2]["channel"], "runtime");
    drop((retained, next));
    fs::remove_dir_all(dir).expect("remove shared channel fixture");
}
