// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Incremental, bounded-read export of the per-authority causal event ring.
#[allow(clippy::wildcard_imports, reason = "submodule inherits shared Windows TUN lifecycle types and helpers from parent example module")]
use super::*;
use config::{ServiceConfig, atomic_json, nanos};
use std::io::Write;
use weneed_runtime::{
    NETWORK_CAUSAL_EXPORT_LIMIT, NetworkAuthority, NetworkCausalEvent, NetworkCausalSummary,
    NetworkPath,
};
use weneed_windows_tun::current_process_start;

const MAX_BATCHES_PER_EXPORT: usize = 8;
const GAP_HISTORY_LIMIT: usize = 64;

pub(super) fn path_json(path: &NetworkPath) -> Value {
    let identity = path.interface_identity().map(|identity| {
        json!({
            "interface_index":identity.interface_index,
            "luid":identity.luid,
            "guid":identity.guid,
            "incarnation":identity.incarnation,
            "source_epoch":identity.source_epoch,
        })
    });
    json!({
        "id":path.id.0,
        "local_address":path.local_address.map(|address|address.to_string()),
        "available":path.available,
        "additional_local_addresses":path.additional_local_addresses().iter().map(ToString::to_string).collect::<Vec<_>>(),
        "interface_identity":identity,
    })
}

pub fn summary_json(value: &NetworkCausalSummary) -> Value {
    json!({
        "schema":"weneed-windows-tun-network-causal-summary-v2",
        "authority_id":value.authority_id,
        "pid":value.process_id,
        "capacity":value.capacity,
        "latest_sequence":value.latest_sequence,
        "retained_first_sequence":value.retained_first_sequence,
        "dropped_events":value.dropped_events,
        "retention_overwrites":value.dropped_events,
        "sequence_exhausted":value.sequence_exhausted,
        "authority_stopped":value.authority_stopped,
        "authority_drop_started":value.authority_drop_started,
    })
}

fn event_json(config: &ServiceConfig, event: &NetworkCausalEvent, process_start: u64) -> Value {
    json!({
        "record_type":"event",
        "schema":"weneed-windows-tun-network-causal-event-v2",
        "instance_id":config.instance_id,
        "generation":config.generation,
        "pid":std::process::id(),
        "process_start_unix_nanos":process_start,
        "event_sequence":event.event_sequence,
        "monotonic_nanos":event.monotonic_nanos,
        "recorded_monotonic_nanos":event.recorded_monotonic_nanos,
        "authority_id":event.authority_id,
        "kind":event.kind.as_str(),
        "lease_id":event.lease_id,
        "scope":event.scope.map(|scope|json!({
            "selection_version":scope.selection_version(),
            "path_version":scope.path_version(),
            "resolver_version":scope.resolver_version(),
        })),
        "path":event.path.as_ref().map(path_json),
        "source_epoch":event.source_epoch,
        "source_sequence":event.source_sequence,
        "cause":event.cause.map(weneed_runtime::NetworkCancellationCause::as_str),
        "first_effective":event.first_effective,
        "related_event":event.related_event,
        "owner":event.owner.map(weneed_runtime::NetworkOwnerKind::as_str),
        "transport_operation":event.transport_operation.map(weneed_runtime::NetworkTransportOperation::as_str),
        "transport_error":event.transport_error.map(|error|format!("{error:?}")),
        "late_abort":event.late_abort,
        "invalidated_paths":event.invalidated_paths.iter().map(|id|id.0).collect::<Vec<_>>(),
        "confirmed_losses":event.confirmed_losses,
    })
}

#[derive(Debug)]
pub struct CausalExportState {
    cursor: u64,
    event_records: u64,
    gap_records: u64,
    exports: u64,
    batches: u64,
    truncated_batches: u64,
    gaps: Vec<Value>,
    gap_history_discarded: u64,
    complete: bool,
    caught_up: bool,
    last_summary: Option<NetworkCausalSummary>,
    process_start: u64,
}

impl CausalExportState {
    pub fn new(config: &ServiceConfig) -> Result<Self, Box<dyn Error>> {
        let path = config.directory.join("NETWORK_CAUSAL.jsonl");
        let process_start = nanos(current_process_start()?);
        if process_start == 0 {
            return Err("causal log requires a known process start identity".into());
        }
        let header = json!({
            "record_type":"header",
            "schema":"weneed-windows-tun-network-causal-log-v2",
            "instance_id":config.instance_id,
            "generation":config.generation,
            "pid":std::process::id(),
            "process_start_unix_nanos":process_start,
            "capacity":weneed_runtime::NETWORK_CAUSAL_EVENT_CAPACITY,
            "export_limit":NETWORK_CAUSAL_EXPORT_LIMIT,
            "max_batches_per_export":MAX_BATCHES_PER_EXPORT,
            "clock":"monotonic_nanos captures the operation; recorded_monotonic_nanos/event_sequence describe append order; concurrent capture order may differ; UTC is identity only",
            "strong_resource_references":false,
        });
        let mut line = serde_json::to_vec(&header)?;
        line.push(b'\n');
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)?;
        file.write_all(&line)?;
        file.sync_all()?;
        let state = Self {
            cursor: 0,
            event_records: 0,
            gap_records: 0,
            exports: 0,
            batches: 0,
            truncated_batches: 0,
            gaps: Vec::new(),
            gap_history_discarded: 0,
            complete: false,
            caught_up: false,
            last_summary: None,
            process_start,
        };
        state.write_manifest(config)?;
        Ok(state)
    }

    fn manifest(&self) -> Value {
        json!({
            "schema":"weneed-windows-tun-network-causal-export-v2",
            "cursor":self.cursor,
            "event_records":self.event_records,
            "gap_records":self.gap_records,
            "exports":self.exports,
            "batches":self.batches,
            "truncated_batches":self.truncated_batches,
            "gaps":self.gaps,
            "gap_history_limit":GAP_HISTORY_LIMIT,
            "gap_history_discarded":self.gap_history_discarded,
            "complete":self.complete,
            "caught_up":self.caught_up,
            "last_summary":self.last_summary.as_ref().map(summary_json),
            "event_file":"NETWORK_CAUSAL.jsonl",
            "missing_or_null_is_not_zero":true,
        })
    }

    fn write_manifest(&self, config: &ServiceConfig) -> Result<(), Box<dyn Error>> {
        atomic_json(
            &config.directory.join("NETWORK_CAUSAL_EXPORT.json"),
            &self.manifest(),
        )
    }

    pub fn export(
        &mut self,
        config: &ServiceConfig,
        authority: &NetworkAuthority,
    ) -> Result<(), Box<dyn Error>> {
        self.exports = self.exports.saturating_add(1);
        let process_start = self.process_start;
        for _ in 0..MAX_BATCHES_PER_EXPORT {
            let batch = authority.network_causal_events(self.cursor, NETWORK_CAUSAL_EXPORT_LIMIT);
            self.batches = self.batches.saturating_add(1);
            self.truncated_batches = self
                .truncated_batches
                .saturating_add(u64::from(batch.truncated));
            self.last_summary = Some(batch.summary.clone());
            if batch.gap {
                let retained = batch.summary.retained_first_sequence;
                let gap = json!({
                    "record_type":"gap",
                    "schema":"weneed-windows-tun-network-causal-gap-v1",
                    "instance_id":config.instance_id,
                    "generation":config.generation,
                    "pid":std::process::id(),
                    "process_start_unix_nanos":process_start,
                    "after_sequence":self.cursor,
                    "retained_first_sequence":retained,
                    "latest_sequence":batch.summary.latest_sequence,
                    "dropped_events":batch.summary.dropped_events,
                });
                let mut line = serde_json::to_vec(&gap)?;
                line.push(b'\n');
                let mut file = fs::OpenOptions::new()
                    .append(true)
                    .open(config.directory.join("NETWORK_CAUSAL.jsonl"))?;
                file.write_all(&line)?;
                file.sync_all()?;
                self.gap_records = self.gap_records.saturating_add(1);
                if self.gaps.len() == GAP_HISTORY_LIMIT {
                    self.gaps.remove(0);
                    self.gap_history_discarded = self.gap_history_discarded.saturating_add(1);
                }
                self.gaps.push(gap);
                self.cursor = retained
                    .unwrap_or(batch.summary.latest_sequence)
                    .saturating_sub(1);
                self.complete = false;
                self.write_manifest(config)?;
                continue;
            }
            if batch.events.is_empty() {
                self.caught_up = self.cursor == batch.summary.latest_sequence;
                self.complete =
                    self.caught_up && self.gap_records == 0 && !batch.summary.sequence_exhausted;
                break;
            }
            let next = batch
                .events
                .last()
                .map(|event| event.event_sequence)
                .ok_or("nonempty causal batch has no last sequence")?;
            let mut bytes = Vec::new();
            for event in &batch.events {
                serde_json::to_writer(&mut bytes, &event_json(config, event, process_start))?;
                bytes.push(b'\n');
            }
            let mut file = fs::OpenOptions::new()
                .append(true)
                .open(config.directory.join("NETWORK_CAUSAL.jsonl"))?;
            file.write_all(&bytes)?;
            file.sync_all()?;
            self.event_records = self
                .event_records
                .saturating_add(u64::try_from(batch.events.len()).unwrap_or(u64::MAX));
            self.cursor = next;
            self.caught_up = self.cursor == batch.summary.latest_sequence;
            self.complete =
                self.caught_up && self.gap_records == 0 && !batch.summary.sequence_exhausted;
            self.write_manifest(config)?;
            if !batch.truncated {
                break;
            }
        }
        self.write_manifest(config)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use weneed_runtime::NetworkSourceSnapshot;

    fn config(label: &str) -> ServiceConfig {
        let directory = std::env::temp_dir().join(format!(
            "weneed-causal-{label}-{}-{}",
            std::process::id(),
            config::now_nanos()
        ));
        fs::create_dir(&directory).unwrap();
        ServiceConfig {
            directory,
            instance_id: "causal-export-test".to_owned(),
            generation: 1,
            address: Ipv4Addr::LOCALHOST,
            routes: Vec::new(),
            dns_servers: Vec::new(),
            helper: PathBuf::from("unused-helper.ps1"),
            tcp: TunTcpConfig::default(),
            approval: Value::Null,
        }
    }

    fn authority() -> NetworkAuthority {
        NetworkAuthority::from_snapshot(NetworkSourceSnapshot {
            source_epoch: 1,
            accepted_sequence: 1,
            default_ipv4: None,
            paths: Vec::new(),
            resolver_view: 1,
        })
        .unwrap()
    }

    fn advance(authority: &NetworkAuthority, sequence: u64) {
        authority
            .apply_snapshot(NetworkSourceSnapshot {
                source_epoch: 1,
                accepted_sequence: sequence,
                default_ipv4: None,
                paths: Vec::new(),
                resolver_view: 1,
            })
            .unwrap();
    }

    #[test]
    fn incremental_file_export_stays_complete_after_ring_history_is_overwritten() {
        let config = config("continuous");
        let authority = authority();
        let mut exporter = CausalExportState::new(&config).unwrap();
        for sequence in 2..=1100 {
            advance(&authority, sequence);
            if sequence % 100 == 0 {
                exporter.export(&config, &authority).unwrap();
            }
        }
        authority.stop();
        exporter.export(&config, &authority).unwrap();
        assert!(exporter.complete && exporter.caught_up);
        assert_eq!(exporter.gap_records, 0);
        assert!(exporter.last_summary.as_ref().unwrap().dropped_events > 0);
        let text = fs::read_to_string(config.directory.join("NETWORK_CAUSAL.jsonl")).unwrap();
        let events = text
            .lines()
            .skip(1)
            .map(|line| serde_json::from_str::<Value>(line).unwrap())
            .collect::<Vec<_>>();
        assert_eq!(events.len() as u64, exporter.cursor);
        for (index, event) in events.iter().enumerate() {
            assert_eq!(event["event_sequence"].as_u64().unwrap(), index as u64 + 1);
        }
    }

    #[test]
    fn repeated_real_export_gaps_keep_only_bounded_manifest_history() {
        let config = config("gaps");
        let authority = authority();
        let mut exporter = CausalExportState::new(&config).unwrap();
        let mut sequence = 1_u64;
        for _ in 0..(GAP_HISTORY_LIMIT + 6) {
            for _ in 0..=weneed_runtime::NETWORK_CAUSAL_EVENT_CAPACITY {
                sequence += 1;
                advance(&authority, sequence);
            }
            exporter.export(&config, &authority).unwrap();
            assert!(exporter.gaps.len() <= GAP_HISTORY_LIMIT);
            assert!(!exporter.complete);
        }
        assert_eq!(exporter.gaps.len(), GAP_HISTORY_LIMIT);
        assert_eq!(exporter.gap_history_discarded, 6);
        assert_eq!(exporter.gap_records, 70);
        let manifest = read_json(&config.directory.join("NETWORK_CAUSAL_EXPORT.json")).unwrap();
        assert_eq!(
            manifest["gaps"].as_array().unwrap().len(),
            GAP_HISTORY_LIMIT
        );
        assert_eq!(manifest["gap_history_discarded"], 6);
        assert_eq!(manifest["complete"], false);
    }
}
