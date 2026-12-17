// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Each prepared host owns its own command queues and last-known status.
//! A record never holds a worker, socket, configuration or runtime owner.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{SystemTime, UNIX_EPOCH};

use tokio::sync::{mpsc, oneshot};
use weneed_config_adapter::{CoreConfigPlan, NativeRuleRuntimePlan};

use super::PreparedRuleSets;
use crate::api_runtime::{
    ApiControlBridge, ApiRuleSetControl, ApiRuleSetEntry, RuleSetCheck, RuleSetConsumerStatus,
    RuleSetRefreshError, RuleSetRefreshFuture, RuleSetStatus,
};

const MAX_PENDING: usize = 32;

type Digest = [u8; 32];

fn now() -> Option<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .map(|duration| duration.as_secs())
}

struct Observation {
    active: Option<Digest>,
    observed: Option<Digest>,
    status: RuleSetStatus,
}

impl Observation {
    fn observe(&mut self, digest: Digest) {
        if self.observed != Some(digest) {
            self.observed = Some(digest);
            self.status.observed_revision = self.status.observed_revision.saturating_add(1);
        }
    }
}

pub(super) struct Record {
    tag: Box<str>,
    index: usize,
    requests: mpsc::Sender<Request>,
    state: Mutex<Observation>,
}

impl Record {
    fn new(
        tag: &str,
        index: usize,
        requests: &mpsc::Sender<Request>,
        version: u64,
        initial: Option<Digest>,
        consumers: &[Arc<weneed_routing_core::LiveIpSet>],
    ) -> Self {
        let mut status = RuleSetStatus::initial(version);
        status.mode = "starting";
        if version > 0 {
            status.last_updated = now();
            status.check = RuleSetCheck::Unchanged;
        }
        status.safety_consumers = consumers
            .iter()
            .map(|consumer| {
                let path = consumer.ref_identity().unwrap_or_default();
                let scope = if path.starts_with("$.outbound[") {
                    "outbound"
                } else if path.starts_with("$.inbound[") {
                    "inbound"
                } else if path.starts_with("$.general.") {
                    "general"
                } else {
                    "other"
                };
                RuleSetConsumerStatus {
                    scope,
                    version,
                    rejection: None,
                }
            })
            .collect();
        Self {
            tag: tag.into(),
            index,
            requests: requests.clone(),
            state: Mutex::new(Observation {
                active: initial,
                observed: initial,
                status,
            }),
        }
    }

    fn lock(&self) -> MutexGuard<'_, Observation> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub(super) fn mode(&self, mode: &'static str, degradation: Option<&'static str>) {
        let mut record = self.lock();
        record.status.mode = mode;
        record.status.degradation = degradation;
    }

    pub(super) fn current(&self, digest: Digest) -> bool {
        self.lock().active == Some(digest)
    }

    pub(super) fn unchanged(&self) {
        let mut record = self.lock();
        if let Some(digest) = record.active {
            record.observe(digest);
        }
        record.status.last_checked = now();
        let consumers = &record.status.safety_consumers;
        let partial = consumers.iter().any(|c| c.rejection.is_some());
        record.status.retained_previous = consumers
            .iter()
            .any(|c| c.rejection.is_some() && c.version > 0);
        record.status.check = if partial {
            RuleSetCheck::Partial
        } else {
            RuleSetCheck::Unchanged
        };
    }

    pub(super) fn failed(&self, reason: &'static str, digest: Option<Digest>) {
        let mut record = self.lock();
        if let Some(digest) = digest {
            record.observe(digest);
        }
        let status = &mut record.status;
        status.last_checked = now();
        status.last_failed = status.last_checked;
        status.last_failure = Some(reason);
        status.retained_previous = status.version != 0;
        status.check = RuleSetCheck::Failed;
    }

    pub(super) fn published(&self, digest: Digest, version: u64, rejected: &[usize]) {
        let mut record = self.lock();
        record.active = Some(digest);
        record.observe(digest);
        let status = &mut record.status;
        status.last_checked = now();
        status.last_updated = status.last_checked;
        status.version = version;
        let mut failures = rejected.iter().copied().peekable();
        for (i, consumer) in status.safety_consumers.iter_mut().enumerate() {
            if failures.next_if_eq(&i).is_some() {
                consumer.rejection = Some("policyRejected");
            } else {
                consumer.rejection = None;
                consumer.version = version;
            }
        }
        if rejected.is_empty() {
            status.check = RuleSetCheck::Updated;
            status.retained_previous = false;
        } else {
            status.check = RuleSetCheck::Partial;
            status.last_failed = status.last_checked;
            status.last_failure = Some("policyRejected");
            status.retained_previous = status
                .safety_consumers
                .iter()
                .any(|c| c.rejection.is_some() && c.version > 0);
        }
    }
}

impl ApiRuleSetControl for Record {
    fn snapshot(&self) -> RuleSetStatus {
        let mut status = self.lock().status.clone();
        if self.requests.is_closed() {
            status.mode = "stopped";
        }
        status
    }

    fn refresh(&self) -> RuleSetRefreshFuture {
        let requests = self.requests.clone();
        let tag = self.tag.clone();
        let index = self.index;
        Box::pin(async move {
            use mpsc::error::TrySendError;
            let (reply, receipt) = oneshot::channel();
            requests
                .try_send(Request { index, tag, reply })
                .map_err(|error| match error {
                    TrySendError::Full(_) => RuleSetRefreshError::Busy,
                    TrySendError::Closed(_) => RuleSetRefreshError::Unavailable,
                })?;
            receipt.await.map_err(|_| RuleSetRefreshError::Unavailable)
        })
    }
}

pub(super) struct Request {
    index: usize,
    tag: Box<str>,
    reply: oneshot::Sender<RuleSetStatus>,
}

pub(super) type Queue = mpsc::Receiver<Request>;

pub(super) struct Batch(Vec<Request>);

impl Batch {
    /// Freeze the batch before reading or fetching. Requests received during
    /// the work stay in the queue for a subsequent check.
    pub(super) fn take(first: Option<Request>, queue: &mut Queue) -> Self {
        let mut pending: Vec<_> = first.into_iter().collect();
        let count = queue.len().min(MAX_PENDING);
        for _ in 0..count {
            let Ok(request) = queue.try_recv() else { break };
            pending.push(request);
        }
        pending.retain(|r| !r.reply.is_closed());
        Self(pending)
    }

    pub(super) fn contains(&self, index: usize, tag: &str) -> bool {
        self.0
            .iter()
            .any(|request| request.index == index && request.tag.as_ref() == tag)
    }

    pub(super) fn finish(&mut self, index: usize, records: &Directory) {
        let mut i = 0;
        while i < self.0.len() {
            if self.0[i].index != index {
                i += 1;
                continue;
            }
            let request = self.0.swap_remove(i);
            if let Some(record) = records.get(&request.tag) {
                // A disconnected requester does not roll back a completed publication.
                drop(request.reply.send(record.snapshot()));
            }
        }
    }
}

pub(super) type Directory = HashMap<Box<str>, Arc<Record>>;

pub(super) struct Controls {
    pub(super) records: Directory,
    pub(super) local: Queue,
    pub(super) remote: Queue,
}

impl Controls {
    pub(super) fn new(runtime: &NativeRuleRuntimePlan) -> Self {
        let (file_tx, local) = mpsc::channel(MAX_PENDING);
        let (fetch_tx, remote) = mpsc::channel(MAX_PENDING);
        let mut records = Directory::new();
        for (index, plan) in runtime.local_reloads.iter().enumerate() {
            let version = plan.live.version();
            let initial = (version == 1).then_some(plan.initial_sha256);
            records.insert(
                plan.tag.clone(),
                Arc::new(Record::new(
                    &plan.tag,
                    index,
                    &file_tx,
                    version,
                    initial,
                    &plan.safety_consumers,
                )),
            );
        }
        for (index, group) in runtime.remote_groups.iter().enumerate() {
            for plan in &group.declarations {
                records.insert(
                    plan.tag.clone(),
                    Arc::new(Record::new(
                        &plan.tag,
                        index,
                        &fetch_tx,
                        plan.live.version(),
                        None,
                        &plan.safety_consumers,
                    )),
                );
            }
        }
        Self {
            records,
            local,
            remote,
        }
    }
}

pub(crate) fn attach_management(
    config: &CoreConfigPlan,
    prepared: Option<&PreparedRuleSets>,
    bridge: &ApiControlBridge,
) {
    let Some(runtime) = config.rule_sets() else {
        return;
    };
    let mut handles = bridge.handles();
    let mut entries = Vec::new();
    let mut add = |tag: &str, source, auto_reload| {
        let control = prepared
            .and_then(|plan| plan.controls.records.get(tag))
            .map(|record| Arc::clone(record) as Arc<dyn ApiRuleSetControl>);
        entries.push(ApiRuleSetEntry {
            tag: tag.into(),
            source,
            auto_reload,
            control,
        });
    };
    for tag in &runtime.inline_tags {
        add(tag, "inline", false);
    }
    for tag in &runtime.fixed_local_tags {
        add(tag, "local", false);
    }
    for local in &runtime.local_reloads {
        add(&local.tag, "local", local.auto_reload);
    }
    for group in &runtime.remote_groups {
        for declaration in &group.declarations {
            add(
                &declaration.tag,
                "remote",
                declaration.update_interval.is_some(),
            );
        }
    }
    handles.rule_sets = entries.into_boxed_slice();
    bridge.update_handles(handles);
}

#[cfg(test)]
impl PreparedRuleSets {
    pub(crate) fn observer(&self, tag: &str) -> Arc<dyn ApiRuleSetControl> {
        self.controls
            .records
            .get(tag)
            .expect("registered rule set")
            .clone()
    }
}
