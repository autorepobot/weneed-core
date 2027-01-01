// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! One lock protects admission order and retention. No call to the device,
//! event bus or a waiting client's waker is made from this module.
use super::{
    AdmissionError, Answer, Identity, Limits, MatchTag, Snapshot, Status, Subject, Summary,
    Terminal,
};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::Arc;
use std::time::{Instant, SystemTime};
use tokio::sync::watch;

struct Entry {
    fingerprint: MatchTag,
    position: Position,
}

enum Position {
    Preparing(Option<watch::Sender<u64>>),
    Listed(u64),
    Compact(u64, Terminal),
}

pub(super) enum Decision {
    Prepared,
    Waiting(watch::Receiver<u64>),
    Existing(Snapshot),
}

struct Completion {
    at: Instant,
    id: Identity,
}

/// A listed record has exactly one mutable completion point. The compact
/// index is retained after the public summary and reply have been evicted.
pub(super) struct Detail {
    pub(super) summary: Summary,
    answer: Option<Arc<Answer>>,
}

pub(super) struct State {
    limits: Limits,
    published: bool,
    latest: u64,
    index: HashMap<Identity, Entry>,
    pub(super) listed: BTreeMap<u64, Detail>,
    // One shared allocation for all visible uses of a validated endpoint.
    // A compact record retains neither the label nor a reference to a manager.
    endpoints: BTreeMap<Arc<str>, usize>,
    finished: VecDeque<Completion>,
    detailed: VecDeque<Completion>,
    retained_bytes: usize,
}

impl State {
    pub(super) fn new(limits: Limits) -> Self {
        Self {
            limits,
            published: false,
            latest: 0,
            index: HashMap::new(),
            listed: BTreeMap::new(),
            endpoints: BTreeMap::new(),
            finished: VecDeque::new(),
            detailed: VecDeque::new(),
            retained_bytes: 0,
        }
    }

    pub(super) fn get(&self, id: &Identity, expected: Option<u64>) -> Option<Snapshot> {
        let (seq, record) = match self.index.get(id)?.position {
            Position::Preparing(_) => return None,
            Position::Listed(seq) => {
                let detail = self.listed.get(&seq)?;
                (
                    seq,
                    Snapshot::Full(detail.summary.clone(), detail.answer.clone()),
                )
            }
            Position::Compact(seq, status) => (seq, Snapshot::Compact(status)),
        };
        expected.is_none_or(|bound| bound == seq).then_some(record)
    }

    pub(super) fn reserved(&self, id: &Identity) -> bool {
        self.index.contains_key(id)
    }

    pub(super) fn prepare(
        &mut self,
        id: &Identity,
        fingerprint: MatchTag,
    ) -> Result<Decision, AdmissionError> {
        if let Some(entry) = self.index.get_mut(id) {
            if !entry.fingerprint.matches(&fingerprint) {
                return Err(AdmissionError::Conflict);
            }
            return match &mut entry.position {
                Position::Preparing(signal) => {
                    // Almost every request is admitted without a racing
                    // duplicate. Create a shared wakeup only on contention.
                    let sender = signal.get_or_insert_with(|| watch::channel(0).0);
                    Ok(Decision::Waiting(sender.subscribe()))
                }
                _ => self
                    .get(id, None)
                    .map(Decision::Existing)
                    .ok_or(AdmissionError::Unavailable),
            };
        }

        // Protect every identity through expiry. Only unfinished work consumes
        // submission capacity; it cannot displace a completed detail.
        let unfinished = self.index.len() - self.finished.len();
        let pending = u64::try_from(unfinished).map_err(|_| AdmissionError::Full)?;
        if self.index.len() >= self.limits.identities
            || unfinished >= self.limits.in_flight
            || self.latest >= u64::MAX - pending
        {
            return Err(AdmissionError::Full);
        }
        self.index.insert(
            id.clone(),
            Entry {
                fingerprint,
                position: Position::Preparing(None),
            },
        );
        Ok(Decision::Prepared)
    }

    pub(super) fn withdraw(&mut self, id: &Identity) -> Option<watch::Sender<u64>> {
        if !matches!(self.index.get(id)?.position, Position::Preparing(_)) {
            return None;
        }
        let withdrawn = self.index.remove(id)?;
        // A last long-running edit can leave no expiry to reclaim a burst
        // of withdrawn submissions. The high-water check avoids routine resizes.
        self.release_spare_storage();
        match withdrawn.position {
            Position::Preparing(sender) => sender,
            _ => None,
        }
    }

    pub(super) fn accept(
        &mut self,
        id: Identity,
        mut subject: Subject,
    ) -> (u64, Option<watch::Sender<u64>>) {
        // Each reservation owns an unremovable index entry and one unit of
        // sequence space. Neither an eviction nor a second caller can remove it.
        self.latest += 1;
        let seq = self.latest;
        let signal = self.index.get_mut(&id).and_then(|entry| {
            match std::mem::replace(&mut entry.position, Position::Listed(seq)) {
                Position::Preparing(signal) => signal,
                _ => None,
            }
        });
        let label = self.endpoints.entry(Arc::clone(&subject.endpoint));
        subject.endpoint = Arc::clone(label.key());
        *label.or_default() += 1;
        let summary = Summary {
            id,
            subject,
            accepted: SystemTime::now(),
            completed: None,
            status: Status::Pending,
        };
        self.listed.insert(
            seq,
            Detail {
                summary,
                answer: None,
            },
        );
        (seq, signal)
    }

    pub(super) fn finish(&mut self, seq: u64, answer: Arc<Answer>) -> bool {
        let Some(detail) = self.listed.get_mut(&seq) else {
            return false;
        };
        if detail.answer.is_some() {
            return false;
        }
        let now = Instant::now();
        let summary = &mut detail.summary;
        summary.completed = Some(SystemTime::now());
        summary.status = answer.status();
        if let Answer::Success { account, .. } = &*answer {
            summary.subject.account = Some(Arc::clone(account));
        }
        let size = answer.replay_bytes();
        let id = summary.id.clone();
        self.finished.push_back(Completion {
            at: now,
            id: id.clone(),
        });
        if size > self.limits.replay_bytes {
            // The original caller still gets its reply. Dropping all older
            // replies could never make this one fit.
            if let Some(entry) = self.index.get_mut(&id) {
                entry.position = Position::Compact(seq, answer.terminal());
            }
            if let Some(removed) = self.listed.remove(&seq) {
                self.release_label(&removed.summary.subject.endpoint);
            }
        } else {
            self.retained_bytes += size;
            detail.answer = Some(answer);
            self.detailed.push_back(Completion { at: now, id });
            self.trim_history();
        }
        true
    }

    // Called only at publication. A lower identity limit blocks new
    // reservations until enough existing identities expire naturally.
    pub(super) fn update_limits(&mut self, limits: Limits, replacing: bool) {
        // Additional listeners can share an already active host. Only its
        // first publication or an actual reload may set the host's budgets.
        if self.published && !replacing {
            return;
        }
        self.published = true;
        self.limits = limits;
        self.trim_history();
        self.release_spare_storage();
    }

    // A host may survive long after a large import. Return oversized storage
    // after expiry or a limit change, even if a device still owns a command.
    // Leave room for steady traffic and avoid resizing on ordinary removals.
    fn release_spare_storage(&mut self) {
        let excess = |len: usize, capacity: usize| capacity > 1024 && len < capacity / 8;
        if excess(self.index.len(), self.index.capacity()) {
            self.index.shrink_to(self.index.len() * 2);
        }
        for queue in [&mut self.finished, &mut self.detailed] {
            if excess(queue.len(), queue.capacity()) {
                queue.shrink_to(queue.len() * 2);
            }
        }
    }

    fn trim_history(&mut self) {
        while !self.detailed.is_empty()
            && (self.detailed.len() > self.limits.details
                || self.retained_bytes > self.limits.replay_bytes)
        {
            self.compact_oldest();
        }
    }

    fn release_label(&mut self, name: &str) {
        if let Some(uses) = self.endpoints.get_mut(name) {
            *uses -= 1;
            if *uses == 0 {
                self.endpoints.remove(name);
            }
        }
    }

    fn compact_oldest(&mut self) {
        if let Some(completed) = self.detailed.pop_front()
            && let Some(entry) = self.index.get_mut(&completed.id)
            && let Position::Listed(seq) = entry.position
            && let Some(detail) = self.listed.remove(&seq)
            && let Some(reply) = detail.answer
        {
            self.retained_bytes -= reply.replay_bytes();
            entry.position = Position::Compact(seq, reply.terminal());
            self.release_label(&detail.summary.subject.endpoint);
        }
    }

    pub(super) fn expire(&mut self, now: Instant) {
        let before = (self.detailed.len(), self.finished.len());
        // Retention is ordered by completion, pagination by admission. Keeping
        // them separate lets a late result finish without changing its page.
        while self
            .detailed
            .front()
            .is_some_and(|v| now.saturating_duration_since(v.at) >= self.limits.detail_age)
        {
            self.compact_oldest();
        }
        while self
            .finished
            .front()
            .is_some_and(|v| now.saturating_duration_since(v.at) >= self.limits.identity_age)
        {
            if let Some(expired) = self.finished.pop_front() {
                self.index.remove(&expired.id);
            }
        }
        if before != (self.detailed.len(), self.finished.len()) {
            self.release_spare_storage();
        }
    }

    pub(super) fn next_expiry(&self) -> Option<Instant> {
        let detail = self
            .detailed
            .front()
            .and_then(|r| r.at.checked_add(self.limits.detail_age));
        let identity = self
            .finished
            .front()
            .and_then(|r| r.at.checked_add(self.limits.identity_age));
        detail.into_iter().chain(identity).min()
    }
}

#[cfg(test)]
mod tests {
    use super::super::{Action, Registry};
    use super::*;

    #[test]
    fn idle_history_releases_storage_without_waiting_for_the_last_command() {
        use super::super::{Limits, RETENTION};
        use std::time::Duration;

        let host = Registry::with_limits(
            &Arc::new(crate::event_bus::EventBus::new()),
            Limits {
                identities: 4096,
                details: 4096,
                ..RETENTION
            },
        );
        let mut state = host.current();
        let subject = Subject {
            action: Action::Kick,
            endpoint: "local".into(),
            account: Some("peer".into()),
        };
        let accept = |state: &mut State, n: u32| {
            let fingerprint = host.request_digest().expect("digest").finish_tag();
            let id = Identity::parse(&format!("activity-{n}")).expect("ID");
            assert!(matches!(
                state.prepare(&id, fingerprint),
                Ok(Decision::Prepared)
            ));
            state.accept(id, subject.clone()).0
        };
        let held = accept(&mut state, 0);
        for n in 1..4096 {
            let seq = accept(&mut state, n);
            assert!(state.finish(seq, Arc::new(Answer::Lost)));
        }
        let high_water = state.index.capacity();
        state.expire(Instant::now() + RETENTION.identity_age + Duration::from_secs(1));
        assert_eq!(state.index.len(), 1);
        assert_eq!(state.listed.len(), 1);
        assert!(
            state.index.capacity() < high_water / 2,
            "oversized index still reserved"
        );
        assert_eq!(state.finished.capacity(), 0);
        assert_eq!(state.detailed.capacity(), 0);
        assert!(state.finish(held, Arc::new(Answer::Lost)));
        let latest = state.latest;
        state.expire(Instant::now() + RETENTION.identity_age);
        assert!(state.index.is_empty());
        assert!(accept(&mut state, 0) > latest);
    }

    #[test]
    fn summaries_share_validated_endpoint_labels_only_while_listed() {
        use super::super::RETENTION;

        let host = Registry::new(&Arc::new(crate::event_bus::EventBus::new()));
        let mut state = host.current();
        let accept = |state: &mut State, n: u32| {
            let id = Identity::parse(&format!("label-{n}")).expect("ID");
            let tag = host.request_digest().expect("digest").finish_tag();
            assert!(matches!(state.prepare(&id, tag), Ok(Decision::Prepared)));
            let subject = Subject {
                action: Action::Kick,
                endpoint: "x".repeat(16 * 1024).into(),
                account: Some("account".into()),
            };
            state.accept(id, subject).0
        };
        let first = accept(&mut state, 0);
        let witness = Arc::downgrade(&state.listed[&first].summary.subject.endpoint);
        let remaining = accept(&mut state, 1);
        assert!(Arc::ptr_eq(
            &state.listed[&first].summary.subject.endpoint,
            &state.listed[&remaining].summary.subject.endpoint
        ));
        assert!(state.finish(first, Arc::new(Answer::Lost)));
        state.expire(Instant::now() + RETENTION.detail_age);
        assert!(witness.upgrade().is_some());
        assert!(state.finish(remaining, Arc::new(Answer::Lost)));
        state.expire(Instant::now() + RETENTION.detail_age);
        assert!(
            witness.upgrade().is_none(),
            "compact identities do not own labels"
        );
        assert_eq!(state.index.len(), 2);
    }

    #[test]
    fn withdrawing_the_last_preparation_reclaims_an_oversized_index() {
        use super::super::RETENTION;

        let host = Registry::new(&Arc::new(crate::event_bus::EventBus::new()));
        let mut state = host.current();
        let mut ids = Vec::new();
        for n in 0..RETENTION.in_flight {
            let id = Identity::parse(&format!("withdraw-{n}")).expect("ID");
            let tag = host.request_digest().expect("digest").finish_tag();
            assert!(matches!(state.prepare(&id, tag), Ok(Decision::Prepared)));
            ids.push(id);
        }
        let last = ids.pop().expect("one outstanding reservation");
        for id in ids {
            assert!(state.withdraw(&id).is_none());
        }
        assert!(state.reserved(&last));
        assert_eq!(state.index.len(), 1);
        assert!(state.index.capacity() <= 1024);
        assert!(state.withdraw(&last).is_none());
        assert!(state.index.is_empty());
        assert!(state.index.capacity() <= 1024);
        assert!(state.next_expiry().is_none());
    }

    #[test]
    fn only_concurrent_followers_share_one_wake_channel() {
        let host = Registry::new(&Arc::new(crate::event_bus::EventBus::new()));
        let id = Identity::parse("concurrent").expect("ID");
        let subject = Subject {
            action: Action::Kick,
            endpoint: "local".into(),
            account: Some("peer".into()),
        };
        let tag = || {
            let mut digest = host.request_digest().expect("digest");
            digest.field(&subject);
            digest.finish_tag()
        };
        let mut state = host.current();
        assert!(matches!(state.prepare(&id, tag()), Ok(Decision::Prepared)));
        assert!(matches!(
            state.index[&id].position,
            Position::Preparing(None)
        ));
        let Ok(Decision::Waiting(first)) = state.prepare(&id, tag()) else {
            panic!("first follower")
        };
        let Ok(Decision::Waiting(second)) = state.prepare(&id, tag()) else {
            panic!("second follower")
        };
        let (sequence, signal) = state.accept(id, subject);
        drop(state);
        let signal = signal.expect("contended submission");
        assert_eq!(signal.receiver_count(), 2);
        signal.send_replace(sequence);
        assert_eq!(*first.borrow(), sequence);
        assert_eq!(*second.borrow(), sequence);
    }
}
