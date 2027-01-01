// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Bounded ring-buffer event stream with `bootId`, monotonic `seq`, `minReplaySeq`, and `gap` frames.
use std::fmt::Write as _;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::SystemTime;

use aws_lc_rs::rand;
use tokio::sync::Notify;

use crate::log_runtime::{format_rfc3339_utc, push_json_str};

mod checkpoint;
mod history;
#[doc(hidden)]
pub use checkpoint::{EventCheckpoint, EventRevocation};
#[cfg(test)]
mod replay_tests;
use history::History;

/// Default host-wide count. The history also enforces a fixed byte budget.
pub const EVENT_RING_CAPACITY: usize = weneed_config_adapter::GeneralLimits::DEFAULT_MANAGEMENT_EVENTS;

/// One outstanding refresh per published listener set. Retirement and
/// delivery compete for the same notice, so a handoff can carry an unsent
/// change forward without replaying an earlier owner's late notification.
#[derive(Default)]
pub struct CapabilityRefresh(AtomicU8);

impl CapabilityRefresh {
    const QUIET: u8 = 0;
    const PENDING: u8 = 1;
    const RETIRED: u8 = 2;

    /// Mark a changed view while it is still protected by the owner's lock.
    #[must_use]
    pub fn request(&self) -> bool {
        matches!(
            self.0.compare_exchange(
                Self::QUIET, Self::PENDING, Ordering::AcqRel, Ordering::Acquire,
            ),
            Ok(_) | Err(Self::PENDING)
        )
    }

    /// Permanently stop delivery. Return any unclaimed obligation to the caller.
    pub fn retire(&self) -> bool {
        self.0.swap(Self::RETIRED, Ordering::AcqRel) == Self::PENDING
    }

    fn claim(&self) -> bool {
        self.0.compare_exchange(
            Self::PENDING, Self::QUIET, Ordering::AcqRel, Ordering::Acquire,
        ).is_ok()
    }
}

/// Structured event published into [`EventBus`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EventRecord {
    pub seq: u64,
    pub timestamp: Box<str>,
    pub kind: &'static str,
    pub data_json: Box<str>,
}

/// Stream frame delivered to an active SSE or WebSocket `/events` subscriber.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum EventDelivery {
    Event(EventRecord),
    Gap {
        reason: &'static str,
        dropped_count: u64,
        from_seq: u64,
        next_seq: u64,
    },
}

struct EventBusState {
    history: History,
    next_seq: u64,
    auth_floor: u64,
    epoch: Option<Arc<OnceLock<u64>>>,
}

/// Process-unique, reload-continuous event bus with non-blocking ring eviction.
pub struct EventBus {
    boot_id: Box<str>,
    state: Mutex<EventBusState>,
    notify: Notify,
}

impl Default for EventBus {
    fn default() -> Self {
        Self::new()
    }
}

impl EventBus {
    #[must_use]
    pub fn new() -> Self {
        Self::with_capacity(EVENT_RING_CAPACITY)
    }

    #[must_use]
    pub fn with_capacity(capacity: usize) -> Self {
        let mut raw = [0u8; 16];
        let _ = rand::fill(&mut raw);
        let mut boot_id = String::with_capacity(32);
        for byte in raw {
            let _ = write!(&mut boot_id, "{byte:02x}");
        }
        Self {
            boot_id: boot_id.into_boxed_str(),
            state: Mutex::new(EventBusState {
                history: History::new(capacity),
                next_seq: 1,
                auth_floor: 1,
                epoch: None,
            }),
            notify: Notify::new(),
        }
    }

    #[must_use]
    pub fn boot_id(&self) -> &str {
        &self.boot_id
    }

    fn locked(&self) -> std::sync::MutexGuard<'_, EventBusState> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Return the published sequence and oldest resumable sequence together.
    #[must_use]
    pub fn replay_position(&self) -> (u64, u64) {
        let state = self.locked();
        (
            state.next_seq.saturating_sub(1),
            state.history.oldest(state.next_seq),
        )
    }

    #[must_use]
    pub fn current_seq(&self) -> u64 {
        self.replay_position().0
    }

    #[must_use]
    pub fn min_replay_seq(&self) -> u64 {
        self.replay_position().1
    }

    /// Apply a committed host policy without replacing the bus or its cursors.
    pub fn set_history_capacity(&self, capacity: usize) {
        self.locked().history.resize(capacity);
    }

    /// Publish pre-formatted JSON. An oversized record consumes its sequence
    /// but is reported as a gap instead of evicting unrelated history.
    pub fn publish(&self, kind: &'static str, data_json: String) -> u64 {
        self.append_current(kind, data_json, None, ())
    }

    /// A superseded listener cannot append a delayed refresh after the new
    /// replay boundary. Never invoke a subscriber while holding a bridge lock.
    pub fn publish_capabilities_changed(&self, active: &CapabilityRefresh) {
        self.append_current("capabilitiesChanged", "{}".to_owned(), Some(active), ());
    }

    fn append_current<G>(
        &self,
        kind: &'static str,
        data_json: String,
        active: Option<&CapabilityRefresh>,
        grant: G,
    ) -> u64 {
        let timestamp = format_rfc3339_utc(SystemTime::now()).into_boxed_str();
        // Drop obviously oversized inputs before taking the publisher lock.
        // Smaller bodies are charged together with their metadata in History.
        let data_json =
            (data_json.len() < history::HISTORY_BYTES).then(|| data_json.into_boxed_str());
        let seq = {
            let mut state = self.locked();
            // Keep the last cursor representable even at sequence exhaustion.
            let Some(next) = state.next_seq.checked_add(1) else {
                return 0;
            };
            if active.is_some_and(|gate| !gate.claim()) {
                return 0;
            }
            let seq = state.next_seq;
            state.next_seq = next;
            if let Some(data_json) = data_json {
                state.history.retain(EventRecord {
                    seq,
                    timestamp,
                    kind,
                    data_json,
                });
            }
            seq
        };
        // Both the history lock and the publisher's grant must be gone
        // before a synchronous subscriber can reenter either owner.
        drop(grant);
        self.notify.notify_waiters();
        seq
    }

    /// Advances `minReplaySeq` on credential/mTLS/ACL epoch rotation so stale sessions
    /// reconnecting across an authentication change receive `reason: "authChanged"`.
    pub fn advance_auth_boundary(&self) -> u64 {
        // No callback or wake under the caller's permission lock. An async
        // reader can park only at next_seq. A resize or a fence never moves
        // that tail. Publications wake readers and revocation wakes sessions.
        let mut state = self.locked();
        state.seal_epoch();
        state.auth_floor = state.next_seq;
        state.history.clear();
        state.auth_floor
    }

    /// Emits a redacted routing audit event (`route.rules[].auditTag`).
    pub fn publish_audit(
        &self,
        inbound_tag: &str,
        outbound_tag: &str,
        network: &str,
        masked_source: &str,
        masked_target: &str,
        audit_tags: &[Box<str>],
    ) -> u64 {
        let mut s = String::with_capacity(128);
        s.push_str("{\"inbound\":");
        push_json_str(&mut s, inbound_tag);
        s.push_str(",\"outbound\":");
        push_json_str(&mut s, outbound_tag);
        s.push_str(",\"network\":");
        push_json_str(&mut s, network);
        s.push_str(",\"source\":");
        push_json_str(&mut s, masked_source);
        s.push_str(",\"target\":");
        push_json_str(&mut s, masked_target);
        s.push_str(",\"auditTags\":[");
        for (i, tag) in audit_tags.iter().enumerate() {
            if i > 0 {
                s.push(',');
            }
            push_json_str(&mut s, tag);
        }
        s.push_str("]}");
        self.publish("audit", s)
    }

    pub fn publish_mode_change(&self, mode: &str, changed: bool) -> u64 {
        let mut s = String::with_capacity(48 + mode.len());
        s.push_str("{\"mode\":");
        push_json_str(&mut s, mode);
        let _ = write!(&mut s, ",\"changed\":{changed}}}");
        self.publish("modeChange", s)
    }

    pub fn publish_group_select(&self, group_tag: &str, member_tag: &str, changed: bool) -> u64 {
        let mut s = String::with_capacity(64 + group_tag.len() + member_tag.len());
        s.push_str("{\"group\":");
        push_json_str(&mut s, group_tag);
        s.push_str(",\"selected\":");
        push_json_str(&mut s, member_tag);
        let _ = write!(&mut s, ",\"changed\":{changed}}}");
        self.publish("groupSelect", s)
    }

    pub fn publish_group_failover(&self, group_tag: &str, from_member: &str, to_member: &str) -> u64 {
        let mut s = String::with_capacity(64 + group_tag.len() + from_member.len() + to_member.len());
        s.push_str("{\"group\":");
        push_json_str(&mut s, group_tag);
        s.push_str(",\"from\":");
        push_json_str(&mut s, from_member);
        s.push_str(",\"to\":");
        push_json_str(&mut s, to_member);
        s.push('}');
        self.publish("groupFailover", s)
    }

    pub fn publish_auth_failure(&self, reason: &str, path: &str) -> u64 {
        let mut s = String::with_capacity(48 + reason.len() + path.len());
        s.push_str("{\"reason\":");
        push_json_str(&mut s, reason);
        s.push_str(",\"path\":");
        push_json_str(&mut s, path);
        s.push('}');
        self.publish("authFailure", s)
    }

    pub fn publish_reload(
        &self,
        config_gen: u64,
        discarded_mutations: bool,
        is_signal: bool,
        warning: Option<&str>,
    ) -> u64 {
        let mut s = String::with_capacity(96);
        let _ = write!(
            &mut s,
            "{{\"configGen\":{config_gen},\"discardedRuntimeMutations\":{discarded_mutations},\"signal\":{is_signal}"
        );
        if let Some(msg) = warning {
            s.push_str(",\"warning\":");
            push_json_str(&mut s, msg);
        }
        s.push('}');
        self.publish("reload", s)
    }

    pub fn publish_certificate_reload(&self, target: &str, generation: u64) -> u64 {
        self.publish_certificate_reload_with_grant(target, generation, ())
    }

    /// Consume the issuer's grant with the append and release it before waking readers.
    #[doc(hidden)]
    pub fn publish_certificate_reload_with_grant<G>(
        &self,
        target: &str,
        generation: u64,
        grant: G,
    ) -> u64 {
        let mut s = String::with_capacity(48 + target.len());
        s.push_str("{\"target\":");
        push_json_str(&mut s, target);
        let _ = write!(&mut s, ",\"generation\":{generation}}}");
        self.append_current("certificateReload", s, None, grant)
    }

    /// Creates a stream subscription with optional `(client_boot_id, since_seq)` resume validation.
    #[must_use]
    pub fn subscribe(
        self: &Arc<Self>,
        resume: Option<(Option<&str>, u64)>,
    ) -> EventSubscription {
        let mut state = self.locked();
        let (pending_gap, cursor_next) = match resume {
            None => (None, state.next_seq),
            Some((client_boot_id, since_seq)) => {
                let requested_next = since_seq.saturating_add(1);
                let last_produced = state.next_seq.saturating_sub(1);
                if client_boot_id.is_some_and(|id| id != self.boot_id.as_ref())
                    || since_seq > last_produced
                {
                    (
                        Some(EventDelivery::Gap {
                            reason: "bootChanged",
                            dropped_count: 0,
                            from_seq: requested_next,
                            next_seq: state.next_seq,
                        }),
                        state.next_seq,
                    )
                } else if requested_next < state.auth_floor {
                    (
                        Some(EventDelivery::Gap {
                            reason: "authChanged",
                            dropped_count: state.next_seq.saturating_sub(requested_next),
                            from_seq: requested_next,
                            next_seq: state.next_seq,
                        }),
                        state.next_seq,
                    )
                } else {
                    let oldest = state.history.oldest(state.next_seq);
                    if requested_next < oldest {
                        (
                            Some(EventDelivery::Gap {
                                reason: "evicted",
                                dropped_count: oldest.saturating_sub(requested_next),
                                from_seq: requested_next,
                                next_seq: oldest,
                            }),
                            oldest,
                        )
                    } else {
                        (None, requested_next)
                    }
                }
            }
        };
        let epoch = state.epoch();
        drop(state);
        EventSubscription {
            bus: Arc::clone(self),
            epoch,
            cursor_next,
            pending_gap,
        }
    }

    /// Encodes one [`EventDelivery`] as a standalone JSON frame (`event` or `gap`).
    #[must_use]
    pub fn format_delivery_json(&self, delivery: &EventDelivery) -> String {
        // Reserve the ordinary envelope and body together, including the
        // closing brace. Escaped fields can still grow beyond this estimate.
        let mut s = String::with_capacity(match delivery {
            EventDelivery::Event(rec) => 160 + rec.kind.len() + rec.data_json.len(),
            EventDelivery::Gap { .. } => 192,
        });
        match delivery {
            EventDelivery::Event(rec) => {
                s.push_str("{\"type\":\"event\",\"bootId\":");
                push_json_str(&mut s, &self.boot_id);
                let _ = write!(&mut s, ",\"seq\":{},\"timestamp\":", rec.seq);
                push_json_str(&mut s, &rec.timestamp);
                s.push_str(",\"kind\":");
                push_json_str(&mut s, rec.kind);
                s.push_str(",\"data\":");
                s.push_str(&rec.data_json);
                s.push('}');
            }
            EventDelivery::Gap {
                reason,
                dropped_count,
                from_seq,
                next_seq,
            } => {
                s.push_str("{\"type\":\"gap\",\"bootId\":");
                push_json_str(&mut s, &self.boot_id);
                s.push_str(",\"reason\":");
                push_json_str(&mut s, reason);
                let _ = write!(
                    &mut s,
                    ",\"droppedCount\":{dropped_count},\"fromSeq\":{from_seq},\"nextSeq\":{next_seq}}}"
                );
            }
        }
        s
    }

    /// Formats one [`EventDelivery`] as a UTF-8 Server-Sent Events (SSE) payload.
    #[must_use]
    pub fn format_sse_frame(&self, delivery: &EventDelivery) -> String {
        let json = self.format_delivery_json(delivery);
        let header = match delivery {
            EventDelivery::Event(rec) => 80 + rec.kind.len(),
            EventDelivery::Gap { .. } => 24,
        };
        let mut out = String::with_capacity(json.len() + header);
        match delivery {
            EventDelivery::Event(rec) => {
                let _ = write!(&mut out, "id: {}:{}\nevent: {}\n", self.boot_id, rec.seq, rec.kind);
            }
            EventDelivery::Gap { .. } => {
                out.push_str("event: gap\n");
            }
        }
        if json.contains('\n') || json.contains('\r') {
            out.push_str("data: ");
            let mut after_cr = false;
            for ch in json.chars() {
                if ch == '\r' || (ch == '\n' && !after_cr) {
                    out.push_str("\ndata: ");
                } else if ch != '\n' {
                    out.push(ch);
                }
                after_cr = ch == '\r';
            }
            out.push_str("\n\n");
            return out;
        }
        out.push_str("data: ");
        out.push_str(&json);
        out.push_str("\n\n");
        out
    }
}

/// Stateful per-subscriber cursor into [`EventBus`].
pub struct EventSubscription {
    bus: Arc<EventBus>,
    epoch: Arc<OnceLock<u64>>,
    cursor_next: u64,
    pending_gap: Option<EventDelivery>,
}

impl EventSubscription {
    /// Attempts to read the next buffered delivery without awaiting.
    pub fn try_next(&mut self) -> Option<EventDelivery> {
        Self::read(&self.bus, &mut self.cursor_next, &mut self.pending_gap, &mut self.epoch)
    }

    /// Register before checking so concurrent publication cannot lose a wake.
    pub async fn next(&mut self) -> EventDelivery {
        loop {
            let notified = self.bus.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if let Some(item) = Self::read(
                &self.bus,
                &mut self.cursor_next,
                &mut self.pending_gap,
                &mut self.epoch,
            ) {
                return item;
            }
            notified.await;
        }
    }

    fn read(
        bus: &EventBus,
        cursor: &mut u64,
        pending: &mut Option<EventDelivery>,
        epoch: &mut Arc<OnceLock<u64>>,
    ) -> Option<EventDelivery> {
        let mut state = bus.locked();
        if epoch.get().is_some() {
            *epoch = state.epoch();
        }
        let from = match pending.as_ref() {
            Some(EventDelivery::Gap { reason: "bootChanged", .. }) => return pending.take(),
            // Leave a pending auth notice intact unless a second fence
            // overtook its destination. Extend it from the original request.
            Some(EventDelivery::Gap { reason: "authChanged", .. })
                if *cursor >= state.auth_floor => return pending.take(),
            Some(EventDelivery::Gap { from_seq, .. }) => *from_seq,
            _ => *cursor,
        };
        // A subscription may have been parked across a credential change,
        // including between subscribe and the first read.
        if from < state.auth_floor {
            *pending = None;
            *cursor = state.next_seq;
            return Some(EventDelivery::Gap {
                reason: "authChanged",
                dropped_count: state.next_seq - from,
                from_seq: from,
                next_seq: state.next_seq,
            });
        }
        if let Some(gap) = pending.take() {
            return Some(gap);
        }
        if *cursor >= state.next_seq {
            return None;
        }
        let retained = state.history.at_or_after(*cursor);
        let next = retained.map_or(state.next_seq, history::StoredEvent::seq);
        if next > *cursor {
            let reason = if state.history.has_evicted(*cursor) {
                "slowConsumer"
            } else {
                // A skipped oversized publication leaves no placeholder.
                "evicted"
            };
            let from_seq = std::mem::replace(cursor, next);
            return Some(EventDelivery::Gap {
                reason,
                dropped_count: next - from_seq,
                from_seq,
                next_seq: next,
            });
        }
        let record = retained?.clone();
        *cursor += 1;
        // Never copy a potentially large payload while holding up publishers.
        drop(state);
        Some(EventDelivery::Event(record.into_record()))
    }
}

/// Parses SSE `Last-Event-ID: <bootId>:<seq>` header values.
#[must_use]
pub fn parse_last_event_id(raw: &str) -> Option<(Option<&str>, u64)> {
    let trimmed = raw.trim();
    if let Some((boot, seq_str)) = trimmed.split_once(':') {
        let seq = seq_str.parse::<u64>().ok()?;
        Some((Some(boot), seq))
    } else if let Ok(seq) = trimmed.parse::<u64>() {
        Some((None, seq))
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn event_bus_ring_gap_and_auth_boundary() {
        let bus = Arc::new(EventBus::with_capacity(3));
        assert_eq!(bus.boot_id().len(), 32);

        let s1 = bus.publish_mode_change("Rule", true);
        let s2 = bus.publish_mode_change("Global", true);
        assert_eq!((s1, s2), (1, 2));

        // Resume within window replays buffered events.
        let mut sub_ok = bus.subscribe(Some((Some(bus.boot_id()), 0)));
        assert!(matches!(sub_ok.try_next(), Some(EventDelivery::Event(ref r)) if r.seq == 1));
        assert!(matches!(sub_ok.try_next(), Some(EventDelivery::Event(ref r)) if r.seq == 2));
        assert!(sub_ok.try_next().is_none());

        // Different bootId produces bootChanged gap.
        let mut sub_boot = bus.subscribe(Some((Some("0000"), 1)));
        assert!(matches!(
            sub_boot.try_next(),
            Some(EventDelivery::Gap {
                reason: "bootChanged",
                next_seq: 3,
                ..
            })
        ));

        // Evict seq 1 and 2 via overflow while live subscriber fell behind -> slowConsumer gap.
        bus.publish_mode_change("A", true);
        bus.publish_mode_change("B", true);
        bus.publish_mode_change("C", true);
        // Live subscriber caught up before overflow? Check a subscriber started at seq=1 before overflow:
        // Simulate behind cursor by taking fresh subscribe vs checking slowConsumer:
        let mut late_replay = bus.subscribe(Some((Some(bus.boot_id()), 1)));
        assert!(matches!(
            late_replay.try_next(),
            Some(EventDelivery::Gap {
                reason: "evicted",
                dropped_count: 1,
                from_seq: 2,
                next_seq: 3,
            })
        ));
        assert!(matches!(late_replay.try_next(), Some(EventDelivery::Event(ref r)) if r.seq == 3));

        // Slow online subscriber simulation: cursor stood at 1 while ring moved to 3..=5.
        let mut behind = bus.subscribe(Some((None, 2)));
        assert_eq!(behind.cursor_next, 3);
        bus.publish_mode_change("D", true);
        bus.publish_mode_change("E", true);
        assert!(matches!(
            behind.try_next(),
            Some(EventDelivery::Gap {
                reason: "slowConsumer",
                dropped_count: 2,
                from_seq: 3,
                next_seq: 5,
            })
        ));

        // Advancing auth boundary blocks replaying earlier seqs with reason = "authChanged".
        let boundary = bus.advance_auth_boundary();
        assert_eq!(boundary, 8);
        let mut auth_replay = bus.subscribe(Some((Some(bus.boot_id()), 5)));
        assert!(matches!(
            auth_replay.try_next(),
            Some(EventDelivery::Gap {
                reason: "authChanged",
                next_seq: 8,
                ..
            })
        ));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn event_bus_next_does_not_lose_concurrent_publish_wakeups() {
        let bus = Arc::new(EventBus::with_capacity(64));
        let mut sub = bus.subscribe(None);
        let pub_bus = Arc::clone(&bus);
        let publisher = tokio::spawn(async move {
            for idx in 0..128_u32 {
                pub_bus.publish_mode_change(&format!("mode-{idx}"), true);
                tokio::task::yield_now().await;
            }
        });
        let mut received = 0_u32;
        while received < 128 {
            let delivery = tokio::time::timeout(std::time::Duration::from_secs(2), sub.next())
                .await
                .expect("subscriber must not miss EventBus publish notification");
            match delivery {
                EventDelivery::Event(_) => received += 1,
                EventDelivery::Gap { dropped_count, .. } => {
                    received += u32::try_from(dropped_count).unwrap_or(0);
                }
            }
        }
        publisher.await.unwrap();
    }
}

#[cfg(test)]
#[path = "unit_tests/sse_multiline_json_framing_tests.rs"]
mod sse_multiline_json_framing_tests;
