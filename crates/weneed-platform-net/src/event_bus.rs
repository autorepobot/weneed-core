// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Bounded ring-buffer event stream with `bootId`, monotonic `seq`, `minReplaySeq`, and `gap` frames.
use std::collections::VecDeque;
use std::fmt::Write as _;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::time::SystemTime;

use aws_lc_rs::rand;
use tokio::sync::Notify;

use crate::log_runtime::{format_rfc3339_utc, push_json_str};

/// Maximum retained history events in the ring buffer for bounded short-window replay.
pub const EVENT_RING_CAPACITY: usize = 512;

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
    ring: VecDeque<EventRecord>,
    next_seq: u64,
    min_replay_seq: u64,
}

impl EventBusState {
    fn oldest_seq(&self) -> u64 {
        self.ring
            .front()
            .map_or(self.next_seq, |record| record.seq)
    }

    fn get_seq(&self, seq: u64) -> Option<&EventRecord> {
        let first = self.ring.front()?;
        let offset = usize::try_from(seq.checked_sub(first.seq)?).ok()?;
        self.ring.get(offset)
    }
}

/// Process-unique, reload-continuous event bus with non-blocking ring eviction.
pub struct EventBus {
    boot_id: Box<str>,
    capacity: usize,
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
            capacity: capacity.max(1),
            state: Mutex::new(EventBusState {
                ring: VecDeque::with_capacity(capacity.clamp(1, EVENT_RING_CAPACITY)),
                next_seq: 1,
                min_replay_seq: 1,
            }),
            notify: Notify::new(),
        }
    }

    #[must_use]
    pub fn boot_id(&self) -> &str {
        &self.boot_id
    }

    #[must_use]
    pub fn current_seq(&self) -> u64 {
        let state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.next_seq.saturating_sub(1)
    }

    #[must_use]
    pub fn min_replay_seq(&self) -> u64 {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .min_replay_seq
    }

    /// Appends a pre-formatted JSON object payload to the ring buffer without blocking.
    pub fn publish(&self, kind: &'static str, data_json: String) -> u64 {
        self.append_current(kind, data_json, None)
    }

    /// A superseded listener cannot append a delayed refresh after the new
    /// replay boundary. Never invoke a subscriber while holding a bridge lock.
    pub fn publish_capabilities_changed(&self, active: &CapabilityRefresh) {
        self.append_current("capabilitiesChanged", "{}".to_owned(), Some(active));
    }

    fn append_current(
        &self,
        kind: &'static str,
        data_json: String,
        active: Option<&CapabilityRefresh>,
    ) -> u64 {
        let ts = format_rfc3339_utc(SystemTime::now()).into_boxed_str();
        let seq = {
            let mut state = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if active.is_some_and(|gate| !gate.claim()) {
                return 0;
            }
            let seq = state.next_seq;
            state.next_seq = state.next_seq.saturating_add(1);
            if state.ring.len() >= self.capacity {
                state.ring.pop_front();
            }
            state.ring.push_back(EventRecord {
                seq,
                timestamp: ts,
                kind,
                data_json: data_json.into_boxed_str(),
            });
            seq
        };
        self.notify.notify_waiters();
        seq
    }

    /// Advances `minReplaySeq` on credential/mTLS/ACL epoch rotation so stale sessions
    /// reconnecting across an authentication change receive `reason: "authChanged"`.
    pub fn advance_auth_boundary(&self) -> u64 {
        let bound = {
            let mut state = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            state.min_replay_seq = state.next_seq;
            state.min_replay_seq
        };
        self.notify.notify_waiters();
        bound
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
        let mut s = String::with_capacity(48 + target.len());
        s.push_str("{\"target\":");
        push_json_str(&mut s, target);
        let _ = write!(&mut s, ",\"generation\":{generation}}}");
        self.publish("certificateReload", s)
    }

    /// Creates a stream subscription with optional `(client_boot_id, since_seq)` resume validation.
    #[must_use]
    pub fn subscribe(
        self: &Arc<Self>,
        resume: Option<(Option<&str>, u64)>,
    ) -> EventSubscription {
        let state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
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
                } else if requested_next < state.min_replay_seq {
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
                    let oldest = state.oldest_seq();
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
        drop(state);
        EventSubscription {
            bus: Arc::clone(self),
            cursor_next,
            pending_gap,
        }
    }

    /// Encodes one [`EventDelivery`] as a standalone JSON frame (`event` or `gap`).
    #[must_use]
    pub fn format_delivery_json(&self, delivery: &EventDelivery) -> String {
        let mut s = String::with_capacity(192);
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
        let mut out = String::with_capacity(json.len() + 64);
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
    cursor_next: u64,
    pending_gap: Option<EventDelivery>,
}

impl EventSubscription {
    /// Attempts to read the next buffered [`EventDelivery`] without awaiting.
    pub fn try_next(&mut self) -> Option<EventDelivery> {
        if let Some(gap) = self.pending_gap.take() {
            return Some(gap);
        }
        let state = self
            .bus
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let oldest = state.oldest_seq();
        if self.cursor_next < oldest {
            let gap = EventDelivery::Gap {
                reason: "slowConsumer",
                dropped_count: oldest.saturating_sub(self.cursor_next),
                from_seq: self.cursor_next,
                next_seq: oldest,
            };
            self.cursor_next = oldest;
            return Some(gap);
        }
        if let Some(rec) = state.get_seq(self.cursor_next) {
            self.cursor_next = self.cursor_next.saturating_add(1);
            return Some(EventDelivery::Event(rec.clone()));
        }
        None
    }

    /// Awaits the next [`EventDelivery`], producing a `slowConsumer` gap immediately when behind.
    pub async fn next(&mut self) -> EventDelivery {
        loop {
            if let Some(gap) = self.pending_gap.take() {
                return gap;
            }
            let notified = self.bus.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            {
                let state = self
                    .bus
                    .state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let oldest = state.oldest_seq();
                if self.cursor_next < oldest {
                    let gap = EventDelivery::Gap {
                        reason: "slowConsumer",
                        dropped_count: oldest.saturating_sub(self.cursor_next),
                        from_seq: self.cursor_next,
                        next_seq: oldest,
                    };
                    self.cursor_next = oldest;
                    return gap;
                }
                if let Some(rec) = state.get_seq(self.cursor_next) {
                    self.cursor_next = self.cursor_next.saturating_add(1);
                    return EventDelivery::Event(rec.clone());
                }
            }
            notified.await;
        }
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
