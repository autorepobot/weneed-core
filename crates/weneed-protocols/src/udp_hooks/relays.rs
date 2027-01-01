// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! The sender belongs to the current worker for a destination. A previous
//! worker may still be validating its final response when the route reopens.

use std::collections::HashMap;
use std::hash::Hash;
use tokio::sync::mpsc::{Sender, error::TrySendError};
use tokio::task::{Id, JoinSet};

pub(crate) struct RelaySet<K, T, R> {
    inputs: HashMap<K, (Id, Sender<T>)>,
    tasks: JoinSet<(K, R)>,
}

pub(crate) enum RelayOffer<T> {
    Accepted,
    Full,
    Closed(T),
}

impl<K, T, R> RelaySet<K, T, R>
where
    K: Copy + Eq + Hash + Send + 'static,
    R: Send + 'static,
{
    pub(crate) fn new() -> Self {
        Self { inputs: HashMap::new(), tasks: JoinSet::new() }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.inputs.is_empty()
    }

    pub(crate) fn contains(&self, key: K) -> bool {
        self.inputs.contains_key(&key)
    }

    /// Stop admitting packets to a retired binding. Its worker still owns
    /// shutdown, and its completion cannot remove a replacement sender.
    pub(crate) fn retire_input(&mut self, key: K) {
        self.inputs.remove(&key);
    }

    pub(crate) fn spawn(
        &mut self,
        key: K,
        input: Sender<T>,
        run: impl Future<Output = R> + Send + 'static,
    ) {
        let owner = self.tasks.spawn(async move { (key, run.await) });
        self.inputs.insert(key, (owner.id(), input));
    }

    /// Return the packet only when a new relay is needed. A full queue
    /// retains the existing bounded UDP drop policy, without redialling.
    pub(crate) fn offer(&mut self, key: K, packet: T) -> Option<T> {
        match self.try_offer(key, packet) {
            RelayOffer::Closed(packet) => Some(packet),
            RelayOffer::Accepted | RelayOffer::Full => None,
        }
    }

    pub(crate) fn try_offer(&mut self, key: K, packet: T) -> RelayOffer<T> {
        let Some((_, tx)) = self.inputs.get(&key) else {
            return RelayOffer::Closed(packet);
        };
        match tx.try_send(packet) {
            Ok(()) => RelayOffer::Accepted,
            Err(TrySendError::Full(_)) => RelayOffer::Full,
            Err(TrySendError::Closed(packet)) => {
                self.inputs.remove(&key);
                RelayOffer::Closed(packet)
            }
        }
    }

    /// Joining is cancellation safe. A stale worker cannot evict a new
    /// sender or carry its previous idle timeout into the new association.
    pub(crate) async fn completed(&mut self) -> Option<R> {
        let Some(joined) = self.tasks.join_next_with_id().await else {
            return std::future::pending().await;
        };
        match joined {
            Ok((owner, (key, result))) => {
                if self.inputs.get(&key).is_some_and(|(id, _)| *id == owner) {
                    self.inputs.remove(&key);
                    Some(result)
                } else {
                    None
                }
            }
            Err(error) => {
                self.inputs.retain(|_, (id, _)| *id != error.id());
                weneed_transport_core::diag_observe::note_lifecycle_event("udp:relay_failed", || {
                    format!("panic={}", error.is_panic())
                });
                None
            }
        }
    }

    pub(crate) async fn stop(&mut self) {
        self.inputs.clear();
        self.tasks.shutdown().await;
    }

    /// The owner has stopped accepting new datagrams. A revoked parent
    /// preempts all cleanup, including sends and acknowledgements.
    pub(crate) async fn drain(&mut self, revoked: &super::CancellationToken) {
        self.inputs.clear();
        let drain = async {
            while !self.tasks.is_empty() {
                drop(self.completed().await);
            }
        };
        tokio::select! {
            biased;
            () = revoked.cancelled() => {}
            () = tokio::time::sleep(super::ASSOCIATION_END_LIMIT) => {
                weneed_transport_core::diag_observe::note_lifecycle_event(
                    "udp:retirement_failed", || "drain deadline".into(),
                );
            }
            () = drain => return,
        }
        self.stop().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::sync::{mpsc, oneshot};

    #[tokio::test]
    async fn a_stale_idle_completion_cannot_remove_the_replacement() {
        tokio::time::timeout(std::time::Duration::from_secs(30), async {
            let mut owners = RelaySet::new();
            let (old, mut rx) = mpsc::channel(1);
            let (ready, wait) = oneshot::channel();
            let (retired, finish) = oneshot::channel();
            owners.spawn(7, old, async move {
                rx.close();
                ready.send(()).expect("closed");
                finish.await.expect("allow old completion");
                true
            });
            wait.await.expect("old input closed");
            let retry = owners.offer(7, 10).expect("retiring input");
            let (new, mut packets) = mpsc::channel(1);
            let (release, held) = oneshot::channel();
            owners.spawn(7, new, async move {
                held.await.expect("new worker");
                assert_eq!(packets.recv().await, Some(10));
                false
            });
            retired.send(()).expect("retired");
            assert_eq!(owners.completed().await, None);
            assert!(owners.contains(7));
            assert_eq!(owners.offer(7, retry), None);
            assert_eq!(owners.offer(7, 11), None);
            assert!(owners.contains(7));
            release.send(()).expect("release new worker");
            assert_eq!(owners.completed().await, Some(false));
            assert!(owners.is_empty());
        }).await.expect("relay ownership");
    }

    #[tokio::test]
    async fn completing_more_than_one_notification_queue_reclaims_every_worker() {
        let mut owners = RelaySet::new();
        for key in 0..96 {
            let (tx, rx) = mpsc::channel::<u8>(1);
            owners.spawn(key, tx, async move { drop(rx); key });
        }
        let mut keys = std::collections::HashSet::new();
        tokio::time::timeout(std::time::Duration::from_secs(30), async {
            for _ in 0..96 {
                assert!(keys.insert(owners.completed().await.expect("current worker")));
            }
        }).await.expect("all completions observed");
        assert!(owners.is_empty());
        owners.stop().await;
    }

    #[tokio::test(start_paused = true)]
    async fn a_revoked_parent_preempts_the_drain_and_joins_its_children() {
        let mut relays = RelaySet::new();
        let (tx, mut incoming) = mpsc::channel::<u8>(1);
        let (started, wait) = oneshot::channel();
        let (alive, ended) = oneshot::channel::<()>();
        relays.spawn(0, tx, async move {
            assert_eq!(incoming.recv().await, None);
            started.send(()).expect("started");
            std::future::pending::<()>().await;
            drop(alive);
        });
        let cancelled = super::super::CancellationToken::new();
        let revoke = async {
            wait.await.expect("input closed");
            cancelled.cancel();
        };
        tokio::join!(relays.drain(&cancelled), revoke);
        assert!(relays.tasks.is_empty() && relays.is_empty());
        assert!(ended.await.is_err());
    }
}
