// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! One route generation per business ID. Closing the peer's upload drops
//! its sender, while the response owner keeps the identity until retirement.
use super::{BridgePool, ReadSubMap};
use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard};
use tokio::sync::mpsc;

struct Route {
    token: u64,
    sender: Option<mpsc::Sender<Vec<u8>>>,
}

#[derive(Default)]
struct Table {
    last_token: u64,
    entries: HashMap<u16, Route>,
}

#[derive(Default)]
pub(super) struct Routes(Mutex<Table>);

impl Routes {
    fn table(&self) -> MutexGuard<'_, Table> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub(super) fn owns(&self, id: u16) -> bool {
        self.table().entries.contains_key(&id)
    }

    pub(super) fn sender(&self, id: u16) -> Option<(u64, mpsc::Sender<Vec<u8>>)> {
        let table = self.table();
        let route = table.entries.get(&id)?;
        Some((route.token, route.sender.clone()?))
    }

    pub(super) fn close_input(&self, id: u16, expected: Option<u64>) {
        let sender = self
            .table()
            .entries
            .get_mut(&id)
            .filter(|entry| expected.is_none_or(|token| entry.token == token))
            .and_then(|entry| entry.sender.take());
        drop(sender);
    }

    fn retire(&self, id: u16, token: u64) {
        let removed = {
            let mut table = self.table();
            if table
                .entries
                .get(&id)
                .is_some_and(|entry| entry.token == token)
            {
                table.entries.remove(&id)
            } else {
                None
            }
        };
        drop(removed);
    }

    pub(super) fn disconnect(&self) {
        let entries = std::mem::take(&mut self.table().entries);
        drop(entries);
    }

    #[cfg(test)]
    pub(super) fn with_stream(id: u16, sender: mpsc::Sender<Vec<u8>>) -> ReadSubMap {
        Arc::new(Self(Mutex::new(Table {
            last_token: 1,
            entries: HashMap::from([(
                id,
                Route {
                    token: 1,
                    sender: Some(sender),
                },
            )]),
        })))
    }
}

#[derive(Debug)]
pub(super) enum Refused {
    Duplicate,
    Unavailable,
    Exhausted,
}

pub(super) struct Lease {
    pool: BridgePool,
    worker: u64,
    table: ReadSubMap,
    id: u16,
    token: u64,
}

impl Lease {
    pub(super) fn register(
        pool: &BridgePool,
        worker: u64,
        table: &ReadSubMap,
        id: u16,
        sender: mpsc::Sender<Vec<u8>>,
        writer_capacity: usize,
    ) -> Result<Self, Refused> {
        let mut ledger = pool
            .0
            .ledger
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut routes = table.table();
        if routes.entries.contains_key(&id) {
            return Err(Refused::Duplicate);
        }
        let token = routes.last_token.checked_add(1).ok_or(Refused::Exhausted)?;
        // Every admitted stream reserves its END. Leave room for data.
        if pool.0.shutdown.is_cancelled()
            || !ledger.admit_bridge_stream(worker, writer_capacity.saturating_sub(1))
        {
            return Err(Refused::Unavailable);
        }
        routes.last_token = token;
        routes.entries.insert(
            id,
            Route {
                token,
                sender: Some(sender),
            },
        );
        drop(routes);
        let scale = ledger.request_scale_up(
            usize::try_from(pool.0.plan.max_workers()).unwrap_or(32),
            pool.0.plan.scale_up_streams(),
        );
        drop(ledger);
        if scale {
            pool.0.dial_notify.notify_waiters();
        }
        Ok(Self {
            pool: pool.clone(),
            worker,
            table: Arc::clone(table),
            id,
            token,
        })
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        self.table.retire(self.id, self.token);
        let idle = self
            .pool
            .0
            .ledger
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .substream_ended(self.worker);
        if idle {
            self.pool.0.drain_notify.notify_waiters();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::test_bridge_pool;
    use super::*;

    #[tokio::test]
    async fn reverse_identity_stale_cleanup_cannot_retire_a_replacement() {
        let pool = test_bridge_pool(30);
        let worker = pool.0.ledger.lock().expect("ledger").register_active();
        let routes = ReadSubMap::default();
        let (tx, _rx) = mpsc::channel(1);
        let old = Lease::register(&pool, worker, &routes, 2, tx, 4).expect("first lease");
        let token = old.token;
        routes.close_input(2, Some(token));
        assert!(routes.owns(2) && routes.sender(2).is_none());
        drop(old);
        assert!(!routes.owns(2));
        let (tx, mut rx) = mpsc::channel(1);
        let next = Lease::register(&pool, worker, &routes, 2, tx, 4).expect("replacement");
        assert_ne!(token, next.token);
        routes.close_input(2, Some(token));
        routes.retire(2, token);
        routes
            .sender(2)
            .expect("still live")
            .1
            .try_send(vec![7])
            .expect("delivery");
        assert_eq!(rx.try_recv().expect("payload"), [7]);
        drop(next);
        assert!(!routes.owns(2));
    }

    #[tokio::test]
    async fn reverse_identity_token_exhaustion_cannot_wrap_or_publish() {
        let pool = test_bridge_pool(30);
        let worker = pool.0.ledger.lock().expect("ledger").register_active();
        let routes = ReadSubMap::default();
        routes.table().last_token = u64::MAX;
        let (tx, _rx) = mpsc::channel(1);
        assert!(matches!(
            Lease::register(&pool, worker, &routes, 2, tx, 4),
            Err(Refused::Exhausted)
        ));
        assert!(!routes.owns(2));
        let before = pool.0.ledger.lock().expect("ledger");
        assert_eq!(before.workers[0].active_substreams, 0);
        assert_eq!(before.workers[0].cumulative_substreams, 0);
    }
}
