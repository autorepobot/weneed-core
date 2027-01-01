// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Admit before spawning. Keep ownership through async cleanup and native work.
use super::{CancellationToken, JoinSet, Registration, mpsc, run_registered};
use std::collections::HashMap;
use std::sync::Arc;
use tokio::task::{Id, JoinError};

struct Worker<S, G> {
    // Drop work before releasing its share if the acceptor itself is aborted,
    // including cancellation before the first poll.
    start: S,
    registration: Registration,
    guard: Arc<G>,
}

impl<S, G> Worker<S, G> {
    async fn run<F: Future<Output = ()>>(self, stop: CancellationToken)
    where
        S: FnOnce(CancellationToken) -> F,
    {
        let guard = self.guard;
        run_registered(stop, self.registration, self.start).await;
        drop(guard);
    }
}

fn retire<G>(result: Result<(Id, ()), JoinError>, owners: &mut HashMap<Id, Arc<G>>) -> bool {
    let (id, clean) = match result {
        Ok((id, ())) => (id, true),
        Err(failure) => (failure.id(), false),
    };
    owners.remove(&id).is_some() && clean
}

pub(in crate::wireguard::endpoint_runtime) async fn serve_echoes<T, G, S, F>(
    mut incoming: mpsc::Receiver<T>,
    stop: CancellationToken,
    parent: CancellationToken,
    #[cfg(feature = "udp-relay")] budget: Arc<
        weneed_platform_net::connection_budget::icmp::IcmpBudget,
    >,
    mut admit: impl FnMut(T, CancellationToken) -> Option<(G, S)> + Send,
) -> bool
where
    T: Send + 'static,
    G: Send + Sync + 'static,
    S: FnOnce(CancellationToken) -> F + Send + 'static,
    F: Future<Output = ()> + Send + 'static,
{
    // Abort of the acceptor must also revoke work submitted to another executor.
    let retiring = Registration(CancellationToken::new());
    #[cfg(feature = "udp-relay")]
    let supervisor =
        crate::udp_hooks::icmp_work::Supervisor::new(&stop, &parent, &retiring.0, budget);
    let mut workers = JoinSet::new();
    let mut owners = HashMap::new();
    let mut clean = true;
    loop {
        tokio::select! {
            biased;
            () = parent.cancelled() => break,
            () = stop.cancelled() => break,
            Some(joined) = workers.join_next_with_id(), if !workers.is_empty() => {
                clean &= retire(joined, &mut owners);
            }
            item = incoming.recv() => {
                let Some(item) = item else { break };
                let registration = Registration(CancellationToken::new());
                let Some((lease, start)) = admit(item, registration.0.clone()) else { continue };
                if parent.is_cancelled() || stop.is_cancelled() {
                    break;
                }
                let guard = Arc::new(lease);
                #[cfg(feature = "udp-relay")]
                let authority = registration.0.clone();
                let worker = Worker { start, registration, guard: Arc::clone(&guard) };
                let work = worker.run(retiring.0.clone());
                #[cfg(feature = "udp-relay")]
                let work = supervisor.scope(authority, Arc::clone(&guard), work);
                // No yield between spawn and insertion. JoinSet retains unique IDs
                // through collection, even if a worker has already panicked.
                let id = workers.spawn(work).id();
                clean &= owners.insert(id, guard).is_none();
            }
        }
    }
    drop(incoming);
    retiring.0.cancel();
    while let Some(joined) = workers.join_next_with_id().await {
        clean &= retire(joined, &mut owners);
    }
    clean && owners.is_empty()
}

#[cfg(test)]
mod tests;
