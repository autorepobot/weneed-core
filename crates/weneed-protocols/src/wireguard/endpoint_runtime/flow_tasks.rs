// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Each acceptor owns its flows until their cleanup futures have completed.

use tokio::sync::mpsc;
use tokio::task::JoinSet;
use weneed_reality_server_flight::CancellationToken;

mod echo;
pub(super) use echo::serve_echoes;

struct Registration(CancellationToken);

impl Drop for Registration {
    fn drop(&mut self) {
        self.0.cancel();
    }
}

async fn run_flow<F: Future<Output = ()>>(
    stop: CancellationToken,
    start: impl FnOnce(CancellationToken) -> F,
) {
    if stop.is_cancelled() {
        return;
    }
    let registration = Registration(CancellationToken::new());
    run_registered(stop, registration, start).await;
}

async fn run_registered<F: Future<Output = ()>>(
    stop: CancellationToken,
    registration: Registration,
    start: impl FnOnce(CancellationToken) -> F,
) {
    // Keep the route future in one place. Passing an already constructed
    // future through the spawn wrapper can retain several copies of its state.
    let worker = start(registration.0.clone());
    tokio::pin!(worker);
    tokio::select! {
        biased;
        () = stop.cancelled() => {
            registration.0.cancel();
            worker.await;
        }
        () = &mut worker => {}
    }
}

pub(super) async fn serve<T, H, F>(
    mut incoming: mpsc::Receiver<T>,
    stop: CancellationToken,
    parent: CancellationToken,
    start: H,
) -> bool
where
    T: Send + 'static,
    H: Fn(T, CancellationToken) -> F + Clone + Send + 'static,
    F: Future<Output = ()> + Send + 'static,
{
    let retiring = CancellationToken::new();
    let mut workers = JoinSet::new();
    let mut clean = true;
    loop {
        tokio::select! {
            biased;
            () = parent.cancelled() => break,
            () = stop.cancelled() => break,
            Some(joined) = workers.join_next(), if !workers.is_empty() => {
                clean &= joined.is_ok();
            }
            item = incoming.recv() => {
                let Some(item) = item else { break };
                let dispatch = start.clone();
                workers.spawn(run_flow(retiring.clone(), move |token| dispatch(item, token)));
            }
        }
    }
    drop(incoming);
    retiring.cancel();
    while let Some(joined) = workers.join_next().await {
        clean &= joined.is_ok();
    }
    clean
}

#[cfg(test)]
mod tests;
