// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Egress TLS Hydra standby pool supervisor:
//! - Opens `1` initial seed connection (with `15s` kernel TCP keepalive before TLS handshake);
//! - Scales up by `+2` replacements upon receiving `FlowStart` (capped at `tlsPoolMax`);
//! - Dynamically converges on hot-reload commit (`watch::Receiver<Arc<EgressGeneration>>`),
//!   immediately closing excess unclaimed standbys when `tlsPoolMax` shrinks, tightening
//!   existing standby deadlines when `tlsStandbyTtlSecs` decreases, and adopting updated
//!   `reconnectIntervalSecs` and `EgressDispatchContext`;
//! - Enforces global `general.limits.maxStreams` (`services.resource_budgets.streams`).

use std::collections::VecDeque;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinSet;
use weneed_nowhere_wire::wire::RegistrationResult;
use weneed_reality_server_flight::CancellationToken;
use weneed_stream_transport::proxy_protocol::InboundEndpointContext;

use super::client::{EgressCarrierClient, EgressGeneration};
use super::super::flow::{Flow, FlowOwner};
use super::super::vector::{EstablishedTlsEgress, TlsVectorCarrier};
use crate::connection_policy::sleep_until_optional;
use crate::native_socks_transport::NativeFrontendReport as _;
use crate::socks_raw_async_session::AsyncRawSocksSessionReport;
use crate::vless_raw_state::{RawCounters, RawSessionFacts};

const MIN_REGISTRATION_BUDGET: Duration = Duration::from_secs(10);
const MIN_CLEAN_STANDBY_ELAPSED: Duration = Duration::from_secs(1);

enum HydraEvent {
    FlowStarted { worker_id: u64 },
    StandbyExpired { worker_id: u64 },
    StandbyShrunk { worker_id: u64 },
    AttemptFailed { worker_id: u64 },
}

pub(super) struct HydraLaunch {
    pub gen_rx: watch::Receiver<Arc<EgressGeneration>>,
    pub counters: Arc<RawCounters>,
    pub shutdown: CancellationToken,
}

struct WorkerLaunch {
    worker_id: u64,
    carrier: Arc<TlsVectorCarrier>,
    gen_rx: watch::Receiver<Arc<EgressGeneration>>,
    counters: Arc<RawCounters>,
    initial_ttl: Duration,
    standby_abort: CancellationToken,
    events_tx: mpsc::UnboundedSender<HydraEvent>,
    shutdown: CancellationToken,
}

fn remove_idle_worker(idle: &mut VecDeque<(u64, CancellationToken)>, worker_id: u64) {
    if let Some(pos) = idle.iter().position(|(id, _)| *id == worker_id) {
        idle.remove(pos);
    }
}

pub(super) async fn run_tls_hydra(mut launch: HydraLaunch) {
    let initial_gen = launch.gen_rx.borrow_and_update().clone();
    let mut current_carrier = match &initial_gen.carrier {
        EgressCarrierClient::Tls(c) => Arc::clone(c),
        #[cfg(feature = "quic")]
        EgressCarrierClient::Quic(_) => return,
    };
    let mut pool_max = usize::try_from(initial_gen.plan.tls_pool_max())
        .unwrap_or(128)
        .max(1);
    let mut standby_ttl = Duration::from_secs(initial_gen.plan.tls_standby_ttl_secs());
    let mut cooldown = Duration::from_secs(initial_gen.plan.reconnect_interval_secs());

    let (events_tx, mut events_rx) = mpsc::unbounded_channel::<HydraEvent>();
    let mut workers = JoinSet::new();
    let mut idle_workers: VecDeque<(u64, CancellationToken)> = VecDeque::new();
    let mut next_worker_id = 0u64;
    let mut cooldown_until: Option<tokio::time::Instant> = None;

    let spawn_standby = |workers: &mut JoinSet<()>,
                         idle: &mut VecDeque<(u64, CancellationToken)>,
                         next_id: &mut u64,
                         cap: usize,
                         ttl: Duration,
                         carrier: &Arc<TlsVectorCarrier>,
                         gen_rx: &watch::Receiver<Arc<EgressGeneration>>| {
        if idle.len() >= cap || launch.shutdown.is_cancelled() {
            return;
        }
        let worker_id = *next_id;
        *next_id = next_id.wrapping_add(1);
        let standby_abort = CancellationToken::new();
        idle.push_back((worker_id, standby_abort.clone()));
        let args = WorkerLaunch {
            worker_id,
            carrier: Arc::clone(carrier),
            gen_rx: gen_rx.clone(),
            counters: Arc::clone(&launch.counters),
            initial_ttl: ttl,
            standby_abort,
            events_tx: events_tx.clone(),
            shutdown: launch.shutdown.clone(),
        };
        workers.spawn(run_single_hydra_worker(args));
    };

    // Start: open 1 seed connection.
    spawn_standby(
        &mut workers,
        &mut idle_workers,
        &mut next_worker_id,
        pool_max,
        standby_ttl,
        &current_carrier,
        &launch.gen_rx,
    );

    loop {
        tokio::select! {
            biased;
            () = launch.shutdown.cancelled() => break,
            Ok(()) = launch.gen_rx.changed() => {
                let next_gen = launch.gen_rx.borrow_and_update().clone();
                pool_max = usize::try_from(next_gen.plan.tls_pool_max())
                    .unwrap_or(128)
                    .max(1);
                standby_ttl = Duration::from_secs(next_gen.plan.tls_standby_ttl_secs());
                cooldown = Duration::from_secs(next_gen.plan.reconnect_interval_secs());
                match &next_gen.carrier {
                    EgressCarrierClient::Tls(next_tls) => {
                        current_carrier = Arc::clone(next_tls);
                    }
                    #[cfg(feature = "quic")]
                    EgressCarrierClient::Quic(_) => {}
                }
                if let Some(existing_cd) = cooldown_until {
                    let tightened = tokio::time::Instant::now() + cooldown;
                    if tightened < existing_cd {
                        cooldown_until = Some(tightened);
                    }
                }
                while idle_workers.len() > pool_max {
                    if let Some((_wid, abort_tok)) = idle_workers.pop_back() {
                        abort_tok.cancel();
                    }
                }
            }
            _ = workers.join_next(), if !workers.is_empty() => {}
            () = sleep_until_optional(cooldown_until) => {
                cooldown_until = None;
                if idle_workers.is_empty() {
                    spawn_standby(
                        &mut workers,
                        &mut idle_workers,
                        &mut next_worker_id,
                        pool_max,
                        standby_ttl,
                        &current_carrier,
                        &launch.gen_rx,
                    );
                }
            }
            maybe_ev = events_rx.recv() => {
                let Some(ev) = maybe_ev else { break };
                match ev {
                    HydraEvent::FlowStarted { worker_id } => {
                        remove_idle_worker(&mut idle_workers, worker_id);
                        cooldown_until = None;
                        let slots = 2usize.min(pool_max.saturating_sub(idle_workers.len()));
                        for _ in 0..slots {
                            spawn_standby(
                                &mut workers,
                                &mut idle_workers,
                                &mut next_worker_id,
                                pool_max,
                                standby_ttl,
                                &current_carrier,
                                &launch.gen_rx,
                            );
                        }
                    }
                    HydraEvent::StandbyExpired { worker_id }
                    | HydraEvent::StandbyShrunk { worker_id } => {
                        remove_idle_worker(&mut idle_workers, worker_id);
                        if idle_workers.is_empty() && cooldown_until.is_none() {
                            spawn_standby(
                                &mut workers,
                                &mut idle_workers,
                                &mut next_worker_id,
                                pool_max,
                                standby_ttl,
                                &current_carrier,
                                &launch.gen_rx,
                            );
                        }
                    }
                    HydraEvent::AttemptFailed { worker_id } => {
                        remove_idle_worker(&mut idle_workers, worker_id);
                        if idle_workers.is_empty() && cooldown_until.is_none() {
                            cooldown_until = Some(tokio::time::Instant::now() + cooldown);
                        }
                    }
                }
            }
        }
    }

    for (_wid, abort_tok) in idle_workers {
        abort_tok.cancel();
    }
    while workers.join_next().await.is_some() {}
}

async fn run_single_hydra_worker(mut args: WorkerLaunch) {
    let dial_budget = args
        .carrier
        .handshake_timeout()
        .max(MIN_REGISTRATION_BUDGET);
    let dial_deadline = Instant::now() + dial_budget;
    let facts = Arc::new(RawSessionFacts::new());

    let dial_cancel = CancellationToken::new();
    let cancel_bg = dial_cancel.clone();
    let shutdown_bg = args.shutdown.clone();
    let shrink_bg = args.standby_abort.clone();
    let dial_watch = tokio::spawn(async move {
        tokio::select! {
            () = shutdown_bg.cancelled() => cancel_bg.cancel(),
            () = shrink_bg.cancelled() => cancel_bg.cancel(),
        }
    });

    let reg_outcome = args
        .carrier
        .dial_egress_registration(dial_deadline, &dial_cancel, &facts, &args.counters)
        .await;
    dial_watch.abort();

    if args.standby_abort.is_cancelled() {
        if let Ok((_, Some(mut est))) = reg_outcome {
            drop(est.stream.shutdown().await);
        }
        drop(args.events_tx.send(HydraEvent::StandbyShrunk {
            worker_id: args.worker_id,
        }));
        return;
    }

    let Ok((
        RegistrationResult::Accepted,
        Some(EstablishedTlsEgress {
            mut stream,
            lease,
            permit,
            local_addr,
            peer_addr,
        }),
    )) = reg_outcome
    else {
        if !args.shutdown.is_cancelled() {
            drop(args.events_tx.send(HydraEvent::AttemptFailed {
                worker_id: args.worker_id,
            }));
        }
        return;
    };

    let accepted_at = Instant::now();
    let mut standby_deadline = accepted_at + args.initial_ttl;
    let latest_ttl = Duration::from_secs(args.gen_rx.borrow().plan.tls_standby_ttl_secs());
    if accepted_at + latest_ttl < standby_deadline {
        standby_deadline = accepted_at + latest_ttl;
    }
    let mut first_byte = [0u8; 1];

    let standby_outcome = loop {
        tokio::select! {
            biased;
            () = args.shutdown.cancelled() => {
                drop(stream.shutdown().await);
                return;
            }
            () = args.standby_abort.cancelled() => {
                drop(stream.shutdown().await);
                drop(args.events_tx.send(HydraEvent::StandbyShrunk {
                    worker_id: args.worker_id,
                }));
                return;
            }
            () = lease.cancelled() => {
                drop(args.events_tx.send(HydraEvent::AttemptFailed {
                    worker_id: args.worker_id,
                }));
                return;
            }
            Ok(()) = args.gen_rx.changed() => {
                let updated_ttl = Duration::from_secs(
                    args.gen_rx.borrow_and_update().plan.tls_standby_ttl_secs(),
                );
                let candidate_deadline = accepted_at + updated_ttl;
                if candidate_deadline < standby_deadline {
                    standby_deadline = candidate_deadline;
                }
            }
            () = tokio::time::sleep_until(standby_deadline.into()) => {
                drop(stream.shutdown().await);
                drop(args.events_tx.send(HydraEvent::StandbyExpired {
                    worker_id: args.worker_id,
                }));
                return;
            }
            res = stream.read(&mut first_byte) => break res,
        }
    };

    match standby_outcome {
        Ok(0) => {
            let ev = if accepted_at.elapsed() >= MIN_CLEAN_STANDBY_ELAPSED {
                HydraEvent::StandbyExpired {
                    worker_id: args.worker_id,
                }
            } else {
                HydraEvent::AttemptFailed {
                    worker_id: args.worker_id,
                }
            };
            drop(args.events_tx.send(ev));
            return;
        }
        Err(_) => {
            drop(args.events_tx.send(HydraEvent::AttemptFailed {
                worker_id: args.worker_id,
            }));
            return;
        }
        Ok(_) => {}
    }

    // No lease for idle standbys. Take one before announcing a claimed flow.
    let Some((dispatch_ctx, _work)) = args.gen_rx.borrow().claim() else {
        // The first byte consumed a standby even if the admission fence won.
        // Release the slot so a rolled-back handoff can replenish the seed.
        drop(args.events_tx.send(HydraEvent::AttemptFailed {
            worker_id: args.worker_id,
        }));
        return;
    };
    drop(args.events_tx.send(HydraEvent::FlowStarted {
        worker_id: args.worker_id,
    }));
    let _permit = permit;
    let now = Instant::now();
    let Some(flow_deadline) = now.checked_add(dispatch_ctx.services.establishment_timeout) else {
        return;
    };

    let flow_cancel = CancellationToken::new();
    let cancel_for_flow = flow_cancel.clone();
    let stop_watch = args.shutdown.clone();
    let lease_watch = lease.clone();
    let cancel_task = tokio::spawn(async move {
        tokio::select! {
            () = stop_watch.cancelled() => cancel_for_flow.cancel(),
            () = lease_watch.cancelled() => cancel_for_flow.cancel(),
        }
    });

    let endpoint =
        InboundEndpointContext::direct_tcp(local_addr, peer_addr).without_physical_socket_options();
    let registration = dispatch_ctx.services.registry.register();
    let (read, write) = tokio::io::split(stream);
    let flow = Flow {
        owner: FlowOwner::Egress(&dispatch_ctx),
        services: &dispatch_ctx.services,
        endpoint,
        streams: &dispatch_ctx.services.resource_budgets.streams,
        observer: &registration,
        cancel: &flow_cancel,
        admitted_at: now,
        deadline: flow_deadline,
    };
    let mut report = AsyncRawSocksSessionReport::new_report();
    if flow
        .run(
            read,
            write,
            Some(first_byte[0]),
            None,
            #[cfg(all(feature = "quic", feature = "udp-relay"))]
            None,
            &mut report,
        )
        .await
        .outcome
        .is_err()
    {
        // A reverse worker owns only this connection. It publishes no Portal receipt.
    }
    cancel_task.abort();
}
