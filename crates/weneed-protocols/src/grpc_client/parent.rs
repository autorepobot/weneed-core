// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::future::poll_fn;
use std::io;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::Instant;

use tokio::sync::{Notify, Semaphore};
use tokio::task::JoinHandle;

use super::{Attempt, CounterValues, Parent, PoolInner, publish_failure};
use weneed_stream_transport::grpc_activity::{H2ActivityIo, H2Keepalive, H2ReadRole, KeepaliveError, KeepaliveEvent};

#[cfg(test)]
async fn wait_after_candidate_for_test(weak: &Weak<PoolInner>) {
    let gate = weak.upgrade().and_then(|inner| {
        inner
            .admission_probe
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take_if(|(expected, _, _)| *expected == super::NetworkAdmissionStage::AfterCandidate)
    });
    if let Some((stage, reached, release)) = gate {
        let _ = reached.send(stage);
        let _ = release.await;
    }
}
struct PhysicalConnection(Arc<CounterValues>);
impl Drop for PhysicalConnection {
    fn drop(&mut self) {
        self.0.physical.fetch_sub(1, Ordering::AcqRel);
    }
}

struct TaskFinished {
    counters: Arc<CounterValues>,
    attempt: Arc<Attempt>,
}
impl Drop for TaskFinished {
    fn drop(&mut self) {
        if !self.attempt.completed.load(Ordering::Acquire) {
            publish_failure(
                &self.attempt,
                io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    "gRPC parent task exited before establishment completed",
                ),
            );
        }
        self.counters.finished.fetch_add(1, Ordering::AcqRel);
    }
}

#[allow(
    clippy::too_many_lines,
    reason = "One parent task keeps establishment guards, publication, H2 driving and cancellation in the same ownership scope"
)]
pub(super) fn spawn(
    weak: Weak<PoolInner>,
    counters: Arc<CounterValues>,
    attempt: Arc<Attempt>,
    deadline: Instant,
) -> JoinHandle<()> {
    let finished = TaskFinished {
        counters: Arc::clone(&counters),
        attempt: Arc::clone(&attempt),
    };
    tokio::spawn(async move {
        let _finished = finished;
        let Some(inner) = weak.upgrade() else {
            return;
        };
        let stop = inner.stop.clone();
        let options = inner.options.clone();
        let policy = inner.policy();
        let connector = Arc::clone(&inner.connector);
        let slots = inner.physical_slots();
        let authority = inner.authority.clone();
        drop(inner);
        let setup = async {
            let slot = slots
                .acquire_owned()
                .await
                .map_err(|_| io::Error::from(io::ErrorKind::ConnectionAborted))?;
            let (mut io, facts) = connector(deadline, attempt.cancellation.clone()).await?;
            let deferred = io.tcp_open_receipt();
            if let (Some(authority), Some(scope)) = (&authority, attempt.scope) {
                authority
                    .publish_resolution(scope, ())
                    .map_err(|error| io::Error::new(io::ErrorKind::ConnectionAborted, error))?;
            }
            let network_lease = match &authority {
                Some(_) => Some(io.network_lease().cloned().ok_or_else(|| {
                    io::Error::other("network-scoped parent connector returned no path lease")
                })?),
                None => None,
            };
            let tls_guard = io
                .effective_tls_session_guard()
                .or_else(|| facts.tls_session_guard());
            let count = counters.physical.fetch_add(1, Ordering::AcqRel) + 1;
            counters.physical_peak.fetch_max(count, Ordering::AcqRel);
            let physical = PhysicalConnection(Arc::clone(&counters));
            let outer_plaintext =
                weneed_platform_net::RecordPlaintextBudget::effective_max_plaintext(&io);
            let max_h2_send_frame =
                crate::h2_receive_windows::h2_aligned_data_payload(outer_plaintext);
            let (io, activity) = H2ActivityIo::new(io, H2ReadRole::Client);
            let mut builder = h2::client::Builder::new();
            builder
                .initial_window_size(options.window)
                .initial_connection_window_size(
                    crate::h2_receive_windows::client_connection_window_for_stream_window(
                        options.window,
                    ),
                )
                .enable_push(false)
                .max_send_buffer_size(32 * 1024)
                .max_concurrent_streams(0);
            if let Some(cap) =
                crate::h2_receive_windows::h2_max_send_frame_for_record_budget(outer_plaintext)
            {
                builder.max_send_frame_size(cap);
            }
            let (sender, mut connection) = builder.handshake(io).await.map_err(io::Error::other)?;
            if let Some(receipt) = deferred {
                receipt.confirm(&mut connection).await?;
            }
            let ping = connection
                .ping_pong()
                .ok_or_else(|| io::Error::other("gRPC parent PING owner missing"))?;
            let keepalive =
                H2Keepalive::new(ping, activity, options.keepalive, options.ping_timeout)?;
            if let (Some(authority), Some(lease)) = (&authority, &network_lease) {
                authority
                    .publish_candidate(lease)
                    .map_err(|error| io::Error::new(io::ErrorKind::ConnectionAborted, error))?;
            }
            Ok::<_, io::Error>((
                slot,
                physical,
                sender,
                connection,
                facts,
                keepalive,
                network_lease,
                tls_guard,
                max_h2_send_frame,
            ))
        };
        let setup = tokio::select! {biased;
            ()=stop.cancelled()=>Err(io::ErrorKind::ConnectionAborted.into()),
            ()=attempt.cancellation.cancelled()=>Err(io::ErrorKind::ConnectionAborted.into()),
            ()=tokio::time::sleep_until(deadline.into())=>Err(io::ErrorKind::TimedOut.into()),
            result=setup=>result,
        };
        let (
            _slot,
            _physical,
            sender,
            mut connection,
            facts,
            mut keepalive,
            network_lease,
            tls_guard,
            max_h2_send_frame,
        ) = match setup {
                Ok(value) => value,
                Err(error) => {
                    counters.errors.fetch_add(1, Ordering::AcqRel);
                    if let Some(inner) = weak.upgrade() {
                        let mut state = inner
                            .state
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        if state
                            .connecting
                            .as_ref()
                            .is_some_and(|current| Arc::ptr_eq(current, &attempt))
                        {
                            state.connecting = None;
                        }
                    }
                    publish_failure(&attempt, error);
                    return;
                }
            };
        if let (Some(authority), Some(lease)) = (&authority, &network_lease)
            && let Err(error) = authority.publish_candidate(lease)
        {
            publish_failure(
                &attempt,
                io::Error::new(io::ErrorKind::ConnectionAborted, error),
            );
            return;
        }
        #[cfg(test)]
        wait_after_candidate_for_test(&weak).await;
        let generation = counters.connections.fetch_add(1, Ordering::AcqRel) + 1;
        let parent = Arc::new(Parent {
            generation,
            facts,
            sender,
            accepting: AtomicBool::new(true),
            permits: Arc::new(Semaphore::new(policy.max_streams_per_connection)),
            active: AtomicUsize::new(0),
            reservations: AtomicUsize::new(0),
            idle_since: Mutex::new(Instant::now()),
            changed: Notify::new(),
            counters: Arc::clone(&counters),
            network_lease,
            tls_guard,
            max_h2_send_frame,
        });
        if let Some(inner) = weak.upgrade() {
            let mut state = inner
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let attempt_is_current = state
                .connecting
                .as_ref()
                .is_some_and(|current| Arc::ptr_eq(current, &attempt));
            state
                .parents
                .retain(|existing| existing.accepting.load(Ordering::Acquire));
            if state.closed
                || attempt.cancellation.is_cancelled()
                || state.parents.len() >= inner.max_active_parents()
                || !attempt_is_current
            {
                publish_failure(&attempt, io::ErrorKind::ConnectionAborted.into());
                return;
            }
            state.parents.push(Arc::clone(&parent));
            if state
                .connecting
                .as_ref()
                .is_some_and(|current| Arc::ptr_eq(current, &attempt))
            {
                state.connecting = None;
            }
            *attempt
                .result
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(Ok(Arc::clone(&parent)));
            attempt.completed.store(true, Ordering::Release);
            attempt.changed.notify_waiters();
        } else {
            publish_failure(&attempt, io::ErrorKind::ConnectionAborted.into());
            return;
        }
        let driver = async {
            let result = (&mut connection).await;
            if result.is_err() {
                counters.errors.fetch_add(1, Ordering::AcqRel);
            }
        };
        let housekeeping = async {
            loop {
                let tls_stale = parent
                    .tls_guard
                    .as_ref()
                    .is_some_and(weneed_tls_certs::raw_tls_config::ClientTlsSessionGuard::is_stale);
                let path_rejected = matches!(
                    (&authority, &parent.network_lease),
                    (Some(authority), Some(lease)) if authority.admit_follow_default(lease).is_err()
                );
                if tls_stale || path_rejected {
                    parent.accepting.store(false, Ordering::Release);
                    parent.permits.close();
                    parent.changed.notify_waiters();
                }
                let changed = parent.changed.notified();
                tokio::pin!(changed);
                changed.as_mut().enable();
                let idle = parent.reservations.load(Ordering::Acquire) == 0;
                if idle && !parent.accepting.load(Ordering::Acquire) {
                    break;
                }
                let idle_at = idle.then(|| {
                    *parent
                        .idle_since
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        + policy.idle_retention
                });
                tokio::select! {biased;
                    ()=stop.cancelled()=>break,
                    ()=wait_path_reset(parent.network_lease.clone())=>break,
                    ()=&mut changed=>{},
                    ()=wait(idle_at)=>{
                        if parent.reservations.load(Ordering::Acquire)==0 {break;}
                    }
                    event=poll_fn(|cx| keepalive.poll_event(cx,
                        parent.active.load(Ordering::Acquire)>0 || options.ping_without_stream))=>{
                        match event {
                            Ok(KeepaliveEvent::PingSent)=>{counters.pings_sent.fetch_add(1,Ordering::AcqRel);}
                            Ok(KeepaliveEvent::PingAcknowledged)=>{counters.pings_acknowledged.fetch_add(1,Ordering::AcqRel);}
                            Ok(KeepaliveEvent::ReadProgress{frames,..})=>{
                                counters.read_progress_frames.fetch_add(usize::try_from(frames).unwrap_or(usize::MAX),Ordering::AcqRel);
                            }
                            Ok(KeepaliveEvent::HealthCheckWithPendingPing)=>{counters.retained_probe_checks.fetch_add(1,Ordering::AcqRel);}
                            Ok(KeepaliveEvent::Dormant)=>{}
                            Err(error)=>{
                                if matches!(error,KeepaliveError::HealthTimeout){counters.keepalive_health_timeouts.fetch_add(1,Ordering::AcqRel);}
                                counters.errors.fetch_add(1,Ordering::AcqRel);
                                break;
                            }
                        }
                    }
                }
            }
        };
        tokio::pin!(driver, housekeeping);
        tokio::select! {biased;()=stop.cancelled()=>{},()=&mut driver=>{},()=&mut housekeeping=>{}}
        parent.accepting.store(false, Ordering::Release);
        parent.permits.close();
        parent.changed.notify_waiters();
        // Dropping the h2 driver retires precisely this generation. All stream
        // owners observe the actual connection error; nothing is replayed.
    })
}
async fn wait(deadline: Option<Instant>) {
    match deadline {
        Some(at) => tokio::time::sleep_until(at.into()).await,
        None => std::future::pending().await,
    }
}

async fn wait_path_reset(lease: Option<crate::PathLease>) {
    match lease {
        Some(lease) => {
            lease
                .cancelled_by(crate::NetworkOwnerKind::GrpcParent)
                .await;
        }
        None => std::future::pending().await,
    }
}
