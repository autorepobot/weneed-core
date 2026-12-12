// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! H3 lifecycle observations retained independently of a consumed endpoint.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::sync::watch;
use weneed_h3_transport::error::H3Error;
use weneed_h3_transport::server::H3ResponseFinishPhase;
use weneed_h3_transport::task_runtime::{LiveCounts, Snapshot};

use super::H3RequestObservation;

/// One measured terminal phase. An unfinished phase has no elapsed/result value.
#[derive(Clone, Debug)]
pub struct H3LifecycleStage {
    started: Instant,
    pub connection_id: Option<usize>,
    pub name: &'static str,
    pub elapsed: Option<Duration>,
    pub succeeded: Option<bool>,
}

/// Admission work is separate from normal endpoint terminal phases. In
/// particular, cancelling an idle accept is not a failed terminal stage.
#[derive(Clone, Debug)]
pub struct H3AdmissionObservation {
    started: Instant,
    pub admission_id: usize,
    pub name: &'static str,
    pub remote_address: Option<std::net::SocketAddr>,
    pub connection_id: Option<usize>,
    pub elapsed: Option<Duration>,
    pub succeeded: Option<bool>,
    pub cancelled: bool,
    pub error: Option<String>,
}

#[derive(Clone, Debug)]
pub struct H3ConnectionCloseObservation {
    pub connection_id: usize,
    pub rtt: Duration,
    pub close_deadline_remaining: Option<Duration>,
    pub close_reason: Option<String>,
    pub h3_shutdown_error: Option<String>,
}

/// Ownership scope of an observed request failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum H3RequestFailureScope {
    /// Retain the request failure and retire its stream without closing siblings.
    Request,
    /// Fail this connection's work and continue accepting independent connections.
    Connection,
    /// A local construction/invariant failure requires endpoint failure cleanup.
    Endpoint,
}

/// The operation which returned the error, independent of its FIN subphase.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum H3RequestOperation {
    RequestBody,
    ResponseBuild,
    ResponseHeaders,
    ResponseData,
    ResponseFinish,
    ResponseStop,
}

/// A failed request remains readable after its connection and endpoint are gone.
/// Error objects and metadata do not retain transport owners or packet bodies.
#[derive(Clone, Debug)]
pub struct H3RequestFailureObservation {
    pub request: H3RequestObservation,
    pub operation: H3RequestOperation,
    pub finish_phase: H3ResponseFinishPhase,
    pub scope: H3RequestFailureScope,
    pub elapsed: Duration,
    pub error: Arc<H3Error>,
}

/// Progress remains inspectable after endpoint shutdown returns an error.
#[derive(Clone, Debug)]
pub struct H3ServerLifecycleSnapshot {
    pub transport: Snapshot,
    /// Maxima observed at admission and task completion, rather than OS sampling.
    pub peak_transport: Snapshot,
    pub accepted_connections: usize,
    pub accepted_requests: usize,
    pub completed_connections: usize,
    pub completed_requests: usize,
    /// Request work failures; these are not successful delivery or ACK counts.
    pub failed_requests: usize,
    /// Connections whose request work required isolated failure closure.
    pub failed_connections: usize,
    pub request_failures: Vec<Arc<H3RequestFailureObservation>>,
    pub request_failures_dropped: usize,
    pub observations_dropped: usize,
    /// Present only after the registry terminal phase has been observed.
    pub live_sessions: Option<usize>,
    pub shutdown_elapsed: Option<Duration>,
    pub stages: Vec<H3LifecycleStage>,
    pub stages_dropped: usize,
    pub admission_stages: Vec<H3AdmissionObservation>,
    pub admission_stages_dropped: usize,
    pub pending_admissions: usize,
    pub peak_pending_admissions: usize,
    /// Quinn increments this when accepting an Incoming, before TLS completes.
    pub endpoint_accepted_handshakes: Option<u64>,
    pub connection_closes: Vec<H3ConnectionCloseObservation>,
    pub connection_closes_dropped: usize,
    pub udp_receive_buffer_before: Option<usize>,
    pub udp_receive_buffer_requested: Option<usize>,
    pub udp_receive_buffer_actual: Option<usize>,
    pub udp_receive_buffer_error: Option<String>,
    pub quic_connections_before_idle: Option<usize>,
    pub quic_connections_after_idle: Option<usize>,
    pub max_connection_rtt: Option<Duration>,
    pub peer_close_frames_observed: usize,
    pub observed_closed_connections: usize,
    pub close_deadline_coverage_complete: bool,
    pub idle_wait_budget: Option<Duration>,
    max_close_deadline: Option<Instant>,
    protocol_deadline: Option<Instant>,
}

impl Default for H3ServerLifecycleSnapshot {
    fn default() -> Self {
        Self {
            transport: Snapshot::ZERO,
            peak_transport: Snapshot::ZERO,
            accepted_connections: 0,
            accepted_requests: 0,
            completed_connections: 0,
            completed_requests: 0,
            failed_requests: 0,
            failed_connections: 0,
            request_failures: Vec::new(),
            request_failures_dropped: 0,
            observations_dropped: 0,
            live_sessions: None,
            shutdown_elapsed: None,
            stages: Vec::new(),
            stages_dropped: 0,
            admission_stages: Vec::new(),
            admission_stages_dropped: 0,
            pending_admissions: 0,
            peak_pending_admissions: 0,
            endpoint_accepted_handshakes: None,
            connection_closes: Vec::new(),
            connection_closes_dropped: 0,
            udp_receive_buffer_before: None,
            udp_receive_buffer_requested: None,
            udp_receive_buffer_actual: None,
            udp_receive_buffer_error: None,
            quic_connections_before_idle: None,
            quic_connections_after_idle: None,
            max_connection_rtt: None,
            peer_close_frames_observed: 0,
            observed_closed_connections: 0,
            close_deadline_coverage_complete: false,
            idle_wait_budget: None,
            max_close_deadline: None,
            protocol_deadline: None,
        }
    }
}

/// Cloneable, read-only public view of the endpoint's owned work and observations.
#[derive(Clone)]
pub struct XhttpH3PacketEndpointObserver {
    counts: Arc<LiveCounts>,
    state: Arc<watch::Sender<H3ServerLifecycleSnapshot>>,
    observations: Arc<Mutex<Vec<H3RequestObservation>>>,
}

impl XhttpH3PacketEndpointObserver {
    pub fn new(
        counts: Arc<LiveCounts>,
        observations: Arc<Mutex<Vec<H3RequestObservation>>>,
    ) -> Self {
        let (state, _) = watch::channel(H3ServerLifecycleSnapshot::default());
        Self {
            counts,
            state: Arc::new(state),
            observations,
        }
    }

    #[must_use]
    pub fn snapshot(&self) -> H3ServerLifecycleSnapshot {
        let mut snapshot = self.state.borrow().clone();
        snapshot.transport = self.counts.snapshot();
        snapshot
    }

    #[must_use]
    pub fn observations(&self) -> Vec<H3RequestObservation> {
        self.observations_since(0)
    }

    /// Copies retained observations starting at a journal cursor. The cursor is
    /// a position in the retained history, not a request's `request_index`.
    /// Advance it by the number of entries successfully consumed. A cursor at
    /// or beyond the current end returns an empty snapshot, without discarding
    /// history or changing the observation cap and dropped-record accounting.
    #[must_use]
    pub fn observations_since(&self, cursor: usize) -> Vec<H3RequestObservation> {
        let observations = self
            .observations
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        observations.get(cursor..).unwrap_or(&[]).to_vec()
    }

    /// Waits on lifecycle notifications, without closing the QUIC connection.
    pub async fn wait_completed_requests(&self, minimum: usize) {
        let mut changes = self.state.subscribe();
        loop {
            if changes.borrow_and_update().completed_requests >= minimum {
                return;
            }
            if changes.changed().await.is_err() {
                return;
            }
        }
    }

    #[must_use]
    pub fn counts(&self) -> Arc<LiveCounts> {
        Arc::clone(&self.counts)
    }

    pub(super) fn udp_receive_buffer(
        &self,
        before: Option<usize>,
        requested: usize,
        actual: Option<usize>,
        error: Option<String>,
    ) {
        self.state.send_modify(|state| {
            state.udp_receive_buffer_before = before;
            state.udp_receive_buffer_requested = Some(requested);
            state.udp_receive_buffer_actual = actual;
            state.udp_receive_buffer_error = error;
        });
    }

    /// Waits for the server to own a particular peer's incomplete handshake.
    #[cfg(any(test, feature = "test-support"))]
    pub async fn wait_pending_handshake(&self, remote: std::net::SocketAddr) -> usize {
        let mut changes = self.state.subscribe();
        loop {
            if let Some(stage) = changes
                .borrow_and_update()
                .admission_stages
                .iter()
                .find(|stage| {
                    stage.name == "quic_handshake"
                        && stage.remote_address == Some(remote)
                        && stage.elapsed.is_none()
                })
            {
                return stage.admission_id;
            }
            if changes.changed().await.is_err() {
                return usize::MAX;
            }
        }
    }

    pub(super) fn admission_progress(
        &self,
        admission_id: usize,
        progress: weneed_h3_transport::server::H3AdmissionProgress,
        accepted_handshakes: u64,
    ) {
        self.update(|state| {
            state.endpoint_accepted_handshakes = Some(accepted_handshakes);
            match progress.result {
                None => {
                    if state.admission_stages.len() == 4096 {
                        state.admission_stages_dropped += 1;
                        return;
                    }
                    state.admission_stages.push(H3AdmissionObservation {
                        started: Instant::now(),
                        admission_id,
                        name: progress.stage,
                        remote_address: progress.remote_address,
                        connection_id: progress.connection_id,
                        elapsed: None,
                        succeeded: None,
                        cancelled: false,
                        error: None,
                    });
                }
                Some(result) => {
                    if let Some(stage) = state.admission_stages.iter_mut().rfind(|stage| {
                        stage.admission_id == admission_id
                            && stage.name == progress.stage
                            && stage.elapsed.is_none()
                    }) {
                        stage.elapsed = Some(stage.started.elapsed());
                        stage.succeeded = Some(result.is_ok());
                        stage.error = result.err();
                    }
                }
            }
        });
    }

    pub(super) fn admission_cancelled(&self, admission_id: usize, accepted_handshakes: u64) {
        self.update(|state| {
            state.endpoint_accepted_handshakes = Some(accepted_handshakes);
            for stage in &mut state.admission_stages {
                if stage.admission_id == admission_id && stage.elapsed.is_none() {
                    stage.elapsed = Some(stage.started.elapsed());
                    stage.cancelled = true;
                }
            }
        });
    }

    pub(super) fn admission_task_started(&self) {
        self.update(|state| {
            state.pending_admissions += 1;
            state.peak_pending_admissions =
                state.peak_pending_admissions.max(state.pending_admissions);
        });
    }

    pub(super) fn admission_task_finished(&self, admission_id: usize, accepted_handshakes: u64) {
        self.update(|state| {
            state.pending_admissions -= 1;
            state.endpoint_accepted_handshakes = Some(accepted_handshakes);
            // A cancelled or panicking owner drops its phase future before this
            // guard, so an unfinished phase cannot remain falsely pending.
            for stage in &mut state.admission_stages {
                if stage.admission_id == admission_id && stage.elapsed.is_none() {
                    stage.elapsed = Some(stage.started.elapsed());
                    stage.cancelled = true;
                }
            }
        });
    }

    #[cfg(any(test, feature = "test-support"))]
    pub async fn wait_no_pending_admissions(&self) {
        let mut changes = self.state.subscribe();
        loop {
            if changes.borrow_and_update().pending_admissions == 0 {
                return;
            }
            if changes.changed().await.is_err() {
                return;
            }
        }
    }

    pub(super) fn accepted_handshakes(&self, accepted: u64) {
        self.update(|state| state.endpoint_accepted_handshakes = Some(accepted));
    }

    pub(super) fn connection_close_detail(
        &self,
        connection_id: usize,
        rtt: Duration,
        close_deadline_remaining: Option<Duration>,
        close_reason: Option<String>,
        h3_shutdown_error: Option<String>,
    ) {
        self.update(|state| {
            if state.connection_closes.len() == 4096 {
                state.connection_closes_dropped += 1;
                return;
            }
            state.connection_closes.push(H3ConnectionCloseObservation {
                connection_id,
                rtt,
                close_deadline_remaining,
                close_reason,
                h3_shutdown_error,
            });
        });
    }

    pub(super) fn begin_shutdown(&self, deadline: Instant) {
        let protocol = deadline
            .checked_sub(weneed_h3_transport::task_runtime::TASK_DRAIN_TIMEOUT)
            .unwrap_or_else(Instant::now);
        self.begin_protocol_shutdown(protocol);
    }

    pub(super) fn begin_protocol_shutdown(&self, deadline: Instant) {
        self.update(|state| state.protocol_deadline = Some(deadline));
        self.start_stage("stop_accept", None);
    }

    pub(super) fn protocol_deadline(&self) -> Option<Instant> {
        self.state.borrow().protocol_deadline
    }

    pub(super) fn close_deadline(&self) -> Option<Instant> {
        self.state.borrow().max_close_deadline
    }

    pub(super) fn idle_budget(&self, complete: bool, deadline: Instant) {
        self.update(|state| {
            state.close_deadline_coverage_complete = complete;
            state.idle_wait_budget = Some(deadline.saturating_duration_since(Instant::now()));
        });
    }

    /// Includes requests still resolving a partial HTTP head.
    pub async fn wait_live_requests(&self, minimum: usize) {
        let mut changes = self.state.subscribe();
        loop {
            if changes.borrow_and_update().transport.requests >= minimum {
                return;
            }
            if changes.changed().await.is_err() {
                return;
            }
        }
    }

    pub(super) fn observation_store(&self) -> Arc<Mutex<Vec<H3RequestObservation>>> {
        Arc::clone(&self.observations)
    }

    fn update(&self, update: impl FnOnce(&mut H3ServerLifecycleSnapshot)) {
        let live = self.counts.snapshot();
        self.state.send_modify(|state| {
            state.transport = live;
            let peak = &mut state.peak_transport;
            peak.endpoints = peak.endpoints.max(live.endpoints);
            peak.connections = peak.connections.max(live.connections);
            peak.requests = peak.requests.max(live.requests);
            peak.tasks = peak.tasks.max(live.tasks);
            peak.listeners = peak.listeners.max(live.listeners);
            update(state);
        });
    }

    pub(super) fn accepted_connection(&self) {
        self.update(|state| state.accepted_connections += 1);
    }

    pub(super) fn accepted_request(&self) {
        self.update(|state| state.accepted_requests += 1);
    }

    pub(super) fn request_resolver_started(&self) {
        self.update(|_| {});
    }

    pub(super) fn completed_connection(&self) {
        self.update(|state| state.completed_connections += 1);
    }

    pub(super) fn completed_request(&self) {
        self.update(|state| state.completed_requests += 1);
    }

    pub(super) fn request_failed(&self, failure: Arc<H3RequestFailureObservation>) {
        self.update(|state| {
            state.failed_requests += 1;
            if state.request_failures.len() < super::OBSERVATION_CAP {
                state.request_failures.push(failure);
            } else {
                state.request_failures_dropped += 1;
            }
        });
    }

    pub(super) fn connection_failed(&self) {
        self.update(|state| state.failed_connections += 1);
    }

    pub(super) fn dropped_observation(&self) {
        self.update(|state| state.observations_dropped += 1);
    }

    pub(super) fn start_stage(&self, name: &'static str, connection_id: Option<usize>) {
        self.update(|state| {
            if state.stages.len() == 4096 {
                state.stages_dropped += 1;
                return;
            }
            state.stages.push(H3LifecycleStage {
                started: Instant::now(),
                connection_id,
                name,
                elapsed: None,
                succeeded: None,
            });
        });
    }

    pub(super) fn internal_connections(&self, before: bool, connections: usize) {
        self.update(|state| {
            if before {
                state.quic_connections_before_idle = Some(connections);
            } else {
                state.quic_connections_after_idle = Some(connections);
            }
        });
    }

    pub(super) fn connection_close_stats(
        &self,
        rtt: Duration,
        peer_closed: bool,
        closed: bool,
        deadline: Option<Instant>,
    ) {
        self.update(|state| {
            state.max_connection_rtt = Some(state.max_connection_rtt.unwrap_or_default().max(rtt));
            state.peer_close_frames_observed += usize::from(peer_closed);
            state.observed_closed_connections += usize::from(closed);
            if let Some(deadline) = deadline {
                state.max_close_deadline = Some(
                    state
                        .max_close_deadline
                        .map_or(deadline, |old| old.max(deadline)),
                );
            }
        });
    }

    pub(super) fn finish_stage(
        &self,
        name: &'static str,
        connection_id: Option<usize>,
        succeeded: bool,
    ) {
        self.update(|state| {
            if let Some(stage) = state.stages.iter_mut().rfind(|stage| {
                stage.name == name
                    && stage.connection_id == connection_id
                    && stage.elapsed.is_none()
            }) {
                stage.elapsed = Some(stage.started.elapsed());
                stage.succeeded = Some(succeeded);
            }
        });
    }

    pub(super) fn terminal(&self, live_sessions: usize) {
        self.update(|state| {
            state.live_sessions = Some(live_sessions);
            state.shutdown_elapsed = state
                .stages
                .iter()
                .find(|stage| stage.name == "stop_accept")
                .map(|stage| stage.started.elapsed());
        });
    }
}

#[cfg(test)]
mod observation_snapshot_tests {
    use super::*;

    fn observation(index: usize) -> H3RequestObservation {
        H3RequestObservation {
            // Retention order and endpoint-local request identity need not
            // coincide: accepted request tasks can begin in a different order.
            request_index: index * 7 + 2,
            connection_generation: 3,
            connection_id: 4,
            remote_address: ([127, 0, 0, 1], 12345).into(),
            stream_id: 8,
            session_id: Some(format!("session-{index}")),
            sequence: Some(index.to_string()),
            role: "packet",
            method: "POST".to_owned(),
            uri: format!("/xhttp/session-{index}/{index}"),
            sequence_present: true,
        }
    }

    fn observer(records: Vec<H3RequestObservation>) -> XhttpH3PacketEndpointObserver {
        XhttpH3PacketEndpointObserver::new(
            Arc::new(LiveCounts::default()),
            Arc::new(Mutex::new(records)),
        )
    }

    #[test]
    fn incremental_snapshot_cursor_boundaries_match_full_history() {
        let empty = observer(Vec::new());
        for cursor in [0, 1, usize::MAX] {
            assert_eq!(empty.observations_since(cursor), [] as [crate::xhttp_h3_server::H3RequestObservation; 0]);
        }
        let expected: Vec<_> = (0..3).map(observation).collect();
        let observer = observer(expected.clone());
        assert_eq!(observer.observations_since(0), observer.observations());
        assert_eq!(observer.observations_since(1), expected[1..]);
        assert_eq!(observer.observations_since(2), expected[2..]);
        for cursor in [3, 4, usize::MAX] {
            assert_eq!(observer.observations_since(cursor), [] as [crate::xhttp_h3_server::H3RequestObservation; 0]);
        }
        assert_eq!(observer.observations(), expected);
    }

    #[test]
    fn incremental_journal_matches_full_snapshot_across_appends() {
        let observer = observer(Vec::new());
        let mut journal = Vec::new();
        let mut cursor = 0;
        for batch_end in [2, 3, 7, 10] {
            {
                let mut records = observer.observations.lock().expect("observation store");
                let start = records.len();
                records.extend((start..batch_end).map(observation));
            }
            let batch = observer.observations_since(cursor);
            cursor += batch.len();
            journal.extend(batch);
            assert_eq!(journal, observer.observations());
            assert_eq!(cursor, batch_end);
            assert_eq!(observer.observations_since(cursor), [] as [crate::xhttp_h3_server::H3RequestObservation; 0]);
        }
    }

    #[test]
    fn incremental_snapshots_own_their_strings_and_leave_history_intact() {
        let observer = observer((0..3).map(observation).collect());
        let mut first = observer.observations_since(1);
        let second = observer.observations_since(1);
        first[0].uri.push_str("/local-change");
        first[0]
            .session_id
            .as_mut()
            .expect("fixture session")
            .push_str("-local-change");
        assert_ne!(first[0], second[0]);
        assert_eq!(second[0], observation(1));
        assert_eq!(observer.observations_since(1), second);

        observer
            .observations
            .lock()
            .expect("observation store")
            .push(observation(3));
        assert_eq!(second, [observation(1), observation(2)]);
        assert_eq!(observer.observations_since(3), [observation(3)]);
        drop(observer);
        assert_eq!(second, [observation(1), observation(2)]);
    }

    #[test]
    fn saturated_history_remains_available_without_recloning_consumed_records() {
        let cap = super::super::OBSERVATION_CAP;
        let observer = observer((0..cap).map(observation).collect());
        let original = observer.observations();
        observer.dropped_observation();
        let batch = observer.observations_since(cap - 1);
        assert_eq!(batch, [observation(cap - 1)]);
        for _ in 0..8 {
            let no_new_records = observer.observations_since(cap);
            assert_eq!(no_new_records, [] as [crate::xhttp_h3_server::H3RequestObservation; 0]);
            assert_eq!(no_new_records.capacity(), 0);
        }
        assert_eq!(observer.observations(), original);
        assert_eq!(observer.snapshot().observations_dropped, 1);
    }
}
