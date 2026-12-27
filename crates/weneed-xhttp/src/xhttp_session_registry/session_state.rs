// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::policy_types::{
    RegistryApplicationPhase, RegistryInner, RegistrySession, RegistrySessionState, RegistryState,
    RegistryUploadSource, RegistryUploadTerminal,
};
use super::{
    Arc, Duration, Instant, LegacyUploadReader, MutexGuard, Ordering, PacketInboxError,
    PacketUpAccept, PacketUpServerError, PacketUpServerReader, RetiredSessionRecord,
    RetiredSessionTombstones, SocketAddr, XhttpH2UnifiedUploadReader, XhttpSessionRegistryError,
    io, retired_tombstone_ttl,
};

impl RegistryInner {
    pub(super) fn lock_registry(&self) -> MutexGuard<'_, RegistryState> {
        self.registry
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub(super) fn tombstone_ttl(&self) -> Duration {
        self.registry_policy.tombstone_ttl.unwrap_or_else(|| {
            retired_tombstone_ttl(
                None,
                self.application_policy.application_transition_timeout(),
            )
        })
    }

    /// Atomically publishes a retired `sessionId` tombstone under `lock_registry()` ONLY when the
    /// retiring session belongs to an older `serverClientAuthGen` (`slot_auth_gen < current_gen`).
    pub(super) fn record_retired_tombstone_locked(
        &self,
        registry: &mut RegistryState,
        session_id: &str,
        session: &RegistrySession,
    ) {
        let current_gen = session.current_observed_auth_gen(registry.latest_auth_gen);
        registry.latest_auth_gen = registry.latest_auth_gen.max(current_gen);
        if session.slot_auth_gen < current_gen {
            let now = Instant::now();
            let expires_at = now + self.tombstone_ttl();
            let max_entries = self.registry_policy.max_retired_tombstones;
            let table = registry
                .retired_tombstones
                .get_or_insert_with(|| RetiredSessionTombstones::new(max_entries));
            table.insert(
                session_id,
                RetiredSessionRecord {
                    retired_auth_gen: session.slot_auth_gen,
                    principal: session.slot_principal,
                    expires_at,
                },
                now,
            );
        }
    }

    pub(super) fn remove_if_same(self: &Arc<Self>, session_id: &str, session: &Arc<RegistrySession>) -> bool {
        let mut registry = self.lock_registry();
        if registry
            .sessions
            .get(session_id)
            .is_some_and(|current| Arc::ptr_eq(current, session))
        {
            if let Some(removed) = registry.sessions.remove(session_id) {
                removed.release_pending_quota_locked(&mut registry);
                self.record_retired_tombstone_locked(&mut registry, session_id, &removed);
                registry.recent.record(self, session_id, removed.slot_auth_gen);
            }
            true
        } else {
            false
        }
    }
}

#[cfg(feature = "transport-xhttp")]
impl crate::upload_boundary::PacketReceipt for super::policy_types::RegistryTransition {
    fn admitted_bytes(&self) -> u64 {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .upload
            .packet_bytes
    }
}

impl RegistrySession {
    pub(super) fn current_observed_auth_gen(&self, registry_latest_gen: u64) -> u64 {
        let handle_gen = self
            .slot_auth_gen_handle
            .as_ref()
            .map_or(self.slot_auth_gen, |h| h.load(Ordering::Acquire));
        handle_gen.max(registry_latest_gen)
    }

    pub(super) fn maybe_promote_pending_quota(&self) {
        if self.pending_quota_held.swap(false, Ordering::AcqRel)
            && let Some(registry) = self.registry.upgrade()
        {
            let mut guard = registry.lock_registry();
            guard.pending_sessions = guard.pending_sessions.saturating_sub(1);
        }
    }

    pub(super) fn release_pending_quota_locked(&self, state: &mut RegistryState) {
        if self.pending_quota_held.swap(false, Ordering::AcqRel) {
            state.pending_sessions = state.pending_sessions.saturating_sub(1);
        }
    }

    pub(super) fn mark_stream_up_anchored(&self) {
        let mut state = self.lock_transition();
        state.uplink_anchored = true;
        let promote = state.downlink_paired;
        drop(state);
        if promote {
            self.maybe_promote_pending_quota();
        }
    }

    pub(super) fn lock_transition(&self) -> MutexGuard<'_, RegistrySessionState> {
        self.transition
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn close_transition_locked(
        state: &mut RegistrySessionState,
    ) -> (Option<PacketUpServerReader>, Option<LegacyUploadReader>) {
        state.application.phase = RegistryApplicationPhase::Closed;
        state.upload.source = RegistryUploadSource::Closed;
        (
            state.upload.packet_reader.take(),
            state.upload.stream_reader.take(),
        )
    }

    pub(super) fn finish_close(
        &self,
        readers: (Option<PacketUpServerReader>, Option<LegacyUploadReader>),
    ) {
        self.transition.notify_readers();
        drop(readers);
        self.packet_upload.close();
        self.legacy_control.cancel();
    }

    pub(super) fn application_is_closed(&self) -> bool {
        self.lock_transition().application.phase == RegistryApplicationPhase::Closed
    }

    pub(super) fn expire_pending_session(&self) -> bool {
        let mut state = self.lock_transition();
        let pending_application = state.application.phase == RegistryApplicationPhase::Pending;
        let unresolved_upload = state.upload.source == RegistryUploadSource::Unresolved
            || (self.enforce_full_pairing_deadline && !state.uplink_anchored);
        let unresolved_legacy =
            state.application.phase == RegistryApplicationPhase::LegacyTaken && unresolved_upload;
        if (pending_application || unresolved_legacy)
            && tokio::time::Instant::now().into_std() >= state.application.pending_deadline
        {
            // No observer of Closed can acknowledge an unpaired request.
            // Publish the failure under the lock, then wake outside it.
            self.legacy_control.latch_failure();
            let readers = Self::close_transition_locked(&mut state);
            drop(state);
            self.legacy_control.mark_error_termination();
            self.finish_close(readers);
            true
        } else {
            false
        }
    }

    pub(super) fn claim_legacy_application(
        &self,
    ) -> Result<XhttpH2UnifiedUploadReader, XhttpSessionRegistryError> {
        let mut state = self.lock_transition();
        match state.application.phase {
            RegistryApplicationPhase::Pending => {
                if state.upload.source == RegistryUploadSource::Closed || self.legacy_control.is_cancelled() {
                    return Err(XhttpSessionRegistryError::ApplicationClosed);
                }
                if state.upload.reader_taken {
                    return Err(XhttpSessionRegistryError::ApplicationAlreadyTaken);
                }
                state.application.phase = RegistryApplicationPhase::LegacyTaken;
                state.downlink_paired = true;
                state.upload.reader_taken = true;
                let promote = state.uplink_anchored;
                drop(state);
                if promote {
                    self.maybe_promote_pending_quota();
                }
                Ok(XhttpH2UnifiedUploadReader {
                    transition: Arc::clone(&self.transition),
                    reader: None,
                    terminal: None,
                })
            }
            RegistryApplicationPhase::LegacyTaken => {
                Err(XhttpSessionRegistryError::ApplicationConflict)
            }
            RegistryApplicationPhase::Closed => Err(XhttpSessionRegistryError::ApplicationClosed),
        }
    }

    pub(super) fn finish_download(&self) {
        let mut state = self.lock_transition();
        if !state.downlink_paired || state.download_finished {
            return;
        }
        state.download_finished = true;
        if state.upload.source == RegistryUploadSource::Packet {
            self.arm_packet_idle();
        }
    }

    fn arm_packet_idle(&self) {
        if !self.packet_upload.arm_idle(self.packet_idle) {
            return;
        }
        #[cfg(feature = "transport-xhttp")]
        self.legacy_control.upload_boundary().arm_packet_idle(self.packet_idle);
        // One monitor per logical session. notify_one retains a permit
        // even before the monitor first polls the download signal.
        self.packet_drain.notify_one();
    }

    pub(super) fn admit_packet(
        &self,
        sequence: u64,
        payload: Vec<u8>,
        peer: Option<SocketAddr>,
    ) -> Result<PacketUpAccept, XhttpSessionRegistryError> {
        self.admit_packet_with_authority(sequence, &mut Some(payload), None, peer)?
            .ok_or(XhttpSessionRegistryError::ApplicationClosed)
    }

    pub(super) fn admit_packet_with_authority(
        &self,
        sequence: u64,
        payload: &mut Option<Vec<u8>>,
        lifetime: Option<crate::xhttp_h2_packet_backpressure::PacketAdmissionAuthority<'_>>,
        peer: Option<SocketAddr>,
    ) -> Result<Option<PacketUpAccept>, XhttpSessionRegistryError> {
        let mut state = self.lock_transition();
        if lifetime
            .is_some_and(crate::xhttp_h2_packet_backpressure::PacketAdmissionAuthority::is_finished)
        {
            return Ok(None);
        }
        if state.application.phase == RegistryApplicationPhase::Closed || self.legacy_control.is_cancelled() {
            return Err(XhttpSessionRegistryError::ApplicationClosed);
        }
        #[cfg(feature = "transport-xhttp")]
        if self.legacy_control.upload_ended() {
            return Err(XhttpSessionRegistryError::ApplicationClosed);
        }
        match state.upload.source {
            RegistryUploadSource::Unresolved | RegistryUploadSource::Packet => {}
            RegistryUploadSource::Stream => {
                return Err(XhttpSessionRegistryError::UploadSourceConflict);
            }
            RegistryUploadSource::Closed => {
                return Err(XhttpSessionRegistryError::ApplicationClosed);
            }
        }
        #[cfg(feature = "transport-xhttp")]
        let bytes = payload.as_ref().map_or(0, |data| data.len() as u64);
        let accepted = self
            .packet_upload
            .admit_with_authority(sequence, payload, lifetime, peer)?;
        #[cfg(feature = "transport-xhttp")]
        if accepted == Some(PacketUpAccept::New) {
            state.upload.packet_bytes = state.upload.packet_bytes.saturating_add(bytes);
        }
        if accepted.is_some() && state.upload.source == RegistryUploadSource::Unresolved {
            #[cfg(feature = "transport-xhttp")]
            {
                let receipt: Arc<dyn crate::upload_boundary::PacketReceipt> = self.transition.clone();
                self.legacy_control.upload_boundary().track_packets(Arc::downgrade(&receipt));
            }
            state.upload.source = RegistryUploadSource::Packet;
            if state.download_finished {
                self.arm_packet_idle();
            }
            self.transition.notify_readers();
        }
        let mut promote = false;
        if accepted.is_some() && self.packet_upload.has_anchored_first_data() {
            state.uplink_anchored = true;
            promote = state.downlink_paired;
        }
        drop(state);
        if promote {
            self.maybe_promote_pending_quota();
        }
        Ok(accepted)
    }

    pub(super) async fn admit_packet_when_ready_h2(
        &self,
        sequence: u64,
        payload: Vec<u8>,
        context: crate::xhttp_h2_packet_backpressure::H2PacketAdmissionContext<'_>,
        peer: Option<SocketAddr>,
    ) -> Result<PacketUpAccept, XhttpSessionRegistryError> {
        let mut payload = Some(payload);
        let mut wait: Option<crate::xhttp_h1_packet_backpressure::H1PacketCapacityWait<'_>> = None;
        loop {
            let changed = self.packet_upload.admission_changed();
            tokio::pin!(changed);
            if wait.is_some() {
                changed.as_mut().enable();
            }
            match self.admit_packet_with_authority(
                sequence,
                &mut payload,
                Some(
                    crate::xhttp_h2_packet_backpressure::PacketAdmissionAuthority::H2(
                        context.lifetime,
                    ),
                ),
                peer,
            ) {
                Err(XhttpSessionRegistryError::PacketUp(
                    error @ PacketUpServerError::Inbox(
                        PacketInboxError::PacketBudgetExceeded
                        | PacketInboxError::ByteBudgetExceeded,
                    ),
                )) => context.observation.budget_rejected(error),
                Ok(None) => return std::future::pending().await,
                Ok(Some(accepted)) => {
                    if let Some(wait) = wait.as_mut() {
                        wait.admitted();
                    }
                    return Ok(accepted);
                }
                Err(error) => return Err(error),
            }
            if wait.is_none() {
                let Some(pending) = payload.as_ref() else {
                    return Err(XhttpSessionRegistryError::ApplicationClosed);
                };
                wait = Some(context.observation.begin(pending, pending.capacity()));
                continue;
            }
            tokio::select! { biased;
                () = self.packet_upload.cancelled() => {},
                () = &mut changed => {},
            }
        }
    }

    pub(super) async fn admit_packet_when_ready(
        &self,
        sequence: u64,
        payload: Vec<u8>,
        context: crate::xhttp_h1_packet_backpressure::H1PacketAdmissionContext<'_>,
        peer: Option<SocketAddr>,
    ) -> Result<PacketUpAccept, XhttpSessionRegistryError> {
        let mut payload = Some(payload);
        let mut wait: Option<crate::xhttp_h1_packet_backpressure::H1PacketCapacityWait<'_>> = None;
        loop {
            let changed = self.packet_upload.admission_changed();
            tokio::pin!(changed);
            if wait.is_some() {
                changed.as_mut().enable();
            }
            match self.admit_packet_with_authority(
                sequence,
                &mut payload,
                Some(
                    crate::xhttp_h2_packet_backpressure::PacketAdmissionAuthority::H1(
                        context.lifetime,
                    ),
                ),
                peer,
            ) {
                Err(XhttpSessionRegistryError::PacketUp(PacketUpServerError::Inbox(
                    PacketInboxError::PacketBudgetExceeded | PacketInboxError::ByteBudgetExceeded,
                ))) => {}
                Ok(None) => return std::future::pending().await,
                Ok(Some(accepted)) => {
                    if let Some(wait) = wait.as_mut() {
                        wait.admitted();
                    }
                    return Ok(accepted);
                }
                Err(error) => return Err(error),
            }
            if wait.is_none() {
                let Some(pending) = payload.as_ref() else {
                    return Err(XhttpSessionRegistryError::ApplicationClosed);
                };
                wait = Some(context.observation.begin(pending, pending.capacity()));
                continue;
            }
            tokio::select! {
                biased;
                () = self.packet_upload.cancelled() => {}
                () = &mut changed => {}
            }
        }
    }

    pub(super) fn select_stream(
        &self,
        reader: LegacyUploadReader,
    ) -> Result<(), XhttpSessionRegistryError> {
        let mut state = self.lock_transition();
        if state.application.phase == RegistryApplicationPhase::Closed || self.legacy_control.is_cancelled() {
            return Err(XhttpSessionRegistryError::ApplicationClosed);
        }
        match state.upload.source {
            RegistryUploadSource::Unresolved => {
                state.upload.stream_reader = Some(reader);
                state.upload.source = RegistryUploadSource::Stream;
                let packet_reader = state.upload.packet_reader.take();
                self.transition.notify_readers();
                drop(state);
                drop(packet_reader);
                self.packet_upload.close();
                Ok(())
            }
            RegistryUploadSource::Packet => Err(XhttpSessionRegistryError::UploadSourceConflict),
            RegistryUploadSource::Stream => Err(XhttpSessionRegistryError::DuplicateStreamUp),
            RegistryUploadSource::Closed => Err(XhttpSessionRegistryError::ApplicationClosed),
        }
    }

    pub(super) fn close_application(&self) {
        let readers = {
            let mut state = self.lock_transition();
            Self::close_transition_locked(&mut state)
        };
        self.finish_close(readers);
    }
}

impl RegistryUploadTerminal {
    pub(super) fn read_result(&self) -> io::Result<usize> {
        match self {
            Self::Eof => Ok(0),
            Self::Error {
                kind,
                message,
            } => {
                Err(io::Error::new(*kind, message.to_string()))
            }
        }
    }
}
