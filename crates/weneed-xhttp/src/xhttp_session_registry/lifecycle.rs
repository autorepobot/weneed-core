// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::policy_types::{
    RegistryApplicationPhase, RegistryApplicationState, RegistrySession, RegistrySessionState,
    RegistryState, RegistryTransition, RegistryUploadSource, RegistryUploadState,
    SessionAdmissionError,
};
use super::{
    Arc, AtomicBool, Condvar, Instant, LegacySessionControl, LegacyUploadReader, Mutex, Ordering,
    PacketUpServerInbox, PacketUpServerPolicy, RetiredSessionTombstones,
    XhttpH2ApplicationPolicyError, XhttpH2LegacyApplicationBinding, XhttpH2LegacySessionLease,
    XhttpMtlsRequestAuth, XhttpSessionRegistry, XhttpSessionRegistryError, current_xhttp_mtls_auth,
};

impl XhttpSessionRegistry {
    /// Selects stream-up as the upload source for this exact logical session.
    ///
    /// # Errors
    ///
    /// Returns `XhttpSessionRegistryError` if validation or upload selection fails.
    pub fn register_stream_up(
        &self,
        session_id: &str,
        mut reader: LegacyUploadReader,
    ) -> Result<XhttpH2LegacySessionLease, XhttpSessionRegistryError> {
        if !self.session_id_is_admissible(session_id) {
            return Err(XhttpSessionRegistryError::InvalidSessionId);
        }
        let session = self.get_or_create_registry_error(session_id)?;
        reader.rebind_control(session.legacy_control.clone());
        session.select_stream(reader)?;
        Ok(self.legacy_lease(session_id, session))
    }

    /// Atomically claims a stream-down application for `session_id`.
    ///
    /// # Errors
    ///
    /// Returns `XhttpSessionRegistryError` if validation or session transition fails.
    pub fn claim_legacy_application(
        &self,
        session_id: &str,
    ) -> Result<XhttpH2LegacyApplicationBinding, XhttpSessionRegistryError> {
        if !self.session_id_is_admissible(session_id) {
            return Err(XhttpSessionRegistryError::InvalidSessionId);
        }
        let session = self.get_or_create_registry_error(session_id)?;
        let upload = session.claim_legacy_application()?;
        Ok(XhttpH2LegacyApplicationBinding {
            upload,
            control: session.legacy_control.clone(),
            lease: self.legacy_lease(session_id, session),
        })
    }

    #[must_use]
    pub fn session_count(&self) -> usize {
        self.inner.lock_registry().sessions.len()
    }

    /// Synchronously retires every logical session owned by this endpoint.
    pub fn close_all(&self) {
        let sessions = {
            let mut registry = self.inner.lock_registry();
            registry.closed = true;
            registry.recent = super::recent::Recent::default();
            registry.pending_sessions = 0;
            std::mem::take(&mut registry.sessions)
        };
        self.inner.stop.cancel();
        for session in sessions.into_values() {
            session.pending_quota_held.store(false, Ordering::Release);
            session.close_application();
        }
    }

    pub(super) fn session_id_is_admissible(&self, session_id: &str) -> bool {
        !session_id.is_empty()
            && session_id.len() <= self.inner.registry_policy.max_session_id_bytes()
    }

    /// Returns whether the retired `sessionId` tombstone table has been allocated.
    #[must_use]
    pub fn tombstones_allocated(&self) -> bool {
        self.inner.lock_registry().retired_tombstones.is_some()
    }

    /// Returns the number of entries currently held in the retired `sessionId` tombstone table.
    #[must_use]
    pub fn tombstone_count(&self) -> usize {
        self.inner
            .lock_registry()
            .retired_tombstones
            .as_ref()
            .map_or(0, RetiredSessionTombstones::len)
    }

    fn check_existing_slot_auth_locked(
        &self,
        registry: &mut RegistryState,
        session_id: &str,
        existing: &Arc<RegistrySession>,
        req_auth: &XhttpMtlsRequestAuth,
    ) -> Result<(), (SessionAdmissionError, Option<Arc<RegistrySession>>)> {
        let cur_gen = req_auth.current_gen();
        registry.latest_auth_gen = registry.latest_auth_gen.max(cur_gen);

        if req_auth.inflight_admitted && req_auth.conn_auth_gen < cur_gen {
            if req_auth.is_explicitly_revoked()
                || req_auth.is_expired()
                || existing.slot_auth_gen != req_auth.conn_auth_gen
                || existing.slot_principal != req_auth.verified_principal
            {
                return Err((SessionAdmissionError::AuthForbidden, None));
            }
            return Ok(());
        }

        if !req_auth.allows_new_request() {
            return Err((SessionAdmissionError::AuthForbidden, None));
        }

        if existing.slot_auth_gen < cur_gen {
            if req_auth.verified_principal != existing.slot_principal {
                return Err((SessionAdmissionError::AuthForbidden, None));
            }
            let retired = if registry
                .sessions
                .get(session_id)
                .is_some_and(|cur| Arc::ptr_eq(cur, existing))
            {
                let removed = registry.sessions.remove(session_id);
                if let Some(ref rem) = removed {
                    rem.release_pending_quota_locked(registry);
                    self.inner
                        .record_retired_tombstone_locked(registry, session_id, rem);
                }
                removed
            } else {
                None
            };
            return Err((SessionAdmissionError::AuthForbidden, retired));
        }

        if existing.slot_principal != req_auth.verified_principal {
            return Err((SessionAdmissionError::AuthForbidden, None));
        }
        Ok(())
    }

    pub(super) fn lookup_checked(
        &self,
        session_id: &str,
    ) -> Result<Option<Arc<RegistrySession>>, SessionAdmissionError> {
        if !self.session_id_is_admissible(session_id) {
            return Ok(None);
        }
        let req_auth = current_xhttp_mtls_auth();
        let (session, retired_to_close, auth_err) = {
            let mut registry = self.inner.lock_registry();
            if registry.closed {
                return Ok(None);
            }
            if let Some(existing) = registry.sessions.get(session_id).cloned() {
                if let Some(ref auth) = req_auth
                    && auth.has_client_auth_policy
                {
                    match self.check_existing_slot_auth_locked(
                        &mut registry,
                        session_id,
                        &existing,
                        auth,
                    ) {
                        Ok(()) => (Some(existing), None, None),
                        Err((err, retired)) => (None, retired, Some(err)),
                    }
                } else {
                    (Some(existing), None, None)
                }
            } else if let Some(ref auth) = req_auth
                && auth.has_client_auth_policy
            {
                registry.latest_auth_gen = registry.latest_auth_gen.max(auth.current_gen());
                if !auth.allows_new_request() {
                    (None, None, Some(SessionAdmissionError::AuthForbidden))
                } else if let Some(tombstones) = registry.retired_tombstones.as_mut()
                    && tombstones
                        .lookup_active(session_id, Instant::now())
                        .is_some()
                {
                    (None, None, Some(SessionAdmissionError::AuthForbidden))
                } else {
                    (None, None, None)
                }
            } else {
                (None, None, None)
            }
        };
        if let Some(retired) = retired_to_close {
            retired.legacy_control.mark_error_termination();
            retired.close_application();
        }
        if let Some(err) = auth_err {
            return Err(err);
        }
        let Some(session) = session else {
            return Ok(None);
        };
        if session.application_is_closed() || session.legacy_control.is_cancelled() {
            session.close_application();
            self.inner.remove_if_same(session_id, &session);
            return Ok(None);
        }
        Ok(Some(session))
    }

    pub(super) fn get_or_create(
        &self,
        session_id: &str,
    ) -> Result<Arc<RegistrySession>, SessionAdmissionError> {
        self.get_or_create_for_request(session_id, None)
    }

    pub(super) fn get_or_create_for_request(
        &self,
        session_id: &str,
        request: Option<crate::xhttp_h2_packet_backpressure::PacketAdmissionAuthority<'_>>,
    ) -> Result<Arc<RegistrySession>, SessionAdmissionError> {
        let revoked = || request.is_some_and(crate::xhttp_h2_packet_backpressure::PacketAdmissionAuthority::is_finished);
        let req_auth = current_xhttp_mtls_auth();
        loop {
            if revoked() {
                return Err(SessionAdmissionError::Closed);
            }
            match self.lookup_checked(session_id) {
                Ok(Some(current)) => return Ok(current),
                Ok(None) => {}
                Err(err) => return Err(err),
            }

            let generation = req_auth.as_ref().filter(|a| a.has_client_auth_policy)
                .map_or(0, |a| a.conn_auth_gen);
            {
                let mut registry = self.inner.lock_registry();
                if revoked() || registry.closed || registry.recent.contains(session_id, generation) {
                    return Err(SessionAdmissionError::Closed);
                }
            }

            let candidate = self.create_session(req_auth.as_ref())?;
            let mut registry = self.inner.lock_registry();
            if registry.closed || revoked() {
                drop(registry);
                candidate.close_application();
                return Err(SessionAdmissionError::Closed);
            }
            if let Some(current) = registry.sessions.get(session_id).cloned() {
                if let Some(ref auth) = req_auth
                    && auth.has_client_auth_policy
                    && let Err((err, retired)) = self.check_existing_slot_auth_locked(
                        &mut registry,
                        session_id,
                        &current,
                        auth,
                    )
                {
                    drop(registry);
                    candidate.close_application();
                    if let Some(rem) = retired {
                        rem.legacy_control.mark_error_termination();
                        rem.close_application();
                    }
                    return Err(err);
                }
                drop(registry);
                candidate.close_application();
                drop(candidate);
                if current.application_is_closed() || current.legacy_control.is_cancelled() {
                    current.close_application();
                    self.inner.remove_if_same(session_id, &current);
                    continue;
                }
                return Ok(current);
            }
            if let Some(ref auth) = req_auth
                && auth.has_client_auth_policy
            {
                registry.latest_auth_gen = registry.latest_auth_gen.max(auth.current_gen());
                if !auth.allows_new_request()
                    || registry
                        .retired_tombstones
                        .as_mut()
                        .is_some_and(|t| t.lookup_active(session_id, Instant::now()).is_some())
                {
                    drop(registry);
                    candidate.close_application();
                    return Err(SessionAdmissionError::AuthForbidden);
                }
            }
            // Removal and publication share this lock. A prior identity may
            // have finished while the candidate was being constructed.
            if registry.recent.contains(session_id, generation) {
                drop(registry);
                candidate.close_application();
                return Err(SessionAdmissionError::Closed);
            }
            if registry.sessions.len() >= self.inner.registry_policy.max_sessions()
                || self
                    .inner
                    .registry_policy
                    .max_pending_sessions()
                    .is_some_and(|cap| registry.pending_sessions >= cap)
            {
                drop(registry);
                candidate.close_application();
                return Err(SessionAdmissionError::Capacity);
            }
            if revoked() {
                drop(registry);
                candidate.close_application();
                return Err(SessionAdmissionError::Closed);
            }
            registry.pending_sessions += 1;
            candidate.pending_quota_held.store(true, Ordering::Release);
            registry
                .sessions
                .insert(session_id.to_owned(), Arc::clone(&candidate));
            drop(registry);
            self.monitor_session(session_id, &candidate);
            return Ok(candidate);
        }
    }

    pub(super) fn get_or_create_registry_error(
        &self,
        session_id: &str,
    ) -> Result<Arc<RegistrySession>, XhttpSessionRegistryError> {
        match self.get_or_create(session_id) {
            Ok(session) => Ok(session),
            Err(SessionAdmissionError::AuthForbidden) => {
                Err(XhttpSessionRegistryError::ClientAuthForbidden)
            }
            Err(SessionAdmissionError::Closed) => Err(XhttpSessionRegistryError::ApplicationClosed),
            Err(SessionAdmissionError::Capacity) => {
                Err(XhttpSessionRegistryError::SessionCapacityExceeded)
            }
            Err(SessionAdmissionError::ApplicationPolicy(error)) => Err(error.into()),
            Err(SessionAdmissionError::PacketUp(error)) => Err(error.into()),
        }
    }

    pub(super) fn create_session(
        &self,
        req_auth: Option<&XhttpMtlsRequestAuth>,
    ) -> Result<Arc<RegistrySession>, SessionAdmissionError> {
        let packet_upload = PacketUpServerInbox::new_with_policy_and_listener_budget(
            self.inner.application_policy.packet_limits(),
            self.inner.cancellation.clone(),
            PacketUpServerPolicy::default(),
            self.inner.listener_budget.clone(),
        );
        let packet_reader = packet_upload
            .take_reader()
            .map_err(SessionAdmissionError::PacketUp)?;
        let pending_deadline = tokio::time::Instant::now().into_std()
            .checked_add(
                self.inner
                    .application_policy
                    .application_transition_timeout(),
            )
            .ok_or(SessionAdmissionError::ApplicationPolicy(
                XhttpH2ApplicationPolicyError::ApplicationTransitionTimeoutOutOfRange,
            ))?;
        let (slot_auth_gen, slot_principal, slot_auth_gen_handle) = match req_auth {
            Some(auth) if auth.has_client_auth_policy => (
                auth.conn_auth_gen,
                auth.verified_principal,
                auth.current_auth_gen.clone(),
            ),
            _ => (0, None, None),
        };
        Ok(Arc::new(RegistrySession {
            packet_drain: Arc::new(tokio::sync::Notify::new()),
            packet_idle: self.inner.registry_policy.packet_upload_idle,
            registry: Arc::downgrade(&self.inner),
            pending_quota_held: AtomicBool::new(false),
            enforce_full_pairing_deadline: self
                .inner
                .registry_policy
                .max_pending_sessions()
                .is_some(),
            slot_auth_gen,
            slot_principal,
            slot_auth_gen_handle,
            packet_upload,
            transition: Arc::new(RegistryTransition {
                state: Mutex::new(RegistrySessionState {
                    download_finished: false,
                    downlink_paired: false,
                    uplink_anchored: false,
                    application: RegistryApplicationState {
                        phase: RegistryApplicationPhase::Pending,
                        pending_deadline,
                    },
                    upload: RegistryUploadState {
                        source: RegistryUploadSource::Unresolved,
                        #[cfg(feature = "transport-xhttp")]
                        packet_bytes: 0,
                        packet_reader: Some(packet_reader),
                        stream_reader: None,
                        reader_taken: false,
                    },
                }),
                selected: Condvar::new(),
                #[cfg(any(feature = "experimental-h1-async", feature = "transport-xhttp"))]
                selected_async: tokio::sync::Notify::new(),
                #[cfg(any(feature = "experimental-h1-async", feature = "transport-xhttp"))]
                cancellation: self.inner.cancellation.clone(),
            }),
            legacy_control: LegacySessionControl::new(),
        }))
    }

    pub(super) fn monitor_session(&self, session_id: &str, session: &Arc<RegistrySession>) {
        let registry = Arc::downgrade(&self.inner);
        let identity = Arc::downgrade(session);
        let session_id = session_id.to_owned();
        let control = session.legacy_control.clone();
        let pending = session.lock_transition().application.pending_deadline;
        let packet_drain = Arc::clone(&session.packet_drain);
        let stop = self.inner.stop.clone();
        let parent = self.inner.cancellation.clone();
        self.inner.runtime.spawn(async move {
            // Pending expiry and the application owner share one lifetime. A
            // finished session must never leave a detached pending timer.
            let mut pairing = true;
            let post_idle = async {
                packet_drain.notified().await;
                loop {
                    let deadline = identity.upgrade()
                        .and_then(|owner| owner.packet_upload.idle_deadline());
                    let Some(until) = deadline else { return };
                    tokio::time::sleep_until(until).await;
                }
            };
            tokio::pin!(post_idle);
            loop {
                tokio::select! {
                    biased;
                    () = stop.cancelled() => return,
                    () = parent.cancelled() => break,
                    () = control.cancelled() => break,
                    () = &mut post_idle => break,
                    () = tokio::time::sleep_until(pending.into()), if pairing => {
                        let Some(session) = identity.upgrade() else { return };
                        if session.expire_pending_session() {
                            break;
                        }
                        pairing = false;
                    }
                }
            }
            if let (Some(registry), Some(session)) = (registry.upgrade(), identity.upgrade()) {
                session.close_application();
                registry.remove_if_same(&session_id, &session);
            }
        });
    }

    pub(super) fn legacy_lease(
        &self,
        session_id: &str,
        session: Arc<RegistrySession>,
    ) -> XhttpH2LegacySessionLease {
        XhttpH2LegacySessionLease {
            registry: Arc::downgrade(&self.inner),
            session_id: session_id.to_owned(),
            session,
        }
    }

    pub(super) fn remove_if_same(&self, session_id: &str, session: &Arc<RegistrySession>) {
        self.inner.remove_if_same(session_id, session);
    }
}
