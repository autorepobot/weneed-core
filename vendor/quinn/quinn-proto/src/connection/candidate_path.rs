use super::*;

/// Minimum drain window during which the previous active UDP socket remains open for
/// in-flight downlink packets after a candidate path commits.
const MIN_PREV_SOCKET_DRAIN_WINDOW: Duration = Duration::from_secs(2);

/// Outcome emitted when an in-progress candidate path pre-validation settles.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub enum CandidatePathOutcome {
    /// Candidate socket passed bidirectional `PATH_CHALLENGE` / `PATH_RESPONSE` pre-validation
    /// and its reserved remote CID has been promoted to active.
    Committed {
        /// Monotonic candidate socket generation identifier.
        generation: u64,
        /// Duration to keep the superseded active socket open for trailing downlink packets.
        drain_duration: Duration,
    },
    /// Candidate path timed out, was superseded, lacked a spare remote CID, or was cancelled.
    Aborted {
        /// Monotonic candidate socket generation identifier.
        generation: u64,
    },
}

/// Client-side candidate path pre-validation state (RFC 9000 Section 8.2 & Section 9).
#[derive(Debug)]
pub(super) struct CandidatePath {
    pub(super) generation: u64,
    pub(super) rem_cid_seq: u64,
    pub(super) rem_cid: ConnectionId,
    pub(super) challenge: u64,
    pub(super) challenge_pending: bool,
    pub(super) next_probe_timeout: Option<Instant>,
    pub(super) cid_used_on_wire: bool,
    pub(super) peer_challenge: Option<u64>,
    pub(super) peer_response_pending: bool,
    pub(super) deadline: Instant,
}

/// Immediate post-promotion migration commit packet payload.
#[derive(Debug, Copy, Clone)]
pub(super) struct PendingMigrationCommit {
    pub(super) peer_response: Option<u64>,
}

/// Retired old-path remote CID sequences held until all pre-commit packets carrying those
/// CIDs have been acknowledged or declared lost (RFC 9000 Section 5.1.2).
#[derive(Debug)]
pub(super) struct DeferredCidRetirement {
    pub(super) cutoff_pn: u64,
    pub(super) fallback_deadline: Instant,
    pub(super) sequences: Vec<u64>,
}

impl Connection {
    /// Stage a candidate local socket generation for independent RFC 9000 Section 8.2
    /// pre-validation using a non-destructively reserved spare remote CID.
    ///
    /// Returns `false` (and queues [`CandidatePathOutcome::Aborted`]) when the connection is
    /// not yet established, is closing, or has no spare remote CID available.
    pub fn begin_candidate_path(&mut self, now: Instant, generation: u64) -> bool {
        self.record_now(now);
        self.abort_candidate_path();

        if self.state.is_closed()
            || !self.state.is_established()
            || self.spaces[SpaceId::Data].crypto.is_none()
        {
            self.candidate_outcomes
                .push_back(CandidatePathOutcome::Aborted { generation });
            return false;
        }

        let Some((rem_cid_seq, rem_cid)) = self.rem_cids.reserve_candidate() else {
            debug!(
                generation,
                "skipping candidate path pre-validation: no spare remote CID available"
            );
            self.candidate_outcomes
                .push_back(CandidatePathOutcome::Aborted { generation });
            return false;
        };

        let pto = self.pto(SpaceId::Data);
        let deadline = now + pto.saturating_mul(3);
        self.candidate_path = Some(CandidatePath {
            generation,
            rem_cid_seq,
            rem_cid,
            challenge: self.rng.random(),
            challenge_pending: true,
            next_probe_timeout: None,
            cid_used_on_wire: false,
            peer_challenge: None,
            peer_response_pending: false,
            deadline,
        });
        trace!(
            generation,
            rem_cid_seq,
            rem_cid = %rem_cid,
            "started candidate path pre-validation"
        );
        true
    }

    /// Cancel an in-flight candidate path pre-validation (all generations when `generation` is
    /// `None`, or only the matching generation when `Some`), retiring its reserved CID iff a
    /// probing packet already put that CID on the wire.
    pub fn cancel_candidate_path(&mut self, generation: Option<u64>) {
        let should_cancel = self
            .candidate_path
            .as_ref()
            .is_some_and(|c| generation.is_none_or(|g| c.generation == g));
        if should_cancel {
            self.abort_candidate_path();
        }
    }

    /// Pop the next settled candidate path outcome, if any.
    #[must_use]
    pub fn poll_candidate_outcome(&mut self) -> Option<CandidatePathOutcome> {
        self.candidate_outcomes.pop_front()
    }

    /// Build the next pure-probing 1200-byte (`MIN_INITIAL_SIZE`)-padded 1-RTT packet to send
    /// over the candidate UDP socket, if due.
    ///
    /// Never emits non-probing / application frames and never mutates the active path's
    /// congestion window or in-flight loss tracking.
    #[must_use]
    pub fn poll_candidate_transmit(
        &mut self,
        now: Instant,
        buf: &mut Vec<u8>,
    ) -> Option<(u64, Transmit)> {
        self.record_now(now);
        if self.state.is_closed() || self.spaces[SpaceId::Data].crypto.is_none() {
            return None;
        }
        let (generation, rem_cid, challenge, send_challenge, peer_response, deadline) = {
            let cand = self.candidate_path.as_ref()?;
            if now >= cand.deadline {
                return None;
            }
            let send_challenge = cand.challenge_pending;
            let peer_response = cand
                .peer_challenge
                .filter(|_| cand.peer_response_pending);
            if !send_challenge && peer_response.is_none() {
                return None;
            }
            (
                cand.generation,
                cand.rem_cid,
                cand.challenge,
                send_challenge,
                peer_response,
                cand.deadline,
            )
        };

        let probe_size = usize::from(MIN_INITIAL_SIZE);
        buf.reserve(probe_size);
        let mut builder = PacketBuilder::new(
            now,
            SpaceId::Data,
            rem_cid,
            buf,
            probe_size,
            0,
            false,
            self,
        )?;

        if send_challenge {
            trace!(
                generation,
                challenge = format_args!("{challenge:016x}"),
                "sending candidate PATH_CHALLENGE"
            );
            buf.write(frame::FrameType::PATH_CHALLENGE);
            buf.write(challenge);
            self.stats.frame_tx.path_challenge += 1;
        }
        if let Some(token) = peer_response {
            trace!(
                generation,
                token = format_args!("{token:016x}"),
                "sending candidate pure-probing PATH_RESPONSE"
            );
            buf.write(frame::FrameType::PATH_RESPONSE);
            buf.write(token);
            self.stats.frame_tx.path_response += 1;
        }

        builder.pad_to(MIN_INITIAL_SIZE);
        builder.finish(self, now, buf);

        let pto = self.pto(SpaceId::Data);
        if let Some(cand) = self.candidate_path.as_mut() {
            if cand.generation == generation {
                cand.cid_used_on_wire = true;
                if send_challenge {
                    cand.challenge_pending = false;
                    let next_retransmit = now + pto;
                    cand.next_probe_timeout =
                        (next_retransmit < deadline).then_some(next_retransmit);
                }
                if peer_response.is_some() {
                    cand.peer_response_pending = false;
                }
            }
        }

        self.stats.udp_tx.on_sent(1, buf.len());
        Some((
            generation,
            Transmit {
                destination: self.path.remote,
                size: buf.len(),
                ecn: None,
                segment_size: None,
                src_ip: self.local_ip,
            },
        ))
    }

    pub(super) fn flush_ready_deferred_retire_cids(&mut self, now: Instant) {
        if self.deferred_retire_cids.is_empty() {
            return;
        }
        let oldest_in_flight = self.spaces[SpaceId::Data]
            .sent_packets
            .keys()
            .next()
            .copied();
        while let Some(front) = self.deferred_retire_cids.front() {
            let settled = oldest_in_flight.is_none_or(|oldest| oldest >= front.cutoff_pn);
            if !settled && now < front.fallback_deadline {
                break;
            }
            if let Some(done) = self.deferred_retire_cids.pop_front() {
                self.spaces[SpaceId::Data]
                    .pending
                    .retire_cids
                    .extend(done.sequences);
            }
        }
    }

    pub(super) fn candidate_path_timeout(&self) -> Option<Instant> {
        let cand_timeout = self.candidate_path.as_ref().map(|cand| {
            cand.next_probe_timeout
                .map_or(cand.deadline, |retransmit_at| {
                    cmp::min(retransmit_at, cand.deadline)
                })
        });
        let deferred_timeout = self
            .deferred_retire_cids
            .front()
            .map(|d| d.fallback_deadline);
        match (cand_timeout, deferred_timeout) {
            (Some(a), Some(b)) => Some(cmp::min(a, b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        }
    }

    pub(super) fn handle_candidate_path_timeout(&mut self, now: Instant) {
        self.flush_ready_deferred_retire_cids(now);
        let Some(cand) = self.candidate_path.as_mut() else {
            return;
        };
        if now >= cand.deadline {
            debug!(
                generation = cand.generation,
                "candidate path pre-validation timed out after 3 * PTO"
            );
            self.abort_candidate_path();
            return;
        }
        if cand.next_probe_timeout.is_some_and(|due| now >= due) {
            cand.next_probe_timeout = None;
            cand.challenge_pending = true;
        }
    }

    /// Abort any in-flight candidate whose reserved CID sequence was retired or promoted on the
    /// active path by a peer `NEW_CONNECTION_ID` `retire_prior_to` advance.
    pub(super) fn on_rem_cids_advanced(&mut self) {
        let invalidated = self
            .candidate_path
            .as_ref()
            .is_some_and(|cand| cand.rem_cid_seq <= self.rem_cids.active_seq());
        if !invalidated {
            return;
        }
        let Some(cand) = self.candidate_path.take() else {
            return;
        };
        // If `retire_prior_to` promoted `cand.rem_cid_seq` directly onto the active path after we
        // already used it on the candidate wire, rotate the active path forward if another CID
        // exists so the two paths remain unlinkable.
        if cand.cid_used_on_wire && cand.rem_cid_seq == self.rem_cids.active_seq() {
            self.update_rem_cid();
        }
        self.candidate_outcomes.push_back(CandidatePathOutcome::Aborted {
            generation: cand.generation,
        });
    }

    pub(super) fn commit_candidate_path(&mut self, now: Instant) {
        self.record_now(now);
        let Some(cand) = self.candidate_path.take() else {
            return;
        };
        let Some((reset_token, retired)) = self.rem_cids.commit_candidate(cand.rem_cid_seq) else {
            self.candidate_outcomes.push_back(CandidatePathOutcome::Aborted {
                generation: cand.generation,
            });
            return;
        };

        let pto = self.pto(SpaceId::Data);
        if !retired.is_empty() {
            let cutoff_pn = self.spaces[SpaceId::Data].next_packet_number;
            let has_old_in_flight = self.spaces[SpaceId::Data]
                .sent_packets
                .keys()
                .next()
                .is_some_and(|&oldest_pn| oldest_pn < cutoff_pn);
            if has_old_in_flight {
                self.deferred_retire_cids.push_back(DeferredCidRetirement {
                    cutoff_pn,
                    fallback_deadline: now + pto.saturating_mul(3),
                    sequences: retired,
                });
            } else {
                self.spaces[SpaceId::Data]
                    .pending
                    .retire_cids
                    .extend(retired);
            }
        }
        self.set_reset_token(reset_token);
        self.pending_migration_commit = Some(PendingMigrationCommit {
            peer_response: cand.peer_challenge,
        });

        let drain_duration = cmp::max(pto.saturating_mul(3), MIN_PREV_SOCKET_DRAIN_WINDOW);
        trace!(
            generation = cand.generation,
            new_rem_cid_seq = cand.rem_cid_seq,
            has_peer_challenge = cand.peer_challenge.is_some(),
            "committed validated candidate path"
        );
        self.candidate_outcomes
            .push_back(CandidatePathOutcome::Committed {
                generation: cand.generation,
                drain_duration,
            });
    }

    pub(super) fn abort_candidate_path(&mut self) {
        let Some(cand) = self.candidate_path.take() else {
            return;
        };
        if cand.cid_used_on_wire && self.rem_cids.retire_candidate(cand.rem_cid_seq) {
            self.spaces[SpaceId::Data]
                .pending
                .retire_cids
                .push(cand.rem_cid_seq);
        }
        self.candidate_outcomes.push_back(CandidatePathOutcome::Aborted {
            generation: cand.generation,
        });
    }

    /// Emit the atomic Commit Packet (`pn_commit`) first on the newly promoted socket ahead of
    /// any queued application `DATAGRAM` or `STREAM` frames.
    pub(super) fn send_migration_commit_packet(
        &mut self,
        now: Instant,
        buf: &mut Vec<u8>,
    ) -> Option<Transmit> {
        if self.state.is_closed() || self.spaces[SpaceId::Data].crypto.is_none() {
            self.pending_migration_commit = None;
            return None;
        }
        let commit = self.pending_migration_commit.take()?;

        let buf_capacity = cmp::max(
            usize::from(self.path.current_mtu()),
            usize::from(MIN_INITIAL_SIZE),
        );
        buf.reserve(buf_capacity);
        let mut builder = PacketBuilder::new(
            now,
            SpaceId::Data,
            self.rem_cids.active(),
            buf,
            buf_capacity,
            0,
            true,
            self,
        )?;

        let mut sent = SentFrames {
            non_retransmits: true,
            ..SentFrames::default()
        };

        if let Some(token) = commit.peer_response {
            trace!(
                token = format_args!("{token:016x}"),
                "PATH_RESPONSE (migration commit)"
            );
            buf.write(frame::FrameType::PATH_RESPONSE);
            buf.write(token);
            self.stats.frame_tx.path_response += 1;
        }

        while buf.len() + frame::RETIRE_CONNECTION_ID_SIZE_BOUND + 1 <= builder.max_size {
            let Some(seq) = self.spaces[SpaceId::Data].pending.retire_cids.pop() else {
                break;
            };
            trace!(sequence = seq, "RETIRE_CONNECTION_ID (migration commit)");
            buf.write(frame::FrameType::RETIRE_CONNECTION_ID);
            buf.write_var(seq);
            sent.retransmits.get_or_create().retire_cids.push(seq);
            self.stats.frame_tx.retire_connection_id += 1;
        }

        buf.write(frame::FrameType::PING);
        self.stats.frame_tx.ping += 1;
        self.spaces[SpaceId::Data].ping_pending = false;

        if commit.peer_response.is_some() {
            builder.pad_to(MIN_INITIAL_SIZE);
        }

        let exact_pn = builder.exact_number;
        builder.finish_and_track(now, self, Some(sent), buf);
        self.path
            .congestion
            .on_sent(now, buf.len() as u64, exact_pn);
        self.path.total_sent = self.path.total_sent.saturating_add(buf.len() as u64);
        self.stats.udp_tx.on_sent(1, buf.len());

        Some(Transmit {
            destination: self.path.remote,
            size: buf.len(),
            ecn: if self.path.sending_ecn {
                Some(EcnCodepoint::Ect0)
            } else {
                None
            },
            segment_size: None,
            src_ip: self.local_ip,
        })
    }
}
