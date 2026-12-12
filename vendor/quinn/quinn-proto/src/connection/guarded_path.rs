use super::*;

/// One authenticated candidate is probed separately from the admitted path.
pub(super) struct GuardedPath {
    remote: SocketAddr,
    highest_packet: u64,
    received: u64,
    sent: u64,
    challenge: u64,
    challenge_sent: Option<(Instant, bool)>,
    response: Option<u64>,
    reachable: bool,
    validated: bool,
    requested_migration: bool,
}

pub(super) enum PathAdmission {
    Pending,
    Approved,
    Denied,
}

impl Connection {
    /// A candidate's application frames and packet number stay unacknowledged
    /// until the path proves return reachability and receives approval.
    pub(super) fn admit_guarded_path_packet(
        &mut self,
        now: Instant,
        remote: SocketAddr,
        packet: &Packet,
        number: u64,
    ) -> PathAdmission {
        if !matches!(self.state, State::Established)
            || self.spaces[SpaceId::Data].dedup.may_be_duplicate(number)
            || self
                .guarded_path
                .as_ref()
                .is_some_and(|path| path.remote != remote)
        {
            return PathAdmission::Pending;
        }

        let mut response = None;
        let mut challenge_answered = false;
        let mut non_probing = false;
        let Ok(frames) = frame::Iter::new(packet.payload.clone().freeze()) else {
            return PathAdmission::Pending;
        };
        for frame in frames {
            match frame {
                Ok(Frame::PathChallenge(challenge)) => response = Some(challenge),
                Ok(Frame::PathResponse(answer)) => {
                    challenge_answered |= self.guarded_path.as_ref().is_some_and(|path| {
                        path.challenge_sent.is_some() && answer == path.challenge
                    });
                }
                Ok(Frame::Padding | Frame::NewConnectionId(_)) => {}
                Ok(_) => non_probing = true,
                Err(_) => return PathAdmission::Pending,
            }
        }

        let bytes = (packet.header_data.len() + packet.payload.len()) as u64;
        if let Some(path) = self.guarded_path.as_mut() {
            if number > path.highest_packet {
                path.highest_packet = number;
                path.received = path.received.saturating_add(bytes);
                path.response = response.or(path.response);
            }
        } else {
            self.timers
                .set(Timer::PathValidation, now + 3 * self.pto(SpaceId::Data));
            self.guarded_path = Some(GuardedPath {
                remote,
                highest_packet: number,
                received: bytes,
                sent: 0,
                challenge: self.rng.random(),
                challenge_sent: None,
                response,
                reachable: false,
                validated: false,
                requested_migration: false,
            });
        }
        let path = self.guarded_path.as_mut().expect("initialized candidate");
        path.requested_migration |= non_probing && number >= self.spaces[SpaceId::Data].rx_packet;
        if challenge_answered {
            path.reachable = true;
            if path.challenge_sent.is_some_and(|(_, padded)| padded) {
                path.validated = true;
            } else {
                // Confirm the minimum QUIC datagram size after an initial
                // anti-amplification-limited probe proved reachability.
                path.challenge = self.rng.random();
                path.challenge_sent = None;
            }
        }
        if !path.validated || !path.requested_migration {
            return PathAdmission::Pending;
        }

        self.guarded_path = None;
        self.timers.stop(Timer::PathValidation);
        let ConnectionSide::Server { server_config } = &self.side else {
            unreachable!("peer address admission is a server option");
        };
        if remote.ip().to_canonical() != self.path.remote.ip().to_canonical()
            && !server_config.allows_peer(remote)
        {
            return PathAdmission::Denied;
        }

        let mut new_path = self.new_remote_path(now, remote);
        new_path.validated = true;
        let previous = mem::replace(&mut self.path, new_path);
        self.prev_path = Some((self.rem_cids.active(), previous));
        self.update_rem_cid();
        self.spin = false;
        trace!(%remote, "validated peer path admitted");
        PathAdmission::Approved
    }

    pub(super) fn send_guarded_path_probe(
        &mut self,
        now: Instant,
        buf: &mut Vec<u8>,
    ) -> Option<Transmit> {
        if self.state.is_closed() {
            return None;
        }
        let path = self.guarded_path.as_ref()?;
        let probe_due = !path.validated
            && path
                .challenge_sent
                .is_none_or(|(sent, _)| now >= sent + self.pto(SpaceId::Data));
        let response = path.response;
        if !probe_due && response.is_none() {
            return None;
        }

        let max_size = u64::from(MIN_INITIAL_SIZE);
        let budget = if path.reachable {
            max_size
        } else {
            max_size.min(path.received.saturating_mul(3).saturating_sub(path.sent))
        } as usize;
        let min_size = self.predict_1rtt_overhead(None)
            + 9 * (usize::from(probe_due) + usize::from(response.is_some()));
        if budget < min_size {
            return None;
        }

        let destination = path.remote;
        let challenge = path.challenge;
        let padded = budget == usize::from(MIN_INITIAL_SIZE)
            && (!probe_due || path.challenge_sent.is_none_or(|(_, padded)| padded));
        buf.reserve(budget);
        let mut builder = PacketBuilder::new(
            now,
            SpaceId::Data,
            self.rem_cids.active(),
            buf,
            budget,
            0,
            false,
            self,
        )?;
        if probe_due {
            buf.write(frame::FrameType::PATH_CHALLENGE);
            buf.write(challenge);
            self.stats.frame_tx.path_challenge += 1;
        }
        if let Some(response) = response {
            buf.write(frame::FrameType::PATH_RESPONSE);
            buf.write(response);
            self.stats.frame_tx.path_response += 1;
        }
        if padded {
            builder.pad_to(MIN_INITIAL_SIZE);
        }
        builder.finish(self, now, buf);
        let path = self.guarded_path.as_mut().expect("pending path probe");
        path.sent = path.sent.saturating_add(buf.len() as u64);
        if probe_due {
            path.challenge_sent = Some((now, padded));
        }
        path.response = None;
        self.stats.udp_tx.on_sent(1, buf.len());
        Some(Transmit {
            destination,
            size: buf.len(),
            ecn: None,
            segment_size: None,
            src_ip: self.local_ip,
        })
    }
}
