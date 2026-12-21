// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Admission between publishing a physical task and reserving its first stream.
//! Only the dialing request owns a fresh session. Reuse and maintenance see
//! it as idle only after both the first stream and its borrower have retired.

use super::{AnyTlsSessionInner, IdleClose, Kind, Phase, SessionOpenError, SessionState};
use std::sync::Arc;

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum Origin {
    Fresh,
    Idle,
}

pub(super) struct Candidate {
    session: Arc<AnyTlsSessionInner>,
    origin: Origin,
}

impl Candidate {
    pub(super) fn created(session: Arc<AnyTlsSessionInner>) -> Self {
        Self {
            session,
            origin: Origin::Fresh,
        }
    }

    pub(super) fn reuse(session: Arc<AnyTlsSessionInner>) -> Self {
        Self {
            session,
            origin: Origin::Idle,
        }
    }

    pub(super) fn session(&self) -> &Arc<AnyTlsSessionInner> {
        &self.session
    }

    pub(super) const fn origin(&self) -> Origin {
        self.origin
    }
}

impl Drop for Candidate {
    fn drop(&mut self) {
        if self.origin == Origin::Idle {
            return;
        }
        {
            let mut state = self.session.state();
            // reserve_stream moves the state out of FirstBorrow under this
            // lock. It can never return to it, even on a later reuse.
            if state.closing || state.idle_close != IdleClose::FirstBorrow {
                return;
            }
            state.closing = true;
            state.accepting_new = false;
        }
        // Leave removal and network release to the physical task supervisor.
        self.session.poison(Phase::Shutdown, Kind::Cancelled);
    }
}

impl SessionState {
    pub(super) fn idle(&self) -> bool {
        !self.closing
            && self.idle_close == IdleClose::Eligible
            && self.borrowed.is_none()
            && self.active == 0
    }

    pub(super) fn check_borrow(&self, origin: Origin) -> Result<(), SessionOpenError> {
        if !self.accepting_new {
            return Err(SessionOpenError::ScopeMismatch);
        }
        let expected = match origin {
            Origin::Idle => IdleClose::Eligible,
            Origin::Fresh => IdleClose::FirstBorrow,
        };
        if self.idle_close != expected || self.borrowed.is_some() || self.active != 0 {
            return Err(SessionOpenError::Unavailable);
        }
        Ok(())
    }

    pub(super) fn claim_idle_close(&mut self) -> bool {
        if !self.idle() {
            return false;
        }
        self.idle_close = IdleClose::Claimed;
        self.closing = true;
        self.accepting_new = false;
        true
    }
}
