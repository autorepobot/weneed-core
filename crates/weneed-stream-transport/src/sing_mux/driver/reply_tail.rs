// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Keep the original decoder through the final framed reply, including any
//! partial header it already owns. A released logical stream can still send FIN.

#[cfg(test)]
mod tests;

use super::{FramedSession, Framing, Incoming};
use crate::sing_mux::frame_end::EndReceipt;
use crate::sing_mux::frames::{Credit, Inbound};
use crate::sing_mux::wire::{YAMUX_FLAG_ACK, YAMUX_FLAG_FIN};
use std::io;
use std::sync::Arc;
use std::sync::atomic::Ordering;

// The read driver can finish before the pool starts retirement. Raw EOF
// alone cannot distinguish a complete response from a truncated header.
pub(super) enum ReplyState {
    Finished(Result<(), io::ErrorKind>),
    Draining(Box<ReplyTail>),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Initiator {
    Pool,
    Peer,
}

pub(super) struct ReplyTail {
    first_unused: u32,
    read: EndReceipt,
    write: Arc<EndReceipt>,
}

impl ReplyTail {
    fn closing_control(kind: Framing, msg: &Inbound) -> bool {
        if !msg.fin || msg.syn || msg.reset || !msg.data.is_empty() {
            return false;
        }
        if kind == Framing::Yamux {
            // The WINDOW_UPDATE length is a credit delta. At this boundary
            // accept a zero delta or bare DATA FIN, never grant new credit.
            return msg.yamux_flags & !YAMUX_FLAG_ACK == YAMUX_FLAG_FIN
                && matches!(msg.credit, None | Some(Credit::Yamux(0)));
        }
        msg.credit.is_none()
    }

    // Client IDs start at one, advance by two and never wrap on this carrier.
    pub(super) fn consume_fin(&self, protocol: Framing, frame: io::Result<Incoming>) -> bool {
        let result = match frame {
            Ok(Incoming::End) => Ok(()),
            Ok(Incoming::Stream(kind, msg))
                if kind == protocol
                    && msg.sid & 1 == 1
                    && msg.sid < self.first_unused
                    && Self::closing_control(kind, &msg) =>
            {
                return true;
            }
            Ok(_) => Err(io::ErrorKind::InvalidData),
            Err(error) => Err(error.kind()),
        };
        self.read.complete(result);
        false
    }

    pub(super) fn stop(&self, cause: io::ErrorKind) {
        self.read.complete(Err(cause));
        self.write.complete(Err(cause));
    }
}

impl FramedSession {
    pub(in crate::sing_mux) fn idle_drain_started(&self) -> bool {
        matches!(self.reply_tail.get(), Some(ReplyState::Draining(_)))
    }

    pub(super) fn record_reply_failure(&self, kind: io::ErrorKind) {
        if let ReplyState::Draining(tail) = self
            .reply_tail
            .get_or_init(|| ReplyState::Finished(Err(kind)))
        {
            tail.read.complete(Err(kind));
        }
    }

    // The same gate protects opens, ID assignment and the final cutoff.
    // Publish the write barrier only after releasing the peer table.
    fn seal(&self, initiator: Initiator) -> io::Result<&ReplyState> {
        let peers = self.peers();
        if initiator == Initiator::Pool && !peers.is_empty() {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        let mut start = false;
        let state = self.reply_tail.get_or_init(|| {
            // A physical EOF with live peers is still terminal for their
            // flows. Only idle clients can drain the remaining writer.
            if !peers.is_empty() {
                return ReplyState::Finished(Ok(()));
            }
            start = true;
            ReplyState::Draining(Box::new(ReplyTail {
                first_unused: self.next_sid.load(Ordering::Relaxed),
                read: EndReceipt::default(),
                write: Arc::default(),
            }))
        });
        drop(peers);
        if start
            && let ReplyState::Draining(tail) = state
            && let Err(error) = self.output.finish_requests(Arc::clone(&tail.write))
        {
            tail.stop(error.kind());
        }
        Ok(state)
    }

    pub(super) async fn peer_eof(&self) -> io::Result<()> {
        match self.seal(Initiator::Peer)? {
            ReplyState::Finished(result) => (*result).map_err(io::Error::from),
            ReplyState::Draining(tail) => {
                // Dropping the driver here would discard already accepted
                // bytes, including a partially transmitted frame.
                tail.read.complete(Ok(()));
                tail.write.wait().await
            }
        }
    }

    pub(in crate::sing_mux) async fn finish_replies(&self) -> io::Result<()> {
        match self.seal(Initiator::Pool)? {
            ReplyState::Finished(result) => (*result).map_err(io::Error::from),
            ReplyState::Draining(tail) => {
                tokio::try_join!(biased; tail.read.wait(), tail.write.wait())?;
                Ok(())
            }
        }
    }
}
