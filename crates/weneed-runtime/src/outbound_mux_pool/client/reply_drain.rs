// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! A retiring Mux.Cool stream can receive the peer's final END after the
//! local stream lease has gone. Only the original decoder owns those bytes.

use super::{MuxFrame, MuxStatus};
use crate::vless_reverse::ReverseWireError;
use std::io;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU32, Ordering};
use tokio::sync::Notify;

#[derive(Default)]
pub(super) struct ReplyDrain {
    first_unused: AtomicU32,
    result: OnceLock<Result<(), io::ErrorKind>>,
    finished: Notify,
}

impl ReplyDrain {
    pub(super) fn seal(&self, first_unused: u32) {
        self.first_unused.store(first_unused, Ordering::Release);
    }

    pub(super) fn consume_control(&self, frame: &MuxFrame) -> Result<bool, io::ErrorKind> {
        let limit = self.first_unused.load(Ordering::Acquire);
        if limit == 0 {
            return Ok(false);
        }
        // IDs start at one and are never reused on this carrier. An empty
        // UDP datagram still owns a DATA field and is not a control frame.
        let known = match frame.status {
            MuxStatus::End => frame.session_id != 0 && u32::from(frame.session_id) < limit,
            MuxStatus::KeepAlive => frame.session_id == 0,
            MuxStatus::New | MuxStatus::Keep => false,
        };
        if known && frame.opt == 0 && frame.payload.is_none() {
            Ok(true)
        } else {
            Err(io::ErrorKind::InvalidData)
        }
    }

    pub(super) fn complete(&self, result: Result<(), io::ErrorKind>) {
        self.result.get_or_init(|| result);
        self.finished.notify_waiters();
    }

    pub(super) async fn wait(&self) -> Result<(), io::ErrorKind> {
        loop {
            let done = self.finished.notified();
            tokio::pin!(done);
            done.as_mut().enable();
            if let Some(result) = self.result.get() {
                return *result;
            }
            done.await;
        }
    }
}

pub(super) fn wire_error(error: &ReverseWireError) -> io::ErrorKind {
    match error {
        ReverseWireError::UnexpectedEof => io::ErrorKind::UnexpectedEof,
        ReverseWireError::Io(kind) => *kind,
        _ => io::ErrorKind::InvalidData,
    }
}
