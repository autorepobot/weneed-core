// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Ordinary HTTP and the underlying carrier have different termination events.
//! Closing admission to client reads still permits draining owned payload.
//! An HTTP rejection or withdrawal of write permission forbids new submissions.

use std::io;
use std::time::Duration;

use weneed_reality_server_flight::CancellationToken;

use super::HTTP_CLOSE_GRACE;
use crate::native_socks_relay::{AsyncPolicyMonitor, upload_idle_after_response};
use crate::native_socks_transport::{NativeStreamingWrite, StreamEndWatch};
use crate::policy_types::GroupCancellation;

pub(super) struct UploadAdmission<'a> {
    caller: &'a CancellationToken,
    groups: &'a [GroupCancellation],
    rejected: CancellationToken,
    terminal: Option<CancellationToken>,
    input_idle: Option<(CancellationToken, Duration)>,
    peer: Option<CancellationToken>,
    watch: StreamEndWatch,
}

impl<'a> UploadAdmission<'a> {
    pub(super) fn new(
        writer: &impl NativeStreamingWrite,
        policy: Option<&AsyncPolicyMonitor>,
        caller: &'a CancellationToken,
        groups: &'a [GroupCancellation],
    ) -> Self {
        let watch = writer.end_watch();
        // A carrier with its own close signal can permit uploads past a
        // logical response EOF. Never cancel a transport-owned token here.
        let end = writer.end_policy();
        let (terminal, input_idle) = if matches!(watch, StreamEndWatch::CarrierClose(_)) {
            (None, None)
        } else if end.response_stops_upload() {
            (Some(CancellationToken::new()), None)
        } else {
            let idle = upload_idle_after_response(policy, end);
            (None, idle.map(|limit| (CancellationToken::new(), limit)))
        };
        #[cfg(feature = "transport-mkcp")]
        let peer = writer.peer_upload_stop();
        #[cfg(not(feature = "transport-mkcp"))]
        let peer = None;
        Self {
            caller,
            groups,
            rejected: CancellationToken::new(),
            terminal,
            input_idle,
            peer,
            watch,
        }
    }

    pub(super) fn reject(&self) {
        self.rejected.cancel();
    }

    pub(super) fn rejected(&self) -> bool {
        self.rejected.is_cancelled()
    }

    pub(super) fn response_eof(&self) -> Option<Duration> {
        if let Some(terminal) = &self.terminal {
            terminal.cancel();
        }
        if let Some((start, _)) = &self.input_idle {
            start.cancel();
        }
        self.watch.begin_response_close()
    }

    // Own this timer only for one wait on client input. A new read gets
    // the full idle interval. A pending carrier write has no such timer.
    pub(super) async fn input_expired(&self) {
        if let Some((start, limit)) = &self.input_idle {
            start.cancelled().await;
            tokio::time::sleep(*limit).await;
        } else {
            std::future::pending::<()>().await;
        }
    }

    // A short completion can withdraw the caller or group from within
    // the same poll. The outer select cannot observe that transition yet.
    pub(super) fn check_session(&self) -> io::Result<()> {
        if self.caller.is_cancelled() {
            return Err(io::ErrorKind::Interrupted.into());
        }
        if self.groups.iter().any(GroupCancellation::is_cancelled) {
            return Err(io::ErrorKind::ConnectionAborted.into());
        }
        Ok(())
    }

    pub(super) async fn expired(&self, final_head: &CancellationToken) {
        if self.peer.is_none() && !matches!(self.watch, StreamEndWatch::CarrierClose(_)) {
            return self.watch.expired().await;
        }
        // A carrier can withdraw admission while a write is still pending.
        // Bound the wait for a final head even when that write never wakes.
        let missing_reply = async {
            self.wait_for_read_stop().await;
            tokio::select! {
                biased;
                () = final_head.cancelled() => std::future::pending::<()>().await,
                () = tokio::time::sleep(HTTP_CLOSE_GRACE) => {}
            }
        };
        tokio::select! {
            () = self.watch.expired() => {}
            () = missing_reply => {}
        }
    }

    fn read_stop(&self) -> Option<&CancellationToken> {
        if let StreamEndWatch::CarrierClose(token) = &self.watch {
            Some(token)
        } else {
            self.terminal.as_ref()
        }
    }

    pub(super) fn writes_stopped(&self) -> bool {
        self.rejected()
            || self
                .peer
                .as_ref()
                .is_some_and(CancellationToken::is_cancelled)
    }

    pub(super) async fn wait_for_read_stop(&self) {
        let terminal = self.read_stop();
        if terminal.is_none() && self.peer.is_none() {
            return self.rejected.cancelled().await;
        }
        tokio::select! {
            () = self.rejected.cancelled() => {}
            () = wait_for(terminal) => {}
            () = wait_for(self.peer.as_ref()) => {}
        }
    }
}

async fn wait_for(token: Option<&CancellationToken>) {
    match token {
        Some(token) => token.cancelled().await,
        None => std::future::pending().await,
    }
}
