// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! H2 packet waits retain the original request payload and original lifetime.
//! No request deadline is invented where H2 exposes only cancellation/reset.
use crate::PacketUpServerError;
use crate::xhttp_h1_packet_backpressure::{
    H1PacketAdmissionContext, H1PacketAdmissionLifetime, H1PacketBackpressureObserver,
    H1PacketBackpressureSnapshot, H1PacketCapacityWait,
};
use weneed_reality_server_flight::CancellationToken;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use weneed_transport_core::PacketInboxError;

pub struct H2PacketAdmissionLifetime {
    endpoint: CancellationToken,
    connection: Option<CancellationToken>,
    ended: AtomicBool,
}
impl H2PacketAdmissionLifetime {
    #[must_use]
    pub fn new(endpoint: CancellationToken, connection: Option<CancellationToken>) -> Self {
        Self {
            endpoint,
            connection,
            ended: AtomicBool::new(false),
        }
    }
    pub fn finish(&self) {
        self.ended.store(true, Ordering::Release);
    }
    pub fn is_finished(&self) -> bool {
        self.ended.load(Ordering::Acquire)
            || self.endpoint.is_cancelled()
            || self
                .connection
                .as_ref()
                .is_some_and(CancellationToken::is_cancelled)
    }
    pub async fn cancelled(&self) -> H2PacketRequestEnd {
        tokio::select! {biased;
            ()=self.endpoint.cancelled()=>H2PacketRequestEnd::EndpointCancelled,
            ()=async{if let Some(connection)=&self.connection{connection.cancelled().await;}else{std::future::pending::<()>().await;}}=>H2PacketRequestEnd::ConnectionCancelled,
        }
    }
}
#[derive(Clone, Copy)]
pub enum PacketAdmissionAuthority<'a> {
    H1(&'a H1PacketAdmissionLifetime),
    H2(&'a H2PacketAdmissionLifetime),
    #[cfg(feature = "transport-xhttp-h3")]
    H3(&'a CancellationToken),
}
impl PacketAdmissionAuthority<'_> {
    #[must_use]
    pub fn is_finished(self) -> bool {
        match self {
            Self::H1(value) => value.is_finished(),
            Self::H2(value) => value.is_finished(),
            #[cfg(feature = "transport-xhttp-h3")]
            Self::H3(stop) => stop.is_cancelled(),
        }
    }
}
#[derive(Clone, Copy)]
pub struct H2PacketAdmissionContext<'a> {
    pub lifetime: &'a H2PacketAdmissionLifetime,
    pub observation: &'a H2PacketBackpressureObserver,
}
#[derive(Clone, Copy)]
pub enum PacketAdmissionWaitContext<'a> {
    H1(H1PacketAdmissionContext<'a>),
    H2(H2PacketAdmissionContext<'a>),
    #[cfg(feature = "transport-xhttp-h3")]
    H3(&'a CancellationToken),
}

impl<'a> PacketAdmissionWaitContext<'a> {
    pub(crate) fn authority(self) -> PacketAdmissionAuthority<'a> {
        match self {
            Self::H1(context) => PacketAdmissionAuthority::H1(context.lifetime),
            Self::H2(context) => PacketAdmissionAuthority::H2(context.lifetime),
            #[cfg(feature = "transport-xhttp-h3")]
            Self::H3(stop) => PacketAdmissionAuthority::H3(stop),
        }
    }
}

#[derive(Debug)]
pub enum H2PacketRequestEnd {
    PeerReset(h2::Reason),
    Connection(h2::Error),
    EndpointCancelled,
    ConnectionCancelled,
}
impl std::fmt::Display for H2PacketRequestEnd {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::PeerReset(reason) => {
                write!(f, "original H2 SendResponse poll_reset returned {reason}")
            }
            Self::Connection(error) => {
                write!(f, "original H2 SendResponse poll_reset failed: {error}")
            }
            Self::EndpointCancelled => {
                f.write_str("original endpoint cancellation ended H2 packet admission")
            }
            Self::ConnectionCancelled => f.write_str(
                "original authenticated connection cancellation ended H2 packet admission",
            ),
        }
    }
}
impl std::error::Error for H2PacketRequestEnd {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Connection(error) => Some(error),
            _ => None,
        }
    }
}

/// The value-only waiting layout is shared with H1, but the observer instance
/// and counters here belong exclusively to this H2 router/endpoint.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct H2PacketBackpressureSnapshot {
    pub waiting: H1PacketBackpressureSnapshot,
    pub packet_budget_rejections: usize,
    pub byte_budget_rejections: usize,
    pub request_resets: usize,
    pub request_connection_errors: usize,
    pub endpoint_cancels: usize,
    pub connection_cancels: usize,
}
impl H2PacketBackpressureSnapshot {
    #[must_use]
    pub fn is_drained(self) -> bool {
        self.waiting.is_drained()
    }
}
#[derive(Default)]
pub struct H2PacketBackpressureObserver {
    waiting: H1PacketBackpressureObserver,
    counters: Mutex<H2PacketBackpressureSnapshot>,
}
impl H2PacketBackpressureObserver {
    pub fn snapshot(&self) -> H2PacketBackpressureSnapshot {
        let mut snapshot = *self
            .counters
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        snapshot.waiting = self.waiting.snapshot();
        snapshot
    }
    pub fn begin(&self, payload: &[u8], capacity: usize) -> H1PacketCapacityWait<'_> {
        self.waiting.begin(payload, capacity)
    }
    pub fn budget_rejected(&self, error: PacketUpServerError) {
        let mut s = self
            .counters
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match error {
            PacketUpServerError::Inbox(PacketInboxError::PacketBudgetExceeded) => {
                s.packet_budget_rejections += 1;
            }
            PacketUpServerError::Inbox(PacketInboxError::ByteBudgetExceeded) => {
                s.byte_budget_rejections += 1;
            }
            _ => {}
        }
    }
    pub fn ended(&self, end: &H2PacketRequestEnd) {
        let mut s = self
            .counters
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match end {
            H2PacketRequestEnd::PeerReset(_) => s.request_resets += 1,
            H2PacketRequestEnd::Connection(_) => s.request_connection_errors += 1,
            H2PacketRequestEnd::EndpointCancelled => s.endpoint_cancels += 1,
            H2PacketRequestEnd::ConnectionCancelled => s.connection_cancels += 1,
        }
    }
}
