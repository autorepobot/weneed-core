// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! One connection-owned monitor for the admission and drain phases of H2 and H3.
//! Re-entering an accept or join loop keeps both the waiter and the deadline.

use std::future::{Future, pending};
use std::pin::Pin;
use tokio::time::{Instant, sleep_until};
use weneed_tls_certs::tls_client_auth::{
    ClientAuthStatus, ClientCertificateAdmission, mtls_drain_timeout,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Update {
    Drain,
    Revoked,
    Deadline,
}

type Waiter = Pin<Box<dyn Future<Output = Update> + Send>>;

#[derive(Default)]
pub(crate) struct ConnectionWatch {
    waiter: Option<Waiter>,
    draining: bool,
}

impl ConnectionWatch {
    pub(crate) fn new(admission: Option<&ClientCertificateAdmission>) -> Self {
        let mut watch = Self::default();
        if let Some(admission) = admission.filter(|adm| adm.needs_monitoring()).cloned() {
            watch.waiter = Some(Box::pin(async move {
                match admission.wait_invalidated().await {
                    ClientAuthStatus::GenerationRotated {
                        still_verified: false,
                    } => Update::Revoked,
                    _ => Update::Drain,
                }
            }));
        }
        watch
    }

    pub(crate) fn begin_drain(&mut self, admission: Option<&ClientCertificateAdmission>) {
        if self.draining {
            return;
        }
        let Some(admission) = admission.cloned() else {
            return;
        };
        self.draining = true;
        let deadline = Instant::now() + mtls_drain_timeout(None);
        self.waiter = Some(Box::pin(async move {
            tokio::select! {
                biased;
                () = admission.wait_explicit_revocation() => Update::Revoked,
                () = sleep_until(deadline) => Update::Deadline,
            }
        }));
    }

    pub(crate) fn draining(&self) -> bool {
        self.draining
    }

    pub(crate) fn watching(&self) -> bool {
        self.waiter.is_some()
    }

    pub(crate) async fn next(&mut self) -> Update {
        let Some(waiter) = self.waiter.as_mut() else {
            return pending().await;
        };
        let update = waiter.await;
        self.waiter = None;
        update
    }
}

#[cfg(test)]
#[path = "watch_tests.rs"]
mod tests;
