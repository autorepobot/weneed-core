// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! The owner and queued writer must agree on the remaining permission
//! to use this route. A parent policy can expire during a successful open.

use super::{CancellationToken, TcpDispatchError, UdpDispatchError};
use crate::connection_policy::AdmittedPolicyWatch;

#[derive(Debug)]
pub(crate) struct WriteAdmission {
    session: CancellationToken,
    account: Option<CancellationToken>,
    kick: CancellationToken,
    policy: Option<AdmittedPolicyWatch>,
}

impl WriteAdmission {
    #[cfg(feature = "udp-relay")]
    pub(crate) fn new(
        session: &CancellationToken,
        account: Option<&CancellationToken>,
        kick: &CancellationToken,
        policy: Option<AdmittedPolicyWatch>,
    ) -> Self {
        Self {
            session: session.clone(),
            account: account.cloned(),
            kick: kick.clone(),
            policy,
        }
    }

    pub(crate) fn revoked(&self) -> bool {
        self.session.is_cancelled()
            || self
                .account
                .as_ref()
                .is_some_and(CancellationToken::is_cancelled)
            || self.kick.is_cancelled()
            || self
                .policy
                .as_ref()
                .is_some_and(AdmittedPolicyWatch::is_cancelled_or_expired)
    }

    pub(crate) fn check(&self) -> Result<(), UdpDispatchError> {
        if self.revoked() {
            return Err(UdpDispatchError::Dispatch(TcpDispatchError::Cancelled));
        }
        Ok(())
    }

    #[cfg(feature = "udp-relay")]
    pub(crate) async fn cancelled(&self) {
        tokio::select! {
            biased;
            () = self.session.cancelled() => {}
            () = async {
                if let Some(account) = &self.account {
                    account.cancelled().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
            () = self.kick.cancelled() => {}
            () = async {
                if let Some(policy) = &self.policy {
                    policy.wait_cancelled_or_expired().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
        }
    }
}
