// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Transport-independent submission for `WireGuard` peer operations.
mod content;
pub(in crate::api_runtime) mod errors;
#[cfg(test)]
mod fingerprints;
mod http;
mod result;

use super::ApiEndpointState;
use crate::api_runtime::RuntimeMutationError;
use crate::api_runtime::operations::{
    Action, Admission, AdmissionError, Answer, Identity, MatchTag, Reservation, Snapshot, Subject,
    Terminal,
};
use crate::inbound_accounts::{EndpointPeerCommand, InboundAccountError, InboundAccountManager};
pub(in crate::api_runtime) use content::Change;
use std::sync::Arc;

pub(super) use http::write;

pub(in crate::api_runtime) const HEADER: &str = "weneed-operation-id";

pub(in crate::api_runtime) enum Problem {
    Revoked,
    Forbidden,
    Invalid(&'static str),
    Registration(AdmissionError),
    Submission(RuntimeMutationError<InboundAccountError>),
}

impl From<AdmissionError> for Problem {
    fn from(value: AdmissionError) -> Self {
        Self::Registration(value)
    }
}

pub(in crate::api_runtime) enum Progress {
    Finished(Arc<Answer>),
    Condensed(Terminal),
    InFlight,
}

impl From<Snapshot> for Progress {
    fn from(snapshot: Snapshot) -> Self {
        match snapshot {
            Snapshot::Full(_, Some(answer)) => Self::Finished(answer),
            Snapshot::Full(_, None) => Self::InFlight,
            Snapshot::Compact(status) => Self::Condensed(status),
        }
    }
}

pub(in crate::api_runtime) struct Accepted {
    pub id: Identity,
    pub progress: Progress,
}

pub(in crate::api_runtime) fn identifier(
    headers: &::http::HeaderMap,
) -> Result<Option<Identity>, Problem> {
    let mut values = headers.get_all(HEADER).iter();
    let Some(first) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(Problem::Invalid("invalid operation ID"));
    }
    let value = first
        .to_str()
        .map_err(|_| Problem::Invalid("invalid operation ID"))?;
    Identity::parse(value).map(Some).map_err(Problem::Invalid)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::api_runtime) enum Wait {
    Device,
    Accepted,
}

pub(in crate::api_runtime) fn wait_mode(headers: &::http::HeaderMap) -> Result<Wait, Problem> {
    let mut values = headers.get_all("weneed-operation-wait").iter();
    match (values.next(), values.next()) {
        (None, None) => Ok(Wait::Device),
        (Some(value), None) if value.as_bytes() == b"accepted" => Ok(Wait::Accepted),
        _ => Err(Problem::Invalid("invalid operation wait preference")),
    }
}

pub(in crate::api_runtime) struct Write<'a> {
    pub wait: Wait,
    pub state: &'a ApiEndpointState,
    pub action: Action,
    pub endpoint: &'a str,
    pub account: Option<&'a str>,
    pub condition: Option<u64>,
    pub requested: Option<Identity>,
}

impl Write<'_> {
    fn authorized(&self) -> Result<(), Problem> {
        if self.state.operation_scope().is_none() {
            return Err(Problem::Revoked);
        }
        if self.state.read_only {
            return Err(Problem::Forbidden);
        }
        Ok(())
    }

    pub(in crate::api_runtime) async fn execute(self, body: &[u8]) -> Result<Accepted, Problem> {
        self.authorized()?;
        let change = Change::parse(self.action, body)?;
        self.execute_change(change).await
    }

    pub(in crate::api_runtime) async fn execute_change(
        self,
        change: Change,
    ) -> Result<Accepted, Problem> {
        self.authorized()?;
        if change.action() != self.action {
            return Err(Problem::Invalid("mismatched peer operation"));
        }
        let version = change.version(self.condition)?;
        let subject = Subject {
            action: self.action,
            endpoint: self.endpoint.into(),
            account: self.account.map(Arc::from),
        };
        let registry = &self.state.bridge.operations;
        let fingerprint = change.fingerprint(registry, &subject, version)?;
        let (id, registration) = match &self.requested {
            Some(value) => {
                let admission = registry.begin(value.clone(), subject, fingerprint).await?;
                (value.clone(), admission)
            }
            None => registry.generate(subject, fingerprint)?,
        };
        self.authorized()?;
        let progress = match registration {
            Admission::Replay(view) => Progress::from(view),
            Admission::Fresh(proposal) => self.dispatch(proposal, version, change).await?,
        };
        Ok(Accepted { id, progress })
    }

    async fn dispatch(
        &self,
        proposal: Reservation,
        version: Option<u64>,
        change: Change,
    ) -> Result<Progress, Problem> {
        let tag = self.endpoint;
        let account = || self.account.ok_or(Problem::Invalid("missing account ID"));
        match change {
            Change::Create(value) => {
                self.submit(
                    proposal,
                    version,
                    |m| m.prepare_endpoint_create(tag, &value),
                    result::mutation,
                )
                .await
            }
            Change::Patch(value) => {
                let peer = account()?;
                self.submit(
                    proposal,
                    version,
                    |m| m.prepare_endpoint_patch(tag, peer, &value),
                    result::mutation,
                )
                .await
            }
            Change::Delete(_) => {
                let peer = account()?;
                self.submit(
                    proposal,
                    version,
                    |m| m.prepare_endpoint_delete(tag, peer),
                    result::deletion,
                )
                .await
            }
            Change::Kick(_) => {
                let peer = account()?;
                let endpoint = tag.to_owned();
                self.submit(
                    proposal,
                    version,
                    |m| m.prepare_endpoint_kick(tag, peer),
                    move |generation, dirty, value| {
                        result::kick(generation, dirty, &endpoint, value)
                    },
                )
                .await
            }
        }
    }

    async fn submit<T: Send + 'static>(
        &self,
        proposal: Reservation,
        version: Option<u64>,
        prepare: impl FnOnce(
            &Arc<InboundAccountManager>,
        ) -> Result<EndpointPeerCommand<T>, InboundAccountError>,
        project: impl FnOnce(u64, bool, T) -> Answer + Send + 'static,
    ) -> Result<Progress, Problem> {
        let bridge = &self.state.bridge;
        let manager = bridge
            .handles()
            .inbound_accounts
            .ok_or(Problem::Registration(AdmissionError::Unavailable))?;
        let key = std::sync::OnceLock::new();
        let on_admission = &key;
        let response = bridge
            .submit_peer(
                version,
                &manager,
                &self.state.auth_revoke,
                self.action != Action::Kick,
                || prepare(&manager),
                move || {
                    let owner = proposal.accept();
                    on_admission.get_or_init(|| owner.key());
                    move |outcome| {
                        owner.finish(match outcome {
                            Ok((generation, dirty, value)) => project(generation, dirty, value),
                            Err(error) => result::failure(&error),
                        })
                    }
                },
            )
            .map_err(Problem::Submission)?;
        // A committed result can be visible before the completion event
        // wakes the one-shot receiver. A later use of this ID must never
        // satisfy an earlier wait.
        let terminal = || key.get().and_then(|key| bridge.operations.completed(key));
        if self.wait == Wait::Accepted {
            drop(response);
            return Ok(terminal().map_or(Progress::InFlight, Progress::from));
        }
        match response.await {
            Ok(answer) => Ok(Progress::Finished(answer)),
            Err(InboundAccountError::DeviceTimedOut) => {
                Ok(terminal().map_or(Progress::InFlight, Progress::from))
            }
            Err(InboundAccountError::DeviceReceiptLost) => Ok(terminal().map_or_else(
                || Progress::Finished(Arc::new(Answer::Lost)),
                Progress::from,
            )),
            Err(error) => Err(Problem::Submission(RuntimeMutationError::Inner(error))),
        }
    }
}
