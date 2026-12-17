// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Mutation admission and commit are independent of the management transport.

use super::{ApiEndpointState, bridge::SelectionJobError};
use crate::{OutboundGroupSelectError, log_runtime::push_json_str};

pub(super) struct GroupSelection<'a>(&'a ApiEndpointState);

pub(super) struct Selection {
    group: String,
    member: String,
    changed: bool,
}

#[derive(Debug)]
pub(super) enum SelectionFailure {
    Admission(SelectionJobError),
    Selection(OutboundGroupSelectError),
}

impl<'a> GroupSelection<'a> {
    pub(super) fn admit(state: &'a ApiEndpointState) -> Option<Self> {
        (!state.read_only).then_some(Self(state))
    }

    pub(super) async fn commit(
        self,
        group: String,
        member: String,
    ) -> Result<Selection, SelectionFailure> {
        self.0
            .bridge
            .run_selection(&self.0.auth_revoke, move |handles| {
                let changed = handles
                    .outbound_groups
                    .ok_or(OutboundGroupSelectError::GroupNotFound)?
                    .select_member(&group, &member)?;
                Ok(Selection {
                    group,
                    member,
                    changed,
                })
            })
            .await
            .map_err(SelectionFailure::Admission)?
            .map_err(SelectionFailure::Selection)
    }
}

impl Selection {
    /// Shared response shape for the current HTTP and JSON-envelope RPC clients.
    pub(super) fn json(&self) -> String {
        let mut body = String::from("{\"ok\":true,\"group\":");
        push_json_str(&mut body, &self.group);
        body.push_str(",\"selected\":");
        push_json_str(&mut body, &self.member);
        body.push_str(if self.changed {
            ",\"changed\":true}"
        } else {
            ",\"changed\":false}"
        });
        body
    }
}
