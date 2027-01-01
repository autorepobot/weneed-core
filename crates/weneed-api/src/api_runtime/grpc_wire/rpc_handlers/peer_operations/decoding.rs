// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Bind peer operations to the authenticated native management service.
use super::{
    Accepted, Action, ApiEndpointState, HeaderMap, Identity, ListError, Message, Status,
    WriteError, fields::Fields, input, output, peer_operations,
};
use crate::api_runtime::http_wire::{DEFAULT_MAX_BODY_BYTES, MAX_HEAD_BYTES};
use crate::api_runtime::operations::Filter;

pub(super) async fn change(
    state: &ApiEndpointState,
    headers: &HeaderMap,
    payload: &[u8],
    action: Action,
) -> Result<Accepted, WriteError> {
    if state.read_only {
        return Err(peer_operations::Problem::Forbidden.into());
    }
    let wait = peer_operations::wait_mode(headers)?;
    let requested = peer_operations::identifier(headers)?;
    let request = Fields::<5>::write(payload)?;
    if request.has(3) {
        return Err(WriteError::invalid("obsolete peer change field"));
    }
    let endpoint = request.text(1)?.ok_or(("3", "missing endpoint"))?;
    let account = request.text(2)?;
    if endpoint.is_empty()
        || account == Some("")
        || ((action == Action::Create) != account.is_none())
        || endpoint.len().saturating_add(account.map_or(0, str::len)) > MAX_HEAD_BYTES
    {
        return Err(WriteError::invalid("invalid operation target"));
    }
    let body = request.bytes(5)?;
    if body.is_some_and(|value| value.len() > DEFAULT_MAX_BODY_BYTES) {
        return Err(WriteError::too_large());
    }
    let condition = request.integer(4)?;
    let change = input::decode(action, body)?;
    let call = peer_operations::Write {
        wait,
        state,
        action,
        endpoint,
        account,
        condition,
        requested,
    };
    call.execute_change(change).await.map_err(WriteError::from)
}

pub(super) fn get(state: &ApiEndpointState, payload: &[u8]) -> Message {
    state
        .operation_scope()
        .ok_or(("7", "receipt unavailable to caller"))?;
    let raw = Fields::<1>::query(payload)?
        .text(1)?
        .ok_or(("3", "missing operation ID"))?;
    let id = Identity::parse(raw).map_err(|message| ("3", message))?;
    let view = state
        .bridge
        .operations
        .lookup(&id)
        .ok_or(("5", "operation not found"))?;
    output::detail(&id, &view)
}

pub(super) fn list(state: &ApiEndpointState, payload: &[u8]) -> Message {
    let scope = state
        .operation_scope()
        .ok_or(("7", "receipt unavailable to caller"))?;
    let query = Fields::<6>::query(payload)?;
    let limit = usize::try_from(query.integer(1)?.unwrap_or_default())
        .map_err(|_| ("3", "invalid page size"))?;
    let filter = Filter {
        action: query
            .text(3)?
            .map(|text| Action::parse(text).ok_or(("3", "invalid operation")))
            .transpose()?,
        status: query
            .text(4)?
            .map(|text| Status::parse(text).ok_or(("3", "invalid status")))
            .transpose()?,
        endpoint: query.text(5)?.map(Into::into),
        account: query.text(6)?.map(Into::into),
    };
    if filter.endpoint.as_deref() == Some("") || filter.account.as_deref() == Some("") {
        return Err(("3", "empty target filter"));
    }
    let page = state
        .bridge
        .operations
        .page(
            scope,
            &filter,
            limit,
            query.text(2)?,
            output::row,
            |_, cursor| if cursor == 0 { 0 } else { cursor + 2 },
        )
        .map_err(|error| match error {
            ListError::InvalidSize => ("3", "invalid page size"),
            ListError::InvalidCursor => ("10", "operation cursor expired or invalid"),
            ListError::ItemTooLarge => ("8", "operation cannot fit on one page"),
            ListError::Unavailable => ("14", "operation directory unavailable"),
        })?;
    let mut body = page.rows.concat();
    if let Some(cursor) = page.next {
        super::push_proto_str(&mut body, 2, &cursor);
    }
    Ok(body)
}
