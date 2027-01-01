// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Typed peer management and operation receipts on the authenticated service.
mod decoding;
mod fields;
mod input;
mod output;
mod success;

#[cfg(test)]
mod tests;

use super::{
    ProtoField, frame_grpc_bytes, push_proto_bool, push_proto_bytes, push_proto_str, push_varint,
    visit_proto_fields,
};
use crate::api_runtime::ApiEndpointState;
use crate::api_runtime::events::StreamAccess;
use crate::api_runtime::grpc_wire::event_output;
use crate::api_runtime::handlers::peer_operations::{
    self, Accepted, Problem, Progress, errors::WriteError,
};
use crate::api_runtime::operations::{Action, Answer, Identity, ListError, Status, Terminal};
use bytes::Bytes;
use h2::server::SendResponse;
use http::{HeaderMap, HeaderValue, Response};

type Fault = (&'static str, &'static str);
type Message = Result<Vec<u8>, Fault>;

pub(super) enum Operation {
    Change(Action),
    Get,
    List,
}

impl Operation {
    pub(super) fn from_path(path: &str) -> Option<Self> {
        Some(match path {
            "/weneed.api.v1.ManagementService/CreateEndpointPeer" => Self::Change(Action::Create),
            "/weneed.api.v1.ManagementService/PatchEndpointPeer" => Self::Change(Action::Patch),
            "/weneed.api.v1.ManagementService/DeleteEndpointPeer" => Self::Change(Action::Delete),
            "/weneed.api.v1.ManagementService/KickEndpointPeer" => Self::Change(Action::Kick),
            "/weneed.api.v1.ManagementService/GetOperation" => Self::Get,
            "/weneed.api.v1.ManagementService/ListOperations" => Self::List,
            _ => return None,
        })
    }

    pub(super) async fn call(
        self,
        state: &ApiEndpointState,
        headers: &HeaderMap,
        payload: &[u8],
        respond: &mut SendResponse<Bytes>,
        access: &mut StreamAccess<'_>,
    ) {
        let mut id = None;
        let outcome = match self {
            Self::Change(action) => match decoding::change(state, headers, payload, action).await {
                Err(failure) => Err(RpcError::Write(failure)),
                Ok(Accepted {
                    id: assigned,
                    progress,
                }) => {
                    id = Some(assigned);
                    output::progress(progress).map_err(RpcError::Write)
                }
            },
            Self::Get => decoding::get(state, payload).map_err(RpcError::Read),
            Self::List => decoding::list(state, payload).map_err(RpcError::Read),
        };
        deliver(respond, access, id.as_ref(), outcome).await;
    }
}

enum RpcError {
    Read(Fault),
    Write(WriteError),
}

impl From<Fault> for WriteError {
    fn from((code, _): Fault) -> Self {
        match code {
            "7" => Problem::Forbidden.into(),
            "8" => Self::too_large(),
            _ => Self::invalid("invalid peer request"),
        }
    }
}

impl RpcError {
    fn into_response(self, mut builder: http::response::Builder) -> http::response::Builder {
        let (status, message) = match self {
            Self::Read(fault) => fault,
            Self::Write(error) => {
                builder = builder
                    .header("weneed-error-code", error.code)
                    .header("weneed-retry-hint", error.retry.name());
                if let Some(accepted) = error.accepted {
                    builder =
                        builder.header("weneed-accepted", if accepted { "true" } else { "false" });
                }
                (error.grpc, error.message)
            }
        };
        builder
            .header("grpc-status", status)
            .header("grpc-message", message)
    }
}

async fn deliver(
    respond: &mut SendResponse<Bytes>,
    access: &mut StreamAccess<'_>,
    id: Option<&Identity>,
    result: Result<Vec<u8>, RpcError>,
) {
    let mut response = Response::builder()
        .status(200)
        .header("content-type", "application/grpc+proto");
    if let Some(id) = id {
        response = response.header(peer_operations::HEADER, id.text());
    }
    let payload = match result {
        Err(fault) => {
            let error = fault.into_response(response).body(());
            if let Ok(response) = error
                && let Ok(sent) = respond.send_response(response, true)
            {
                drop(sent);
            }
            return;
        }
        Ok(data) => data,
    };
    let Ok(head) = response.body(()) else {
        return;
    };
    let Ok(mut send) = respond.send_response(head, false) else {
        return;
    };
    if !event_output::write(&mut send, access, frame_grpc_bytes(&payload)).await {
        return;
    }
    let mut trailers = HeaderMap::new();
    trailers.insert("grpc-status", HeaderValue::from_static("0"));
    if send.send_trailers(trailers).is_err() {
        send.send_reset(h2::Reason::CANCEL);
    }
}
