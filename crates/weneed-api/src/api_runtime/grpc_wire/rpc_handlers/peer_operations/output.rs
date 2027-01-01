// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! A zero cancellation count is present on confirmed success. A missing
//! count after detail eviction, execution failure or loss stays absent.
use super::{
    Answer, Identity, Message, Progress, Status, Terminal, WriteError, push_proto_bool,
    push_proto_bytes, push_proto_str, push_varint,
};
use crate::api_runtime::operations::{Snapshot, Summary};
use crate::log_runtime::format_rfc3339_utc;

pub(super) fn present(out: &mut Vec<u8>, field: u32, value: u64) {
    push_varint(out, u64::from(field) << 3);
    push_varint(out, value);
}

pub(super) fn progress(value: Progress) -> Result<Vec<u8>, WriteError> {
    let mut out = Vec::new();
    let (state, details) = match value {
        Progress::Finished(reply) => match &*reply {
            Answer::Success {
                result,
                account,
                version,
                dirty,
                kicked,
            } => {
                let body = super::success::encode(*version, *dirty, account, *kicked, result)
                    .map_err(|_| WriteError::result_unavailable())?;
                push_proto_bytes(&mut out, 4, &body);
                (Status::Succeeded, true)
            }
            Answer::Refused(failure) => {
                return Err(WriteError::failed(failure.kind(), Some(failure.message())));
            }
            Answer::Lost => return Err(WriteError::unknown(true)),
        },
        Progress::Condensed(Terminal::Failed(kind)) => return Err(WriteError::failed(kind, None)),
        Progress::Condensed(Terminal::Unknown) => return Err(WriteError::unknown(false)),
        Progress::Condensed(Terminal::Succeeded) => (Status::Succeeded, false),
        Progress::InFlight => (Status::Pending, true),
    };
    push_proto_str(&mut out, 2, state.name());
    push_proto_bool(&mut out, 3, details);
    Ok(out)
}

fn summary(info: &Summary) -> Vec<u8> {
    let mut out = Vec::new();
    push_proto_str(&mut out, 1, info.id.text());
    push_proto_str(&mut out, 2, info.status.name());
    push_proto_bool(&mut out, 3, true);
    push_proto_str(&mut out, 4, info.subject.action.name());
    push_proto_str(&mut out, 5, &info.subject.endpoint);
    if let Some(account) = info.subject.account.as_deref() {
        push_proto_str(&mut out, 6, account);
    }
    push_proto_str(&mut out, 7, &format_rfc3339_utc(info.accepted));
    if let Some(at) = info.completed {
        push_proto_str(&mut out, 8, &format_rfc3339_utc(at));
    }
    out
}

pub(super) fn row(info: &Summary) -> Vec<u8> {
    let mut out = Vec::new();
    push_proto_bytes(&mut out, 1, &summary(info));
    out
}

pub(super) fn detail(id: &Identity, view: &Snapshot) -> Message {
    let Snapshot::Full(info, completed) = view else {
        let mut out = Vec::new();
        push_proto_str(&mut out, 1, id.text());
        push_proto_str(&mut out, 2, view.status().name());
        if let Snapshot::Compact(Terminal::Failed(kind)) = view {
            push_proto_str(&mut out, 13, kind.code());
        }
        return Ok(out);
    };
    let mut out = summary(info);
    match completed.as_deref() {
        Some(Answer::Success {
            version,
            dirty,
            kicked,
            ..
        }) => {
            present(
                &mut out,
                9,
                u64::try_from(*kicked).map_err(|_| ("13", "invalid cancellation count"))?,
            );
            present(&mut out, 10, *version);
            present(&mut out, 11, u64::from(*dirty));
        }
        Some(Answer::Refused(reason)) => {
            push_proto_str(&mut out, 12, reason.message());
            push_proto_str(&mut out, 13, reason.kind().code());
        }
        Some(Answer::Lost) | None => {}
    }
    Ok(out)
}
