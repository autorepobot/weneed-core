// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Cursor continuation holds no snapshot. Version the visible range by
//! acceptance order, while always exposing the current completion status.
use super::{Action, AdmissionError, Registry, RequestDigest, Status, Summary};
use base64ct::{Base64UrlUnpadded, Encoding};
use std::sync::Arc;

const BODY_LIMIT: usize = 2 * 1024 * 1024;
const CURSOR_LEN: usize = 64; // Two 64-bit positions and one SHA-256 tag.

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::api_runtime) enum ListError {
    InvalidSize,
    InvalidCursor,
    ItemTooLarge,
    Unavailable,
}

impl From<AdmissionError> for ListError {
    fn from(_: AdmissionError) -> Self {
        Self::Unavailable
    }
}

#[derive(Clone, Copy, Hash)]
pub(in crate::api_runtime) struct Scope {
    pub read_only: bool,
    pub auth_epoch: u64,
    pub certificate_epoch: u64,
}

#[derive(Default, Hash)]
pub(in crate::api_runtime) struct Filter {
    pub action: Option<Action>,
    pub status: Option<Status>,
    pub endpoint: Option<Arc<str>>,
    pub account: Option<Arc<str>>,
}

impl Filter {
    fn includes(&self, row: &Summary) -> bool {
        self.action.is_none_or(|a| row.subject.action == a)
            && self.status.is_none_or(|s| row.status == s)
            && self
                .endpoint
                .as_ref()
                .is_none_or(|tag| row.subject.endpoint == *tag)
            && self
                .account
                .as_ref()
                .is_none_or(|peer| row.subject.account.as_ref() == Some(peer))
    }
}

#[derive(Clone, Copy)]
struct Position {
    newest: u64,
    before: u64,
}

struct Continuation<'a> {
    owner: &'a Registry,
    scope: Scope,
    filter: &'a Filter,
    limit: usize,
}

impl Continuation<'_> {
    fn encode(&self, at: Position) -> Result<String, ListError> {
        let mut raw = [0_u8; 48];
        raw[..8].copy_from_slice(&at.newest.to_be_bytes());
        raw[8..16].copy_from_slice(&at.before.to_be_bytes());
        let mut signing = RequestDigest::new(self.owner.key()?, b"operation continuation");
        signing.field(&(self.scope, self.filter, self.limit, &raw[..16]));
        raw[16..].copy_from_slice(signing.finish_tag().bytes());
        Ok(Base64UrlUnpadded::encode_string(&raw))
    }

    fn decode(&self, cursor: &str) -> Result<Position, ListError> {
        if cursor.len() != CURSOR_LEN {
            return Err(ListError::InvalidCursor);
        }
        let mut bytes = [0_u8; 48];
        Base64UrlUnpadded::decode(cursor, &mut bytes).map_err(|_| ListError::InvalidCursor)?;
        let read = |part: &[u8]| {
            part.try_into()
                .map(u64::from_be_bytes)
                .map_err(|_| ListError::InvalidCursor)
        };
        let at = Position {
            newest: read(&bytes[..8])?,
            before: read(&bytes[8..16])?,
        };
        if at.before == 0
            || at.before > at.newest
            || !crate::api_runtime::constant_time_eq(cursor.as_bytes(), self.encode(at)?.as_bytes())
        {
            return Err(ListError::InvalidCursor);
        }
        Ok(at)
    }
}

pub(in crate::api_runtime) struct Page {
    pub rows: Vec<Vec<u8>>,
    pub next: Option<String>,
}

impl Registry {
    /// The wire adapter supplies exact, uncompressed row and envelope sizes.
    /// Clone only a page of summaries plus one lookahead, never reply bodies.
    pub(in crate::api_runtime) fn page(
        &self,
        scope: Scope,
        filter: &Filter,
        size: usize,
        cursor: Option<&str>,
        encode: impl Fn(&Summary) -> Vec<u8>,
        envelope: impl Fn(usize, usize) -> usize,
    ) -> Result<Page, ListError> {
        let limit = match size {
            0 => 50,
            1..=256 => size,
            _ => return Err(ListError::InvalidSize),
        };
        let continuation = Continuation {
            owner: self,
            scope,
            filter,
            limit,
        };
        let position = cursor.map(|text| continuation.decode(text)).transpose()?;
        let boundary = position.map_or(u64::MAX, |p| (p.before - 1).min(p.newest));
        let window: Vec<_> = {
            let state = self.current();
            state
                .listed
                .range(..=boundary)
                .rev()
                .filter(|(_, detail)| filter.includes(&detail.summary))
                .take(limit + 1)
                .map(|(&sequence, detail)| (sequence, detail.summary.clone()))
                .collect()
        };
        let Some(&(first, _)) = window.first() else {
            return Ok(Page {
                rows: Vec::new(),
                next: None,
            });
        };
        let newest = position.map_or(first, |p| p.newest);
        let mut rows = Vec::with_capacity(limit.min(window.len()));
        let mut bytes = 0_usize;
        let mut next = None;
        for (index, (seq, summary)) in window.iter().take(limit).enumerate() {
            let row = encode(summary);
            let more = index + 1 < window.len();
            let framing = envelope(index + 1, if more { CURSOR_LEN } else { 0 });
            let length = bytes.saturating_add(row.len());
            if length.saturating_add(framing) > BODY_LIMIT {
                if rows.is_empty() {
                    return Err(ListError::ItemTooLarge);
                }
                break;
            }
            rows.push(row);
            bytes = length;
            next = more.then_some(*seq);
        }
        Ok(Page {
            rows,
            next: next
                .map(|before| continuation.encode(Position { newest, before }))
                .transpose()?,
        })
    }
}
