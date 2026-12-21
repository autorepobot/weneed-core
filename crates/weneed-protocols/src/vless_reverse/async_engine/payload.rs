// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Commit just the prefix covered by already available queue slots.
//! A write never waits for a second slot after publishing the first frame.
use super::super::wire::{MAX_MUX_TCP_CHUNK, MUX_OPT_DATA, MuxFrame, MuxStatus};
use tokio::sync::mpsc;

pub(super) fn tcp_payload(
    session_id: u16,
    input: &[u8],
    pair_cap: Option<usize>,
    first: mpsc::OwnedPermit<MuxFrame>,
    writer: &mpsc::Sender<MuxFrame>,
) -> usize {
    let frame = |bytes: &[u8]| MuxFrame {
        session_id,
        status: MuxStatus::Keep,
        opt: MUX_OPT_DATA,
        target: None,
        endpoints: None,
        payload: Some(bytes.to_vec()),
    };
    if input.len() > MAX_MUX_TCP_CHUNK
        && pair_cap.is_some_and(|cap| input.len() <= cap.min(MAX_MUX_TCP_CHUNK * 2))
        && let Ok(second) = writer.try_reserve()
    {
        let (left, right) = input.split_at(input.len().div_ceil(2));
        first.send(frame(left));
        second.send(frame(right));
        input.len()
    } else {
        let take = input.len().min(MAX_MUX_TCP_CHUNK);
        first.send(frame(&input[..take]));
        take
    }
}

pub(super) fn end_frame(session_id: u16, opt: u8) -> MuxFrame {
    MuxFrame {
        session_id,
        status: MuxStatus::End,
        opt,
        target: None,
        endpoints: None,
        payload: None,
    }
}
