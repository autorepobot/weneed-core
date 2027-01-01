// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Flow-controlled delivery for streaming management responses. Only one event
//! can wait for capacity. A reset must retire an idle subscription immediately.

use std::future::poll_fn;

use bytes::Bytes;
use h2::SendStream;

use super::{EventDelivery, EventFeed, StreamAccess, StreamEnd};

pub(super) async fn write(
    send: &mut SendStream<Bytes>,
    access: &mut StreamAccess<'_>,
    mut body: Bytes,
) -> bool {
    send.reserve_capacity(body.len());
    while !body.is_empty() {
        let capacity = tokio::select! {
            biased;
            _ = access.closed() => {
                // A partially transmitted application frame cannot be followed
                // by another message or a successful end marker.
                send.send_reset(h2::Reason::CANCEL);
                return false;
            }
            capacity = poll_fn(|cx| send.poll_capacity(cx)) => capacity,
        };
        let Some(Ok(available)) = capacity else {
            return false;
        };
        if access.check_current().is_err() {
            send.send_reset(h2::Reason::CANCEL);
            return false;
        }
        let size = available.min(body.len());
        if size == 0 || send.send_data(body.split_to(size), false).is_err() {
            return false;
        }
    }
    true
}

pub(super) async fn pump(
    send: &mut SendStream<Bytes>,
    feed: &mut EventFeed<'_>,
    encode: impl Fn(&EventDelivery) -> Bytes,
) -> Option<StreamEnd> {
    loop {
        let event = tokio::select! {
            biased;
            _ = poll_fn(|cx| send.poll_reset(cx)) => return None,
            delivery = feed.next() => match delivery {
                Ok(event) => event,
                Err(end) => return Some(end),
            },
        };
        let body = encode(&event);
        drop(event);
        if !write(send, &mut feed.access, body).await {
            return None;
        }
        feed.frame_written();
    }
}

pub(super) fn finish(send: &mut SendStream<Bytes>, body: Bytes) {
    if send.send_data(body, true).is_err() {
        send.send_reset(h2::Reason::CANCEL);
    }
}
