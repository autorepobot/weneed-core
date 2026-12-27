// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Hysteria 2 validates the optional TCP response before handing off the request.

use super::{Kind, Phase, VlessRawFailure, failure};
use crate::quic_endpoint::opening::{Budget, PendingRequest};
use std::io;

pub(super) async fn submit(
    send: &mut quinn::SendStream,
    budget: &Budget<'_>,
    recv: &mut quinn::RecvStream,
    request: &[u8],
    fast_open: bool,
) -> Result<bool, VlessRawFailure> {
    let mut pending = PendingRequest::new(send);
    pending.write_header(budget, request).await?;
    if !fast_open {
        let (ok, _) = budget
            .wait(Phase::ResponseHeader, super::read_tcp_response(recv))
            .await?
            .map_err(|error| VlessRawFailure::io(Phase::ResponseHeader, &error))?;
        if !ok {
            return Err(failure(
                Phase::ResponseHeader,
                Kind::Io(io::ErrorKind::ConnectionRefused),
            ));
        }
    }
    // There is no further suspension before ownership is transferred.
    pending.commit();
    Ok(!fast_open)
}
