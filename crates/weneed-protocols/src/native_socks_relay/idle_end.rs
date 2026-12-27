// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! A response can precede its request end. Once the last business direction
//! expires, only a confirmed, empty suffix is allowed through the close path.

use super::directions::{is_typed_transport_cancellation, relay_error};
use super::streaming::SocksRelayContext;
use crate::native_socks_transport::NativeStreamingWrite;
use crate::{SocksRelayDirection, SocksRelayOperation, SocksSessionError};
use std::io;
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt};

pub(super) struct IdleEnd {
    check_eof: bool,
    timeout: Duration,
}

impl IdleEnd {
    pub(super) fn new(incoming: Option<Duration>, outgoing: Option<Duration>) -> Option<Self> {
        Some(Self {
            check_eof: incoming.is_some(),
            timeout: match (incoming, outgoing) {
                (None, None) => return None,
                (Some(a), Some(b)) => a.min(b),
                (Some(bound), None) | (None, Some(bound)) => bound,
            },
        })
    }

    pub(super) async fn finish<W: NativeStreamingWrite>(
        self,
        ctx: SocksRelayContext<'_>,
        input: &mut (dyn AsyncRead + Unpin + Send),
        writer: &mut W,
    ) -> Result<Option<(W::EndObservation, Option<Instant>)>, SocksSessionError> {
        let revoked = async {
            if let Some(policy) = ctx.policy.and_then(|p| p.admitted.as_ref()) {
                policy.wait_cancelled_or_expired().await;
            } else {
                std::future::pending::<()>().await;
            }
        };
        let finish = async {
            // No byte read after the deadline is forwarded. A local timeout
            // alone is never evidence of a clean upload from the peer.
            let eof = if self.check_eof {
                match input.read(&mut [0]).await {
                    Ok(0) => Some(Instant::now()),
                    Ok(_) => {
                        return Err((
                            SocksRelayOperation::Read,
                            io::Error::from(io::ErrorKind::InvalidData),
                        ));
                    }
                    Err(error) => return Err((SocksRelayOperation::Read, error)),
                }
            } else {
                None
            };
            let end = writer
                .finish_upload()
                .await
                .map_err(|error| (SocksRelayOperation::HalfClose, error))?;
            Ok((end, eof))
        };
        tokio::select! {
            biased;
            () = ctx.cancellation.cancelled() => Ok(None),
            () = revoked => Ok(None),
            () = tokio::time::sleep(self.timeout) => Ok(None),
            result = finish => match result {
                Ok(ends) => Ok(Some(ends)),
                Err((_, error)) if is_typed_transport_cancellation(&error) => Ok(None),
                Err((op, error)) => Err(relay_error(SocksRelayDirection::Uplink, op, &error)),
            }
        }
    }
}
