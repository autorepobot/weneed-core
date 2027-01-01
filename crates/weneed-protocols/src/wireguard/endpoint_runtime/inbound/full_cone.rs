// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Run the full-cone consumer while the endpoint owns admission and accounting.
use std::io;
use std::net::SocketAddr;
use std::time::Duration;
use tokio::sync::mpsc;

use crate::connection_policy::PolicyRateLimiter;
use crate::udp_hooks::{UdpDispatchError, UdpFullConeOpen, UdpFullConePacket};
use weneed_reality_server_flight::CancellationToken;

type Upload = (SocketAddr, Vec<u8>);

// Only a withdrawn mapping is known to leave sibling routes usable.
fn mapping_withdrawn(mut error: &UdpDispatchError) -> bool {
    while let UdpDispatchError::Selected { error: inner, .. } = error {
        error = inner;
    }
    matches!(error, UdpDispatchError::MappingWithdrawn)
}

pub(super) async fn transfer<F>(
    open: &mut UdpFullConeOpen,
    rx: &mut mpsc::Receiver<Upload>,
    fallback_tx: &mpsc::Sender<Upload>,
    flow_cancel: &CancellationToken,
    idle_timeout: Option<Duration>,
    limiter: Option<&PolicyRateLimiter>,
    mut deliver: impl FnMut(UdpFullConePacket) -> F,
) -> (u64, u64, bool)
where
    F: Future<Output = io::Result<()>>,
{
    if open.reader.per_socket_delivery() {
        // Each physical socket keeps its own binding until retirement.
        drop(open.lease.take());
    }
    let mut up_bytes = 0u64;
    let mut down_bytes = 0u64;
    let mut last_active = tokio::time::Instant::now();
    let mut idle_expired = false;
    loop {
        let sleep_deadline = idle_timeout
            .and_then(|d| last_active.checked_add(d))
            .unwrap_or_else(|| tokio::time::Instant::now() + Duration::from_hours(24));
        tokio::select! {
            biased;
            () = flow_cancel.cancelled() => break,
            () = tokio::time::sleep_until(sleep_deadline), if idle_timeout.is_some() => {
                idle_expired = true;
                break;
            }
            nxt = rx.recv() => {
                let Some((dst_addr, pkt)) = nxt else { break };
                if let Some(limiter) = limiter
                    && limiter.try_consume_udp_upload(pkt.len()).is_err()
                {
                    continue;
                }
                let pkt_len = pkt.len() as u64;
                match open.writer.send_to(&pkt, dst_addr).await {
                    Ok(()) => {
                        up_bytes = up_bytes.saturating_add(pkt_len);
                        last_active = tokio::time::Instant::now();
                    }
                    Err(error) if mapping_withdrawn(&error) => {
                        // Discard this packet without counting it or retrying on another route.
                    }
                    Err(UdpDispatchError::Unsupported) => {
                        // Only an unsupported target can move to a dedicated relay.
                        // A full or closed fallback queue drops this packet as before.
                        if let Err(rejected) = fallback_tx.try_send((dst_addr, pkt)) {
                            drop(rejected.into_inner());
                        }
                    }
                    Err(_) => break,
                }
            }
            res = open.reader.recv_from() => {
                match res {
                    Ok(resp) => {
                        if let Some(limiter) = limiter
                            && limiter.try_consume_udp_download(resp.payload.len()).is_err()
                        {
                            continue;
                        }
                        let len = resp.payload.len() as u64;
                        if deliver(resp).await.is_err() {
                            break;
                        }
                        down_bytes = down_bytes.saturating_add(len);
                        last_active = tokio::time::Instant::now();
                    }
                    Err(_) => break,
                }
            }
        }
    }
    (up_bytes, down_bytes, idle_expired)
}

#[cfg(test)]
mod tests;
