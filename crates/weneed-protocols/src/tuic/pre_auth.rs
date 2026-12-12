// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Bounded `pre_auth` staging for TUIC v5 server connections (modeled after `Shoes 0.3.8`).
//!
//! Because TUIC v5 allows clients to transmit `Connect`/`Packet`/`Dissociate` streams concurrently
//! with `Authenticate(0x00)` (including 0-RTT), an unauthenticated connection can temporarily stage
//! commands up to strict stream-count, datagram-count, and buffered-byte limits within `authTimeoutSecs`.
//! No outbound dial or routing occurs until authentication succeeds.

use std::time::{Duration, Instant};

use bytes::Bytes;
use tokio::sync::mpsc;
use weneed_reality_server_flight::CancellationToken;

use super::accounts::{TuicAuthOutcome, TuicAuthenticatedUser, TuicInboundRuntime};
use super::protocol::{
    CMD_AUTHENTICATE, CMD_CONNECT, CMD_DISSOCIATE, CMD_PACKET, InboundDatagram, PacketHeader,
    TUIC_VERSION, TuicAddress, decode_datagram, read_packet_uni_after_cmd,
};

const MAX_PRE_AUTH_BI_STREAMS: usize = 16;
const MAX_PRE_AUTH_UNI_STREAMS: usize = 32;
const MAX_PRE_AUTH_DATAGRAMS: usize = 32;
const MAX_PRE_AUTH_TOTAL_BYTES: usize = 64 * 1024;
const PRE_AUTH_STREAM_READ_TIMEOUT: Duration = Duration::from_secs(2);

/// Staged post-auth work accepted while waiting for `Authenticate(0x00)`.
#[derive(Debug)]
pub enum StagedWork {
    Connect {
        send: quinn::SendStream,
        recv: quinn::RecvStream,
        addr: TuicAddress,
    },
    PacketUni {
        header: PacketHeader,
        payload: Bytes,
    },
    Dissociate {
        assoc_id: u16,
    },
    Datagram(Bytes),
}

/// Authenticated user + any commands that safely queued inside the bounded pre-auth window.
pub struct AuthenticatedPreAuth {
    pub user: TuicAuthenticatedUser,
    pub staged: Vec<StagedWork>,
}

enum PreAuthEvent {
    Bi(quinn::SendStream, quinn::RecvStream, TuicAddress),
    Auth([u8; 16], [u8; 32]),
    PacketUni(PacketHeader, Bytes, usize),
    Dissociate(u16),
    Datagram(Bytes),
    ProtocolViolation,
}

fn spawn_pre_auth_bi_reader(
    conn: quinn::Connection,
    tx: mpsc::Sender<PreAuthEvent>,
    stop: CancellationToken,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        for _ in 0..MAX_PRE_AUTH_BI_STREAMS {
            let (mut send, mut recv) = tokio::select! {
                biased;
                () = stop.cancelled() => break,
                res = conn.accept_bi() => match res {
                    Ok(pair) => pair,
                    Err(_) => break,
                },
            };
            let mut hdr = [0u8; 2];
            let Ok(Ok(())) =
                tokio::time::timeout(PRE_AUTH_STREAM_READ_TIMEOUT, recv.read_exact(&mut hdr)).await
            else {
                let _ = send.reset(0u32.into());
                let _ = recv.stop(0u32.into());
                let _ = tx.send(PreAuthEvent::ProtocolViolation).await;
                break;
            };
            if hdr != [TUIC_VERSION, CMD_CONNECT] {
                let _ = send.reset(0u32.into());
                let _ = recv.stop(0u32.into());
                let _ = tx.send(PreAuthEvent::ProtocolViolation).await;
                break;
            }
            let Ok(Ok(addr)) = tokio::time::timeout(
                PRE_AUTH_STREAM_READ_TIMEOUT,
                TuicAddress::decode_async(&mut recv),
            )
            .await
            else {
                let _ = send.reset(0u32.into());
                let _ = recv.stop(0u32.into());
                let _ = tx.send(PreAuthEvent::ProtocolViolation).await;
                break;
            };
            if tx.send(PreAuthEvent::Bi(send, recv, addr)).await.is_err() {
                break;
            }
        }
    })
}

fn spawn_pre_auth_uni_reader(
    conn: quinn::Connection,
    tx: mpsc::Sender<PreAuthEvent>,
    stop: CancellationToken,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        for _ in 0..MAX_PRE_AUTH_UNI_STREAMS {
            let mut recv = tokio::select! {
                biased;
                () = stop.cancelled() => break,
                res = conn.accept_uni() => match res {
                    Ok(r) => r,
                    Err(_) => break,
                },
            };
            let mut hdr = [0u8; 2];
            let Ok(Ok(())) =
                tokio::time::timeout(PRE_AUTH_STREAM_READ_TIMEOUT, recv.read_exact(&mut hdr)).await
            else {
                let _ = recv.stop(0u32.into());
                let _ = tx.send(PreAuthEvent::ProtocolViolation).await;
                break;
            };
            if hdr[0] != TUIC_VERSION {
                let _ = recv.stop(0u32.into());
                let _ = tx.send(PreAuthEvent::ProtocolViolation).await;
                break;
            }
            match hdr[1] {
                CMD_AUTHENTICATE => {
                    let mut body = [0u8; 48];
                    let Ok(Ok(())) = tokio::time::timeout(
                        PRE_AUTH_STREAM_READ_TIMEOUT,
                        recv.read_exact(&mut body),
                    )
                    .await
                    else {
                        let _ = tx.send(PreAuthEvent::ProtocolViolation).await;
                        break;
                    };
                    let Some((uuid_ref, rest)) = body.split_first_chunk::<16>() else {
                        let _ = tx.send(PreAuthEvent::ProtocolViolation).await;
                        break;
                    };
                    let Some((token_ref, _)) = rest.split_first_chunk::<32>() else {
                        let _ = tx.send(PreAuthEvent::ProtocolViolation).await;
                        break;
                    };
                    let _ = tx.send(PreAuthEvent::Auth(*uuid_ref, *token_ref)).await;
                }
                CMD_PACKET => {
                    let Ok(Ok((pkt_hdr, payload))) = tokio::time::timeout(
                        PRE_AUTH_STREAM_READ_TIMEOUT,
                        read_packet_uni_after_cmd(&mut recv),
                    )
                    .await
                    else {
                        let _ = tx.send(PreAuthEvent::ProtocolViolation).await;
                        break;
                    };
                    let cost = payload.len().saturating_add(32);
                    if tx
                        .send(PreAuthEvent::PacketUni(pkt_hdr, payload, cost))
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
                CMD_DISSOCIATE => {
                    let mut buf = [0u8; 2];
                    let Ok(Ok(())) = tokio::time::timeout(
                        PRE_AUTH_STREAM_READ_TIMEOUT,
                        recv.read_exact(&mut buf),
                    )
                    .await
                    else {
                        let _ = tx.send(PreAuthEvent::ProtocolViolation).await;
                        break;
                    };
                    let assoc_id = u16::from_be_bytes(buf);
                    if tx.send(PreAuthEvent::Dissociate(assoc_id)).await.is_err() {
                        break;
                    }
                }
                _ => {
                    let _ = recv.stop(0u32.into());
                    let _ = tx.send(PreAuthEvent::ProtocolViolation).await;
                    break;
                }
            }
        }
    })
}

fn spawn_pre_auth_dgram_reader(
    conn: quinn::Connection,
    tx: mpsc::Sender<PreAuthEvent>,
    stop: CancellationToken,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        for _ in 0..MAX_PRE_AUTH_DATAGRAMS {
            let raw = tokio::select! {
                biased;
                () = stop.cancelled() => break,
                res = conn.read_datagram() => match res {
                    Ok(dg) => dg,
                    Err(_) => break,
                },
            };
            if let Ok(InboundDatagram::Heartbeat) = decode_datagram(&raw) {
                continue;
            }
            if tx.send(PreAuthEvent::Datagram(raw)).await.is_err() {
                break;
            }
        }
    })
}

/// Accepts and validates `Authenticate(0x00)` within `auth_timeout` while safely buffering bounded concurrent streams.
/// Returns `None` if auth failed, timed out, or the connection violated the wire protocol.
pub async fn wait_for_authentication(
    conn: &quinn::Connection,
    zero_rtt_accepted: Option<quinn::ZeroRttAccepted>,
    runtime: &TuicInboundRuntime,
    auth_timeout: Duration,
    stop: &CancellationToken,
) -> Option<AuthenticatedPreAuth> {
    let deadline = Instant::now() + auth_timeout;
    let (tx, mut rx) = mpsc::channel::<PreAuthEvent>(64);
    let stop_accept = CancellationToken::new();

    let mut bi_handle = spawn_pre_auth_bi_reader(conn.clone(), tx.clone(), stop_accept.clone());
    let mut uni_handle = spawn_pre_auth_uni_reader(conn.clone(), tx.clone(), stop_accept.clone());
    let mut dg_handle = spawn_pre_auth_dgram_reader(conn.clone(), tx, stop_accept.clone());

    let mut staged = Vec::new();
    let mut staged_bytes = 0usize;
    let mut authed_user: Option<TuicAuthenticatedUser> = None;
    let mut zero_rtt_wait = zero_rtt_accepted;

    loop {
        if Instant::now() >= deadline {
            break;
        }
        let evt = tokio::select! {
            biased;
            () = stop.cancelled() => break,
            () = tokio::time::sleep_until(deadline.into()) => break,
            maybe_evt = rx.recv() => match maybe_evt {
                Some(evt) => evt,
                None => break,
            },
        };
        match evt {
            PreAuthEvent::ProtocolViolation => break,
            PreAuthEvent::Auth(uuid, token) => {
                if let Some(zrtt) = zero_rtt_wait.take() {
                    let zrtt_ok = tokio::select! {
                        biased;
                        () = stop.cancelled() => false,
                        res = tokio::time::timeout_at(deadline.into(), zrtt) => res.is_ok(),
                    };
                    if !zrtt_ok {
                        break;
                    }
                }
                if let TuicAuthOutcome::Authenticated(user) =
                    runtime.verify_connection_auth(conn, &uuid, &token)
                {
                    authed_user = Some(user);
                }
                break;
            }
            PreAuthEvent::Bi(send, recv, addr) => {
                push_staged_bi(&mut staged, &mut staged_bytes, send, recv, addr);
            }
            PreAuthEvent::PacketUni(header, payload, cost) => {
                push_staged_pkt_uni(&mut staged, &mut staged_bytes, header, payload, cost);
            }
            PreAuthEvent::Dissociate(assoc_id) => {
                staged.push(StagedWork::Dissociate { assoc_id });
            }
            PreAuthEvent::Datagram(raw) => {
                push_staged_dgram(&mut staged, &mut staged_bytes, raw);
            }
        }
    }

    stop_accept.cancel();
    // Wait briefly for reader tasks to unwind cleanly so already-accepted handles flush to `rx`.
    let drain_deadline = Instant::now() + Duration::from_millis(250);
    let _ = tokio::time::timeout_at(drain_deadline.into(), async {
        let _ = tokio::join!(&mut bi_handle, &mut uni_handle, &mut dg_handle);
    })
    .await;
    bi_handle.abort();
    uni_handle.abort();
    dg_handle.abort();

    let user = authed_user?;

    while let Ok(evt) = rx.try_recv() {
        match evt {
            PreAuthEvent::ProtocolViolation | PreAuthEvent::Auth(..) => return None,
            PreAuthEvent::Bi(send, recv, addr) => {
                push_staged_bi(&mut staged, &mut staged_bytes, send, recv, addr);
            }
            PreAuthEvent::PacketUni(header, payload, cost) => {
                push_staged_pkt_uni(&mut staged, &mut staged_bytes, header, payload, cost);
            }
            PreAuthEvent::Dissociate(assoc_id) => {
                staged.push(StagedWork::Dissociate { assoc_id });
            }
            PreAuthEvent::Datagram(raw) => {
                push_staged_dgram(&mut staged, &mut staged_bytes, raw);
            }
        }
    }

    Some(AuthenticatedPreAuth { user, staged })
}

fn push_staged_bi(
    staged: &mut Vec<StagedWork>,
    staged_bytes: &mut usize,
    mut send: quinn::SendStream,
    mut recv: quinn::RecvStream,
    addr: TuicAddress,
) {
    if staged.len() >= MAX_PRE_AUTH_BI_STREAMS + MAX_PRE_AUTH_UNI_STREAMS + MAX_PRE_AUTH_DATAGRAMS
        || staged_bytes.saturating_add(addr.encoded_len()) > MAX_PRE_AUTH_TOTAL_BYTES
    {
        let _ = send.reset(0u32.into());
        let _ = recv.stop(0u32.into());
        return;
    }
    *staged_bytes += addr.encoded_len();
    staged.push(StagedWork::Connect { send, recv, addr });
}

fn push_staged_pkt_uni(
    staged: &mut Vec<StagedWork>,
    staged_bytes: &mut usize,
    header: PacketHeader,
    payload: Bytes,
    cost: usize,
) {
    if staged_bytes.saturating_add(cost) > MAX_PRE_AUTH_TOTAL_BYTES {
        return;
    }
    *staged_bytes += cost;
    staged.push(StagedWork::PacketUni { header, payload });
}

fn push_staged_dgram(staged: &mut Vec<StagedWork>, staged_bytes: &mut usize, raw: Bytes) {
    let cost = raw.len();
    if staged_bytes.saturating_add(cost) > MAX_PRE_AUTH_TOTAL_BYTES {
        return;
    }
    *staged_bytes += cost;
    staged.push(StagedWork::Datagram(raw));
}
