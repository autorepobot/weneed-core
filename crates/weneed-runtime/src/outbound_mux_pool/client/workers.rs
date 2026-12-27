// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Cancellable full-duplex I/O for a forward Mux.Cool carrier.

use super::super::{
    MUX_CARRIER_KEEPALIVE, encode_forward_mux_frame, mux_end_msg, read_next_forward_mux_frame,
};
use super::substreams::{Control, Substreams};
use super::{CancellationToken, MuxCoolSubstreamTx, MuxFrame, MuxStatus, MuxWireMsg, QueuedFrame};
use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

async fn write_frame(writer: &mut (impl AsyncWrite + Unpin), msg: MuxWireMsg) -> io::Result<()> {
    let bytes = encode_forward_mux_frame(&msg.frame, msg.global_id)
        .map_err(|_| io::ErrorKind::InvalidData)?;
    writer.write_all(&bytes).await?;
    writer.flush().await
}

async fn write_loop(
    mut writer: impl AsyncWrite + Unpin,
    mut frames: mpsc::Receiver<QueuedFrame>,
    mut control: mpsc::Receiver<Control>,
    subs: &Substreams,
) -> io::Result<()> {
    let mut keepalive = tokio::time::interval(MUX_CARRIER_KEEPALIVE);
    keepalive.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    keepalive.tick().await;
    loop {
        let msg = tokio::select! {
            biased;
            event = control.recv() => {
                let Some(event) = event else { break };
                if let Control::Forget(id) = event {
                    subs.lock().await.remove(&id);
                    continue;
                }
                // A deferred END must follow every frame accepted before the
                // writer half was dropped. A busy sibling must not starve it.
                for _ in 0..frames.len() {
                    let frame = frames.recv().await.ok_or(io::ErrorKind::BrokenPipe)?;
                    write_queued(&mut writer, frame).await?;
                }
                match event {
                    Control::End(id) => mux_end_msg(id).into(),
                    Control::Drain(done) => {
                        writer.shutdown().await?;
                        return done.send(()).map_err(|()| io::ErrorKind::Interrupted.into());
                    }
                    Control::Forget(_) => continue,
                }
            }
            _ = keepalive.tick() => MuxWireMsg::plain(MuxFrame {
                session_id: 0, status: MuxStatus::KeepAlive, opt: 0,
                target: None, endpoints: None, payload: None,
            }).into(),
            msg = frames.recv() => {
                let Some(msg) = msg else { break };
                msg
            }
        };
        write_queued(&mut writer, msg).await?;
    }
    writer.shutdown().await
}

async fn write_queued(writer: &mut (impl AsyncWrite + Unpin), item: QueuedFrame) -> io::Result<()> {
    let operation = write_frame(writer, item.message);
    #[cfg(feature = "udp-relay")]
    if let Some(completion) = item.completion {
        return completion.write(operation).await;
    }
    operation.await
}

pub(super) fn writer(
    output: impl AsyncWrite + Unpin + Send + 'static,
    frames: mpsc::Receiver<QueuedFrame>,
    control: mpsc::Receiver<Control>,
    subs: Arc<Substreams>,
    cancel: CancellationToken,
    closed: Arc<AtomicBool>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        // Cancel the whole operation, including a partial frame, flush or FIN.
        // A partial frame is never replayed on this carrier.
        tokio::select! {
            biased;
            () = cancel.cancelled() => {}
            result = write_loop(output, frames, control, &subs) => {
                if result.is_err() {
                    cancel.cancel();
                }
            }
        }
        closed.store(true, Ordering::Release);
    })
}

async fn read_loop(mut input: impl AsyncRead + Unpin, subs: &Substreams) -> Result<(), io::ErrorKind> {
    while let Some((frame, _)) = read_next_forward_mux_frame(&mut input)
        .await
        .map_err(|error| super::reply_drain::wire_error(&error))?
    {
        if subs.replies.consume_control(&frame)? {
            tokio::task::consume_budget().await;
            continue;
        }
        let target = match frame.status {
            MuxStatus::KeepAlive | MuxStatus::New => continue,
            MuxStatus::End => subs.lock().await.remove(&frame.session_id),
            MuxStatus::Keep => subs.lock().await.get(&frame.session_id).cloned(),
        };
        // Do not hold the registry while backpressuring a single receiver.
        // Absence of the DATA field is distinct from a zero-byte datagram.
        let Some(payload) = frame.payload else {
            continue;
        };
        let delivered = match target {
            Some(MuxCoolSubstreamTx::Tcp(_)) if payload.is_empty() => continue,
            Some(MuxCoolSubstreamTx::Tcp(tx)) => tx.send(payload).await.is_ok(),
            #[cfg(feature = "udp-relay")]
            Some(MuxCoolSubstreamTx::Udp { sender, cancel }) => tokio::select! {
                biased;
                () = cancel.cancelled() => false,
                result = sender.send((frame.target,payload)) => result.is_ok(),
            },
            None => continue,
        };
        if !delivered {
            subs.lock().await.remove(&frame.session_id);
        }
    }
    Ok(())
}

pub(super) fn reader(
    input: impl AsyncRead + Unpin + Send + 'static,
    subs: Arc<Substreams>,
    cancel: CancellationToken,
    closed: Arc<AtomicBool>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let result = tokio::select! {
            biased;
            () = cancel.cancelled() => Err(io::ErrorKind::Interrupted),
            result = read_loop(input, &subs) => result,
        };
        subs.replies.complete(result);
        closed.store(true, Ordering::Release);
        subs.lock().await.clear();
    })
}
