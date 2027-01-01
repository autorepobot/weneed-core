// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! The service owns its reply sequence, writer and lookup workers. Control
//! messages run in order; address and record lookups may finish out of order.

use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::sync::{Mutex, watch};
use tokio::task::JoinSet;

use super::connection::read_dbus_message;
use super::lookup::{handle_resolve_hostname, handle_resolve_record};
use super::message::{DbusMessage, MSG_METHOD_CALL};
use super::{MANAGER, RESOLVED_PATH};
use crate::config_driven_dns::SharedOwner;

enum ControlFailure {
    Write,
    Flush,
}

async fn write_control<W: AsyncWrite + Unpin>(
    writer: &mut W,
    bytes: &[u8],
) -> Result<(), ControlFailure> {
    writer
        .write_all(bytes)
        .await
        .map_err(|_| ControlFailure::Write)?;
    writer.flush().await.map_err(|_| ControlFailure::Flush)
}

pub(super) async fn serve<R, W, F>(
    mut reader: R,
    writer: W,
    first_serial: u32,
    shared: &Arc<SharedOwner>,
    mut cancellation: watch::Receiver<bool>,
    control: F,
) where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin + Send + 'static,
    F: Fn(&DbusMessage, u32) -> io::Result<Vec<u8>>,
{
    let writer = Arc::new(Mutex::new(writer));
    let serial_alloc = Arc::new(AtomicU32::new(first_serial));
    let mut workers = JoinSet::new();
    loop {
        if *cancellation.borrow() {
            break;
        }
        // A detached lookup reply failure is local to its request. Only the
        // synchronous writer or reader can terminate the owning loop.
        while workers.try_join_next().is_some() {}
        let msg = tokio::select! {
            biased;
            _ = cancellation.changed()=>break,
            result=read_dbus_message(&mut reader)=>{
                let Ok(msg)=result else {break};
                msg
            }
        };
        if msg.msg_type != MSG_METHOD_CALL {
            continue;
        }
        let member = msg.fields.member.as_deref();
        if msg.fields.interface.as_deref() == Some(MANAGER)
            && msg.fields.path.as_deref() == Some(RESOLVED_PATH)
            && matches!(member, Some("ResolveHostname" | "ResolveRecord"))
        {
            let writer = Arc::clone(&writer);
            let serial_alloc = Arc::clone(&serial_alloc);
            let shared = Arc::clone(shared);
            let hostname = member == Some("ResolveHostname");
            let destination = msg.fields.sender;
            let reply_serial = msg.serial;
            let body = msg.body;
            let endian = msg.endian;
            workers.spawn(async move {
                let serial = serial_alloc.fetch_add(1, Ordering::AcqRel);
                let wire = if hostname {
                    handle_resolve_hostname(
                        endian,
                        &body,
                        shared,
                        serial,
                        reply_serial,
                        destination.as_deref(),
                    )
                    .await
                } else {
                    handle_resolve_record(
                        endian,
                        &body,
                        shared,
                        serial,
                        reply_serial,
                        destination.as_deref(),
                    )
                    .await
                }?;
                let mut guard = writer.lock().await;
                let sent = guard.write_all(&wire).await;
                let flushed = guard.flush().await;
                sent.and(flushed)
            });
            continue;
        }
        let serial = serial_alloc.fetch_add(1, Ordering::AcqRel);
        if let Ok(bytes) = control(&msg, serial) {
            let mut guard = writer.lock().await;
            // Only a failed write ends this loop. Flush remains best effort.
            match write_control(&mut *guard, &bytes).await {
                Err(ControlFailure::Write) => break,
                Ok(()) | Err(ControlFailure::Flush) => {}
            }
        }
    }
    workers.abort_all();
    while workers.join_next().await.is_some() {}
}
