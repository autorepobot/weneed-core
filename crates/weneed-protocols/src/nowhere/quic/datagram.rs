// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Client-side QUIC UDP control stream and `MultiTargetUdpPair` lifetime coupling.

use std::io;
use std::sync::Arc;

use tokio::sync::oneshot;
use weneed_quic_transport::runtime::Tasks as SessionTasks;
use weneed_routing_core::Destination;

use super::client::ActiveFlowGuard;
use super::routes;
use crate::native_socks_transport::NativeFuture;
use crate::udp_hooks::{
    MultiTargetUdpPair, ProtocolMultiTargetUdpReader, ProtocolMultiTargetUdpWriter,
    UdpDispatchError,
};

struct ClientRead {
    read: routes::Read,
    _guard: Arc<ActiveFlowGuard>,
}

struct ClientWrite {
    write: routes::Write,
    _guard: Arc<ActiveFlowGuard>,
    done: Option<oneshot::Receiver<io::Result<()>>>,
}

pub(super) fn client_pair(
    registration: routes::Registration,
    conn: &quinn::Connection,
    mut reader: quinn::RecvStream,
    mut writer: quinn::SendStream,
    tasks: &SessionTasks,
    guard: Arc<ActiveFlowGuard>,
) -> io::Result<MultiTargetUdpPair> {
    let (read, write, control) = registration.activate(conn)?;
    let (receipt, done) = oneshot::channel();
    tasks.spawn(async move {
        let mut byte = [0u8; 1];
        let result = tokio::select! {
            biased;
            () = control.ended() => Ok(()),
            res = reader.read(&mut byte) => match res {
                Ok(None) => Ok(()),
                Ok(Some(_)) => Err(io::Error::from(io::ErrorKind::InvalidData)),
                Err(err) => Err(io::Error::other(err)),
            },
            res = writer.stopped() => res.map(drop).map_err(io::Error::other),
        };
        drop(control);
        let outcome = result.and_then(|()| writer.finish().map_err(io::Error::other));
        if receipt.send(outcome).is_err() {
            // Receiver half was already dropped without awaiting explicit close().
        }
    });
    Ok((
        Box::new(ClientRead {
            read,
            _guard: Arc::clone(&guard),
        }),
        Box::new(ClientWrite {
            write,
            _guard: guard,
            done: Some(done),
        }),
    ))
}

impl ProtocolMultiTargetUdpReader for ClientRead {
    fn recv_with_addr(
        &mut self,
    ) -> NativeFuture<'_, Result<(Destination, Vec<u8>), UdpDispatchError>> {
        Box::pin(async move {
            self.read
                .recv()
                .await?
                .ok_or(UdpDispatchError::Io(io::ErrorKind::UnexpectedEof))
        })
    }
}

impl ProtocolMultiTargetUdpWriter for ClientWrite {
    fn send_to<'a>(
        &'a mut self,
        target: &'a Destination,
        payload: &'a [u8],
    ) -> NativeFuture<'a, Result<(), UdpDispatchError>> {
        Box::pin(async move { self.write.send(target, payload).await.map_err(Into::into) })
    }

    fn close(&mut self) -> NativeFuture<'_, Result<(), UdpDispatchError>> {
        Box::pin(async move {
            self.write.stop();
            if let Some(done) = self.done.as_mut() {
                let result = done
                    .await
                    .map_err(|_| UdpDispatchError::Io(io::ErrorKind::ConnectionAborted))?;
                self.done = None;
                result?;
            }
            Ok(())
        })
    }
}
