// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Initiator-side QUIC UDP control stream and `MultiTargetUdpPair` lifetime coupling
//! shared by Vector outbound streams and Portal server-initiated Egress streams.

use std::future::Future;
use std::io;
use std::sync::Arc;

use tokio::sync::oneshot;
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::Destination;

use super::client::{ActiveFlowGuard, SessionLifetime};
use super::routes;
use crate::native_socks_transport::NativeFuture;
use crate::udp_hooks::{
    MultiTargetUdpPair, ProtocolMultiTargetUdpReader, ProtocolMultiTargetUdpWriter,
    UdpDispatchError,
};

struct ClientRead<G> {
    read: routes::Read,
    _guard: Arc<G>,
}

struct ClientWrite<G> {
    write: routes::Write,
    _guard: Arc<G>,
    done: Option<oneshot::Receiver<io::Result<()>>>,
}

pub(in crate::nowhere) fn pair_with_spawner<F, G>(
    registration: routes::Registration,
    conn: &quinn::Connection,
    mut reader: quinn::RecvStream,
    mut writer: quinn::SendStream,
    parent_stop: &CancellationToken,
    spawn: F,
    guard: Arc<G>,
) -> io::Result<MultiTargetUdpPair>
where
    F: FnOnce(std::pin::Pin<Box<dyn Future<Output = ()> + Send + 'static>>),
    G: Send + Sync + 'static,
{
    let (read, write, control) = registration.activate(conn)?;
    let (receipt, done) = oneshot::channel();
    let parent_stop = parent_stop.clone();
    let limit = super::delivery::window(conn);
    spawn(Box::pin(async move {
        let mut byte = [0u8; 1];
        let mut explicit_close = false;
        let result = tokio::select! {
            biased;
            () = control.ended() => {
                explicit_close = control.local_finish_requested();
                Ok(())
            }
            res = reader.read(&mut byte) => match res {
                Ok(None) => Ok(()),
                Ok(Some(_)) => Err(io::Error::from(io::ErrorKind::InvalidData)),
                Err(err) => Err(io::Error::other(err)),
            },
            res = writer.stopped() => res.map(drop).map_err(io::Error::other),
        };
        drop(control);
        let outcome = result.and_then(|()| writer.finish().map_err(io::Error::other));
        drop(writer);
        let receive_fin = explicit_close && outcome.is_ok();
        if receipt.send(outcome).is_err() {
            // Receiver half was already dropped without awaiting explicit close().
        }
        if receive_fin {
            // Keep the local submission receipt independent from the peer's
            // FIN. Dropping an unread Quinn stream sends STOP_SENDING(0).
            super::control_close::finish_read(reader, &parent_stop, limit).await;
        }
    }));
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

pub(super) fn client_pair(
    registration: routes::Registration,
    conn: &quinn::Connection,
    reader: quinn::RecvStream,
    writer: quinn::SendStream,
    lifetime: &SessionLifetime,
    guard: Arc<ActiveFlowGuard>,
) -> io::Result<MultiTargetUdpPair> {
    pair_with_spawner(
        registration,
        conn,
        reader,
        writer,
        &lifetime.release,
        |fut| {
            lifetime.tasks.spawn(fut);
        },
        guard,
    )
}

impl<G: Send + Sync + 'static> ProtocolMultiTargetUdpReader for ClientRead<G> {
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

impl<G: Send + Sync + 'static> ProtocolMultiTargetUdpWriter for ClientWrite<G> {
    fn send_to<'a>(
        &'a mut self,
        target: &'a Destination,
        payload: &'a [u8],
    ) -> NativeFuture<'a, Result<(), UdpDispatchError>> {
        Box::pin(async move { self.write.send(target, payload).await.map_err(Into::into) })
    }

    fn close(&mut self) -> NativeFuture<'_, Result<(), UdpDispatchError>> {
        Box::pin(async move {
            self.write.finish();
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
