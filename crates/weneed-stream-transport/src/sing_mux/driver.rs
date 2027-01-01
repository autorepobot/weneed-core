// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! A single owner supervises the carrier, both IO loops and all pending
//! stream handshakes. Dropping the driver also closes its stream registry.
mod ingress;
mod reply_tail;

#[cfg(test)]
mod terminal_tests;

use super::admission::{Requests, try_reserve};
use super::flow::Flow;
use super::frames::{self, Framing, Inbound, Incoming};
use super::smux_yamux::FramedStream;
use super::write_queue::WriteQueue;
use super::{CancellationToken, MuxSubStream};
use ingress::Ingress;
use reply_tail::ReplyState;
use std::collections::BTreeMap;
use std::io;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use tokio::sync::{Notify, mpsc};
use tokio::task::JoinHandle;

pub(super) enum Accept {
    Client,
    Server(Requests),
    RawV1(mpsc::Sender<Box<dyn MuxSubStream>>),
}

// Retain a delivery timeout independently of the physical stream lifetime.
// Smux v1 can only tell the remote side that this stream has ended.
#[derive(Clone, Default)]
pub(super) struct ReceiveTimeout(Arc<AtomicBool>);

impl ReceiveTimeout {
    fn record(&self) {
        self.0.store(true, Ordering::Release);
    }

    pub(super) fn recorded(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }
}

pub(super) struct FramedSession {
    pub(super) output: WriteQueue,
    pub(super) max_send_payload: usize,
    framing: Framing,
    next_sid: AtomicU32,
    reply_tail: OnceLock<ReplyState>,
    peers: Mutex<BTreeMap<u32, Arc<Flow>>>,
    opened: Notify,
    pub(super) receive_timeout: ReceiveTimeout,
}

impl FramedSession {
    pub(super) fn new(framing: Framing, budget: Option<usize>) -> Arc<Self> {
        let limit = framing.max_payload();
        Arc::new(Self {
            output: WriteQueue::new(),
            max_send_payload: budget.unwrap_or(limit).clamp(1, limit),
            framing,
            next_sid: AtomicU32::new(1),
            reply_tail: OnceLock::new(),
            peers: Mutex::default(),
            opened: Notify::new(),
            receive_timeout: ReceiveTimeout::default(),
        })
    }

    fn peers(&self) -> MutexGuard<'_, BTreeMap<u32, Arc<Flow>>> {
        self.peers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Admission, ID assignment, registration and SYN publication have a
    /// single commit point. Cancellation while awaiting capacity owns no ID.
    pub(super) async fn open(self: &Arc<Self>) -> io::Result<FramedStream> {
        let mut registered = None;
        self.output
            .enqueue(|| {
                let mut peers = self.peers();
                if self.reply_tail.get().is_some() {
                    return Err(io::ErrorKind::BrokenPipe.into());
                }
                let sid = self
                    .next_sid
                    .try_update(Ordering::Relaxed, Ordering::Relaxed, |id| id.checked_add(2))
                    .map_err(|_| io::ErrorKind::BrokenPipe)?;
                let flow = Arc::new(Flow::new(self.framing, sid));
                peers.insert(sid, Arc::clone(&flow));
                let owner = flow.writes.clone();
                registered = Some(flow);
                Ok(Some((owner, self.framing.open(sid))))
            })
            .await?;
        let flow = registered.ok_or(io::ErrorKind::BrokenPipe)?;
        // Only a local open can add a stream while the wire reader waits.
        if self.framing == Framing::SmuxV1 {
            self.opened.notify_waiters();
        }
        Ok(FramedStream::new(Arc::clone(self), flow))
    }

    pub(super) fn retire(&self, flow: &Arc<Flow>) {
        {
            let mut peers = self.peers();
            if peers
                .get(&flow.id)
                .is_some_and(|item| Arc::ptr_eq(item, flow))
            {
                peers.remove(&flow.id);
            }
        }
        flow.stop(io::ErrorKind::BrokenPipe);
    }

    fn incoming(&self, framing: Framing, id: u32) -> io::Result<Arc<Flow>> {
        let flow = Arc::new(Flow::new(framing, id));
        if framing == Framing::Yamux {
            self.output
                .reply_for(flow.writes.clone(), frames::acknowledge(id))?;
        }
        self.peers().insert(id, Arc::clone(&flow));
        Ok(flow)
    }

    fn reset(&self, id: u32) {
        let removed = self.peers().remove(&id);
        if let Some(flow) = removed {
            flow.reset();
            self.output.discard(&flow.writes);
        }
    }

    fn reject(&self, flow: &Arc<Flow>) -> io::Result<()> {
        {
            let mut peers = self.peers();
            if !peers
                .get(&flow.id)
                .is_some_and(|live| Arc::ptr_eq(live, flow))
            {
                return Ok(());
            }
            peers.remove(&flow.id);
        }
        flow.reset();
        self.output.discard(&flow.writes);
        self.output.reply(flow.id, flow.framing.reject(flow.id))
    }

    pub(super) fn spawn_client(
        self: &Arc<Self>,
        io: Box<dyn MuxSubStream>,
        closed: Arc<AtomicBool>,
        cancel: CancellationToken,
    ) -> Vec<JoinHandle<()>> {
        if self.framing != Framing::Yamux {
            return vec![self.spawn(io, Accept::Client, closed, cancel)];
        }

        // Keep the independently scheduled Yamux writer in the client's join
        // set. Aborting the reader must not detach a still-running writer.
        let (reader, writer) = tokio::io::split(io);
        let (mut completion, result) = tokio::sync::oneshot::channel();
        let session = Arc::clone(self);
        let send = tokio::spawn(async move {
            tokio::select! {
                () = completion.closed() => {}
                outcome = session.output.run(writer) => {
                    // A closed receiver means the reader already retired.
                    drop(completion.send(outcome));
                }
            }
        });
        let mut owner = Owner {
            session: Arc::clone(self),
            closed,
            cause: io::ErrorKind::ConnectionAborted,
        };
        let receive = tokio::spawn(async move {
            let mut accept = Accept::Client;
            owner.cause = tokio::select! {
                () = cancel.cancelled() => io::ErrorKind::ConnectionAborted,
                outcome = result => terminal_error(outcome.unwrap_or(Err(io::ErrorKind::ConnectionAborted.into()))),
                received = accept.run(&owner.session, reader) => terminal_error(received),
            };
            drop(owner);
        });
        vec![send, receive]
    }

    pub(super) fn spawn(
        self: &Arc<Self>,
        io: Box<dyn MuxSubStream>,
        mut accept: Accept,
        closed: Arc<AtomicBool>,
        cancel: CancellationToken,
    ) -> JoinHandle<()> {
        let mut owner = Owner {
            session: Arc::clone(self),
            closed,
            cause: io::ErrorKind::ConnectionAborted,
        };
        tokio::spawn(async move {
            let (reader, writer) = tokio::io::split(io);
            // Run the Yamux writer independently so sustained reads cannot
            // delay its window updates. Smux keeps the in-task writer.
            // The set aborts the writer even if this owner is dropped.
            let mut send_tasks = tokio::task::JoinSet::new();
            let send = async {
                if owner.session.framing != Framing::Yamux {
                    return owner.session.output.run(writer).await;
                }
                let session = Arc::clone(&owner.session);
                send_tasks.spawn(async move { session.output.run(writer).await });
                match send_tasks.join_next().await {
                    Some(Ok(result)) => result,
                    Some(Err(error)) => Err(io::Error::other(error)),
                    None => Err(io::ErrorKind::ConnectionAborted.into()),
                }
            };
            // Neither stalled payload delivery nor a blocked carrier write can
            // prevent cancellation. A partial frame is never restarted.
            owner.cause = tokio::select! {
                () = cancel.cancelled() => io::ErrorKind::ConnectionAborted,
                result = send => terminal_error(result),
                result = accept.run(&owner.session, reader) => terminal_error(result),
            };
            drop(owner);
            send_tasks.shutdown().await;
            if let Accept::Server(mut requests) = accept {
                requests.shutdown().await;
            }
        })
    }
}

struct Owner {
    session: Arc<FramedSession>,
    closed: Arc<AtomicBool>,
    cause: io::ErrorKind,
}

fn terminal_error(result: io::Result<()>) -> io::ErrorKind {
    match result {
        Err(error) if error.kind() != io::ErrorKind::UnexpectedEof => error.kind(),
        _ => io::ErrorKind::ConnectionReset,
    }
}

impl Drop for Owner {
    fn drop(&mut self) {
        self.closed.store(true, Ordering::Release);
        self.session.output.close();
        if let Some(ReplyState::Draining(tail)) = self.session.reply_tail.get() {
            tail.stop(self.cause);
        }
        let peers = std::mem::take(&mut *self.session.peers());
        for flow in peers.into_values() {
            flow.stop(self.cause);
        }
    }
}

impl Accept {
    async fn run(
        &mut self,
        session: &Arc<FramedSession>,
        reader: impl tokio::io::AsyncRead + Unpin,
    ) -> io::Result<()> {
        let result = self.receive(session, reader).await;
        if matches!(self, Self::Client)
            && let Err(error) = &result
        {
            session.record_reply_failure(error.kind());
        }
        result
    }

    async fn receive(
        &mut self,
        session: &Arc<FramedSession>,
        reader: impl tokio::io::AsyncRead + Unpin,
    ) -> io::Result<()> {
        let input = match self {
            Self::Server(requests) => requests.input.clone(),
            Self::Client | Self::RawV1(_) => super::frame_end::InputEnd::default(),
        };
        let mut reader = input.reader(reader);
        let mut ingress = Ingress::default();
        loop {
            tokio::task::consume_budget().await;
            let frame = match session.framing {
                Framing::Yamux => frames::read_yamux(&mut reader).await,
                _ => {
                    ingress
                        .read_smux(session, &mut reader, matches!(self, Self::RawV1(_)))
                        .await
                }
            };
            let received = reader.decoded(frame);
            if matches!(self, Self::Client)
                && let Some(ReplyState::Draining(tail)) = session.reply_tail.get()
            {
                if tail.consume_fin(session.framing, received) {
                    continue;
                }
                // Keep the write half alive even when response EOF wins the race.
                // The pool joins both halves after the two receipts or its deadline.
                return std::future::pending().await;
            }
            match received? {
                Incoming::End => {
                    if matches!(self, Self::Client) {
                        return session.peer_eof().await;
                    }
                    if let Self::Server(requests) = self {
                        // Publish complete buffered FINs before deciding if
                        // this is a half-close. Avoid nesting the flow and
                        // registry locks while checking individual streams.
                        drop(ingress);
                        let peers: Vec<_> = session.peers().values().cloned().collect();
                        for flow in peers {
                            flow.end_carrier_input(&input);
                        }
                        requests.activity.finish_after_replies();
                        // The application owner now drains the writer and
                        // cancels this receive loop before reclaiming the I/O.
                        // Returning here would drop the other half first.
                        return std::future::pending().await;
                    }
                    return Err(io::ErrorKind::UnexpectedEof.into());
                }
                Incoming::Ignore => {}
                Incoming::Ping(value) => session.output.reply(0, frames::pong(value))?,
                Incoming::Stream(framing, inbound) => {
                    self.dispatch(session, &mut ingress, framing, inbound)
                        .await.inspect_err(|error| input.fail(error.kind()))?;
                }
            }
        }
    }

    async fn dispatch(
        &mut self,
        session: &Arc<FramedSession>,
        ingress: &mut Ingress,
        framing: Framing,
        frame: Inbound,
    ) -> io::Result<()> {
        let id = frame.sid;
        if frame.reset {
            session.reset(id);
        } else if frame.syn {
            if matches!(self, Self::Client) || id == 0 || session.peers().contains_key(&id) {
                return Ok(());
            }
            if !session.output.accepts_open(id) {
                return session.output.reply(id, framing.reject(id));
            }
            match self {
                Self::Client => {}
                Self::Server(parser) => {
                    let Some(slot) = parser.reserve()? else {
                        return session.output.reply(id, framing.reject(id));
                    };
                    let flow = session.incoming(framing, id)?;
                    ingress.deliver(session, &flow, frame).await?;
                    parser.start(slot, Box::new(FramedStream::new(Arc::clone(session), flow)));
                }
                Self::RawV1(tx) => {
                    let Some(slot) = try_reserve(tx)? else {
                        return session.output.reply(id, framing.reject(id));
                    };
                    let flow = session.incoming(framing, id)?;
                    ingress.deliver(session, &flow, frame).await?;
                    slot.send(Box::new(FramedStream::new(Arc::clone(session), flow)));
                }
            }
        } else {
            let flow = session.peers().get(&id).cloned();
            if let Some(flow) = flow {
                if framing != flow.framing {
                    return Err(io::ErrorKind::InvalidData.into());
                }
                // FIN only closes the peer's sending half. Keep routing credit
                // while the application is still writing the response.
                ingress.deliver(session, &flow, frame).await?;
            }
        }
        Ok(())
    }
}
