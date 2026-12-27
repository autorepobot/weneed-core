// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! At most one deferred Smux v1 frame per physical reader. Metered peers
//! cannot send past their credit. An unmetered peer can send a valid burst
//! larger than a stream's local buffer before its consumer next runs.
use super::FramedSession;
use crate::sing_mux::flow::Flow;
use crate::sing_mux::frames::{self, Framing, Inbound, Incoming};
use std::future::poll_fn;
use std::io;
use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;
use tokio::io::AsyncRead;

// The short isolation deadline only protects other live streams. If a
// carrier has one stream, let TCP exert normal backpressure. A peer SYN
// may still be hidden behind the blocked bytes, so bound a wholly stalled
// carrier and report its failure instead of fabricating a successful FIN.
const CONTENDED_WAIT: Duration = Duration::from_secs(2);
const CARRIER_STALL: Duration = Duration::from_secs(30);

#[derive(Default)]
pub(super) struct Ingress {
    pending: Option<(Arc<Flow>, Inbound)>,
    // The decoder may already own the next complete frame while it waits
    // for the deferred one. Keep both reachable if the writer exits first.
    following: Option<(Arc<Flow>, Inbound)>,
}

impl Drop for Ingress {
    fn drop(&mut self) {
        // Only the carrier reader owns these slots. Transfer decoded data
        // before the session owner stops the flows, without an async wait.
        for (flow, frame) in [self.pending.take(), self.following.take()]
            .into_iter()
            .flatten()
        {
            flow.retain_decoded_tail(frame);
        }
    }
}

impl Ingress {
    async fn retry(&mut self, session: &FramedSession) -> io::Result<()> {
        let Some((flow, frame)) = &mut self.pending else {
            return Ok(());
        };
        if poll_fn(|cx| flow.try_receive(frame, Some(cx.waker())))
            .await
            .is_err()
        {
            session.reject(flow)?;
        }
        self.pending = None;
        Ok(())
    }

    async fn settle(&mut self, session: &FramedSession) -> io::Result<()> {
        if self.pending.is_none() {
            return Ok(());
        }
        self.wait_for_space(session, CONTENDED_WAIT, CARRIER_STALL)
            .await
    }

    async fn wait_for_space(
        &mut self,
        session: &FramedSession,
        shared: Duration,
        maximum: Duration,
    ) -> io::Result<()> {
        let end = tokio::time::Instant::now() + maximum;
        loop {
            // Register before checking the peer count so a concurrent open
            // cannot leave another stream waiting for the full stall limit.
            let opened = session.opened.notified();
            if session.peers().len() > 1 {
                let deadline = end.min(tokio::time::Instant::now() + shared);
                if let Ok(result) = tokio::time::timeout_at(deadline, self.retry(session)).await {
                    return result;
                }
                if session.peers().len() > 1 {
                    if let Some((flow, _)) = self.pending.take() {
                        session.receive_timeout.record();
                        session.reject(&flow)?;
                    }
                    return Ok(());
                }
            } else {
                tokio::select! {
                    biased;
                    result = self.retry(session) => return result,
                    () = tokio::time::sleep_until(end) => {
                        session.receive_timeout.record();
                        return Err(io::ErrorKind::TimedOut.into());
                    }
                    () = opened => {}
                }
            }
        }
    }

    pub(super) async fn read_smux(
        &mut self,
        session: &FramedSession,
        reader: &mut (impl AsyncRead + Unpin),
        raw_v1: bool,
    ) -> io::Result<Incoming> {
        if self.pending.is_none() {
            return frames::read_smux(reader, raw_v1).await;
        }
        // The decoder can own a partial header or payload. Resume that exact
        // future when consumption wakes us in the middle of the next read.
        let read = frames::read_smux(reader, raw_v1);
        tokio::pin!(read);
        let frame = tokio::select! {
            biased;
            ready = self.retry(session) => {
                ready?;
                read.await
            }
            next = &mut read => next,
        }?;
        if matches!(frame, Incoming::End)
            && self.pending.as_ref().is_some_and(|(_, tail)| !tail.fin)
        {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        Ok(frame)
    }

    pub(super) async fn deliver(
        &mut self,
        session: &FramedSession,
        flow: &Arc<Flow>,
        mut frame: Inbound,
    ) -> io::Result<()> {
        // A short frame must not pass a longer deferred frame.
        if let Some((prior, held)) = &mut self.pending
            && Arc::ptr_eq(prior, flow)
        {
            // Only Smux v1 can park DATA. An empty PSH needs no space and
            // FIN belongs to the end of that DATA. Keep polling the carrier
            // for EOF or siblings without starting a congestion timeout.
            if frame.data.is_empty() && frame.credit.is_none() && !frame.syn && !frame.reset {
                held.fin |= frame.fin;
                return Ok(());
            }
            self.following = Some((Arc::clone(flow), frame));
            self.settle(session).await?;
            let Some((_, next)) = self.following.take() else {
                return Err(io::ErrorKind::InvalidData.into());
            };
            frame = next;
        }
        match flow.try_receive(&mut frame, None) {
            Poll::Ready(Ok(())) => Ok(()),
            Poll::Pending if flow.framing == Framing::SmuxV1 => {
                self.following = Some((Arc::clone(flow), frame));
                self.settle(session).await?;
                self.pending = self.following.take();
                Ok(())
            }
            Poll::Ready(Err(_)) | Poll::Pending => session.reject(flow),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sing_mux::wire::{SMUX_MAX_FRAME_SIZE, STREAM_CHANNEL_CAPACITY};
    use bytes::BytesMut;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    async fn stalled() -> (
        Arc<FramedSession>,
        Ingress,
        crate::sing_mux::smux_yamux::FramedStream,
    ) {
        let session = FramedSession::new(Framing::SmuxV1, None);
        let stream = session.open().await.expect("initial stream");
        let flow = session.peers().get(&1).cloned().expect("registered stream");
        for _ in 0..STREAM_CHANNEL_CAPACITY {
            flow.receive(Inbound {
                data: BytesMut::zeroed(SMUX_MAX_FRAME_SIZE),
                ..Inbound::default()
            })
            .await
            .expect("fill receive buffer");
        }
        let mut ingress = Ingress::default();
        ingress
            .deliver(
                &session,
                &flow,
                Inbound {
                    sid: 1,
                    data: BytesMut::from(&b"x"[..]),
                    ..Inbound::default()
                },
            )
            .await
            .expect("park one extra frame");
        assert!(ingress.pending.is_some());
        (session, ingress, stream)
    }

    #[tokio::test]
    async fn empty_smux_frames_are_resolved_on_the_first_poll_behind_pending_data() {
        for fin in [false, true] {
            let (session, mut ingress, _stream) = stalled().await;
            let flow = session.peers().get(&1).cloned().expect("active flow");
            let wire = if fin {
                Framing::SmuxV1.finish(1)
            } else {
                Framing::SmuxV1.data(1, b"")
            };
            let mut reader = wire.as_ref();
            let Incoming::Stream(Framing::SmuxV1, frame) = ingress
                .read_smux(&session, &mut reader, true)
                .await
                .expect("decode empty frame")
            else {
                panic!("expected a Smux stream frame");
            };
            assert_eq!(frame.fin, fin);
            {
                let delivery = ingress.deliver(&session, &flow, frame);
                tokio::pin!(delivery);
                poll_fn(|cx| {
                    assert!(
                        matches!(delivery.as_mut().poll(cx), Poll::Ready(Ok(()))),
                        "empty frame waited for application space, fin={fin}"
                    );
                    Poll::Ready(())
                })
                .await;
            }
            let (_, deferred) = ingress.pending.as_ref().expect("untouched pending payload");
            assert_eq!(deferred.data.as_ref(), b"x");
            assert_eq!(deferred.fin, fin);
            assert!(ingress.following.is_none());
            assert!(!session.receive_timeout.recorded());
        }
    }

    #[tokio::test]
    async fn folded_fin_remains_after_the_payload_when_the_carrier_stays_open() {
        let (session, mut ingress, mut stream) = stalled().await;
        let flow = session.peers().get(&1).cloned().expect("active flow");
        for fin in [true, false, true] {
            let frame = Inbound {
                sid: 1,
                fin,
                ..Inbound::default()
            };
            ingress
                .deliver(&session, &flow, frame)
                .await
                .expect("empty control");
        }
        let mut bytes = Vec::new();
        tokio::time::timeout(Duration::from_secs(20), async {
            tokio::try_join!(ingress.retry(&session), stream.read_to_end(&mut bytes))
        })
        .await
        .expect("logical EOF with the carrier open")
        .expect("ordered delivery");
        assert_eq!(bytes.pop(), Some(b'x'));
        assert_eq!(bytes.len(), STREAM_CHANNEL_CAPACITY * SMUX_MAX_FRAME_SIZE);
        assert!(!session.receive_timeout.recorded());
        assert!(ingress.pending.is_none());
    }

    #[tokio::test]
    async fn dead_reader_never_waits_for_space_or_loses_its_decoded_frame() {
        for shared in [false, true] {
            let (session, mut ingress, mut stream) = stalled().await;
            let _other = if shared {
                Some(session.open().await.expect("concurrent sibling"))
            } else {
                None
            };
            let mut ended = tokio::io::empty();
            {
                let read = ingress.read_smux(&session, &mut ended, false);
                tokio::pin!(read);
                poll_fn(|cx| {
                    assert!(
                        matches!(read.as_mut().poll(cx), Poll::Ready(Err(ref error))
                        if error.kind() == io::ErrorKind::UnexpectedEof),
                        "dead carrier waited on local consumption, shared={shared}"
                    );
                    Poll::Ready(())
                })
                .await;
            }
            drop(ingress);
            let flow = session.peers().get(&1).cloned().expect("registered flow");
            flow.stop(io::ErrorKind::ConnectionReset);
            assert!(!session.receive_timeout.recorded());
            let mut bytes = Vec::new();
            let end = stream
                .read_to_end(&mut bytes)
                .await
                .expect_err("missing terminal failure");
            assert_eq!(end.kind(), io::ErrorKind::ConnectionReset);
            assert_eq!(bytes.pop(), Some(b'x'));
            assert_eq!(
                bytes,
                vec![0; SMUX_MAX_FRAME_SIZE * STREAM_CHANNEL_CAPACITY]
            );
        }
    }

    #[tokio::test]
    async fn writer_exit_during_pending_delivery_retains_the_ordered_decoded_tail() {
        let (session, mut ingress, mut stream) = stalled().await;
        let flow = session.peers().get(&1).cloned().expect("registered flow");
        {
            let next = ingress.deliver(
                &session,
                &flow,
                Inbound {
                    sid: 1,
                    data: BytesMut::from(&b"y"[..]),
                    ..Inbound::default()
                },
            );
            tokio::pin!(next);
            poll_fn(|cx| {
                assert!(next.as_mut().poll(cx).is_pending());
                Poll::Ready(())
            })
            .await;
        }
        // The writer won the carrier select while the decoder held two
        // complete frames. No bytes from a partial frame can enter here.
        drop(ingress);
        flow.stop(io::ErrorKind::BrokenPipe);
        let mut bytes = Vec::new();
        let end = stream
            .read_to_end(&mut bytes)
            .await
            .expect_err("missing writer failure");
        assert_eq!(end.kind(), io::ErrorKind::BrokenPipe);
        let buffered = SMUX_MAX_FRAME_SIZE * STREAM_CHANNEL_CAPACITY;
        assert_eq!(bytes.len(), buffered + 2);
        assert_eq!(&bytes[buffered..], b"xy");
        assert!(!session.receive_timeout.recorded());
    }

    #[tokio::test]
    async fn smux_new_sibling_wakes_an_exclusive_consumer_wait() {
        tokio::time::timeout(Duration::from_secs(20), async {
            let (session, mut ingress, mut stream) = stalled().await;
            let (ready, parked) = tokio::sync::oneshot::channel();
            let owner = Arc::clone(&session);
            let job = tokio::spawn(async move {
                let wait = ingress.wait_for_space(&owner, Duration::ZERO, Duration::from_secs(60));
                tokio::pin!(wait);
                let mut ready = Some(ready);
                poll_fn(|cx| {
                    let result = wait.as_mut().poll(cx);
                    if let Some(ready) = ready.take() {
                        assert!(result.is_pending());
                        ready.send(()).expect("announce pending delivery");
                    }
                    result
                })
                .await
            });
            parked.await.expect("waiter registered");
            let _sibling = session.open().await.expect("new sibling");
            job.await
                .expect("join wait")
                .expect("isolate stalled stream");
            assert_eq!(
                stream.read_u8().await.expect_err("reset").kind(),
                io::ErrorKind::ConnectionReset
            );
            assert!(session.peers().contains_key(&3));
            assert!(session.receive_timeout.recorded());
        })
        .await
        .expect("new registration must wake the carrier");
    }

    #[tokio::test]
    async fn smux_exclusive_wait_expires_as_a_transport_failure() {
        let (session, mut ingress, _stream) = stalled().await;
        let result = ingress
            .wait_for_space(&session, Duration::ZERO, Duration::ZERO)
            .await;
        assert_eq!(
            result.expect_err("carrier stall").kind(),
            io::ErrorKind::TimedOut
        );
        assert!(session.peers().contains_key(&1), "no synthetic FIN");
        assert!(session.receive_timeout.recorded());
    }

    #[tokio::test]
    async fn smux_pending_delivery_keeps_the_partly_read_header() {
        tokio::time::timeout(Duration::from_secs(20), async {
            let (session, mut ingress, mut bulk) = stalled().await;
            let (mut io, mut peer) = tokio::io::duplex(4);
            let header = Framing::SmuxV1.finish(3);
            peer.write_all(&header[..4]).await.expect("prefix");
            {
                let next = ingress.read_smux(&session, &mut io, false);
                tokio::pin!(next);
                poll_fn(|cx| {
                    assert!(next.as_mut().poll(cx).is_pending());
                    Poll::Ready(())
                })
                .await;
                // These four bytes only fit after the decoder has consumed
                // the first four. Free the pending slot before polling again.
                peer.write_all(&header[4..]).await.expect("suffix");
                assert_eq!(bulk.read_u8().await.expect("consumer"), 0);
                assert!(matches!(
                    next.await.expect("resume exact wire cursor"),
                    Incoming::Stream(Framing::SmuxV1, frame) if frame.fin && frame.sid==3
                ));
            }
            assert!(ingress.pending.is_none());
            assert!(!session.receive_timeout.recorded());
        })
        .await
        .expect("bounded partial-header handoff");
    }
}
