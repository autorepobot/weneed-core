// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Reserve delivery before starting a parser. Live parsers and completed
//! requests waiting for the application share the bounded accept channel.
use super::sessions::InboundMuxStream;
use super::{MuxSubStream, SingMuxServerStream, StreamRequest};
use std::io;
use std::time::Duration;
use tokio::sync::mpsc;
use tokio::task::JoinSet;

pub(super) struct Slot {
    queue: mpsc::OwnedPermit<io::Result<InboundMuxStream>>,
    lease: crate::mux_activity::MuxLease,
}

pub(super) struct Requests {
    pub(super) activity: crate::mux_activity::MuxActivity,
    pub(super) input: super::frame_end::InputEnd,
    sender: mpsc::Sender<io::Result<InboundMuxStream>>,
    tasks: JoinSet<()>,
    timeout: Duration,
    preferred: Option<usize>,
}

impl Requests {
    pub(super) fn new(
        sender: mpsc::Sender<io::Result<InboundMuxStream>>,
        timeout: Duration,
        preferred: Option<usize>,
    ) -> Self {
        Self {
            activity: crate::mux_activity::MuxActivity::default(),
            input: super::frame_end::InputEnd::default(),
            sender,
            tasks: JoinSet::new(),
            timeout,
            preferred,
        }
    }

    pub(super) fn reserve(&mut self) -> io::Result<Option<Slot>> {
        while let Some(done) = self.tasks.try_join_next() {
            done.map_err(io::Error::other)?;
        }
        if self.tasks.len() >= self.sender.max_capacity() {
            return Ok(None);
        }
        let Some(queue) = try_reserve(&self.sender)? else {
            return Ok(None);
        };
        let lease = self.activity.acquire().ok_or(io::ErrorKind::BrokenPipe)?;
        Ok(Some(Slot { queue, lease }))
    }

    pub(super) fn start(&mut self, slot: Slot, mut sub: Box<dyn MuxSubStream>) {
        let preferred = self.preferred;
        let timeout = self.timeout;
        let input = self.input.clone();
        self.tasks.spawn(async move {
            let request = match tokio::time::timeout(timeout, StreamRequest::read_from(&mut sub)).await {
                Ok(Ok(request)) => request,
                Ok(Err(error)) if error.kind() == io::ErrorKind::UnexpectedEof => {
                    input.fail(error.kind());
                    return;
                }
                Ok(Err(_)) | Err(_) => return,
            };
            let stream = SingMuxServerStream::new_with_preferred_write_chunk(sub, preferred);
            slot.queue.send(Ok(InboundMuxStream {
                request,
                stream,
                _lease: slot.lease,
            }));
        });
    }

    pub(super) async fn shutdown(&mut self) {
        self.tasks.shutdown().await;
    }
}

pub(super) fn try_reserve<T>(sender: &mpsc::Sender<T>) -> io::Result<Option<mpsc::OwnedPermit<T>>> {
    match sender.clone().try_reserve_owned() {
        Ok(slot) => Ok(Some(slot)),
        Err(mpsc::error::TrySendError::Full(_)) => Ok(None),
        Err(mpsc::error::TrySendError::Closed(_)) => Err(io::ErrorKind::BrokenPipe.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn opening_reservation_and_queued_request_both_protect_the_carrier() {
        use tokio::io::AsyncWriteExt;
        use tokio::time::advance;
        let (sender, mut receiver) = mpsc::channel(1);
        let mut requests = Requests::new(sender, Duration::from_secs(20), None);
        let slot = requests.reserve().expect("open channel").expect("slot");
        let activity = requests.activity.clone();
        let wait = Some(Duration::from_secs(3));
        advance(Duration::from_secs(6)).await;
        tokio::select! {
            biased;
            () = activity.retire_when_idle(wait) => panic!("pending opening counted as idle"),
            () = std::future::ready(()) => {}
        }
        let (sub, mut peer) = tokio::io::duplex(16);
        requests.start(slot, Box::new(sub));
        peer.write_all(&[0, 0, 1, 127, 0, 0, 1, 0, 80])
            .await
            .expect("request");
        tokio::time::timeout(Duration::from_secs(20), requests.tasks.join_next())
            .await
            .expect("request latency")
            .expect("parser owner")
            .expect("parser completed");
        advance(Duration::from_secs(6)).await;
        tokio::select! {
            biased;
            () = activity.retire_when_idle(wait) => panic!("queued request counted as idle"),
            () = std::future::ready(()) => {}
        }
        let request = receiver
            .try_recv()
            .expect("queued")
            .expect("valid substream");
        advance(Duration::from_secs(6)).await;
        tokio::select! {
            biased;
            () = activity.retire_when_idle(wait) => panic!("active substream counted as idle"),
            () = std::future::ready(()) => {}
        }
        drop(request);
        tokio::time::timeout(Duration::from_secs(20), activity.retire_when_idle(wait))
            .await
            .expect("released after last handler");
        assert!(requests.reserve().is_err());
        assert!(receiver.try_recv().is_err());
    }

    #[tokio::test]
    async fn missing_header_releases_admission_on_expiry() {
        let (sender, mut receiver) = mpsc::channel(1);
        let mut requests = Requests::new(sender, Duration::ZERO, None);
        let slot = requests.reserve().expect("open channel").expect("slot");
        let (sub, _peer) = tokio::io::duplex(32);
        requests.start(slot, Box::new(sub));
        assert!(requests.reserve().expect("open channel").is_none());
        tokio::time::timeout(Duration::from_secs(20), requests.tasks.join_next())
            .await
            .expect("parser deadline")
            .expect("parser task")
            .expect("normal expiry");
        assert!(requests.reserve().expect("open channel").is_some());
        assert!(matches!(
            receiver.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));
    }
}
