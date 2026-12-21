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

type Slot = mpsc::OwnedPermit<io::Result<InboundMuxStream>>;

pub(super) struct Requests {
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
        try_reserve(&self.sender)
    }

    pub(super) fn start(&mut self, slot: Slot, mut sub: Box<dyn MuxSubStream>) {
        let preferred = self.preferred;
        let timeout = self.timeout;
        self.tasks.spawn(async move {
            if let Ok(Ok(request)) =
                tokio::time::timeout(timeout, StreamRequest::read_from(&mut sub)).await
            {
                let stream = SingMuxServerStream::new_with_preferred_write_chunk(sub, preferred);
                slot.send(Ok(InboundMuxStream { request, stream }));
            }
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
