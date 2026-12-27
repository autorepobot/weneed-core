// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! A physical stream which can pause each flush and the final write EOF.

use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use tokio::io::AsyncWrite;
use tokio::sync::{mpsc, oneshot};

type Reply = oneshot::Sender<io::Result<()>>;

pub(super) struct Event {
    pub(super) shutdown: bool,
    pub(super) bytes: usize,
    pub(super) reply: Reply,
}

pub(super) struct Observer {
    bytes: Arc<Mutex<Vec<u8>>>,
    events: mpsc::UnboundedReceiver<Event>,
}

impl Observer {
    pub(super) async fn next(&mut self) -> Event {
        self.events.recv().await.expect("physical operation")
    }

    pub(super) fn data(&self) -> Vec<u8> {
        self.bytes.lock().expect("physical bytes").clone()
    }
}

pub(super) struct Transport {
    bytes: Arc<Mutex<Vec<u8>>>,
    sender: mpsc::UnboundedSender<Event>,
    pending: Option<oneshot::Receiver<io::Result<()>>>,
    marker: Option<&'static [u8]>,
}

impl Transport {
    pub(super) fn pair(marker: Option<&'static [u8]>) -> (Self, Observer) {
        let (sender, events) = mpsc::unbounded_channel();
        let bytes = Arc::new(Mutex::new(Vec::new()));
        (
            Self {
                bytes: Arc::clone(&bytes),
                sender,
                pending: None,
                marker,
            },
            Observer { bytes, events },
        )
    }

    fn operation(&mut self, cx: &mut Context<'_>, shutdown: bool) -> Poll<io::Result<()>> {
        if self.pending.is_none() {
            let data = self.bytes.lock().expect("physical bytes");
            if self
                .marker
                .is_some_and(|m| !data.windows(m.len()).any(|chunk| chunk == m))
            {
                return Poll::Ready(Ok(()));
            }
            let (reply, receipt) = oneshot::channel();
            self.sender
                .send(Event {
                    shutdown,
                    bytes: data.len(),
                    reply,
                })
                .expect("observe operation");
            self.pending = Some(receipt);
        }
        let response = std::task::ready!(
            Pin::new(self.pending.as_mut().expect("in-flight operation")).poll(cx)
        );
        self.pending = None;
        Poll::Ready(response.unwrap_or(Err(io::ErrorKind::ConnectionAborted.into())))
    }
}

impl AsyncWrite for Transport {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.bytes
            .lock()
            .expect("physical bytes")
            .extend_from_slice(data);
        Poll::Ready(Ok(data.len()))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.operation(cx, false)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.operation(cx, true)
    }
}
