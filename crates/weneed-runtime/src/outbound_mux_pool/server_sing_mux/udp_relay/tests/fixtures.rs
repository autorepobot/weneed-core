// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::super::{
    Address, CancellationToken, Destination, Route, SingMuxUdpStream, UdpReader, UdpWriter, mpsc,
    run,
};
use std::time::Duration;
use tokio::io::{AsyncWriteExt, DuplexStream};
use tokio::task::JoinHandle;
use weneed_protocols::native_socks_transport::NativeFuture;
use weneed_protocols::udp_hooks::{ProtocolUdpReader, ProtocolUdpWriter, UdpDispatchError};

pub(super) const LIMIT: Duration = Duration::from_secs(30);

#[derive(Debug, Eq, PartialEq)]
pub(super) enum Event {
    Started,
    Sent(Vec<u8>),
    Finishing,
    Done,
}

struct Writer {
    events: mpsc::UnboundedSender<Event>,
    release: CancellationToken,
    finish: CancellationToken,
}

impl ProtocolUdpWriter for Writer {
    fn send<'a>(&'a mut self, data: &'a [u8]) -> NativeFuture<'a, Result<(), UdpDispatchError>> {
        Box::pin(async move {
            self.events.send(Event::Started).expect("observe start");
            self.release.cancelled().await;
            self.events
                .send(Event::Sent(data.to_vec()))
                .expect("observe send");
            Ok(())
        })
    }
    fn close(&mut self) -> NativeFuture<'_, Result<(), UdpDispatchError>> {
        Box::pin(async { Err(UdpDispatchError::Wire) })
    }
    fn finish(&mut self) -> NativeFuture<'_, Result<(), UdpDispatchError>> {
        Box::pin(async move {
            self.events.send(Event::Finishing).expect("observe finish");
            self.finish.cancelled().await;
            self.events.send(Event::Done).expect("observe completion");
            Ok(())
        })
    }
}

struct Reader(mpsc::Receiver<Vec<u8>>);
impl ProtocolUdpReader for Reader {
    fn recv(&mut self) -> NativeFuture<'_, Result<Vec<u8>, UdpDispatchError>> {
        Box::pin(async move { self.0.recv().await.ok_or(UdpDispatchError::Wire) })
    }
}

pub(super) fn destination() -> Destination {
    Destination {
        address: Address::Ipv4(std::net::Ipv4Addr::LOCALHOST),
        port: 5353,
    }
}

pub(super) struct Session {
    pub peer: DuplexStream,
    pub stop: CancellationToken,
    pub release: CancellationToken,
    pub finish: CancellationToken,
    pub replies: mpsc::Sender<Vec<u8>>,
    events: mpsc::UnboundedReceiver<Event>,
    task: JoinHandle<()>,
}

impl Session {
    pub fn start(capacity: usize) -> Self {
        Self::with_idle(capacity, None)
    }

    pub fn with_idle(capacity: usize, idle: Option<Duration>) -> Self {
        let (peer, server) = tokio::io::duplex(capacity);
        let (replies, rx) = mpsc::channel(1);
        let (tx, events) = mpsc::unbounded_channel();
        let release = CancellationToken::new();
        let finish = CancellationToken::new();
        let stop = CancellationToken::new();
        let token = stop.clone();
        let route = Route::Fixed {
            reader: UdpReader::new(Box::new(Reader(rx))),
            writer: UdpWriter::new(Box::new(Writer {
                events: tx,
                release: release.clone(),
                finish: finish.clone(),
            })),
            idle,
            limiter: None,
        };
        let task = tokio::spawn(async move {
            let wire = SingMuxUdpStream::new(server, false, destination());
            run(wire, route, &token, None).await;
        });
        Self {
            peer,
            stop,
            release,
            finish,
            replies,
            events,
            task,
        }
    }

    pub async fn send(&mut self, bytes: &[u8]) {
        let dest = destination();
        SingMuxUdpStream::new(&mut self.peer, false, dest.clone())
            .send_packet(&dest, bytes)
            .await
            .expect("request");
    }

    pub async fn eof(&mut self) {
        self.peer.shutdown().await.expect("request EOF");
    }

    pub async fn next(&mut self, expected: Event) {
        assert_eq!(self.events.recv().await, Some(expected));
    }

    pub async fn join(&mut self) {
        (&mut self.task).await.expect("UDP relay");
        assert!(
            self.events.recv().await.is_none(),
            "unexpected additional writer activity"
        );
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        self.task.abort();
    }
}
