// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Keep the target and packet link alive until the policy has ended the flow.

use super::{BOUND, MTU, SOURCE, start_tun};
use std::io;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio::time::timeout;
use weneed_runtime::AsyncRawSocksSessionTermination;
use weneed_runtime::tun_core::TunFlowOutcome;
use weneed_tun_tcp::test_support::spawn_client;
use weneed_tun_tcp::{MemoryPacketIo, PacketIo, TunTcpConfig};

#[derive(Debug, Default)]
struct WireClose {
    fins: usize,
    resets: usize,
}

struct ClientPackets {
    link: Option<(MemoryPacketIo, oneshot::Sender<(MemoryPacketIo, WireClose)>)>,
    observed: WireClose,
}

impl PacketIo for ClientPackets {
    fn mtu(&self) -> usize {
        MTU
    }

    fn try_recv(&mut self) -> io::Result<Option<Vec<u8>>> {
        let (io, _) = self.link.as_mut().expect("receive before close");
        let packet = io.try_recv()?;
        if let Some(data) = &packet
            && let Some(&first) = data.first()
            && first >> 4 == 4
            && data.get(9) == Some(&6)
            && let Some(flags) = data.get(usize::from(first & 15) * 4 + 13)
        {
            self.observed.fins += usize::from(flags & 1 != 0);
            self.observed.resets += usize::from(flags & 4 != 0);
        }
        Ok(packet)
    }

    fn try_send(&mut self, packet: &[u8]) -> io::Result<()> {
        self.link
            .as_mut()
            .expect("send before close")
            .0
            .try_send(packet)
    }

    fn close(&mut self) {
        // Returning the live endpoint lets both actors stop without either observing
        // an artificial peer EOF caused by destruction of the in-memory channels.
        if let Some((io, release)) = self.link.take()
            && let Err((mut abandoned, _)) = release.send((io, std::mem::take(&mut self.observed)))
        {
            abandoned.close();
        }
    }
}

#[derive(Debug, Default)]
struct Timeline {
    accepted: Option<Duration>,
    sent: Option<Duration>,
    received: Option<Duration>,
    closed: Option<Duration>,
    greeting: [u8; 2],
}

async fn greet(
    listener: TcpListener,
    start: Instant,
    accepted: &mut Option<Duration>,
    sent: &mut Option<Duration>,
) -> io::Result<(TcpStream, Instant)> {
    let (mut peer, _) = listener.accept().await?;
    *accepted = Some(start.elapsed());
    peer.set_nodelay(true)?;
    let sending = Instant::now();
    peer.write_all(b"hi").await?;
    *sent = Some(start.elapsed());
    Ok((peer, sending))
}

#[tokio::test]
async fn tun_tcp_inbound_idle_expires_after_the_target_greeting() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind greeting target");
    let target = listener.local_addr().expect("greeting target");
    let (core, app) = start_tun(None).await;
    let (release, returned) = oneshot::channel();
    let device = ClientPackets {
        link: Some((app, release)),
        observed: WireClose::default(),
    };
    let start = Instant::now();
    let (client, mut stream, abort) = spawn_client(
        device,
        TunTcpConfig::default(),
        SocketAddrV4::new(SOURCE, 42001),
        target,
    )
    .expect("start TCP packet peer");
    let mut trace = Timeline::default();
    let mut target_hold = None;
    let outcome = timeout(BOUND, async {
        let ((peer, sending), _) = tokio::try_join!(
            biased;
            greet(listener, start, &mut trace.accepted, &mut trace.sent),
            stream.read_exact(&mut trace.greeting),
        )?;
        target_hold = Some(peer);
        trace.received = Some(start.elapsed());
        if &trace.greeting != b"hi" {
            return Err(io::Error::other("incorrect target greeting"));
        }
        let close = stream.read(&mut [0; 8]).await;
        trace.closed = Some(start.elapsed());
        match close {
            Ok(0) => {}
            Err(e) if e.kind() == io::ErrorKind::ConnectionReset => {}
            Err(e) => return Err(e),
            Ok(_) => return Err(io::Error::other("unexpected bytes after greeting")),
        }
        // Sending precedes both relay activity updates and gives a conservative
        // lower bound even if the test task was descheduled after receiving data.
        if sending.elapsed() < Duration::from_secs(1) {
            return Err(io::Error::other("closed before the one-second idle budget"));
        }
        while core.snapshot().tasks_joined == 0 {
            tokio::task::yield_now().await;
        }
        Ok::<_, io::Error>(())
    })
    .await;

    let at_close = (
        start.elapsed(),
        abort.is_aborted(),
        core.snapshot(),
        core.stack_snapshot(),
        client.snapshot(),
    );
    drop(target_hold);
    let client_report = timeout(BOUND, client.stop()).await;
    let link = timeout(BOUND, returned).await;
    let server_report = timeout(BOUND, core.stop()).await;
    let wire = link
        .as_ref()
        .map(|result| result.as_ref().map(|(_, flags)| flags));
    let details = || {
        format!(
            "outcome={outcome:?} trace={trace:?} at_close={at_close:?} wire={wire:?} client={client_report:?} core={server_report:?}"
        )
    };
    assert!(matches!(outcome, Ok(Ok(()))), "{}", details());
    assert!(
        matches!(&client_report, Ok(Ok(report)) if report.exit_error.is_none() && report.snapshot.backend_closed),
        "{}",
        details()
    );
    let Ok(Ok(report)) = &server_report else {
        panic!("{}", details())
    };
    assert!(
        report.cleanup_clean && report.packet_error.is_none(),
        "{}",
        details()
    );
    let [flow] = report.records.as_slice() else {
        panic!("{}", details())
    };
    let TunFlowOutcome::Relayed(relay) = &flow.outcome else {
        panic!("{}", details())
    };
    assert_eq!(
        relay.result,
        Ok(AsyncRawSocksSessionTermination::Cancelled),
        "{}",
        details()
    );
    assert_eq!(relay.counters.downlink.committed_bytes, 2, "{}", details());
    assert!(
        relay.timings.first_download.is_some() && relay.timings.cancellation_observed.is_some(),
        "{}",
        details()
    );
    assert!(
        matches!(wire, Ok(Ok(flags)) if flags.fins + flags.resets > 0),
        "{}",
        details()
    );
}
