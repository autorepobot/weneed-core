// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::cell::Cell;
use std::future::{Future, poll_fn};
use std::io::{self, Read, Write};
use std::net::Shutdown;
use std::pin::{Pin, pin};
use std::task::Poll;

use tokio::io::Interest;
use tokio::net::{TcpStream, UdpSocket};
use tokio::time::timeout;

use super::{BOUND, datagram_pair, stream_pair, would_block};

// On the current-thread runtime there is no concurrent driver. The peer
// sends its next message only after this poll registers a waiter.
async fn require_pending<T>(
    mut operation: Pin<&mut impl Future<Output = io::Result<T>>>,
) -> io::Result<()> {
    poll_fn(|cx| {
        Poll::Ready(match operation.as_mut().poll(cx) {
            Poll::Pending => Ok(()),
            Poll::Ready(Err(error)) => Err(error),
            Poll::Ready(Ok(_)) => Err(io::Error::other("operation completed before peer input")),
        })
    })
    .await
}

#[tokio::test]
async fn udp_try_io_and_async_io_rearm_after_a_real_miss_or_cancel() -> io::Result<()> {
    timeout(BOUND, async {
        let (raw, peer) = datagram_pair()?;
        let app = UdpSocket::from_std(raw.try_clone()?)?;
        let mut buf = [0; 8];
        assert_eq!(peer.send(b"a")?, 1);
        app.readable().await?;
        assert_eq!(app.try_io(Interest::READABLE, || raw.recv(&mut buf))?, 1);
        assert_eq!(buf[0], b'a');
        let misses = Cell::new(0);
        {
            let mut waiting = pin!(app.async_io(Interest::READABLE, || {
                misses.set(misses.get() + 1);
                raw.recv(&mut buf)
            }));
            require_pending(waiting.as_mut()).await?;
            assert_eq!(misses.get(), 1);
        }
        // The cancelled future must not consume or hide the next datagram.
        assert_eq!(peer.send(b"next")?, 4);
        assert_eq!(app.peek_sender().await?, peer.local_addr()?);
        assert_eq!(app.try_peek_sender()?, peer.local_addr()?);
        assert_eq!(
            app.async_io(Interest::READABLE, || raw.recv(&mut buf))
                .await?,
            4
        );
        assert_eq!(&buf[..4], b"next");

        let called = Cell::new(false);
        would_block(app.try_io(Interest::READABLE, || {
            called.set(true);
            raw.recv(&mut buf)
        }))?;
        assert!(called.get(), "must actually call the nonblocking socket");
        {
            let mut next = pin!(app.peek_sender());
            require_pending(next.as_mut()).await?;
            assert_eq!(peer.send(b"z")?, 1);
            assert_eq!(next.await?, peer.local_addr()?);
        }
        assert_eq!(app.recv(&mut buf).await?, 1);
        assert_eq!(buf[0], b'z');
        assert_eq!(
            app.async_io(Interest::WRITABLE, || raw.send(b"a")).await?,
            1
        );
        assert_eq!(peer.recv(&mut buf)?, 1);
        assert_eq!(buf[0], b'a');
        Ok(())
    })
    .await?
}

#[tokio::test]
async fn tcp_callbacks_rearm_preserve_errors_and_deliver_fin() -> io::Result<()> {
    timeout(BOUND, async {
        let (mut raw, mut peer) = stream_pair()?;
        let app = TcpStream::from_std(raw.try_clone()?)?;
        let mut buf = [0u8; 8];

        peer.write_all(b"a")?;
        app.readable().await?;
        let failure = app.try_io(Interest::READABLE, || {
            Err::<(), _>(io::Error::from(io::ErrorKind::PermissionDenied))
        });
        assert_eq!(
            failure.expect_err("callback error must be returned").kind(),
            io::ErrorKind::PermissionDenied
        );
        assert_eq!(app.try_io(Interest::READABLE, || raw.read(&mut buf))?, 1);
        assert_eq!(buf[0], b'a');

        let attempts = Cell::new(0);
        {
            let mut next = pin!(app.async_io(Interest::READABLE, || {
                attempts.set(attempts.get() + 1);
                raw.read(&mut buf)
            }));
            require_pending(next.as_mut()).await?;
            assert_eq!(attempts.get(), 1);
            peer.write_all(b"b")?;
            assert_eq!(next.await?, 1);
        }
        assert_eq!(buf[0], b'b');
        would_block(app.try_io(Interest::READABLE, || raw.read(&mut buf)))?;
        peer.shutdown(Shutdown::Write)?;
        assert_eq!(
            app.async_io(Interest::READABLE, || raw.read(&mut buf))
                .await?,
            0
        );
        app.writable().await?;
        assert_eq!(app.try_io(Interest::WRITABLE, || raw.write(b"r"))?, 1);
        peer.read_exact(&mut buf[..1])?;
        assert_eq!(buf[0], b'r');
        Ok(())
    })
    .await?
}
