// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Adapt a detour stream to callers that require a native TCP socket.

use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::time::Instant;

use tokio::net::{TcpListener, TcpSocket, TcpStream};
use weneed_reality_server_flight::CancellationToken;

use crate::PlatformNetworkError;

async fn accept_peer(listener: &TcpListener, expected: SocketAddr) -> io::Result<TcpStream> {
    loop {
        let (stream, peer) = listener.accept().await?;
        if peer == expected {
            return Ok(stream);
        }
    }
}

async fn connect_pair() -> Result<(TcpStream, TcpStream), PlatformNetworkError> {
    let bind_error = |error: io::Error| PlatformNetworkError::Bind {
        kind: error.kind().into(),
    };
    let connect_error = |error: io::Error| PlatformNetworkError::Connect {
        kind: error.kind().into(),
    };
    let address = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
    let listener = TcpListener::bind(address).await.map_err(bind_error)?;
    let target = listener.local_addr().map_err(bind_error)?;
    let outgoing = TcpSocket::new_v4().map_err(bind_error)?;
    outgoing.bind(address).map_err(bind_error)?;
    let expected = outgoing.local_addr().map_err(bind_error)?;
    let (server, client) =
        tokio::try_join!(accept_peer(&listener, expected), outgoing.connect(target))
            .map_err(connect_error)?;
    client.set_nodelay(true).map_err(connect_error)?;
    server.set_nodelay(true).map_err(connect_error)?;
    Ok((server, client))
}

pub(crate) async fn pair(
    deadline: Instant,
    cancel: &CancellationToken,
    shutdown: &CancellationToken,
) -> Result<(TcpStream, TcpStream), PlatformNetworkError> {
    tokio::select! {
        biased;
        () = shutdown.cancelled() => Err(PlatformNetworkError::Cancelled),
        () = cancel.cancelled() => Err(PlatformNetworkError::Cancelled),
        () = tokio::time::sleep_until(deadline.into()) => Err(PlatformNetworkError::DeadlineExceeded),
        result = connect_pair() => result,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn paired_socket_skips_unrelated_local_peers() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("listener");
        let target = listener.local_addr().expect("listener address");
        let _other = TcpStream::connect(target).await.expect("unrelated peer");
        let intended = TcpStream::connect(target).await.expect("intended peer");
        let address = intended.local_addr().expect("paired peer address");
        let matched = tokio::time::timeout(crate::loopback::BOUND, accept_peer(&listener, address))
            .await
            .expect("pairing deadline")
            .expect("accept intended peer");
        assert_eq!(matched.peer_addr().expect("peer"), address);
    }
}
