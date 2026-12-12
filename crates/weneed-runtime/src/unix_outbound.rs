// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Unified outbound Unix domain socket connector (`filesystem` and Linux/Android `@`/`@@` abstract).
//!
//! Enforces `PathLease` admission & invalidation, socket buffer sizing (`SO_RCVBUF`/`SO_SNDBUF`),
//! and non-refreshing `(deadline, cancel)` connect timeouts across all native outbound protocols.

#[cfg(all(feature = "experimental-vless-raw-async", any(unix, test)))]
use std::time::Instant;

#[cfg(all(feature = "experimental-vless-raw-async", any(unix, test)))]
use weneed_reality_server_flight::CancellationToken;

#[cfg(all(unix, feature = "experimental-vless-raw-async"))]
use crate::vless_raw_state::{
    VlessRawFailure, VlessRawFailureKind as Kind, VlessRawPhase as Phase,
};
#[cfg(all(unix, feature = "experimental-vless-raw-async"))]
use crate::{PathLease, PlatformNetwork, PlatformNetworkError, ResolverScope};

/// Buffer sizing options applied before connecting an outbound `AF_UNIX` stream socket.
#[cfg(any(all(unix, feature = "experimental-vless-raw-async"), test))]
pub(crate) use weneed_protocols::policy_types::UnixDialBuffers;

/// Connects an outbound `AF_UNIX` stream socket (filesystem path or Linux/Android `@`/`@@` abstract)
/// under `PathLease` admission and absolute `(deadline, cancel)` lifetime.
#[cfg(all(unix, feature = "experimental-vless-raw-async"))]
#[allow(
    clippy::too_many_lines,
    reason = "keeps Unix domain socket PathLease admission, connect, and deadline checks in one sequential flow"
)]
pub(crate) async fn connect_outbound_unix_stream(
    platform: &PlatformNetwork,
    path: &str,
    buffers: UnixDialBuffers,
    deadline: Instant,
    cancel: &CancellationToken,
    expected_scope: Option<ResolverScope>,
) -> Result<(tokio::net::UnixStream, PathLease), VlessRawFailure> {
    use std::io;

    if cancel.is_cancelled() {
        return Err(VlessRawFailure::new(Phase::Connect, Kind::Cancelled));
    }
    if Instant::now() >= deadline {
        return Err(VlessRawFailure::new(Phase::Connect, Kind::Deadline));
    }

    let candidate = platform
        .network_authority()
        .begin_candidate_scoped(expected_scope)
        .map_err(|error| {
            VlessRawFailure::new(
                Phase::Connect,
                Kind::Platform(PlatformNetworkError::NetworkAdmission(error)),
            )
        })?;
    let lease = platform
        .network_authority()
        .commit_candidate(candidate)
        .map_err(|error| {
            VlessRawFailure::new(
                Phase::Connect,
                Kind::Platform(PlatformNetworkError::NetworkAdmission(error)),
            )
        })?;

    let std_stream = if path.starts_with('@') {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            let sun_path = crate::listener_socket::build_abstract_sun_path(path).map_err(|_| {
                VlessRawFailure::new(Phase::Connect, Kind::Io(io::ErrorKind::InvalidInput))
            })?;
            weneed_network_source::linux::connect_abstract_unix_stream(
                &sun_path,
                buffers.rx_buffer_bytes,
                buffers.tx_buffer_bytes,
            )
            .map_err(|err| VlessRawFailure::io(Phase::Connect, &err))?
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            return Err(VlessRawFailure::new(
                Phase::Connect,
                Kind::Io(io::ErrorKind::Unsupported),
            ));
        }
    } else {
        connect_filesystem_unix_nonblocking(path, buffers)
            .map_err(|err| VlessRawFailure::io(Phase::Connect, &err))?
    };

    let stream = tokio::net::UnixStream::from_std(std_stream)
        .map_err(|err| VlessRawFailure::io(Phase::Connect, &err))?;

    tokio::select! {
        biased;
        () = cancel.cancelled() => {
            return Err(VlessRawFailure::new(Phase::Connect, Kind::Cancelled));
        }
        () = lease.cancelled() => {
            return Err(VlessRawFailure::new(
                Phase::Connect,
                Kind::Platform(PlatformNetworkError::Cancelled),
            ));
        }
        () = tokio::time::sleep_until(deadline.into()) => {
            return Err(VlessRawFailure::new(Phase::Connect, Kind::Deadline));
        }
        res = stream.writable() => {
            res.map_err(|err| VlessRawFailure::io(Phase::Connect, &err))?;
        }
    }

    if let Some(err) = stream
        .take_error()
        .map_err(|err| VlessRawFailure::io(Phase::Connect, &err))?
    {
        return Err(VlessRawFailure::io(Phase::Connect, &err));
    }

    if cancel.is_cancelled() {
        return Err(VlessRawFailure::new(Phase::Connect, Kind::Cancelled));
    }
    if lease.is_cancelled() {
        return Err(VlessRawFailure::new(
            Phase::Connect,
            Kind::Platform(PlatformNetworkError::Cancelled),
        ));
    }
    if Instant::now() >= deadline {
        return Err(VlessRawFailure::new(Phase::Connect, Kind::Deadline));
    }

    platform
        .network_authority()
        .publish_candidate(&lease)
        .map_err(|error| {
            VlessRawFailure::new(
                Phase::Connect,
                Kind::Platform(PlatformNetworkError::NetworkAdmission(error)),
            )
        })?;

    Ok((stream, lease))
}

#[cfg(all(unix, feature = "experimental-vless-raw-async"))]
fn connect_filesystem_unix_nonblocking(
    path: &str,
    buffers: UnixDialBuffers,
) -> std::io::Result<std::os::unix::net::UnixStream> {
    let socket = socket2::Socket::new(socket2::Domain::UNIX, socket2::Type::STREAM, None)?;
    socket.set_nonblocking(true)?;
    if let Some(rx) = buffers.rx_buffer_bytes.filter(|&v| v > 0) {
        let _ = socket.set_recv_buffer_size(rx);
    }
    if let Some(tx) = buffers.tx_buffer_bytes.filter(|&v| v > 0) {
        let _ = socket.set_send_buffer_size(tx);
    }
    let addr = socket2::SockAddr::unix(path)?;
    if let Err(err) = socket.connect(&addr)
        && err.kind() != std::io::ErrorKind::WouldBlock
    {
        // Non-blocking AF_UNIX connect on Unix platforms may also report EINPROGRESS (36 on BSD/Darwin, 115 on Linux).
        #[cfg(any(target_os = "macos", target_os = "ios", target_os = "freebsd"))]
        const EINPROGRESS_ERR: i32 = 36;
        #[cfg(all(any(target_os = "linux", target_os = "android"), any(target_arch = "mips", target_arch = "mips64")))]
        const EINPROGRESS_ERR: i32 = 150;
        #[cfg(all(any(target_os = "linux", target_os = "android"), not(any(target_arch = "mips", target_arch = "mips64"))))]
        const EINPROGRESS_ERR: i32 = 115;
        #[cfg(not(any(target_os = "macos", target_os = "ios", target_os = "freebsd", target_os = "linux", target_os = "android")))]
        const EINPROGRESS_ERR: i32 = 115;
        if err.raw_os_error() != Some(EINPROGRESS_ERR) {
            return Err(err);
        }
    }
    Ok(std::os::unix::net::UnixStream::from(socket))
}

/// Stub for non-Unix targets where outbound `server.unixPath` is unsupported.
#[cfg(all(test, not(unix), feature = "experimental-vless-raw-async"))]
pub(crate) fn ensure_unix_unsupported_for_build(
    _deadline: Instant,
    _cancel: &CancellationToken,
) -> crate::vless_raw_state::VlessRawFailure {
    crate::vless_raw_state::VlessRawFailure::new(
        crate::vless_raw_state::VlessRawPhase::Connect,
        crate::vless_raw_state::VlessRawFailureKind::Internal,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unix_dial_buffers_filters_zero_and_preserves_positive() {
        let mut opts = weneed_config_adapter::OutboundDialOptions::default();
        assert_eq!(UnixDialBuffers::from_dial_options(&opts), UnixDialBuffers::default());

        opts.rx_buffer_bytes = Some(0);
        opts.tx_buffer_bytes = Some(32_768);
        assert_eq!(
            UnixDialBuffers::from_dial_options(&opts),
            UnixDialBuffers {
                rx_buffer_bytes: None,
                tx_buffer_bytes: Some(32_768),
            }
        );
    }

    #[cfg(all(not(unix), feature = "experimental-vless-raw-async"))]
    #[test]
    fn non_unix_stub_returns_connect_internal() {
        let cancel = CancellationToken::new();
        let err = ensure_unix_unsupported_for_build(
            Instant::now() + std::time::Duration::from_secs(1),
            &cancel,
        );
        assert!(matches!(
            err.kind,
            crate::vless_raw_state::VlessRawFailureKind::Internal
        ));
    }

    #[cfg(all(unix, feature = "experimental-vless-raw-async"))]
    #[tokio::test]
    async fn outbound_unix_filesystem_socket_roundtrips_and_releases_lease() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let dir = weneed_platform_net::listener_socket::create_socket_test_dir().unwrap();
        let sock_path = dir.join("peer.sock");
        let listener = tokio::net::UnixListener::bind(&sock_path).unwrap();

        let accept_task = tokio::spawn(async move {
            let (mut srv, _) = listener.accept().await.unwrap();
            let mut buf = [0_u8; 4];
            srv.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"ping");
            srv.write_all(b"pong").await.unwrap();
        });

        let authority = crate::NetworkAuthority::from_snapshot(crate::NetworkSourceSnapshot {
            source_epoch: 1,
            accepted_sequence: 1,
            default_ipv4: Some(crate::PathId(1)),
            paths: vec![crate::NetworkPath::new(crate::PathId(1), None)],
            resolver_view: 0,
        })
        .unwrap();
        let platform = PlatformNetwork::default().with_network_authority(authority.clone());
        let cancel = CancellationToken::new();
        let (mut stream, lease) = connect_outbound_unix_stream(
            &platform,
            sock_path.to_str().unwrap(),
            UnixDialBuffers::default(),
            Instant::now() + std::time::Duration::from_secs(2),
            &cancel,
            None,
        )
        .await
        .unwrap();
        assert_eq!(authority.snapshot().active_leases, 1);

        stream.write_all(b"ping").await.unwrap();
        let mut reply = [0_u8; 4];
        stream.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"pong");

        drop((stream, lease));
        accept_task.await.unwrap();
        assert_eq!(authority.snapshot().active_leases, 0);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
