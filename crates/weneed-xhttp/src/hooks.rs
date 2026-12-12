// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Narrow runtime seams and shared domain types that decouple `weneed-xhttp`
//! from `weneed-runtime` while preserving an acyclic dependency DAG.

use std::any::Any;
use std::fmt;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, OnceLock};

use aws_lc_rs::digest::{SHA256, digest};
use rustls::{ClientConnection, ServerConfig, ServerConnection};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::net::TcpStream;
use weneed_config_adapter::KtlsPlan;
use weneed_platform_net::ntp_clock::NtpClock;
use weneed_tls_certs::ktls_stream::{
    KtlsActivation, probe_ktls_platform_socket, try_activate_client_ktls_with_probe,
    try_activate_reality_client_ktls_with_probe, try_activate_server_ktls_with_probe,
};
use weneed_tls_certs::raw_tls_config::{
    enter_tls_handshake_addrs, refresh_server_config_ech_for_hello,
};
use weneed_transport_core::PhysicalRealityClientConnection;

use crate::reality_async::RustlsAsyncStream;
#[cfg(feature = "transport-xhttp")]
use crate::xhttp_h2_connection::XhttpH2ApplicationDispatchError;

// =========================================================================
// 1. Shared SOCKS Target Host (used by PROXY protocol & SOCKS handshake)
// =========================================================================

/// Owned, redacted destination produced by a completed SOCKS handshake.
#[derive(Clone, Eq, PartialEq)]
pub enum SocksConnectHost {
    /// An IPv4 or IPv6 literal.
    Ip(IpAddr),
    /// Opaque domain bytes for routing and instance-scoped resolution.
    Domain(Box<[u8]>),
}

impl fmt::Debug for SocksConnectHost {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ip(IpAddr::V4(_)) => formatter.write_str("Ip(V4(<redacted>))"),
            Self::Ip(IpAddr::V6(_)) => formatter.write_str("Ip(V6(<redacted>))"),
            Self::Domain(domain) => formatter
                .debug_struct("Domain")
                .field("length", &domain.len())
                .finish_non_exhaustive(),
        }
    }
}

// =========================================================================
// 2. NTP-backed Reality UnixTimeSource
// =========================================================================

/// `weneed_reality_wire::UnixTimeSource` backed by [`NtpClock`].
#[derive(Clone)]
pub struct NtpRealityTimeSource(pub Arc<NtpClock>);

impl fmt::Debug for NtpRealityTimeSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NtpRealityTimeSource")
            .field("snapshot", &self.0.snapshot())
            .finish()
    }
}

impl weneed_reality_wire::UnixTimeSource for NtpRealityTimeSource {
    fn unix_seconds(&self) -> Result<u64, weneed_reality_wire::UnixTimeError> {
        u64::try_from(self.0.now_unix_ms().div_euclid(1000))
            .map_err(|_| weneed_reality_wire::UnixTimeError::BeforeUnixEpoch)
    }
}

// =========================================================================
// 3. SHA-256 Digest Helper (avoids cross-dependency on weneed-dns)
// =========================================================================

#[must_use]
pub fn sha256_bytes(bytes: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(digest(&SHA256, bytes).as_ref());
    out
}

// =========================================================================
// 4. Reality Server Close Observer & Authenticated Handshake Proof
// =========================================================================

/// Narrow observer notified when an authenticated Reality async stream
/// completes its actual shutdown (`close_notify` and/or TCP write shutdown).
#[cfg(feature = "experimental-vless-raw-async")]
pub trait RealityCloseObserver: Send + Sync + 'static {
    fn close_notify_sent(&self);
    fn tcp_write_shutdown(&self);
}

/// Zero-sized capability token proving a server stream completed Reality
/// authentication before enabling Vision direct-copy controls.
#[cfg(feature = "experimental-vless-raw-async")]
pub struct AuthenticatedRealityServerProof {
    _private: (),
}

#[cfg(feature = "experimental-vless-raw-async")]
impl AuthenticatedRealityServerProof {
    #[must_use]
    pub const fn new_authenticated() -> Self {
        Self { _private: () }
    }
}

// =========================================================================
// 5. Runtime kTLS Socket Probe Hook
// =========================================================================

pub type DynKtlsSocketProbe = fn(&dyn Any) -> Option<(&TcpStream, bool)>;

static RUNTIME_KTLS_SOCKET_PROBE: OnceLock<DynKtlsSocketProbe> = OnceLock::new();

/// Registers the runtime-level wrapper-socket probe (for `ObservedAsyncIo`,
/// `BoundedIo`, `ConnectedStream`, `DnsTcpTransportStream`, `RealmPlainStream`).
/// Idempotent; safe to call multiple times.
pub fn register_runtime_ktls_socket_probe(probe: DynKtlsSocketProbe) {
    let _ = RUNTIME_KTLS_SOCKET_PROBE.set(probe);
}

pub fn probe_ktls_socket<IO: 'static>(io: &IO) -> Option<(&TcpStream, bool)> {
    if let Some(found) = probe_ktls_platform_socket(io) {
        return Some(found);
    }
    RUNTIME_KTLS_SOCKET_PROBE
        .get()
        .and_then(|probe| probe(io as &dyn Any))
}

/// # Errors
///
/// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
pub fn try_activate_client_ktls<IO: 'static>(
    io: &IO,
    conn: ClientConnection,
    ktls: KtlsPlan,
    vision_flow: bool,
    at_record_boundary: bool,
) -> io::Result<KtlsActivation<ClientConnection>> {
    try_activate_client_ktls_with_probe(
        io,
        probe_ktls_socket::<IO>,
        conn,
        ktls,
        vision_flow,
        at_record_boundary,
    )
}

/// # Errors
///
/// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
pub fn try_activate_server_ktls<IO: 'static>(
    io: &IO,
    conn: ServerConnection,
    ktls: KtlsPlan,
    vision_flow: bool,
    has_direct_control: bool,
    at_record_boundary: bool,
) -> io::Result<KtlsActivation<ServerConnection>> {
    try_activate_server_ktls_with_probe(
        io,
        probe_ktls_socket::<IO>,
        conn,
        ktls,
        vision_flow,
        has_direct_control,
        at_record_boundary,
    )
}

/// # Errors
///
/// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
pub fn try_activate_reality_client_ktls<IO: 'static>(
    io: &IO,
    conn: PhysicalRealityClientConnection,
    ktls: KtlsPlan,
    vision_flow: bool,
    has_direct_control: bool,
    at_record_boundary: bool,
) -> io::Result<KtlsActivation<PhysicalRealityClientConnection>> {
    try_activate_reality_client_ktls_with_probe(
        io,
        probe_ktls_socket::<IO>,
        conn,
        ktls,
        vision_flow,
        has_direct_control,
        at_record_boundary,
    )
}

// =========================================================================
// 6. XHTTP Server Duplex Dispatcher & H3 Core Observer Seams
// =========================================================================

#[cfg(feature = "transport-xhttp")]
pub type DuplexDispatcher = Arc<
    dyn Fn(tokio::io::DuplexStream, Option<SocketAddr>) -> Result<(), XhttpH2ApplicationDispatchError>
        + Send
        + Sync,
>;

#[cfg(feature = "transport-xhttp-h3")]
pub trait H3CoreObserver: Send + Sync + 'static {
    fn connection_accepted(&self);
    fn tls_handshake_completed(&self);
    fn record_alpn(&self, alpn: Option<&[u8]>);
    fn dispatch_failure(&self, message: String);
}

// =========================================================================
// 7. Standalone Server TLS Accept (for config-only H1 TLS server endpoints)
// =========================================================================

pub enum AcceptServerTlsOutcome<IO> {
    Established(RustlsAsyncStream<ServerConnection, IO>),
    AcmeChallengeServed,
}

async fn write_tls_alert_and_err<IO: AsyncWrite + Unpin>(
    io: &mut IO,
    mut alert: rustls::server::AcceptedAlert,
    err: rustls::Error,
) -> io::Error {
    let mut alert_bytes = Vec::new();
    let _ = alert.write_all(&mut alert_bytes);
    if !alert_bytes.is_empty() {
        let _ = io.write_all(&alert_bytes).await;
        let _ = io.flush().await;
    }
    io::Error::new(io::ErrorKind::InvalidData, err)
}

/// Accepts a server TLS handshake against a standalone `Arc<ServerConfig>`
/// (no ACME ALPN-01 challenge handler), honoring ECH refresh and kTLS offload.
///
/// # Errors
///
/// Returns an I/O error if reading the `ClientHello` fails, exceeds 64 KiB,
/// fails TLS handshake validation, or fails kTLS activation.
pub async fn accept_server_tls_for_config_async<IO>(
    mut io: IO,
    config: &Arc<ServerConfig>,
    peer_ip: Option<IpAddr>,
    local_ip: Option<IpAddr>,
    _listener_addr: Option<SocketAddr>,
) -> io::Result<AcceptServerTlsOutcome<IO>>
where
    IO: AsyncRead + AsyncWrite + Unpin + 'static,
{
    let mut acceptor = rustls::server::Acceptor::default();
    let mut recorded_hello = config.ech_config.is_some().then(|| Vec::with_capacity(2048));
    let mut buf = [0u8; 4096];
    let accepted = loop {
        let n = io.read(&mut buf).await?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "EOF reading TLS ClientHello",
            ));
        }
        let chunk = buf.get(..n).unwrap_or(&buf);
        if let Some(ref mut raw) = recorded_hello {
            if raw.len().saturating_add(n) > 65536 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "TLS ClientHello exceeds 64 KiB",
                ));
            }
            raw.extend_from_slice(chunk);
        }
        let mut cursor = io::Cursor::new(chunk);
        while usize::try_from(cursor.position()).unwrap_or(usize::MAX) < n {
            acceptor
                .read_tls(&mut cursor)
                .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
        }
        match acceptor.accept() {
            Ok(Some(accepted)) => break accepted,
            Ok(None) => {}
            Err((err, alert)) => return Err(write_tls_alert_and_err(&mut io, alert, err).await),
        }
    };

    let active_cfg = refresh_server_config_ech_for_hello(config, recorded_hello.as_deref());
    let mut connection = if let Some(raw_hello) = recorded_hello {
        drop(accepted);
        let mut conn = ServerConnection::new(active_cfg)
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
        let mut cursor = io::Cursor::new(raw_hello.as_slice());
        while usize::try_from(cursor.position()).unwrap_or(usize::MAX) < raw_hello.len() {
            let read_n = conn
                .read_tls(&mut cursor)
                .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
            let proc_res = {
                let _addr_guard = enter_tls_handshake_addrs(peer_ip, local_ip);
                conn.process_new_packets()
            };
            if let Err(err) = proc_res {
                let mut alert_bytes = Vec::new();
                while conn.wants_write() {
                    if conn.write_tls(&mut alert_bytes).unwrap_or(0) == 0 {
                        break;
                    }
                }
                if !alert_bytes.is_empty() {
                    let _ = io.write_all(&alert_bytes).await;
                    let _ = io.flush().await;
                }
                return Err(io::Error::new(io::ErrorKind::InvalidData, err));
            }
            if read_n == 0 {
                break;
            }
        }
        conn
    } else {
        let conn_res = {
            let _addr_guard = enter_tls_handshake_addrs(peer_ip, local_ip);
            accepted.into_connection(active_cfg)
        };
        match conn_res {
            Ok(conn) => conn,
            Err((err, alert)) => return Err(write_tls_alert_and_err(&mut io, alert, err).await),
        }
    };
    connection.set_buffer_limit(Some(64 * 1024));
    let mut stream = RustlsAsyncStream::new(io, connection)
        .with_handshake_addrs(peer_ip, local_ip)
        .with_server_config_ktls(config);
    if let Err(err) = stream.complete_server_handshake().await {
        let _ = stream.finish_rejected_handshake().await;
        return Err(err);
    }
    stream.try_activate_server_ktls()?;
    Ok(AcceptServerTlsOutcome::Established(stream))
}

// =========================================================================
// 8. Test-Support Only: H2 Async Endpoint Lifecycle Hooks
// =========================================================================


#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::sync::Arc;

    use weneed_platform_net::ntp_clock::NtpClock;
    use weneed_reality_wire::UnixTimeSource as _;

    use super::{NtpRealityTimeSource, SocksConnectHost, sha256_bytes};

    #[test]
    fn socks_connect_host_debug_redacts_ips_and_domain_bytes() {
        let v4 = format!("{:?}", SocksConnectHost::Ip(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9))));
        let v6 = format!("{:?}", SocksConnectHost::Ip(IpAddr::V6(Ipv6Addr::LOCALHOST)));
        let dom = format!("{:?}", SocksConnectHost::Domain(b"secret.example.test".to_vec().into_boxed_slice()));
        assert_eq!(v4, "Ip(V4(<redacted>))");
        assert_eq!(v6, "Ip(V6(<redacted>))");
        assert!(!dom.contains("secret.example.test"));
        assert!(dom.contains("19"));
    }

    #[test]
    fn sha256_bytes_matches_fips_180_4_vectors() {
        let empty = sha256_bytes(b"");
        assert_eq!(
            empty,
            [
                0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14,
                0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f, 0xb9, 0x24,
                0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c,
                0xa4, 0x95, 0x99, 0x1b, 0x78, 0x52, 0xb8, 0x55,
            ]
        );
        let abc = sha256_bytes(b"abc");
        assert_eq!(
            abc,
            [
                0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea,
                0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
                0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c,
                0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad,
            ]
        );
    }

    #[test]
    fn ntp_reality_time_source_reports_positive_unix_seconds() {
        let clock = Arc::new(NtpClock::new(false));
        let source = NtpRealityTimeSource(clock);
        let secs = source.unix_seconds().expect("system clock after Unix epoch");
        assert!(secs > 1_700_000_000);
    }
}
