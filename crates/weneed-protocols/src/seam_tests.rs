// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Deterministic, zero-side-effect unit tests for `weneed-protocols` seam primitives
//! (`stats_hooks`, `udp_hooks`, `policy_types`, `hooks`, `dial_detour_hooks`,
//! `tls_bridge`, `inbound_listener`).

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use weneed_routing_core::{Destination, DomainName, Host, InboundProtocol, Network};

use crate::hooks::{NonSpinningMuxIo, NoopXudpMigrationTable, XudpMigrationTableHandle};
use crate::policy_types::{CoreHostPolicy, CoreHostPolicyError, MAX_CORE_INBOUNDS};
use crate::stats_hooks::{
    ActiveConnectionBackend, ActiveConnectionCounters, ActiveConnectionGuard,
    NewConnectionMetadata, NoopStatsSink, StatsUserKey, StatsUserRef,
    format_destination, format_vless_account_id, stats_user_for_inbound,
};
use crate::tls_bridge::{RemoteTlsClientOptions, build_remote_tls_client_config};
use crate::{SocksHandshakePolicy, SocksListenerPolicy, SocksSessionPolicy};

#[test]
fn stats_hooks_format_vless_account_id_is_redacted_and_deterministic() {
    let uuid = [
        0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66,
        0x77, 0x88,
    ];
    let first = format_vless_account_id(&uuid);
    let second = format_vless_account_id(&uuid);
    assert_eq!(first, second);
    assert!(first.starts_with("vless:"));
    assert_eq!(first.len(), "vless:".len() + 12);
    assert!(!first.contains("12345678"));
}

#[test]
fn stats_hooks_format_destination_handles_ipv4_ipv6_and_domain() {
    let v4 = Destination::new(
        Network::Tcp,
        Host::Ip(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7))),
        443,
    );
    assert_eq!(format_destination(&v4), "198.51.100.7:443");

    let v6 = Destination::new(
        Network::Tcp,
        Host::Ip(IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1))),
        8443,
    );
    assert_eq!(format_destination(&v6), "[2001:db8::1]:8443");

    let domain = Destination::new(
        Network::Tcp,
        Host::Domain(DomainName::from_hostname("example.com").unwrap()),
        80,
    );
    assert_eq!(format_destination(&domain), "example.com:80");
}

#[test]
fn stats_hooks_user_ref_and_key_snapshot_formatting() {
    assert_eq!(
        stats_user_for_inbound(Some(InboundProtocol::Http), "alice").account_id().as_ref(),
        "http:alice"
    );
    assert_eq!(
        stats_user_for_inbound(Some(InboundProtocol::Mixed), "bob").account_id().as_ref(),
        "mixed:bob"
    );
    assert_eq!(
        stats_user_for_inbound(None, "carol").account_id().as_ref(),
        "socks:carol"
    );

    let unnamed = StatsUserRef::Trojan {
        account_id: "trojan:abc",
        name: Some(""),
    };
    assert_eq!(unnamed.account_id().as_ref(), "trojan:abc");
    assert_eq!(unnamed.account_name(), None);

    let named = StatsUserRef::Wireguard {
        account_id: "wg:peer1",
        name: Some("laptop"),
    };
    assert_eq!(named.account_name().as_deref(), Some("laptop"));

    let with_inbound = StatsUserKey::new(Some("in-1"), "trojan:abc");
    assert_eq!(with_inbound.snapshot_map_key().as_ref(), "in-1::trojan:abc");
    let without_inbound = StatsUserKey::new(None, "trojan:abc");
    assert_eq!(without_inbound.snapshot_map_key().as_ref(), "trojan:abc");
}

type UnregisteredRecord = (u64, bool, Option<(StatsUserKey, IpAddr)>);

struct MockConnectionBackend {
    notes_enabled: bool,
    notes: Mutex<Vec<(u64, String)>>,
    unregistered: Mutex<Vec<UnregisteredRecord>>,
}

impl ActiveConnectionBackend for MockConnectionBackend {
    fn connection_notes_enabled(&self) -> bool {
        self.notes_enabled
    }

    fn push_note(&self, id: u64, note: &str) -> bool {
        self.notes.lock().unwrap().push((id, note.to_owned()));
        true
    }

    fn unregister_connection(
        &self,
        id: u64,
        tracked_in_active_table: bool,
        online_ip_lease: Option<(StatsUserKey, IpAddr)>,
    ) {
        self.unregistered
            .lock()
            .unwrap()
            .push((id, tracked_in_active_table, online_ip_lease));
    }
}

#[test]
fn stats_hooks_active_connection_guard_tracks_notes_bytes_and_unregisters_on_drop() {
    let backend = Arc::new(MockConnectionBackend {
        notes_enabled: true,
        notes: Mutex::new(Vec::new()),
        unregistered: Mutex::new(Vec::new()),
    });
    let counters = ActiveConnectionCounters {
        uplink_bytes: Arc::new(AtomicU64::new(0)),
        downlink_bytes: Arc::new(AtomicU64::new(0)),
    };
    let lease_key = StatsUserKey::new(Some("in-ss"), "ss:u1");
    let lease_ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10));

    {
        let guard = ActiveConnectionGuard::from_backend(
            Arc::clone(&backend) as Arc<dyn ActiveConnectionBackend>,
            42,
            true,
            Instant::now(),
            counters.clone(),
            Some((lease_key.clone(), lease_ip)),
        );
        assert_eq!(guard.connection_id(), 42);
        guard.add_uplink_bytes(0);
        guard.add_uplink_bytes(128);
        guard.add_downlink_bytes(256);
        assert_eq!(counters.uplink_bytes.load(Ordering::Relaxed), 128);
        assert_eq!(counters.downlink_bytes.load(Ordering::Relaxed), 256);
        assert!(!guard.push_note(""));
        assert!(guard.note_stage("dial", "ok"));
        assert!(guard.note_stage("eof", ""));
    }

    let notes = backend.notes.lock().unwrap();
    assert_eq!(notes.len(), 2);
    assert_eq!(notes[0].0, 42);
    assert!(notes[0].1.starts_with("dial:+") && notes[0].1.ends_with(" ok"));
    assert!(notes[1].1.starts_with("eof:+") && notes[1].1.ends_with("us"));

    let unreg = backend.unregistered.lock().unwrap();
    assert_eq!(unreg.len(), 1);
    assert_eq!(unreg[0], (42, true, Some((lease_key, lease_ip))));
}

#[test]
fn stats_hooks_noop_sink_reports_disabled() {
    let sink = NoopStatsSink::disabled();
    assert!(!sink.is_enabled());
    assert!(!sink.inbound_enabled());
    assert!(!sink.outbound_enabled());
    assert!(!sink.users_enabled());
    assert!(!sink.track_online_ips());
    assert!(!sink.connections_tracking_enabled());
    assert!(!sink.connection_notes_enabled());
    assert!(!sink.needs_session_guard());

    let meta = NewConnectionMetadata {
        inbound_tag: Some("in-1".into()),
        outbound_tag: Some("direct".into()),
        network: "tcp",
        source: None,
        target: "example.com:443".into(),
        account_id: None,
        account_name: None,
        matched_asn: None,
    }
    .with_user(StatsUserRef::Http { username: "u1" });
    assert_eq!(meta.account_id.as_deref(), Some("http:u1"));
    assert_eq!(meta.account_name.as_deref(), Some("u1"));
    assert!(sink.open_connection(meta).is_none());
    assert_eq!(sink.close_account_connections("in-1", "http:u1"), 0);
}

fn sample_listener_policy(shutdown: Duration) -> SocksListenerPolicy {
    let handshake = SocksHandshakePolicy::new(Duration::from_secs(2), Duration::from_millis(50))
        .expect("valid handshake policy");
    let session = SocksSessionPolicy::new(
        handshake,
        Duration::from_secs(2),
        Duration::from_millis(50),
    )
    .expect("valid session policy");
    SocksListenerPolicy::new(4, 4, Duration::from_millis(25), shutdown, session)
        .expect("valid listener policy")
}

#[test]
fn policy_types_core_host_policy_validates_all_invariants() {
    let listener = sample_listener_policy(Duration::from_secs(2));
    assert_eq!(
        CoreHostPolicy::new(
            0,
            listener,
            Duration::from_millis(20),
            Duration::from_millis(100),
            Duration::from_secs(5),
        )
        .unwrap_err(),
        CoreHostPolicyError::ZeroSocksInbounds
    );
    assert_eq!(
        CoreHostPolicy::new(
            MAX_CORE_INBOUNDS + 1,
            listener,
            Duration::from_millis(20),
            Duration::from_millis(100),
            Duration::from_secs(5),
        )
        .unwrap_err(),
        CoreHostPolicyError::TooManySocksInbounds
    );
    assert_eq!(
        CoreHostPolicy::new(
            1,
            listener,
            Duration::ZERO,
            Duration::from_millis(100),
            Duration::from_secs(5),
        )
        .unwrap_err(),
        CoreHostPolicyError::ZeroConnectPollInterval
    );
    assert_eq!(
        CoreHostPolicy::new(
            1,
            listener,
            Duration::from_millis(20),
            Duration::ZERO,
            Duration::from_secs(5),
        )
        .unwrap_err(),
        CoreHostPolicyError::ZeroResolverCancellationBound
    );
    assert_eq!(
        CoreHostPolicy::new(
            1,
            listener,
            Duration::from_millis(20),
            Duration::from_millis(100),
            Duration::ZERO,
        )
        .unwrap_err(),
        CoreHostPolicyError::ZeroShutdownTimeout
    );
    assert_eq!(
        CoreHostPolicy::new(
            1,
            listener,
            Duration::from_millis(20),
            Duration::from_secs(3),
            Duration::from_secs(5),
        )
        .unwrap_err(),
        CoreHostPolicyError::DispatcherExceedsListenerShutdown
    );
    assert_eq!(
        CoreHostPolicy::new(
            1,
            listener,
            Duration::from_millis(20),
            Duration::from_millis(100),
            Duration::from_secs(1),
        )
        .unwrap_err(),
        CoreHostPolicyError::ListenerExceedsCoreShutdown
    );

    let ok = CoreHostPolicy::new(
        2,
        listener,
        Duration::from_millis(20),
        Duration::from_millis(100),
        Duration::from_secs(5),
    )
    .expect("valid core host policy")
    .with_startup_timeout(Some(Duration::from_secs(10)));
    assert_eq!(ok.max_socks_inbounds(), 2);
    assert_eq!(ok.startup_timeout(), Some(Duration::from_secs(10)));
    assert_eq!(ok.shutdown_timeout(), Duration::from_secs(5));
}

#[test]
fn socket_session_history_is_disabled_by_default_and_explicitly_bounded() {
    let poll = Duration::from_millis(20);
    let listener = sample_listener_policy(Duration::from_secs(2));
    let ok = CoreHostPolicy::new(1, listener, poll, poll, Duration::from_secs(5)).unwrap();
    assert_eq!(ok.session_record_capacity(), 0);
    let max = CoreHostPolicy::MAX_SESSION_RECORD_CAPACITY;
    for capacity in [0, 1, 31, max] {
        let opted = ok.with_session_record_capacity(capacity).unwrap();
        assert_eq!(opted.session_record_capacity(), capacity);
        assert_eq!(opted.with_session_record_capacity(0).unwrap(), ok);
    }
    for capacity in [max + 1, usize::MAX] {
        assert_eq!(
            ok.with_session_record_capacity(capacity),
            Err(CoreHostPolicyError::SessionRecordCapacityExceeded)
        );
    }
}

struct ScriptedErrorIo {
    read_kind: io::ErrorKind,
    write_kind: io::ErrorKind,
}

impl AsyncRead for ScriptedErrorIo {
    fn poll_read(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        _buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Ready(Err(io::Error::new(self.read_kind, "scripted read")))
    }
}

impl AsyncWrite for ScriptedErrorIo {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        _buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Poll::Ready(Err(io::Error::new(self.write_kind, "scripted write")))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Err(io::Error::new(self.write_kind, "scripted flush")))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Err(io::Error::new(self.write_kind, "scripted shutdown")))
    }
}

#[test]
fn hooks_non_spinning_mux_io_remaps_only_interrupted() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let mut interrupted = NonSpinningMuxIo(ScriptedErrorIo {
            read_kind: io::ErrorKind::Interrupted,
            write_kind: io::ErrorKind::Interrupted,
        });
        let mut buf = [0u8; 4];
        assert_eq!(
            interrupted.read(&mut buf).await.unwrap_err().kind(),
            io::ErrorKind::ConnectionAborted
        );
        assert_eq!(
            interrupted.write(&[1u8]).await.unwrap_err().kind(),
            io::ErrorKind::ConnectionAborted
        );
        assert_eq!(
            interrupted.flush().await.unwrap_err().kind(),
            io::ErrorKind::ConnectionAborted
        );
        assert_eq!(
            interrupted.shutdown().await.unwrap_err().kind(),
            io::ErrorKind::ConnectionAborted
        );

        let mut other = NonSpinningMuxIo(ScriptedErrorIo {
            read_kind: io::ErrorKind::TimedOut,
            write_kind: io::ErrorKind::BrokenPipe,
        });
        assert_eq!(
            other.read(&mut buf).await.unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
        assert_eq!(
            other.write(&[1u8]).await.unwrap_err().kind(),
            io::ErrorKind::BrokenPipe
        );
    });
}

#[test]
fn hooks_noop_xudp_migration_table_downcasts_and_shuts_down() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let table: Arc<dyn XudpMigrationTableHandle> = Arc::new(NoopXudpMigrationTable);
    assert!(table.as_any().is::<NoopXudpMigrationTable>());
    rt.block_on(async {
        table.shutdown_boxed().await;
    });
}

#[cfg(feature = "experimental-vless-raw-async")]
#[test]
fn hooks_mux_registry_guard_registers_and_unregisters_on_drop() {
    let registry = Arc::new(crate::vless_raw_state::RawRegistry::default());
    assert_eq!(registry.len(), 0);
    {
        let guard = crate::hooks::MuxRegistryGuard::register(&registry);
        assert_ne!(guard.id, 0);
        assert!(registry.get(guard.id).is_some());
        assert_eq!(registry.len(), 1);
    }
    assert_eq!(registry.len(), 0);
}

#[test]
fn tls_bridge_remote_client_config_respects_sni_alpn_and_tls13() {
    let opts = RemoteTlsClientOptions {
        is_initial_origin: false,
        force_tls13: true,
        default_alpn: vec![b"h2".to_vec(), b"http/1.1".to_vec()],
        disable_sni: true,
        apply_http1_browser_profile: false,
    };
    let cfg = build_remote_tls_client_config(None, &opts).expect("build remote TLS config");
    assert!(!cfg.enable_sni);
    assert_eq!(
        cfg.alpn_protocols,
        vec![b"h2".to_vec(), b"http/1.1".to_vec()]
    );
}

#[cfg(feature = "tun-tcp")]
#[test]
fn udp_hooks_channel_connection_and_route_bucket_invariants() {
    use weneed_config_adapter::NativeTunUdpNatPolicy;

    use crate::udp_hooks::{TunUdpConnection, TunUdpError, UdpRouteBucket};

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let (in_tx, in_rx) = tokio::sync::mpsc::channel(4);
        let (out_tx, mut out_rx) = tokio::sync::mpsc::channel(4);
        let conn = TunUdpConnection::from_channel(in_rx, out_tx);
        assert!(conn.lease().is_none());
        let (mut reader, mut writer) = conn.split();

        writer.send(b"ping").await.unwrap();
        assert_eq!(out_rx.recv().await.as_deref(), Some(b"ping".as_slice()));

        in_tx.send(b"pong".to_vec()).await.unwrap();
        assert_eq!(reader.recv().await.unwrap(), b"pong");

        drop(in_tx);
        assert_eq!(
            reader.recv().await.unwrap_err(),
            TunUdpError::Io(io::ErrorKind::UnexpectedEof)
        );
        writer.close().await.unwrap();
        assert_eq!(
            writer.send(b"after-close").await.unwrap_err(),
            TunUdpError::Io(io::ErrorKind::BrokenPipe)
        );
    });

    let err = TunUdpError::Selected {
        index: 3,
        error: Box::new(TunUdpError::Unsupported),
    };
    assert_eq!(err.outbound_index(), Some(3));
    assert_eq!(TunUdpError::Wire.outbound_index(), None);

    let b1 = UdpRouteBucket {
        outbound_index: 0,
        mapping: NativeTunUdpNatPolicy::EndpointIndependent,
        filtering: NativeTunUdpNatPolicy::AddressAndPortDependent,
    };
    let b2 = UdpRouteBucket {
        outbound_index: 0,
        mapping: NativeTunUdpNatPolicy::AddressAndPortDependent,
        filtering: NativeTunUdpNatPolicy::AddressAndPortDependent,
    };
    let b3 = UdpRouteBucket {
        outbound_index: 1,
        mapping: NativeTunUdpNatPolicy::EndpointIndependent,
        filtering: NativeTunUdpNatPolicy::AddressAndPortDependent,
    };
    assert_ne!(b1, b2);
    assert_ne!(b1, b3);
    assert!(b1 < b3);
}

#[cfg(feature = "experimental-vless-raw-async")]
#[test]
fn dial_detour_hooks_maps_dispatch_errors_consistently() {
    use crate::dial_detour_hooks::map_dispatch_error_to_platform;
    use crate::platform_network::{PlatformIoErrorKind, PlatformPolicyError};
    use crate::{PlatformNetworkError, TcpDispatchError};

    assert_eq!(
        map_dispatch_error_to_platform(&TcpDispatchError::Cancelled),
        PlatformNetworkError::Cancelled
    );
    assert_eq!(
        map_dispatch_error_to_platform(&TcpDispatchError::DeadlineExceeded),
        PlatformNetworkError::DeadlineExceeded
    );
    assert_eq!(
        map_dispatch_error_to_platform(&TcpDispatchError::RouteRejected),
        PlatformNetworkError::PolicyDenied {
            reason: PlatformPolicyError::Denied,
        }
    );
    assert_eq!(
        map_dispatch_error_to_platform(&TcpDispatchError::Internal),
        PlatformNetworkError::Connect {
            kind: PlatformIoErrorKind::ConnectionRefused,
        }
    );
}
