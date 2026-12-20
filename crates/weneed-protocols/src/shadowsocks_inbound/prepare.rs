// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use crate::CoreHostPolicy;
use crate::inbound::InboundSecurity;
use crate::inbound::transport::{
    InboundTransport, InboundTransportError, PreparedTransport, TransportRequirements,
};
use crate::inbound_reality::InboundRealityStartParams;
use crate::plain_vless_server::PlainVlessServerPolicy;
use crate::reality_server_async_cpu::RealityCpuOwner;
use crate::shadowsocks_accounts::ShadowsocksInboundRuntime;
use crate::shadowsocks_stream::{ServerKeyCandidate, apply_tcp_rst_linger};
use crate::socks_handshake::SocksConnectHost;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use weneed_config_adapter::{
    AddressPlan, GeneralQuicLimits, InboundHandlerPlan, NativeQuicGeneralPlan,
    NativeShadowsocksInboundPlan,
};
use weneed_dns::config_driven_dns::state_store::sha256_bytes;
use weneed_platform_net::ntp_clock::NtpClock;
use weneed_routing_core::{Host, InboundIdentity, InboundProtocol};
use zeroize::Zeroizing;

#[cfg(feature = "udp-relay")]
pub(super) const SS_NAT_CAP: usize = 4096;
#[cfg(feature = "udp-relay")]
pub(super) const MAX_UDP_PACKET_LEN: usize = 65_507;

pub(super) fn ss_mux_user_id(account_id: &str) -> [u8; 16] {
    let digest = sha256_bytes(account_id.as_bytes());
    let mut id = [0u8; 16];
    id.copy_from_slice(&digest[..16]);
    id
}

pub(super) fn host_to_socks_host(host: &Host) -> SocksConnectHost {
    match host {
        Host::Ip(ip) => SocksConnectHost::Ip(ip.to_canonical()),
        Host::Domain(domain) => {
            SocksConnectHost::Domain(domain.as_str().as_bytes().to_vec().into_boxed_slice())
        }
    }
}

#[cfg(feature = "udp-relay")]
pub(super) fn address_plan_to_host(plan: &AddressPlan) -> Option<Host> {
    match plan {
        AddressPlan::Ip(ip) => Some(Host::Ip(ip.to_canonical())),
        AddressPlan::Domain(domain) => weneed_routing_core::DomainName::new(domain.clone())
            .ok()
            .map(Host::Domain),
    }
}

pub(super) fn address_plan_to_socks_host(plan: &AddressPlan) -> SocksConnectHost {
    match plan {
        AddressPlan::Ip(ip) => SocksConnectHost::Ip(ip.to_canonical()),
        AddressPlan::Domain(domain) => {
            SocksConnectHost::Domain(domain.as_str().as_bytes().to_vec().into_boxed_slice())
        }
    }
}

pub(super) fn legacy_drain_secret(candidates: &[ServerKeyCandidate]) -> Vec<u8> {
    let mut material = Zeroizing::new(Vec::new());
    for cand in candidates {
        material.extend_from_slice(&cand.master_key);
    }
    if material.is_empty() {
        b"weneed-ss-fallback-drain".to_vec()
    } else {
        sha256_bytes(&material).to_vec()
    }
}

/// Wrapper around raw `TcpStream` that lets bare SS-2022 TCP trigger `SO_LINGER(0)` RST on rejection
/// while preserving any coalesced bytes parsed after a PROXY protocol header.
pub(super) struct BareTcpRstIo {
    pub(super) inner: TcpStream,
    prefix: bytes::Bytes,
    arm_rst: Arc<std::sync::atomic::AtomicBool>,
}

impl weneed_platform_net::RecordPlaintextBudget for BareTcpRstIo {}

impl BareTcpRstIo {
    pub(super) fn with_prefix(inner: TcpStream, prefix: Vec<u8>) -> Self {
        Self {
            inner,
            prefix: bytes::Bytes::from(prefix),
            arm_rst: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        }
    }

    pub(super) fn rst_handle(&self) -> Arc<std::sync::atomic::AtomicBool> {
        Arc::clone(&self.arm_rst)
    }
}

impl Drop for BareTcpRstIo {
    fn drop(&mut self) {
        if self.arm_rst.load(std::sync::atomic::Ordering::Acquire) {
            apply_tcp_rst_linger(&self.inner);
        }
    }
}

impl AsyncRead for BareTcpRstIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.prefix.is_empty() {
            let take = self.prefix.len().min(buf.remaining());
            if take > 0 {
                let chunk = self.prefix.split_to(take);
                buf.put_slice(&chunk);
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for BareTcpRstIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Prepared immutable configuration and live account handle for one `shadowsocks` inbound.
#[derive(Clone)]
pub struct PreparedShadowsocksInbound {
    pub tag: Box<str>,
    pub plan: NativeShadowsocksInboundPlan,
    pub runtime: ShadowsocksInboundRuntime,
    pub identity: Arc<InboundIdentity>,
    pub trusted_proxies: Option<Arc<weneed_config_adapter::SourceList>>,
    pub security: InboundSecurity,
    pub transport: InboundTransport,
    native_datagrams: bool,
    pub limits: PlainVlessServerPolicy,
    pub establishment_timeout: Duration,
    pub shutdown_timeout: Duration,
}

impl PreparedShadowsocksInbound {
    /// Prepares immutable configuration, security material, and carrier state for one Shadowsocks inbound.
    ///
    /// # Errors
    /// Returns a static error description if the plan is invalid, a required transport feature is
    /// disabled, or TLS/REALITY preparation fails.
    pub fn prepare(
        handler: &InboundHandlerPlan,
        policy: CoreHostPolicy,
        quic_general: NativeQuicGeneralPlan,
        quic_limits: GeneralQuicLimits,
        ntp_clock: &Arc<NtpClock>,
    ) -> Result<Self, &'static str> {
        let plan = handler
            .shadowsocks()
            .ok_or("expected validated Shadowsocks inbound plan")?
            .clone();
        let requirements = TransportRequirements {
            handshake_timeout: handler.handshake_timeout_secs().map(Duration::from_secs),
            ..TransportRequirements::default()
        };
        let PreparedTransport {
            security,
            transport,
            limits,
            establishment_timeout,
        } = PreparedTransport::prepare(handler, policy, quic_general, quic_limits, requirements)
            .map_err(InboundTransportError::description)?;
        let shutdown_timeout = policy.listener().shutdown_timeout();
        let stream = handler.stream();
        let tag = Box::<str>::from(handler.tag());
        let identity = Arc::new(InboundIdentity::new(
            tag.to_string(),
            InboundProtocol::Shadowsocks,
        ));
        let runtime = ShadowsocksInboundRuntime::from_plan(&plan, Some(Arc::clone(ntp_clock)));
        let trusted_proxies = stream.and_then(|s| s.trusted_proxies().cloned());

        Ok(Self {
            tag,
            plan,
            runtime,
            identity,
            trusted_proxies,
            security,
            transport,
            native_datagrams: handler.accepts_shadowsocks_datagrams(),
            limits,
            establishment_timeout,
            shutdown_timeout,
        })
    }

    #[must_use]
    pub const fn accepts_native_datagrams(&self) -> bool {
        self.native_datagrams
    }

    /// Starts the REALITY server slot if this inbound uses REALITY security.
    ///
    /// # Errors
    /// Returns an `io::Error` if starting the REALITY runtime or CPU worker pool fails.
    pub fn start_reality_if_needed(
        &self,
        params: &InboundRealityStartParams<'_>,
    ) -> io::Result<Option<RealityCpuOwner>> {
        let InboundSecurity::Reality(slot) = &self.security else {
            return Ok(None);
        };
        slot.start(&InboundRealityStartParams {
            max_active_connections: self.limits.max_active_connections(),
            max_pending_handshakes: self.limits.max_pending_handshakes(),
            operation_timeout: self.establishment_timeout,
            poll: self.limits.cancellation_poll(),
            ..*params
        })
    }
}

#[cfg(test)]
mod shadowsocks_prepare_edge_tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn prepared_shadowsocks_honors_security_handshake_timeout_secs() {
        use base64ct::{Base64, Encoding};
        let pem_wrap = |label: &str, der: &[u8]| -> String {
            let b64 = Base64::encode_string(der);
            let mut out = format!("-----BEGIN {label}-----\n");
            for chunk in b64.as_bytes().chunks(64) {
                out.push_str(std::str::from_utf8(chunk).unwrap());
                out.push('\n');
            }
            let _ = std::fmt::Write::write_fmt(&mut out, format_args!("-----END {label}-----\n"));
            out
        };
        let mut params = rcgen::CertificateParams::new(vec!["ss.test".to_owned()]).unwrap();
        params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
        let kp = rcgen::KeyPair::generate().unwrap();
        let cert = params.self_signed(&kp).unwrap();
        let cert_pem = pem_wrap("CERTIFICATE", cert.der().as_ref());
        let key_pem = pem_wrap("PRIVATE KEY", &kp.serialize_der());
        let doc = serde_json::json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "ss-a17",
                "protocol": "shadowsocks",
                "listen": {"address": "127.0.0.1", "port": 18388},
                "security": {
                    "type": "tls",
                    "handshakeTimeoutSecs": 23,
                    "settings": {
                        "certificates": [{
                            "cert": cert_pem,
                            "key": key_pem
                        }]
                    }
                },
                "settings": {
                    "method": "2022-blake3-aes-128-gcm",
                    "password": "AAAAAAAAAAAAAAAAAAAAAA=="
                }
            }],
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "route": {"final": "direct"}
        });
        let parsed = weneed_config_adapter::parse_native_config_json(&doc.to_string()).unwrap();
        let handler = &parsed.inbounds()[0];
        let poll = Duration::from_millis(20);
        let hs = crate::SocksHandshakePolicy::new(Duration::from_secs(2), poll).unwrap();
        let sess = crate::SocksSessionPolicy::new(hs, Duration::from_secs(2), poll).unwrap();
        let lp =
            crate::SocksListenerPolicy::new(8, 16, poll, Duration::from_secs(2), sess).unwrap();
        let policy = CoreHostPolicy::new(4, lp, poll, poll, Duration::from_secs(2)).unwrap();
        let clock = Arc::new(NtpClock::new(false));
        let prepared = PreparedShadowsocksInbound::prepare(
            handler,
            policy,
            NativeQuicGeneralPlan::default(),
            GeneralQuicLimits::default(),
            &clock,
        )
        .expect("prepare shadowsocks inbound");
        assert_eq!(
            prepared.limits.handshake_timeout(),
            Some(Duration::from_secs(23)),
            "security.handshakeTimeoutSecs must override listener default on Shadowsocks limits"
        );
        assert!(prepared.establishment_timeout >= Duration::from_secs(23));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn bare_tcp_rst_io_preserves_coalesced_prefix_and_downcast_and_rst() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (cli_res, acc_res) =
            tokio::join!(tokio::net::TcpStream::connect(addr), listener.accept());
        let mut client = cli_res.unwrap();
        let (server_tcp, _) = acc_res.unwrap();

        // Positive: coalesced prebuf bytes are drained first, then underlying TCP bytes follow,
        // and `Any::downcast_ref::<BareTcpRstIo>()` succeeds for RST arming!
        let mut bare = BareTcpRstIo::with_prefix(server_tcp, b"COALESCED-".to_vec());
        let any_ref: &dyn std::any::Any = &bare;
        assert!(
            any_ref.downcast_ref::<BareTcpRstIo>().is_some(),
            "BareTcpRstIo with prefix must still downcast for SO_LINGER(0) RST arming"
        );
        let rst_handle = bare.rst_handle();

        client.write_all(b"TAIL").await.unwrap();
        let mut got = [0u8; 14];
        bare.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"COALESCED-TAIL");

        // Negative/RST verification: arming RST and dropping BareTcpRstIo triggers TCP RST / abort.
        rst_handle.store(true, std::sync::atomic::Ordering::Release);
        drop(bare);
        let mut probe = [0u8; 8];
        let read_res = tokio::time::timeout(Duration::from_secs(1), client.read(&mut probe))
            .await
            .expect("client must observe RST/close promptly");
        // On Windows/Unix, SO_LINGER(0) produces ConnectionReset/ConnectionAborted (or 0 on rare stacks).
        match read_res {
            Err(err) => assert!(
                matches!(
                    err.kind(),
                    io::ErrorKind::ConnectionReset
                        | io::ErrorKind::ConnectionAborted
                        | io::ErrorKind::BrokenPipe
                ),
                "unexpected error kind after armed RST: {err:?}"
            ),
            Ok(0) => {}
            Ok(n) => panic!("unexpected data ({n} bytes) after armed RST"),
        }
    }
}
