// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::{RawIo, RuntimeUdpWriter, VmessWriter, vmess_material, vmess_session};
use crate::outbound_group::GroupCancellation;
use crate::proxy_outbound::SocksUdpWriter;
use crate::udp_outbound::connections::wrap_udp_connection_with_group_cancel;
use crate::vless_raw_io::OwnedRawIo;
use crate::vless_raw_state::{RawCounters, RawSessionFacts};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, DuplexStream, WriteHalf};
use weneed_protocols::native_socks_transport::NativeFuture;
use weneed_protocols::udp_hooks::{ProtocolUdpReader, UdpConnection, UdpDispatchError, UdpWriter};
use weneed_reality_server_flight::CancellationToken;

fn pair() -> (WriteHalf<OwnedRawIo>, DuplexStream) {
    let (tx, rx) = tokio::io::duplex(4096);
    let io = OwnedRawIo::new(
        RawIo::TestStream(tx),
        Arc::new(RawSessionFacts::new()),
        &Arc::new(RawCounters::default()),
    ).expect("test stream");
    (tokio::io::split(io).1, rx)
}

fn association(signal: Option<CancellationToken>) -> (RuntimeUdpWriter, DuplexStream) {
    let (half, peer) = pair();
    let (_, encoder, _) = vmess_session(vmess_material()).into_parts();
    let writer = VmessWriter::new(half, encoder).with_request_shutdown(signal);
    (RuntimeUdpWriter::NativeVmess { writer: Box::new(writer), packet_addr_target: None }, peer)
}

struct IdleReader;
impl ProtocolUdpReader for IdleReader {
    fn recv(&mut self) -> NativeFuture<'_, Result<Vec<u8>, UdpDispatchError>> {
        Box::pin(std::future::pending())
    }
}

fn socks_tunnel(signal: &CancellationToken) -> (Box<SocksUdpWriter>, DuplexStream) {
    let (inner, peer) = association(Some(signal.clone()));
    let (control, _ctrl) = pair();
    let nested = SocksUdpWriter::DetourNative {
        writer: Box::new(UdpWriter::new(Box::new(inner))),
        _stream_permit: None,
        _ctrl_write: control,
        header: Vec::new(),
    };
    (Box::new(nested), peer)
}

#[tokio::test]
async fn socks_single_target_close_reaches_the_transport() {
    let signal = CancellationToken::new();
    let (tunnel, _peer) = socks_tunnel(&signal);
    let mut writer = UdpWriter::new(Box::new(RuntimeUdpWriter::SocksUdp(tunnel)));
    writer.close().await.expect("single close");
    assert!(signal.is_cancelled(), "missing full close on the detour");
}

#[tokio::test]
async fn socks_multi_target_close_reaches_the_transport() {
    use crate::udp_outbound::connections::MultiTargetProxyWriter;
    let signal = CancellationToken::new();
    let (tunnel, _peer) = socks_tunnel(&signal);
    let mut writer = MultiTargetProxyWriter::SocksUdp(tunnel);
    writer.close().await.expect("multi close");
    assert!(signal.is_cancelled(), "missing full close on the shared detour");
}

#[tokio::test]
async fn whole_plain_vmess_close_emits_the_terminal_exactly_once() {
    let (mut writer, mut peer) = association(None);
    writer.close().await.expect("whole close");
    writer.close().await.expect("repeat close");
    drop(writer);
    let mut bytes = Vec::new();
    peer.read_to_end(&mut bytes).await.expect("terminal");
    assert_one_terminal(&bytes);
}

fn assert_one_terminal(bytes: &[u8]) {
    // Compare authenticated messages. Padding bytes are random even with
    // deterministic session material and a zero-length terminal.
    let (request, _, _) = vmess_session(vmess_material()).into_parts();
    let parsed = weneed_vmess_wire::open_request_header(
        &weneed_vmess_wire::cmd_key(&[0x77; 16]),
        request[..16].try_into().expect("authentication ID"),
        &vmess_material().connection_nonce,
        &request[42..],
    ).expect("open request");
    let (_, mut decoder, _) =
        weneed_vmess_wire::ServerSession::into_parts(&parsed).expect("decode VMess request");
    assert_eq!(
        decoder.decode(bytes).expect("authenticate terminal"),
        [] as [Vec<u8>; 0],
    );
    assert!(decoder.is_terminated(), "missing VMess terminal");
    assert!(!decoder.saw_trailing_bytes(), "unexpected bytes after terminal");
    decoder.finish().expect("complete body");
}

#[tokio::test]
async fn whole_trojan_end_reaches_the_stream_without_dropping_the_owner() {
    use crate::trojan_protocol::{Address, Destination, PasswordHash, password_hash_hex};
    let (io, mut peer) = pair();
    let dest = Destination::new(Address::domain(b"relay.test").expect("destination"), 53);
    let auth = PasswordHash::from_wire_bytes_ref(password_hash_hex(b"local").as_bytes()).expect("password");
    let mut writer = UdpWriter::new(Box::new(RuntimeUdpWriter::NativeTrojan {
        writer: Box::new(crate::trojan_udp::TrojanUdpWriter::new(io, auth, dest)),
        #[cfg(feature = "transport-ws")]
        ws_maintenance: None,
    }));
    writer.finish_association().await.expect("Trojan close");
    assert_eof(&mut peer).await;
    writer.close().await.expect("repeat Trojan close");
    assert!(writer.send(b"late").await.is_err());
}

async fn assert_eof(peer: &mut DuplexStream) {
    let mut byte = [0];
    let observed = std::future::poll_fn(|cx| {
        use std::task::Poll;
        Poll::Ready(std::pin::pin!(peer.read(&mut byte)).poll(cx))
    }).await;
    assert!(matches!(observed, std::task::Poll::Ready(Ok(0))), "stream remained open: {observed:?}");
}

#[tokio::test]
async fn whole_vless_end_reaches_the_stream_without_dropping_the_owner() {
    use crate::outbound_mux_pool::RawMuxCarrierIo;
    let (io, mut peer) = tokio::io::duplex(4096);
    let facts = Arc::new(RawSessionFacts::new());
    let counters = Arc::new(RawCounters::default());
    let raw = OwnedRawIo::new(RawIo::TestStream(io), Arc::clone(&facts), &counters).expect("raw");
    let (reader, writer) = crate::vless_raw_io::split_direct(raw, facts, counters);
    let (receive, write) = tokio::io::split(RawMuxCarrierIo::new(reader, writer));
    let mut writer = UdpWriter::new(Box::new(RuntimeUdpWriter::NativeVless {
        io: write,
        packet_addr_target: None,
        #[cfg(feature = "transport-ws")]
        _maintenance: None,
    }));
    writer.finish_association().await.expect("VLESS close");
    assert_eof(&mut peer).await;
    drop(receive);
}

#[tokio::test]
async fn shadowsocks_detour_end_reaches_vmess_without_losing_the_terminal() -> Result<(), &'static str> {
    use weneed_config_adapter::{OutboundProtocolPlan, parse_native_config_json};
    use weneed_protocols::shadowsocks_replay::PingPongBloomFilter;
    use weneed_protocols::udp_hooks::UdpReader;
    let config = parse_native_config_json(r#"{
        "general":{"schema":{"major":1,"minor":0}},
        "inbound":[{"tag":"in","protocol":"socks","listen":{"address":"127.0.0.1","port":1080}}],
        "outbound":[{"tag":"relay","protocol":"shadowsocks","server":{"address":"127.0.0.1","port":1000},
        "settings":{"method":"none","password":"","udpRelay":true}}],
        "route":{"final":"relay"}
    }"#).expect("local plan");
    let OutboundProtocolPlan::Shadowsocks(plan) = config.outbounds()[0].protocol() else {
        return Err("expected Shadowsocks");
    };
    let signal = CancellationToken::new();
    let (inner, mut peer) = association(Some(signal.clone()));
    let (_reader, writer) = crate::shadowsocks_outbound::build_detour_native_udp_pair(
        UdpReader::new(Box::new(IdleReader)),
        UdpWriter::new(Box::new(inner)), None, plan,
        super::Destination::new(super::Network::Udp, super::Host::Ip((*super::target().ip()).into()), 53),
        Arc::new(PingPongBloomFilter::new_client()), None,
    ).expect("detour");
    let mut owner = UdpWriter::new(Box::new(RuntimeUdpWriter::Shadowsocks(Box::new(writer))));
    owner.finish().await.expect("directional finish");
    assert!(!signal.is_cancelled(), "upload finish must preserve the response owner");
    let mut prefix = [0; 2];
    tokio::time::timeout(std::time::Duration::from_secs(20), peer.read_exact(&mut prefix))
        .await.expect("inner terminal").expect("prefix bytes");
    owner.finish_association().await.expect("end");
    assert!(signal.is_cancelled(), "missing termination on inner VMess stream");
    Ok(())
}

#[tokio::test]
async fn socks_control_close_preserves_the_inner_failure_without_writing_after_revocation() {
    use weneed_protocols::udp_hooks::ProtocolUdpWriter;
    struct Refused(UdpDispatchError);
    impl ProtocolUdpWriter for Refused {
        fn send<'a>(&'a mut self, _: &'a [u8]) -> NativeFuture<'a, Result<(), UdpDispatchError>> {
            Box::pin(std::future::ready(Err(self.0.clone())))
        }
        fn close(&mut self) -> NativeFuture<'_, Result<(), UdpDispatchError>> {
            self.finish()
        }
        fn finish(&mut self) -> NativeFuture<'_, Result<(), UdpDispatchError>> {
            Box::pin(std::future::ready(Err(self.0.clone())))
        }
    }
    for cause in [crate::TcpDispatchError::Cancelled, crate::TcpDispatchError::DeadlineExceeded] {
        let error = UdpDispatchError::Selected {
            index: 2,
            error: Box::new(UdpDispatchError::Dispatch(cause)),
        };
        let (ctrl, mut peer) = pair();
        let mut owner = SocksUdpWriter::DetourNative {
            writer: Box::new(UdpWriter::new(Box::new(Refused(error.clone())))),
            _stream_permit: None,
            _ctrl_write: ctrl,
            header: Vec::new(),
        };
        let end = owner.finish_association().await;
        assert_eq!(end.as_ref().expect_err("first error"), &error);
        if error.revoked() {
            let mut byte = [0];
            super::assert_pending_once(peer.read(&mut byte));
        } else {
            assert_eof(&mut peer).await;
        }
    }
}

#[tokio::test]
async fn a_revoked_group_cannot_start_a_new_protocol_terminal() {
    let signal = CancellationToken::new();
    let (inner, _peer) = association(Some(signal.clone()));
    let transport = UdpConnection::from_parts(
        Box::new(IdleReader),
        Box::new(inner),
        None,
        #[cfg(feature = "transport-mkcp")]
        None,
    );
    let cancel = CancellationToken::new();
    let group = GroupCancellation::from_tokens(vec![cancel.clone()]).expect("group");
    let (_reader, mut writer) = wrap_udp_connection_with_group_cancel(transport, group).split();
    cancel.cancel();
    assert_eq!(writer.send(b"never").await, Err(UdpDispatchError::Dispatch(crate::TcpDispatchError::Cancelled)));
    assert!(!signal.is_cancelled(), "revocation initiated a close write");
}

#[tokio::test]
async fn plain_vmess_preserves_its_terminal_on_graceful_retirement() {
    let (writer, mut peer) = association(None);
    let mut owner = UdpWriter::new(Box::new(writer));
    owner.finish_association().await.expect("terminal");
    let mut bytes = [0; 4096];
    let first = tokio::time::timeout(std::time::Duration::from_secs(30), peer.read(&mut bytes))
        .await.expect("VMess terminal submitted").expect("first write");
    assert!(first > 0);
    owner.finish_association().await.expect("repeated retirement");
    drop(owner);
    assert_eq!(peer.read(&mut bytes).await.expect("transport closed"), 0);
}

#[tokio::test]
async fn group_and_socks_detour_preserve_both_datagram_end_modes_and_revocation() {
    for revoke in [false, true] {
        let signal = CancellationToken::new();
        let (inner, mut peer) = association(Some(signal.clone()));
        let transport = UdpConnection::from_parts(
            Box::new(IdleReader),
            Box::new(inner),
            None,
            #[cfg(feature = "transport-mkcp")]
            None,
        );
        let cancel = CancellationToken::new();
        let group = GroupCancellation::from_tokens(vec![cancel.clone()]).expect("group");
        let (_, tunnel) = wrap_udp_connection_with_group_cancel(transport, group).split();
        let (control, _peer_control) = pair();
        let nested = RuntimeUdpWriter::SocksUdp(Box::new(SocksUdpWriter::DetourNative {
            writer: Box::new(tunnel),
            _stream_permit: None,
            _ctrl_write: control,
            header: Vec::new(),
        }));
        let mut owner = UdpWriter::new(Box::new(nested));
        owner.finish().await.expect("upload only");
        assert!(!signal.is_cancelled());
        if revoke {
            cancel.cancel();
            assert_eq!(
                owner.finish_association().await,
                Err(UdpDispatchError::Dispatch(crate::TcpDispatchError::Cancelled)),
            );
            assert!(!signal.is_cancelled(), "no new close after revocation");
        } else {
            owner.finish_association().await.expect("whole association");
            assert!(signal.is_cancelled());
        }
        drop(owner);
        let mut received = Vec::new();
        peer.read_to_end(&mut received).await.expect("VMess end");
        assert_one_terminal(&received);
    }
}
