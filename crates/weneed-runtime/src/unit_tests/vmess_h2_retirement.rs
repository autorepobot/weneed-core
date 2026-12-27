// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! An authenticated `VMess` terminal can precede its HTTP end. Verify both
//! native TCP and UDP splits and never consume an extra response byte as EOF.
use super::connections::VmessUdpSession;
use super::*;
use crate::vless_raw_io::{OwnedRawIo, split_vmess};
use crate::vless_raw_state::{RawCounters, RawSessionFacts};
use tokio::io::DuplexStream;
use weneed_protocols::legacy_http::h2_stream::ClientIo;
use weneed_protocols::native_socks_transport::{
    NativeSocksRead, NativeSocksWrite, NativeStreamingWrite,
};

#[path = "vmess_h2_deadline.rs"]
mod deadline;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tail {
    Clean,
    Coalesced,
    Separate,
    Withheld,
    Active,
}

fn plan(xhttp: bool) -> weneed_config_adapter::CoreConfigPlan {
    let transport = if xhttp {
        json!({"type":"xhttp","settings":{"httpVersion":"h1","mode":"stream-one","path":"/test/"}})
    } else {
        json!({"type":"http","settings":{"httpVersion":"h2","host":"stream.test","path":"/test","method":"PUT"}})
    };
    let security = if xhttp {
        json!({"type":"none"})
    } else {
        json!({"type":"tls","settings":{"serverName":"tls.test"}})
    };
    parse_native_config_json(&json!({
        "general":{"schema":{"major":1,"minor":0}},
        "inbound":[{"tag":"in","protocol":"socks","listen":{"address":"127.0.0.1","port":1080}}],
        "outbound":[{"tag":"out","protocol":"vmess","server":{"address":"127.0.0.1","port":443},
            "settings":{"uuid":"00000000-0000-0000-0000-000000000001","cipher":"aes-128-gcm","udpEncoding":"native"},
            "security":security,"transport":transport}],
        "route":{"final":"out"}
    }).to_string()).expect("test HTTP plan")
}

async fn next_frame(peer: &mut DuplexStream) -> Option<(u8, u8)> {
    let mut header = [0; 9];
    if peer.read(&mut header[..1]).await.expect("frame start") == 0 {
        return None;
    }
    peer.read_exact(&mut header[1..])
        .await
        .expect("complete header");
    let size =
        usize::try_from(u32::from_be_bytes([0, header[0], header[1], header[2]])).expect("length");
    assert!(size <= 16_384);
    peer.read_exact(&mut vec![0; size]).await.expect("payload");
    Some((header[3], header[4]))
}

async fn serve_h2(mut peer: DuplexStream, wire: Vec<u8>, tail: Tail) {
    peer.read_exact(&mut [0; 24]).await.expect("preface");
    peer.write_all(&[0, 0, 0, 4, 0, 0, 0, 0, 0])
        .await
        .expect("SETTINGS");
    while next_frame(&mut peer).await.expect("HEADERS").0 != 1 {}
    peer.write_all(&[0, 0, 1, 1, 4, 0, 0, 0, 1, 0x88])
        .await
        .expect("response");
    let [high, low] = u16::try_from(wire.len()).expect("fixture").to_be_bytes();
    let end = u8::from(matches!(tail, Tail::Clean | Tail::Coalesced));
    peer.write_all(&[0, high, low, 0, end, 0, 0, 0, 1])
        .await
        .expect("DATA header");
    peer.write_all(&wire).await.expect("VMess reply");
    if tail == Tail::Separate {
        peer.write_all(&[0, 0, 1, 0, 1, 0, 0, 0, 1, 7])
            .await
            .expect("extra DATA");
    }
    let mut ends = 0;
    let mut goaways = 0;
    while let Some((kind, flags)) = next_frame(&mut peer).await {
        if kind == 0 && flags & 1 != 0 {
            ends += 1;
        }
        if kind == 7 {
            goaways += 1;
            peer.write_all(&[0, 0, 8, 7, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0])
                .await
                .expect("GOAWAY");
        }
    }
    peer.shutdown().await.expect("FIN");
    if matches!(tail, Tail::Clean | Tail::Active) {
        assert_eq!((ends, goaways), (1, 1));
    }
}

async fn open_h2(io: DuplexStream) -> RawIo {
    let config = plan(false);
    let stream = config.outbounds()[0]
        .stream()
        .expect("stream")
        .legacy_http()
        .expect("H2");
    let client = ClientIo::open(RawIo::TestStream(io), true, stream)
        .await
        .expect("open H2");
    RawIo::LegacyH2(Box::new(client))
}

fn udp(
    io: RawIo,
    response: ClientResponse,
    facts: Arc<RawSessionFacts>,
) -> (
    weneed_protocols::udp_hooks::UdpReader,
    weneed_protocols::udp_hooks::UdpWriter,
) {
    let io = OwnedRawIo::new(io, facts, &Arc::new(RawCounters::default())).expect("owned stream");
    let (_, encoder, _) = vmess_session(vmess_material()).into_parts();
    RuntimeUdpConnection::NativeVmess {
        session: Box::new(VmessUdpSession {
            io,
            encoder,
            response,
        }),
        packet_addr_target: None,
        packet_addr_multi: None,
        #[cfg(feature = "transport-ws")]
        maintenance: None,
    }
    .split()
}

fn invalid(result: &Result<(), UdpDispatchError>) {
    assert!(
        matches!(
            result,
            Err(UdpDispatchError::Io(io::ErrorKind::InvalidData))
        ),
        "{result:?}"
    );
}

async fn exchange(
    io: RawIo,
    response: ClientResponse,
    tail: Tail,
    datagram: bool,
    observed: Option<&tokio::sync::Notify>,
) {
    let facts = Arc::new(RawSessionFacts::new());
    if datagram {
        let (mut read, mut write) = udp(io, response, facts);
        write.send(b"query").await.expect("send");
        assert_eq!(read.recv().await.expect("verified prefix"), b"reply");
        let eof = read.recv().await;
        if tail == Tail::Coalesced {
            invalid(&eof.map(drop));
        } else {
            assert!(
                matches!(eof, Err(UdpDispatchError::Io(io::ErrorKind::UnexpectedEof))),
                "{eof:?}"
            );
        }
        if let Some(signal) = observed {
            signal.notify_one();
        }
        for _ in 0..2 {
            let result = write.close().await;
            if tail == Tail::Clean {
                result.expect("clean UDP retirement");
            } else {
                invalid(&result);
                invalid(&read.recv().await.map(drop));
            }
        }
    } else {
        let counters = Arc::new(RawCounters::default());
        let io = OwnedRawIo::new(io, Arc::clone(&facts), &counters).expect("owned stream");
        let (_, encoder, _) = vmess_session(vmess_material()).into_parts();
        let (mut read, mut write) = split_vmess(io, encoder, response, facts, counters);
        write.finish_upload().await.expect("request end");
        let mut data = [0; 32];
        let count = read.read(&mut data).await.expect("verified prefix");
        assert_eq!(&data[..count], b"reply");
        let eof = read.read(&mut data).await;
        if tail == Tail::Coalesced {
            assert_eq!(
                eof.expect_err("same DATA suffix").kind(),
                io::ErrorKind::InvalidData
            );
        } else {
            assert_eq!(eof.expect("inner EOF"), 0);
        }
        if let Some(signal) = observed {
            signal.notify_one();
        }
        for _ in 0..2 {
            let result = write.close_session().await;
            if tail == Tail::Clean {
                result.expect("clean TCP retirement");
            } else {
                assert_eq!(
                    result.expect_err("invalid tail").kind(),
                    io::ErrorKind::InvalidData
                );
                assert_eq!(
                    read.read(&mut data).await.expect_err("sticky tail").kind(),
                    io::ErrorKind::InvalidData
                );
            }
        }
    }
}

fn reply(tail: Tail) -> (ClientResponse, Vec<u8>) {
    let (response, mut wire) = vmess_response_fixture(&[b"reply"], true);
    if tail == Tail::Coalesced {
        wire.extend_from_slice(b"extra");
    }
    assert!(wire.len() <= MAX_VMESS_RESPONSE_HEADER);
    (response, wire)
}

#[tokio::test]
async fn legacy_h2_preserves_verified_prefix_and_checks_the_outer_end() {
    for datagram in [true, false] {
        for tail in [Tail::Clean, Tail::Coalesced, Tail::Separate] {
            let (client, peer) = tokio::io::duplex(8192);
            let (response, wire) = reply(tail);
            tokio::time::timeout(Duration::from_secs(30), async {
                let business = async {
                    exchange(open_h2(client).await, response, tail, datagram, None).await;
                };
                tokio::join!(serve_h2(peer, wire, tail), business);
            })
            .await
            .expect("H2 retirement");
        }
    }
}

#[tokio::test]
async fn full_udp_close_wakes_a_blocked_reader_and_drives_goaway() {
    use std::future::poll_fn;
    use std::task::Poll;
    let (client, peer) = tokio::io::duplex(8192);
    let (response, wire) = vmess_response_fixture(&[b"late"], false);
    let business = async {
        let (mut read, mut write) = udp(
            open_h2(client).await,
            response,
            Arc::new(RawSessionFacts::new()),
        );
        write.finish().await.expect("directional finish");
        assert_eq!(read.recv().await.expect("late datagram"), b"late");
        let waiting = read.recv();
        tokio::pin!(waiting);
        poll_fn(|cx| {
            assert!(waiting.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
        let (result, closed) = tokio::join!(waiting, write.close());
        assert!(
            matches!(
                result,
                Err(UdpDispatchError::Io(io::ErrorKind::ConnectionAborted))
            ),
            "{result:?}"
        );
        closed.expect("full close");
        write.close().await.expect("idempotent close");
    };
    tokio::time::timeout(Duration::from_secs(30), async {
        tokio::join!(business, serve_h2(peer, wire, Tail::Active));
    })
    .await
    .expect("reader wake and carrier close");
}

#[tokio::test(start_paused = true)]
async fn udp_h2_retirement_cancels_or_expires_without_renewal() {
    use std::future::poll_fn;
    use std::task::Poll;
    for cancel in [true, false] {
        let (client, peer) = tokio::io::duplex(8192);
        let (response, wire) = reply(Tail::Withheld);
        let business = async {
            let facts = Arc::new(RawSessionFacts::new());
            let (mut read, mut write) = udp(open_h2(client).await, response, Arc::clone(&facts));
            write
                .finish()
                .await
                .expect("directional end before late reply");
            assert_eq!(read.recv().await.expect("reply"), b"reply");
            assert!(matches!(
                read.recv().await,
                Err(UdpDispatchError::Io(io::ErrorKind::UnexpectedEof))
            ));
            {
                let interrupted = write.close();
                tokio::pin!(interrupted);
                poll_fn(|cx| {
                    assert!(interrupted.as_mut().poll(cx).is_pending());
                    Poll::Ready(())
                })
                .await;
            }
            let expected = if cancel {
                facts.cancellation.cancel();
                io::ErrorKind::Interrupted
            } else {
                tokio::time::advance(Duration::from_secs(30)).await;
                io::ErrorKind::TimedOut
            };
            for _ in 0..2 {
                let result = write.close().await;
                assert!(
                    matches!(result,Err(UdpDispatchError::Io(kind)) if kind==expected),
                    "{result:?}"
                );
            }
        };
        tokio::time::timeout(Duration::from_secs(60), async {
            tokio::join!(serve_h2(peer, wire, Tail::Withheld), business);
        })
        .await
        .expect("bounded cancellation and reclaim");
    }
}

#[cfg(feature = "transport-xhttp")]
#[tokio::test]
async fn xhttp_checks_coalesced_and_delayed_bytes_after_vmess_end() {
    use weneed_protocols::xhttp_h1_outbound::Client;
    for datagram in [false, true] {
        for tail in [Tail::Clean, Tail::Coalesced, Tail::Separate] {
            let (client, mut peer) = tokio::io::duplex(65536);
            let (response, wire) = reply(tail);
            let terminal = tokio::sync::Notify::new();
            let remote = async {
                let mut head = Vec::new();
                while !head.ends_with(b"\r\n\r\n") {
                    head.push(peer.read_u8().await.expect("request head"));
                    assert!(head.len() <= 65536);
                }
                let mut data=format!("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n",wire.len()).into_bytes();
                data.extend_from_slice(&wire);
                data.extend_from_slice(b"\r\n");
                if tail == Tail::Separate {
                    // The HTTP decoder can combine adjacent chunks. Require
                    // the first read to finish before releasing the suffix.
                    peer.write_all(&data).await.expect("verified prefix");
                    terminal.notified().await;
                    data.clear();
                    data.extend_from_slice(b"1\r\nx\r\n");
                }
                data.extend_from_slice(b"0\r\n\r\n");
                peer.write_all(&data).await.expect("response");
                peer.shutdown().await.expect("carrier EOF");
                peer.read_to_end(&mut Vec::new())
                    .await
                    .expect("retire POST");
            };
            let business = async {
                let config = plan(true);
                let opener = Client::prepare(config.outbounds()[0].stream().expect("XHTTP"))
                    .expect("prepare");
                let io = opener
                    .open(
                        RawIo::TestStream(client),
                        None,
                        opener.admit().expect("lease"),
                        std::time::Instant::now() + Duration::from_secs(30),
                        &crate::CancellationToken::new(),
                    )
                    .await
                    .expect("open XHTTP");
                exchange(
                    RawIo::XhttpH1(Box::new(io)),
                    response,
                    tail,
                    datagram,
                    Some(&terminal),
                )
                .await;
            };
            tokio::time::timeout(Duration::from_secs(60), async {
                tokio::join!(remote, business);
            })
            .await
            .expect("XHTTP retirement");
        }
    }
}
