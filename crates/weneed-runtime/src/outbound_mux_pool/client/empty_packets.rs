// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::super::{encode_forward_mux_frame, read_forward_mux_frame};
use super::*;
use std::time::Duration;
use weneed_routing_core::{Host, Network};

const LIMIT: Duration = Duration::from_secs(15);

fn target(port: u16) -> RouteDest {
    RouteDest::new(
        Network::Udp,
        Host::Ip(std::net::Ipv4Addr::LOCALHOST.into()),
        port,
    )
}

async fn round_trip(encoding: Option<VlessUdpEncoding>, multi: bool) {
    let (transport, mut peer) = tokio::io::duplex(8192);
    let session = MuxCoolClientSession::start(transport, encoding, CancellationToken::new());
    let (mut reader, mut writer) = session
        .open_udp_with_mode(&target(53), multi)
        .await
        .expect("open UDP");
    let (new, id) = read_forward_mux_frame(&mut peer).await.expect("NEW");
    assert_eq!(new.payload, None, "no packet on metadata-only NEW");
    assert_eq!(id.is_none(), encoding == Some(VlessUdpEncoding::Native));
    if multi {
        writer
            .send_to(&target(5353), &[])
            .await
            .expect("empty addressed datagram");
    } else {
        writer.send(&[]).await.expect("empty fixed datagram");
    }
    let (request, gid) = read_forward_mux_frame(&mut peer)
        .await
        .expect("wire packet");
    assert_eq!(gid, id);
    assert_eq!(request.opt & MUX_OPT_DATA, MUX_OPT_DATA);
    assert_eq!(request.payload, Some(Vec::new()));
    let port = if multi { 5353 } else { 53 };
    assert_eq!(
        request.target.as_ref().expect("datagram destination").port,
        port
    );
    for (status, packet) in [
        (MuxStatus::Keep, None),
        (MuxStatus::KeepAlive, Some(Vec::new())),
        (MuxStatus::Keep, Some(Vec::new())),
        (MuxStatus::Keep, Some(b"next".to_vec())),
        (MuxStatus::End, Some(Vec::new())),
    ] {
        let frame = MuxFrame {
            session_id: new.session_id,
            status,
            opt: if packet.is_some() { MUX_OPT_DATA } else { 0 },
            target: if status == MuxStatus::Keep {
                request.target.clone()
            } else {
                None
            },
            endpoints: None,
            payload: packet,
        };
        let bytes = encode_forward_mux_frame(&frame, None).expect("valid peer reply");
        peer.write_all(&bytes).await.expect("send reply");
    }
    for (expected, origin) in [(&[][..], port), (&b"next"[..], port), (&[][..], 53)] {
        if multi {
            let (addr, data) = reader.recv_with_addr().await.expect("addressed reply");
            assert_eq!(addr.port(), origin);
            assert_eq!(data, expected);
        } else {
            assert_eq!(reader.recv().await.expect("fixed reply"), expected);
        }
    }
    assert!(matches!(
        reader.recv().await,
        Err(UdpDispatchError::Io(io::ErrorKind::UnexpectedEof))
    ));
    assert!(session.shutdown_bounded(Instant::now() + LIMIT).await);
}

#[tokio::test]
async fn udp_data_of_length_zero_is_a_packet_and_metadata_alone_is_not() {
    tokio::time::timeout(LIMIT, async {
        for encoding in [
            None,
            Some(VlessUdpEncoding::Native),
            Some(VlessUdpEncoding::PacketAddr),
            Some(VlessUdpEncoding::Xudp),
        ] {
            for multi in [false, true] {
                round_trip(encoding, multi).await;
            }
        }
    })
    .await
    .expect("bounded empty and nonempty replies");
}
