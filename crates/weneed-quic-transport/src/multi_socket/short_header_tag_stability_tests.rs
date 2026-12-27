// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::{MultiSocketRoutes, decode_tag_ip, encode_tag_ip};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

#[test]
fn unknown_short_header_cid_reuses_stable_route_tag() {
    let mut routes = MultiSocketRoutes::default();
    let peer = SocketAddr::from(([192, 0, 2, 10], 50_000));
    let local_ip = Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)));

    let client_cid = [0x11; 8];
    let mut client_initial = vec![0xc0, 0x00, 0x00, 0x00, 0x01, 8];
    client_initial.extend_from_slice(&[0x01; 8]);
    client_initial.push(8);
    client_initial.extend_from_slice(&client_cid);
    client_initial.extend_from_slice(&[0x00, 0x00]);

    let initial_tag = routes.resolve_incoming_tag(peer, 0, local_ip, &client_initial);
    let server_cid = [0xa1; 8];
    let mut server_reply = vec![0xc0, 0x00, 0x00, 0x00, 0x01, 8];
    server_reply.extend_from_slice(&client_cid);
    server_reply.push(8);
    server_reply.extend_from_slice(&server_cid);
    server_reply.extend_from_slice(&[0x00, 0x00]);
    let _resolved_tx = routes.resolve_tagged_tx(initial_tag, peer, &server_reply, None, 2);

    let rotated_cid = [0x77; 8];
    let tags_before = routes.tags.len();
    let mut earlier_datagram = vec![0x41];
    earlier_datagram.extend_from_slice(&rotated_cid);
    earlier_datagram.push(0x01);
    let earlier_tag = routes.resolve_incoming_tag(peer, 0, local_ip, &earlier_datagram);

    let mut collected_tags = Vec::new();
    for fill_byte in 0_u8..32_u8 {
        let mut short_datagram = vec![0x41];
        short_datagram.extend_from_slice(&rotated_cid);
        short_datagram.push(fill_byte);
        short_datagram.extend_from_slice(&[0xde, 0xad]);
        collected_tags.push(routes.resolve_incoming_tag(peer, 0, local_ip, &short_datagram));
    }
    let tags_after = routes.tags.len();
    assert!(
        collected_tags.iter().all(|tag| *tag == earlier_tag) && earlier_tag != 0,
        "unknown short header cid must keep one stable route tag"
    );
    assert!(
        tags_after == tags_before + 1,
        "one cid flow adds one route entry"
    );
}

#[test]
fn known_server_cid_and_initial_cid_preserve_tag_affinity() {
    let mut routes = MultiSocketRoutes::default();
    let peer = SocketAddr::from(([198, 51, 100, 20], 51_000));
    let local_ip = Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)));

    let client_cid = [0x22; 8];
    let mut client_initial = vec![0xc0, 0x00, 0x00, 0x00, 0x01, 8];
    client_initial.extend_from_slice(&[0x02; 8]);
    client_initial.push(8);
    client_initial.extend_from_slice(&client_cid);
    client_initial.extend_from_slice(&[0x00, 0x00]);
    let initial_tag = routes.resolve_incoming_tag(peer, 0, local_ip, &client_initial);

    let server_cid = [0xb2; 8];
    let mut server_reply = vec![0xc0, 0x00, 0x00, 0x00, 0x01, 8];
    server_reply.extend_from_slice(&client_cid);
    server_reply.push(8);
    server_reply.extend_from_slice(&server_cid);
    server_reply.extend_from_slice(&[0x00, 0x00]);
    let _resolved_tx = routes.resolve_tagged_tx(initial_tag, peer, &server_reply, None, 2);

    let mut known_short = vec![0x41];
    known_short.extend_from_slice(&server_cid);
    known_short.push(0x55);
    let migrated_tag = routes.resolve_incoming_tag(peer, 1, local_ip, &known_short);

    let mut fresh_routes = MultiSocketRoutes::default();
    let reused_client_scid = [0x33; 8];
    let mut prior_initial = vec![0xc0, 0x00, 0x00, 0x00, 0x01, 8];
    prior_initial.extend_from_slice(&[0x03; 8]);
    prior_initial.push(8);
    prior_initial.extend_from_slice(&reused_client_scid);
    prior_initial.extend_from_slice(&[0x00, 0x00]);
    let mut subsequent_initial = vec![0xc0, 0x00, 0x00, 0x00, 0x01, 8];
    subsequent_initial.extend_from_slice(&[0x04; 8]);
    subsequent_initial.push(8);
    subsequent_initial.extend_from_slice(&reused_client_scid);
    subsequent_initial.extend_from_slice(&[0x00, 0x00]);
    let prior_tag = fresh_routes.resolve_incoming_tag(peer, 0, local_ip, &prior_initial);
    let subsequent_tag = fresh_routes.resolve_incoming_tag(peer, 1, local_ip, &subsequent_initial);

    assert!(
        migrated_tag == initial_tag
            && routes
                .tags
                .get(&initial_tag)
                .is_some_and(|entry| entry.socket_idx == 1),
        "known server cid short header keeps connection tag and moves socket index"
    );
    assert!(
        prior_tag == subsequent_tag,
        "initial cid mapping stays stable"
    );
    assert!(
        decode_tag_ip(Some(encode_tag_ip(migrated_tag))) == Some(migrated_tag)
            && decode_tag_ip(Some(encode_tag_ip(0))).is_none(),
        "tag ip codec roundtrip and zero rejection hold"
    );
}

#[test]
fn mixed_lengths_must_not_merge_distinct_unknown_destinations() {
    let mut routes = MultiSocketRoutes {
        server_cid_len_mask: (1 << 4) | (1 << 8),
        ..MultiSocketRoutes::default()
    };
    let peer = SocketAddr::from(([192, 0, 2, 9], 443));
    let left = routes.resolve_incoming_tag(peer, 0, None, &[0x40, 1, 2, 3, 4, 5, 6, 7, 8, 0]);
    let right = routes.resolve_incoming_tag(peer, 1, None, &[0x40, 1, 2, 3, 4, 9, 9, 9, 9, 0]);
    assert_ne!(left, right);
}

#[test]
fn short_destination_and_initial_source_have_independent_tags() {
    let mut routes = MultiSocketRoutes {
        server_cid_len_mask: 1 << 4,
        ..MultiSocketRoutes::default()
    };
    let peer = SocketAddr::from(([192, 0, 2, 9], 443));
    let initial = [0xc0, 0, 0, 0, 1, 4, 7, 7, 7, 7, 4, 1, 2, 3, 4];
    let long = routes.resolve_incoming_tag(peer, 0, None, &initial);
    let short = [0x40, 1, 2, 3, 4, 0];
    let rotated = routes.resolve_incoming_tag(peer, 1, None, &short);
    assert_ne!(long, rotated);
    for _ in 0..=super::MAX_MULTI_SOCKET_PEER_ROUTES {
        assert_eq!(routes.resolve_incoming_tag(peer, 1, None, &short), rotated);
    }
    assert_eq!(routes.tags.len(), 2);
    assert_eq!(routes.tags.get(&long).expect("initial route").socket_idx, 0);
}
