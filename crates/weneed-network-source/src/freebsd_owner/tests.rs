// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;

const KEY: SocketKey = [0x21; 8];
const OTHER: SocketKey = [0x42; 8];

fn tcp() -> Query {
    Query {
        transport: SocketTransport::Tcp,
        source: "127.0.0.1:51000".parse().unwrap(),
        peer: Some("127.0.0.1:1080".parse().unwrap()),
    }
}

fn sized(size: usize) -> Vec<u8> {
    let mut record = vec![0; size];
    record[..8].copy_from_slice(&u64::try_from(size).unwrap().to_ne_bytes());
    record
}

fn file(size: usize, pid: i32, uid: u32, key: SocketKey) -> Vec<u8> {
    let mut record = sized(size);
    record[8..12].copy_from_slice(&pid.to_ne_bytes());
    record[12..16].copy_from_slice(&uid.to_ne_bytes());
    record[32..34].copy_from_slice(&2_i16.to_ne_bytes());
    record[56..64].copy_from_slice(&key);
    record
}

fn files(ids: &[(i32, u32)]) -> Vec<u8> {
    ids.iter()
        .flat_map(|&(pid, uid)| file(128, pid, uid, KEY))
        .collect()
}

// Build records at the documented offsets independently of the parser's Layout.
fn pcb(query: Query, key: SocketKey) -> Vec<u8> {
    let tcp = query.transport == SocketTransport::Tcp;
    let mut record = sized(if tcp { 744 } else { 400 });
    let inp = &mut record[if tcp { 8 } else { 0 }..];
    inp[..8].copy_from_slice(&400_u64.to_ne_bytes());
    inp[16..24].copy_from_slice(&key);
    let peer = query.peer.unwrap_or_else(|| SocketAddr::from(([0; 4], 0)));
    inp[252..254].copy_from_slice(&peer.port().to_be_bytes());
    inp[254..256].copy_from_slice(&query.source.port().to_be_bytes());
    match (query.source.ip(), peer.ip()) {
        (IpAddr::V4(local), IpAddr::V4(remote)) => {
            inp[392] = 1;
            inp[268..272].copy_from_slice(&remote.octets());
            inp[284..288].copy_from_slice(&local.octets());
        }
        (IpAddr::V6(local), IpAddr::V6(remote)) => {
            inp[392] = 2;
            inp[256..272].copy_from_slice(&remote.octets());
            inp[272..288].copy_from_slice(&local.octets());
        }
        _ => panic!("fixture address family mismatch"),
    }
    record
}

fn table(records: &[Vec<u8>]) -> Vec<u8> {
    let mut data = sized(64);
    for record in records {
        data.extend_from_slice(record);
    }
    data.extend(sized(64));
    data
}

fn select(query: Query, data: &[u8]) -> Option<SocketKey> {
    select_socket(
        Layout::for_major(15).unwrap(),
        query,
        data,
        &mut SnapshotInfo::default(),
    )
}

#[test]
fn pcb_uses_the_peer_for_tcp_and_rejects_ambiguous_local_matches() {
    for query in [
        tcp(),
        Query {
            transport: SocketTransport::Tcp,
            source: "[::1]:51000".parse().unwrap(),
            peer: Some("[::1]:1080".parse().unwrap()),
        },
    ] {
        let mut mismatch = query;
        mismatch.peer.as_mut().unwrap().set_port(1081);
        let mut wrong_ip = query;
        wrong_ip
            .peer
            .as_mut()
            .unwrap()
            .set_ip(if query.source.is_ipv4() {
                "127.0.0.2".parse().unwrap()
            } else {
                "2001:db8::1".parse().unwrap()
            });
        let other = [pcb(mismatch, OTHER), pcb(wrong_ip, OTHER)];
        assert_eq!(select(query, &table(&other)), None);
        for entries in [
            [other[0].clone(), pcb(query, KEY)],
            [pcb(query, KEY), other[1].clone()],
        ] {
            let data = table(&entries);
            assert_eq!(select(query, &data), Some(KEY));
            assert_eq!(
                select(
                    Query {
                        peer: None,
                        ..query
                    },
                    &data
                ),
                None
            );
        }
        assert_eq!(
            select(query, &table(&[pcb(query, KEY), pcb(query, OTHER)])),
            None
        );
    }
}

#[test]
fn udp_prefers_exact_then_unconnected_local_then_wildcard() {
    let query = Query {
        transport: SocketTransport::Udp,
        ..tcp()
    };
    let local = Query {
        peer: None,
        ..query
    };
    let wildcard = Query {
        source: "0.0.0.0:51000".parse().unwrap(),
        ..local
    };
    let other_peer = Query {
        peer: Some("127.0.0.1:2053".parse().unwrap()),
        ..query
    };
    assert_eq!(select(query, &table(&[pcb(other_peer, OTHER)])), None);
    assert_eq!(select(query, &table(&[pcb(wildcard, KEY)])), Some(KEY));
    assert_eq!(
        select(query, &table(&[pcb(wildcard, OTHER), pcb(local, KEY)])),
        Some(KEY)
    );
    assert_eq!(
        select(query, &table(&[pcb(local, OTHER), pcb(query, KEY)])),
        Some(KEY)
    );
    assert_eq!(select(local, &table(&[pcb(local, KEY)])), Some(KEY));
}

#[test]
fn pcb_validates_both_headers_and_every_record_but_skips_socketless_syn_cache() {
    let q = tcp();
    let entry = pcb(q, KEY);
    let mut syn = sized(744);
    syn[8..16].fill(0);
    let data = table(&[syn, entry.clone()]);
    assert_eq!(select(q, &data), Some(KEY));
    for offset in [0, 64, 64 + 744, 64 + 744 + 8, data.len() - 64] {
        let mut bad = data.clone();
        bad[offset] ^= 1;
        assert_eq!(select(q, &bad), None);
    }
    for len in [0, 4, 64, 127, data.len() - 1] {
        assert_eq!(select(q, &data[..len]), None);
    }
    let mut malformed = pcb(q, OTHER);
    malformed[8..16].fill(0);
    assert_eq!(select(q, &table(&[entry, malformed])), None);
    let udp = Query {
        transport: SocketTransport::Udp,
        ..q
    };
    assert_eq!(select(udp, &table(&[sized(744)])), None);
}

#[test]
fn xfile_validates_the_full_table_and_deduplicates_descriptors() {
    let layout = Layout::for_major(15).unwrap();
    let mut vnode = file(128, 111, 999, KEY);
    vnode[32..34].copy_from_slice(&1_i16.to_ne_bytes());
    let mut data = [
        vnode,
        file(128, 222, 999, OTHER),
        files(&[(0, 99), (-5, 99), (321, 0), (321, 0)]),
    ]
    .concat();
    assert_eq!(
        file_holders(layout, &data, KEY),
        Some(Holders::from([(321, 0)]))
    );
    let bad_tail = data.len();
    data.extend(file(128, 112, 1024, OTHER));
    data[bad_tail] ^= 1;
    assert!(file_holders(layout, &data, KEY).is_none());
    assert!(file_holders(layout, &data[..100], KEY).is_none());
    assert!(file_holders(layout, &files(&[(42, 0), (42, 2)]), KEY).is_none());
    assert!(Layout::for_major(99).is_none());
    #[cfg(not(target_pointer_width = "64"))]
    assert!(Layout::for_major(11).is_none());
}

#[cfg(target_pointer_width = "64")]
#[test]
fn legacy_tcp_and_udp_embed_inpcb_without_an_inner_length() {
    let layout = Layout::for_major(11).unwrap();
    for (transport, size) in [(SocketTransport::Tcp, 1304), (SocketTransport::Udp, 632)] {
        let q = Query { transport, ..tcp() };
        let mut record = sized(size);
        let inp = &mut record[8..];
        inp[88..96].copy_from_slice(&KEY);
        inp[116] = 1;
        inp[196..198].copy_from_slice(&1080_u16.to_be_bytes());
        inp[198..200].copy_from_slice(&51000_u16.to_be_bytes());
        inp[212..216].copy_from_slice(&[127, 0, 0, 1]);
        inp[228..232].copy_from_slice(&[127, 0, 0, 1]);
        let data = [sized(32), record, sized(32)].concat();
        assert_eq!(
            select_socket(layout, q, &data, &mut SnapshotInfo::default()),
            Some(KEY)
        );
    }
    assert_eq!(
        file_holders(layout, &file(80, 777, 1001, KEY), KEY),
        Some(Holders::from([(777, 1001)]))
    );
}

fn simulate_with_trace(samples: Vec<Vec<u8>>) -> (Option<Identity>, LookupInfo, Vec<Option<Duration>>) {
    let mut rows = samples.into_iter().enumerate();
    let mut info = LookupInfo::default();
    let mut pauses = Vec::new();
    let answer = resolve_with_pause(
        Layout::for_major(15).expect("FreeBSD 15 layout"),
        tcp(),
        |name| {
            let (i, row) = rows.next().expect("unexpected extra snapshot");
            assert_eq!(
                name,
                if i % 2 == 0 {
                    "net.inet.tcp.pcblist"
                } else {
                    "kern.file"
                }
            );
            Some(row)
        },
        &mut info,
        |delay| pauses.push(delay),
    );
    assert!(
        rows.next().is_none(),
        "not all required snapshots were read"
    );
    (answer, info, pauses)
}

fn simulate(samples: Vec<Vec<u8>>) -> Option<Identity> {
    simulate_with_trace(samples).0
}

fn repeat_snapshots(pcb_table: &[u8], file_table: &[u8], count: usize) -> Vec<Vec<u8>> {
    let mut samples = Vec::with_capacity(count * 2);
    for _ in 0..count {
        samples.push(pcb_table.to_vec());
        samples.push(file_table.to_vec());
    }
    samples
}

#[test]
fn single_holder_needs_one_snapshot_and_fork_order_is_irrelevant() {
    let data = table(&[pcb(tcp(), KEY)]);
    let unique = Some(Identity {
        pid: Some(1001),
        uid: 42,
    });
    let mut direct_rows = [data.clone(), files(&[(1001, 42), (1001, 42)])].into_iter();
    let mut direct_info = LookupInfo::default();
    assert_eq!(
        resolve(
            Layout::for_major(15).expect("FreeBSD 15 layout"),
            tcp(),
            |_| direct_rows.next(),
            &mut direct_info,
        ),
        unique
    );
    assert_eq!(direct_info.recheck_attempts, 0);

    for first in [[(2002, 42), (1001, 42)], [(1001, 42), (2002, 42)]] {
        assert_eq!(
            simulate(vec![
                data.clone(),
                files(&first),
                data.clone(),
                files(&[(1001, 42)])
            ]),
            unique
        );
        assert_eq!(
            simulate(vec![
                data.clone(),
                files(&first),
                data.clone(),
                files(&[(2002, 42)])
            ]),
            Some(Identity {
                pid: Some(2002),
                uid: 42
            })
        );
        let persistent_samples =
            repeat_snapshots(&data, &files(&first), 1 + RECHECK_BACKOFFS.len());
        let (answer, info, pauses) = simulate_with_trace(persistent_samples);
        assert_eq!(answer, Some(Identity { pid: None, uid: 42 }));
        assert_eq!(info.recheck_attempts, RECHECK_BACKOFFS.len());
        assert_eq!(pauses.as_slice(), RECHECK_BACKOFFS.as_slice());
    }
}

#[test]
fn delayed_and_back_to_back_cloexec_forks_converge_to_surviving_owner() {
    let data = table(&[pcb(tcp(), KEY)]);
    let owner = Some(Identity {
        pid: Some(7549),
        uid: 0,
    });

    // Delayed single fork child takes two rechecks to finish execve/CLOEXEC.
    let (answer, info, pauses) = simulate_with_trace(vec![
        data.clone(),
        files(&[(7549, 0), (8001, 0)]),
        data.clone(),
        files(&[(7549, 0), (8001, 0)]),
        data.clone(),
        files(&[(7549, 0)]),
    ]);
    assert_eq!(answer, owner);
    assert_eq!(info.recheck_attempts, 2);
    assert_eq!(pauses.as_slice(), &RECHECK_BACKOFFS[..2]);

    // Back-to-back child spawns (e.g. consecutive `/sbin/route` probes):
    // child 8001 exits and child 8002 forks before the first recheck, then
    // child 8002 finishes execve before the second recheck.
    let (answer, info, pauses) = simulate_with_trace(vec![
        data.clone(),
        files(&[(7549, 0), (8001, 0)]),
        data.clone(),
        files(&[(7549, 0), (8002, 0)]),
        data.clone(),
        files(&[(7549, 0)]),
    ]);
    assert_eq!(answer, owner);
    assert_eq!(info.recheck_attempts, 2);
    assert_eq!(pauses.as_slice(), &RECHECK_BACKOFFS[..2]);
}

#[test]
fn conflicting_or_replaced_holders_cannot_supply_process_facts() {
    let data = table(&[pcb(tcp(), KEY)]);
    let first = files(&[(1001, 42), (2002, 77)]);

    // Persistent conflicting UIDs across all bounded rechecks must return None.
    let mut persistent_conflict = vec![data.clone(), first.clone()];
    persistent_conflict.extend(repeat_snapshots(
        &data,
        &files(&[(2002, 77), (1001, 42)]),
        RECHECK_BACKOFFS.len(),
    ));
    assert_eq!(simulate(persistent_conflict), None);

    // Persistent churning child PID never present in `first` must return None.
    let mut persistent_churn = vec![data.clone(), files(&[(1001, 42), (2002, 42)])];
    persistent_churn.extend(repeat_snapshots(
        &data,
        &files(&[(1001, 42), (3003, 42)]),
        RECHECK_BACKOFFS.len(),
    ));
    assert_eq!(simulate(persistent_churn), None);

    // Immediate terminal rejections stop on the first recheck without wasting retries.
    for second in [
        files(&[(1001, 77)]),
        files(&[(3003, 42)]),
        files(&[(3003, 42), (4004, 42)]),
        file(128, 3003, 42, OTHER),
        vec![0; 123],
    ] {
        let (answer, info, _) =
            simulate_with_trace(vec![data.clone(), first.clone(), data.clone(), second]);
        assert_eq!(answer, None);
        assert_eq!(info.recheck_attempts, 1);
    }
    assert_eq!(
        simulate(vec![
            data,
            first,
            table(&[pcb(tcp(), OTHER)]),
            file(128, 1001, 42, OTHER)
        ]),
        None
    );
}
