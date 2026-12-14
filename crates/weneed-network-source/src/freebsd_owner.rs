// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! FreeBSD socket ownership from bounded PCB and file snapshots. Keep the byte
//! parser independent of sysctl so the same ABI fixtures run on every host.

use crate::SocketTransport;
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

type SocketKey = [u8; 8];
type Holders = BTreeMap<u32, u32>;

#[derive(Clone, Copy)]
pub(crate) struct Layout {
    header: usize,
    tcp: usize,
    udp: usize,
    file: usize,
    local_port: usize,
    local_v4: usize,
    vflag: usize,
    socket: usize,
    legacy: bool,
}

impl Layout {
    pub(crate) fn for_major(major: u32) -> Option<Self> {
        match major {
            11 if cfg!(target_pointer_width = "64") => Some(Self {
                header: 32,
                tcp: 1304,
                udp: 632,
                file: 80,
                local_port: 198,
                local_v4: 228,
                vflag: 116,
                socket: 88,
                legacy: true,
            }),
            12..=15 => Some(Self {
                header: 64,
                tcp: 744,
                udp: 400,
                file: 128,
                local_port: 254,
                local_v4: 284,
                vflag: 392,
                socket: 16,
                legacy: false,
            }),
            _ => None,
        }
    }
}

fn bytes<const N: usize>(record: &[u8], offset: usize) -> Option<[u8; N]> {
    record.get(offset..offset.checked_add(N)?)?.try_into().ok()
}

fn record_size(record: &[u8]) -> Option<usize> {
    usize::try_from(u64::from_ne_bytes(bytes(record, 0)?)).ok()
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum Rank {
    WildcardUdp,
    Local,
    Exact,
}

#[derive(Clone, Copy)]
pub(crate) struct Query {
    pub(crate) transport: SocketTransport,
    pub(crate) source: SocketAddr,
    // The peer of the local client socket, never the application's proxy target.
    pub(crate) peer: Option<SocketAddr>,
}

impl Query {
    fn rank(self, local: SocketAddr, remote: SocketAddr) -> Option<Rank> {
        let udp = self.transport == SocketTransport::Udp;
        let wildcard = udp && local.ip().is_unspecified();
        if local != self.source && !wildcard {
            return None;
        }
        if let Some(peer) = self.peer {
            if peer == remote {
                return Some(if wildcard {
                    Rank::WildcardUdp
                } else {
                    Rank::Exact
                });
            }
            // An unconnected UDP socket has no foreign endpoint in the PCB.
            if !udp || !remote.ip().is_unspecified() || remote.port() != 0 {
                return None;
            }
        }
        Some(if wildcard {
            Rank::WildcardUdp
        } else {
            Rank::Local
        })
    }
}

#[derive(Default, Debug)]
pub(crate) struct SnapshotInfo {
    rank: Option<Rank>,
    matches: usize,
    holders: usize,
}

#[derive(Default, Debug)]
pub(crate) struct LookupInfo {
    first: SnapshotInfo,
    recheck: Option<SnapshotInfo>,
    recheck_attempts: usize,
}

fn pcb_address(inp: &[u8], v4_offset: usize, port: usize, v4: bool) -> Option<SocketAddr> {
    // FreeBSD stores an IPv4 address in the last four bytes of the IPv6 union.
    let ip = if v4 {
        IpAddr::V4(Ipv4Addr::from(bytes::<4>(inp, v4_offset)?))
    } else {
        IpAddr::V6(Ipv6Addr::from(bytes::<16>(
            inp,
            v4_offset.checked_sub(12)?,
        )?))
        .to_canonical()
    };
    Some(SocketAddr::new(ip, u16::from_be_bytes(bytes(inp, port)?)))
}

fn select_socket(
    layout: Layout,
    query: Query,
    table: &[u8],
    info: &mut SnapshotInfo,
) -> Option<SocketKey> {
    let end = table.len().checked_sub(layout.header)?;
    let records = table.get(layout.header..end)?;
    if record_size(table)? != layout.header || record_size(table.get(end..)?)? != layout.header {
        return None;
    }
    let tcp = query.transport == SocketTransport::Tcp;
    let stride = if tcp { layout.tcp } else { layout.udp };
    if !records.len().is_multiple_of(stride) {
        return None;
    }
    let mut best = None;
    let mut ambiguous = false;
    for record in records.chunks_exact(stride) {
        if record_size(record)? != stride {
            return None;
        }
        // FreeBSD 11 embeds struct inpcb after a length in both tables.
        // Later TCP records embed a length-prefixed xinpcb after xt_len.
        let inp = if tcp || layout.legacy {
            record.get(8..)?
        } else {
            record
        };
        let key = bytes::<8>(inp, layout.socket)?;
        if key == [0; 8] {
            // A synthetic SYN-cache entry has xt_len but no socket or xi_len.
            continue;
        }
        if tcp && !layout.legacy && record_size(inp)? != layout.udp {
            return None;
        }
        if u16::from_be_bytes(bytes(inp, layout.local_port)?) != query.source.port() {
            continue;
        }
        let flags = *inp.get(layout.vflag)?;
        let v4 = query.source.is_ipv4();
        if flags & (if v4 { 1 } else { 2 }) == 0 {
            continue;
        }
        let local = pcb_address(inp, layout.local_v4, layout.local_port, v4)?;
        // The foreign port immediately precedes the local port. The foreign
        // address precedes the local address by one 16-byte address union.
        let remote = pcb_address(inp, layout.local_v4 - 16, layout.local_port - 2, v4)?;
        let Some(rank) = query.rank(local, remote) else {
            continue;
        };
        if info.rank.is_none_or(|old| rank > old) {
            info.rank = Some(rank);
            info.matches = 1;
            best = Some(key);
            ambiguous = false;
        } else if info.rank == Some(rank) {
            info.matches += 1;
            ambiguous |= best != Some(key);
        }
    }
    if ambiguous { None } else { best }
}

fn file_holders(layout: Layout, files: &[u8], key: SocketKey) -> Option<Holders> {
    const DTYPE_SOCKET: i16 = 2;
    if files.is_empty() || !files.len().is_multiple_of(layout.file) {
        return None;
    }
    let mut holders = Holders::new();
    for file in files.chunks_exact(layout.file) {
        // Both supported xfile formats share these field offsets.
        if record_size(file)? != layout.file {
            return None;
        }
        if i16::from_ne_bytes(bytes(file, 32)?) != DTYPE_SOCKET || bytes::<8>(file, 56)? != key {
            continue;
        }
        let pid = i32::from_ne_bytes(bytes(file, 8)?);
        let Ok(pid) = u32::try_from(pid) else {
            continue;
        };
        if pid == 0 {
            continue;
        }
        let uid = u32::from_ne_bytes(bytes(file, 12)?);
        if holders
            .insert(pid, uid)
            .is_some_and(|previous| previous != uid)
        {
            return None;
        }
    }
    Some(holders)
}

#[derive(Debug, Eq, PartialEq)]
pub(crate) struct Identity {
    pub(crate) pid: Option<u32>,
    pub(crate) uid: u32,
}

fn snapshot(
    layout: Layout,
    query: Query,
    read: &mut impl FnMut(&str) -> Option<Vec<u8>>,
    info: &mut SnapshotInfo,
) -> Option<(SocketKey, Holders)> {
    let name = match query.transport {
        SocketTransport::Tcp => "net.inet.tcp.pcblist",
        SocketTransport::Udp => "net.inet.udp.pcblist",
    };
    let key = select_socket(layout, query, &read(name)?, info)?;
    let holders = file_holders(layout, &read("kern.file")?, key)?;
    info.holders = holders.len();
    Some((key, holders))
}

/// Bounded recheck backoffs used only when a socket momentarily has multiple
/// holders (e.g., a short-lived `fork()` + `FD_CLOEXEC` helper such as
/// `/sbin/route` during host network probing). Total sleep is at most 30 ms.
const RECHECK_BACKOFFS: [Option<Duration>; 6] = [
    None,
    Some(Duration::from_millis(1)),
    Some(Duration::from_millis(2)),
    Some(Duration::from_millis(4)),
    Some(Duration::from_millis(8)),
    Some(Duration::from_millis(15)),
];

fn pause_for_recheck(backoff: Option<Duration>) {
    match backoff {
        None => std::thread::yield_now(),
        Some(delay) => std::thread::sleep(delay),
    }
}

pub(crate) fn resolve(
    layout: Layout,
    query: Query,
    read: impl FnMut(&str) -> Option<Vec<u8>>,
    info: &mut LookupInfo,
) -> Option<Identity> {
    resolve_with_pause(layout, query, read, info, pause_for_recheck)
}

fn resolve_with_pause(
    layout: Layout,
    query: Query,
    mut read: impl FnMut(&str) -> Option<Vec<u8>>,
    info: &mut LookupInfo,
    mut pause: impl FnMut(Option<Duration>),
) -> Option<Identity> {
    let (key, first) = snapshot(layout, query, &mut read, &mut info.first)?;
    let (&pid, &uid) = first.first_key_value()?;
    if first.len() == 1 {
        return Some(Identity {
            pid: Some(pid),
            uid,
        });
    }

    // Forked processes may momentarily inherit close-on-exec descriptors until
    // `execve` completes (or back-to-back child spawns overlap). Retry with
    // short bounded backoffs so transient children clear without guessing PIDs
    // when sharing is genuinely persistent.
    let mut last_current: Option<Holders> = None;
    for backoff in RECHECK_BACKOFFS {
        pause(backoff);
        info.recheck_attempts += 1;
        let again = info.recheck.insert(SnapshotInfo::default());
        let (current_key, current) = snapshot(layout, query, &mut read, again)?;
        if key != current_key || info.first.rank != again.rank {
            return None;
        }
        let (&pid, &uid) = current.first_key_value()?;
        if current.len() == 1 {
            // A sole surviving holder must be the same PID and UID seen in the
            // initial snapshot.
            return (first.get(&pid) == Some(&uid)).then_some(Identity {
                pid: Some(pid),
                uid,
            });
        }
        // If zero holders from the initial snapshot survive with their original
        // UID, ownership was replaced rather than transiently shared.
        if !current.iter().any(|(p, u)| first.get(p) == Some(u)) {
            return None;
        }
        last_current = Some(current);
    }

    // Persistent sharing across all bounded rechecks proves at most a common
    // UID, never a single process identity.
    let current = last_current?;
    let (&_pid, &uid) = current.first_key_value()?;
    if current
        .iter()
        .any(|(p, u)| *u != uid || first.get(p) != Some(u))
    {
        return None;
    }
    Some(Identity { pid: None, uid })
}

#[cfg(test)]
mod tests;
