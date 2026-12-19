// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::{
    io,
    net::IpAddr,
    time::{Duration, Instant},
};

use super::LinuxInterfaceAddress;
use netlink_packet_core::{
    NLM_F_DUMP, NLM_F_DUMP_INTR, NLM_F_REQUEST, NetlinkBuffer, NetlinkMessage, NetlinkPayload,
};
use netlink_packet_route::{
    AddressFamily, RouteNetlinkMessage,
    address::{AddressAttribute, AddressMessage},
};
use netlink_sys::{Socket, SocketAddr, protocols::NETLINK_ROUTE};
use socket2::SockRef;

const INITIAL_SEQ: u32 = 1;
const MAX_DUMP_ATTEMPTS: u32 = 16;

#[derive(Debug, Eq, PartialEq)]
enum DatagramOutcome {
    Continue,
    Done,
    DumpInterrupted,
}

#[derive(Debug, Eq, PartialEq)]
enum DumpAttempt {
    Complete(Vec<LinuxInterfaceAddress>),
    Interrupted,
}

fn invalid(msg: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

fn remaining_at(deadline: Instant, now: Instant) -> io::Result<Duration> {
    // SO_RCVTIMEO truncates to microseconds; zero would turn the timeout off.
    let left = deadline.saturating_duration_since(now);
    if left < Duration::from_micros(1) {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "netlink address dump timed out",
        ));
    }
    Ok(left)
}

fn remaining(deadline: Instant) -> io::Result<Duration> {
    remaining_at(deadline, Instant::now())
}

fn retry_delay(attempt: u32) -> Duration {
    match attempt {
        0 => Duration::ZERO,
        n => Duration::from_millis(1_u64 << (n - 1).min(4)),
    }
}

pub(super) fn for_link(index: u32) -> io::Result<Vec<LinuxInterfaceAddress>> {
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut out = dump(AddressFamily::Inet, index, deadline)?;
    match dump(AddressFamily::Inet6, index, deadline) {
        Ok(v6) => out.extend(v6),
        Err(e)
            if matches!(
                e.raw_os_error(),
                Some(libc::EAFNOSUPPORT | libc::EPROTONOSUPPORT)
            ) => {}
        Err(e) => return Err(e),
    }
    Ok(out)
}

fn dump(
    family: AddressFamily,
    index: u32,
    deadline: Instant,
) -> io::Result<Vec<LinuxInterfaceAddress>> {
    dump_with_retries(
        deadline,
        MAX_DUMP_ATTEMPTS,
        Instant::now,
        |seq, attempt_deadline| dump_once(family, index, seq, attempt_deadline),
        std::thread::sleep,
    )
}

fn dump_with_retries<N, A, S>(
    deadline: Instant,
    max_attempts: u32,
    mut now: N,
    mut attempt_once: A,
    mut sleep: S,
) -> io::Result<Vec<LinuxInterfaceAddress>>
where
    N: FnMut() -> Instant,
    A: FnMut(u32, Instant) -> io::Result<DumpAttempt>,
    S: FnMut(Duration),
{
    for attempt in 0..max_attempts {
        remaining_at(deadline, now())?;
        let seq = INITIAL_SEQ.saturating_add(attempt);
        match attempt_once(seq, deadline)? {
            DumpAttempt::Complete(addresses) => return Ok(addresses),
            DumpAttempt::Interrupted => {}
        }
        if attempt + 1 < max_attempts {
            let left = remaining_at(deadline, now())?;
            let wait = retry_delay(attempt).min(left / 2);
            if !wait.is_zero() {
                sleep(wait);
            }
        }
    }
    remaining_at(deadline, now())?;
    Err(io::Error::new(
        io::ErrorKind::Interrupted,
        "address dump interrupted",
    ))
}

fn dump_once(
    family: AddressFamily,
    index: u32,
    seq: u32,
    deadline: Instant,
) -> io::Result<DumpAttempt> {
    remaining(deadline)?;
    // Open a fresh netlink socket per attempt so an interrupted dump is cancelled
    // cleanly in the kernel (no EBUSY on re-dump) and unread stale replies cannot
    // mix into the retry.
    let mut socket = Socket::new(NETLINK_ROUTE)?;
    // Never retry an unfiltered dump when strict checking is unavailable.
    socket.set_netlink_get_strict_chk(true)?;
    let port = socket.bind_auto()?;
    let kernel = SocketAddr::new(0, 0);
    let mut msg = AddressMessage::default();
    msg.header.family = family;
    msg.header.index = index;
    let mut req = NetlinkMessage::from(RouteNetlinkMessage::GetAddress(msg));
    req.header.flags = NLM_F_REQUEST | NLM_F_DUMP;
    req.header.sequence_number = seq;
    req.header.port_number = port.port_number();
    req.finalize();
    let mut buf = vec![0; req.buffer_len()];
    req.serialize(&mut buf);
    if socket.send_to(&buf, &kernel, libc::MSG_DONTWAIT)? != buf.len() {
        return Err(io::Error::new(
            io::ErrorKind::WriteZero,
            "short address request",
        ));
    }
    buf.resize(64 * 1024, 0);
    let mut addresses = Vec::new();
    loop {
        SockRef::from(&socket).set_read_timeout(Some(remaining(deadline)?))?;
        let mut slot = buf.as_mut_slice();
        let (len, sender) = match socket.recv_from(&mut slot, libc::MSG_TRUNC) {
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
                ) =>
            {
                continue;
            }
            result => result?,
        };
        if sender != kernel {
            continue;
        }
        let packet = match buf.get(..len) {
            Some([]) => return Err(invalid("empty address datagram")),
            Some(packet) => packet,
            None => return Err(invalid("truncated netlink address datagram")),
        };
        match consume_datagram(packet, family, index, seq, &mut addresses)? {
            DatagramOutcome::Continue => {}
            DatagramOutcome::Done => {
                remaining(deadline)?;
                return Ok(DumpAttempt::Complete(addresses));
            }
            DatagramOutcome::DumpInterrupted => return Ok(DumpAttempt::Interrupted),
        }
    }
}

fn consume_datagram(
    mut data: &[u8],
    family: AddressFamily,
    index: u32,
    expected_seq: u32,
    addresses: &mut Vec<LinuxInterfaceAddress>,
) -> io::Result<DatagramOutcome> {
    while !data.is_empty() {
        let header = NetlinkBuffer::new_checked(data)
            .map_err(|_| invalid("invalid netlink address header"))?;
        let len =
            usize::try_from(header.length()).map_err(|_| invalid("invalid frame length"))?;
        let frame = data
            .get(..len)
            .ok_or_else(|| invalid("invalid frame length"))?;
        let offset = if len == data.len() {
            len
        } else {
            len.checked_next_multiple_of(4)
                .ok_or_else(|| invalid("invalid frame length"))?
        };
        data = data
            .get(offset..)
            .ok_or_else(|| invalid("invalid netlink alignment"))?;
        if header.sequence_number() != expected_seq {
            continue;
        }
        if header.flags() & NLM_F_DUMP_INTR != 0 {
            return Ok(DatagramOutcome::DumpInterrupted);
        }
        let reply = NetlinkMessage::<RouteNetlinkMessage>::deserialize(frame)
            .map_err(|_| invalid("invalid netlink address reply"))?;
        let addr = match reply.payload {
            NetlinkPayload::Done(done) if done.code == 0 && data.is_empty() => {
                return Ok(DatagramOutcome::Done);
            }
            NetlinkPayload::Done(done) if done.code != 0 => {
                return Err(io::Error::from_raw_os_error(done.code.saturating_abs()));
            }
            NetlinkPayload::Error(error) if error.code.is_some() => {
                return Err(error.to_io());
            }
            NetlinkPayload::Error(_) | NetlinkPayload::Noop => continue,
            NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewAddress(addr)) => addr,
            _ => return Err(invalid("unexpected address reply")),
        };
        if addr.header.family != family || index != addr.header.index {
            continue;
        }
        let (local, address) = addr.attributes.into_iter().fold(
            (None, None),
            |(local, address), attr| match attr {
                AddressAttribute::Local(ip) => (Some(ip), address),
                AddressAttribute::Address(ip) => (local, Some(ip)),
                _ => (local, address),
            },
        );
        // IPv4 IFA_ADDRESS may be the remote PTP endpoint. In IPv6
        // the ordinary local address is IFA_ADDRESS when LOCAL is absent.
        let ip = match family {
            AddressFamily::Inet => local.filter(IpAddr::is_ipv4),
            AddressFamily::Inet6 => local.or(address).filter(IpAddr::is_ipv6),
            _ => None,
        };
        let item = ip
            .map(|addr_ip| LinuxInterfaceAddress {
                addr: addr_ip,
                prefix_len: addr.header.prefix_len,
            })
            .filter(|item| !addresses.contains(item));
        addresses.extend(item);
    }
    Ok(DatagramOutcome::Continue)
}

#[cfg(test)]
mod tests {
    use super::*;
    use netlink_packet_core::{DoneMessage, NetlinkHeader};
    use std::cell::Cell;

    fn serialize_new_addr(
        family: AddressFamily,
        index: u32,
        prefix_len: u8,
        attrs: Vec<AddressAttribute>,
        seq: u32,
        flags: u16,
    ) -> Vec<u8> {
        let mut addr = AddressMessage::default();
        addr.header.family = family;
        addr.header.index = index;
        addr.header.prefix_len = prefix_len;
        addr.attributes = attrs;
        let mut msg = NetlinkMessage::from(RouteNetlinkMessage::NewAddress(addr));
        msg.header.sequence_number = seq;
        msg.header.flags = flags;
        msg.finalize();
        let mut buf = vec![0; msg.buffer_len()];
        msg.serialize(&mut buf);
        buf
    }

    fn serialize_done(seq: u32, flags: u16) -> Vec<u8> {
        let mut msg = NetlinkMessage::<RouteNetlinkMessage>::new(
            NetlinkHeader::default(),
            NetlinkPayload::Done(DoneMessage::default()),
        );
        msg.header.sequence_number = seq;
        msg.header.flags = flags;
        msg.finalize();
        let mut buf = vec![0; msg.buffer_len()];
        msg.serialize(&mut buf);
        buf
    }

    #[test]
    fn expired_deadline_is_not_an_unbounded_timeout() {
        assert!(matches!(
            remaining(Instant::now()),
            Err(e) if e.kind() == io::ErrorKind::TimedOut
        ));
    }

    #[test]
    fn only_matching_uninterrupted_done_completes() -> io::Result<()> {
        let mut addresses = Vec::new();
        let wrong_seq = serialize_done(0, 0);
        assert_eq!(
            consume_datagram(&wrong_seq, AddressFamily::Inet, 1, INITIAL_SEQ, &mut addresses)?,
            DatagramOutcome::Continue
        );
        let matching_done = serialize_done(INITIAL_SEQ, 0);
        assert_eq!(
            consume_datagram(
                &matching_done,
                AddressFamily::Inet,
                1,
                INITIAL_SEQ,
                &mut addresses
            )?,
            DatagramOutcome::Done
        );
        let interrupted_done = serialize_done(INITIAL_SEQ, NLM_F_DUMP_INTR);
        assert_eq!(
            consume_datagram(
                &interrupted_done,
                AddressFamily::Inet,
                1,
                INITIAL_SEQ,
                &mut addresses
            )?,
            DatagramOutcome::DumpInterrupted
        );
        Ok(())
    }

    #[test]
    fn arbitrary_labels_and_peer_do_not_change_ownership() -> io::Result<()> {
        let mut ips = Vec::new();
        let local = IpAddr::from([192, 0, 2, 1]);
        for index in [6, 7] {
            let buf = serialize_new_addr(
                AddressFamily::Inet,
                index,
                30,
                vec![
                    AddressAttribute::Label("unrelated".into()),
                    AddressAttribute::Address(IpAddr::from([192, 0, 2, 2])),
                    AddressAttribute::Local(local),
                ],
                INITIAL_SEQ,
                0,
            );
            assert_eq!(
                consume_datagram(&buf, AddressFamily::Inet, 7, INITIAL_SEQ, &mut ips)?,
                DatagramOutcome::Continue
            );
        }
        assert_eq!(
            ips,
            [LinuxInterfaceAddress {
                addr: local,
                prefix_len: 30
            }]
        );
        Ok(())
    }

    #[test]
    fn ipv6_prefers_local_and_falls_back_to_address() -> io::Result<()> {
        use AddressAttribute::{Address, Local};

        let local = IpAddr::V6([0x2001, 0xdb8, 0, 0, 0, 0, 0, 1].into());
        let other = IpAddr::V6([0x2001, 0xdb8, 0, 0, 0, 0, 0, 2].into());
        for (attrs, expected) in [
            (vec![Local(local), Address(other)], local),
            (vec![Address(other), Local(local)], local),
            (vec![Address(other)], other),
        ] {
            let buf = serialize_new_addr(AddressFamily::Inet6, 7, 73, attrs, INITIAL_SEQ, 0);
            let mut ips = Vec::new();
            assert_eq!(
                consume_datagram(&buf, AddressFamily::Inet6, 7, INITIAL_SEQ, &mut ips)?,
                DatagramOutcome::Continue
            );
            assert_eq!(
                ips,
                [LinuxInterfaceAddress {
                    addr: expected,
                    prefix_len: 73
                }]
            );
        }
        Ok(())
    }

    #[test]
    fn truncated_header_is_not_completion() {
        let err = consume_datagram(
            &[0; 8],
            AddressFamily::Inet,
            1,
            INITIAL_SEQ,
            &mut Vec::new(),
        )
        .expect_err("truncated netlink header must fail with InvalidData");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn interrupted_dump_retries_with_incremented_seq_and_discards_partial_results() -> io::Result<()>
    {
        let stale_ip = IpAddr::from([198, 51, 100, 1]);
        let fresh_ip = IpAddr::from([198, 51, 100, 2]);
        let start = Instant::now();
        let deadline = start + Duration::from_secs(2);
        let mut seen_seqs = Vec::new();
        let mut sleeps = Vec::new();

        let result = dump_with_retries(
            deadline,
            MAX_DUMP_ATTEMPTS,
            || start,
            |seq, _| {
                seen_seqs.push(seq);
                let mut addresses = Vec::new();
                if seq == INITIAL_SEQ {
                    let partial = serialize_new_addr(
                        AddressFamily::Inet,
                        7,
                        24,
                        vec![AddressAttribute::Local(stale_ip)],
                        seq,
                        0,
                    );
                    assert_eq!(
                        consume_datagram(&partial, AddressFamily::Inet, 7, seq, &mut addresses)?,
                        DatagramOutcome::Continue
                    );
                    let interrupted = serialize_done(seq, NLM_F_DUMP_INTR);
                    assert_eq!(
                        consume_datagram(&interrupted, AddressFamily::Inet, 7, seq, &mut addresses)?,
                        DatagramOutcome::DumpInterrupted
                    );
                    Ok(DumpAttempt::Interrupted)
                } else {
                    // Stale frame carrying the previous sequence number must be ignored.
                    let stale_reply = serialize_new_addr(
                        AddressFamily::Inet,
                        7,
                        24,
                        vec![AddressAttribute::Local(stale_ip)],
                        INITIAL_SEQ,
                        0,
                    );
                    assert_eq!(
                        consume_datagram(&stale_reply, AddressFamily::Inet, 7, seq, &mut addresses)?,
                        DatagramOutcome::Continue
                    );
                    let fresh_reply = serialize_new_addr(
                        AddressFamily::Inet,
                        7,
                        24,
                        vec![AddressAttribute::Local(fresh_ip)],
                        seq,
                        0,
                    );
                    assert_eq!(
                        consume_datagram(&fresh_reply, AddressFamily::Inet, 7, seq, &mut addresses)?,
                        DatagramOutcome::Continue
                    );
                    let done = serialize_done(seq, 0);
                    assert_eq!(
                        consume_datagram(&done, AddressFamily::Inet, 7, seq, &mut addresses)?,
                        DatagramOutcome::Done
                    );
                    Ok(DumpAttempt::Complete(addresses))
                }
            },
            |d| sleeps.push(d),
        )?;

        assert_eq!(seen_seqs, [INITIAL_SEQ, INITIAL_SEQ + 1]);
        assert!(sleeps.is_empty(), "first retry must happen immediately");
        assert_eq!(
            result,
            [LinuxInterfaceAddress {
                addr: fresh_ip,
                prefix_len: 24
            }]
        );
        Ok(())
    }

    #[test]
    fn repeated_dump_interruption_stops_at_retry_cap() {
        let start = Instant::now();
        let deadline = start + Duration::from_secs(2);
        let mut attempts = 0_u32;
        let mut sleeps = Vec::new();

        let err = dump_with_retries(
            deadline,
            MAX_DUMP_ATTEMPTS,
            || start,
            |seq, _| {
                assert_eq!(seq, INITIAL_SEQ + attempts);
                attempts += 1;
                Ok(DumpAttempt::Interrupted)
            },
            |d| sleeps.push(d),
        )
        .expect_err("exhausted dump interruption retries must return Interrupted");

        assert_eq!(err.kind(), io::ErrorKind::Interrupted);
        assert_eq!(attempts, MAX_DUMP_ATTEMPTS);
        assert_eq!(
            sleeps.len(),
            usize::try_from(MAX_DUMP_ATTEMPTS - 2).expect("retry count fits in usize")
        );
    }

    #[test]
    fn dump_interruption_stops_when_deadline_expires() {
        let start = Instant::now();
        let deadline = start + Duration::from_millis(20);
        let clock = Cell::new(start);
        let mut attempts = 0_u32;
        let mut sleeps = Vec::new();

        let err = dump_with_retries(
            deadline,
            MAX_DUMP_ATTEMPTS,
            || clock.get(),
            |_, _| {
                attempts += 1;
                // Advance simulated clock by 9ms per interrupted attempt so the
                // deadline expires well before MAX_DUMP_ATTEMPTS.
                clock.set(clock.get() + Duration::from_millis(9));
                Ok(DumpAttempt::Interrupted)
            },
            |d| {
                assert!(
                    clock.get() + d <= deadline,
                    "retry sleep must stay strictly within deadline"
                );
                sleeps.push(d);
                clock.set(clock.get() + d);
            },
        )
        .expect_err("expired deadline during dump retries must return TimedOut");

        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert!(
            attempts < MAX_DUMP_ATTEMPTS,
            "deadline must stop retries before attempt cap (ran {attempts})"
        );
        assert!(attempts >= 2, "expected at least one retry before timeout");
        assert!(!sleeps.is_empty(), "expected bounded backoff after second attempt");
    }
}
