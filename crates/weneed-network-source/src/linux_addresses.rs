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

const SEQ: u32 = 1;

fn invalid(msg: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

fn remaining(deadline: Instant) -> io::Result<Duration> {
    // SO_RCVTIMEO truncates to microseconds; zero would turn the timeout off.
    let left = deadline.saturating_duration_since(Instant::now());
    if left < Duration::from_micros(1) {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "netlink address dump timed out",
        ));
    }
    Ok(left)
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
    remaining(deadline)?;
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
    req.header.sequence_number = SEQ;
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
        if consume_datagram(packet, family, index, &mut addresses)? {
            remaining(deadline)?;
            return Ok(addresses);
        }
    }
}

fn consume_datagram(
    mut data: &[u8],
    family: AddressFamily,
    index: u32,
    addresses: &mut Vec<LinuxInterfaceAddress>,
) -> io::Result<bool> {
    while !data.is_empty() {
        let header = NetlinkBuffer::new_checked(data)
            .map_err(|_| invalid("invalid netlink address header"))?;
        let len = header.length() as usize;
        let frame = &data[..len];
        let offset = if len == data.len() {
            len
        } else {
            len.checked_next_multiple_of(4)
                .ok_or_else(|| invalid("invalid frame length"))?
        };
        data = data
            .get(offset..)
            .ok_or_else(|| invalid("invalid netlink alignment"))?;
        if header.sequence_number() != SEQ {
            continue;
        }
        if header.flags() & NLM_F_DUMP_INTR != 0 {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "address dump interrupted",
            ));
        }
        let reply = NetlinkMessage::<RouteNetlinkMessage>::deserialize(frame)
            .map_err(|_| invalid("invalid netlink address reply"))?;
        let addr = match reply.payload {
            NetlinkPayload::Done(done) if done.code == 0 && data.is_empty() => return Ok(true),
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
    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expired_deadline_is_not_an_unbounded_timeout() {
        assert!(matches!(remaining(Instant::now()), Err(e) if e.kind() == io::ErrorKind::TimedOut));
    }

    #[test]
    fn only_matching_uninterrupted_done_completes() -> io::Result<()> {
        use netlink_packet_core::{DoneMessage, NetlinkHeader};
        let mut msg = NetlinkMessage::<RouteNetlinkMessage>::new(
            NetlinkHeader::default(),
            NetlinkPayload::Done(DoneMessage::default()),
        );
        msg.finalize();
        let mut buf = vec![0; msg.buffer_len()];
        let mut addresses = Vec::new();
        msg.serialize(&mut buf);
        assert!(!consume_datagram(&buf, AddressFamily::Inet, 1, &mut addresses)?);
        msg.header.sequence_number = SEQ;
        msg.serialize(&mut buf);
        assert!(consume_datagram(&buf, AddressFamily::Inet, 1, &mut addresses)?);
        msg.header.flags = NLM_F_DUMP_INTR;
        msg.serialize(&mut buf);
        assert!(matches!(consume_datagram(&buf, AddressFamily::Inet, 1, &mut addresses),
            Err(e) if e.kind() == io::ErrorKind::Interrupted));
        Ok(())
    }

    #[test]
    fn arbitrary_labels_and_peer_do_not_change_ownership() -> io::Result<()> {
        let mut ips = Vec::new();
        let local = IpAddr::from([192, 0, 2, 1]);
        for index in [6, 7] {
            let mut addr = AddressMessage::default();
            addr.header.family = AddressFamily::Inet;
            addr.header.index = index;
            addr.header.prefix_len = 30;
            addr.attributes = vec![
                AddressAttribute::Label("unrelated".into()),
                AddressAttribute::Address(IpAddr::from([192, 0, 2, 2])),
                AddressAttribute::Local(local),
            ];
            let mut msg = NetlinkMessage::from(RouteNetlinkMessage::NewAddress(addr));
            msg.header.sequence_number = SEQ;
            msg.finalize();
            let mut buf = vec![0; msg.buffer_len()];
            msg.serialize(&mut buf);
            assert!(!consume_datagram(&buf, AddressFamily::Inet, 7, &mut ips)?);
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
            let mut addr = AddressMessage::default();
            addr.header.family = AddressFamily::Inet6;
            addr.header.index = 7;
            addr.header.prefix_len = 73;
            addr.attributes = attrs;
            let mut msg = NetlinkMessage::from(RouteNetlinkMessage::NewAddress(addr));
            msg.header.sequence_number = SEQ;
            msg.finalize();
            let mut buf = vec![0; msg.buffer_len()];
            msg.serialize(&mut buf);

            let mut ips = Vec::new();
            assert!(!consume_datagram(&buf, AddressFamily::Inet6, 7, &mut ips)?);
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
            &mut Vec::new(),
        )
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }
}
