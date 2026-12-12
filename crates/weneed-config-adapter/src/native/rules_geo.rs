// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Local `GeoIP` and `GeoSite` protobuf list loading.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use weneed_routing_core::{Condition, DomainPattern, DomainRegex, IpInterval};

use super::{SkippedDomains, external_hostname, invalid, prefix_interval};
use crate::ConfigError;

type DecodeResult<T> = Result<T, &'static str>;

#[derive(Clone, Copy, Debug)]
pub(in crate::native) enum Kind {
    Ip,
    Site,
}

pub(super) fn load(
    source: &[u8],
    kind: Kind,
    selected: &str,
    attributes: &[String],
    path: &str,
    skipped: &mut SkippedDomains,
) -> Result<(Condition, bool), ConfigError> {
    let data = select(source, selected).map_err(|reason| invalid(path, reason))?;
    match kind {
        Kind::Ip => geoip(data).map_err(|reason| invalid(path, reason)),
        Kind::Site => geosite(data, attributes, path, skipped),
    }
}

fn select<'a>(source: &'a [u8], selected: &str) -> DecodeResult<&'a [u8]> {
    let mut fields = Fields(source);
    let mut found = None;
    while let Some((number, value)) = fields.next()? {
        if number != 1 {
            continue;
        }
        let data = value.bytes()?;
        let mut entry = Fields(data);
        let mut name = "";
        while let Some((number, value)) = entry.next()? {
            if number == 1 {
                name = value.string()?;
            }
        }
        if name.eq_ignore_ascii_case(selected) {
            if found.is_some() {
                return Err("duplicate selected category in geodata file");
            }
            found = Some(data);
        }
    }
    found.ok_or("selected category is missing from geodata file")
}

fn geoip(data: &[u8]) -> DecodeResult<(Condition, bool)> {
    let mut fields = Fields(data);
    let mut addresses = Vec::new();
    let mut inverse = false;
    while let Some((number, value)) = fields.next()? {
        match number {
            2 => addresses.push(cidr(value.bytes()?)?),
            3 => inverse = value.number()? != 0,
            _ => {}
        }
    }
    let empty = addresses.is_empty() && !inverse;
    let condition = Condition::TargetIp(addresses.into_boxed_slice());
    Ok((
        if inverse {
            Condition::Not(Box::new(condition))
        } else {
            condition
        },
        empty,
    ))
}

fn cidr(bytes: &[u8]) -> DecodeResult<IpInterval> {
    let mut fields = Fields(bytes);
    let mut ip = None;
    let mut prefix = 0;
    while let Some((number, value)) = fields.next()? {
        match number {
            1 => {
                ip = Some(match value.bytes()? {
                    [a, b, c, d] => IpAddr::V4(Ipv4Addr::new(*a, *b, *c, *d)),
                    address if address.len() == 16 => {
                        let address: [u8; 16] =
                            address.try_into().map_err(|_| "invalid IPv6 address")?;
                        IpAddr::V6(Ipv6Addr::from(address))
                    }
                    _ => return Err("geodata address must contain 4 or 16 bytes"),
                });
            }
            2 => {
                prefix = u32::try_from(value.number()?).map_err(|_| "geodata prefix is too wide")?;
            }
            _ => {}
        }
    }
    prefix_interval(ip.ok_or("missing geodata IP address")?, prefix)
        .ok_or("geodata prefix does not fit its address family")
}

fn geosite(
    data: &[u8],
    attributes: &[String],
    path: &str,
    skipped: &mut SkippedDomains,
) -> Result<(Condition, bool), ConfigError> {
    let mut items = Fields(data);
    let mut domains = Vec::new();
    let mut regexes = Vec::new();
    while let Some((number, value)) = items.next().map_err(|reason| invalid(path, reason))? {
        if number != 2 {
            continue;
        }
        let fields = value.bytes().map_err(|reason| invalid(path, reason))?;
        let Some((kind, name)) =
            site_entry(fields, attributes).map_err(|reason| invalid(path, reason))?
        else {
            continue;
        };
        match kind {
            0 => domains.push(
                DomainPattern::substring(name)
                    .map_err(|_| invalid(path, "invalid GeoSite keyword"))?,
            ),
            1 => regexes.push(
                DomainRegex::new(name)
                    .map_err(|_| invalid(path, "invalid or oversized GeoSite regex"))?,
            ),
            2 => {
                if let Some(domain) = external_hostname(name, name, path, skipped)? {
                    domains.push(
                        DomainPattern::suffix(domain)
                            .map_err(|_| invalid(path, "invalid GeoSite suffix"))?,
                    );
                }
            }
            3 => {
                if let Some(domain) = external_hostname(name, name, path, skipped)? {
                    domains.push(
                        DomainPattern::full(domain)
                            .map_err(|_| invalid(path, "invalid GeoSite hostname"))?,
                    );
                }
            }
            _ => return Err(invalid(path, "unsupported GeoSite domain matcher")),
        }
    }
    let empty = domains.is_empty() && regexes.is_empty();
    Ok((
        Condition::Any(Box::new([
            Condition::Domain(domains.into_boxed_slice()),
            Condition::DomainRegex(regexes.into_boxed_slice()),
        ])),
        empty,
    ))
}

fn site_entry<'a>(data: &'a [u8], required: &[String]) -> DecodeResult<Option<(u64, &'a str)>> {
    let mut fields = Fields(data);
    let mut kind = 0;
    let mut name = "";
    let mut attributes = Vec::new();
    while let Some((number, value)) = fields.next()? {
        match number {
            1 => kind = value.number()?,
            2 => name = value.string()?,
            3 if !required.is_empty() => {
                let mut fields = Fields(value.bytes()?);
                let mut key = "";
                while let Some((number, value)) = fields.next()? {
                    if number == 1 {
                        key = value.string()?;
                    }
                }
                attributes.push(key);
            }
            _ => {}
        }
    }
    if !required.iter().all(|key| {
        attributes
            .iter()
            .any(|actual| actual.eq_ignore_ascii_case(key))
    }) {
        return Ok(None);
    }
    if name.is_empty() {
        return Err("missing GeoSite domain matcher value");
    }
    Ok(Some((kind, name)))
}

struct Fields<'a>(&'a [u8]);

impl<'a> Fields<'a> {
    fn varint(&mut self) -> DecodeResult<u64> {
        let mut value = 0;
        for offset in (0..64).step_by(7) {
            let (&byte, tail) = self.0.split_first().ok_or("truncated geodata varint")?;
            self.0 = tail;
            if offset == 63 && byte > 1 {
                return Err("overflowing geodata varint");
            }
            value |= u64::from(byte & 0x7f) << offset;
            if byte & 0x80 == 0 {
                return Ok(value);
            }
        }
        Err("unterminated geodata varint")
    }

    fn take(&mut self, size: usize) -> DecodeResult<&'a [u8]> {
        let (head, tail) = self
            .0
            .split_at_checked(size)
            .ok_or("truncated geodata field")?;
        self.0 = tail;
        Ok(head)
    }

    fn next(&mut self) -> DecodeResult<Option<(u32, Field<'a>)>> {
        if self.0.is_empty() {
            return Ok(None);
        }
        let key = self.varint()?;
        let number = key >> 3;
        if !(1..(1 << 29)).contains(&number) {
            return Err("invalid geodata protobuf field number");
        }
        let value = match key & 7 {
            0 => Field::Number(self.varint()?),
            1 => {
                self.take(8)?;
                Field::Other
            }
            2 => {
                let size =
                    usize::try_from(self.varint()?).map_err(|_| "geodata field is too large")?;
                Field::Bytes(self.take(size)?)
            }
            5 => {
                self.take(4)?;
                Field::Other
            }
            _ => return Err("unsupported geodata protobuf wire type"),
        };
        let number =
            u32::try_from(number).map_err(|_| "invalid geodata protobuf field number")?;
        Ok(Some((number, value)))
    }
}

enum Field<'a> {
    Number(u64),
    Bytes(&'a [u8]),
    Other,
}

impl<'a> Field<'a> {
    fn number(self) -> DecodeResult<u64> {
        match self {
            Self::Number(value) => Ok(value),
            _ => Err("expected a geodata varint"),
        }
    }

    fn bytes(self) -> DecodeResult<&'a [u8]> {
        match self {
            Self::Bytes(value) => Ok(value),
            _ => Err("expected length-delimited geodata"),
        }
    }

    fn string(self) -> DecodeResult<&'a str> {
        std::str::from_utf8(self.bytes()?).map_err(|_| "geodata string is not UTF-8")
    }
}
