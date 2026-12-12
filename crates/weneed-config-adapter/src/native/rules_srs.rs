// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use flate2::{Decompress, FlushDecompress, Status};
use weneed_routing_core::{
    Condition, DomainPattern, DomainRegex, DomainTrie, DomainTrieKind, HostNetworkType,
    IpInterval, PortRange, RouteNetwork, format_mac_address, parse_mac_address,
};

use super::{invalid, singbox};
use crate::{ConfigError, ConfigErrorKind};

pub(super) fn load(
    path: &str,
    bytes: &[u8],
    maximum: u64,
) -> Result<Box<[Condition]>, ConfigError> {
    let body = bytes
        .strip_prefix(b"SRS")
        .ok_or_else(|| invalid(path, "invalid SRS header"))?;
    let (&version, zlib) = body
        .split_first()
        .ok_or_else(|| invalid(path, "missing SRS version"))?;
    if !(1..=5).contains(&version) {
        return Err(invalid(path, "SRS version must be in 1..=5"));
    }
    let bytes = inflate(path, zlib, maximum)?;
    let mut wire = Wire {
        bytes: &bytes,
        path,
        version,
    };
    let mut rules = Vec::new();
    for _ in 0..wire.bounded_count()? {
        rules.push(wire.rule(0)?);
    }
    if !wire.bytes.is_empty() {
        return Err(wire.invalid("unexpected data after SRS rules"));
    }
    Ok(rules.into_boxed_slice())
}

fn inflate(path: &str, bytes: &[u8], maximum: u64) -> Result<Vec<u8>, ConfigError> {
    let malformed = || invalid(path, "invalid zlib stream in SRS file");
    let mut decoder = Decompress::new(true);
    let mut expanded = Vec::new();
    let mut output = [0; 8192];
    loop {
        let before_in = decoder.total_in();
        let before_out = decoder.total_out();
        let remaining = maximum.saturating_sub(before_out);
        let limit = usize::try_from(remaining.saturating_add(1))
            .unwrap_or(output.len())
            .min(output.len());
        let in_offset = usize::try_from(before_in).map_err(|_| malformed())?;
        let input_slice = bytes.get(in_offset..).ok_or_else(malformed)?;
        let output_slice = output.get_mut(..limit).ok_or_else(malformed)?;
        let status = decoder
            .decompress(input_slice, output_slice, FlushDecompress::None)
            .map_err(|_| malformed())?;
        if decoder.total_out() > maximum {
            return Err(invalid(path, "SRS expanded contents exceed maxSizeBytes"));
        }
        let produced = usize::try_from(decoder.total_out().saturating_sub(before_out))
            .map_err(|_| malformed())?;
        let produced_slice = output.get(..produced).ok_or_else(malformed)?;
        expanded.extend_from_slice(produced_slice);
        if status == Status::StreamEnd {
            return if decoder.total_in() == bytes.len() as u64 {
                Ok(expanded)
            } else {
                Err(malformed())
            };
        }
        if decoder.total_in() == before_in && produced == 0 {
            return Err(malformed());
        }
    }
}

struct Wire<'a> {
    bytes: &'a [u8],
    path: &'a str,
    version: u8,
}

impl<'a> Wire<'a> {
    fn rule(&mut self, depth: usize) -> Result<Condition, ConfigError> {
        if depth >= 100 {
            return Err(self.invalid("SRS logical rule nested too deep"));
        }
        match self.byte()? {
            0 => self.default_rule(),
            1 => {
                let any = self.flag()?;
                let count = self.bounded_count()?;
                if count == 0 {
                    return Err(self.invalid("SRS logical rule requires at least one child"));
                }
                let mut children = Vec::new();
                for _ in 0..count {
                    children.push(self.rule(depth + 1)?);
                }
                let children = children.into_boxed_slice();
                let rule = if any {
                    Condition::Any(children)
                } else {
                    Condition::All(children)
                };
                Ok(invert(rule, self.flag()?))
            }
            _ => Err(self.invalid("unknown SRS rule type")),
        }
    }

    #[allow(
        clippy::too_many_lines,
        reason = "binary SRS default-rule decoder dispatches all 24 SRS wire item tags in one loop"
    )]
    fn default_rule(&mut self) -> Result<Condition, ConfigError> {
        let mut destinations = Vec::new();
        let mut additional = Vec::new();
        let mut source_ports = Vec::new();
        let mut destination_ports = Vec::new();
        let mut seen = [false; 24];
        loop {
            let item = self.byte()?;
            if item == 255 {
                break;
            }
            let first = seen
                .get_mut(usize::from(item))
                .ok_or_else(|| self.invalid("unknown SRS rule item"))?;
            if std::mem::replace(first, true) {
                return Err(self.invalid("duplicate SRS rule item"));
            }
            match item {
                0 => additional.push(Condition::DnsQueryType(self.u16s()?.into_boxed_slice())),
                1 => {
                    let networks = self
                        .strings()?
                        .into_iter()
                        .map(|network| match network {
                            "tcp" => Ok(RouteNetwork::Tcp),
                            "udp" => Ok(RouteNetwork::Udp),
                            "icmp" => Ok(RouteNetwork::Icmp),
                            _ => Err(self.invalid("SRS rule item expects tcp, udp or icmp")),
                        })
                        .collect::<Result<Box<[_]>, _>>()?;
                    additional.push(Condition::RouteNetwork(networks));
                }
                2 => destinations.push(Condition::DomainTrie(Arc::new(
                    self.domain_matcher(DomainTrieKind::Singbox)?,
                ))),
                3 => {
                    for keyword in self.strings()? {
                        destinations.push(singbox::domain_pattern(
                            DomainPattern::substring(keyword),
                            self.path,
                        )?);
                    }
                }
                4 => {
                    for pattern in self.strings()? {
                        destinations.push(singbox::domain_regex(pattern, self.path)?);
                    }
                }
                5 => return Err(self.invalid(
                    "SRS source_ip_cidr is unsupported; import a separate ip_cidr set and reference it with srcRuleSet",
                )),
                6 => destinations.push(Condition::TargetIp(self.ip_set()?)),
                7 => source_ports.extend(self.u16s()?.into_iter().map(PortRange::single)),
                8 => {
                    for range in self.strings()? {
                        source_ports.push(singbox::port_interval(range, self.path)?);
                    }
                }
                9 => destination_ports.extend(self.u16s()?.into_iter().map(PortRange::single)),
                10 => {
                    for range in self.strings()? {
                        destination_ports.push(singbox::port_interval(range, self.path)?);
                    }
                }
                11 => {
                    let values = self.nonempty_strings()?;
                    additional.push(Condition::ProcessName(values));
                }
                12 => {
                    let values = self.nonempty_strings()?;
                    additional.push(Condition::ProcessPath(values));
                }
                13 => {
                    let values = self.nonempty_strings()?;
                    additional.push(Condition::PackageName(values));
                }
                14 => {
                    let values = self.nonempty_strings()?;
                    additional.push(Condition::WifiSsid(values));
                }
                15 => {
                    let values = self
                        .nonempty_strings()?
                        .into_iter()
                        .map(|raw| {
                            parse_mac_address(&raw)
                                .map(|mac| format_mac_address(mac).into_boxed_str())
                                .ok_or_else(|| self.invalid("invalid wifi_bssid MAC address in SRS rule"))
                        })
                        .collect::<Result<Box<[_]>, _>>()?;
                    additional.push(Condition::WifiBssid(values));
                }
                16 => {
                    if self.version < 2 {
                        return Err(self.invalid(
                            "SRS version 2 or later is required for AdGuard domain rules",
                        ));
                    }
                    destinations.push(Condition::DomainTrie(Arc::new(
                        self.domain_matcher(DomainTrieKind::AdGuard)?,
                    )));
                }
                17 => {
                    let patterns = self
                        .nonempty_strings()?
                        .into_iter()
                        .map(|pattern| {
                            DomainRegex::new_with_case(&pattern, cfg!(windows))
                                .map_err(|_| self.invalid("invalid or oversized SRS process_path_regex"))
                        })
                        .collect::<Result<Box<[_]>, _>>()?;
                    additional.push(Condition::ProcessPathRegex(patterns));
                }
                18 => {
                    if self.version < 3 {
                        return Err(self.invalid(
                            "SRS version 3 or later is required for network_type rules",
                        ));
                    }
                    let count = self.bounded_count()?;
                    if count == 0 {
                        return Err(self.invalid("empty SRS network_type list"));
                    }
                    let mut types = Vec::with_capacity(count);
                    for _ in 0..count {
                        types.push(self.host_network_type()?);
                    }
                    additional.push(Condition::NetworkType(types.into_boxed_slice()));
                }
                19 => {
                    if self.version < 3 {
                        return Err(self.invalid(
                            "SRS version 3 or later is required for network_is_expensive rules",
                        ));
                    }
                    additional.push(Condition::NetworkIsExpensive(true));
                }
                20 => {
                    if self.version < 3 {
                        return Err(self.invalid(
                            "SRS version 3 or later is required for network_is_constrained rules",
                        ));
                    }
                    additional.push(Condition::NetworkIsConstrained(true));
                }
                21 => {
                    if self.version < 4 {
                        return Err(self.invalid(
                            "SRS version 4 or later is required for network_interface_address rules",
                        ));
                    }
                    let count = self.bounded_count()?;
                    if count == 0 {
                        return Err(self.invalid("empty SRS network_interface_address map"));
                    }
                    let mut seen_types = [false; 4];
                    let mut entries = Vec::with_capacity(count);
                    for _ in 0..count {
                        let net_type = self.host_network_type()?;
                        let slot = match net_type {
                            HostNetworkType::Wifi => &mut seen_types[0],
                            HostNetworkType::Cellular => &mut seen_types[1],
                            HostNetworkType::Ethernet => &mut seen_types[2],
                            HostNetworkType::Other => &mut seen_types[3],
                        };
                        if std::mem::replace(slot, true) {
                            return Err(self.invalid("duplicate network_interface_address key in SRS rule"));
                        }
                        let prefixes = self.prefixes()?;
                        entries.push((net_type, prefixes));
                    }
                    additional.push(Condition::NetworkInterfaceAddress(entries.into_boxed_slice()));
                }
                22 => {
                    if self.version < 4 {
                        return Err(self.invalid(
                            "SRS version 4 or later is required for default_interface_address rules",
                        ));
                    }
                    let prefixes = self.prefixes()?;
                    additional.push(Condition::DefaultInterfaceAddress(prefixes));
                }
                23 => {
                    if self.version < 5 {
                        return Err(self.invalid(
                            "SRS version 5 or later is required for package_name_regex rules",
                        ));
                    }
                    let patterns = self
                        .nonempty_strings()?
                        .into_iter()
                        .map(|pattern| {
                            DomainRegex::new(&pattern)
                                .map_err(|_| self.invalid("invalid or oversized SRS package_name_regex"))
                        })
                        .collect::<Result<Box<[_]>, _>>()?;
                    additional.push(Condition::PackageNameRegex(patterns));
                }
                _ => {
                    return Err(ConfigError::new(
                        self.path,
                        ConfigErrorKind::UnsupportedField {
                            field: format!("SRS rule item {item}"),
                        },
                    ));
                }
            }
        }
        if !source_ports.is_empty() {
            additional.push(Condition::SourcePort(source_ports.into_boxed_slice()));
        }
        if !destination_ports.is_empty() {
            additional.push(Condition::TargetPort(destination_ports.into_boxed_slice()));
        }
        let mut conditions = Vec::new();
        singbox::append_destinations(&mut conditions, destinations);
        conditions.extend(additional);
        if conditions.is_empty() {
            return Err(self.invalid("SRS rule requires at least one condition"));
        }
        Ok(invert(
            Condition::All(conditions.into_boxed_slice()),
            self.flag()?,
        ))
    }

    fn domain_matcher(&mut self, kind: DomainTrieKind) -> Result<DomainTrie, ConfigError> {
        if self.byte()? != 0 {
            return Err(self.invalid("unknown SRS domain trie version"));
        }
        let mut leaves = self.bitmap()?;
        let mut shape = self.bitmap()?;
        let count = self.size()?;
        let labels = self.take(count)?;
        let invalid = || invalid(self.path, "invalid SRS domain trie");
        let nodes = labels.len().checked_add(1).ok_or_else(invalid)?;
        let shape_words = nodes
            .checked_add(labels.len())
            .ok_or_else(invalid)?
            .div_ceil(64);
        let leaf_words = nodes.div_ceil(64);
        if leaves
            .get(leaf_words..)
            .is_some_and(|padding| padding.iter().any(|word| *word != 0))
            || shape
                .get(shape_words..)
                .is_some_and(|padding| padding.iter().any(|word| *word != 0))
        {
            return Err(invalid());
        }
        leaves.resize(leaf_words, 0);
        shape.truncate(shape_words);
        DomainTrie::new(
            kind,
            leaves.into_boxed_slice(),
            shape.into_boxed_slice(),
            labels.into(),
        )
        .ok_or_else(invalid)
    }

    fn ip_set(&mut self) -> Result<Box<[IpInterval]>, ConfigError> {
        if self.byte()? != 1 {
            return Err(self.invalid("unknown SRS IP set version"));
        }
        let count = u64::from_be_bytes(self.fixed()?);
        if count == 0 || count > self.bytes.len() as u64 / 10 {
            return Err(self.invalid("invalid SRS IP range count"));
        }
        let mut ranges = Vec::new();
        for _ in 0..count {
            let first = self.ip()?;
            let last = self.ip()?;
            ranges.push(
                IpInterval::new(first, last).ok_or_else(|| self.invalid("invalid SRS IP range"))?,
            );
        }
        Ok(ranges.into_boxed_slice())
    }

    fn ip(&mut self) -> Result<IpAddr, ConfigError> {
        match self.size()? {
            4 => Ok(IpAddr::V4(Ipv4Addr::from(self.fixed::<4>()?))),
            16 => Ok(IpAddr::V6(Ipv6Addr::from(self.fixed::<16>()?)).to_canonical()),
            _ => Err(self.invalid("invalid SRS IP address size")),
        }
    }

    fn bitmap(&mut self) -> Result<Vec<u64>, ConfigError> {
        let count = self
            .size()?
            .checked_mul(8)
            .ok_or_else(|| self.invalid("invalid SRS bitmap size"))?;
        let (words, _) = self.take(count)?.as_chunks::<8>();
        Ok(words.iter().copied().map(u64::from_be_bytes).collect())
    }

    fn u16s(&mut self) -> Result<Vec<u16>, ConfigError> {
        let count = self
            .size()?
            .checked_mul(2)
            .filter(|count| *count > 0)
            .ok_or_else(|| self.invalid("invalid SRS number list"))?;
        let (words, _) = self.take(count)?.as_chunks::<2>();
        Ok(words.iter().copied().map(u16::from_be_bytes).collect())
    }

    fn strings(&mut self) -> Result<Vec<&'a str>, ConfigError> {
        let count = self.bounded_count()?;
        if count == 0 {
            return Err(self.invalid("empty SRS string list"));
        }
        let mut values = Vec::new();
        for _ in 0..count {
            let length = self.size()?;
            let value = std::str::from_utf8(self.take(length)?)
                .map_err(|_| self.invalid("invalid UTF-8 in SRS string"))?;
            values.push(value);
        }
        Ok(values)
    }

    fn nonempty_strings(&mut self) -> Result<Box<[Box<str>]>, ConfigError> {
        self.strings()?
            .into_iter()
            .map(|value| {
                if value.is_empty() {
                    Err(self.invalid("empty string in SRS rule item"))
                } else {
                    Ok(Box::from(value))
                }
            })
            .collect()
    }

    fn size(&mut self) -> Result<usize, ConfigError> {
        let mut size = 0_u64;
        for shift in (0..=63).step_by(7) {
            let byte = self.byte()?;
            if shift == 63 && byte > 1 {
                return Err(self.invalid("overflow in SRS variable-length number"));
            }
            size |= u64::from(byte & 127) << shift;
            if byte & 128 == 0 {
                return usize::try_from(size)
                    .map_err(|_| self.invalid("SRS size exceeds platform limit"));
            }
        }
        Err(self.invalid("invalid SRS variable-length number"))
    }

    fn bounded_count(&mut self) -> Result<usize, ConfigError> {
        let count = self.size()?;
        if count > self.bytes.len() {
            return Err(self.invalid("SRS item count exceeds remaining data"));
        }
        Ok(count)
    }

    fn host_network_type(&mut self) -> Result<HostNetworkType, ConfigError> {
        match self.byte()? {
            0 => Ok(HostNetworkType::Wifi),
            1 => Ok(HostNetworkType::Cellular),
            2 => Ok(HostNetworkType::Ethernet),
            3 => Ok(HostNetworkType::Other),
            _ => Err(self.invalid("unknown SRS network_type enum value")),
        }
    }

    fn prefixes(&mut self) -> Result<Box<[IpInterval]>, ConfigError> {
        let count = self.bounded_count()?;
        if count == 0 {
            return Err(self.invalid("empty SRS IP prefix list"));
        }
        let mut ranges = Vec::with_capacity(count);
        for _ in 0..count {
            let addr = match self.size()? {
                4 => IpAddr::V4(Ipv4Addr::from(self.fixed::<4>()?)),
                16 => IpAddr::V6(Ipv6Addr::from(self.fixed::<16>()?)),
                _ => return Err(self.invalid("invalid SRS IP prefix address size")),
            };
            let prefix_bits = self.byte()?;
            let interval = super::prefix_interval(addr, u32::from(prefix_bits))
                .ok_or_else(|| self.invalid("invalid SRS IP prefix length"))?;
            ranges.push(interval);
        }
        Ok(ranges.into_boxed_slice())
    }

    fn flag(&mut self) -> Result<bool, ConfigError> {
        match self.byte()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(self.invalid("invalid SRS boolean")),
        }
    }

    fn byte(&mut self) -> Result<u8, ConfigError> {
        Ok(self.fixed::<1>()?[0])
    }

    fn fixed<const N: usize>(&mut self) -> Result<[u8; N], ConfigError> {
        let (value, rest) = self
            .bytes
            .split_first_chunk::<N>()
            .ok_or_else(|| self.invalid("truncated SRS rule item"))?;
        self.bytes = rest;
        Ok(*value)
    }

    fn take(&mut self, size: usize) -> Result<&'a [u8], ConfigError> {
        let (value, rest) = self
            .bytes
            .split_at_checked(size)
            .ok_or_else(|| self.invalid("truncated SRS rule item"))?;
        self.bytes = rest;
        Ok(value)
    }

    fn invalid(&self, message: &'static str) -> ConfigError {
        invalid(self.path, message)
    }
}

fn invert(condition: Condition, invert: bool) -> Condition {
    if invert {
        Condition::Not(Box::new(condition))
    } else {
        condition
    }
}
