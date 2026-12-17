// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::HashMap;
use std::fmt;
use std::fs::File;
use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use maxminddb::{LookupResult, MaxMindDbError, Reader, WithinOptions, path};
use memmap2::{Mmap, MmapMut};
use serde::Deserialize;

use crate::{IpInterval, IpSet, Truth};

/// Immutable snapshot shared by the configured selections of one database.
pub struct MmdbDatabase {
    snapshot: Snapshot,
    reader: Reader<Snapshot>,
    layout: Layout,
}

impl fmt::Debug for MmdbDatabase {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("MmdbDatabase")
            .field("layout", &self.layout)
            .finish_non_exhaustive()
    }
}

#[derive(Clone)]
struct Snapshot(Arc<Mmap>);

impl AsRef<[u8]> for Snapshot {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

#[derive(Clone, Copy, Debug)]
enum Layout {
    Country,
    Sing,
    Meta,
    Asn,
    IpinfoAsn,
    IpinfoCountry,
    IpinfoCountryAsn,
    IpinfoLite,
}

impl Layout {
    fn from_metadata(database_type: &str) -> Option<Self> {
        let database_type = database_type.to_ascii_lowercase();
        Some(match database_type.as_str() {
            "sing-geoip" => Self::Sing,
            "meta-geoip0" => Self::Meta,
            "geoip2-country" | "geolite2-country" | "geoip2-city" | "geolite2-city" => {
                Self::Country
            }
            "geoip2-asn" | "geolite2-asn" => Self::Asn,
            "ipinfo generic_asn_free.mmdb" | "ipinfo asn_sample.mmdb" => Self::IpinfoAsn,
            "ipinfo generic_country_free.mmdb" | "ipinfo country_sample.mmdb" => {
                Self::IpinfoCountry
            }
            "ipinfo generic_country_free_country_asn.mmdb" | "ipinfo country_asn_sample.mmdb" => {
                Self::IpinfoCountryAsn
            }
            "ipinfo bundle_location_lite.mmdb" | "ipinfo ipinfo_lite_sample.mmdb" => {
                Self::IpinfoLite
            }
            name if name.starts_with("dbip-asn") => Self::Asn,
            name if name.starts_with("dbip-country") || name.starts_with("dbip-city") => {
                Self::Country
            }
            _ => return None,
        })
    }

    fn supports(self, selector: Selector) -> bool {
        match selector {
            Selector::Country(_) => !matches!(self, Self::Asn | Self::IpinfoAsn),
            Selector::Asn(_) => matches!(
                self,
                Self::Asn | Self::IpinfoAsn | Self::IpinfoCountryAsn | Self::IpinfoLite
            ),
        }
    }

    fn countries<'a>(
        self,
        record: &LookupResult<'a, Snapshot>,
    ) -> Result<Option<CountryCodes<'a>>, MaxMindDbError> {
        let country = match self {
            Self::Country => record.decode_path(&path!["country", "iso_code"])?,
            Self::IpinfoCountry | Self::IpinfoCountryAsn => {
                record.decode_path(&path!["country"])?
            }
            Self::IpinfoLite => record.decode_path(&path!["country_code"])?,
            Self::Sing => record.decode()?,
            Self::Meta => return record.decode(),
            Self::Asn | Self::IpinfoAsn => return Ok(None),
        };
        Ok(country.map(CountryCodes::One))
    }

    fn asn(self, record: &LookupResult<'_, Snapshot>) -> Result<Option<u32>, MaxMindDbError> {
        match self {
            Self::Asn => record.decode_path(&path!["autonomous_system_number"]),
            Self::IpinfoAsn | Self::IpinfoCountryAsn | Self::IpinfoLite => {
                let asn: Option<&str> = record.decode_path(&path!["asn"])?;
                Ok(asn.and_then(asn_number))
            }
            _ => Ok(None),
        }
    }

    fn asn_org<'a>(
        self,
        record: &LookupResult<'a, Snapshot>,
    ) -> Result<Option<&'a str>, MaxMindDbError> {
        match self {
            Self::Asn => record.decode_path(&path!["autonomous_system_organization"]),
            Self::IpinfoAsn | Self::IpinfoCountryAsn | Self::IpinfoLite => {
                if let Some(name) = record.decode_path::<&str>(&path!["as_name"])? {
                    return Ok(Some(name));
                }
                record.decode_path(&path!["name"])
            }
            _ => Ok(None),
        }
    }
}

fn sanitize_asn_org(raw: &str) -> String {
    let mut cleaned = String::with_capacity(raw.len().min(256));
    let mut prev_space = true;
    for ch in raw.chars() {
        if ch.is_control() || ch.is_whitespace() {
            if !prev_space && cleaned.len() < 256 {
                cleaned.push(' ');
            }
            prev_space = true;
            continue;
        }
        if cleaned.len() + ch.len_utf8() > 256 {
            break;
        }
        cleaned.push(ch);
        prev_space = false;
    }
    if cleaned.ends_with(' ') {
        cleaned.pop();
    }
    cleaned
}

#[derive(Deserialize)]
#[serde(untagged)]
enum CountryCodes<'a> {
    One(#[serde(borrow)] &'a str),
    Many(#[serde(borrow)] Vec<&'a str>),
}

impl CountryCodes<'_> {
    fn iter(&self) -> std::slice::Iter<'_, &str> {
        match self {
            Self::One(code) => std::slice::from_ref(code).iter(),
            Self::Many(codes) => codes.iter(),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum Selector {
    Country([u8; 2]),
    Asn(u32),
}

fn country_code(value: &str) -> Option<[u8; 2]> {
    let [first, second] = *value.as_bytes() else {
        return None;
    };
    (first.is_ascii_alphabetic() && second.is_ascii_alphabetic())
        .then(|| [first.to_ascii_uppercase(), second.to_ascii_uppercase()])
}

fn asn_number(value: &str) -> Option<u32> {
    let (prefix, digits) = value.split_at_checked(2)?;
    if !prefix.eq_ignore_ascii_case("AS") || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok().filter(|&number| number > 0)
}

impl MmdbDatabase {
    /// Opens a bounded and immutable database without scanning its networks.
    ///
    /// # Errors
    /// Rejects unreadable files, invalid metadata and unsupported record layouts.
    pub fn from_file(mut file: File, byte_limit: u64) -> Result<Self, &'static str> {
        let metadata = file.metadata().map_err(|_| "cannot inspect MMDB file")?;
        if !metadata.is_file() || metadata.len() == 0 || metadata.len() > byte_limit {
            return Err("MMDB must be a nonempty regular file within its byte limit");
        }
        let length = usize::try_from(metadata.len()).map_err(|_| "MMDB is too large")?;
        // A private anonymous mapping keeps committed readers valid if the operator
        // truncates or replaces the source before a later configuration check.
        let mut snapshot =
            MmapMut::map_anon(length).map_err(|_| "cannot allocate MMDB snapshot")?;
        file.read_exact(&mut snapshot)
            .map_err(|_| "cannot read MMDB snapshot")?;
        let after_read = file.metadata().map_err(|_| "cannot inspect MMDB file")?;
        if after_read.len() != metadata.len()
            || after_read.modified().ok() != metadata.modified().ok()
        {
            return Err("MMDB file changed during load");
        }
        Self::from_anon_map(snapshot)
    }

    /// Validates and seals an in-memory MMDB image in a private read-only mapping.
    ///
    /// # Errors
    /// Rejects empty, oversized, truncated, or unsupported database images.
    pub fn from_bytes(bytes: &[u8], byte_limit: u64) -> Result<Self, &'static str> {
        if bytes.is_empty() || bytes.len() as u64 > byte_limit {
            return Err("MMDB must be a nonempty regular file within its byte limit");
        }
        let mut snapshot =
            MmapMut::map_anon(bytes.len()).map_err(|_| "cannot allocate MMDB snapshot")?;
        snapshot.copy_from_slice(bytes);
        Self::from_anon_map(snapshot)
    }

    fn from_anon_map(snapshot: MmapMut) -> Result<Self, &'static str> {
        let snapshot = Snapshot(Arc::new(
            snapshot
                .make_read_only()
                .map_err(|_| "cannot seal MMDB snapshot")?,
        ));
        let reader = Reader::from_source(snapshot.clone())
            .map_err(|_| "invalid MMDB header or search tree layout")?;
        let layout = Layout::from_metadata(&reader.metadata().database_type)
            .ok_or("unsupported MMDB database type")?;
        Ok(Self {
            snapshot,
            reader,
            layout,
        })
    }

    /// The immutable mapping used by all selections of this database.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.snapshot.as_ref()
    }

    /// Returns the length used to revalidate a shared snapshot's byte limit.
    #[must_use]
    pub fn byte_len(&self) -> u64 {
        self.snapshot.as_ref().len() as u64
    }
}

/// Selected country or AS number from a shared MMDB source.
pub struct MmdbSelection {
    database: Arc<MmdbDatabase>,
    selector: Selector,
}

impl fmt::Debug for MmdbSelection {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("MmdbSelection")
            .field("layout", &self.database.layout)
            .field("selector", &self.selector)
            .finish_non_exhaustive()
    }
}

impl PartialEq for MmdbSelection {
    fn eq(&self, other: &Self) -> bool {
        self.selector == other.selector
            && (self.shares_snapshot(other)
                || self.database.snapshot.as_ref() == other.database.snapshot.as_ref())
    }
}

impl Eq for MmdbSelection {}

impl MmdbSelection {
    /// Selects one category by case-insensitive country code or positive ASN.
    ///
    /// # Errors
    /// Rejects invalid selectors and selectors incompatible with the database layout.
    pub fn new(database: Arc<MmdbDatabase>, selector: &str) -> Result<Self, &'static str> {
        let selector = country_code(selector)
            .map(Selector::Country)
            .or_else(|| asn_number(selector).map(Selector::Asn))
            .ok_or("expected a two-letter country code or AS followed by a positive number")?;
        if !database.layout.supports(selector) {
            return Err("MMDB selector does not match the database type");
        }
        Ok(Self { database, selector })
    }

    /// Whether both selectors use the same loaded snapshot.
    #[must_use]
    pub fn shares_snapshot(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.database, &other.database)
    }

    pub(crate) fn evaluate_with_asn(
        &self,
        ip: IpAddr,
        asn_sink: Option<&std::sync::OnceLock<Box<str>>>,
    ) -> Truth {
        let ip = ip.to_canonical();
        let db = &self.database;
        if ip.is_ipv6() && db.reader.metadata().ip_version == 4 {
            return Truth::False;
        }
        let matches = db.reader.lookup(ip).and_then(|record| match self.selector {
            Selector::Country(expected) => {
                let codes = db.layout.countries(&record)?;
                Ok(codes.is_some_and(|codes| {
                    codes
                        .iter()
                        .any(|code| country_code(code) == Some(expected))
                }))
            }
            Selector::Asn(expected) => {
                if db.layout.asn(&record)? == Some(expected) {
                    if let Some(sink) = asn_sink
                        && sink.get().is_none()
                    {
                        let org = db
                            .layout
                            .asn_org(&record)
                            .ok()
                            .flatten()
                            .map_or_default(sanitize_asn_org);
                        let label = if org.is_empty() {
                            format!("AS{expected}")
                        } else {
                            format!("AS{expected} {org}")
                        };
                        let _ = sink.set(label.into_boxed_str());
                    }
                    Ok(true)
                } else {
                    Ok(false)
                }
            }
        });
        matches.map_or(Truth::Unknown, Truth::from)
    }

    /// Collects disjoint IP intervals for selections sharing one snapshot.
    ///
    /// # Errors
    /// Rejects unrelated snapshots or an invalid database record during traversal.
    pub fn materialize(selections: &[&Self]) -> Result<Vec<IpSet>, &'static str> {
        let Some(first) = selections.first() else {
            return Ok(Vec::new());
        };
        if selections
            .iter()
            .any(|selection| !first.shares_snapshot(selection))
        {
            return Err("MMDB selections must share a source for materialization");
        }
        let mut selected = selections
            .iter()
            .map(|selection| (selection.selector, Vec::new()))
            .collect::<HashMap<_, _>>();
        let countries = selected
            .keys()
            .any(|selector| matches!(selector, Selector::Country(_)));
        let asns = selected
            .keys()
            .any(|selector| matches!(selector, Selector::Asn(_)));
        let db = &first.database;
        let ipv6 = db.reader.metadata().ip_version == 6;
        let invalid = |_| "invalid MMDB record during IP interval materialization";
        let options = WithinOptions::default()
            .include_aliased_networks()
            .include_networks_without_data();
        let networks = db.reader.networks(options).map_err(invalid)?;
        let visit_limit = (db.reader.metadata().node_count as usize)
            .saturating_mul(16)
            .max(256);
        for (index, record) in networks.enumerate() {
            if index >= visit_limit {
                return Err("MMDB expanded network count exceeds its search tree bound");
            }
            let record = record.map_err(invalid)?;
            if !record.has_data() {
                continue;
            }
            let network = record.network().map_err(invalid)?;
            let intervals = record_intervals(
                network.network(),
                network.broadcast(),
                network.prefix(),
                ipv6,
            );
            if countries && let Some(codes) = db.layout.countries(&record).map_err(invalid)? {
                for code in codes.iter().filter_map(|code| country_code(code)) {
                    if let Some(ranges) = selected.get_mut(&Selector::Country(code)) {
                        ranges.extend(intervals.into_iter().flatten());
                    }
                }
            }
            if asns
                && let Some(asn) = db.layout.asn(&record).map_err(invalid)?
                && let Some(ranges) = selected.get_mut(&Selector::Asn(asn))
            {
                ranges.extend(intervals.into_iter().flatten());
            }
        }
        let materialized: HashMap<_, IpSet> = selected
            .into_iter()
            .map(|(selector, intervals)| (selector, intervals.into_iter().collect()))
            .collect();
        Ok(selections
            .iter()
            .map(|selection| {
                materialized
                    .get(&selection.selector)
                    .cloned()
                    .unwrap_or_default()
            })
            .collect())
    }
}

fn record_intervals(start: IpAddr, end: IpAddr, prefix: u8, ipv6: bool) -> [Option<IpInterval>; 2] {
    match (start, end) {
        (IpAddr::V4(start), IpAddr::V4(end)) if ipv6 => [
            IpInterval::new(start.into(), end.into()),
            IpInterval::new(
                Ipv6Addr::from(u128::from(u32::from(start))).into(),
                Ipv6Addr::from(u128::from(u32::from(end))).into(),
            ),
        ],
        (IpAddr::V6(start), IpAddr::V6(end))
            if start.to_ipv4_mapped().is_some() && end.to_ipv4_mapped().is_some() =>
        {
            [None, None]
        }
        (IpAddr::V6(start), IpAddr::V6(end)) if start.is_unspecified() && prefix <= 96 => [
            IpInterval::new(start.into(), end.into()),
            IpInterval::new(Ipv4Addr::UNSPECIFIED.into(), Ipv4Addr::BROADCAST.into()),
        ],
        _ => [IpInterval::new(start, end), None],
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, SocketAddr};
    use std::sync::Arc;

    use super::*;
    use crate::{
        Destination, DomainName, Network, ResolveError, ResolveQuery, Resolver, RouteRule,
        Router, RoutingStrategy,
    };
    use crate::live_rule_set::LiveRuleSet;
    use crate::native::{Condition, NativeRouteAction, NativeRouteRule};

    struct StaticResolver;
    impl Resolver for StaticResolver {
        fn lookup(&self, domain: &DomainName, query: ResolveQuery) -> Result<Vec<IpAddr>, ResolveError> {
            let ip = if domain.as_str() == "cf.test" {
                IpAddr::V4(Ipv4Addr::LOCALHOST)
            } else {
                IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))
            };
            if query.accepts(ip) {
                Ok(vec![ip])
            } else {
                Err(ResolveError::EmptyResponse)
            }
        }
    }

    fn encode_mmdb_ctrl(type_id: u8, len: usize, out: &mut Vec<u8>) {
        if len < 29 {
            out.push((type_id << 5) | u8::try_from(len).expect("len < 29"));
        } else if len < 285 {
            out.push((type_id << 5) | 0x1d);
            out.push(u8::try_from(len - 29).expect("len < 285"));
        } else {
            panic!("test helper supports small payloads only");
        }
    }

    fn encode_mmdb_str(s: &str, out: &mut Vec<u8>) {
        encode_mmdb_ctrl(2, s.len(), out);
        out.extend_from_slice(s.as_bytes());
    }

    fn encode_mmdb_u16(val: u16, out: &mut Vec<u8>) {
        let be = val.to_be_bytes();
        let trimmed = match be {
            [0, 0] => &[][..],
            [0, _] => &be[1..],
            _ => &be[..],
        };
        encode_mmdb_ctrl(5, trimmed.len(), out);
        out.extend_from_slice(trimmed);
    }

    fn encode_mmdb_u32(val: u32, out: &mut Vec<u8>) {
        let be = val.to_be_bytes();
        let first_nz = be.iter().position(|b| *b != 0).unwrap_or(4);
        let trimmed = &be[first_nz..];
        encode_mmdb_ctrl(6, trimmed.len(), out);
        out.extend_from_slice(trimmed);
    }

    fn encode_mmdb_u64(val: u64, out: &mut Vec<u8>) {
        let be = val.to_be_bytes();
        let first_nz = be.iter().position(|b| *b != 0).unwrap_or(8);
        let trimmed = &be[first_nz..];
        // MMDB extended type 9 = uint64 (0 followed by 9 - 7 = 2).
        encode_mmdb_ctrl(0, trimmed.len(), out);
        out.push(2);
        out.extend_from_slice(trimmed);
    }

    fn encode_mmdb_array(items: &[&str], out: &mut Vec<u8>) {
        // MMDB extended type 11 = Array (0 followed by 11 - 7 = 4).
        encode_mmdb_ctrl(0, items.len(), out);
        out.push(4);
        for item in items {
            encode_mmdb_str(item, out);
        }
    }

    enum MmdbVal<'a> {
        Str(&'a str),
        U32(u32),
    }

    fn encode_mmdb_map(entries: &[(&str, MmdbVal<'_>)], out: &mut Vec<u8>) {
        encode_mmdb_ctrl(7, entries.len(), out);
        for (k, v) in entries {
            encode_mmdb_str(k, out);
            match v {
                MmdbVal::Str(s) => encode_mmdb_str(s, out),
                MmdbVal::U32(n) => encode_mmdb_u32(*n, out),
            }
        }
    }

    type MmdbTestRecord<'a> = (Ipv4Addr, u8, &'a [(&'a str, MmdbVal<'a>)]);

    fn build_ipv4_mmdb(database_type: &str, records: &[MmdbTestRecord<'_>]) -> Vec<u8> {
        // Binary trie with 24-bit records. Reserve sentinel 0 = unassigned.
        #[derive(Clone, Copy)]
        enum NodeChild {
            Empty,
            Internal(usize),
            DataOffset(u32),
        }
        let mut data_section = Vec::new();
        let mut entries_with_offset = Vec::new();
        for (addr, prefix, fields) in records {
            let offset = u32::try_from(data_section.len()).expect("small offset");
            encode_mmdb_map(fields, &mut data_section);
            entries_with_offset.push((*addr, *prefix, offset));
        }

        let mut nodes = vec![[NodeChild::Empty, NodeChild::Empty]];
        for (addr, prefix, data_offset) in entries_with_offset {
            let bits = u32::from(addr);
            let mut cur = 0usize;
            for depth in 0..prefix {
                let bit = usize::try_from((bits >> (31 - depth)) & 1).expect("bit 0 or 1");
                if depth + 1 == prefix {
                    nodes[cur][bit] = NodeChild::DataOffset(data_offset);
                } else {
                    match nodes[cur][bit] {
                        NodeChild::Internal(next) => cur = next,
                        NodeChild::Empty | NodeChild::DataOffset(_) => {
                            let next = nodes.len();
                            nodes.push([NodeChild::Empty, NodeChild::Empty]);
                            nodes[cur][bit] = NodeChild::Internal(next);
                            cur = next;
                        }
                    }
                }
            }
        }
        let node_count = u32::try_from(nodes.len()).expect("small node_count");
        let mut buf = Vec::new();
        for pair in &nodes {
            for child in pair {
                let val: u32 = match *child {
                    NodeChild::Empty => node_count,
                    NodeChild::Internal(idx) => u32::try_from(idx).expect("idx"),
                    NodeChild::DataOffset(offset) => node_count + 16 + offset,
                };
                buf.extend_from_slice(&val.to_be_bytes()[1..4]);
            }
        }
        buf.extend_from_slice(&[0u8; 16]);
        buf.extend_from_slice(&data_section);
        buf.extend_from_slice(b"\xab\xcd\xefMaxMind.com");

        // Metadata map (9 keys)
        encode_mmdb_ctrl(7, 9, &mut buf);
        encode_mmdb_str("binary_format_major_version", &mut buf);
        encode_mmdb_u16(2, &mut buf);
        encode_mmdb_str("binary_format_minor_version", &mut buf);
        encode_mmdb_u16(0, &mut buf);
        encode_mmdb_str("build_epoch", &mut buf);
        encode_mmdb_u64(1, &mut buf);
        encode_mmdb_str("database_type", &mut buf);
        encode_mmdb_str(database_type, &mut buf);
        encode_mmdb_str("description", &mut buf);
        encode_mmdb_map(&[("en", MmdbVal::Str("test"))], &mut buf);
        encode_mmdb_str("ip_version", &mut buf);
        encode_mmdb_u16(4, &mut buf);
        encode_mmdb_str("languages", &mut buf);
        encode_mmdb_array(&["en"], &mut buf);
        encode_mmdb_str("node_count", &mut buf);
        encode_mmdb_u32(node_count, &mut buf);
        encode_mmdb_str("record_size", &mut buf);
        encode_mmdb_u16(24, &mut buf);
        buf
    }

    #[test]
    #[allow(
        clippy::too_many_lines,
        reason = "integration test covers GeoLite2 and IPinfo MMDB decoding, sanitization, and leakage gating"
    )]
    fn asn_mmdb_decodes_org_sanitizes_and_gates_leakage_across_routes() {
        let cf_ip = Ipv4Addr::LOCALHOST;
        let other_ip = Ipv4Addr::new(127, 0, 0, 2);
        let geolite_bytes = build_ipv4_mmdb(
            "GeoLite2-ASN",
            &[
                (
                    cf_ip,
                    32,
                    &[
                        ("autonomous_system_number", MmdbVal::U32(13335)),
                        ("autonomous_system_organization", MmdbVal::Str("Cloudflare,\n\t Inc. ")),
                    ],
                ),
                (
                    other_ip,
                    32,
                    &[
                        ("autonomous_system_number", MmdbVal::U32(64512)),
                        ("autonomous_system_organization", MmdbVal::Str("Leaked Org")),
                    ],
                ),
            ],
        );
        maxminddb::Reader::from_source(geolite_bytes.clone()).expect("valid geolite mmdb bytes");
        let db = Arc::new(MmdbDatabase::from_bytes(&geolite_bytes, 1024 * 1024).unwrap());
        let sel_cf = Arc::new(MmdbSelection::new(Arc::clone(&db), "AS13335").unwrap());
        let sel_other = Arc::new(MmdbSelection::new(Arc::clone(&db), "AS64512").unwrap());

        // IPinfo layout (`asn: "AS15169"`, `as_name: "Google LLC"`).
        let ipinfo_bytes = build_ipv4_mmdb(
            "ipinfo generic_asn_free.mmdb",
            &[(
                Ipv4Addr::new(8, 8, 8, 8),
                32,
                &[("asn", MmdbVal::Str("AS15169")), ("as_name", MmdbVal::Str("Google LLC"))],
            )],
        );
        let ipinfo_db = Arc::new(MmdbDatabase::from_bytes(&ipinfo_bytes, 1024 * 1024).unwrap());
        let sel_google = Arc::new(MmdbSelection::new(ipinfo_db, "AS15169").unwrap());

        let cf_live = Arc::new(LiveRuleSet::new_loaded(
            "cf-live",
            Arc::new(Condition::Mmdb(Arc::clone(&sel_cf))),
        ));
        let cf_live_cond = Arc::new(Condition::Live(cf_live));

        let router = Router::new(RoutingStrategy::IpOnDemand, Vec::<RouteRule>::new(), StaticResolver)
            .with_final_outbound("fallback")
            .with_native_rules(vec![
                // Earlier rule partially evaluates sel_other (would record if matched, MUST NOT leak on mismatch)
                // when combined with a mismatching port in `All`.
                NativeRouteRule {
                    when: Some(Condition::All(Box::new([
                        Condition::Mmdb(sel_other),
                        Condition::TargetPort(Box::new([crate::PortRange::single(9999)])),
                    ]))),
                    audit_tag: None,
                    action: NativeRouteAction::Outbound {
                        tag: "never".to_owned(),
                        options: crate::RouteOptions::default(),
                    },
                    ext: crate::RouteRuleExt::Normal,
                },
                // Negated ASN rule MUST NOT populate matched_asn!
                NativeRouteRule {
                    when: Some(Condition::All(Box::new([
                        Condition::Not(Box::new(Condition::Mmdb(Arc::clone(&sel_google)))),
                        Condition::TargetPort(Box::new([crate::PortRange::single(8443)])),
                    ]))),
                    audit_tag: None,
                    action: NativeRouteAction::Outbound {
                        tag: "negated".to_owned(),
                        options: crate::RouteOptions::default(),
                    },
                    ext: crate::RouteRuleExt::Normal,
                },
                // Source ruleSet (srcRuleSet) over LiveRuleSet on ASN match.
                NativeRouteRule {
                    when: Some(Condition::All(Box::new([
                        Condition::SourceRuleSets(Box::new([Arc::clone(&cf_live_cond)])),
                        Condition::TargetPort(Box::new([crate::PortRange::single(443)])),
                    ]))),
                    audit_tag: None,
                    action: NativeRouteAction::Outbound {
                        tag: "src-hit".to_owned(),
                        options: crate::RouteOptions::default(),
                    },
                    ext: crate::RouteRuleExt::Normal,
                },
                // Resolve cf.test domain so subsequent MMDB ASN ruleSet sees 127.0.0.1.
                NativeRouteRule {
                    when: Some(Condition::Domain(Box::new([
                        crate::DomainPattern::full("cf.test").unwrap(),
                    ]))),
                    audit_tag: None,
                    action: NativeRouteAction::Resolve {
                        resolver: None,
                        options: crate::DnsQueryOptions::default(),
                        override_destination: false,
                    },
                    ext: crate::RouteRuleExt::Normal,
                },
                // RuleSet match after DNS resolution on domain `cf.test -> 127.0.0.1`.
                NativeRouteRule {
                    when: Some(Condition::RuleSets(Box::new([cf_live_cond]))),
                    audit_tag: None,
                    action: NativeRouteAction::Outbound {
                        tag: "cf-hit".to_owned(),
                        options: crate::RouteOptions::default(),
                    },
                    ext: crate::RouteRuleExt::Normal,
                },
                // IPinfo direct IP match.
                NativeRouteRule {
                    when: Some(Condition::Mmdb(sel_google)),
                    audit_tag: None,
                    action: NativeRouteAction::Outbound {
                        tag: "google-hit".to_owned(),
                        options: crate::RouteOptions::default(),
                    },
                    ext: crate::RouteRuleExt::Normal,
                },
            ]);

        // 1) Resolved domain -> 127.0.0.1 hits cf-hit with sanitized AS13335 Cloudflare, Inc.
        let cf_domain = Destination::new(
            Network::Tcp,
            crate::Host::Domain(DomainName::from_hostname("cf.test").unwrap()),
            80,
        );
        let d1 = router.pick_route(&cf_domain).unwrap().unwrap();
        assert_eq!(d1.outbound_tag(), "cf-hit");
        assert_eq!(d1.matched_asn(), Some("AS13335 Cloudflare, Inc."));

        // 2) Condition::Not suppression: target 127.0.0.1:8443 matches `negated`, no ASN recorded!
        let neg_dst = Destination::new(Network::Tcp, crate::Host::Ip(IpAddr::V4(cf_ip)), 8443);
        let d2 = router.pick_route(&neg_dst).unwrap().unwrap();
        assert_eq!(d2.outbound_tag(), "negated");
        assert_eq!(d2.matched_asn(), None);

        // 3) Earlier mismatching rule (other_ip on wrong port 80) does NOT leak AS64512 to fallback.
        let other_dst = Destination::new(Network::Tcp, crate::Host::Ip(IpAddr::V4(other_ip)), 80);
        let d3 = router.pick_route(&other_dst).unwrap().unwrap();
        assert_eq!(d3.outbound_tag(), "fallback");
        assert_eq!(d3.matched_asn(), None);

        // 4) srcRuleSet match on source IP captures AS13335 Cloudflare, Inc.
        let src_hit_dst = Destination::new(
            Network::Tcp,
            crate::Host::Ip(IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9))),
            443,
        );
        let d4 = router
            .pick_route_with_source(
                &src_hit_dst,
                &StaticResolver,
                Some(SocketAddr::new(IpAddr::V4(cf_ip), 50000)),
            )
            .unwrap()
            .unwrap();
        assert_eq!(d4.outbound_tag(), "src-hit");
        assert_eq!(d4.matched_asn(), Some("AS13335 Cloudflare, Inc."));

        // 5) IPinfo ASN format -> "AS15169 Google LLC".
        let g_dst = Destination::new(
            Network::Tcp,
            crate::Host::Ip(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))),
            80,
        );
        let d5 = router.pick_route(&g_dst).unwrap().unwrap();
        assert_eq!(d5.outbound_tag(), "google-hit");
        assert_eq!(d5.matched_asn(), Some("AS15169 Google LLC"));
    }
}
