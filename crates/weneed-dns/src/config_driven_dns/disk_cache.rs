// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use aws_lc_rs::digest::{SHA256, digest};
use aws_lc_rs::hmac::{HMAC_SHA256, Key, sign, verify};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use weneed_config_adapter::{NativeDnsHttpMethod, NativeDnsHttpPlan};
use weneed_routing_core::IpPrefix;

use super::wire_records::{self, RecordCacheKey, RecordExchange, RecordQueryFlags, RecordQuestion};
use super::{
    AnswerCache, CacheEntry, CacheKey, CacheQuestion, CacheServerIdentity, DnsQuery, DnsQueryKind,
    EndpointGeneration, FrontendCname, FrontendDnsMetadata, FrontendDnsSource, LookupFailure,
    PreparedDnsTransport, QueryFamily, ResponseEdns, state_store,
};

const MAGIC: &[u8] = b"WNDNS\x02";
const MAC_SIZE: usize = 32;
const MAX_FILE_BYTES: usize = 32 * 1024 * 1024;
const CACHE_FILE: &str = "dns-cache-v1";
const KEY_FILE: &str = "dns-cache.key";

#[derive(Clone, Debug, Eq, PartialEq)]
enum ResolverStampKind {
    Literal {
        transport: PreparedDnsTransport,
        endpoint: SocketAddr,
    },
    Domain {
        server_index: usize,
        transport: PreparedDnsTransport,
    },
    Unix {
        transport: PreparedDnsTransport,
        identity_digest: [u8; 32],
    },
    Dynamic {
        tag: Box<str>,
        identity_digest: [u8; 32],
    },
}

pub(super) struct ResolverStamp {
    stamp: [u8; 32],
    key_material: Option<Vec<u8>>,
    kind: ResolverStampKind,
    policy_id: u32,
    authenticated: bool,
    requires_live_peer_reverify: bool,
}

impl ResolverStamp {
    pub(super) fn new(
        tag: &str,
        endpoint: SocketAddr,
        transport: PreparedDnsTransport,
        retries: u16,
        idle: Option<Duration>,
        policy_id: u32,
    ) -> Self {
        let mut input = b"weneed/dns/literal/1\0".to_vec();
        input.extend_from_slice(&(tag.len() as u64).to_be_bytes());
        input.extend_from_slice(tag.as_bytes());
        input.push(transport_wire_code(transport));
        put_ip(&mut input, endpoint.ip());
        input.extend_from_slice(&endpoint.port().to_be_bytes());
        input.extend_from_slice(&retries.to_be_bytes());
        let idle = idle.map_or(0, |timeout| timeout.as_nanos());
        input.extend_from_slice(&idle.to_be_bytes());
        let stamp = copy_32(digest(&SHA256, &input).as_ref());
        Self {
            stamp,
            key_material: None,
            kind: ResolverStampKind::Literal {
                transport,
                endpoint,
            },
            policy_id,
            authenticated: false,
            requires_live_peer_reverify: false,
        }
    }

    pub(super) fn http(
        tag: &str,
        endpoint: SocketAddr,
        plan: &NativeDnsHttpPlan,
        h2c: bool,
        policy_id: u32,
    ) -> Self {
        let mut material = b"weneed/dns/cleartext-http/1\0".to_vec();
        put_identity(&mut material, tag.as_bytes());
        put_ip(&mut material, endpoint.ip());
        material.extend_from_slice(&endpoint.port().to_be_bytes());
        material.extend_from_slice(&[
            u8::from(h2c),
            u8::from(plan.method == NativeDnsHttpMethod::Get),
            u8::from(plan.padding),
        ]);
        material.extend_from_slice(&plan.retries.to_be_bytes());
        put_identity(&mut material, plan.authority.as_bytes());
        put_identity(&mut material, plan.path.as_bytes());
        material.extend_from_slice(&(plan.headers.len() as u64).to_be_bytes());
        for (name, values) in &plan.headers {
            put_identity(&mut material, name.as_bytes());
            material.extend_from_slice(&(values.len() as u64).to_be_bytes());
            for value in values {
                put_identity(&mut material, value.as_bytes());
            }
        }
        Self {
            stamp: [0; 32],
            key_material: Some(material),
            kind: ResolverStampKind::Literal {
                transport: PreparedDnsTransport::DohLocal,
                endpoint,
            },
            policy_id,
            authenticated: false,
            requires_live_peer_reverify: false,
        }
    }

    pub(super) fn domain(
        tag: &str,
        server_index: usize,
        transport: PreparedDnsTransport,
        resolver_digest: [u8; 32],
        policy_id: u32,
        authenticated: bool,
    ) -> Self {
        let mut material = b"weneed/dns/domain/1\0".to_vec();
        put_identity(&mut material, tag.as_bytes());
        material.push(transport_wire_code(transport));
        material.extend_from_slice(&resolver_digest);
        Self {
            stamp: [0; 32],
            key_material: Some(material),
            kind: ResolverStampKind::Domain {
                server_index,
                transport,
            },
            policy_id,
            authenticated,
            requires_live_peer_reverify: false,
        }
    }

    pub(super) fn unix(
        tag: &str,
        transport: PreparedDnsTransport,
        identity_digest: [u8; 32],
        policy_id: u32,
        requires_live_peer_reverify: bool,
    ) -> Self {
        let mut material = b"weneed/dns/unix/1\0".to_vec();
        put_identity(&mut material, tag.as_bytes());
        material.push(transport_wire_code(transport));
        material.push(u8::from(requires_live_peer_reverify));
        material.extend_from_slice(&identity_digest);
        // Fail-closed across restarts: trustedPeer entries stay AD = 0 on disk
        // restore until current boot's live socket ACL & peer_cred verify.
        // Encrypted TLS Unix resolvers still invoke `.encrypted(...)` afterward.
        let authenticated = false;
        Self {
            stamp: [0; 32],
            key_material: Some(material),
            kind: ResolverStampKind::Unix {
                transport,
                identity_digest,
            },
            policy_id,
            authenticated,
            requires_live_peer_reverify,
        }
    }

    pub(super) fn dynamic(tag: &str, identity_digest: [u8; 32], policy_id: u32) -> Self {
        let mut material = b"weneed/dns/dynamic/1\0".to_vec();
        put_identity(&mut material, tag.as_bytes());
        material.extend_from_slice(&identity_digest);
        Self {
            stamp: [0; 32],
            key_material: Some(material),
            kind: ResolverStampKind::Dynamic {
                tag: Box::from(tag),
                identity_digest,
            },
            policy_id,
            authenticated: false,
            requires_live_peer_reverify: false,
        }
    }

    pub(super) fn encrypted(
        mut self,
        tls: [u8; 32],
        transport: PreparedDnsTransport,
        padding: bool,
        authenticated: bool,
    ) -> Self {
        let transport_code = transport_wire_code(transport);
        let base = self
            .key_material
            .take()
            .unwrap_or_else(|| self.stamp.to_vec());
        let mut material = b"weneed/dns/authenticated/1\0".to_vec();
        put_identity(&mut material, &base);
        material.extend_from_slice(&[transport_code, u8::from(padding), u8::from(authenticated)]);
        material.extend_from_slice(&tls);
        self.key_material = Some(material);
        match &mut self.kind {
            ResolverStampKind::Literal { transport: t, .. }
            | ResolverStampKind::Domain { transport: t, .. }
            | ResolverStampKind::Unix { transport: t, .. } => *t = transport,
            ResolverStampKind::Dynamic { .. } => {}
        }
        self.authenticated = authenticated;
        self
    }

    #[cfg(test)]
    pub(super) const fn is_authenticated(&self) -> bool {
        self.authenticated
    }

    fn matches(&self, key: &CacheKey) -> bool {
        if self.policy_id != key.policy_id {
            return false;
        }
        let inner = unwrap_no_opt(&key.server);
        match (&self.kind, inner) {
            (
                ResolverStampKind::Literal {
                    transport: st,
                    endpoint: se,
                },
                CacheServerIdentity::Literal {
                    transport,
                    endpoint,
                },
            ) => st == transport && se == endpoint,
            (
                ResolverStampKind::Domain {
                    server_index: si,
                    transport: st,
                },
                CacheServerIdentity::Domain {
                    server_index,
                    transport,
                    ..
                },
            ) => si == server_index && st == transport,
            (
                ResolverStampKind::Domain { server_index: si, .. },
                CacheServerIdentity::Doh { execution },
            ) => *si == execution.server_index,
            (
                ResolverStampKind::Unix {
                    transport: st,
                    identity_digest: sd,
                },
                CacheServerIdentity::Unix {
                    transport,
                    identity_digest,
                    ..
                },
            ) => st == transport && sd == identity_digest,
            (
                ResolverStampKind::Dynamic {
                    tag: st,
                    identity_digest: sd,
                },
                CacheServerIdentity::Dynamic {
                    tag,
                    identity_digest,
                    ..
                },
            ) => st == tag && sd == identity_digest,
            _ => false,
        }
    }
}

const fn transport_wire_code(transport: PreparedDnsTransport) -> u8 {
    match transport {
        PreparedDnsTransport::Classic => 1,
        PreparedDnsTransport::TcpLocal => 2,
        PreparedDnsTransport::TcpRemote => 3,
        PreparedDnsTransport::DohLocal => 4,
        PreparedDnsTransport::DohRemote => 5,
        #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
        PreparedDnsTransport::Doq => 6,
        #[cfg(feature = "transport-xhttp-h3")]
        PreparedDnsTransport::Doh3 => 7,
    }
}

fn unwrap_no_opt(mut server: &CacheServerIdentity) -> &CacheServerIdentity {
    while let CacheServerIdentity::NoOpt(inner) = server {
        server = inner;
    }
    server
}

pub(super) struct DiskCache {
    directory: PathBuf,
    key: Key,
    resolvers: Vec<ResolverStamp>,
}

impl DiskCache {
    pub(super) fn open(
        directory: &Path,
        mut resolvers: Vec<ResolverStamp>,
    ) -> io::Result<Option<Self>> {
        if resolvers.is_empty() {
            return Ok(None);
        }
        let path = directory.join(KEY_FILE);
        let key = if let Some(bytes) = read_private(&path, MAC_SIZE)? {
            <[u8; MAC_SIZE]>::try_from(bytes).map_err(|_| invalid_state())?
        } else {
            let key = random_bytes::<MAC_SIZE>()?;
            let mut file = create_private(&path)?;
            file.write_all(&key)?;
            file.sync_all()?;
            key
        };
        let key = Key::new(HMAC_SHA256, &key);
        for resolver in &mut resolvers {
            if let Some(material) = resolver.key_material.take() {
                resolver.stamp = sign(&key, &material)
                    .as_ref()
                    .try_into()
                    .map_err(|_| invalid_state())?;
            }
        }
        Ok(Some(Self {
            directory: directory.to_owned(),
            key,
            resolvers,
        }))
    }

    pub(super) fn restore(&self, cache: &mut AnswerCache, scope: crate::ResolverScope) {
        let Ok(Some(snapshot)) = read_private(&self.directory.join(CACHE_FILE), MAX_FILE_BYTES)
        else {
            return;
        };
        let Some((body, tag)) = snapshot.split_at_checked(snapshot.len().saturating_sub(MAC_SIZE))
        else {
            return;
        };
        if verify(&self.key, body, tag).is_err() {
            return;
        }
        let Some(mut input) = body.strip_prefix(MAGIC).map(Input) else {
            return;
        };
        let (Some(saved), Some(wall)) = (input.u64(), wall_millis()) else {
            return;
        };
        let Some(ms) = wall.checked_sub(saved) else {
            return;
        };
        let elapsed = Duration::from_millis(ms);
        let now = Instant::now();
        while let Some(bytes) = input.block() {
            if let Some((key, entry)) = self.decode(bytes, wall, now, elapsed, scope) {
                cache.insert_entry(key, entry, now);
            }
        }
    }

    pub(super) fn save(&self, cache: &AnswerCache, scope: crate::ResolverScope) -> io::Result<()> {
        let now = Instant::now();
        let wall = wall_millis().ok_or_else(invalid_state)?;
        let mut entries = Vec::new();
        let mut size = MAGIC.len() + 8 + MAC_SIZE;
        for key in cache.order.iter().rev() {
            if key
                .resolver_scope
                .is_some_and(|entry_scope| entry_scope != scope)
            {
                continue;
            }
            let Some(resolver) = self.resolvers.iter().find(|resolver| resolver.matches(key))
            else {
                continue;
            };
            let Some(entry) = cache.entries.get(key) else {
                continue;
            };
            let Some(encoded) = encode_entry(key, entry, resolver, now, wall) else {
                continue;
            };
            if size + 4 + encoded.len() > MAX_FILE_BYTES {
                break;
            }
            size += 4 + encoded.len();
            entries.push(encoded);
        }
        let mut body = Vec::with_capacity(size);
        body.extend_from_slice(MAGIC);
        body.extend_from_slice(&wall.to_be_bytes());
        for entry in entries.into_iter().rev() {
            put_block(&mut body, &entry).ok_or_else(invalid_state)?;
        }
        let tag = sign(&self.key, &body);
        body.extend_from_slice(tag.as_ref());
        replace_private(&self.directory, &body)
    }

    fn decode(
        &self,
        bytes: &[u8],
        wall: u64,
        now: Instant,
        elapsed: Duration,
        scope: crate::ResolverScope,
    ) -> Option<(CacheKey, CacheEntry)> {
        let mut input = Input(bytes);
        let stamp = input.fixed::<32>()?;
        let resolver = self
            .resolvers
            .iter()
            .find(|resolver| resolver.stamp == stamp)?;
        let edns_no_opt = input.boolean()?;
        let resolver_scope = input.boolean()?.then_some(scope);
        let expiry = input.u64()?.checked_sub(wall)?;
        let expires = now.checked_add(Duration::from_millis(expiry))?;
        let domain = input.text()?;
        let stored_endpoint = if input.boolean()? {
            Some(SocketAddr::new(input.ip()?, input.u16()?))
        } else {
            None
        };
        let (question, result, mut records, cnames) =
            decode_entry_payload(&mut input, domain, resolver, elapsed)?;
        if !input.0.is_empty() {
            return None;
        }
        if resolver.requires_live_peer_reverify
            && let Some(rec) = records.as_mut()
        {
            Arc::make_mut(rec).clear_authenticated_data();
        }
        let server = build_cache_server_identity(&resolver.kind, stored_endpoint, edns_no_opt)?;
        let key = CacheKey {
            domain: domain.into(),
            question,
            policy_id: resolver.policy_id,
            resolver_scope,
            server,
        };
        let fallback_server = match &resolver.kind {
            ResolverStampKind::Literal { endpoint, .. } => Some(*endpoint),
            _ => None,
        };
        let metadata = FrontendDnsMetadata {
            records,
            cnames,
            source: FrontendDnsSource::Upstream,
            server: stored_endpoint.or(fallback_server),
            ..FrontendDnsMetadata::default()
        };
        Some((
            key,
            CacheEntry {
                result,
                expires,
                metadata,
            },
        ))
    }
}

type DecodedPayload = (
    CacheQuestion,
    Addresses,
    Option<Arc<wire_records::RecordResponse>>,
    Vec<FrontendCname>,
);

fn decode_entry_payload(
    input: &mut Input<'_>,
    domain: &str,
    resolver: &ResolverStamp,
    elapsed: Duration,
) -> Option<DecodedPayload> {
    match input.byte()? {
        flag @ (0 | 1) => {
            let family = if flag == 0 {
                QueryFamily::Ipv4
            } else {
                QueryFamily::Ipv6
            };
            let (result, cnames) = decode_addresses(input, family)?;
            Some((CacheQuestion::Address(family), result, None, cnames))
        }
        2 => {
            let question = decode_question(input, domain)?;
            let message = input.block()?;
            let query = DnsQuery {
                id: 0,
                kind: DnsQueryKind::Record(question.clone()),
                domain: domain.to_owned(),
                bytes: Vec::new(),
            };
            let RecordExchange::Complete(mut records) =
                wire_records::parse(message, &query, &question, ResponseEdns::Allowed).ok()?
            else {
                return None;
            };
            if !matches!(records.rcode, 0 | 3) {
                return None;
            }
            if resolver.authenticated && !resolver.requires_live_peer_reverify {
                records.authenticated_by_transport();
            } else {
                records.clear_authenticated_data();
            }
            records.set_http_age(elapsed);
            let addresses = std::mem::take(&mut records.addresses).into_boxed_slice();
            Some((
                CacheQuestion::Record(question.cache_key()),
                Ok(addresses),
                Some(Arc::new(records)),
                Vec::new(),
            ))
        }
        _ => None,
    }
}

fn build_cache_server_identity(
    kind: &ResolverStampKind,
    stored_endpoint: Option<SocketAddr>,
    edns_no_opt: bool,
) -> Option<CacheServerIdentity> {
    let base_server = match kind {
        ResolverStampKind::Literal {
            transport,
            endpoint,
        } => CacheServerIdentity::Literal {
            transport: *transport,
            endpoint: *endpoint,
        },
        ResolverStampKind::Domain {
            server_index,
            transport,
        } => CacheServerIdentity::Domain {
            transport: *transport,
            server_index: *server_index,
            endpoint: stored_endpoint?,
            generation: EndpointGeneration::IMMUTABLE,
            remote_binding: None,
        },
        ResolverStampKind::Unix {
            transport,
            identity_digest,
        } => CacheServerIdentity::Unix {
            transport: *transport,
            identity_digest: *identity_digest,
            generation: 0,
        },
        ResolverStampKind::Dynamic {
            tag,
            identity_digest,
        } => CacheServerIdentity::Dynamic {
            tag: tag.clone(),
            identity_digest: *identity_digest,
            generation: 0,
        },
    };
    Some(if edns_no_opt {
        CacheServerIdentity::NoOpt(Box::new(base_server))
    } else {
        base_server
    })
}

fn encode_entry(
    key: &CacheKey,
    entry: &CacheEntry,
    resolver: &ResolverStamp,
    now: Instant,
    wall: u64,
) -> Option<Vec<u8>> {
    let remaining = u64::try_from(entry.expires.checked_duration_since(now)?.as_millis()).ok()?;
    if remaining == 0 {
        return None;
    }
    let edns_no_opt = matches!(key.server, CacheServerIdentity::NoOpt(_));
    let mut output = Vec::new();
    output.extend_from_slice(&resolver.stamp);
    output.push(u8::from(edns_no_opt));
    output.push(u8::from(key.resolver_scope.is_some()));
    output.extend_from_slice(&wall.checked_add(remaining)?.to_be_bytes());
    put_block(&mut output, key.domain.as_bytes())?;
    let endpoint_to_store = match unwrap_no_opt(&key.server) {
        CacheServerIdentity::Domain { endpoint, .. } => Some(*endpoint),
        _ => entry.metadata.server,
    };
    output.push(u8::from(endpoint_to_store.is_some()));
    if let Some(ep) = endpoint_to_store {
        put_ip(&mut output, ep.ip());
        output.extend_from_slice(&ep.port().to_be_bytes());
    }
    match key.question {
        CacheQuestion::Address(family) => {
            output.push(match family {
                QueryFamily::Ipv4 => 0,
                QueryFamily::Ipv6 => 1,
            });
            encode_addresses(&mut output, entry)?;
        }
        CacheQuestion::Record(typed) => {
            output.push(2);
            let question = make_question(typed, &key.domain)?;
            encode_question(&mut output, typed);
            let wire = entry
                .metadata
                .records
                .as_ref()?
                .snapshot_wire(&question, now)?;
            put_block(&mut output, &wire)?;
        }
    }
    Some(output)
}

fn make_question(key: RecordCacheKey, name: &str) -> Option<RecordQuestion> {
    let mut labels = Vec::new();
    crate::tun_dns::write_name(&mut labels, name)?;
    Some(RecordQuestion {
        name: labels.into(),
        kind: key.kind,
        class: key.class,
        recursion_desired: key.flags.contains(RecordQueryFlags::RECURSION_DESIRED),
        checking_disabled: key.flags.contains(RecordQueryFlags::CHECKING_DISABLED),
        authentic_data_requested: key
            .flags
            .contains(RecordQueryFlags::AUTHENTIC_DATA_REQUESTED),
        edns: key.flags.contains(RecordQueryFlags::EDNS),
        dnssec_ok: key.flags.contains(RecordQueryFlags::DNSSEC_OK),
        client_subnet: key.client_subnet,
        non_simple: false,
        edns_options: None,
    })
}

fn encode_question(bytes: &mut Vec<u8>, key: RecordCacheKey) {
    bytes.extend_from_slice(&key.kind.to_be_bytes());
    bytes.extend_from_slice(&key.class.to_be_bytes());
    for mask in [
        RecordQueryFlags::RECURSION_DESIRED,
        RecordQueryFlags::CHECKING_DISABLED,
        RecordQueryFlags::AUTHENTIC_DATA_REQUESTED,
        RecordQueryFlags::EDNS,
        RecordQueryFlags::DNSSEC_OK,
    ] {
        bytes.push(u8::from(key.flags.contains(mask)));
    }
    bytes.push(u8::from(key.client_subnet.is_some()));
    if let Some(subnet) = key.client_subnet {
        bytes.push(subnet.prefix_len());
        put_ip(bytes, subnet.network());
    }
}

fn decode_question(input: &mut Input<'_>, name: &str) -> Option<RecordQuestion> {
    let kind = input.u16()?;
    let class = input.u16()?;
    let flags = RecordQueryFlags::empty()
        .with(RecordQueryFlags::RECURSION_DESIRED, input.boolean()?)
        .with(RecordQueryFlags::CHECKING_DISABLED, input.boolean()?)
        .with(RecordQueryFlags::AUTHENTIC_DATA_REQUESTED, input.boolean()?)
        .with(RecordQueryFlags::EDNS, input.boolean()?)
        .with(RecordQueryFlags::DNSSEC_OK, input.boolean()?);
    let typed = RecordCacheKey {
        kind,
        class,
        flags,
        client_subnet: if input.boolean()? {
            let prefix = input.byte()?;
            let address = input.ip()?;
            Some(IpPrefix::new(address, prefix).ok()?)
        } else {
            None
        },
    };
    make_question(typed, name)
}

fn encode_addresses(output: &mut Vec<u8>, entry: &CacheEntry) -> Option<()> {
    match &entry.result {
        Ok(addresses) => {
            output.extend_from_slice(&[0, u8::try_from(addresses.len()).ok()?]);
            for address in addresses {
                put_ip(output, *address);
            }
        }
        Err(LookupFailure::ResponseCode(3)) => output.push(3),
        Err(LookupFailure::EmptyResponse) => output.push(1),
        Err(_) => return None,
    }
    output.push(u8::try_from(entry.metadata.cnames.len()).ok()?);
    for cname in &entry.metadata.cnames {
        put_block(output, cname.owner.as_bytes())?;
        put_block(output, cname.target.as_bytes())?;
        output.extend_from_slice(&cname.ttl.to_be_bytes());
    }
    Some(())
}

type Addresses = Result<Box<[IpAddr]>, LookupFailure>;

fn decode_addresses(
    input: &mut Input<'_>,
    family: QueryFamily,
) -> Option<(Addresses, Vec<FrontendCname>)> {
    let result = match input.byte()? {
        0 => {
            let count = input.byte()?;
            let addresses = (0..count)
                .map(|_| input.ip().filter(|ip| family.accepts(*ip)))
                .collect::<Option<Vec<_>>>()?;
            if addresses.is_empty() {
                return None;
            }
            Ok(addresses.into_boxed_slice())
        }
        3 => Err(LookupFailure::ResponseCode(3)),
        1 => Err(LookupFailure::EmptyResponse),
        _ => return None,
    };
    let count = input.byte()?;
    let cnames = (0..count)
        .map(|_| {
            Some(FrontendCname {
                owner: input.text()?.to_owned(),
                target: input.text()?.to_owned(),
                ttl: input.u32()?,
            })
        })
        .collect::<Option<Vec<_>>>()?;
    Some((result, cnames))
}

struct Input<'a>(&'a [u8]);

impl<'a> Input<'a> {
    fn fixed<const N: usize>(&mut self) -> Option<[u8; N]> {
        let (value, rest) = self.0.split_first_chunk::<N>()?;
        self.0 = rest;
        Some(*value)
    }

    fn byte(&mut self) -> Option<u8> {
        let [byte] = self.fixed::<1>()?;
        Some(byte)
    }

    fn boolean(&mut self) -> Option<bool> {
        match self.byte()? {
            0 => Some(false),
            1 => Some(true),
            _ => None,
        }
    }

    fn u16(&mut self) -> Option<u16> {
        self.fixed().map(u16::from_be_bytes)
    }

    fn u32(&mut self) -> Option<u32> {
        self.fixed().map(u32::from_be_bytes)
    }

    fn u64(&mut self) -> Option<u64> {
        self.fixed().map(u64::from_be_bytes)
    }

    fn block(&mut self) -> Option<&'a [u8]> {
        let size = usize::try_from(self.u32()?).ok()?;
        let (value, rest) = self.0.split_at_checked(size)?;
        self.0 = rest;
        Some(value)
    }

    fn text(&mut self) -> Option<&'a str> {
        std::str::from_utf8(self.block()?).ok()
    }

    fn ip(&mut self) -> Option<IpAddr> {
        match self.byte()? {
            4 => Some(Ipv4Addr::from(self.fixed::<4>()?).into()),
            6 => Some(Ipv6Addr::from(self.fixed::<16>()?).into()),
            _ => None,
        }
    }
}

fn copy_32(bytes: &[u8]) -> [u8; 32] {
    let mut out = [0_u8; 32];
    for (dst, &src) in out.iter_mut().zip(bytes) {
        *dst = src;
    }
    out
}

fn put_block(out: &mut Vec<u8>, data: &[u8]) -> Option<()> {
    out.extend_from_slice(&u32::try_from(data.len()).ok()?.to_be_bytes());
    out.extend_from_slice(data);
    Some(())
}

fn put_identity(out: &mut Vec<u8>, data: &[u8]) {
    out.extend_from_slice(&(data.len() as u64).to_be_bytes());
    out.extend_from_slice(data);
}

fn put_ip(out: &mut Vec<u8>, address: IpAddr) {
    match address {
        IpAddr::V4(address) => {
            out.push(4);
            out.extend_from_slice(&address.octets());
        }
        IpAddr::V6(address) => {
            out.push(6);
            out.extend_from_slice(&address.octets());
        }
    }
}

fn wall_millis() -> Option<u64> {
    u64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()?
            .as_millis(),
    )
    .ok()
}

fn invalid_state() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid Core DNS state")
}

fn random_bytes<const N: usize>() -> io::Result<[u8; N]> {
    let mut bytes = [0; N];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| io::Error::other("OS randomness unavailable"))?;
    Ok(bytes)
}

fn read_private(path: &Path, maximum: usize) -> io::Result<Option<Vec<u8>>> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_file() && !state_store::redirected(&metadata) => {}
        Ok(_) => return Err(invalid_state()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    }
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt as _;
        const OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        options.custom_flags(OPEN_REPARSE_POINT);
    }
    let file = options.open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || state_store::redirected(&metadata) || metadata.len() > maximum as u64
    {
        return Err(invalid_state());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        if metadata.permissions().mode() & 0o077 != 0 {
            return Err(invalid_state());
        }
    }
    let mut bytes = Vec::new();
    file.take(maximum as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > maximum {
        return Err(invalid_state());
    }
    Ok(Some(bytes))
}

fn create_private(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    options.open(path)
}

fn replace_private(directory: &Path, bytes: &[u8]) -> io::Result<()> {
    let nonce = u64::from_be_bytes(random_bytes()?);
    let temporary = directory.join(format!("dns-cache-{nonce:016x}.tmp"));
    let mut file = create_private(&temporary)?;
    let result = file.write_all(bytes).and_then(|()| file.sync_all());
    drop(file);
    let result = result.and_then(|()| fs::rename(&temporary, directory.join(CACHE_FILE)));
    if result.is_err() {
        let _ = fs::remove_file(temporary);
    }
    result
}
