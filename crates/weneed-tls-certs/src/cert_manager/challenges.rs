// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use rustls::ServerConfig;
use rustls::pki_types::CertificateDer;
use rustls::sign::CertifiedKey;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use weneed_reality_server_flight::CancellationToken;

use crate::live_reload::{CertProviderBackend, LiveServerCertResolver};
use crate::raw_tls_config::{ServerTlsEndpoint, cert_matches_server_name_or_ip};
use crate::simple_tls::serve_standalone_alpn01_connection;

use super::local_ca::LocalCaProviderState;
use super::store::DynamicCertSlot;

// ---------- Challenge Registries and Serialization ----------

pub(super) fn normalize_http01_host(raw: &str) -> Option<String> {
    let t = raw.trim();
    if t.is_empty() {
        return None;
    }
    if let Some(after_open) = t.strip_prefix('[') {
        let (inside, rest) = after_open.split_once(']')?;
        if !rest.is_empty() {
            let port_str = rest.strip_prefix(':')?;
            if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
        }
        let ip: IpAddr = inside.parse().ok()?;
        return Some(ip.to_canonical().to_string());
    }
    if let Ok(ip) = t.parse::<IpAddr>() {
        return Some(ip.to_canonical().to_string());
    }
    let host_part = if let Some((h, port_str)) = t.rsplit_once(':') {
        if !port_str.is_empty() && port_str.bytes().all(|b| b.is_ascii_digit()) && !h.contains(':')
        {
            h
        } else {
            return None;
        }
    } else {
        t
    };
    let trimmed = host_part.trim_end_matches('.');
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Some(ip.to_canonical().to_string());
    }
    Some(trimmed.to_ascii_lowercase())
}

#[derive(Default)]
pub struct Http01ChallengeRegistry {
    tokens: RwLock<HashMap<(String, String), String>>,
}

impl Http01ChallengeRegistry {
    pub(super) fn insert(&self, token: String, expected_host_norm: String, key_auth: String) {
        self.tokens
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert((token, expected_host_norm), key_auth);
    }

    pub(super) fn remove(&self, token: &str, expected_host_norm: &str) {
        self.tokens
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&(token.to_owned(), expected_host_norm.to_owned()));
    }

    pub(super) fn get(&self, token: &str, request_host_raw: Option<&str>) -> Option<String> {
        let host_norm = request_host_raw.and_then(normalize_http01_host)?;
        self.tokens
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&(token.to_owned(), host_norm))
            .cloned()
    }
}

#[derive(Clone)]
pub struct ActiveAlpn01Challenge {
    pub provider_tag: Box<str>,
    pub challenge_sni_lower: String,
    pub ip_identifier: Option<IpAddr>,
    pub server_config: Arc<ServerConfig>,
}

type AlpnSlotLocks = HashMap<(String, String), Arc<tokio::sync::Mutex<()>>>;

pub struct TlsAlpn01Coordinator {
    active: RwLock<Vec<ActiveAlpn01Challenge>>,
    /// Serialization mutexes keyed by `(listener_key, challenge_sni)`.
    slot_locks: Mutex<AlpnSlotLocks>,
}

impl Default for TlsAlpn01Coordinator {
    fn default() -> Self {
        Self {
            active: RwLock::new(Vec::new()),
            slot_locks: Mutex::new(HashMap::new()),
        }
    }
}

impl TlsAlpn01Coordinator {
    pub fn mutex_for(&self, listener_key: &str, challenge_sni: &str) -> Arc<tokio::sync::Mutex<()>> {
        let key = (listener_key.to_owned(), challenge_sni.to_ascii_lowercase());
        let mut map = self
            .slot_locks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Arc::clone(map.entry(key).or_insert_with(|| Arc::new(tokio::sync::Mutex::new(()))))
    }

    pub fn install(&self, entry: ActiveAlpn01Challenge) {
        self.active
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(entry);
    }

    pub(super) fn remove(&self, provider_tag: &str, challenge_sni_lower: &str) {
        self.active
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retain(|e| {
                !(e.provider_tag.as_ref() == provider_tag
                    && e.challenge_sni_lower == challenge_sni_lower)
            });
    }

    pub fn find_matching(
        &self,
        inplace_tags: &[Box<str>],
        sni: Option<&str>,
        local_ip: Option<IpAddr>,
    ) -> Option<Arc<ServerConfig>> {
        if inplace_tags.is_empty() {
            return None;
        }
        let guard = self
            .active
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let sni_norm = sni.map(|s| s.trim().trim_end_matches('.').to_ascii_lowercase());
        for item in guard.iter() {
            if !inplace_tags.iter().any(|t| t.as_ref() == item.provider_tag.as_ref()) {
                continue;
            }
            if let Some(ref host) = sni_norm {
                if item.challenge_sni_lower == *host
                    || item
                        .ip_identifier
                        .is_some_and(|ip| ip.to_canonical().to_string() == *host)
                {
                    return Some(Arc::clone(&item.server_config));
                }
            } else if let (Some(item_ip), Some(loc)) = (item.ip_identifier, local_ip)
                && item_ip.to_canonical() == loc.to_canonical()
            {
                return Some(Arc::clone(&item.server_config));
            }
        }
        None
    }
}

// ---------- CertificateProviderRegistry ----------

pub enum ProviderBackendEntry {
    Static(Arc<LiveServerCertResolver>),
    LocalCa(Arc<LocalCaProviderState>),
    Dynamic(Arc<DynamicCertSlot>),
}

pub struct CertificateProviderRegistry {
    pub providers: HashMap<Box<str>, ProviderBackendEntry>,
    pub http01: Arc<Http01ChallengeRegistry>,
    pub alpn01: Arc<TlsAlpn01Coordinator>,
}

impl std::fmt::Debug for CertificateProviderRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CertificateProviderRegistry")
            .field("provider_count", &self.providers.len())
            .finish_non_exhaustive()
    }
}

impl CertProviderBackend for CertificateProviderRegistry {
    fn resolve_provider(
        &self,
        tag: &str,
        sni: Option<&str>,
        peer_ip: Option<IpAddr>,
        local_ip: Option<IpAddr>,
    ) -> Option<Arc<CertifiedKey>> {
        match self.providers.get(tag)? {
            ProviderBackendEntry::Static(resolver) => {
                let ck = resolver.current_certified_key();
                let leaf = ck.cert.first()?;
                if cert_matches_server_name_or_ip(leaf.as_ref(), sni, local_ip) {
                    Some(ck)
                } else {
                    None
                }
            }
            ProviderBackendEntry::LocalCa(ca) => ca.resolve(sni, peer_ip, local_ip),
            ProviderBackendEntry::Dynamic(slot) => {
                let ck = slot.current()?;
                let leaf = ck.cert.first()?;
                if cert_matches_server_name_or_ip(leaf.as_ref(), sni, local_ip) {
                    Some(ck)
                } else {
                    None
                }
            }
        }
    }

    fn fallback_provider(&self, tag: &str, _peer_ip: Option<IpAddr>) -> Option<Arc<CertifiedKey>> {
        match self.providers.get(tag)? {
            ProviderBackendEntry::Static(resolver) => Some(resolver.current_certified_key()),
            ProviderBackendEntry::LocalCa(_) => None,
            ProviderBackendEntry::Dynamic(slot) => slot.current(),
        }
    }

    fn provider_current_leaf(&self, tag: &str) -> Option<CertificateDer<'static>> {
        match self.providers.get(tag)? {
            ProviderBackendEntry::Static(resolver) => resolver.current_leaf_der(),
            ProviderBackendEntry::LocalCa(_) => None,
            ProviderBackendEntry::Dynamic(slot) => slot.current().and_then(|c| c.cert.first().cloned()),
        }
    }

    fn provider_matches_sni_or_local_ip(
        &self,
        tag: &str,
        sni: Option<&str>,
        local_ip: Option<IpAddr>,
    ) -> bool {
        match self.providers.get(tag) {
            Some(ProviderBackendEntry::Static(resolver)) => resolver
                .current_leaf_der()
                .is_some_and(|leaf| cert_matches_server_name_or_ip(leaf.as_ref(), sni, local_ip)),
            Some(ProviderBackendEntry::LocalCa(ca)) => ca.resolve_target(sni).is_some(),
            Some(ProviderBackendEntry::Dynamic(slot)) => slot
                .current()
                .and_then(|ck| ck.cert.first().cloned())
                .is_some_and(|leaf| cert_matches_server_name_or_ip(leaf.as_ref(), sni, local_ip)),
            None => false,
        }
    }

    fn resolve_alpn01_challenge(
        &self,
        inplace_tags: &[Box<str>],
        sni: Option<&str>,
        local_ip: Option<IpAddr>,
        _listener_addr: Option<SocketAddr>,
    ) -> Option<(Arc<ServerConfig>, Box<dyn std::any::Any + Send + Sync>)> {
        let cfg = self.alpn01.find_matching(inplace_tags, sni, local_ip)?;
        Some((cfg, Box::new(())))
    }

    fn is_local_ca_provider(&self, tag: &str) -> bool {
        matches!(self.providers.get(tag), Some(ProviderBackendEntry::LocalCa(_)))
    }

    fn resolve_provider_ranked(
        &self,
        tag: &str,
        sni: Option<&str>,
        peer_ip: Option<IpAddr>,
        local_ip: Option<IpAddr>,
    ) -> Option<(crate::raw_tls_config::CertMatchRank, Arc<CertifiedKey>)> {
        let match_local_ip = if sni.is_some() { None } else { local_ip };
        match self.providers.get(tag)? {
            ProviderBackendEntry::Static(resolver) => {
                let ck = resolver.current_certified_key();
                let leaf = ck.cert.first()?;
                let rank = crate::raw_tls_config::cert_match_rank(
                    leaf.as_ref(),
                    sni,
                    match_local_ip,
                )?;
                Some((rank, ck))
            }
            ProviderBackendEntry::LocalCa(ca) => ca
                .resolve(sni, peer_ip, local_ip)
                .map(|ck| (crate::raw_tls_config::CertMatchRank::LocalCa, ck)),
            ProviderBackendEntry::Dynamic(slot) => {
                let ck = slot.current()?;
                let leaf = ck.cert.first()?;
                let rank = crate::raw_tls_config::cert_match_rank(
                    leaf.as_ref(),
                    sni,
                    match_local_ip,
                )?;
                Some((rank, ck))
            }
        }
    }
}

fn is_ipv6_unavailable_io_error(err: &std::io::Error) -> bool {
    if matches!(
        err.kind(),
        std::io::ErrorKind::AddrInUse | std::io::ErrorKind::PermissionDenied
    ) {
        return false;
    }
    if matches!(
        err.kind(),
        std::io::ErrorKind::AddrNotAvailable
            | std::io::ErrorKind::Unsupported
            | std::io::ErrorKind::InvalidInput
    ) {
        return true;
    }
    #[cfg(unix)]
    if matches!(err.raw_os_error(), Some(47 | 49 | 92 | 97 | 99 | 22)) {
        return true;
    }
    #[cfg(windows)]
    if matches!(err.raw_os_error(), Some(10042 | 10047 | 10049 | 10022)) {
        return true;
    }
    false
}

pub(super) fn bind_default_http01_port_on(port: u16) -> Result<(std::net::TcpListener, SocketAddr), String> {
    let v6_attempt = (|| -> std::io::Result<std::net::TcpListener> {
        let sock = socket2::Socket::new(
            socket2::Domain::IPV6,
            socket2::Type::STREAM,
            Some(socket2::Protocol::TCP),
        )?;
        sock.set_only_v6(false)?;
        sock.set_reuse_address(true)?;
        let addr = SocketAddr::from((Ipv6Addr::UNSPECIFIED, port));
        sock.bind(&socket2::SockAddr::from(addr))?;
        sock.listen(128)?;
        Ok(sock.into())
    })();
    let std_listener = match v6_attempt {
        Ok(l) => l,
        Err(v6_err) if is_ipv6_unavailable_io_error(&v6_err) => {
            std::net::TcpListener::bind(SocketAddr::from((Ipv4Addr::UNSPECIFIED, port))).map_err(
                |v4_err| {
                    format!(
                        "failed to bind ACME http01 default listener port {port} (v6: {v6_err}; v4: {v4_err})"
                    )
                },
            )?
        }
        Err(v6_err) => {
            return Err(format!(
                "failed to bind ACME http01 default listener port {port}: {v6_err}"
            ));
        }
    };
    std_listener
        .set_nonblocking(true)
        .map_err(|e| format!("failed configuring nonblocking http01 listener: {e}"))?;
    let local = std_listener
        .local_addr()
        .map_err(|e| format!("failed querying bound http01 address: {e}"))?;
    Ok((std_listener, local))
}

#[derive(Debug)]
pub(super) struct NoFallbackResolver;

impl rustls::server::ResolvesServerCert for NoFallbackResolver {
    fn resolve(&self, _ch: rustls::server::ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        None
    }
}

async fn read_http01_headers(reader: &mut (impl tokio::io::AsyncRead + Unpin)) -> Option<Vec<u8>> {
    const LIMIT: usize = 16_384;
    let mut buf = Vec::with_capacity(2048);
    let mut piece = [0u8; 1024];
    while buf.len() < LIMIT {
        let remaining = (LIMIT - buf.len()).min(piece.len());
        let n = reader.read(piece.get_mut(..remaining)?).await.ok()?;
        if n == 0 {
            return None;
        }
        for &byte in piece.get(..n)? {
            buf.push(byte);
            if buf.ends_with(b"\r\n\r\n") || buf.ends_with(b"\n\n") {
                return Some(buf);
            }
        }
    }
    None
}

pub(super) async fn serve_http01_listener(
    listener: TcpListener,
    _addr: SocketAddr,
    registry: Arc<Http01ChallengeRegistry>,
    stop: CancellationToken,
) {
    loop {
        let accepted = tokio::select! {
            biased;
            () = stop.cancelled() => break,
            res = listener.accept() => res,
        };
        let Ok((mut stream, _)) = accepted else {
            continue;
        };
        let reg = Arc::clone(&registry);
        let cancel = stop.clone();
        tokio::spawn(async move {
            let buf = tokio::select! {
                biased;
                () = cancel.cancelled() => return,
                () = tokio::time::sleep(Duration::from_secs(5)) => return,
                result = read_http01_headers(&mut stream) => match result {
                    Some(bytes) => bytes,
                    None => return,
                },
            };
            let req_text = String::from_utf8_lossy(&buf);
            let first_line = req_text.lines().next().unwrap_or("");
            let mut parts = first_line.split_whitespace();
            let method = parts.next().unwrap_or("");
            let path = parts.next().unwrap_or("");
            let host_header = req_text
                .lines()
                .skip(1)
                .take_while(|line| !line.trim().is_empty())
                .find_map(|line| {
                    let (name, val) = line.split_once(':')?;
                    name.trim().eq_ignore_ascii_case("host").then_some(val.trim())
                });
            let prefix = "/.well-known/acme-challenge/";
            if matches!(method, "GET" | "HEAD")
                && let Some(rest) = path.strip_prefix(prefix)
            {
                let token = rest.split('?').next().unwrap_or(rest);
                if let Some(key_auth) = reg.get(token, host_header) {
                    let body = if method == "HEAD" { "" } else { key_auth.as_str() };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        key_auth.len(),
                        body
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                    let _ = stream.flush().await;
                    return;
                }
            }
            let _ = stream
                .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .await;
            let _ = stream.flush().await;
        });
    }
}

pub(super) async fn serve_standalone_alpn01_listener(
    listener: TcpListener,
    local_listen: SocketAddr,
    endpoint: ServerTlsEndpoint,
    stop: CancellationToken,
) {
    loop {
        let accepted = tokio::select! {
            biased;
            () = stop.cancelled() => break,
            res = listener.accept() => res,
        };
        let Ok((stream, peer)) = accepted else {
            continue;
        };
        let ep = endpoint.clone();
        let cancel = stop.clone();
        tokio::spawn(async move {
            let local_addr = stream.local_addr().ok().unwrap_or(local_listen);
            let _ = tokio::select! {
                biased;
                () = cancel.cancelled() => return,
                () = tokio::time::sleep(Duration::from_secs(10)) => return,
                r = serve_standalone_alpn01_connection(
                    stream,
                    &ep,
                    Some(peer.ip()),
                    Some(local_addr.ip()),
                    Some(local_addr),
                ) => r,
            };
        });
    }
}

#[cfg(test)]
#[path = "../unit_tests/http01_stream_reassembly_tests.rs"]
mod http01_stream_reassembly_tests;
