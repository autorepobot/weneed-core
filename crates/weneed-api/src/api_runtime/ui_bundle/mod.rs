#![forbid(unsafe_code)]
// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause


use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io::{self, Read as _, Write as _};
use std::net::IpAddr;
use std::path::{Component, Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use aws_lc_rs::digest::{self, SHA256};
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, RootCertStore};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use weneed_config_adapter::{
    NativeApiUiPlan, NativeLogLevel, NativeTrustPlan, RemoteOrigin,
};
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::DnsResolverId;

use crate::config_driven_dns::ConfiguredDnsResolver;
use crate::live_reload::{LiveReloadRegistry, build_trust_root_store};
use crate::platform_network::PlatformNetwork;
use crate::reality_async::RustlsAsyncStream;
use crate::api_hooks::{ApiUiStreamDialer, BoxedApiStream};
use crate::LogRuntime;

pub(crate) const MAX_UI_ARCHIVE_ENTRIES: usize = 4096;
const MAX_UI_REDIRECTS: usize = 5;
const MAX_UI_HEADER_BYTES: usize = 32 * 1024;
const MAX_UI_POINTER_BYTES: u64 = 256;
static UI_NONCE_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Clone)]
pub struct ApiUiNetworkContext {
    pub platform: PlatformNetwork,
    pub dialer: Option<Arc<dyn ApiUiStreamDialer>>,
    pub dns_slot: Option<Arc<OnceLock<ConfiguredDnsResolver>>>,
    pub user_agent: Box<str>,
    pub trust: NativeTrustPlan,
}

impl ApiUiNetworkContext {
    #[must_use]
    pub fn fallback_default() -> Self {
        Self {
            platform: PlatformNetwork::default(),
            dialer: None,
            dns_slot: None,
            user_agent: "curl/8.12.1".into(),
            trust: NativeTrustPlan::default(),
        }
    }
}

async fn dial_direct_ui_stream(
    parsed: &ParsedUiUrl,
    _platform: &PlatformNetwork,
    deadline: Instant,
    cancel: &CancellationToken,
) -> Result<BoxedApiStream, String> {
    let port = parsed.origin.port;
    let addrs: Vec<std::net::SocketAddr> = if let Ok(ip) = parsed.connect_host.parse::<IpAddr>() {
        vec![std::net::SocketAddr::new(ip, port)]
    } else {
        let rem = deadline
            .checked_duration_since(Instant::now())
            .ok_or_else(|| "UI download timed out before DNS lookup".to_owned())?;
        let lookup = tokio::select! {
            biased;
            () = cancel.cancelled() => return Err("UI download cancelled".to_owned()),
            res = tokio::time::timeout(rem, tokio::net::lookup_host((parsed.connect_host.as_str(), port))) => {
                res.map_err(|_| "UI download DNS lookup timed out".to_owned())?
                    .map_err(|e| format!("UI download DNS lookup failed: {e}"))?
            }
        };
        let list: Vec<_> = lookup.collect();
        if list.is_empty() {
            return Err(format!("UI download host '{}' resolved to no addresses", parsed.connect_host));
        }
        list
    };
    let mut last_err = String::from("no addresses to dial");
    for addr in addrs {
        if cancel.is_cancelled() {
            return Err("UI download cancelled".to_owned());
        }
        let rem = deadline
            .checked_duration_since(Instant::now())
            .ok_or_else(|| "UI download timed out before TCP connect".to_owned())?;
        let err: String = tokio::select! {
            biased;
            () = cancel.cancelled() => return Err("UI download cancelled".to_owned()),
            r = tokio::time::timeout(rem, tokio::net::TcpStream::connect(addr)) => {
                match r {
                    Ok(Ok(stream)) => return Ok(Box::new(stream)),
                    Ok(Err(e)) => format!("UI direct TCP connect to {addr} failed: {e}"),
                    Err(_) => format!("UI direct TCP connect to {addr} timed out"),
                }
            }
        };
        last_err = err;
    }
    Err(last_err)
}

pub(crate) struct UiRootLease {
    pub root: PathBuf,
    _pin: Option<Arc<()>>,
}

#[derive(Debug)]
pub struct UiBundleManager {
    dir: PathBuf,
    state: Mutex<UiReleaseRegistry>,
    sync_lock: tokio::sync::Mutex<()>,
}

#[derive(Debug, Default)]
struct UiReleaseRegistry {
    active_id: Option<String>,
    pins: HashMap<String, Arc<()>>,
}

impl UiBundleManager {
    #[must_use]
    pub(crate) fn new(dir: PathBuf) -> Self {
        let mut reg = UiReleaseRegistry::default();
        if let Some(id) = read_valid_current_id(&dir)
            && dir.join(".releases").join(&id).is_dir()
        {
            reg.pins.insert(id.clone(), Arc::new(()));
            reg.active_id = Some(id);
        }
        Self {
            dir,
            state: Mutex::new(reg),
            sync_lock: tokio::sync::Mutex::new(()),
        }
    }

    #[must_use]
    pub(crate) fn acquire_root(&self) -> UiRootLease {
        let mut reg = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(disk_id) = read_valid_current_id(&self.dir)
            && self.dir.join(".releases").join(&disk_id).is_dir()
            && reg.active_id.as_deref() != Some(disk_id.as_str())
        {
            reg.active_id = Some(disk_id.clone());
            reg.pins
                .entry(disk_id)
                .or_insert_with(|| Arc::new(()));
        }
        if let Some(id) = reg.active_id.clone() {
            let release_dir = self.dir.join(".releases").join(&id);
            if release_dir.is_dir() {
                let pin = Arc::clone(reg.pins.entry(id).or_insert_with(|| Arc::new(())));
                return UiRootLease {
                    root: release_dir,
                    _pin: Some(pin),
                };
            }
        }
        UiRootLease {
            root: self.dir.clone(),
            _pin: None,
        }
    }

    pub(crate) fn gc_old_releases(&self) -> usize {
        let releases_dir = self.dir.join(".releases");
        let Ok(rd) = fs::read_dir(&releases_dir) else {
            return 0;
        };
        let mut removed = 0usize;
        let mut reg = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let active = reg.active_id.clone();

        for entry in rd.flatten() {
            let file_name = entry.file_name();
            let Some(name) = file_name.to_str() else {
                continue;
            };
            if name.starts_with(".staging-") {
                continue;
            }
            if active.as_deref() == Some(name) {
                continue;
            }
            let pinned_by_reader = reg
                .pins
                .get(name)
                .is_some_and(|arc| Arc::strong_count(arc) > 1);
            if pinned_by_reader {
                continue;
            }
            if entry.path().is_dir() && fs::remove_dir_all(entry.path()).is_ok() {
                reg.pins.remove(name);
                removed += 1;
            }
        }
        removed
    }

    pub(crate) fn publish_archive_bytes(
        &self,
        archive_bytes: &[u8],
        max_size_bytes: u64,
        url_hint: Option<&str>,
    ) -> Result<String, String> {
        if u64::try_from(archive_bytes.len()).unwrap_or(u64::MAX) > max_size_bytes {
            return Err(format!(
                "UI archive raw size {} exceeds maxSizeBytes {}",
                archive_bytes.len(),
                max_size_bytes
            ));
        }
        let release_id = sha256_hex(archive_bytes);
        let releases_dir = self.dir.join(".releases");
        fs::create_dir_all(&releases_dir)
            .map_err(|e| format!("failed creating UI .releases dir: {e}"))?;

        let target_dir = releases_dir.join(&release_id);
        let ready_marker = target_dir.join(".weneed-ui-ready");
        if !(target_dir.is_dir() && ready_marker.is_file()) {
            let seq = UI_NONCE_SEQ.fetch_add(1, Ordering::Relaxed);
            let staging_dir = releases_dir.join(format!(".staging-{}-{seq}", std::process::id()));
            if staging_dir.exists() {
                let _ = fs::remove_dir_all(&staging_dir);
            }
            let extract_res = (|| -> Result<(), String> {
                fs::create_dir_all(&staging_dir)
                    .map_err(|e| format!("failed creating UI staging dir: {e}"))?;
                extract_archive_bytes(archive_bytes, &staging_dir, max_size_bytes, url_hint)?;
                let mut marker = fs::File::create(staging_dir.join(".weneed-ui-ready"))
                    .map_err(|e| format!("failed writing UI ready marker: {e}"))?;
                marker
                    .write_all(release_id.as_bytes())
                    .map_err(|e| format!("failed flushing UI ready marker: {e}"))?;
                let _ = marker.sync_all();
                drop(marker);
                if !ready_marker.is_file() && target_dir.exists() {
                    let _ = fs::remove_dir_all(&target_dir);
                }
                match fs::rename(&staging_dir, &target_dir) {
                    Ok(()) => Ok(()),
                    Err(err) => {
                        if target_dir.is_dir() && ready_marker.is_file() {
                            Ok(())
                        } else {
                            Err(format!("failed committing UI release directory: {err}"))
                        }
                    }
                }
            })();
            if let Err(err) = extract_res {
                let _ = fs::remove_dir_all(&staging_dir);
                return Err(err);
            }
            let _ = fs::remove_dir_all(&staging_dir);
        }

        atomic_write_pointer(&self.dir.join(".current"), &format!("{release_id}\n"))?;
        {
            let mut reg = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            reg.active_id = Some(release_id.clone());
            reg.pins
                .entry(release_id.clone())
                .or_insert_with(|| Arc::new(()));
        }
        let _ = self.gc_old_releases();
        Ok(release_id)
    }

    pub(crate) async fn ensure_downloaded(
        &self,
        ui: &NativeApiUiPlan,
        net: Option<&ApiUiNetworkContext>,
        live_reload: Option<&Arc<LiveReloadRegistry>>,
        log_runtime: Option<&Arc<LogRuntime>>,
        stop: &CancellationToken,
    ) -> Result<Option<String>, String> {
        let Some(url) = ui.download_url.as_deref() else {
            return Ok(None);
        };
        let _guard = self.sync_lock.lock().await;
        let fallback;
        let ctx = if let Some(c) = net {
            c
        } else {
            fallback = ApiUiNetworkContext::fallback_default();
            &fallback
        };
        match download_ui_bytes(ui, ctx, live_reload, stop).await {
            Ok((bytes, final_url)) => {
                match self.publish_archive_bytes(&bytes, ui.max_size_bytes, Some(&final_url)) {
                    Ok(release_id) => Ok(Some(release_id)),
                    Err(err) => {
                        emit_api_warn(
                            log_runtime,
                            &format!("failed publishing downloaded UI from '{url}': {err}; keeping prior UI"),
                        );
                        Err(err)
                    }
                }
            }
            Err(err) => {
                emit_api_warn(
                    log_runtime,
                    &format!("failed downloading general.api.ui bundle from '{url}': {err}; keeping prior UI"),
                );
                Err(err)
            }
        }
    }
}

fn emit_api_warn(log: Option<&Arc<LogRuntime>>, msg: &str) {
    if let Some(l) = log {
        l.emit_runtime(NativeLogLevel::Warn, "api", msg);
    }
}

fn read_valid_current_id(base_dir: &Path) -> Option<String> {
    let mut raw = String::new();
    fs::File::open(base_dir.join(".current"))
        .ok()?
        .take(MAX_UI_POINTER_BYTES.saturating_add(1))
        .read_to_string(&mut raw)
        .ok()?;
    if u64::try_from(raw.len()).unwrap_or(u64::MAX) > MAX_UI_POINTER_BYTES {
        return None;
    }
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.contains("..")
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.starts_with('.')
    {
        return None;
    }
    Some(trimmed.to_owned())
}

fn atomic_write_pointer(path: &Path, text: &str) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed creating UI parent directory: {e}"))?;
    }
    let seq = UI_NONCE_SEQ.fetch_add(1, Ordering::Relaxed);
    let file_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("current");
    let tmp = path.with_file_name(format!(".{file_name}.tmp.{}.{seq}", std::process::id()));
    {
        let mut f = fs::File::create(&tmp)
            .map_err(|e| format!("failed creating pointer temp file: {e}"))?;
        f.write_all(text.as_bytes())
            .map_err(|e| format!("failed writing pointer temp file: {e}"))?;
        let _ = f.sync_all();
    }
    match fs::rename(&tmp, path) {
        Ok(()) => Ok(()),
        Err(first_err) => {
            if path.exists() {
                let _ = fs::remove_file(path);
                if fs::rename(&tmp, path).is_ok() {
                    return Ok(());
                }
            }
            let _ = fs::remove_file(&tmp);
            Err(format!("failed atomic pointer rename: {first_err}"))
        }
    }
}

fn sha256_hex(data: &[u8]) -> String {
    let d = digest::digest(&SHA256, data);
    let mut out = String::with_capacity(d.as_ref().len() * 2);
    for b in d.as_ref() {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    out
}

// ---------- Bounded HTTP(S) Download With Redirect & Trust Enforcement ----------

#[derive(Clone, Debug)]
struct ParsedUiUrl {
    canonical: String,
    origin: RemoteOrigin,
    connect_host: String,
    host_header: String,
    path_and_query: String,
    is_loopback_literal: bool,
}

impl ParsedUiUrl {
    fn parse(raw: &str) -> Result<Self, String> {
        if raw.is_empty()
            || raw.contains('#')
            || raw.bytes().any(|b| b <= b' ' || b == 0x7f)
        {
            return Err("invalid UI URL characters or fragment".to_owned());
        }
        let Some((scheme, rest)) = raw.split_once("://") else {
            return Err("UI URL missing scheme".to_owned());
        };
        let https = if scheme.eq_ignore_ascii_case("https") {
            true
        } else if scheme.eq_ignore_ascii_case("http") {
            false
        } else {
            return Err("UI URL scheme must be http or https".to_owned());
        };
        let (authority, tail) = rest
            .find(['/', '?'])
            .and_then(|idx| rest.split_at_checked(idx))
            .unwrap_or((rest, "/"));
        if authority.is_empty() || authority.contains('@') {
            return Err("UI URL authority missing or contains forbidden userinfo".to_owned());
        }
        let path_and_query = if tail.is_empty() {
            "/".to_owned()
        } else if tail.starts_with('?') {
            format!("/{tail}")
        } else {
            tail.to_owned()
        };
        let (connect_host, bracketed, opt_port, is_loopback_literal) = parse_authority(authority)?;
        let default_port = if https { 443 } else { 80 };
        let port = opt_port.unwrap_or(default_port);
        let host_header = if port == default_port {
            bracketed.clone()
        } else {
            format!("{bracketed}:{port}")
        };
        let scheme_str = if https { "https" } else { "http" };
        let canonical = format!("{scheme_str}://{host_header}{path_and_query}");
        Ok(Self {
            canonical,
            origin: RemoteOrigin {
                https,
                host: connect_host.clone().into(),
                port,
            },
            connect_host,
            host_header,
            path_and_query,
            is_loopback_literal,
        })
    }

    fn resolve_redirect(&self, location: &str) -> Result<Self, String> {
        let loc = location.trim_matches([' ', '\t']);
        if loc.is_empty() || loc.contains('#') || loc.bytes().any(|b| b <= b' ' || b == 0x7f) {
            return Err("invalid UI redirect Location header".to_owned());
        }
        if loc.contains("://") {
            return Self::parse(loc);
        }
        if let Some(after_slashes) = loc.strip_prefix("//") {
            let scheme = if self.origin.https { "https" } else { "http" };
            return Self::parse(&format!("{scheme}://{after_slashes}"));
        }
        let scheme = if self.origin.https { "https" } else { "http" };
        if loc.starts_with('/') {
            return Self::parse(&format!("{scheme}://{}{loc}", self.host_header));
        }
        if loc.starts_with('?') {
            let base_path = self
                .path_and_query
                .split_once('?')
                .map_or(self.path_and_query.as_str(), |(p, _)| p);
            return Self::parse(&format!("{scheme}://{}{base_path}{loc}", self.host_header));
        }
        let base_path = self
            .path_and_query
            .split_once('?')
            .map_or(self.path_and_query.as_str(), |(p, _)| p);
        let dir = base_path
            .rfind('/')
            .and_then(|idx| idx.checked_add(1).and_then(|end| base_path.get(..end)))
            .unwrap_or("/");
        Self::parse(&format!("{scheme}://{}{dir}{loc}", self.host_header))
    }
}

fn parse_authority(authority: &str) -> Result<(String, String, Option<u16>, bool), String> {
    if let Some(after_open) = authority.strip_prefix('[') {
        let Some((inside, rest)) = after_open.split_once(']') else {
            return Err("unclosed IPv6 literal in UI URL".to_owned());
        };
        let ip: IpAddr = inside
            .parse()
            .map_err(|_| "invalid IPv6 literal in UI URL".to_owned())?;
        let IpAddr::V6(v6) = ip else {
            return Err("bracketed host in UI URL is not IPv6".to_owned());
        };
        let port = if let Some(port_str) = rest.strip_prefix(':') {
            let p = port_str
                .parse::<u16>()
                .map_err(|_| "invalid port in UI URL".to_owned())?;
            if p == 0 {
                return Err("port 0 invalid in UI URL".to_owned());
            }
            Some(p)
        } else if rest.is_empty() {
            None
        } else {
            return Err("unexpected suffix after IPv6 host".to_owned());
        };
        let norm = v6.to_canonical();
        let loopback = norm.is_loopback();
        return Ok((norm.to_string(), if norm.is_ipv4() { norm.to_string() } else { format!("[{norm}]") }, port, loopback));
    }
    let (host_part, port) = if let Some((h, p)) = authority.rsplit_once(':') {
        let port_val = p
            .parse::<u16>()
            .map_err(|_| "invalid port in UI URL".to_owned())?;
        if port_val == 0 {
            return Err("port 0 invalid in UI URL".to_owned());
        }
        (h, Some(port_val))
    } else {
        (authority, None)
    };
    if host_part.is_empty() {
        return Err("empty host in UI URL".to_owned());
    }
    if let Ok(ip) = host_part.parse::<IpAddr>() {
        let canon = ip.to_canonical();
        let host_s = canon.to_string();
        let bracketed = match canon {
            IpAddr::V6(_) => format!("[{host_s}]"),
            IpAddr::V4(_) => host_s.clone(),
        };
        return Ok((host_s, bracketed, port, canon.is_loopback()));
    }
    let lower = host_part.trim_end_matches('.').to_ascii_lowercase();
    if lower.is_empty() {
        return Err("empty DNS host in UI URL".to_owned());
    }
    Ok((lower.clone(), lower, port, false))
}

enum UiHttpCarrier {
    Plain(BoxedApiStream),
    Tls(Box<RustlsAsyncStream<ClientConnection, BoxedApiStream>>),
}

impl AsyncRead for UiHttpCarrier {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_read(cx, buf),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for UiHttpCarrier {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_write(cx, buf),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_flush(cx),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_shutdown(cx),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
        }
    }
}

fn build_ui_tls_config(
    trust: &NativeTrustPlan,
    live_reload: Option<&Arc<LiveReloadRegistry>>,
) -> Result<Arc<ClientConfig>, String> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let time_provider: Arc<dyn rustls::time_provider::TimeProvider> = live_reload.map_or_else(
        || {
            Arc::new(rustls::time_provider::DefaultTimeProvider)
                as Arc<dyn rustls::time_provider::TimeProvider>
        },
        |reg| reg.time_provider(),
    );
    let builder = ClientConfig::builder_with_details(Arc::clone(&provider), time_provider)
        .with_safe_default_protocol_versions()
        .map_err(|err| format!("failed to init UI TLS protocol versions: {err}"))?;
    let mut cfg = if let Some(reg) = live_reload {
        let verifier = reg
            .default_trust_verifier(&provider)
            .map_err(|err| format!("UI TLS trust verifier error: {err}"))?;
        builder
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth()
    } else {
        let roots: RootCertStore = build_trust_root_store(trust)
            .map_err(|err| format!("failed building UI trust root store: {err}"))?;
        builder.with_root_certificates(roots).with_no_client_auth()
    };
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(cfg))
}

async fn connect_ui_http_carrier(
    stream: BoxedApiStream,
    current: &ParsedUiUrl,
    net: &ApiUiNetworkContext,
    live_reload: Option<&Arc<LiveReloadRegistry>>,
    deadline: Instant,
    cancel: &CancellationToken,
) -> Result<UiHttpCarrier, String> {
    if !current.origin.https {
        return Ok(UiHttpCarrier::Plain(stream));
    }
    let tls_cfg = build_ui_tls_config(&net.trust, live_reload)?;
    let sni = current
        .connect_host
        .parse::<IpAddr>()
        .map(|ip| ServerName::IpAddress(ip.to_canonical().into()))
        .or_else(|_| ServerName::try_from(current.connect_host.clone()))
        .map_err(|_| format!("invalid UI TLS SNI '{}'", current.connect_host))?;
    let client_conn = ClientConnection::new(Arc::clone(&tls_cfg), sni)
        .map_err(|err| format!("failed creating UI TLS client connection: {err}"))?;
    let mut tls_stream =
        RustlsAsyncStream::new(stream, client_conn).with_client_config_ktls(&tls_cfg);
    tokio::select! {
        biased;
        () = cancel.cancelled() => return Err("UI TLS handshake cancelled".to_owned()),
        () = tokio::time::sleep_until(deadline.into()) => {
            return Err("UI download timed out during TLS handshake".to_owned());
        }
        res = tls_stream.complete_client_handshake() => {
            res.map_err(|err| format!("UI TLS handshake failed: {err}"))?;
        }
    }
    Ok(UiHttpCarrier::Tls(Box::new(tls_stream)))
}

async fn read_ui_http_200_body(
    carrier: &mut UiHttpCarrier,
    headers: &BTreeMap<String, Vec<String>>,
    leftover: &[u8],
    max_size_bytes: u64,
    deadline: Instant,
    cancel: &CancellationToken,
) -> Result<Vec<u8>, String> {
    let content_length = headers
        .get("content-length")
        .and_then(|v| v.first())
        .map(|cl_str| {
            cl_str
                .trim()
                .parse::<u64>()
                .map_err(|_| "invalid UI Content-Length header".to_owned())
        })
        .transpose()?;
    if let Some(cl) = content_length
        && cl > max_size_bytes
    {
        return Err(format!(
            "UI archive Content-Length {cl} exceeds maxSizeBytes {max_size_bytes}"
        ));
    }
    let is_chunked = headers
        .get("transfer-encoding")
        .is_some_and(|vals| vals.iter().any(|v| v.to_ascii_lowercase().contains("chunked")));
    if is_chunked {
        read_chunked_bounded(carrier, leftover, max_size_bytes, deadline, cancel).await
    } else if let Some(cl) = content_length {
        read_exact_bounded(carrier, leftover, cl, max_size_bytes, deadline, cancel).await
    } else {
        read_eof_bounded(carrier, leftover, max_size_bytes, deadline, cancel).await
    }
}

fn ui_download_deadline(timeout_secs: u64) -> Result<Instant, String> {
    Instant::now()
        .checked_add(Duration::from_secs(timeout_secs.max(1)))
        .ok_or_else(|| "ui.timeoutSecs exceeds the platform deadline range".to_owned())
}

async fn download_ui_bytes(
    ui: &NativeApiUiPlan,
    net: &ApiUiNetworkContext,
    live_reload: Option<&Arc<LiveReloadRegistry>>,
    cancel: &CancellationToken,
) -> Result<(Vec<u8>, String), String> {
    let raw_url = ui
        .download_url
        .as_deref()
        .ok_or_else(|| "missing ui.downloadUrl".to_owned())?;
    let mut current = ParsedUiUrl::parse(raw_url)?;
    if !current.origin.https && !current.is_loopback_literal && !ui.allow_insecure_http {
        return Err("non-loopback http:// UI downloadUrl forbidden without allowInsecureHttp".to_owned());
    }
    let deadline = ui_download_deadline(ui.timeout_secs)?;
    let dns = net.dns_slot.as_ref().and_then(|s| s.get().cloned());

    for hop in 0..=MAX_UI_REDIRECTS {
        let resolver_id: Option<DnsResolverId> = ui.domain_resolver;
        let stream: BoxedApiStream = if let Some(dialer) = net.dialer.as_ref() {
            dialer
                .dial_url_stream(
                    &current.canonical,
                    resolver_id,
                    dns.as_ref(),
                    &net.platform,
                    deadline,
                    cancel,
                )
                .await?
        } else {
            dial_direct_ui_stream(&current, &net.platform, deadline, cancel).await?
        };
        let mut carrier =
            connect_ui_http_carrier(stream, &current, net, live_reload, deadline, cancel).await?;

        let mut req = Vec::with_capacity(256);
        req.extend_from_slice(b"GET ");
        req.extend_from_slice(current.path_and_query.as_bytes());
        req.extend_from_slice(b" HTTP/1.1\r\nHost: ");
        req.extend_from_slice(current.host_header.as_bytes());
        req.extend_from_slice(b"\r\nConnection: close\r\nAccept-Encoding: identity\r\nAccept: */*\r\nUser-Agent: ");
        req.extend_from_slice(net.user_agent.as_bytes());
        req.extend_from_slice(b"\r\n\r\n");

        write_all_deadline(&mut carrier, &req, deadline, cancel).await?;
        flush_deadline(&mut carrier, deadline, cancel).await?;

        let (status, headers, leftover) =
            read_http_response_head(&mut carrier, deadline, cancel).await?;

        match status {
            200 => {
                let body = read_ui_http_200_body(
                    &mut carrier,
                    &headers,
                    &leftover,
                    ui.max_size_bytes,
                    deadline,
                    cancel,
                )
                .await?;
                return Ok((body, current.canonical));
            }
            301 | 302 | 303 | 307 | 308 => {
                if hop == MAX_UI_REDIRECTS {
                    return Err("UI download exceeded maximum redirects".to_owned());
                }
                let Some(loc) = headers.get("location").and_then(|v| v.first()) else {
                    return Err("UI redirect missing Location header".to_owned());
                };
                let redirected = current.resolve_redirect(loc)?;
                if current.origin.https && !redirected.origin.https {
                    return Err("UI redirect attempted https:// to http:// downgrade".to_owned());
                }
                if !redirected.origin.https && !redirected.is_loopback_literal && !ui.allow_insecure_http {
                    return Err("UI redirect to non-loopback http:// forbidden".to_owned());
                }
                current = redirected;
            }
            other => return Err(format!("UI download failed with HTTP {other}")),
        }
    }
    Err("UI download exceeded maximum redirects".to_owned())
}

async fn write_all_deadline(
    stream: &mut UiHttpCarrier,
    buf: &[u8],
    deadline: Instant,
    cancel: &CancellationToken,
) -> Result<(), String> {
    tokio::select! {
        biased;
        () = cancel.cancelled() => Err("UI HTTP write cancelled".to_owned()),
        () = tokio::time::sleep_until(deadline.into()) => Err("UI HTTP write timed out".to_owned()),
        res = stream.write_all(buf) => res.map_err(|e| format!("UI HTTP write failed: {e}")),
    }
}

async fn flush_deadline(
    stream: &mut UiHttpCarrier,
    deadline: Instant,
    cancel: &CancellationToken,
) -> Result<(), String> {
    tokio::select! {
        biased;
        () = cancel.cancelled() => Err("UI HTTP flush cancelled".to_owned()),
        () = tokio::time::sleep_until(deadline.into()) => Err("UI HTTP flush timed out".to_owned()),
        res = stream.flush() => res.map_err(|e| format!("UI HTTP flush failed: {e}")),
    }
}

async fn read_deadline(
    stream: &mut UiHttpCarrier,
    buf: &mut [u8],
    deadline: Instant,
    cancel: &CancellationToken,
) -> Result<usize, String> {
    tokio::select! {
        biased;
        () = cancel.cancelled() => Err("UI HTTP read cancelled".to_owned()),
        () = tokio::time::sleep_until(deadline.into()) => Err("UI HTTP read timed out".to_owned()),
        res = stream.read(buf) => res.map_err(|e| format!("UI HTTP read failed: {e}")),
    }
}

async fn read_http_response_head(
    stream: &mut UiHttpCarrier,
    deadline: Instant,
    cancel: &CancellationToken,
) -> Result<(u16, BTreeMap<String, Vec<String>>, Vec<u8>), String> {
    let mut buf = Vec::with_capacity(2048);
    let end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        if buf.len() >= MAX_UI_HEADER_BYTES {
            return Err("UI HTTP response headers exceed 32 KiB limit".to_owned());
        }
        let mut tmp = [0u8; 4096];
        let n = read_deadline(stream, &mut tmp, deadline, cancel).await?;
        if n == 0 {
            return Err("unexpected EOF reading UI HTTP headers".to_owned());
        }
        let chunk = tmp
            .get(..n)
            .ok_or_else(|| "UI HTTP header read overflow".to_owned())?;
        buf.extend_from_slice(chunk);
    };
    let (head_bytes, after_head) = buf
        .split_at_checked(end)
        .ok_or_else(|| "UI HTTP header framing error".to_owned())?;
    let head = std::str::from_utf8(head_bytes)
        .map_err(|_| "UI HTTP headers not valid UTF-8".to_owned())?;
    let leftover = after_head
        .get(4..)
        .ok_or_else(|| "UI HTTP header terminator error".to_owned())?
        .to_vec();
    let mut lines = head.split("\r\n");
    let status_line = lines.next().ok_or_else(|| "missing HTTP status line".to_owned())?;
    let mut parts = status_line.splitn(3, ' ');
    let ver = parts.next().unwrap_or("");
    if !ver.starts_with("HTTP/1.") {
        return Err(format!("expected HTTP/1.x status, got '{ver}'"));
    }
    let status = parts
        .next()
        .and_then(|c| c.parse::<u16>().ok())
        .ok_or_else(|| "invalid HTTP status code".to_owned())?;
    let mut headers: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers
                .entry(k.trim().to_ascii_lowercase())
                .or_default()
                .push(v.trim().to_owned());
        }
    }
    Ok((status, headers, leftover))
}

async fn read_exact_bounded(
    stream: &mut UiHttpCarrier,
    leftover: &[u8],
    expected: u64,
    max_bytes: u64,
    deadline: Instant,
    cancel: &CancellationToken,
) -> Result<Vec<u8>, String> {
    if expected > max_bytes {
        return Err(format!(
            "UI archive size {expected} exceeds maxSizeBytes {max_bytes}"
        ));
    }
    let target = usize::try_from(expected).map_err(|_| "Content-Length overflow".to_owned())?;
    if leftover.len() > target {
        return Err("excess bytes past Content-Length in UI response".to_owned());
    }
    let mut out = Vec::with_capacity(target.min(1024 * 1024));
    out.extend_from_slice(leftover);
    while out.len() < target {
        let mut tmp = [0u8; 8192];
        let want = (target - out.len()).min(tmp.len());
        let dst = tmp
            .get_mut(..want)
            .ok_or_else(|| "UI HTTP body slice error".to_owned())?;
        let n = read_deadline(stream, dst, deadline, cancel).await?;
        if n == 0 {
            return Err("truncated UI HTTP body".to_owned());
        }
        let chunk = tmp
            .get(..n)
            .ok_or_else(|| "UI HTTP body read overflow".to_owned())?;
        out.extend_from_slice(chunk);
    }
    Ok(out)
}

async fn read_eof_bounded(
    stream: &mut UiHttpCarrier,
    leftover: &[u8],
    max_bytes: u64,
    deadline: Instant,
    cancel: &CancellationToken,
) -> Result<Vec<u8>, String> {
    if u64::try_from(leftover.len()).unwrap_or(u64::MAX) > max_bytes {
        return Err(format!(
            "UI archive size exceeds maxSizeBytes {max_bytes}"
        ));
    }
    let mut out = leftover.to_vec();
    let mut tmp = [0u8; 8192];
    loop {
        let n = read_deadline(stream, &mut tmp, deadline, cancel).await?;
        if n == 0 {
            return Ok(out);
        }
        let next_len = u64::try_from(out.len())
            .unwrap_or(u64::MAX)
            .saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
        if next_len > max_bytes {
            return Err(format!(
                "UI archive download exceeds maxSizeBytes {max_bytes}"
            ));
        }
        let chunk = tmp
            .get(..n)
            .ok_or_else(|| "UI HTTP EOF read overflow".to_owned())?;
        out.extend_from_slice(chunk);
    }
}

async fn read_chunked_bounded(
    stream: &mut UiHttpCarrier,
    leftover: &[u8],
    max_bytes: u64,
    deadline: Instant,
    cancel: &CancellationToken,
) -> Result<Vec<u8>, String> {
    let mut raw = leftover.to_vec();
    let mut pos = 0usize;
    let mut out = Vec::new();
    loop {
        let line_end = loop {
            let window = raw
                .get(pos..)
                .ok_or_else(|| "UI chunked buffer offset error".to_owned())?;
            if let Some(rel) = window.windows(2).position(|w| w == b"\r\n") {
                break pos + rel;
            }
            if window.len() > 1024 {
                return Err("UI HTTP chunk header line too long".to_owned());
            }
            let mut tmp = [0u8; 4096];
            let n = read_deadline(stream, &mut tmp, deadline, cancel).await?;
            if n == 0 {
                return Err("truncated UI HTTP chunked stream".to_owned());
            }
            let chunk = tmp
                .get(..n)
                .ok_or_else(|| "UI chunked header read overflow".to_owned())?;
            raw.extend_from_slice(chunk);
        };
        let size_bytes = raw
            .get(pos..line_end)
            .ok_or_else(|| "UI chunk size range error".to_owned())?;
        let size_line = std::str::from_utf8(size_bytes)
            .map_err(|_| "non-UTF8 UI chunk size".to_owned())?;
        let hex = size_line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(hex, 16)
            .map_err(|_| "invalid UI chunk hex length".to_owned())?;
        pos = line_end
            .checked_add(2)
            .ok_or_else(|| "UI chunk header offset overflow".to_owned())?;
        if chunk_len == 0 {
            return Ok(out);
        }
        let next_len = u64::try_from(out.len())
            .unwrap_or(u64::MAX)
            .saturating_add(u64::try_from(chunk_len).unwrap_or(u64::MAX));
        if next_len > max_bytes {
            return Err(format!(
                "UI chunked download exceeds maxSizeBytes {max_bytes}"
            ));
        }
        let needed = chunk_len
            .checked_add(2)
            .ok_or_else(|| "UI chunk length overflow".to_owned())?;
        while raw.len().saturating_sub(pos) < needed {
            let mut tmp = [0u8; 8192];
            let n = read_deadline(stream, &mut tmp, deadline, cancel).await?;
            if n == 0 {
                return Err("truncated UI chunk payload".to_owned());
            }
            let chunk = tmp
                .get(..n)
                .ok_or_else(|| "UI chunk payload read overflow".to_owned())?;
            raw.extend_from_slice(chunk);
        }
        let data_end = pos
            .checked_add(chunk_len)
            .ok_or_else(|| "UI chunk payload end overflow".to_owned())?;
        let payload = raw
            .get(pos..data_end)
            .ok_or_else(|| "UI chunk payload range error".to_owned())?;
        out.extend_from_slice(payload);
        pos = data_end;
        let crlf_end = pos
            .checked_add(2)
            .ok_or_else(|| "UI chunk CRLF offset overflow".to_owned())?;
        if raw.get(pos..crlf_end) != Some(b"\r\n".as_slice()) {
            return Err("missing CRLF after UI chunk payload".to_owned());
        }
        pos = crlf_end;
        if pos > 65536 {
            raw.drain(..pos);
            pos = 0;
        }
    }
}

mod archive;
use archive::extract_archive_bytes;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ui_download_deadline_rejects_unrepresentable_timeout() {
        assert!(ui_download_deadline(u64::MAX).is_err());
        assert!(ui_download_deadline(1).is_ok());
    }
}

#[cfg(test)]
mod pointer_tests {
    use super::*;

    #[test]
    fn current_pointer_accepts_a_release_id_and_rejects_oversized_content() {
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("system clock after Unix epoch")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "weneed-ui-pointer-{}-{unique}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("create UI pointer fixture");
        let pointer = dir.join(".current");
        fs::write(&pointer, "release-123\n").expect("write normal UI pointer");
        assert_eq!(read_valid_current_id(&dir).as_deref(), Some("release-123"));

        let oversized = "x".repeat(
            usize::try_from(MAX_UI_POINTER_BYTES + 1)
                .expect("UI pointer test limit fits usize"),
        );
        fs::write(&pointer, oversized).expect("write oversized UI pointer");
        assert_eq!(read_valid_current_id(&dir), None);
        fs::remove_dir_all(&dir).expect("remove UI pointer fixture");
    }
}

#[cfg(test)]
#[path = "../../unit_tests/ui_host_canonical_bracket_tests.rs"]
mod ui_host_canonical_bracket_tests;
