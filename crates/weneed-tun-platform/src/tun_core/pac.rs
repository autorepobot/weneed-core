// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use weneed_config_adapter::CoreConfigPlan;

fn pac_domain_condition(pattern: &str) -> String {
    let trimmed = pattern.trim().to_ascii_lowercase();
    let mut esc = String::with_capacity(trimmed.len());
    for ch in trimmed.chars() {
        match ch {
            '\\' => esc.push_str("\\\\"),
            '"' => esc.push_str("\\\""),
            '\r' | '\n' => {}
            c => esc.push(c),
        }
    }
    if esc.contains('*') || esc.contains('?') {
        return format!("shExpMatch(host, \"{esc}\")");
    }
    let clean = esc.strip_prefix('.').unwrap_or(&esc);
    if clean.is_empty() {
        return "false".to_owned();
    }
    format!("(host === \"{clean}\" || dnsDomainIs(host, \".{clean}\"))")
}

/// Builds a PAC script matching `match_domains` (and bypassing `bypass_domains`) for
/// `tun.settings.platform.httpProxy`.
#[must_use]
pub fn build_tun_http_proxy_pac_script(
    proxy: SocketAddr,
    match_domains: &[String],
    bypass_domains: &[String],
) -> String {
    let proxy_target = proxy.to_string();
    let mut out = String::from(
        "function FindProxyForURL(url, host) {\n  host = (host || \"\").toLowerCase();\n",
    );
    if !bypass_domains.is_empty() {
        let conds: Vec<String> = bypass_domains
            .iter()
            .map(|p| pac_domain_condition(p))
            .collect();
        let _ = std::fmt::Write::write_fmt(
            &mut out,
            format_args!("  if ({}) return \"DIRECT\";\n", conds.join(" || ")),
        );
    }
    if match_domains.is_empty() {
        let _ = std::fmt::Write::write_fmt(
            &mut out,
            format_args!("  return \"PROXY {proxy_target}\";\n"),
        );
    } else {
        let conds: Vec<String> = match_domains
            .iter()
            .map(|p| pac_domain_condition(p))
            .collect();
        let _ = std::fmt::Write::write_fmt(
            &mut out,
            format_args!(
                "  if ({}) return \"PROXY {proxy_target}\";\n  return \"DIRECT\";\n",
                conds.join(" || ")
            ),
        );
    }
    out.push_str("}\n");
    out
}

pub type ResolvedTunPacProxy = (
    weneed_config_adapter::NativeSystemProxyPlan,
    Vec<String>,
    Vec<String>,
);

/// Resolves whether HTTP proxy should be installed globally (`system_proxy`) or
/// restricted via a local PAC script (`pac_proxy`) when `matchDomains` is set.
#[must_use]
pub fn resolve_tun_http_proxy_and_pac(
    config: &CoreConfigPlan,
) -> (
    Option<weneed_config_adapter::NativeSystemProxyPlan>,
    Option<ResolvedTunPacProxy>,
) {
    let pac_proxy = if config.system_proxy().is_none() {
        config.tuns().iter().find_map(|tun| {
            let plan = tun.platform_http_proxy()?.clone();
            let match_domains = tun.platform_http_proxy_match_domains()?;
            if match_domains.is_empty() {
                None
            } else {
                let bypass = tun
                    .platform_http_proxy_bypass_domains()
                    .unwrap_or(&[])
                    .to_vec();
                Some((plan, match_domains.to_vec(), bypass))
            }
        })
    } else {
        None
    };
    let system_proxy = if pac_proxy.is_some() {
        None
    } else {
        config.system_proxy().cloned().or_else(|| {
            config
                .tuns()
                .iter()
                .find_map(|tun| tun.platform_http_proxy().cloned())
        })
    };
    (system_proxy, pac_proxy)
}

/// Minimal loopback HTTP server serving the generated `/proxy.pac` script while TUN is running.
pub struct TunLoopbackPacServer {
    url: String,
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl TunLoopbackPacServer {
    /// Starts a loopback HTTP server serving `pac_script` on `/proxy.pac`.
    ///
    /// # Errors
    /// Returns an `io::Error` if binding the loopback listener or spawning the server thread fails.
    pub fn start(pac_script: String) -> io::Result<Self> {
        let listener =
            std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))?;
        let port = listener.local_addr()?.port();
        listener.set_nonblocking(true)?;
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop);
        let body = pac_script.into_bytes();
        let response = Arc::new({
            let mut hdr = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/x-ns-proxy-autoconfig; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            )
            .into_bytes();
            hdr.extend_from_slice(&body);
            hdr
        });
        let thread = std::thread::Builder::new()
            .name("weneed-tun-pac".to_owned())
            .spawn(move || {
                use std::io::{Read, Write};
                while !stop_flag.load(Ordering::Acquire) {
                    match listener.accept() {
                        Ok((mut stream, _)) => {
                            let _ = stream.set_nonblocking(false);
                            let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
                            let _ = stream.set_write_timeout(Some(Duration::from_millis(500)));
                            let mut req = [0u8; 1024];
                            let _ = stream.read(&mut req);
                            let _ = stream.write_all(&response);
                            let _ = stream.flush();
                        }
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                            std::thread::sleep(Duration::from_millis(20));
                        }
                        Err(_) => break,
                    }
                }
            })?;
        Ok(Self {
            url: format!("http://127.0.0.1:{port}/proxy.pac"),
            stop,
            thread: Some(thread),
        })
    }

    #[must_use]
    pub fn url(&self) -> &str {
        &self.url
    }

    pub fn shutdown(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for TunLoopbackPacServer {
    fn drop(&mut self) {
        self.shutdown();
    }
}
