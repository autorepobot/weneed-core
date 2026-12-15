// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::io;
use std::net::SocketAddr;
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
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    thread: Option<std::thread::JoinHandle<io::Result<()>>>,
}

fn retry_accept(kind: io::ErrorKind) -> bool {
    matches!(
        kind,
        io::ErrorKind::Interrupted | io::ErrorKind::ConnectionAborted | io::ErrorKind::ConnectionReset
    )
}

async fn serve_pac(listener: tokio::net::TcpListener, response: &[u8]) -> io::Result<()> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    loop {
        let (mut stream, _) = match listener.accept().await {
            Ok(client) => client,
            Err(error) if retry_accept(error.kind()) => continue,
            Err(error) => return Err(error),
        };
        let mut request = [0u8; 1024];
        let budget = Duration::from_millis(500);
        match tokio::time::timeout(budget, stream.read(&mut request)).await {
            Ok(Ok(0) | Err(_)) | Err(_) => continue,
            Ok(Ok(_)) => {}
        }
        // No retry on a partial response: close this client on success, I/O
        // failure or timeout and leave the listener available to other clients.
        drop(tokio::time::timeout(budget, stream.write_all(response)).await);
    }
}

impl TunLoopbackPacServer {
    /// Starts a loopback HTTP server serving `pac_script` on `/proxy.pac`.
    ///
    /// # Errors
    /// Returns an error if thread, runtime, or listener setup fails.
    pub fn start(pac_script: String) -> io::Result<Self> {
        let (ready, started) = std::sync::mpsc::sync_channel(1);
        let (stop, stopped) = tokio::sync::oneshot::channel();
        let thread = std::thread::Builder::new()
            .name("weneed-tun-pac".to_owned())
            .spawn(move || {
                let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
                runtime.block_on(async move {
                    let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await?;
                    let response = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/x-ns-proxy-autoconfig; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{pac_script}",
                        pac_script.len()
                    );
                    if ready.send(listener.local_addr()?).is_err() {
                        return Ok(());
                    }
                    tokio::select! {
                        biased;
                        _ = stopped => Ok(()),
                        result = serve_pac(listener, response.as_bytes()) => result,
                    }
                })
            })?;
        let Ok(address) = started.recv() else {
            thread.join().map_err(|_| io::Error::other("PAC worker panicked during startup"))??;
            return Err(io::Error::other("PAC worker stopped before startup"));
        };
        Ok(Self {
            url: format!("http://{address}/proxy.pac"),
            stop: Some(stop),
            thread: Some(thread),
        })
    }

    #[must_use]
    pub fn url(&self) -> &str {
        &self.url
    }

    pub fn shutdown(&mut self) {
        // Dropping the sender also interrupts an in-flight read or write.
        drop(self.stop.take());
        if let Some(handle) = self.thread.take() {
            match handle.join() {
                Ok(Ok(())) => {}
                Ok(Err(error)) => eprintln!("PAC listener stopped: {error}"),
                Err(_) => eprintln!("PAC worker panicked"),
            }
        }
    }
}

impl Drop for TunLoopbackPacServer {
    fn drop(&mut self) {
        self.shutdown();
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read as _, Write as _};
    use std::net::TcpStream;

    use super::*;

    #[test]
    fn accept_retries_client_disconnects_but_propagates_listener_failures() {
        for kind in [
            io::ErrorKind::Interrupted,
            io::ErrorKind::ConnectionAborted,
            io::ErrorKind::ConnectionReset,
        ] {
            assert!(retry_accept(kind), "{kind:?}");
        }
        for kind in [io::ErrorKind::PermissionDenied, io::ErrorKind::InvalidInput] {
            assert!(!retry_accept(kind), "{kind:?}");
        }
    }

    #[test]
    fn pac_server_serves_requests_and_all_shutdown_paths_join() {
        for iteration in 0..12 {
            let script = format!(
                "function FindProxyForURL(url, host) {{ return \"DIRECT-{iteration}\"; }}"
            );
            let mut server = TunLoopbackPacServer::start(script.clone()).expect("start PAC server");
            if iteration % 3 == 2 {
                server.shutdown();
                assert!(server.thread.is_none());
                continue;
            }
            let address = server.url().strip_prefix("http://")
                .and_then(|url| url.strip_suffix("/proxy.pac"))
                .expect("loopback PAC URL");
            let mut stream = TcpStream::connect(address).expect("connect to PAC listener");
            stream.set_read_timeout(Some(Duration::from_secs(10))).expect("bound PAC read");
            if iteration % 3 == 0 {
                stream
                    .write_all(b"GET /proxy.pac HTTP/1.1\r\nHost: localhost\r\n\r\n")
                    .expect("send PAC request");
                let mut response = Vec::new();
                stream.read_to_end(&mut response).expect("read PAC response");
                let response = String::from_utf8(response).expect("UTF-8 PAC response");
                assert!(response.starts_with("HTTP/1.1 200 OK\r\n"));
                assert!(response.ends_with(&script));
            }
            server.shutdown();
            assert!(server.thread.is_none());
            server.shutdown();
        }
    }
}
