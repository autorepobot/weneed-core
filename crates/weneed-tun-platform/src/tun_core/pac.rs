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
            '\u{2028}' => esc.push_str("\\u2028"),
            '\u{2029}' => esc.push_str("\\u2029"),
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

#[cfg(test)]
mod pac_js_line_escape_tests {
    use super::*;

    #[test]
    fn unicode_line_separators_escaped_in_pac_literals() {
        let ls_scalar = '\u{2028}';
        let paragraph_char = '\u{2029}';
        let nonwild_input = String::from("corp\u{2028}.example");
        let star_pattern = String::from("*.intra\u{2029}.test");
        let wanted_apex_rule =
            "(host === \"corp\\u2028.example\" || dnsDomainIs(host, \".corp\\u2028.example\"))";
        let oracle_glob_js = "shExpMatch(host, \"*.intra\\u2029.test\")";
        assert!(
            pac_domain_condition(&nonwild_input) == wanted_apex_rule,
            "PAC script must escape Unicode line separators inside string literals"
        );
        assert!(
            pac_domain_condition(&star_pattern) == oracle_glob_js,
            "PAC script must escape Unicode line separators inside string literals"
        );
        let proxy_endpoint = SocketAddr::from(([192, 0, 2, 55], 8443_u16));
        let match_slice = [nonwild_input, star_pattern];
        let bypass_rule = ["direct.internal".to_owned()];
        let full_pac_script =
            build_tun_http_proxy_pac_script(proxy_endpoint, &match_slice, &bypass_rule);
        assert!(
            !full_pac_script.contains(ls_scalar) && !full_pac_script.contains(paragraph_char),
            "PAC script must escape Unicode line separators inside string literals"
        );
        assert!(
            full_pac_script.contains("shExpMatch(host, \"*.intra\\u2029.test\")"),
            "PAC script must escape Unicode line separators inside string literals"
        );
        assert!(
            full_pac_script.contains("PROXY 192.0.2.55:8443"),
            "PAC script must escape Unicode line separators inside string literals"
        );
    }

    #[test]
    fn ascii_domain_conditions_and_routing_controls_hold() {
        assert!(
            pac_domain_condition("Example.COM")
                == "(host === \"example.com\" || dnsDomainIs(host, \".example.com\"))",
            "case folded apex and subdomain condition holds"
        );
        assert!(
            pac_domain_condition(".Example.ORG")
                == "(host === \"example.org\" || dnsDomainIs(host, \".example.org\"))",
            "leading dot stripped before building suffix matcher"
        );
        assert!(
            pac_domain_condition("*.Corp.Local") == "shExpMatch(host, \"*.corp.local\")",
            "wildcard pattern lowercases and uses glob match"
        );
        assert!(
            !pac_domain_condition("example.com").contains("dnsDomainIs(host, \"example.com\")"),
            "unanchored suffix matcher negative control rejected"
        );
        assert!(
            pac_domain_condition(".") == "false" && pac_domain_condition(" . ") == "false",
            "empty cleaned pattern never emits empty host comparison"
        );
        let combined_pat = String::from("\u{2028}trimmed.example\u{2028}");
        assert!(
            pac_domain_condition(&combined_pat)
                == "(host === \"trimmed.example\" || dnsDomainIs(host, \".trimmed.example\"))",
            "leading and trailing line separator trim control holds"
        );
        let crlf_source = String::from("bad\r\nname.example");
        let cleaned_value = pac_domain_condition(&crlf_source);
        assert!(
            !cleaned_value.as_bytes().contains(&13_u8)
                && !cleaned_value.as_bytes().contains(&10_u8),
            "carriage return and line feed negative control stripped"
        );
        let ascii_proxy = SocketAddr::from(([192, 0, 2, 55], 8443_u16));
        let match_pats = ["corp.internal".to_owned()];
        let bypass_pats = ["direct.corp.internal".to_owned()];
        let route_script = build_tun_http_proxy_pac_script(ascii_proxy, &match_pats, &bypass_pats);
        assert!(route_script.contains("\n  if ((host === \"direct.corp.internal\" || dnsDomainIs(host, \".direct.corp.internal\"))) return \"DIRECT\";\n"), "bypass domain condition line emitted verbatim before routing");
        assert!(route_script.contains("\n  if ((host === \"corp.internal\" || dnsDomainIs(host, \".corp.internal\"))) return \"PROXY 192.0.2.55:8443\";\n  return \"DIRECT\";\n"), "match domain proxy line and fallback direct line emitted verbatim");
    }
}
