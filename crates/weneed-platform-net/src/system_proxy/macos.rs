// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! macOS bypass policy and compatibility adapter for injected networksetup runners.
//! The default macOS backend uses `SystemConfiguration` service IDs directly.
use super::commands::{CommandRunner, resolved_bypass_list};
use super::desktop::DesktopKvBackend;
use std::collections::BTreeMap;
use std::io;
use std::sync::Arc;
use weneed_config_adapter::{NativeSystemProxyPlan, NativeSystemProxyTargetKind};

const DEFAULT_MACOS_BYPASS_DOMAINS: &[&str] = &[
    "127.0.0.1",
    "localhost",
    "::1",
    "*.local",
    "169.254/16",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
];

pub(super) fn bypass(plan: &NativeSystemProxyPlan) -> Vec<String> {
    resolved_bypass_list(plan, DEFAULT_MACOS_BYPASS_DOMAINS)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Intent {
    Install,
    Release,
}

#[derive(Clone, Copy)]
struct Commands {
    read: &'static str,
    set: &'static str,
    state: &'static str,
}

impl Commands {
    fn for_attribute(attr: &str) -> Option<Self> {
        let (read, set, state) = match attr {
            "web" => ("-getwebproxy", "-setwebproxy", "-setwebproxystate"),
            "secureweb" => (
                "-getsecurewebproxy",
                "-setsecurewebproxy",
                "-setsecurewebproxystate",
            ),
            "socks" => (
                "-getsocksfirewallproxy",
                "-setsocksfirewallproxy",
                "-setsocksfirewallproxystate",
            ),
            _ => return None,
        };
        Some(Self { read, set, state })
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Setting<'a> {
    enabled: bool,
    host: &'a str,
    port: &'a str,
}

impl<'a> Setting<'a> {
    fn parse(value: &'a str) -> Self {
        let mut fields = value.splitn(3, '\n');
        Self {
            enabled: fields.next() == Some("1"),
            host: fields.next().unwrap_or(""),
            port: fields.next().unwrap_or("0"),
        }
    }

    fn has_address(self) -> bool {
        !self.host.is_empty() && self.port != "0"
    }

    fn same_address(self, other: Self) -> bool {
        self.host == other.host && self.port == other.port
    }
}

/// macOS `networksetup` backend managing all enabled system network services.
pub struct MacOsNetworkSetupBackend {
    runner: Arc<dyn CommandRunner>,
    services: Vec<String>,
}

impl MacOsNetworkSetupBackend {
    /// Discovers enabled macOS network services via `networksetup -listallnetworkservices`.
    ///
    /// # Errors
    /// Returns an `io::Error` if running `networksetup` fails or returns non-zero status.
    pub fn discover(runner: Arc<dyn CommandRunner>) -> io::Result<Option<Self>> {
        let out = runner.run("networksetup", &["-listallnetworkservices"])?;
        if !out.success {
            return Err(io::Error::other(format!(
                "networksetup -listallnetworkservices failed: {}",
                out.stderr.trim()
            )));
        }
        let mut services = Vec::new();
        for raw_line in out.stdout.lines() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with("An asterisk") || line.starts_with('*') {
                continue;
            }
            services.push(line.to_owned());
        }
        if services.is_empty() {
            return Ok(None);
        }
        Ok(Some(Self { runner, services }))
    }

    fn key(service: &str, attr: &str) -> String {
        // Enumeration order can change on every reload. The service name
        // is also the key accepted by networksetup and may contain colons.
        format!("svc:{service}:{attr}")
    }

    fn parse_key<'a>(&self, key: &'a str) -> Option<(&'a str, &'a str)> {
        let (name, attr) = key.strip_prefix("svc:")?.rsplit_once(':')?;
        self.services
            .iter()
            .any(|service| service == name)
            .then_some((name, attr))
    }

    fn read_proxy_triplet(&self, svc: &str, get_flag: &str) -> io::Result<String> {
        let out = self.runner.run("networksetup", &[get_flag, svc])?;
        if !out.success {
            return Err(io::Error::other(format!(
                "networksetup {get_flag} {svc} failed: {}",
                out.stderr.trim()
            )));
        }
        let invalid = || {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "incomplete networksetup proxy response",
            )
        };
        let field = |prefix: &str| {
            let mut matches = out
                .stdout
                .lines()
                .filter_map(|line| line.trim().strip_prefix(prefix).map(str::trim));
            let value = matches.next().ok_or_else(invalid)?;
            if matches.next().is_some() {
                return Err(invalid());
            }
            Ok(value)
        };
        if out.stdout.lines().any(|line| {
            line.trim()
                .strip_prefix("Authenticated Proxy Enabled:")
                .is_some_and(|v| v.trim() != "0" && !v.trim().eq_ignore_ascii_case("no"))
        }) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "refusing to redirect an authenticated proxy",
            ));
        }
        let enabled = field("Enabled:")?;
        if !enabled.eq_ignore_ascii_case("yes") && !enabled.eq_ignore_ascii_case("no") {
            return Err(invalid());
        }
        let server = field("Server:")?;
        let port = field("Port:")?.parse::<u16>().map_err(|_| invalid())?;
        Ok(format!(
            "{}\n{server}\n{port}",
            u8::from(enabled.eq_ignore_ascii_case("yes"))
        ))
    }

    fn set_address(&self, svc: &str, cmd: Commands, value: Setting<'_>) -> io::Result<()> {
        let out = self
            .runner
            .run("networksetup", &[cmd.set, svc, value.host, value.port])?;
        if !out.success {
            return Err(io::Error::other(format!(
                "networksetup {} failed: {}",
                cmd.set,
                out.stderr.trim()
            )));
        }
        Ok(())
    }

    fn set_enabled(&self, svc: &str, cmd: Commands, enabled: bool) -> io::Result<()> {
        let state = if enabled { "on" } else { "off" };
        let out = self.runner.run("networksetup", &[cmd.state, svc, state])?;
        if !out.success {
            return Err(io::Error::other(format!(
                "networksetup {} {state} failed: {}",
                cmd.state,
                out.stderr.trim()
            )));
        }
        Ok(())
    }

    fn compensate(
        &self,
        svc: &str,
        cmd: Commands,
        baseline: Setting<'_>,
        before: Setting<'_>,
        attempted: Setting<'_>,
    ) -> io::Result<()> {
        let observed = self.read_proxy_triplet(svc, cmd.read)?;
        let current = Setting::parse(&observed);
        if current == baseline {
            return Ok(());
        }
        // A failed setter can leave either its input or its output. A third
        // state belongs to another writer, including a changed enable bit.
        if current != before && current != attempted {
            return Err(io::Error::other(
                "proxy changed externally during the failed command",
            ));
        }
        let mut active = current.enabled;
        if baseline.has_address() && !current.same_address(baseline) {
            self.set_address(svc, cmd, baseline)?;
            active = true;
        }
        if active != baseline.enabled {
            self.set_enabled(svc, cmd, baseline.enabled)?;
        }
        let expected = if baseline.has_address() {
            baseline
        } else {
            // A command-only disable retains a dormant address.
            Setting {
                enabled: baseline.enabled,
                ..current
            }
        };
        let restored = self.read_proxy_triplet(svc, cmd.read)?;
        if Setting::parse(&restored) != expected {
            return Err(io::Error::other(
                "networksetup compensation verification mismatch",
            ));
        }
        Ok(())
    }

    fn finish_dormant_address(
        &self,
        svc: &str,
        cmd: Commands,
        prior: Setting<'_>,
        requested: Setting<'_>,
    ) -> io::Result<()> {
        if requested.enabled || requested.same_address(prior) {
            return Ok(());
        }
        // A failed address setter may have applied the new address and
        // implicitly enabled it. Only finish that exact intermediate state.
        let observed = self.read_proxy_triplet(svc, cmd.read)?;
        let current = Setting::parse(&observed);
        if current.enabled && current.same_address(requested) {
            self.set_enabled(svc, cmd, false)?;
            let after = self.read_proxy_triplet(svc, cmd.read)?;
            if Setting::parse(&after) != requested {
                return Err(io::Error::other(
                    "networksetup disable verification mismatch",
                ));
            }
        }
        Ok(())
    }

    fn write_proxy_triplet(
        &self,
        svc: &str,
        cmd: Commands,
        observed: Option<&str>,
        value: Option<&str>,
        intent: Intent,
    ) -> io::Result<String> {
        let snapshot = self.read_proxy_triplet(svc, cmd.read)?;
        if observed.is_some_and(|expected| expected != snapshot) {
            return Err(io::Error::other("proxy changed before update"));
        }
        let prior = Setting::parse(&snapshot);
        let requested = Setting::parse(value.unwrap_or("0\n\n0"));
        let next = if !requested.enabled && !requested.has_address() {
            Setting {
                enabled: false,
                ..prior
            }
        } else {
            requested
        };
        let compensate = |error: io::Error, before, attempted| {
            // The release itself may already have taken effect. Propagate
            // its error and let the owner retry only values it still owns.
            let cleanup = match intent {
                Intent::Install => self.compensate(svc, cmd, prior, before, attempted),
                Intent::Release => self.finish_dormant_address(svc, cmd, prior, next),
            };
            match cleanup {
                Ok(()) => error,
                Err(undo) => io::Error::new(
                    error.kind(),
                    format!("{error}. Proxy cleanup failed: {undo}"),
                ),
            }
        };
        let mut stage = prior;
        if !next.same_address(prior) {
            // An address setter implicitly enables that proxy.
            let enabled = Setting {
                enabled: true,
                ..next
            };
            self.set_address(svc, cmd, next)
                .map_err(|error| compensate(error, prior, enabled))?;
            stage = enabled;
        }
        self.set_enabled(svc, cmd, next.enabled)
            .map_err(|error| compensate(error, stage, next))?;
        Ok(format!(
            "{}\n{}\n{}",
            u8::from(next.enabled),
            next.host,
            next.port
        ))
    }
}

impl DesktopKvBackend for MacOsNetworkSetupBackend {
    fn store_identity(&self) -> super::ProxyStore<'_> {
        self.runner.store_identity()
    }

    fn backend_tag(&self) -> &'static str {
        "macos-networksetup"
    }

    fn target_entries(&self, plan: &NativeSystemProxyPlan) -> BTreeMap<String, Option<String>> {
        let mut map = BTreeMap::new();
        let host = plan.endpoint().ip().to_canonical().to_string();
        let port = plan.endpoint().port();
        let val = format!("1\n{host}\n{port}");
        let bypass = bypass(plan).join("\n");
        for service in &self.services {
            match plan.target_kind() {
                NativeSystemProxyTargetKind::Http => {
                    map.insert(Self::key(service, "web"), Some(val.clone()));
                    map.insert(Self::key(service, "secureweb"), Some(val.clone()));
                }
                NativeSystemProxyTargetKind::Socks => {
                    map.insert(Self::key(service, "socks"), Some(val.clone()));
                }
            }
            map.insert(Self::key(service, "bypass"), Some(bypass.clone()));
        }
        map
    }

    fn read_entries(
        &self,
        keys_of_interest: &BTreeMap<String, Option<String>>,
    ) -> io::Result<BTreeMap<String, Option<String>>> {
        let mut out = BTreeMap::new();
        for key in keys_of_interest.keys() {
            let Some((svc, attr)) = self.parse_key(key) else {
                continue;
            };
            let val = match attr {
                "bypass" => {
                    let res = self
                        .runner
                        .run("networksetup", &["-getproxybypassdomains", svc])?;
                    if !res.success {
                        return Err(io::Error::other(format!(
                            "networksetup -getproxybypassdomains {svc} failed: {}",
                            res.stderr.trim()
                        )));
                    }
                    let domains: Vec<&str> = res
                        .stdout
                        .lines()
                        .map(str::trim)
                        .filter(|l| !l.is_empty() && !l.starts_with("There aren't any"))
                        .collect();
                    Some(domains.join("\n"))
                }
                _ => Commands::for_attribute(attr)
                    .map(|cmd| self.read_proxy_triplet(svc, cmd.read))
                    .transpose()?,
            };
            out.insert(key.clone(), val);
        }
        Ok(out)
    }

    fn write_entry(&self, key: &str, value: Option<&str>) -> io::Result<()> {
        let Some((svc, attr)) = self.parse_key(key) else {
            return Ok(());
        };
        match attr {
            "bypass" => {
                let items: Vec<&str> = match value {
                    None | Some("") => vec!["-setproxybypassdomains", svc, "Empty"],
                    Some(s) => {
                        let mut v = vec!["-setproxybypassdomains", svc];
                        v.extend(s.lines().map(str::trim).filter(|l| !l.is_empty()));
                        if v.len() == 2 {
                            v.push("Empty");
                        }
                        v
                    }
                };
                let res = self.runner.run("networksetup", &items)?;
                if !res.success {
                    return Err(io::Error::other(format!(
                        "networksetup -setproxybypassdomains {svc} failed: {}",
                        res.stderr.trim()
                    )));
                }
                Ok(())
            }
            _ => match Commands::for_attribute(attr) {
                Some(cmd) => self
                    .write_proxy_triplet(svc, cmd, None, value, Intent::Install)
                    .map(drop),
                None => Ok(()),
            },
        }
    }

    fn write_observed_entry(
        &self,
        key: &str,
        observed: Option<&str>,
        value: Option<&str>,
    ) -> io::Result<Option<String>> {
        self.update_observed(key, observed, value, Intent::Install)
    }

    fn restore_observed_entry(
        &self,
        key: &str,
        observed: Option<&str>,
        previous: Option<&str>,
    ) -> io::Result<()> {
        self.update_observed(key, observed, previous, Intent::Release)
            .map(drop)
    }
}

impl MacOsNetworkSetupBackend {
    fn update_observed(
        &self,
        key: &str,
        observed: Option<&str>,
        value: Option<&str>,
        intent: Intent,
    ) -> io::Result<Option<String>> {
        if let Some((svc, attr)) = self.parse_key(key)
            && let Some(cmd) = Commands::for_attribute(attr)
        {
            let previous = observed.ok_or_else(|| io::Error::other("missing proxy observation"))?;
            return self
                .write_proxy_triplet(svc, cmd, Some(previous), value, intent)
                .map(Some);
        }
        self.write_entry(key, value)?;
        Ok(value.map(str::to_owned))
    }
}
