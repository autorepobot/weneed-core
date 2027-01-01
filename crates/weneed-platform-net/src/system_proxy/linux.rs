// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Desktop discovery, configuration keys and value conversions for GNOME and KDE.
use super::commands::{CommandRunner, resolved_bypass_list};
use super::desktop::DesktopKvBackend;
use std::collections::BTreeMap;
use std::io;
use std::net::IpAddr;
use std::sync::Arc;
use weneed_config_adapter::{NativeSystemProxyPlan, NativeSystemProxyTargetKind};

const DEFAULT_POSIX_BYPASS_DOMAINS: &[&str] = &[
    "localhost",
    "127.0.0.0/8",
    "::1",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "*.local",
];

#[derive(Clone, Copy)]
enum LinuxDesktopFlavor {
    Gnome,
    Kde {
        read_bin: &'static str,
        write_bin: &'static str,
    },
}

/// Linux desktop backend supporting GNOME (`gsettings`) and KDE (`kreadconfig`/`kwriteconfig`).
pub struct LinuxDesktopProxyBackend {
    runner: Arc<dyn CommandRunner>,
    flavor: LinuxDesktopFlavor,
}

impl LinuxDesktopProxyBackend {
    pub fn discover(runner: Arc<dyn CommandRunner>) -> Option<Self> {
        let desktop = runner
            .env_var("XDG_CURRENT_DESKTOP")
            .unwrap_or_default()
            .to_ascii_lowercase();
        let session = runner
            .env_var("DESKTOP_SESSION")
            .unwrap_or_default()
            .to_ascii_lowercase();
        let kde_hint = desktop.contains("kde")
            || desktop.contains("plasma")
            || session.contains("kde")
            || session.contains("plasma")
            || runner.env_var("KDE_FULL_SESSION").as_deref() == Some("true");
        // On a host without a desktop session the command-line tools can
        // still read defaults or write a user's persistent configuration.
        if !kde_hint
            && desktop.trim().is_empty()
            && session.trim().is_empty()
            && !["DISPLAY", "WAYLAND_DISPLAY"].iter().any(|name| {
                runner
                    .env_var(name)
                    .is_some_and(|value| !value.trim().is_empty())
            })
        {
            return None;
        }

        let try_gnome = |r: &dyn CommandRunner| -> Option<LinuxDesktopFlavor> {
            let dbus = r.env_var("DBUS_SESSION_BUS_ADDRESS");
            if dbus.as_deref().is_some_and(|v| v.trim().is_empty()) {
                return None;
            }
            let ok = r
                .run("gsettings", &["get", "org.gnome.system.proxy", "mode"])
                .is_ok_and(|o| o.success);
            ok.then_some(LinuxDesktopFlavor::Gnome)
        };

        let try_kde = |r: &dyn CommandRunner| -> Option<LinuxDesktopFlavor> {
            for (read_bin, write_bin) in [
                ("kreadconfig6", "kwriteconfig6"),
                ("kreadconfig5", "kwriteconfig5"),
            ] {
                let probe_read = r.run(
                    read_bin,
                    &[
                        "--file",
                        "kioslaverc",
                        "--group",
                        "Proxy Settings",
                        "--key",
                        "ProxyType",
                    ],
                );
                let probe_write = r.run(write_bin, &["--help"]);
                if probe_read.is_ok_and(|r| r.success) && probe_write.is_ok_and(|r| r.success) {
                    return Some(LinuxDesktopFlavor::Kde {
                        read_bin,
                        write_bin,
                    });
                }
            }
            None
        };

        let flavor = if kde_hint {
            try_kde(runner.as_ref()).or_else(|| try_gnome(runner.as_ref()))
        } else {
            try_gnome(runner.as_ref()).or_else(|| try_kde(runner.as_ref()))
        }?;
        Some(Self { runner, flavor })
    }

    fn format_gnome_list(items: &[String]) -> String {
        if items.is_empty() {
            return "[]".to_owned();
        }
        let quoted: Vec<String> = items
            .iter()
            .map(|item| {
                let quote = if item.contains('\'') { '"' } else { '\'' };
                let mut value = String::with_capacity(item.len() + 2);
                value.push(quote);
                for ch in item.chars() {
                    if ch == quote || ch == '\\' {
                        value.push('\\');
                    }
                    match ch {
                        '\t' => value.push_str("\\t"),
                        _ => value.push(ch),
                    }
                }
                value.push(quote);
                value
            })
            .collect();
        format!("[{}]", quoted.join(", "))
    }

    fn canonicalize_gnome_val(key: &str, raw: &str) -> Option<String> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return None;
        }
        if key == "ignore-hosts" {
            if trimmed == "@as []" {
                return Some("[]".to_owned());
            }
            // A GVariant array can contain commas, escapes and either kind
            // of quote. Preserve its printed representation for restoration.
            return (trimmed.starts_with('[') && trimmed.ends_with(']'))
                .then(|| trimmed.to_owned());
        }
        Some(trimmed.trim_matches('\'').to_owned())
    }
}

/// An explicit empty string and an absent KDE key require different undo commands.
fn read_kde_entry(
    runner: &dyn CommandRunner,
    read_bin: &str,
    key: &str,
) -> io::Result<Option<String>> {
    const FIRST: &str = "__weneed_missing_proxy_value__";
    const SECOND: &str = "__weneed_missing_proxy_value_second__";
    let read = |default: &str| -> io::Result<String> {
        let res = runner.run(
            read_bin,
            &[
                "--file",
                "kioslaverc",
                "--group",
                "Proxy Settings",
                "--key",
                key,
                "--default",
                default,
            ],
        )?;
        if !res.success {
            return Err(io::Error::other(format!("{read_bin} failed to read {key}")));
        }
        Ok(res
            .stdout
            .strip_suffix('\n')
            .unwrap_or(&res.stdout)
            .to_owned())
    };
    let observed = read(FIRST)?;
    if observed == FIRST {
        match read(SECOND)?.as_str() {
            SECOND => return Ok(None),
            FIRST => {}
            _ => return Err(io::Error::other("KDE setting changed between reads")),
        }
    }
    Ok(Some(observed))
}

impl DesktopKvBackend for LinuxDesktopProxyBackend {
    fn store_identity(&self) -> super::ProxyStore<'_> {
        self.runner.store_identity()
    }

    fn backend_tag(&self) -> &'static str {
        match self.flavor {
            LinuxDesktopFlavor::Gnome => "linux-gnome",
            LinuxDesktopFlavor::Kde { .. } => "linux-kde",
        }
    }

    fn target_entries(&self, plan: &NativeSystemProxyPlan) -> BTreeMap<String, Option<String>> {
        let mut map = BTreeMap::new();
        let ip = plan.endpoint().ip().to_canonical();
        let port = plan.endpoint().port();
        let bypass = resolved_bypass_list(plan, DEFAULT_POSIX_BYPASS_DOMAINS);
        match self.flavor {
            LinuxDesktopFlavor::Gnome => {
                let host = ip.to_string();
                let port_s = port.to_string();
                map.insert(
                    "org.gnome.system.proxy:mode".to_owned(),
                    Some("manual".to_owned()),
                );
                map.insert(
                    "org.gnome.system.proxy:ignore-hosts".to_owned(),
                    Some(Self::format_gnome_list(&bypass)),
                );
                match plan.target_kind() {
                    NativeSystemProxyTargetKind::Http => {
                        map.insert(
                            "org.gnome.system.proxy.http:enabled".to_owned(),
                            Some("true".to_owned()),
                        );
                        map.insert(
                            "org.gnome.system.proxy.http:host".to_owned(),
                            Some(host.clone()),
                        );
                        map.insert(
                            "org.gnome.system.proxy.http:port".to_owned(),
                            Some(port_s.clone()),
                        );
                        map.insert("org.gnome.system.proxy.https:host".to_owned(), Some(host));
                        map.insert("org.gnome.system.proxy.https:port".to_owned(), Some(port_s));
                    }
                    NativeSystemProxyTargetKind::Socks => {
                        map.insert("org.gnome.system.proxy.socks:host".to_owned(), Some(host));
                        map.insert("org.gnome.system.proxy.socks:port".to_owned(), Some(port_s));
                    }
                }
            }
            LinuxDesktopFlavor::Kde { .. } => {
                let host_port = match ip {
                    IpAddr::V4(v4) => format!("{v4}:{port}"),
                    IpAddr::V6(v6) => format!("[{v6}]:{port}"),
                };
                map.insert("ProxyType".to_owned(), Some("1".to_owned()));
                map.insert("NoProxyFor".to_owned(), Some(bypass.join(",")));
                match plan.target_kind() {
                    NativeSystemProxyTargetKind::Http => {
                        let url = format!("http://{host_port}");
                        map.insert("httpProxy".to_owned(), Some(url.clone()));
                        map.insert("httpsProxy".to_owned(), Some(url));
                    }
                    NativeSystemProxyTargetKind::Socks => {
                        map.insert(
                            "socksProxy".to_owned(),
                            Some(format!("socks://{host_port}")),
                        );
                    }
                }
            }
        }
        map
    }

    fn read_entries(
        &self,
        keys_of_interest: &BTreeMap<String, Option<String>>,
    ) -> io::Result<BTreeMap<String, Option<String>>> {
        let mut out = BTreeMap::new();
        match self.flavor {
            LinuxDesktopFlavor::Gnome => {
                for full_key in keys_of_interest.keys() {
                    let Some((schema, key)) = full_key.split_once(':') else {
                        continue;
                    };
                    let res = self.runner.run("gsettings", &["get", schema, key])?;
                    if !res.success {
                        return Err(io::Error::other(format!(
                            "gsettings failed to read {schema}.{key}"
                        )));
                    }
                    let value =
                        Self::canonicalize_gnome_val(key, &res.stdout).ok_or_else(|| {
                            io::Error::other(format!(
                                "invalid gsettings response for {schema}.{key}"
                            ))
                        })?;
                    out.insert(full_key.clone(), Some(value));
                }
            }
            LinuxDesktopFlavor::Kde { read_bin, .. } => {
                for key in keys_of_interest.keys() {
                    let value = read_kde_entry(self.runner.as_ref(), read_bin, key)?;
                    out.insert(key.clone(), value);
                }
            }
        }
        Ok(out)
    }

    fn write_entry(&self, key: &str, value: Option<&str>) -> io::Result<()> {
        match self.flavor {
            LinuxDesktopFlavor::Gnome => {
                let Some((schema, k)) = key.split_once(':') else {
                    return Ok(());
                };
                let res = match value {
                    Some(v) => self.runner.run("gsettings", &["set", schema, k, v])?,
                    None => self.runner.run("gsettings", &["reset", schema, k])?,
                };
                if !res.success {
                    return Err(io::Error::other(format!(
                        "gsettings update {schema}.{k} failed: {}",
                        res.stderr.trim()
                    )));
                }
                Ok(())
            }
            LinuxDesktopFlavor::Kde { write_bin, .. } => {
                let res = match value {
                    Some(v) => self.runner.run(
                        write_bin,
                        &[
                            "--file",
                            "kioslaverc",
                            "--group",
                            "Proxy Settings",
                            "--key",
                            key,
                            "--",
                            v,
                        ],
                    )?,
                    None => self.runner.run(
                        write_bin,
                        &[
                            "--file",
                            "kioslaverc",
                            "--group",
                            "Proxy Settings",
                            "--key",
                            key,
                            "--delete",
                        ],
                    )?,
                };
                if !res.success {
                    return Err(io::Error::other(format!(
                        "{write_bin} update {key} failed: {}",
                        res.stderr.trim()
                    )));
                }
                Ok(())
            }
        }
    }

    fn finish_mutation(&self) {
        if let LinuxDesktopFlavor::Kde { .. } = self.flavor {
            // This best-effort refresh is outside the persisted write and
            // must not turn an applied setting into a failed transaction.
            drop(self.runner.run(
                "dbus-send",
                &[
                    "--type=method_call",
                    "--dest=org.kde.KIO.Scheduler",
                    "/KIO/Scheduler",
                    "org.kde.KIO.Scheduler.reparseSlaveConfiguration",
                    "string:",
                ],
            ));
        }
    }
}
