// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Common socket2 boundary for TCP options. Platform-specific post-protect
//! tuning owns the individual Unix keepalive controls.

use socket2::{Socket, TcpKeepalive};
use std::io;
use std::time::Duration;

pub(crate) fn apply(
    socket: &Socket,
    nodelay: bool,
    keepalive: Option<(bool, u64, u64)>,
    mut warn: impl FnMut(String),
) {
    if let Err(error) = socket.set_tcp_nodelay(nodelay) {
        warn(format!("TCP_NODELAY({nodelay}) degraded: {error}"));
    }
    apply_keepalive(
        keepalive,
        |params| match params {
            Some(config) => socket.set_tcp_keepalive(&config),
            None => socket.set_keepalive(false),
        },
        warn,
    );
}

fn apply_keepalive(
    keepalive: Option<(bool, u64, u64)>,
    set: impl FnOnce(Option<TcpKeepalive>) -> io::Result<()>,
    mut warn: impl FnMut(String),
) {
    let Some((enabled, idle, interval)) = keepalive else {
        return;
    };
    let config = enabled.then(|| {
        TcpKeepalive::new()
            .with_time(Duration::from_secs(idle.max(1)))
            .with_interval(Duration::from_secs(interval.max(1)))
    });
    if let Err(error) = set(config) {
        // socket2 may already have applied a subset of the requested settings.
        if enabled {
            warn(format!(
                "tcpKeepAlive(idle={idle}s, interval={interval}s) degraded: {error}"
            ));
        } else {
            warn(format!("SO_KEEPALIVE(0) degraded: {error}"));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keepalive_warning_reports_the_attempted_setting_only_on_failure() {
        let mut warnings = Vec::new();
        for enabled in [true, false] {
            let config = Some((enabled, 45, 15));
            apply_keepalive(
                config,
                |arg| {
                    assert_eq!(arg.is_some(), enabled);
                    Ok(())
                },
                |warning| warnings.push(warning),
            );
            apply_keepalive(
                config,
                |arg| {
                    assert_eq!(arg.is_some(), enabled);
                    Err(io::Error::other("test failure"))
                },
                |warning| warnings.push(warning),
            );
        }
        apply_keepalive(
            None,
            |_| panic!("omitted option changed"),
            |warning| warnings.push(warning),
        );
        assert_eq!(
            warnings,
            [
                "tcpKeepAlive(idle=45s, interval=15s) degraded: test failure",
                "SO_KEEPALIVE(0) degraded: test failure",
            ]
        );
    }
}
