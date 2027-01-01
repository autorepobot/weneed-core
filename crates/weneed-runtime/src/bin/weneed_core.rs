#![forbid(unsafe_code)]
// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

#![cfg_attr(
    not(test),
    forbid(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::todo,
        clippy::unimplemented,
        clippy::allow_attributes_without_reason,
    )
)]

//! Weneed Core command-line entry.
use std::ffi::OsString;
use std::io::{self, BufRead, Read, Write};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
#[cfg(all(test, unix))]
use std::sync::Condvar;

#[path = "weneed_core/managed_reload.rs"]
mod managed_reload;
use managed_reload::{CliApiReloadCallback, SharedCliHost, wait_for_cli_host_stop};
use std::time::{Duration, Instant};

#[path = "weneed_core/observations.rs"]
mod observations;

use weneed_config_adapter::{NativeLifecyclePlan, load_core_config_json_at};
use weneed_routing_core::{DomainName, FirstAddress, ResolveError, ResolveQuery, Resolver};
use weneed_runtime::{
    AllowAllSocketPolicy, ConfiguredCoreInstanceBuilder, CoreControl, CoreHostPolicy,
    CoreInstanceBuilder, CorePrepareError, CoreReloadError, CoreReloadHost, CoreReloadOptions,
    CoreReloadPermissions, CoreRetirementFailure, CoreRunReport, CoreVlessClientConfig, GrpcCorePolicy,
    GrpcResponsePolicy, PlatformNetwork, PlatformNetworkCoverage,
    PreparedCorePlan, SocksHandshakePolicy, SocksListenerPolicy,
    SocksSessionPolicy, VlessServerCoreReport,
};

struct ConfiguredNamesOnly;
impl Resolver for ConfiguredNamesOnly {
    fn lookup(&self, _: &DomainName, _: ResolveQuery) -> Result<Vec<IpAddr>, ResolveError> {
        Err(ResolveError::failed(
            "configure Core DNS for domain resolution",
        ))
    }
}

fn bounded_file(path: &Path) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    const LIMIT: u64 = 1024 * 1024;
    let metadata = std::fs::metadata(path)?;
    if !metadata.is_file() || metadata.len() > LIMIT {
        return Err("expected a regular file no larger than 1 MiB".into());
    }
    let mut bytes = Vec::new();
    std::fs::File::open(path)?
        .take(LIMIT + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > usize::try_from(LIMIT)? {
        return Err("file exceeds 1 MiB".into());
    }
    Ok(bytes)
}

fn client_dependencies(
    root: Option<&Path>,
) -> Result<CoreVlessClientConfig, Box<dyn std::error::Error>> {
    use rustls::pki_types::CertificateDer;
    use rustls::pki_types::pem::PemObject;
    let roots = if let Some(path) = root {
        let mut roots = rustls::RootCertStore::empty();
        let bytes = bounded_file(path)?;
        let mut count = 0;
        for certificate in CertificateDer::pem_slice_iter(&bytes) {
            count += 1;
            if count > 128 {
                return Err("REALITY roots exceed 128 certificates".into());
            }
            roots.add(certificate?)?;
        }
        if count == 0 {
            return Err("REALITY root PEM contains no certificates".into());
        }
        Some(roots)
    } else {
        None
    };
    Ok(CoreVlessClientConfig::standard(roots)?)
}

#[allow(
    clippy::too_many_lines,
    reason = "exhaustive JSON serialization table covering all VlessServerCoreReport variants"
)]
fn server_receipt(report: &VlessServerCoreReport) -> serde_json::Value {
    match report {
        #[cfg(feature = "transport-httpupgrade")]
        VlessServerCoreReport::HttpUpgrade(raw) => serde_json::json!({
            "transport": "httpupgrade",
            "accepted": raw.accepted_connections(),
            "handshake_failures": raw.handshake_failures(),
            "handshakes_cancelled": raw.handshakes_cancelled(),
            "dispatch_failures": raw.dispatch_failures(),
            "sessions_started": raw.sessions_started(),
            "sessions_completed": raw.sessions_completed(),
            "sessions_blocked": raw.sessions_blocked(),
            "sessions_cancelled": raw.sessions_cancelled(),
            "relay_failures": raw.relay_failures(),
            "first_handshake_failure": raw.first_handshake_failure(),
            "first_dispatch_failure": raw.first_dispatch_failure(),
            "first_relay_failure": raw.first_relay_failure()
        }),
        #[cfg(feature = "transport-legacy-http")]
        VlessServerCoreReport::LegacyHttp(http) => serde_json::json!({
            "transport":"legacy-http",
            "started":http.sessions_started(),"completed":http.sessions_completed(),
            "handshake_failures":http.handshake_failures(),"handshakes_cancelled":http.handshakes_cancelled(),
            "dispatch_failures":http.dispatch_failures(),"relay_failures":http.relay_failures(),
            "first_handshake_failure":http.first_handshake_failure(),
            "first_dispatch_failure":http.first_dispatch_failure(),"first_relay_failure":http.first_relay_failure(),
            "sessions_cancelled":http.sessions_cancelled()
        }),
        #[cfg(feature = "transport-xhttp")]
        VlessServerCoreReport::Xhttp(http) => serde_json::json!({
            "transport":"xhttp", "accepted":http.accepted_connections(),
            "sessions_started":http.sessions_started(),"sessions_completed":http.sessions_completed(),
            "sessions_blocked":http.sessions_blocked(),"sessions_cancelled":http.sessions_cancelled(),
            "handshake_failures":http.handshake_failures(),"handshakes_cancelled":http.handshakes_cancelled(),
            "dispatch_failures":http.dispatch_failures(),"relay_failures":http.relay_failures(),
            "first_handshake_failure":http.first_handshake_failure(),
            "first_dispatch_failure":http.first_dispatch_failure(), "first_relay_failure":http.first_relay_failure(),
        }),
        #[cfg(feature = "transport-xhttp-h3")]
        VlessServerCoreReport::XhttpH3 { sessions, transport, terminal_error } => serde_json::json!({
            "transport": "xhttp-h3",
            "accepted": sessions.accepted_connections(),
            "sessions_started": sessions.sessions_started(),
            "sessions_completed": sessions.sessions_completed(),
            "sessions_blocked": sessions.sessions_blocked(),
            "sessions_cancelled": sessions.sessions_cancelled(),
            "handshake_failures": sessions.handshake_failures(),
            "dispatch_failures": sessions.dispatch_failures(),
            "relay_failures": sessions.relay_failures(),
            "first_handshake_failure": sessions.first_handshake_failure(),
            "first_dispatch_failure": sessions.first_dispatch_failure(),
            "first_relay_failure": sessions.first_relay_failure(),
            "terminal_error": terminal_error,
            "h3": transport.map(|report| {
                let live = report.transport();
                let modes = report.request_counts();
                serde_json::json!({
                    "accepted_connections": report.accepted_connections(),
                    "accepted_requests": report.accepted_requests(),
                    "failed_requests": report.failed_requests(),
                    "failed_connections": report.failed_connections(),
                    "request_failures_dropped": report.request_failures_dropped(),
                    "live": {"sessions": report.live_sessions(), "endpoints": live.endpoints,
                            "connections": live.connections, "requests": live.requests,
                            "tasks": live.tasks, "listeners": live.listeners},
                    "modes": {"packet-up": modes.packet_up, "stream-up": modes.stream_up,
                              "stream-one": modes.stream_one, "stream-down": modes.stream_down}
                })
            }),
        }),
        #[cfg(feature = "transport-mkcp")]
        VlessServerCoreReport::Mkcp(mkcp) => serde_json::json!({
            "transport":"mkcp","accepted":mkcp.accepted_connections(),"sessions_started":mkcp.sessions_started(),
            "sessions_completed":mkcp.sessions_completed(),"sessions_cancelled":mkcp.sessions_cancelled(),
            "handshake_failures":mkcp.handshake_failures(),"dispatch_failures":mkcp.dispatch_failures(),
            "relay_failures":mkcp.relay_failures()
        }),
        #[cfg(feature = "transport-quic")]
        VlessServerCoreReport::Quic { sessions, transport } => serde_json::json!({
            "transport":"quic",
            "accepted":sessions.accepted_connections(),"sessions_started":sessions.sessions_started(),
            "sessions_completed":sessions.sessions_completed(),"sessions_cancelled":sessions.sessions_cancelled(),
            "sessions_blocked":sessions.sessions_blocked(),"handshake_failures":sessions.handshake_failures(),
            "dispatch_failures":sessions.dispatch_failures(),"relay_failures":sessions.relay_failures(),
            "first_handshake_failure":sessions.first_handshake_failure(),"first_dispatch_failure":sessions.first_dispatch_failure(),
            "first_relay_failure":sessions.first_relay_failure(),"quic":observations::quic(*transport)
        }),
        VlessServerCoreReport::Grpc(grpc) => serde_json::json!({
            "parents_accepted":grpc.parents_accepted,"parents_active":grpc.parents_active,"parents_peak":grpc.parents_peak,
            "parent_handshakes_active":grpc.parent_handshakes_active,"parent_handshakes_peak":grpc.parent_handshakes_peak,
            "parent_tasks_started":grpc.parent_tasks_started,"parent_tasks_finished":grpc.parent_tasks_finished,"parent_tasks_joined":grpc.parent_tasks_joined,"parent_task_panics":grpc.parent_task_panics,
            "requests_received":grpc.requests_received,"requests_rejected":grpc.requests_rejected,"request_end_streams_received":grpc.request_end_streams_received,
            "request_read_admissions_stopped":grpc.request_read_admissions_stopped,"queued_rpcs":grpc.queued_rpcs,"queued_rpcs_peak":grpc.queued_rpcs_peak,
            "response_trailers_queued":grpc.response_trailers_queued,
            "pings_sent":grpc.pings_sent,"pings_acknowledged":grpc.pings_acknowledged,"read_progress_frames":grpc.read_progress_frames,
            "keepalive_health_timeouts":grpc.keepalive_health_timeouts,"retained_probe_checks":grpc.retained_probe_checks,
            "first_rpc_identities":grpc.first_rpc_identities.iter().map(|(parent,stream)|serde_json::json!({"parent":parent,"h2_stream_id":stream})).collect::<Vec<_>>(),
            "response_trailers_scope":"successful local send_trailers submission; not peer acknowledgement"
        }),
        VlessServerCoreReport::Group(inbounds) => {
            let receipts = inbounds
                .iter()
                .map(|inbound| {
                    let report = inbound.report.as_deref();
                    #[cfg(feature = "transport-xhttp")]
                    if let Some(report @ VlessServerCoreReport::Xhttp(_)) = report {
                        return serde_json::json!({
                            "inbound_index": inbound.inbound_index, "failed": inbound.failed,
                            "xhttp": server_receipt(report),
                        });
                    }
                    #[cfg(feature = "transport-xhttp-h3")]
                    if let Some(report @ VlessServerCoreReport::XhttpH3 { .. }) = report {
                        return serde_json::json!({
                            "inbound_index": inbound.inbound_index, "failed": inbound.failed,
                            "xhttp": server_receipt(report),
                        });
                    }
                    #[cfg(feature = "transport-httpupgrade")]
                    if let Some(report @ VlessServerCoreReport::HttpUpgrade(_)) = report {
                        return serde_json::json!({
                            "inbound_index": inbound.inbound_index, "failed": inbound.failed,
                            "httpupgrade": server_receipt(report),
                        });
                    }
                    serde_json::json!({
                        "inbound_index": inbound.inbound_index, "failed": inbound.failed,
                        "grpc": report.map(server_receipt),
                    })
                })
                .collect::<Vec<_>>();
            serde_json::json!(receipts)
        }
        _ => serde_json::Value::Null,
    }
}

fn print_cli_info(argument: Option<&str>) -> bool {
    match argument {
        None | Some("-h" | "--help") => {
            println!(concat!(
                "Weneed Core\n",
                "\n",
                "Usage: weneed-core [--config] <core-config.json> [OPTIONS]\n",
                "\n",
                "  --check\n",
                "  --session-record-capacity <0..4096>  Retain per-session diagnostics (default 0)\n",
                "  --tun-legacy-missing-status\n",
                "  --reality-root <CA.pem>\n",
                "  --wintun-dll <wintun.dll>\n",
                "  --wintun-helper <windows-tun-network.ps1>\n",
                "  -h, --help\n",
                "  -V, --version\n",
                "\n",
                "Type snapshot for read-only counters or stop-inbound <index> to request a stop by ",
                "zero-based config index. Press Enter or send EOF to stop the Core.\n",
                "\n",
                "  reload [path] [expectedGen=N] [discardMutations] [--allow-interruption] ",
                "[--allow-without-recovery]\n",
                "  reload signal\n",
                "\n",
                "Reload protects existing connections by default. --allow-interruption permits ",
                "interruption for this request only. --allow-without-recovery additionally accepts ",
                "possible loss of service if the old instance or its stream listeners must stop ",
                "without a prepared fallback. Signals grant neither permission.",
            ));
        }
        Some("-V" | "--version") => {
            println!("Weneed Core {}", env!("CARGO_PKG_VERSION"));
        }
        _ => return false,
    }
    true
}

#[derive(Clone, Default)]
struct CliStartupOptions {
    session_record_capacity: usize,
    #[cfg(all(windows, feature = "tun-tcp"))]
    wintun_dll: Option<PathBuf>,
    #[cfg(all(windows, feature = "tun-tcp"))]
    wintun_helper: Option<PathBuf>,
}

struct CliState {
    host: Option<CoreReloadHost>,
    config_path: PathBuf,
    response: GrpcResponsePolicy,
    root: Option<PathBuf>,
    startup_options: CliStartupOptions,
}

enum CliLoadError {
    InvalidConfig(String),
    Prepare(CorePrepareError),
    Other(String),
}

impl CliLoadError {
    fn into_message(self) -> String {
        match self {
            Self::InvalidConfig(msg) | Self::Other(msg) => msg,
            Self::Prepare(err) => err.to_string(),
        }
    }
}

const DEFAULT_CLI_MAX_ACTIVE_SESSIONS: usize = 8_192;
const DEFAULT_CLI_MAX_PENDING_HANDSHAKES: usize = 512;

fn resolve_cli_listener_active_capacity(
    configuration: &weneed_config_adapter::CoreConfigPlan,
) -> usize {
    let configured = configuration
        .max_connections()
        .max(configuration.limits().max_inbound_connections);
    let requested = usize::try_from(configured).unwrap_or(SocksListenerPolicy::MAX_CAPACITY);
    requested.clamp(
        DEFAULT_CLI_MAX_ACTIVE_SESSIONS,
        SocksListenerPolicy::MAX_CAPACITY,
    )
}

fn build_cli_core_host_policy(
    configuration: &weneed_config_adapter::CoreConfigPlan,
    response: GrpcResponsePolicy,
) -> Result<CoreHostPolicy, CliLoadError> {
    let poll = Duration::from_millis(20);
    let max_outbound_budget = configuration
        .outbounds()
        .iter()
        .map(|outbound| {
            let connect = configuration
                .connection_policy()
                .outbound_connect_timeout(outbound.policy(), outbound.connect_timeout_secs());
            let hs_override = outbound
                .stream()
                .and_then(weneed_config_adapter::StreamPlan::handshake_timeout_secs)
                .or_else(|| match outbound.protocol() {
                    weneed_config_adapter::OutboundProtocolPlan::Hysteria2(p) => {
                        p.handshake_timeout_secs()
                    }
                    weneed_config_adapter::OutboundProtocolPlan::Tuic(p) => {
                        p.handshake_timeout_secs()
                    }
                    weneed_config_adapter::OutboundProtocolPlan::Nowhere(p) => {
                        p.handshake_timeout_secs()
                    }
                    _ => None,
                });
            let handshake = configuration
                .connection_policy()
                .outbound_handshake_timeout(outbound.policy(), hs_override);
            connect.saturating_add(handshake)
        })
        .max()
        .unwrap_or(Duration::from_secs(30));
    let establishment_timeout = Duration::from_secs(30).max(max_outbound_budget);
    let session = SocksSessionPolicy::new(
        SocksHandshakePolicy::new(Duration::from_secs(10), poll)
            .map_err(|e| CliLoadError::Other(e.to_string()))?,
        establishment_timeout,
        poll,
    )
    .map_err(|e| CliLoadError::Other(e.to_string()))?;
    let max_active_sessions = resolve_cli_listener_active_capacity(configuration);
    let listener = SocksListenerPolicy::new(
        DEFAULT_CLI_MAX_PENDING_HANDSHAKES,
        max_active_sessions,
        poll,
        Duration::from_secs(8),
        session,
    )
    .map_err(|e| CliLoadError::Other(e.to_string()))?;
    Ok(
        CoreHostPolicy::new(16, listener, poll, poll, Duration::from_secs(15))
            .map_err(|e| CliLoadError::Other(e.to_string()))?
            .with_grpc(GrpcCorePolicy {
                response,
                rpc_timeout: None,
                idle_retention: Duration::from_secs(30),
                max_connections: 1,
                max_streams_per_connection: 64,
            }),
    )
}

fn prepare_from_json_text(
    text: &str,
    directory: &Path,
    response: GrpcResponsePolicy,
    root: Option<&Path>,
    startup_options: &CliStartupOptions,
) -> Result<(PreparedCorePlan, NativeLifecyclePlan, Vec<String>), CliLoadError> {
    let (prepared, lifecycle, warnings) =
        prepare_snapshot(text, directory, response, root, startup_options)?;
    // Only the current generation keeps the last accepted input. A failed
    // cutover must never reread the candidate from the same mutable file.
    let snapshot = zeroize::Zeroizing::new(text.to_owned());
    let directory = directory.to_owned();
    let root = root.map(Path::to_owned);
    let options = startup_options.clone();
    let prepared = prepared.with_recovery_source(move || {
        prepare_snapshot(&snapshot, &directory, response, root.as_deref(), &options)
            .ok().map(|(plan, _, _)| plan)
    });
    Ok((prepared, lifecycle, warnings))
}

#[allow(
    clippy::too_many_lines,
    reason = "wires platform-specific TUN options across five target_os cfg gates for both Core builder variants"
)]
fn prepare_snapshot(
    text: &str,
    directory: &Path,
    response: GrpcResponsePolicy,
    root: Option<&Path>,
    startup_options: &CliStartupOptions,
) -> Result<(PreparedCorePlan, NativeLifecyclePlan, Vec<String>), CliLoadError> {
    let configuration = load_core_config_json_at(text, directory)
        .map_err(|e| CliLoadError::InvalidConfig(e.to_string()))?;
    let warnings = configuration
        .warnings()
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>();
    let lifecycle = configuration.lifecycle();
    let dependencies = client_dependencies(root).map_err(|e| CliLoadError::Other(e.to_string()))?;
    let policy = build_cli_core_host_policy(&configuration, response)?
        .with_session_record_capacity(startup_options.session_record_capacity)
        .map_err(|e| CliLoadError::Other(e.to_string()))?;
    let platform = PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::all(),
    );
    #[cfg(all(windows, feature = "tun-tcp"))]
    let windows_tun = if configuration.tuns().is_empty() {
        None
    } else {
        let mut opts = weneed_runtime::WindowsSystemTunOptions::new()
            .with_config_dir(directory.to_path_buf());
        if let Some(dll) = startup_options.wintun_dll.as_deref() {
            opts = opts.with_wintun_dll_path(dll.to_path_buf());
        }
        if let Some(helper) = startup_options.wintun_helper.as_deref() {
            opts = opts.with_helper_script_path(helper.to_path_buf());
        }
        Some(opts)
    };
    #[cfg(all(target_os = "linux", feature = "tun-tcp"))]
    let linux_tun = (!configuration.tuns().is_empty()).then(weneed_runtime::LinuxSystemTunOptions::new);
    #[cfg(all(target_os = "android", feature = "tun-tcp"))]
    let android_tun = (!configuration.tuns().is_empty()).then(weneed_runtime::AndroidSystemTunOptions::new);
    #[cfg(all(target_os = "macos", feature = "tun-tcp"))]
    let darwin_tun = (!configuration.tuns().is_empty()).then(weneed_runtime::DarwinSystemTunOptions::new);
    #[cfg(all(target_os = "freebsd", feature = "tun-tcp"))]
    let freebsd_tun = (!configuration.tuns().is_empty()).then(weneed_runtime::FreeBsdSystemTunOptions::new);
    let prepared = if configuration.dns().is_some() {
        let builder = ConfiguredCoreInstanceBuilder::new(configuration, FirstAddress, platform, policy)
            .with_vless_client(dependencies);
        #[cfg(all(windows, feature = "tun-tcp"))]
        let builder = if let Some(opts) = windows_tun {
            builder.with_windows_system_tun(opts)
        } else {
            builder
        };
        #[cfg(all(target_os = "linux", feature = "tun-tcp"))]
        let builder = if let Some(opts) = linux_tun {
            builder.with_linux_system_tun(opts)
        } else {
            builder
        };
        #[cfg(all(target_os = "android", feature = "tun-tcp"))]
        let builder = if let Some(opts) = android_tun {
            builder.with_android_system_tun(opts)
        } else {
            builder
        };
        #[cfg(all(target_os = "macos", feature = "tun-tcp"))]
        let builder = if let Some(opts) = darwin_tun {
            builder.with_darwin_system_tun(opts)
        } else {
            builder
        };
        #[cfg(all(target_os = "freebsd", feature = "tun-tcp"))]
        let builder = if let Some(opts) = freebsd_tun {
            builder.with_freebsd_system_tun(opts)
        } else {
            builder
        };
        builder.prepare()
    } else {
        let builder = CoreInstanceBuilder::new(
            configuration,
            ConfiguredNamesOnly,
            FirstAddress,
            platform,
            policy,
        )
        .with_vless_client(dependencies);
        #[cfg(all(windows, feature = "tun-tcp"))]
        let builder = if let Some(opts) = windows_tun {
            builder.with_windows_system_tun(opts)
        } else {
            builder
        };
        #[cfg(all(target_os = "linux", feature = "tun-tcp"))]
        let builder = if let Some(opts) = linux_tun {
            builder.with_linux_system_tun(opts)
        } else {
            builder
        };
        #[cfg(all(target_os = "android", feature = "tun-tcp"))]
        let builder = if let Some(opts) = android_tun {
            builder.with_android_system_tun(opts)
        } else {
            builder
        };
        #[cfg(all(target_os = "macos", feature = "tun-tcp"))]
        let builder = if let Some(opts) = darwin_tun {
            builder.with_darwin_system_tun(opts)
        } else {
            builder
        };
        #[cfg(all(target_os = "freebsd", feature = "tun-tcp"))]
        let builder = if let Some(opts) = freebsd_tun {
            builder.with_freebsd_system_tun(opts)
        } else {
            builder
        };
        builder.prepare()
    }
    .map_err(CliLoadError::Prepare)?;
    Ok((prepared, lifecycle, warnings))
}

fn read_config_file_utf8(path: &Path) -> Result<(PathBuf, String), CliLoadError> {
    let abs_path = std::path::absolute(path).map_err(|e| CliLoadError::Other(e.to_string()))?;
    let source = bounded_file(&abs_path).map_err(|e| CliLoadError::Other(e.to_string()))?;
    let text = String::from_utf8(source)
        .map_err(|e| CliLoadError::InvalidConfig(e.to_string()))?;
    let stripped = if let Some(rest) = text.strip_prefix('\u{feff}') {
        rest.to_owned()
    } else {
        text
    };
    Ok((abs_path, stripped))
}

fn prepare_from_file(
    path: &Path,
    response: GrpcResponsePolicy,
    root: Option<&Path>,
    startup_options: &CliStartupOptions,
) -> Result<(PreparedCorePlan, NativeLifecyclePlan, Vec<String>), String> {
    let (abs_path, text) = read_config_file_utf8(path).map_err(CliLoadError::into_message)?;
    let directory = abs_path
        .parent()
        .ok_or_else(|| "configuration path requires a directory".to_owned())?;
    prepare_from_json_text(&text, directory, response, root, startup_options)
        .map_err(CliLoadError::into_message)
}

fn load_api_reload_candidate(
    config_path: &Path,
    inline_json: Option<&str>,
    response: GrpcResponsePolicy,
    root: Option<&Path>,
    startup_options: &CliStartupOptions,
) -> Result<(PreparedCorePlan, NativeLifecyclePlan, Vec<String>), CliLoadError> {
    if let Some(inline_json) = inline_json {
        let abs = std::path::absolute(config_path).map_err(|e| CliLoadError::Other(e.to_string()))?;
        let dir = abs
            .parent()
            .ok_or_else(|| CliLoadError::Other("configuration path requires a directory".to_owned()))?;
        let stripped = inline_json.strip_prefix('\u{feff}').unwrap_or(inline_json);
        return prepare_from_json_text(stripped, dir, response, root, startup_options);
    }
    let (abs, text) = read_config_file_utf8(config_path)?;
    let dir = abs
        .parent()
        .ok_or_else(|| CliLoadError::Other("configuration path requires a directory".to_owned()))?;
    prepare_from_json_text(&text, dir, response, root, startup_options)
}

struct ParsedCliOptions {
    response: GrpcResponsePolicy,
    root: Option<PathBuf>,
    check: bool,
    system_proxy_reg_key: Option<String>,
    dhcp_test_override: Option<String>,
    mdns_test_override: Option<String>,
    startup_options: CliStartupOptions,
}

fn next_utf8_option<'a>(
    options: &mut impl Iterator<Item = &'a OsString>,
    missing_msg: &'static str,
    utf8_msg: &'static str,
) -> Result<String, Box<dyn std::error::Error>> {
    let raw = options.next().ok_or(missing_msg)?;
    raw.to_str()
        .map(ToOwned::to_owned)
        .ok_or_else(|| utf8_msg.into())
}

fn parse_cli_options(tail: &[OsString]) -> Result<ParsedCliOptions, Box<dyn std::error::Error>> {
    let mut response = GrpcResponsePolicy::Strict;
    let mut root: Option<PathBuf> = None;
    let mut check = false;
    let mut system_proxy_reg_key: Option<String> = None;
    let mut dhcp_test_override: Option<String> = None;
    let mut mdns_test_override: Option<String> = None;
    let mut session_record_capacity = None;
    let mut wintun_dll: Option<PathBuf> = None;
    let mut wintun_helper: Option<PathBuf> = None;
    let mut options = tail.iter();
    while let Some(option) = options.next() {
        match option.to_str() {
            Some("--check") if !check => check = true,
            Some("--tun-legacy-missing-status") => {
                response = GrpcResponsePolicy::TunLegacyMissingStatus;
            }
            Some("--reality-root") if root.is_none() => {
                root = Some(PathBuf::from(
                    options
                        .next()
                        .ok_or("--reality-root requires a CA.pem path")?,
                ));
            }
            Some("--system-proxy-reg-key") if system_proxy_reg_key.is_none() => {
                system_proxy_reg_key = Some(next_utf8_option(
                    &mut options,
                    "--system-proxy-reg-key requires an HKCU\\... registry path",
                    "--system-proxy-reg-key must be valid UTF-8",
                )?);
            }
            Some("--dhcp-test-override") => {
                let spec = next_utf8_option(
                    &mut options,
                    "--dhcp-test-override requires a key=ip:port specification",
                    "--dhcp-test-override must be valid UTF-8",
                )?;
                dhcp_test_override = Some(match dhcp_test_override {
                    Some(prev) => format!("{prev},{spec}"),
                    None => spec,
                });
            }
            Some("--mdns-test-endpoint") if mdns_test_override.is_none() => {
                mdns_test_override = Some(next_utf8_option(
                    &mut options,
                    "--mdns-test-endpoint requires an ip:port socket address",
                    "--mdns-test-endpoint must be valid UTF-8",
                )?);
            }
            Some("--session-record-capacity") if session_record_capacity.is_none() => {
                let capacity = options
                    .next()
                    .and_then(|value| value.to_str())
                    .and_then(|value| value.parse::<usize>().ok())
                    .filter(|&value| value <= CoreHostPolicy::MAX_SESSION_RECORD_CAPACITY)
                    .ok_or("--session-record-capacity requires an integer from 0 to 4096")?;
                session_record_capacity = Some(capacity);
            }
            Some("--wintun-dll") if wintun_dll.is_none() => {
                wintun_dll = Some(PathBuf::from(
                    options
                        .next()
                        .ok_or("--wintun-dll requires a wintun.dll path")?,
                ));
            }
            Some("--wintun-helper") if wintun_helper.is_none() => {
                wintun_helper = Some(PathBuf::from(
                    options
                        .next()
                        .ok_or("--wintun-helper requires a windows-tun-network.ps1 path")?,
                ));
            }
            _ => return Err("unrecognized or duplicate command-line option".into()),
        }
    }
    #[cfg(not(all(windows, feature = "tun-tcp")))]
    let _ = (&wintun_dll, &wintun_helper);
    Ok(ParsedCliOptions {
        response,
        root,
        check,
        system_proxy_reg_key,
        dhcp_test_override,
        mdns_test_override,
        startup_options: CliStartupOptions {
            session_record_capacity: session_record_capacity.unwrap_or(0),
            #[cfg(all(windows, feature = "tun-tcp"))]
            wintun_dll,
            #[cfg(all(windows, feature = "tun-tcp"))]
            wintun_helper,
        },
    })
}

fn parse_cli_config_and_options(
    args: &[OsString],
) -> Result<Option<(PathBuf, ParsedCliOptions)>, Box<dyn std::error::Error>> {
    let (path, tail) = match args {
        [flag, path, tail @ ..] if flag == "--config" => (PathBuf::from(path), tail),
        [flag] if flag == "--config" => return Err("--config requires a path".into()),
        [path, tail @ ..] => (PathBuf::from(path), tail),
        [] => return Ok(None),
    };
    let opts = parse_cli_options(tail)?;
    Ok(Some((path, opts)))
}

fn run_cli_host(
    shared: &Arc<SharedCliHost>,
    core_started_at: Instant,
) -> Result<(), Box<dyn std::error::Error>> {
    #[cfg(unix)]
    let sighup_listener = match spawn_unix_sighup_listener(Arc::clone(shared)) {
        Ok(listener) => listener,
        Err(err) => {
            if let Some(host) = shared
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .host
                .take()
            {
                let _ = host.shutdown_and_take_control();
            }
            return Err(err.into());
        }
    };
    let input_error = Arc::new(Mutex::new(None));
    let input_shared = Arc::clone(shared);
    let command_error = Arc::clone(&input_error);
    // A blocked stdin reader must be allowed to outlive the Core in this process.
    let _stdin = std::thread::Builder::new()
        .name("weneed-core-stdin".into())
        .spawn(move || read_commands(&input_shared, &command_error))?;

    let host = wait_for_cli_host_stop(shared);
    #[cfg(unix)]
    sighup_listener.shutdown_and_join();
    let generation = host.as_ref().map(|host| ReceiptGeneration {
        config: host.current_config_gen(),
        instance: host.current_instance_generation(),
    });
    let (last_control, wait_res) = match host {
        Some(host) => host.shutdown_and_take_control(),
        None => (None, Ok(None)),
    };
    let report = wait_res?;
    // Finish any command already in flight before publishing the terminal receipt.
    let input_error = input_error
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .take();
    for line in weneed_runtime::h2_diag_observe::report_lines() {
        eprintln!("H2_DIAG|{line}");
    }
    if let (Some(control), Some(report), Some(generation)) = (last_control, report, generation) {
        println!(
            "{}",
            stop_receipt(&control, &report, core_started_at, generation)
        );
        if !report.is_clean() {
            return Err("Core stopped with runtime or cleanup failures".into());
        }
    }
    if let Some(error) = input_error {
        return Err(error.into());
    }
    Ok(())
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    if print_cli_info(args.first().and_then(|arg| arg.to_str())) {
        return Ok(());
    }
    let Some((raw_path, opts)) = parse_cli_config_and_options(&args)? else {
        return Ok(());
    };
    if let Some(reg_key) = &opts.system_proxy_reg_key {
        weneed_runtime::set_process_default_registry_key(reg_key)
            .map_err(|msg| -> Box<dyn std::error::Error> { msg.into() })?;
    }
    if let Some(spec) = &opts.dhcp_test_override {
        weneed_runtime::set_process_dhcp_test_override(spec)
            .map_err(|msg| -> Box<dyn std::error::Error> { msg.into() })?;
    }
    if let Some(ep) = &opts.mdns_test_override {
        weneed_runtime::set_process_mdns_test_endpoint(ep)
            .map_err(|msg| -> Box<dyn std::error::Error> { msg.into() })?;
    }
    let (path, raw_cfg) = read_config_file_utf8(&raw_path)
        .map_err(|err| -> Box<dyn std::error::Error> { err.into_message().into() })?;
    if !opts.check {
        weneed_runtime::bootstrap_linux_userns_for_config_json(&raw_cfg)
            .map_err(|msg| -> Box<dyn std::error::Error> { msg.into() })?;
    }
    let directory = path
        .parent()
        .ok_or("configuration path requires a directory")?;
    let (prepared, lifecycle, warnings) = prepare_from_json_text(
        &raw_cfg,
        directory,
        opts.response,
        opts.root.as_deref(),
        &opts.startup_options,
    )
    .map_err(|err| -> Box<dyn std::error::Error> { err.into_message().into() })?;
    for warning in warnings {
        eprintln!("{warning}");
    }
    if opts.check {
        for (level, message) in prepared.quic_capacity_diagnostics() {
            eprintln!("{} [quic.memory] {message}", level.as_str().to_ascii_uppercase());
        }
        for (level, message) in prepared.nowhere_handshake_diagnostics() {
            eprintln!("{} [nowhere] {message}", level.as_str().to_ascii_uppercase());
        }
        let api_addrs: Vec<String> = prepared
            .api_listener_addrs()
            .iter()
            .map(ToString::to_string)
            .collect();
        drop(prepared);
        println!(
            "{}",
            serde_json::json!({
                "event":"GRPC_CORE_PREPARED",
                "listeners_started":0,
                "apiListenerAddrs": api_addrs
            })
        );
        return Ok(());
    }
    let shared = SharedCliHost::new(CliState {
        host: None,
        config_path: path,
        response: opts.response,
        root: opts.root,
        startup_options: opts.startup_options,
    });
    if let Some(bridge) = prepared.control().api_bridge() {
        bridge.set_reload_callback(Arc::new(CliApiReloadCallback {
            shared: Arc::downgrade(&shared),
        }));
    }
    let core_started_at = Instant::now();
    let core = prepared.start()?;
    let api_addrs = core.api_listener_addrs().to_vec();
    println!(
        "Weneed Core running on {:?}; response policy: {:?}; press Enter to stop",
        core.listener_addrs(),
        opts.response
    );
    if !api_addrs.is_empty() {
        println!("Weneed Core API listening on {api_addrs:?}");
    }
    shared.install_active(core, lifecycle);
    run_cli_host(&shared, core_started_at)
}

const MAX_CLI_COMMAND_LINE_BYTES: usize = 64 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum CliCommandLineRead {
    Line,
    Overlong,
    Eof,
}

fn read_bounded_command_line<R: BufRead>(
    reader: &mut R,
    raw_line: &mut Vec<u8>,
) -> io::Result<CliCommandLineRead> {
    raw_line.clear();
    let read = reader
        .by_ref()
        .take((MAX_CLI_COMMAND_LINE_BYTES + 1) as u64)
        .read_until(b'\n', raw_line)?;
    if read == 0 {
        return Ok(CliCommandLineRead::Eof);
    }
    if raw_line.len() <= MAX_CLI_COMMAND_LINE_BYTES {
        return Ok(CliCommandLineRead::Line);
    }

    if !raw_line.ends_with(b"\n") {
        // Discard only the remainder of this overlong line. `fill_buf`/`consume`
        // avoids both unbounded allocation and consuming bytes from the next command.
        loop {
            let (consumed, found_newline) = {
                let available = reader.fill_buf()?;
                if let Some(position) = available.iter().position(|&byte| byte == b'\n') {
                    (position + 1, true)
                } else {
                    (available.len(), false)
                }
            };
            reader.consume(consumed);
            if found_newline || consumed == 0 {
                break;
            }
        }
    }
    Ok(CliCommandLineRead::Overlong)
}

fn report_command_input_error(out: &mut dyn io::Write, error: &str) -> io::Result<bool> {
    writeln!(
        out,
        "{}",
        serde_json::json!({
            "event": "CLI_COMMAND",
            "ok": false,
            "error": error
        })
    )?;
    out.flush()?;
    Ok(true)
}

fn dispatch_raw_command_bytes(
    shared: &Arc<SharedCliHost>,
    raw_line: &[u8],
    out: &mut dyn io::Write,
) -> io::Result<bool> {
    let Ok(line) = std::str::from_utf8(raw_line) else {
        return report_command_input_error(out, "command input must be valid UTF-8");
    };
    handle_command(shared, line.trim())
}

fn read_commands(shared: &Arc<SharedCliHost>, input_error: &Mutex<Option<io::Error>>) {
    let stdin = io::stdin();
    read_commands_from(&mut stdin.lock(), shared, input_error);
}

fn read_commands_from(
    reader: &mut impl BufRead,
    shared: &Arc<SharedCliHost>,
    input_error: &Mutex<Option<io::Error>>,
) {
    let mut raw_line = Vec::new();
    loop {
        let read = match read_bounded_command_line(reader, &mut raw_line) {
            Ok(input) => input,
            Err(cause) => {
                shared.stop_on_read_error(input_error, cause);
                return;
            }
        };
        // Publish stop intent before taking the state lock held during cutover.
        if matches!(read, CliCommandLineRead::Eof)
            || (matches!(read, CliCommandLineRead::Line) && raw_line.iter().all(u8::is_ascii_whitespace))
        {
            shared.request_stop();
        }
        let mut error = input_error
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let active_done = shared
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .host
            .as_ref()
            .is_none_or(CoreReloadHost::is_active_finished);
        if active_done {
            return;
        }
        let outcome = match read {
            CliCommandLineRead::Eof => Ok(false),
            CliCommandLineRead::Overlong => {
                let mut stdout = io::stdout();
                report_command_input_error(&mut stdout, "command input exceeds 64 KiB")
            }
            CliCommandLineRead::Line => {
                let mut stdout = io::stdout();
                dispatch_raw_command_bytes(shared, &raw_line, &mut stdout)
            }
        };
        match outcome {
            Ok(true) => continue,
            Ok(false) => {}
            Err(cause) => *error = Some(cause),
        }
        shared.request_stop();
        return;
    }
}

fn handle_select_command<'a>(
    shared: &Arc<SharedCliHost>,
    mut fields: impl Iterator<Item = &'a str>,
) -> io::Result<bool> {
    let Some(group_tag) = fields.next() else {
        return Ok(false);
    };
    let Some(member_tag) = fields.next() else {
        return Ok(false);
    };
    if fields.next().is_some() {
        return Ok(false);
    }
    let control = shared
        .state
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .host
        .as_ref()
        .and_then(CoreReloadHost::active_control);
    match control.map(|c| c.select_outbound_group(group_tag, member_tag)) {
        Some(Ok(changed)) => {
            writeln!(
                io::stdout(),
                "{}",
                serde_json::json!({
                    "event": "GROUP_SELECT",
                    "ok": true,
                    "changed": changed,
                    "group": group_tag,
                    "selected": member_tag
                })
            )?;
        }
        Some(Err(err)) => {
            writeln!(
                io::stdout(),
                "{}",
                serde_json::json!({
                    "event": "GROUP_SELECT",
                    "ok": false,
                    "group": group_tag,
                    "error": err.to_string()
                })
            )?;
        }
        None => return Ok(false),
    }
    io::stdout().flush()?;
    Ok(true)
}

fn handle_mode_command<'a>(
    shared: &Arc<SharedCliHost>,
    mut fields: impl Iterator<Item = &'a str>,
) -> io::Result<bool> {
    let Some(mode_name) = fields.next() else {
        return Ok(false);
    };
    if fields.next().is_some() {
        return Ok(false);
    }
    let control = shared
        .state
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .host
        .as_ref()
        .and_then(CoreReloadHost::active_control);
    match control.map(|c| c.select_route_mode(mode_name)) {
        Some(Ok((canonical, changed))) => {
            writeln!(
                io::stdout(),
                "{}",
                serde_json::json!({
                    "event": "ROUTE_MODE",
                    "ok": true,
                    "mode": canonical,
                    "changed": changed
                })
            )?;
        }
        Some(Err(err)) => {
            writeln!(
                io::stdout(),
                "{}",
                serde_json::json!({
                    "event": "ROUTE_MODE",
                    "ok": false,
                    "error": err.to_string()
                })
            )?;
        }
        None => return Ok(false),
    }
    io::stdout().flush()?;
    Ok(true)
}

fn build_snapshot_groups(control: &CoreControl) -> Vec<serde_json::Value> {
    control
        .outbound_group_snapshots()
        .into_iter()
        .map(|g| {
            let members: Vec<_> = g
                .members
                .into_iter()
                .map(|m| {
                    serde_json::json!({
                        "tag": m.tag,
                        "healthy": m.healthy,
                        "rttMs": m.last_rtt_ms,
                        "failures": m.consecutive_failures,
                    })
                })
                .collect();
            serde_json::json!({
                "tag": g.tag,
                "kind": g.kind.as_str(),
                "selected": g.selected,
                "supportsTcp": g.supports_tcp,
                "supportsUdp": g.supports_udp,
                "uiIcon": g.ui_icon,
                "members": members,
            })
        })
        .collect()
}

fn build_snapshot_servers(control: &CoreControl) -> Vec<serde_json::Value> {
    control
        .native_vless_server_snapshots()
        .iter()
        .map(|(index, server)| {
            serde_json::json!({
                "inbound_index": index,
                "listener_alive": server.listener_alive,
                "owner_alive": server.owner_alive,
                "runtime_alive": server.runtime_alive,
                "bridge_worker_alive": server.bridge_worker_alive,
            })
        })
        .collect()
}

fn retirement_failure_json(failure: Option<&CoreRetirementFailure>) -> serde_json::Value {
    match failure {
        None => serde_json::Value::Null,
        Some(CoreRetirementFailure::Wait(error)) => {
            serde_json::json!({"kind": "wait", "error": error.to_string()})
        }
        Some(CoreRetirementFailure::SupervisorJoinPanicked) => {
            serde_json::json!({"kind": "supervisorJoinPanicked"})
        }
        Some(CoreRetirementFailure::ApiListenerJoinFailed) => {
            serde_json::json!({"kind": "apiListenerJoinFailed"})
        }
        Some(CoreRetirementFailure::UncleanReport(report)) => serde_json::json!({
            "kind": "uncleanReport",
            "runtimeFailure": report.runtime_failure().map(|failure| format!("{failure:?}")),
            "cleanupFailures": report.cleanup_failures().len(),
            "cleanupFailuresTruncated": report.cleanup_failures_truncated(),
            "shutdownBoundExceeded": report.shutdown_bound_exceeded(),
        }),
    }
}

fn write_snapshot_command(shared: &Arc<SharedCliHost>) -> io::Result<bool> {
    let (control, reload_snap, instance) = {
        let mut guard = shared
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(host) = guard.host.as_mut() else {
            return Ok(false);
        };
        let snap = host.snapshot();
        let ctrl = host.active_control();
        (ctrl, snap, host.current_instance_generation())
    };
    let Some(control) = control else {
        return Ok(false);
    };
    #[cfg(feature = "quic")]
    let quic_memory = {
        let memory = control.quic_memory_snapshot();
        serde_json::json!({
            "limit_bytes": memory.limit_bytes, "used_bytes": memory.used_bytes,
            "peak_used_bytes": memory.peak_used_bytes,
            "budget_waits_total": memory.budget_waits_total,
            "rejected_total": memory.rejected_total
        })
    };
    #[cfg(not(feature = "quic"))]
    let quic_memory = serde_json::Value::Null;
    let snapshot = control.native_raw_socks_snapshot();
    let storage = control.native_raw_socks_memory_snapshot();
    #[cfg(feature = "tun-tcp")]
    let tun = observations::tun_sessions(control.tun_session_snapshot());
    #[cfg(not(feature = "tun-tcp"))]
    let tun = serde_json::Value::Null;
    #[cfg(feature = "transport-mkcp")]
    let mkcp = snapshot
        .as_ref()
        .and_then(|snapshot| snapshot.mkcp)
        .map(observations::mkcp);
    #[cfg(not(feature = "transport-mkcp"))]
    let mkcp = serde_json::Value::Null;
    #[cfg(feature = "quic")]
    let quic = snapshot
        .as_ref()
        .and_then(|snapshot| snapshot.quic)
        .map(observations::quic);
    #[cfg(not(feature = "quic"))]
    let quic = serde_json::Value::Null;
    let servers = build_snapshot_servers(&control);
    let resource_reload = reload_snap.resource_reload;
    let groups = build_snapshot_groups(&control);
    let addresses = |items: &[std::net::SocketAddr]| {
        items.iter().map(ToString::to_string).collect::<Vec<_>>()
    };
    let listener_addrs = addresses(&reload_snap.listener_addrs);
    let api_listener_addrs = addresses(&reload_snap.api_listener_addrs);
    let ntp = control.ntp_snapshot();
    let route_mode = control.route_mode_snapshot();
    let retired_failure = retirement_failure_json(reload_snap.last_retired_failure.as_ref());
    writeln!(
        io::stdout(),
        "{}",
        serde_json::json!({
            "event":"GRPC_CORE_SNAPSHOT",
            "configGen": reload_snap.config_gen,
            "instanceGeneration": instance,
            "hasRuntimeMutations": reload_snap.has_runtime_mutations,
            "drainingGenerations": reload_snap.draining_generations,
            "lastRecovery": reload_snap.last_recovery.map(weneed_runtime::CoreReloadRecovery::as_str),
            "retiredGenerations": reload_snap.retired_generations, "retiredFailedGenerations": reload_snap.retired_failed_generations, "lastRetiredFailure": retired_failure,
            "listenerAddrs": listener_addrs,
            "apiListenerAddrs": api_listener_addrs,
            "groups": groups,
            "routeMode": {
                "configured": route_mode.configured, "modes": route_mode.modes,
                "defaultMode": route_mode.default_mode, "activeMode": route_mode.active_mode,
                "storeMode": route_mode.store_mode,
            },
            "ntp": {
                "enabled": ntp.enabled, "synced": ntp.synced, "offsetMs": ntp.offset_ms,
                "lastSyncUnixMs": ntp.last_sync_unix_ms, "lastRttMs": ntp.last_rtt_ms,
                "syncCount": ntp.sync_count, "failureCount": ntp.failure_count,
            },
            "reports_completed":snapshot.as_ref().map(|snapshot|snapshot.reports_completed),
            "session_outcomes":observations::session_outcomes(snapshot.as_ref()),
            "tun_sessions":tun,
            "session_record_capacity":storage.as_ref().map(|memory|memory.queue_limit),
            "records_queued":storage.as_ref().map(|memory|memory.queue_len),
            "records_taken":storage.as_ref().map(observations::taken),
            "record_storage_bytes":storage.as_ref().map(|memory|memory.queue_capacity_bytes),
            "record_string_capacity_bytes":storage.as_ref().map(|memory|memory.queue_string_capacity_bytes),
            "records_dropped":snapshot.as_ref().map(|snapshot|snapshot.records_dropped),
            "active":snapshot.as_ref().map(weneed_runtime::CoreNativeRawSocksSnapshot::active_sessions),
            "raw_io":snapshot.as_ref().map(|snapshot|snapshot.raw_io),
            "servers":servers, "mkcp":mkcp, "quic":quic,
            "quic_memory":quic_memory,
            "resourceReload":{
                "tlsAuthGen":resource_reload.tls_auth_gen,
                "serverClientAuthGen":resource_reload.server_client_auth_gen,
                "serverCertGen":resource_reload.server_cert_gen,
                "hostsGen":resource_reload.hosts_gen,
                "reloadSuccesses":resource_reload.reload_successes,
                "reloadFailures":resource_reload.reload_failures,
            },
            "scope":"read-only counters; records not drained and lifecycle unchanged"
        })
    )?;
    io::stdout().flush()?;
    Ok(true)
}

fn handle_command(shared: &Arc<SharedCliHost>, command: &str) -> io::Result<bool> {
    let mut fields = command.split_whitespace();
    match fields.next() {
        Some("stop-inbound") => {
            let index = fields.next().and_then(|value| value.parse::<usize>().ok());
            let index = index.filter(|_| fields.next().is_none());
            let control = shared
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .host
                .as_ref()
                .and_then(CoreReloadHost::active_control);
            let requested = index
                .and_then(|i| control.map(|c| c.request_stop_vless_inbound(i)))
                .unwrap_or(false);
            writeln!(
                io::stdout(),
                "{}",
                serde_json::json!({
                    "event": "VLESS_INBOUND_STOP_REQUEST",
                    "inbound_index": index,
                    "requested": requested
                })
            )?;
            io::stdout().flush()?;
            Ok(true)
        }
        Some("select") => handle_select_command(shared, fields),
        Some("mode") => handle_mode_command(shared, fields),
        Some("mark-mutation") => {
            if fields.next().is_some() {
                return Ok(false);
            }
            let mut guard = shared
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let Some(host) = guard.host.as_mut() else {
                return Ok(false);
            };
            let config_gen = host.mark_runtime_mutation().map_err(io::Error::other)?;
            writeln!(
                io::stdout(),
                "{}",
                serde_json::json!({
                    "event": "CORE_MUTATION",
                    "configGen": config_gen,
                    "hasRuntimeMutations": true
                })
            )?;
            io::stdout().flush()?;
            Ok(true)
        }
        Some("reload") => {
            let rest = command.strip_prefix("reload").unwrap_or("");
            match parse_reload_command_line(rest) {
                ReloadParseOutcome::Request(req) => {
                    let mut out = io::stdout();
                    let handled = if req.is_default_signal_reload() {
                        execute_signal_reload(shared, &mut out)?
                    } else {
                        execute_core_reload(shared, req, &mut out)?
                    };
                    out.flush()?;
                    Ok(handled)
                }
                ReloadParseOutcome::InvalidExpectedGen => {
                    writeln!(
                        io::stdout(),
                        "{}",
                        serde_json::json!({"event":"CORE_RELOAD","ok":false,"conflict":false,"error":"invalid expectedGen"})
                    )?;
                    io::stdout().flush()?;
                    Ok(true)
                }
                ReloadParseOutcome::Malformed => {
                    writeln!(
                        io::stdout(),
                        "{}",
                        serde_json::json!({"event":"CORE_RELOAD","ok":false,"conflict":false,"error":"malformed reload command; quote paths containing spaces"})
                    )?;
                    io::stdout().flush()?;
                    Ok(true)
                }
            }
        }
        Some("snapshot") => {
            if fields.next().is_some() {
                return Ok(false);
            }
            write_snapshot_command(shared)
        }
        None | Some(_) => Ok(false),
    }
}

#[derive(Clone, Copy)]
struct ReceiptGeneration {
    config: u64,
    instance: u64,
}

fn stop_receipt(
    control: &CoreControl,
    report: &CoreRunReport,
    core_started_at: Instant,
    generation: ReceiptGeneration,
) -> serde_json::Value {
    let totals = control.native_session_totals().unwrap_or_default();
    let snapshot = report.native_raw_socks().map(|raw| &raw.snapshot);
    #[cfg(feature = "tun-tcp")]
    let tun = observations::tun_sessions(report.tun_session_snapshot());
    #[cfg(not(feature = "tun-tcp"))]
    let tun = serde_json::Value::Null;
    let records = control.drain_native_raw_socks_sessions();
    let storage = control.native_raw_socks_memory_snapshot();
    let drained = records.len();
    for record in records {
        println!("{}", observations::session(&record, generation.instance));
    }
    let observed_first_failures: std::collections::BTreeMap<_, _> = totals
        .first_failures
        .groups()
        .iter()
        .map(|((phase, kind), count)| (format!("{phase:?}/{kind:?}"), *count))
        .collect();
    let server_raw = control.native_vless_server_snapshots().iter().map(|(index,s)|serde_json::json!({
        "inbound_index":index,"active":s.active,"handshakes":s.handshakes,"raw_io":s.raw_io,"session_tasks":s.session_tasks,
        "first_negotiated_alpn":s.first_negotiated_alpn.as_deref().map(|value| String::from_utf8_lossy(value)),
        "different_alpn_selections":s.different_alpn_selections,
        "tls13_handshakes":s.tls13_handshakes,"tls_handshake_failures":s.tls_handshake_failures,
        "sessions_started":s.sessions_started,"sessions_completed":s.sessions_completed,"sessions_cancelled":s.sessions_cancelled,
        "frontend_drain_timed_out":s.frontend_drain_timed_out,
        "ws_closure":observations::server_ws(s,core_started_at),
        "reserved_active":s.reserved_active,"reserved_handshakes":s.reserved_handshakes,"worker_threads":s.worker_threads,
        "tasks_started":s.tasks_started,"tasks_finished":s.tasks_finished,"tasks_joined":s.tasks_joined,"tasks_aborted":s.tasks_aborted,"task_panics":s.task_panics,
        "bridge_active":s.bridge_active,"bridge_queued":s.bridge_queued,"bridge_inflight":s.bridge_inflight,"bridge_worker_alive":s.bridge_worker_alive,
        "raw_reads_pending":s.raw_reads_pending,"raw_writes_pending":s.raw_writes_pending,"raw_shutdowns_pending":s.raw_shutdowns_pending,
        "encryption_connection_capacity":s.encryption_buffers.handshake_capacity+s.encryption_buffers.header_capacity+s.encryption_buffers.fill_capacity+s.encryption_buffers.facade_capacity+s.encryption_buffers.codec_capacity,
        "encryption_facade_bytes":s.encryption_buffers.facade_bytes,
        "encryption_one_rtt_handshakes":s.encryption_one_rtt_handshakes,
        "encryption_zero_rtt_handshakes":s.encryption_zero_rtt_handshakes,
        "encryption_direct_read_committed":s.encryption_direct_read_committed,
        "encryption_direct_write_committed":s.encryption_direct_write_committed,
        "encryption_direct_raw_read_bytes":s.encryption_direct_raw_read_bytes,
        "encryption_direct_raw_write_accepted_bytes":s.encryption_direct_raw_write_accepted_bytes
    })).collect::<Vec<_>>();
    let pool = report.native_raw_socks().and_then(|raw|raw.snapshot.grpc).map(|grpc|serde_json::json!({
        "physical_connections":grpc.physical_connections,"h2_connections_created":grpc.h2_connections_created,
        "streams_opened":grpc.streams_opened,"active_streams":grpc.active_streams,
        "parent_tasks_started":grpc.parent_tasks_started,"parent_tasks_joined":grpc.parent_tasks_joined,
        "parent_tasks_finished":grpc.parent_tasks_finished,"parent_task_panics":grpc.parent_task_panics,
        "pending_admission":grpc.pending_admission,"pending_stream_reservations":grpc.pending_stream_reservations,"buffered_wire_and_data_bytes":grpc.buffered_wire_and_data_bytes,
        "pings_sent":grpc.pings_sent,"pings_acknowledged":grpc.pings_acknowledged,"read_progress_frames":grpc.read_progress_frames,
        "keepalive_health_timeouts":grpc.keepalive_health_timeouts,"retained_probe_checks":grpc.retained_probe_checks
    }));
    #[cfg(feature = "transport-mkcp")]
    let mkcp = report.native_raw_socks().and_then(|raw| raw.snapshot.mkcp).map(observations::mkcp);
    #[cfg(not(feature = "transport-mkcp"))]
    let mkcp = serde_json::Value::Null;
    #[cfg(feature = "transport-xhttp")]
    let xhttp_clients = observations::xhttp_clients(report);
    #[cfg(not(feature = "transport-xhttp"))]
    let xhttp_clients = serde_json::Value::Null;
    #[cfg(feature = "quic")]
    let quic = report.native_raw_socks().and_then(|raw| raw.snapshot.quic).map(observations::quic);
    #[cfg(not(feature = "quic"))]
    let quic = serde_json::Value::Null;
    serde_json::json!({"event":"GRPC_CORE_STOP","state":format!("{:?}",report.terminal_state()),"mkcp":mkcp,
        "dns_quic":observations::dns_quic(report),
        "quic":quic,
        "runtime_failure":report.runtime_failure().map(|failure| format!("{failure:?}")),
        "cleanup_failures":report.cleanup_failures().len(),"shutdown_bound_exceeded":report.shutdown_bound_exceeded(),"pool":pool,
        "xhttp_clients":xhttp_clients,
        "server":report.native_vless_server().map(server_receipt),"server_raw":server_raw,
        "configGen":generation.config,
        "instanceGeneration":generation.instance,
        "reports_completed":snapshot.map(|s|s.reports_completed),
        "session_outcomes":observations::session_outcomes(snapshot),
        "tun_sessions":tun,
        "session_record_capacity":storage.as_ref().map(|memory|memory.queue_limit),
        "records_taken":storage.as_ref().map(observations::taken),
        "drained_records":storage.map(|_|drained),
        "records_dropped":snapshot.map(|s|s.records_dropped),
        "failed_records":snapshot.map(|s|s.session_errors),
        "observed_status_ok":totals.grpc_status_ok,
        "observed_legacy_missing_status":totals.grpc_legacy_missing_status,
        "observed_first_failures":observed_first_failures,
        "ungrouped_first_failures":totals.first_failures.ungrouped(),
        "observed_ws_retirements":observations::retirement_counts(&totals),
        "observed_request_end":{
            "local_end_submitted":totals.grpc_local_end_submitted,
            "peer_stopped_after_complete_response":totals.grpc_peer_stopped_after_response,
            "unobserved":totals.grpc_request_end_unobserved
        },
        "observed_reality_carriers":{
            "records":totals.reality_authenticated,
            "tls13":totals.reality_tls13,
            "alpn_absent":totals.reality_alpn_absent,
            "alpn_h2":totals.reality_alpn_h2,
            "other_explicit_alpn":totals.reality_other_alpn,
            "scope":"authenticated sessions in this generation can share physical parent facts"
        },
        "observed_encryption_handshake_modes":{
            "one_rtt":totals.encryption_one_rtt,
            "zero_rtt":totals.encryption_zero_rtt
        },
        "observed_encryption_direct":{
            "read_committed":totals.encryption_direct_reads,
            "write_committed":totals.encryption_direct_writes,
            "read_bytes":totals.encryption_direct_read_bytes,
            "write_accepted_bytes":totals.encryption_direct_write_accepted_bytes
        },
        "observations_scope":"completed proxy sessions of the stopped generation, independent of retained details. Device sessions are separate."})
}

#[derive(Debug, Clone, Eq, PartialEq)]
struct CliReloadRequest {
    path_arg: Option<PathBuf>,
    expected_gen: Option<u64>,
    discard_mutations: bool,
    is_signal_reload: bool,
    permissions: CoreReloadPermissions,
}

impl CliReloadRequest {
    fn signal_default() -> Self {
        Self {
            path_arg: None,
            expected_gen: None,
            discard_mutations: false,
            is_signal_reload: true,
            permissions: CoreReloadPermissions::default(),
        }
    }

    const fn is_default_signal_reload(&self) -> bool {
        self.is_signal_reload
            && self.path_arg.is_none()
            && self.expected_gen.is_none()
            && !self.discard_mutations
            && !self.permissions.allow_interruption
            && !self.permissions.allow_without_recovery
    }
}

#[derive(Debug, Clone, Eq, PartialEq)]
enum ReloadParseOutcome {
    Request(CliReloadRequest),
    InvalidExpectedGen,
    Malformed,
}

fn tokenize_reload_args(rest: &str) -> Result<Vec<String>, ()> {
    let mut tokens = Vec::new();
    let mut chars = rest.chars().peekable();
    while let Some(&ch) = chars.peek() {
        if ch.is_whitespace() {
            let _ = chars.next();
            continue;
        }
        if ch == '"' || ch == '\'' {
            let mut quote = ch;
            let _ = chars.next();
            let mut token = String::new();
            let mut segment_start = 0;
            let mut joined = false;
            loop {
                let next_ch = chars.next().ok_or(())?;
                if next_ch != quote {
                    token.push(next_ch);
                    continue;
                }
                if token.len() == segment_start {
                    return Err(());
                }
                match chars.peek().copied() {
                    Some(next) if matches!(next, '\'' | '"') && next != quote => {
                        let _ = chars.next();
                        quote = next;
                        segment_start = token.len();
                        joined = true;
                    }
                    Some(next) if !next.is_whitespace() => return Err(()),
                    _ => break,
                }
            }
            // Extended quoting is only for paths, not reload control arguments.
            if joined
                && (matches!(
                    token.as_str(),
                    "signal" | "discardMutations" | "--allow-interruption" | "--allow-without-recovery"
                )
                    || token.starts_with("expectedGen="))
            {
                return Err(());
            }
            tokens.push(token);
        } else {
            let mut token = String::new();
            while let Some(&next_ch) = chars.peek() {
                if next_ch.is_whitespace() {
                    break;
                }
                if next_ch == '"' || next_ch == '\'' {
                    return Err(());
                }
                token.push(next_ch);
                let _ = chars.next();
            }
            tokens.push(token);
        }
    }
    Ok(tokens)
}

fn parse_reload_command_line(rest: &str) -> ReloadParseOutcome {
    let Ok(tokens) = tokenize_reload_args(rest) else {
        return ReloadParseOutcome::Malformed;
    };
    parse_reload_command(tokens.iter().map(String::as_str))
}

fn parse_reload_command<'a>(fields: impl Iterator<Item = &'a str>) -> ReloadParseOutcome {
    let mut path_arg: Option<PathBuf> = None;
    let mut expected_gen: Option<u64> = None;
    let mut discard_mutations = false;
    let mut is_signal_reload = false;
    let mut permissions = CoreReloadPermissions::default();
    for tok in fields {
        if let Some(val) = tok.strip_prefix("expectedGen=") {
            if let Ok(parsed) = val.parse::<u64>() {
                expected_gen = Some(parsed);
            } else {
                return ReloadParseOutcome::InvalidExpectedGen;
            }
        } else if tok == "discardMutations" {
            discard_mutations = true;
        } else if tok == "signal" {
            is_signal_reload = true;
        } else if tok == "--allow-interruption" && !permissions.allow_interruption {
            permissions.allow_interruption = true;
        } else if tok == "--allow-without-recovery" && !permissions.allow_without_recovery {
            permissions.allow_without_recovery = true;
        } else if tok.starts_with("--allow-") {
            return ReloadParseOutcome::Malformed;
        } else if path_arg.is_none() {
            path_arg = Some(PathBuf::from(tok));
        } else {
            return ReloadParseOutcome::Malformed;
        }
    }
    ReloadParseOutcome::Request(CliReloadRequest {
        path_arg,
        expected_gen,
        discard_mutations,
        is_signal_reload,
        permissions,
    })
}

#[cfg(unix)]
struct UnixSighupListener {
    stop_tx: tokio::sync::watch::Sender<bool>,
    join: Option<std::thread::JoinHandle<()>>,
}

#[cfg(unix)]
impl UnixSighupListener {
    fn shutdown_and_join(mut self) {
        self.stop_and_join();
    }

    fn stop_and_join(&mut self) {
        let _ = self.stop_tx.send(true);
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

#[cfg(unix)]
impl Drop for UnixSighupListener {
    fn drop(&mut self) {
        self.stop_and_join();
    }
}

#[cfg(unix)]
fn spawn_unix_sighup_listener(shared: Arc<SharedCliHost>) -> io::Result<UnixSighupListener> {
    spawn_unix_sighup_listener_with(move || {
        let mut out = io::stdout();
        let handled = execute_signal_reload(&shared, &mut out)?;
        out.flush()?;
        Ok(handled)
    })
}

#[cfg(unix)]
fn spawn_unix_sighup_listener_with<F>(mut on_signal: F) -> io::Result<UnixSighupListener>
where
    F: FnMut() -> io::Result<bool> + Send + 'static,
{
    let (stop_tx, mut stop_rx) = tokio::sync::watch::channel(false);
    let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel::<io::Result<()>>(1);
    let join = std::thread::Builder::new()
        .name("weneed-core-sighup".into())
        .spawn(move || {
            let rt = match tokio::runtime::Builder::new_current_thread()
                .enable_io()
                .build()
            {
                Ok(rt) => rt,
                Err(err) => {
                    let _ = ready_tx.send(Err(err));
                    return;
                }
            };
            let mut sighup = {
                let _enter = rt.enter();
                match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup()) {
                    Ok(sig) => sig,
                    Err(err) => {
                        let _ = ready_tx.send(Err(err));
                        return;
                    }
                }
            };
            let _ = ready_tx.send(Ok(()));

            loop {
                if *stop_rx.borrow() {
                    break;
                }
                let should_reload = rt.block_on(async {
                    if *stop_rx.borrow_and_update() {
                        return false;
                    }
                    tokio::select! {
                        biased;
                        _ = stop_rx.changed() => false,
                        sig = sighup.recv() => sig.is_some(),
                    }
                });
                if !should_reload {
                    break;
                }
                // Run synchronous reload OUTSIDE `rt.block_on(...)` so the host
                // starting or dropping inner Tokio runtimes never panics with nested-runtime errors.
                match on_signal() {
                    Ok(true) => {}
                    Ok(false) => break,
                    Err(err) => {
                        let _ = writeln!(
                            io::stderr(),
                            "weneed-core SIGHUP reload output error: {err}"
                        );
                    }
                }
            }
        })?;

    match ready_rx.recv() {
        Ok(Ok(())) => Ok(UnixSighupListener {
            stop_tx,
            join: Some(join),
        }),
        Ok(Err(err)) => {
            let _ = join.join();
            Err(err)
        }
        Err(_) => {
            let _ = join.join();
            Err(io::Error::other(
                "weneed-core-sighup thread exited before registering SIGHUP",
            ))
        }
    }
}

/// Signal-triggered hot-reload entry point (`is_signal_reload = true`: reloads from the active
/// config path, emitting a high-visibility warning and `/events` notice if unsynchronized
/// runtime mutations are overwritten).
///
/// On Unix (`#[cfg(unix)]`), [`spawn_unix_sighup_listener`] registers a real OS `SIGHUP`
/// listener via `tokio::signal::unix::signal(SignalKind::hangup())` and invokes this hook
/// outside the signal runtime's `block_on` scope. On all platforms (including Windows),
/// stdin `reload ... signal` routes through this same hook.
fn execute_signal_reload(shared: &Arc<SharedCliHost>, out: &mut dyn io::Write) -> io::Result<bool> {
    execute_core_reload(shared, CliReloadRequest::signal_default(), out)
}

fn execute_core_reload(
    shared: &Arc<SharedCliHost>,
    req: CliReloadRequest,
    out: &mut dyn io::Write,
) -> io::Result<bool> {
    let mut guard = shared
        .state
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let target_path = req.path_arg.unwrap_or_else(|| guard.config_path.clone());
    let response = guard.response;
    let root = guard.root.clone();
    let startup_options = guard.startup_options.clone();
    let Some(host) = guard.host.as_mut() else {
        return Ok(false);
    };
    let mut warnings_out = Vec::new();
    let mut load_err_msg: Option<String> = None;
    let res = host.reload_controlled(
        CoreReloadOptions {
            expected_config_gen: req.expected_gen,
            discard_runtime_mutations: req.discard_mutations,
            is_signal_reload: req.is_signal_reload,
        },
        req.permissions,
        || match prepare_from_file(&target_path, response, root.as_deref(), &startup_options) {
            Ok((plan, lc, warns)) => {
                if let Some(bridge) = plan.control().api_bridge() {
                    bridge.set_reload_callback(Arc::new(CliApiReloadCallback {
                        shared: Arc::downgrade(shared),
                    }));
                }
                warnings_out = warns;
                Ok((plan, lc))
            }
            Err(msg) => {
                load_err_msg = Some(msg);
                Err(CorePrepareError::NoInbounds)
            }
        },
    );
    for w in warnings_out {
        eprintln!("{w}");
    }
    match res {
        Ok(snap) => {
            guard.config_path = target_path;
            let addrs: Vec<String> = snap
                .listener_addrs
                .iter()
                .map(ToString::to_string)
                .collect();
            let api_addrs: Vec<String> = snap
                .api_listener_addrs
                .iter()
                .map(ToString::to_string)
                .collect();
            writeln!(
                out,
                "{}",
                serde_json::json!({
                    "event": "CORE_RELOAD",
                    "ok": true,
                    "configGen": snap.config_gen,
                    "hasRuntimeMutations": snap.has_runtime_mutations,
                    "drainingGenerations": snap.draining_generations,
                    "retiredGenerations": snap.retired_generations,
                    "retiredFailedGenerations": snap.retired_failed_generations,
                    "lastRetiredFailure": retirement_failure_json(snap.last_retired_failure.as_ref()),
                    "listenerAddrs": addrs,
                    "apiListenerAddrs": api_addrs
                })
            )?;
        }
        Err(err) => {
            let conflict = matches!(err, CoreReloadError::Conflict { .. });
            let current_gen = host.current_config_gen();
            let has_mut = host.has_runtime_mutations();
            let err_str = load_err_msg.unwrap_or_else(|| err.to_string());
            writeln!(
                out,
                "{}",
                serde_json::json!({
                    "event": "CORE_RELOAD",
                    "ok": false,
                    "conflict": conflict,
                    "configGen": current_gen,
                    "hasRuntimeMutations": has_mut,
                    "recovery": host.snapshot().last_recovery.map(weneed_runtime::CoreReloadRecovery::as_str),
                    "error": err_str
                })
            )?;
        }
    }
    Ok(true)
}

#[cfg(all(test, target_os = "linux", feature = "tun-tcp"))]
#[path = "weneed_core/linux_tun_attach_tests.rs"]
mod linux_tun_attach_tests;

#[cfg(test)]
#[path = "weneed_core/reload_command_tests.rs"]
mod reload_command_tests;

#[cfg(test)]
mod cli_signal_reload_tests {
    use super::*;

    #[test]
    fn retirement_failure_json_is_typed_and_omits_panic_payloads() {
        let wait = CoreRetirementFailure::Wait(
            weneed_runtime::CoreWaitError::SupervisorJoinPanicked,
        );
        assert_eq!(
            retirement_failure_json(Some(&wait)),
            serde_json::json!({
                "kind": "wait",
                "error": "Core supervisor join observed a panic"
            })
        );
        let panic = CoreRetirementFailure::SupervisorJoinPanicked;
        assert_eq!(
            retirement_failure_json(Some(&panic)),
            serde_json::json!({"kind": "supervisorJoinPanicked"})
        );
        assert_eq!(retirement_failure_json(None), serde_json::Value::Null);
    }

    #[test]
    fn check_accepts_one_flag_and_rejects_unknown_options() {
        assert!(parse_cli_options(&[]).is_ok());
        assert!(parse_cli_options(&["--check".into()]).unwrap().check);
        assert!(parse_cli_options(&["--check".into(), "--check".into()]).is_err());
        assert!(parse_cli_options(&["--unknown-option".into(), "value".into()]).is_err());
    }

    #[test]
    fn session_recording_is_explicit_bounded_and_unique() {
        let options = parse_cli_options(&[]).unwrap();
        assert_eq!(options.startup_options.session_record_capacity, 0);
        let flag = "--session-record-capacity";
        for count in [0, 1, 7, CoreHostPolicy::MAX_SESSION_RECORD_CAPACITY] {
            let parsed = parse_cli_options(&[flag.into(), count.to_string().into()])
                .expect("valid session record capacity flag");
            assert_eq!(parsed.startup_options.session_record_capacity, count);
        }
        for invalid in ["", "-1", "4097", "4294967296", "invalid"] {
            assert!(parse_cli_options(&[flag.into(), invalid.into()]).is_err());
        }
        assert!(parse_cli_options(&[flag.into()]).is_err());
        assert!(parse_cli_options(&[flag.into(), "0".into(), flag.into(), "1".into()]).is_err());
    }

    pub(super) fn minimal_native_socks_json(port: u16) -> String {
        serde_json::json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "socks-in",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": port},
                "settings": {"versions": ["5"], "udpRelay": false}
            }],
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "route": {"final": "direct"}
        })
        .to_string()
    }

    fn alloc_free_port() -> u16 {
        // Use the process-wide non-ephemeral test port allocator so parallel
        // CLI reload tests never pick colliding loopback ports.
        weneed_protocols::test_ports::free_v4_tcp_port()
    }

    #[test]
    fn cli_bootstrap_stop_reaches_an_in_flight_reload() {
        use std::sync::mpsc::sync_channel;

        let directory = std::env::temp_dir();
        let startup_options = CliStartupOptions::default();
        let (prepared, lifecycle, _) = prepare_from_json_text(
            &minimal_native_socks_json(alloc_free_port()), &directory,
            GrpcResponsePolicy::Strict, None, &startup_options,
        ).map_err(CliLoadError::into_message).expect("prepare original CLI configuration");
        let shared = SharedCliHost::new(CliState {
            host: None,
            config_path: directory.join("in-memory-cli-config.json"),
            response: GrpcResponsePolicy::Strict,
            root: None,
            startup_options: startup_options.clone(),
        });
        shared.install_active(prepared.start().expect("start original"), lifecycle);

        let next = minimal_native_socks_json(alloc_free_port());
        let (entered_send, entered) = sync_channel(1);
        let (release, release_recv) = sync_channel(1);
        let reload_shared = Arc::clone(&shared);
        let worker = std::thread::spawn(move || {
            let mut state = reload_shared.state.lock().expect("take host lock for reload");
            let host = state.host.as_mut().expect("host installed during bootstrap");
            let outcome = host.reload_controlled(CoreReloadOptions::default(), true, || {
                let (plan, lifecycle, _) = prepare_from_json_text(
                    &next, &directory, GrpcResponsePolicy::Strict, None, &startup_options,
                ).map_err(CliLoadError::into_message).expect("valid replacement configuration");
                entered_send.send(()).expect("announce in-flight preparation");
                release_recv.recv_timeout(Duration::from_secs(30)).expect("release preparation after stop");
                Ok((plan, lifecycle))
            });
            (outcome, host.snapshot().config_gen)
        });
        entered.recv_timeout(Duration::from_secs(30)).expect("reload holds host lock");
        shared.request_stop();
        release.send(()).expect("allow the cutover to reach its stop check");
        let (outcome, generation) = worker.join().expect("reload worker joined");
        assert!(matches!(outcome, Err(CoreReloadError::ActiveStopped)), "{outcome:?}");
        assert_eq!(generation, 1, "stop must prevent publication");
        let host = shared.state.lock().expect("take host after reload").host.take()
            .expect("original remains owned until shutdown");
        let (_, report) = host.shutdown_and_take_control();
        let report = report.expect("join Core supervisor").expect("original Core report");
        assert!(report.is_clean(), "{report:?}");
    }

    #[test]
    fn parse_reload_command_handles_signal_flags_and_rejects_malformed_inputs() {
        // Positive: default signal reload routes to signal_default().
        let parsed_sig = parse_reload_command(["signal"].into_iter());
        assert_eq!(
            parsed_sig,
            ReloadParseOutcome::Request(CliReloadRequest::signal_default())
        );
        if let ReloadParseOutcome::Request(req) = parsed_sig {
            assert!(req.is_default_signal_reload());
        }

        // Positive: full reload with path, expectedGen, discardMutations, and signal.
        let parsed_full = parse_reload_command(
            ["/tmp/next.json", "expectedGen=4", "discardMutations", "signal"].into_iter(),
        );
        assert_eq!(
            parsed_full,
            ReloadParseOutcome::Request(CliReloadRequest {
                path_arg: Some(PathBuf::from("/tmp/next.json")),
                expected_gen: Some(4),
                discard_mutations: true,
                is_signal_reload: true,
                permissions: CoreReloadPermissions::default(),
            })
        );

        // Negative: non-numeric expectedGen returns InvalidExpectedGen.
        assert_eq!(
            parse_reload_command(["expectedGen=notanumber"].into_iter()),
            ReloadParseOutcome::InvalidExpectedGen
        );

        // Negative: second positional path token is rejected as Malformed.
        assert_eq!(
            parse_reload_command(["/tmp/a.json", "/tmp/b.json"].into_iter()),
            ReloadParseOutcome::Malformed
        );
    }

    #[test]
    fn execute_signal_reload_succeeds_and_protects_runtime_mutations_without_discard() {
        let dir = std::env::temp_dir().join(format!(
            "weneed-cli-signal-reload-{}",
            std::process::id()
        ));
        let _ = std::fs::create_dir_all(&dir);
        let cfg_path = dir.join("config.json");
        let bad_path = dir.join("bad.json");
        let port1 = alloc_free_port();
        let port2 = alloc_free_port();
        let port3 = alloc_free_port();
        std::fs::write(&cfg_path, minimal_native_socks_json(port1)).unwrap();
        std::fs::write(&bad_path, "{ not valid json").unwrap();

        let startup_options = CliStartupOptions::default();
        let (prepared, lifecycle, _warns) = prepare_from_file(
            &cfg_path,
            GrpcResponsePolicy::Strict,
            None,
            &startup_options,
        )
        .unwrap();
        let core = prepared.start().unwrap();
        let shared = SharedCliHost::new(CliState {
            host: Some(CoreReloadHost::new(core, lifecycle)),
            config_path: cfg_path.clone(),
            response: GrpcResponsePolicy::Strict,
            root: None,
            startup_options,
        });

        // Positive: signal reload succeeds and advances configGen from 1 to 2.
        std::fs::write(&cfg_path, minimal_native_socks_json(port2)).unwrap();
        let mut out = Vec::new();
        assert!(execute_signal_reload(&shared, &mut out).unwrap());
        let ev1: serde_json::Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(ev1["event"], "CORE_RELOAD");
        assert_eq!(ev1["ok"], true, "unexpected CORE_RELOAD event: {ev1}");
        assert_eq!(ev1["configGen"], 2);

        // Negative: after a runtime mutation, non-signal reload without discardMutations returns conflict=true.
        {
            let mut guard = shared.state.lock().unwrap();
            let gen_id = guard.host.as_mut().expect("active host").mark_runtime_mutation().expect("manual update");
            assert_eq!(gen_id, 3);
        }
        std::fs::write(&cfg_path, minimal_native_socks_json(port3)).unwrap();
        out.clear();
        assert!(
            execute_core_reload(
                &shared,
                CliReloadRequest {
                    path_arg: None,
                    expected_gen: None,
                    discard_mutations: false,
                    is_signal_reload: false,
                    permissions: CoreReloadPermissions::default(),
                },
                &mut out,
            )
            .unwrap()
        );
        let ev2: serde_json::Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(ev2["ok"], false);
        assert_eq!(ev2["conflict"], true);
        assert_eq!(ev2["configGen"], 3);
        assert_eq!(ev2["hasRuntimeMutations"], true);

        // A signal cannot discard unsynchronized changes.
        out.clear();
        assert!(execute_signal_reload(&shared, &mut out).expect("signal"));
        let ev3: serde_json::Value = serde_json::from_slice(&out).expect("conflict receipt");
        assert_eq!(ev3["ok"], false);
        assert_eq!(ev3["conflict"], true);
        assert_eq!(ev3["configGen"], 3);
        assert_eq!(ev3["hasRuntimeMutations"], true);
        out.clear();
        assert!(execute_core_reload(&shared, CliReloadRequest {
            path_arg: None, expected_gen: Some(3), discard_mutations: true, is_signal_reload: false,
            permissions: CoreReloadPermissions::default(),
        }, &mut out).expect("approved discard"));
        let discarded: serde_json::Value = serde_json::from_slice(&out).expect("discard receipt");
        assert_eq!(discarded["ok"], true);
        assert_eq!(discarded["configGen"], 4);
        assert_eq!(discarded["hasRuntimeMutations"], false);

        // Negative: reloading an invalid JSON config fails gracefully and preserves live generation 4.
        out.clear();
        assert!(
            execute_core_reload(
                &shared,
                CliReloadRequest {
                    path_arg: Some(bad_path.clone()),
                    expected_gen: None,
                    discard_mutations: false,
                    is_signal_reload: false,
                    permissions: CoreReloadPermissions::default(),
                },
                &mut out,
            )
            .unwrap()
        );
        let ev4: serde_json::Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(ev4["ok"], false);
        assert_eq!(ev4["conflict"], false);
        assert_eq!(ev4["configGen"], 4);

        // Clean shutdown: taking host causes subsequent signal reload attempts to return Ok(false).
        let host = shared.state.lock().unwrap().host.take().unwrap();
        out.clear();
        assert!(!execute_signal_reload(&shared, &mut out).unwrap());
        assert_eq!(out, b"");

        let _ = host.shutdown_and_take_control();
        let _ = std::fs::remove_file(&cfg_path);
        let _ = std::fs::remove_file(&bad_path);
        let _ = std::fs::remove_dir(&dir);
    }

    #[test]
    fn cli_prepare_from_file_reports_legacy_fields_as_unsupported() {
        let dir = std::env::temp_dir().join(format!(
            "weneed-cli-legacy-reject-{}",
            std::process::id()
        ));
        let _ = std::fs::create_dir_all(&dir);
        let legacy_path = dir.join("legacy.json");
        let legacy_json = r#"{
            "inbounds": [{"listen": "127.0.0.1", "port": 10808, "protocol": "socks", "tag": "in"}],
            "outbounds": [{"protocol": "freedom", "tag": "direct"}]
        }"#;
        std::fs::write(&legacy_path, legacy_json).unwrap();

        let startup_options = CliStartupOptions::default();
        let Err(err) = prepare_from_file(
            &legacy_path,
            GrpcResponsePolicy::Strict,
            None,
            &startup_options,
        ) else {
            panic!("CLI must reject retired legacy compatibility JSON");
        };
        let diagnostic = load_core_config_json_at(legacy_json, &dir).unwrap_err();
        assert_eq!(diagnostic.path(), "$.inbounds");
        assert!(matches!(
            diagnostic.kind(),
            weneed_config_adapter::ConfigErrorKind::UnsupportedField { field } if field == "inbounds"
        ));
        assert_eq!(err, diagnostic.to_string());

        let _ = std::fs::remove_file(&legacy_path);
        let _ = std::fs::remove_dir(&dir);
    }

    #[cfg(unix)]
    static UNIX_SIGHUP_TEST_LOCK: Mutex<()> = Mutex::new(());

    #[cfg(unix)]
    #[test]
    fn unix_sighup_listener_registers_and_shuts_down_cleanly() {
        let _serial = UNIX_SIGHUP_TEST_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        // Explicit shutdown_and_join() terminates and joins the listener thread cleanly.
        let listener = spawn_unix_sighup_listener_with(|| Ok(true)).unwrap();
        listener.shutdown_and_join();

        // Dropping the listener also wakes stop_tx and joins cleanly via Drop.
        let dropped_listener = spawn_unix_sighup_listener_with(|| Ok(true)).unwrap();
        drop(dropped_listener);
    }

    #[cfg(unix)]
    #[test]
    fn unix_sighup_listener_delivers_real_sighup_and_reloads_outside_tokio_rt() {
        let _serial = UNIX_SIGHUP_TEST_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        let dir = std::env::temp_dir().join(format!(
            "weneed-cli-unix-sighup-{}",
            std::process::id()
        ));
        let _ = std::fs::create_dir_all(&dir);
        let cfg_path = dir.join("config.json");
        let port1 = alloc_free_port();
        let port2 = alloc_free_port();
        std::fs::write(&cfg_path, minimal_native_socks_json(port1)).unwrap();

        let startup_options = CliStartupOptions::default();
        let (prepared, lifecycle, _warns) = prepare_from_file(
            &cfg_path,
            GrpcResponsePolicy::Strict,
            None,
            &startup_options,
        )
        .unwrap();
        let core = prepared.start().unwrap();
        let shared = SharedCliHost::new(CliState {
            host: Some(CoreReloadHost::new(core, lifecycle)),
            config_path: cfg_path.clone(),
            response: GrpcResponsePolicy::Strict,
            root: None,
            startup_options,
        });

        // Update on-disk config to port2 before sending real SIGHUP.
        std::fs::write(&cfg_path, minimal_native_socks_json(port2)).unwrap();

        let reload_signal = Arc::new((Mutex::new((0usize, Vec::<u8>::new(), false)), Condvar::new()));
        let cb_signal = Arc::clone(&reload_signal);
        let cb_shared = Arc::clone(&shared);
        let listener = spawn_unix_sighup_listener_with(move || {
            let outside_tokio_rt = tokio::runtime::Handle::try_current().is_err();
            let mut local_out = Vec::new();
            let handled = execute_signal_reload(&cb_shared, &mut local_out)?;
            let (lock, cv) = &*cb_signal;
            let mut state = lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            state.0 += 1;
            state.1 = local_out;
            state.2 = outside_tokio_rt;
            cv.notify_all();
            Ok(handled)
        })
        .unwrap();

        // Deliver a real OS SIGHUP to this process via the standard kill utility.
        let pid = std::process::id().to_string();
        let status = std::process::Command::new("kill")
            .args(["-HUP", &pid])
            .status()
            .expect("invoke kill -HUP");
        assert!(status.success(), "kill -HUP exited with {status}");

        let (count, out_bytes, outside_tokio_rt) = {
            let (lock, cv) = &*reload_signal;
            let guard = lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let (guard, _) = cv
                .wait_timeout_while(guard, Duration::from_secs(5), |s| s.0 == 0)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            (guard.0, guard.1.clone(), guard.2)
        };
        assert!(count >= 1, "expected SIGHUP listener to invoke reload");
        assert!(
            outside_tokio_rt,
            "SIGHUP reload callback must run outside Tokio runtime context"
        );
        let ev: serde_json::Value = serde_json::from_slice(&out_bytes).unwrap();
        assert_eq!(ev["event"], "CORE_RELOAD");
        assert_eq!(ev["ok"], true, "unexpected SIGHUP CORE_RELOAD event: {ev}");
        assert_eq!(ev["configGen"], 2);

        listener.shutdown_and_join();

        let host = shared.state.lock().unwrap().host.take().unwrap();
        let _ = host.shutdown_and_take_control();
        let _ = std::fs::remove_file(&cfg_path);
        let _ = std::fs::remove_dir(&dir);
    }

    #[test]
    fn cli_listener_active_capacity_scales_with_general_limits_and_clamps_to_policy_max() {
        let parse_with_max_connections = |max_connections: u32| {
            let doc = serde_json::json!({
                "general": {
                    "schema": {"major": 1, "minor": 0},
                    "limits": {"maxConnections": max_connections}
                },
                "inbound": [{
                    "tag": "in-socks",
                    "protocol": "socks",
                    "listen": {"address": "127.0.0.1", "port": 18080},
                    "settings": {"versions": ["5"], "udpRelay": false}
                }],
                "outbound": [{"tag": "direct", "protocol": "direct"}],
                "route": {"final": "direct"}
            })
            .to_string();
            load_core_config_json_at(&doc, std::path::Path::new("."))
                .expect("valid native config")
        };

        assert_eq!(
            resolve_cli_listener_active_capacity(&parse_with_max_connections(0)),
            DEFAULT_CLI_MAX_ACTIVE_SESSIONS
        );
        assert_eq!(
            resolve_cli_listener_active_capacity(&parse_with_max_connections(16_384)),
            16_384
        );
        assert_eq!(
            resolve_cli_listener_active_capacity(&parse_with_max_connections(200_000)),
            SocksListenerPolicy::MAX_CAPACITY
        );
    }

    #[test]
    fn parse_cli_args_and_reload_support_unicode_quoted_spaces_and_bom_files() {
        let unicode_name = "\u{4e2d}\u{6587}\u{914d}\u{7f6e}.json";
        let (parsed_path, opts) = parse_cli_config_and_options(&[
            OsString::from("--config"),
            OsString::from(unicode_name),
            OsString::from("--check"),
        ])
        .expect("unicode config filename should parse cleanly")
        .expect("invocation should contain config path");
        assert_eq!(parsed_path, PathBuf::from(unicode_name));
        assert!(opts.check);

        // Quoted reload path with spaces and Windows-style backslashes preserves backslashes literally.
        let quoted_line = " \"D:\\my dir\\\u{4e2d}\u{6587} \u{914d}\u{7f6e}.json\" expectedGen=7 discardMutations";
        assert_eq!(
            parse_reload_command_line(quoted_line),
            ReloadParseOutcome::Request(CliReloadRequest {
                path_arg: Some(PathBuf::from(
                    "D:\\my dir\\\u{4e2d}\u{6587} \u{914d}\u{7f6e}.json"
                )),
                expected_gen: Some(7),
                discard_mutations: true,
                is_signal_reload: false,
                permissions: CoreReloadPermissions::default(),
            })
        );
        assert_eq!(
            parse_reload_command_line(" \"unclosed path.json"),
            ReloadParseOutcome::Malformed
        );

        // UTF-8 BOM config saved under a Unicode CJK filename loads cleanly via prepare_from_file.
        let dir = std::env::temp_dir().join(format!(
            "weneed-cli-unicode-bom-{}",
            std::process::id()
        ));
        let _ = std::fs::create_dir_all(&dir);
        let cfg_path = dir.join(unicode_name);
        let port = alloc_free_port();
        let bom_doc = format!("\u{feff}{}", minimal_native_socks_json(port));
        std::fs::write(&cfg_path, bom_doc.as_bytes()).expect("write BOM config file");
        let startup_options = CliStartupOptions::default();
        let (prepared, _lifecycle, _warnings) = prepare_from_file(
            &cfg_path,
            GrpcResponsePolicy::Strict,
            None,
            &startup_options,
        )
        .expect("UTF-8 BOM config with Unicode filename should prepare cleanly");
        drop(prepared);
        let _ = std::fs::remove_file(&cfg_path);
        let _ = std::fs::remove_dir(&dir);

        // Invalid UTF-8 bytes on stdin must report CLI_COMMAND error and keep Core alive (Ok(true)).
        let shared = SharedCliHost::new(CliState {
            host: None,
            config_path: PathBuf::from("unused.json"),
            response: GrpcResponsePolicy::Strict,
            root: None,
            startup_options: CliStartupOptions::default(),
        });
        let mut out = Vec::new();
        let keep_running = dispatch_raw_command_bytes(&shared, b"reload \xd6\xd0.json\n", &mut out)
            .expect("invalid UTF-8 stdin line should not return an I/O error");
        assert!(keep_running, "invalid UTF-8 stdin line must not stop Core");
        let ev: serde_json::Value =
            serde_json::from_slice(&out).expect("CLI_COMMAND error JSON output");
        assert_eq!(ev["event"], "CLI_COMMAND");
        assert_eq!(ev["ok"], false);
    }

    #[test]
    fn cli_command_lines_are_bounded_and_recover_after_overlong_input() {
        let mut input = vec![b'x'; MAX_CLI_COMMAND_LINE_BYTES + 257];
        input.extend_from_slice(b"\n\n");
        let mut reader = io::Cursor::new(input);
        let mut line = Vec::new();
        assert_eq!(
            read_bounded_command_line(&mut reader, &mut line).expect("read overlong command"),
            CliCommandLineRead::Overlong
        );
        assert!(line.len() <= MAX_CLI_COMMAND_LINE_BYTES + 1);
        assert_eq!(
            read_bounded_command_line(&mut reader, &mut line).expect("read following empty line"),
            CliCommandLineRead::Line
        );
        assert_eq!(line, b"\n");
        assert_eq!(
            read_bounded_command_line(&mut reader, &mut line).expect("read EOF"),
            CliCommandLineRead::Eof
        );

        let mut out = Vec::new();
        assert!(
            report_command_input_error(&mut out, "command input exceeds 64 KiB")
                .expect("report overlong command")
        );
        let event: serde_json::Value =
            serde_json::from_slice(&out).expect("overlong CLI_COMMAND error JSON");
        assert_eq!(event["event"], "CLI_COMMAND");
        assert_eq!(event["ok"], false);
    }

    #[test]
    fn cli_overlong_unterminated_input_is_discarded_to_eof_without_growth() {
        let mut reader = io::Cursor::new(vec![b'x'; MAX_CLI_COMMAND_LINE_BYTES + 17]);
        let mut line = Vec::new();
        assert_eq!(
            read_bounded_command_line(&mut reader, &mut line)
                .expect("read unterminated overlong command"),
            CliCommandLineRead::Overlong
        );
        assert!(line.len() <= MAX_CLI_COMMAND_LINE_BYTES + 1);
        assert_eq!(
            read_bounded_command_line(&mut reader, &mut line).expect("read EOF"),
            CliCommandLineRead::Eof
        );
    }

    #[test]
    fn cli_overlong_line_with_newline_does_not_consume_the_next_command() {
        let mut input = vec![b'x'; MAX_CLI_COMMAND_LINE_BYTES];
        input.extend_from_slice(b"\n\n");
        let mut reader = io::Cursor::new(input);
        let mut line = Vec::new();
        assert_eq!(
            read_bounded_command_line(&mut reader, &mut line)
                .expect("read newline-terminated overlong command"),
            CliCommandLineRead::Overlong
        );
        assert!(line.ends_with(b"\n"));
        assert_eq!(
            read_bounded_command_line(&mut reader, &mut line).expect("read next empty command"),
            CliCommandLineRead::Line
        );
        assert_eq!(line, b"\n");
        assert_eq!(
            read_bounded_command_line(&mut reader, &mut line).expect("read EOF"),
            CliCommandLineRead::Eof
        );
    }

    #[cfg(unix)]
    #[test]
    fn parse_cli_config_accepts_non_utf8_unix_path_without_panicking() {
        use std::os::unix::ffi::OsStringExt;

        let raw_cfg = OsString::from_vec(b"/tmp/\xd6\xd0\xce\xc4.json".to_vec());
        let raw_root = OsString::from_vec(b"/tmp/\xd6\xd0-ca.pem".to_vec());
        let (cfg_path, opts) = parse_cli_config_and_options(&[
            OsString::from("--config"),
            raw_cfg.clone(),
            OsString::from("--reality-root"),
            raw_root.clone(),
            OsString::from("--check"),
        ])
        .expect("non-UTF-8 Unix path arguments must not fail or panic")
        .expect("config invocation");
        assert_eq!(cfg_path, PathBuf::from(raw_cfg));
        assert_eq!(opts.root, Some(PathBuf::from(raw_root)));
        assert!(opts.check);
    }
}
