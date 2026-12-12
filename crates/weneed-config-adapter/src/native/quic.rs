// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::net::{IpAddr, Ipv6Addr};
use std::num::{NonZeroU32, NonZeroU64};

use serde_json::Value;

use super::rules::{array_entries, string};
use super::xhttp::interval_or_scalar;
use super::{integer, invalid, optional_bool, optional_string, take_object};
use crate::config::GeneralQuicLimits;
use crate::handler::DirectDialSources;
use crate::json::JsonObject;
use crate::{ConfigError, NativeQuicGeneralPlan};

/// Maximum QUIC variable-length integer (RFC 9000 §16: `2^62 - 1`).
pub const QUIC_VARINT_MAX: u64 = (1_u64 << 62) - 1;
const MIN_GLOBAL_CONN_WINDOW: u64 = 65_536;
const MIN_STREAM_OR_NODE_WINDOW: u64 = 16_384;

/// Unified outbound client QUIC default receive windows (`8 MiB -> 8 MiB` stream, `20 MiB -> 20 MiB` conn).
pub const DEFAULT_QUIC_CLIENT_INIT_STREAM_RECEIVE_WINDOW: u64 = 8_388_608;
pub const DEFAULT_QUIC_CLIENT_MAX_STREAM_RECEIVE_WINDOW: u64 = 8_388_608;
pub const DEFAULT_QUIC_CLIENT_INIT_CONN_RECEIVE_WINDOW: u64 = 20_971_520;
pub const DEFAULT_QUIC_CLIENT_MAX_CONN_RECEIVE_WINDOW: u64 = 20_971_520;

/// Unified inbound server QUIC default receive windows (`1 MiB -> 8 MiB` stream, `2.5 MiB -> 20 MiB` conn).
pub const DEFAULT_QUIC_SERVER_INIT_STREAM_RECEIVE_WINDOW: u64 = 1_048_576;
pub const DEFAULT_QUIC_SERVER_MAX_STREAM_RECEIVE_WINDOW: u64 = 8_388_608;
pub const DEFAULT_QUIC_SERVER_INIT_CONN_RECEIVE_WINDOW: u64 = 2_621_440;
pub const DEFAULT_QUIC_SERVER_MAX_CONN_RECEIVE_WINDOW: u64 = 20_971_520;

pub const DEFAULT_XHTTP_H3_STREAM_RECEIVE_WINDOW: u64 =
    DEFAULT_QUIC_CLIENT_MAX_STREAM_RECEIVE_WINDOW;
pub const DEFAULT_XHTTP_H3_CONN_RECEIVE_WINDOW: u64 = DEFAULT_QUIC_CLIENT_MAX_CONN_RECEIVE_WINDOW;
pub const DEFAULT_HY2_STREAM_RECEIVE_WINDOW: u64 = DEFAULT_QUIC_CLIENT_MAX_STREAM_RECEIVE_WINDOW;
pub const DEFAULT_HY2_CONN_RECEIVE_WINDOW: u64 = DEFAULT_QUIC_CLIENT_MAX_CONN_RECEIVE_WINDOW;

/// Lightweight fixed QUIC flow-control defaults for `DoQ` / `DoH3` DNS clients and servers (`G-24b`).
pub const DEFAULT_QUIC_DNS_CLIENT_STREAM_RECEIVE_WINDOW: u64 = 262_144;
pub const DEFAULT_QUIC_DOQ_CLIENT_CONN_RECEIVE_WINDOW: u64 = 1_048_576;
pub const DEFAULT_QUIC_DOQ_CLIENT_SEND_WINDOW: u64 = 1_048_576;
pub const DEFAULT_QUIC_DOH3_CLIENT_CONN_RECEIVE_WINDOW: u64 = 2_097_152;
pub const DEFAULT_QUIC_DOH3_CLIENT_SEND_WINDOW: u64 = 2_097_152;
pub const DEFAULT_QUIC_DOQ_SERVER_STREAM_RECEIVE_WINDOW: u64 = 65_537;
pub const DEFAULT_QUIC_DOQ_SERVER_CONN_RECEIVE_WINDOW: u64 = 1_048_576;
pub const DEFAULT_QUIC_DOQ_SERVER_SEND_WINDOW: u64 = 1_048_576;
pub const DEFAULT_QUIC_DOH3_SERVER_STREAM_RECEIVE_WINDOW: u64 = 131_072;
pub const DEFAULT_QUIC_DOH3_SERVER_CONN_RECEIVE_WINDOW: u64 = 2_097_152;
pub const DEFAULT_QUIC_DOH3_SERVER_SEND_WINDOW: u64 = 2_097_152;

/// Chrome QUIC Parrot pinned fixed receive windows (`6 MiB` stream, `15 MiB` connection).
pub const CHROME_PARROT_STREAM_RECEIVE_WINDOW: u64 = 6_291_456;
pub const CHROME_PARROT_CONN_RECEIVE_WINDOW: u64 = 15_728_640;

/// Adaptive BBR sensitivity profile.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum NativeBbrProfile {
    #[default]
    Standard,
    Conservative,
    Aggressive,
}

/// Congestion controller selected for QUIC (`xhttp(h3)` or `hysteria2`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NativeQuicCongestion {
    Bbr {
        profile: NativeBbrProfile,
        initial_cwnd_packets: NonZeroU32,
    },
    Cubic,
    Reno,
    /// Unidirectional TX-only Brutal (used on XHTTP/H3 without bandwidth headers).
    Brutal {
        up_mbps: NonZeroU64,
        disable_loss_compensation: bool,
    },
}

const DEFAULT_BBR_INITIAL_CWND: NonZeroU32 = NonZeroU32::MIN.saturating_add(31);
const DEFAULT_MAX_IDLE_TIMEOUT_SECS: NonZeroU32 = NonZeroU32::MIN.saturating_add(29);

impl Default for NativeQuicCongestion {
    fn default() -> Self {
        Self::Bbr {
            profile: NativeBbrProfile::Standard,
            initial_cwnd_packets: DEFAULT_BBR_INITIAL_CWND,
        }
    }
}

/// Resolved QUIC flow-control windows (`init -> max` receive auto-tuning bounds and send window)
/// after applying role defaults, single-sided derivation, and `general.limits.quic` hard caps.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EffectiveQuicWindows {
    pub init_stream: u64,
    pub max_stream: u64,
    pub init_conn: u64,
    pub max_conn: u64,
    pub send: u64,
}

/// Flow-control window overrides inside a node-level `quic` object.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct NativeQuicWindowPlan {
    pub init_stream_receive_window_bytes: u64,
    pub max_stream_receive_window_bytes: u64,
    pub init_conn_receive_window_bytes: u64,
    pub max_conn_receive_window_bytes: u64,
}

impl NativeQuicWindowPlan {
    /// Resolves effective `(init -> max)` stream/connection receive windows and capped send window
    /// honoring role defaults, single-sided derivations, and non-zero `general.limits.quic` hard caps.
    #[must_use]
    pub fn resolve_windows(
        self,
        default_init_stream: u64,
        default_max_stream: u64,
        default_init_conn: u64,
        default_max_conn: u64,
        default_send: u64,
        global: GeneralQuicLimits,
    ) -> EffectiveQuicWindows {
        let (mut init_stream, mut max_stream) = match (
            self.init_stream_receive_window_bytes,
            self.max_stream_receive_window_bytes,
        ) {
            (0, 0) => (default_init_stream, default_max_stream),
            (i, 0) => (i, i.max(default_max_stream)),
            (0, m) => (default_init_stream.min(m), m),
            (i, m) => (i, m.max(i)),
        };

        let explicit_conn_on_node = self.init_conn_receive_window_bytes != 0
            || self.max_conn_receive_window_bytes != 0;
        let (mut init_conn, mut max_conn) = match (
            self.init_conn_receive_window_bytes,
            self.max_conn_receive_window_bytes,
        ) {
            (0, 0) => (default_init_conn, default_max_conn),
            (i, 0) => (i, i.max(default_max_conn)),
            (0, m) => (default_init_conn.min(m), m),
            (i, m) => (i, m.max(i)),
        };

        if global.stream_receive_window_bytes != 0 {
            init_stream = init_stream.min(global.stream_receive_window_bytes);
            max_stream = max_stream.min(global.stream_receive_window_bytes);
        }
        if global.receive_window_bytes != 0 {
            init_stream = init_stream.min(global.receive_window_bytes);
            max_stream = max_stream.min(global.receive_window_bytes);
            init_conn = init_conn.min(global.receive_window_bytes);
            max_conn = max_conn.min(global.receive_window_bytes);
        }

        if !explicit_conn_on_node && global.receive_window_bytes == 0 {
            max_conn = max_conn.max(max_stream);
            init_conn = init_conn.max(init_stream);
        }
        if self.init_conn_receive_window_bytes == 0 && init_stream > init_conn {
            init_conn = init_conn.max(init_stream).min(max_conn);
        }

        max_stream = max_stream.min(max_conn);
        init_conn = init_conn.min(max_conn);
        init_stream = init_stream.min(max_stream).min(init_conn);

        let send = if global.send_window_bytes != 0 {
            default_send.min(global.send_window_bytes)
        } else {
            default_send
        };

        EffectiveQuicWindows {
            init_stream,
            max_stream,
            init_conn,
            max_conn,
            send,
        }
    }

    /// Computes effective `(stream_receive_window, conn_receive_window, capped_send_window)`
    /// honoring protocol defaults and non-zero `general.limits.quic` caps (`L224`, `L629`).
    #[must_use]
    pub fn effective_windows(
        self,
        default_stream: u64,
        default_conn: u64,
        default_send: u64,
        global: GeneralQuicLimits,
    ) -> (u64, u64, u64) {
        let resolved = self.resolve_windows(
            default_stream,
            default_stream,
            default_conn,
            default_conn,
            default_send,
            global,
        );
        (resolved.max_stream, resolved.max_conn, resolved.send)
    }
}

/// Candidate remote IP or CIDR entry for outbound UDP `hopping.ips`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NativeQuicHoppingTargetIp {
    Single(IpAddr),
    Cidr { network: IpAddr, prefix: u8 },
}

impl NativeQuicHoppingTargetIp {
    #[must_use]
    pub const fn first_ip(self) -> IpAddr {
        match self {
            Self::Single(ip) | Self::Cidr { network: ip, .. } => ip,
        }
    }

    #[must_use]
    pub const fn is_ipv4(self) -> bool {
        self.first_ip().is_ipv4()
    }
}

/// Validated outbound QUIC UDP port/IP hopping plan.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NativeQuicHoppingPlan {
    pub ports: Box<[(u16, u16)]>,
    pub ips: Box<[NativeQuicHoppingTargetIp]>,
    pub interval_secs: (u32, u32),
}

impl NativeQuicHoppingPlan {
    #[must_use]
    pub fn seed_port(&self) -> Option<u16> {
        self.ports.first().map(|(from, _)| *from)
    }

    #[must_use]
    pub fn seed_ip(&self) -> Option<IpAddr> {
        self.ips.first().copied().map(NativeQuicHoppingTargetIp::first_ip)
    }
}

/// Validated `quic` sub-object on `xhttp(httpVersion: "h3")` inbound/outbound and `download`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NativeXhttpQuicPlan {
    pub congestion: NativeQuicCongestion,
    pub max_idle_timeout_secs: NonZeroU32,
    pub windows: NativeQuicWindowPlan,
    pub initial_packet_size_bytes: u16,
    pub disable_path_mtu_discovery: bool,
    pub disable_stateless_reset: bool,
    pub gso: bool,
    pub hopping: Option<NativeQuicHoppingPlan>,
    pub(crate) chrome_parrot_override_mask: u8,
}

impl Default for NativeXhttpQuicPlan {
    fn default() -> Self {
        Self {
            congestion: NativeQuicCongestion::default(),
            max_idle_timeout_secs: DEFAULT_MAX_IDLE_TIMEOUT_SECS,
            windows: NativeQuicWindowPlan::default(),
            initial_packet_size_bytes: 1200,
            disable_path_mtu_discovery: false,
            disable_stateless_reset: false,
            gso: true,
            hopping: None,
            chrome_parrot_override_mask: 0,
        }
    }
}

const CHROME_PARROT_QUIC_FIELDS: [(u8, &str); 7] = [
    (1 << 0, "maxIdleTimeoutSecs"),
    (1 << 1, "initialPacketSizeBytes"),
    (1 << 2, "initStreamReceiveWindowBytes"),
    (1 << 3, "maxStreamReceiveWindowBytes"),
    (1 << 4, "initConnReceiveWindowBytes"),
    (1 << 5, "maxConnReceiveWindowBytes"),
    (1 << 6, "maxOpenStreams"),
];

pub(super) fn detect_chrome_parrot_overridden_quic_mask(
    quic: &JsonObject,
    include_max_open_streams: bool,
) -> u8 {
    let mut mask = 0_u8;
    for &(bit, name) in &CHROME_PARROT_QUIC_FIELDS {
        if name == "maxOpenStreams" && !include_max_open_streams {
            continue;
        }
        if quic.get_exact(name).is_some() {
            mask |= bit;
        }
    }
    mask
}

pub(super) fn chrome_parrot_overridden_warning_message(mask: u8) -> Option<String> {
    if mask == 0 {
        return None;
    }
    let mut names = Vec::new();
    for &(bit, name) in &CHROME_PARROT_QUIC_FIELDS {
        if mask & bit != 0 {
            names.push(name);
        }
    }
    Some(format!(
        "Chrome QUIC Parrot (fingerprint: \"chrome\") pins QUIC transport parameters (maxIdleTimeoutSecs=30, initialPacketSizeBytes=1250, streamWindow=6291456, connWindow=15728640, maxBidiStreams=100, maxUniStreams=103); explicit quic field(s) [{}] are overridden by Chrome QUIC Parrot",
        names.join(", ")
    ))
}

#[derive(Clone, Copy)]
pub(super) struct QuicNodeSpec {
    pub(super) allow_brutal_tx: bool,
    pub(super) idle_min_secs: u32,
    pub(super) idle_max_secs: u32,
}

impl QuicNodeSpec {
    pub(super) const fn xhttp() -> Self {
        Self {
            allow_brutal_tx: true,
            idle_min_secs: 1,
            idle_max_secs: 86_400 * 365,
        }
    }

    pub(super) const fn hysteria2() -> Self {
        Self {
            allow_brutal_tx: false,
            idle_min_secs: 4,
            idle_max_secs: 120,
        }
    }
}

pub(super) fn parse_general_quic_limits(mut limits: JsonObject) -> Result<GeneralQuicLimits, ConfigError> {
    let max_memory_bytes = take_u64(&mut limits, "maxMemoryBytes")?.unwrap_or(0);
    let receive_path = limits.field_path("receiveWindowBytes");
    let receive_window_bytes = take_u64(&mut limits, "receiveWindowBytes")?.unwrap_or(0);
    if receive_window_bytes != 0
        && !(MIN_GLOBAL_CONN_WINDOW..=QUIC_VARINT_MAX).contains(&receive_window_bytes)
    {
        return Err(invalid(
            receive_path,
            "receiveWindowBytes must be 0 or in 65536..=4611686018427387903",
        ));
    }
    let send_path = limits.field_path("sendWindowBytes");
    let send_window_bytes = take_u64(&mut limits, "sendWindowBytes")?.unwrap_or(0);
    if send_window_bytes != 0 && send_window_bytes < MIN_GLOBAL_CONN_WINDOW {
        return Err(invalid(
            send_path,
            "sendWindowBytes must be 0 or at least 65536",
        ));
    }
    let stream_path = limits.field_path("streamReceiveWindowBytes");
    let stream_receive_window_bytes =
        take_u64(&mut limits, "streamReceiveWindowBytes")?.unwrap_or(0);
    if stream_receive_window_bytes != 0
        && !(MIN_STREAM_OR_NODE_WINDOW..=QUIC_VARINT_MAX).contains(&stream_receive_window_bytes)
    {
        return Err(invalid(
            stream_path,
            "streamReceiveWindowBytes must be 0 or in 16384..=4611686018427387903",
        ));
    }
    if stream_receive_window_bytes != 0
        && receive_window_bytes != 0
        && stream_receive_window_bytes > receive_window_bytes
    {
        return Err(invalid(
            stream_path,
            "streamReceiveWindowBytes cannot exceed receiveWindowBytes",
        ));
    }
    limits.finish()?;
    Ok(GeneralQuicLimits {
        max_memory_bytes,
        receive_window_bytes,
        send_window_bytes,
        stream_receive_window_bytes,
    })
}

pub(super) fn parse_xhttp_quic(
    mut quic: JsonObject,
    inbound: bool,
    general_quic: NativeQuicGeneralPlan,
    global_limits: GeneralQuicLimits,
    sources: Option<DirectDialSources>,
) -> Result<NativeXhttpQuicPlan, ConfigError> {
    let spec = QuicNodeSpec::xhttp();
    let chrome_parrot_override_mask = if inbound {
        0
    } else {
        detect_chrome_parrot_overridden_quic_mask(&quic, false)
    };
    let congestion = take_object(&mut quic, "congestion")?
        .map(|obj| parse_congestion(obj, spec.allow_brutal_tx))
        .transpose()?
        .unwrap_or_default();
    let max_idle_timeout_secs = take_idle_timeout(&mut quic, spec)?;
    let windows = parse_windows(&mut quic, global_limits)?;
    let initial_packet_size_bytes = parse_initial_packet_size(&mut quic)?;
    let disable_path_mtu_discovery =
        optional_bool(&mut quic, "disablePathMtuDiscovery")?.unwrap_or(false);
    let disable_stateless_reset = if inbound {
        optional_bool(&mut quic, "disableStatelessReset")?.unwrap_or(false)
    } else {
        false
    };
    let gso = parse_node_gso(&mut quic, general_quic)?;
    let hopping = if inbound {
        None
    } else {
        take_object(&mut quic, "hopping")?
            .map(|obj| parse_hopping(obj, sources))
            .transpose()?
    };
    quic.finish()?;
    Ok(NativeXhttpQuicPlan {
        congestion,
        max_idle_timeout_secs,
        windows,
        initial_packet_size_bytes,
        disable_path_mtu_discovery,
        disable_stateless_reset,
        gso,
        hopping,
        chrome_parrot_override_mask,
    })
}

#[allow(
    clippy::too_many_lines,
    reason = "QUIC congestion parser validates mutually exclusive per-algorithm options across bbr, cubic, reno, and brutal"
)]
pub(super) fn parse_congestion(
    mut obj: JsonObject,
    allow_brutal_tx: bool,
) -> Result<NativeQuicCongestion, ConfigError> {
    let kind_path = obj.field_path("type");
    let kind = optional_string(&mut obj, "type")?.unwrap_or_else(|| "bbr".to_owned());
    let profile_path = obj.field_path("bbrProfile");
    let bbr_profile = optional_string(&mut obj, "bbrProfile")?;
    let cwnd_path = obj.field_path("initialCwndPackets");
    let initial_cwnd = obj.take_exact("initialCwndPackets");
    let up_mbps_path = obj.field_path("upMbps");
    let up_mbps = obj.take_exact("upMbps");
    let loss_comp_path = obj.field_path("disableLossCompensation");
    let disable_loss_comp = optional_bool(&mut obj, "disableLossCompensation")?;
    obj.finish()?;

    match kind.as_str() {
        "bbr" => {
            if up_mbps.is_some() {
                return Err(invalid(
                    up_mbps_path,
                    "upMbps is only supported when congestion.type is \"brutal\"",
                ));
            }
            if disable_loss_comp.is_some() {
                return Err(invalid(
                    loss_comp_path,
                    "disableLossCompensation is only supported when congestion.type is \"brutal\"",
                ));
            }
            let profile = match bbr_profile.as_deref() {
                None | Some("standard") => NativeBbrProfile::Standard,
                Some("conservative") => NativeBbrProfile::Conservative,
                Some("aggressive") => NativeBbrProfile::Aggressive,
                Some(_) => {
                    return Err(invalid(
                        profile_path,
                        "expected bbrProfile to be standard, conservative, or aggressive",
                    ));
                }
            };
            let initial_cwnd_packets = match initial_cwnd {
                None => DEFAULT_BBR_INITIAL_CWND,
                Some(value) => u32::try_from(integer(&cwnd_path, &value)?)
                    .ok()
                    .and_then(NonZeroU32::new)
                    .ok_or_else(|| {
                        invalid(&cwnd_path, "initialCwndPackets must be a positive integer")
                    })?,
            };
            Ok(NativeQuicCongestion::Bbr {
                profile,
                initial_cwnd_packets,
            })
        }
        "cubic" | "reno" => {
            if bbr_profile.is_some() {
                return Err(invalid(
                    profile_path,
                    "bbrProfile is only allowed when congestion.type is \"bbr\"",
                ));
            }
            if initial_cwnd.is_some() {
                return Err(invalid(
                    cwnd_path,
                    "initialCwndPackets is only allowed when congestion.type is \"bbr\"",
                ));
            }
            if up_mbps.is_some() {
                return Err(invalid(
                    up_mbps_path,
                    "upMbps is only supported when congestion.type is \"brutal\"",
                ));
            }
            if disable_loss_comp.is_some() {
                return Err(invalid(
                    loss_comp_path,
                    "disableLossCompensation is only supported when congestion.type is \"brutal\"",
                ));
            }
            Ok(if kind == "cubic" {
                NativeQuicCongestion::Cubic
            } else {
                NativeQuicCongestion::Reno
            })
        }
        "brutal" if allow_brutal_tx => {
            if bbr_profile.is_some() {
                return Err(invalid(
                    profile_path,
                    "bbrProfile is only allowed when congestion.type is \"bbr\"",
                ));
            }
            if initial_cwnd.is_some() {
                return Err(invalid(
                    cwnd_path,
                    "initialCwndPackets is only allowed when congestion.type is \"bbr\"",
                ));
            }
            let up_val = up_mbps.ok_or_else(|| {
                crate::ConfigError::new(
                    up_mbps_path.clone(),
                    crate::ConfigErrorKind::MissingField {
                        field: "upMbps".to_owned(),
                    },
                )
            })?;
            let up = NonZeroU64::new(integer(&up_mbps_path, &up_val)?)
                .ok_or_else(|| invalid(&up_mbps_path, "upMbps must be at least 1"))?;
            Ok(NativeQuicCongestion::Brutal {
                up_mbps: up,
                disable_loss_compensation: disable_loss_comp.unwrap_or(false),
            })
        }
        _ => Err(invalid(
            kind_path,
            if allow_brutal_tx {
                "supported congestion types are bbr, cubic, reno, and brutal"
            } else {
                "supported congestion types are bbr, cubic, and reno"
            },
        )),
    }
}

pub(super) fn take_idle_timeout(
    quic: &mut JsonObject,
    spec: QuicNodeSpec,
) -> Result<NonZeroU32, ConfigError> {
    let path = quic.field_path("maxIdleTimeoutSecs");
    let value = match quic.take_exact("maxIdleTimeoutSecs") {
        None => 30,
        Some(value) => u32::try_from(integer(&path, &value)?).map_err(|_| {
            invalid(&path, "maxIdleTimeoutSecs exceeds supported positive integer range")
        })?,
    };
    if value < spec.idle_min_secs || value > spec.idle_max_secs {
        return Err(invalid(
            path,
            if spec.idle_min_secs == 4 && spec.idle_max_secs == 120 {
                "maxIdleTimeoutSecs must be in 4..=120"
            } else {
                "maxIdleTimeoutSecs must be a positive integer"
            },
        ));
    }
    NonZeroU32::new(value).ok_or_else(|| invalid(path, "maxIdleTimeoutSecs must be a positive integer"))
}

pub(super) fn parse_windows(
    quic: &mut JsonObject,
    global: GeneralQuicLimits,
) -> Result<NativeQuicWindowPlan, ConfigError> {
    let init_stream_path = quic.field_path("initStreamReceiveWindowBytes");
    let init_stream = take_window_u64(quic, "initStreamReceiveWindowBytes")?;
    let max_stream_path = quic.field_path("maxStreamReceiveWindowBytes");
    let max_stream = take_window_u64(quic, "maxStreamReceiveWindowBytes")?;
    let init_conn_path = quic.field_path("initConnReceiveWindowBytes");
    let init_conn = take_window_u64(quic, "initConnReceiveWindowBytes")?;
    let max_conn_path = quic.field_path("maxConnReceiveWindowBytes");
    let max_conn = take_window_u64(quic, "maxConnReceiveWindowBytes")?;

    if init_stream != 0 && max_stream != 0 && init_stream > max_stream {
        return Err(invalid(
            &init_stream_path,
            "initStreamReceiveWindowBytes cannot exceed maxStreamReceiveWindowBytes",
        ));
    }
    if init_conn != 0 && max_conn != 0 && init_conn > max_conn {
        return Err(invalid(
            &init_conn_path,
            "initConnReceiveWindowBytes cannot exceed maxConnReceiveWindowBytes",
        ));
    }
    if init_stream != 0 && init_conn != 0 && init_stream > init_conn {
        return Err(invalid(
            &init_stream_path,
            "initStreamReceiveWindowBytes cannot exceed initConnReceiveWindowBytes",
        ));
    }
    if max_stream != 0 && max_conn != 0 && max_stream > max_conn {
        return Err(invalid(
            &max_stream_path,
            "maxStreamReceiveWindowBytes cannot exceed maxConnReceiveWindowBytes",
        ));
    }
    if init_stream != 0 && max_conn != 0 && init_stream > max_conn {
        return Err(invalid(
            &init_stream_path,
            "initStreamReceiveWindowBytes cannot exceed maxConnReceiveWindowBytes",
        ));
    }

    if global.stream_receive_window_bytes != 0 {
        for (val, path) in [
            (init_stream, &init_stream_path),
            (max_stream, &max_stream_path),
        ] {
            if val > global.stream_receive_window_bytes {
                return Err(invalid(
                    path,
                    "node QUIC stream receive window exceeds general.limits.quic.streamReceiveWindowBytes",
                ));
            }
        }
    }
    if global.receive_window_bytes != 0 {
        for (val, path) in [
            (init_stream, &init_stream_path),
            (max_stream, &max_stream_path),
            (init_conn, &init_conn_path),
            (max_conn, &max_conn_path),
        ] {
            if val > global.receive_window_bytes {
                return Err(invalid(
                    path,
                    "node QUIC receive window exceeds general.limits.quic.receiveWindowBytes",
                ));
            }
        }
    }

    Ok(NativeQuicWindowPlan {
        init_stream_receive_window_bytes: init_stream,
        max_stream_receive_window_bytes: max_stream,
        init_conn_receive_window_bytes: init_conn,
        max_conn_receive_window_bytes: max_conn,
    })
}

pub(super) fn parse_initial_packet_size(quic: &mut JsonObject) -> Result<u16, ConfigError> {
    let path = quic.field_path("initialPacketSizeBytes");
    let Some(value) = quic.take_exact("initialPacketSizeBytes") else {
        return Ok(1200);
    };
    let size = u16::try_from(integer(&path, &value)?).ok().filter(|s| (1200..=1452).contains(s));
    size.ok_or_else(|| invalid(path, "initialPacketSizeBytes must be in 1200..=1452"))
}

pub(super) fn parse_node_gso(
    quic: &mut JsonObject,
    general_quic: NativeQuicGeneralPlan,
) -> Result<bool, ConfigError> {
    let path = quic.field_path("gso");
    match optional_bool(quic, "gso")? {
        None => Ok(general_quic.gso),
        Some(true) if !general_quic.gso => Err(invalid(
            path,
            "node quic.gso cannot be enabled while general.quic.gso is false",
        )),
        Some(flag) => Ok(flag),
    }
}

pub(super) fn parse_hopping(
    mut obj: JsonObject,
    _sources: Option<DirectDialSources>,
) -> Result<NativeQuicHoppingPlan, ConfigError> {
    let ports = if let Some(raw_ports) = obj.take_exact("ports") {
        let path = obj.field_path("ports");
        let parsed = array_entries(raw_ports, &path, |val, ep| {
            parse_hopping_port_entry(&string(val, ep)?, ep)
        })?;
        if parsed.is_empty() {
            return Err(invalid(path, "hopping.ports cannot be empty"));
        }
        parsed
    } else {
        Box::new([])
    };

    let ips = if let Some(raw_ips) = obj.take_exact("ips") {
        let path = obj.field_path("ips");
        let parsed = array_entries(raw_ips, &path, |val, ep| {
            parse_hopping_ip_entry(&string(val, ep)?, ep)
        })?;
        if parsed.is_empty() {
            return Err(invalid(path, "hopping.ips cannot be empty"));
        }
        parsed
    } else {
        Box::new([])
    };

    let interval_path = obj.field_path("intervalSecs");
    let interval_secs = match obj.take_exact("intervalSecs") {
        None => (30, 30),
        Some(value) if value.is_number() => {
            let raw = integer(&interval_path, &value)?;
            let secs = u32::try_from(raw)
                .map_err(|_| invalid(&interval_path, "intervalSecs exceeds u32 limit"))?;
            if secs == 0 {
                if ports.is_empty() && ips.is_empty() {
                    return Err(invalid(
                        &interval_path,
                        "intervalSecs: 0 requires at least one of hopping.ports or hopping.ips",
                    ));
                }
                (0, 0)
            } else if secs < 5 {
                return Err(invalid(
                    &interval_path,
                    "non-zero hopping intervalSecs must be at least 5 seconds",
                ));
            } else {
                (secs, secs)
            }
        }
        Some(value) => interval_or_scalar(value, &interval_path, 5)?,
    };
    obj.finish()?;

    Ok(NativeQuicHoppingPlan {
        ports,
        ips,
        interval_secs,
    })
}

/// Peeks `transport.settings.quic.hopping` before full transport parsing so `server`
/// mutual-exclusion and seed `(address, port)` resolution happen cleanly.
pub(super) struct HoppingPeek {
    pub(super) first_port: Option<u16>,
    pub(super) first_ip: Option<IpAddr>,
}

pub(super) fn peek_xhttp_hopping(object: &JsonObject) -> Result<Option<HoppingPeek>, ConfigError> {
    let Some(transport) = object.get_exact("transport").and_then(Value::as_object) else {
        return Ok(None);
    };
    if transport.get("type").and_then(Value::as_str) != Some("xhttp") {
        return Ok(None);
    }
    let Some(settings) = transport.get("settings").and_then(Value::as_object) else {
        return Ok(None);
    };
    if settings.get("httpVersion").and_then(Value::as_str) != Some("h3") {
        return Ok(None);
    }
    let Some(quic) = settings.get("quic").and_then(Value::as_object) else {
        return Ok(None);
    };
    let Some(hopping) = quic.get("hopping") else {
        return Ok(None);
    };
    let path = format!("{}.settings.quic.hopping", object.field_path("transport"));
    let obj = JsonObject::from_value(hopping.clone(), path)?;
    let plan = parse_hopping(obj, None)?;
    Ok(Some(HoppingPeek {
        first_port: plan.seed_port(),
        first_ip: plan.seed_ip(),
    }))
}

pub(super) fn peek_hopping_value(
    hopping: &Value,
    path: String,
) -> Result<HoppingPeek, ConfigError> {
    let obj = JsonObject::from_value(hopping.clone(), path)?;
    let plan = parse_hopping(obj, None)?;
    Ok(HoppingPeek {
        first_port: plan.seed_port(),
        first_ip: plan.seed_ip(),
    })
}

fn parse_hopping_port_entry(text: &str, path: &str) -> Result<(u16, u16), ConfigError> {
    if let Some((start_s, end_s)) = text.split_once('-') {
        let start = parse_port_str(start_s, path)?;
        let end = parse_port_str(end_s, path)?;
        if start > end {
            return Err(invalid(path, "hopping port range must satisfy start <= end"));
        }
        Ok((start, end))
    } else {
        let p = parse_port_str(text, path)?;
        Ok((p, p))
    }
}

fn parse_port_str(text: &str, path: &str) -> Result<u16, ConfigError> {
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return Err(invalid(path, "expected port number or start-end range in 1..=65535"));
    }
    let port = text
        .parse::<u16>()
        .ok()
        .filter(|p| *p != 0)
        .ok_or_else(|| invalid(path, "port must be in 1..=65535"))?;
    Ok(port)
}

fn parse_hopping_ip_entry(text: &str, path: &str) -> Result<NativeQuicHoppingTargetIp, ConfigError> {
    if let Some((ip_str, mask_str)) = text.split_once('/') {
        let ip = ip_str
            .parse::<IpAddr>()
            .map_err(|_| invalid(path, "hopping.ips CIDR must start with a valid IP address"))?;
        if matches!(ip, IpAddr::V6(v6) if v6.to_ipv4_mapped().is_some()) {
            return Err(invalid(path, "IPv4-mapped IPv6 CIDR is disallowed"));
        }
        let plen = mask_str
            .parse::<u8>()
            .map_err(|_| invalid(path, "invalid CIDR prefix length in hopping.ips"))?;
        let max_len = if ip.is_ipv4() { 32 } else { 128 };
        if plen > max_len {
            return Err(invalid(path, "CIDR prefix length out of range in hopping.ips"));
        }
        let masked = match ip {
            IpAddr::V4(v4) => {
                let mask = if plen == 0 { 0 } else { !0_u32 << (32 - plen) };
                IpAddr::V4((u32::from(v4) & mask).into())
            }
            IpAddr::V6(v6) => {
                let mask = if plen == 0 { 0 } else { !0_u128 << (128 - plen) };
                IpAddr::V6(Ipv6Addr::from(u128::from(v6) & mask))
            }
        };
        Ok(NativeQuicHoppingTargetIp::Cidr {
            network: masked,
            prefix: plen,
        })
    } else {
        let ip = text
            .parse::<IpAddr>()
            .map_err(|_| invalid(path, "hopping.ips entries must be IP addresses or CIDRs"))?;
        if matches!(ip, IpAddr::V6(v6) if v6.to_ipv4_mapped().is_some()) {
            return Err(invalid(path, "IPv4-mapped IPv6 literal is disallowed"));
        }
        Ok(NativeQuicHoppingTargetIp::Single(ip))
    }
}

fn take_u64(obj: &mut JsonObject, field: &str) -> Result<Option<u64>, ConfigError> {
    let path = obj.field_path(field);
    obj.take_exact(field)
        .map(|val| integer(&path, &val))
        .transpose()
}

fn take_window_u64(quic: &mut JsonObject, field: &str) -> Result<u64, ConfigError> {
    let path = quic.field_path(field);
    let Some(val) = take_u64(quic, field)? else {
        return Ok(0);
    };
    if val != 0 && !(MIN_STREAM_OR_NODE_WINDOW..=QUIC_VARINT_MAX).contains(&val) {
        return Err(invalid(
            path,
            "QUIC flow-control window must be 0 or in 16384..=4611686018427387903",
        ));
    }
    Ok(val)
}
