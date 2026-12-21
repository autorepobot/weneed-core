#![forbid(unsafe_code)]
// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause
#![cfg_attr(
    not(any(test, feature = "test-support")),
    forbid(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::todo,
        clippy::unimplemented,
        clippy::allow_attributes_without_reason
    )
)]

//! Platform network, socket policy, network authority/monitor, listener socket,
//! system proxy, process/network inspection, anti-DPI, connection budget,
//! event bus, log runtime, and shared atomic clock primitives.

pub mod accept_stop;
pub mod anti_dpi;
pub mod buffered_write;
pub mod connection_budget;
pub mod event_bus;
#[cfg(feature = "tun-tcp")]
pub mod freebsd_fib_planner;
pub mod hooks;
pub mod listener_socket;
pub mod local_timezone;
pub mod log_runtime;
pub mod netns_runtime;
pub mod network_authority;
pub mod network_causal;
pub mod network_monitor;
pub mod ntp_clock;
pub mod platform_network;
pub mod prefixed_io;
pub mod process_info;
#[cfg(feature = "quic")]
pub mod quic_memory_budget;
pub mod record_budget;
pub mod system_proxy;
#[cfg(any(test, feature = "test-support"))]
pub mod test_support;
pub mod tun_subnets;

pub use weneed_transport_core::diag_observe as h2_diag_observe;

pub use event_bus::{EventBus, EventDelivery, EventRecord, EventSubscription};
pub use hooks::{
    PlatformCancellation, PlatformCancellationObservation, PlatformCancellationSet,
    PlatformDetourHub, PlatformTcpDetourDialer,
};
pub use log_runtime::{AccessLogRecord, DnsQueryLogRecord, LogRuntime};
pub use netns_runtime::bootstrap_linux_userns_for_config_json;
pub use network_authority::{
    ConfirmedBindingLoss, NetworkAdmissionError, NetworkAuthority, NetworkAuthoritySnapshot,
    NetworkCandidate, NetworkInterfaceIdentity, NetworkPath, NetworkSource, NetworkSourceError,
    NetworkSourceSnapshot, NetworkUpdateOutcome, PathId, PathLease, ResolverScope,
};
pub use network_causal::{
    NETWORK_CAUSAL_EVENT_CAPACITY, NETWORK_CAUSAL_EXPORT_LIMIT, NetworkCancellationCause,
    NetworkCausalEvent, NetworkCausalEventKind, NetworkCausalExport, NetworkCausalSummary,
    NetworkOwnerKind, NetworkTransportOperation,
};
#[cfg(windows)]
pub use network_monitor::WindowsNetworkSource;
pub use network_monitor::{
    Completeness as NetworkCompleteness, FactScope as NetworkFactScope, NetworkChangeNotifier,
    NetworkChangeSource, NetworkFactReducer, NetworkMonitor, NetworkMonitorObserver,
    NetworkMonitorStatus, Observation as NetworkObservation, ScopeSnapshot as NetworkScopeSnapshot,
};
pub use ntp_clock::{NTP_UNIX_OFFSET_SECS, NtpClock, NtpSnapshot, system_now_unix_ms};
pub use platform_network::{
    AllowAllSocketPolicy, DeferredTfoTcpStream, LocalDnsTestOverrides, PlatformAddressFamily,
    PlatformIoErrorKind, PlatformNetwork, PlatformNetworkCoverage, PlatformNetworkError,
    PlatformNetworkPurpose, PlatformNetworkReport, PlatformPolicyError, PlatformSocketDescriptor,
    PlatformSocketKind, PlatformSocketPolicy, PlatformSocketRef, PlatformTcpStream,
};
pub use process_info::{
    HostNetworkAttributesOverride, clear_host_network_attributes_override,
    current_host_network_attributes_override, set_host_network_attributes_override,
};
pub use record_budget::{RecordPlaintextBudget, aligned_read_len};
pub use system_proxy::set_process_default_registry_key;
pub use tun_subnets::{ActiveTunSubnet, ActiveTunSubnets};

#[cfg(test)]
#[path = "unit_tests/inline/seam_primitives_tests.rs"]
mod seam_primitives_tests;
