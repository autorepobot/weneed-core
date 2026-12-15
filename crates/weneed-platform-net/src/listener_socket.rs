// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Cross-platform inbound listener socket binding, Unix ACL anchoring, and NIC IP expansion.

use std::io;
use std::net::{IpAddr, SocketAddr};
#[cfg(unix)]
use std::path::{Path, PathBuf};
use std::sync::Arc;
#[cfg(windows)]
use std::time::Duration;

#[cfg(windows)]
use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use socket2::{SockRef, TcpKeepalive};
use weneed_config_adapter::{
    InboundAccessControl, InboundHostSelectionPlan, InboundSocketOptions, NativeLogLevel,
};
use weneed_network_source::{HostInterfaceInfo, SocketTuningOptions};
use weneed_routing_core::Network;

use crate::LogRuntime;

/// Maximum number of physical sockets after expanding one listen group.
pub const MAX_LISTEN_SOCKETS_PER_GROUP: usize = 1024;

// Include the longest nested fixture name and the trailing NUL in sun_path.
// Use the encoded length, since a non-ASCII TMPDIR may take more bytes than chars.
#[cfg(any(test, all(unix, feature = "test-support")))]
fn socket_test_path(root: &std::path::Path, name: &str) -> std::path::PathBuf {
    let dir = root.join(name);
    if dir.join("ns/r.sock").as_os_str().len() < 104 {
        dir
    } else {
        std::path::Path::new("/tmp").join(name)
    }
}

/// Creates a private directory with a short path for Unix socket tests.
///
/// # Errors
/// Returns the directory creation error unless the path already exists, in
/// which case a fresh name is tried.
#[cfg(all(unix, any(test, feature = "test-support")))]
pub fn create_socket_test_dir() -> io::Result<PathBuf> {
    use std::os::unix::fs::DirBuilderExt;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let root = std::env::temp_dir();
    loop {
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir = socket_test_path(&root, &format!("ws-{}-{id}", std::process::id()));
        // Never pre-delete or reuse a directory left by another process.
        match std::fs::DirBuilder::new().mode(0o700).create(&dir) {
            Ok(()) => return Ok(dir),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e),
        }
    }
}

#[test]
fn socket_fixture_reserves_space_for_nested_paths_and_nul() {
    use std::path::Path;

    let name = "ws-123-0";
    let root = Path::new("/tmp");
    assert_eq!(socket_test_path(root, name), root.join(name));
    for len in [103, 104, 256] {
        let prefix = "a".repeat(len - name.len() - "/ns/r.sock".len() - 1);
        let dir = socket_test_path(Path::new(&prefix), name);
        if len == 103 {
            assert_eq!(dir, Path::new(&prefix).join(name));
        } else {
            assert_eq!(dir, root.join(name));
        }
        assert!(dir.join("ns/r.sock").as_os_str().len() < 104);
    }
    assert_eq!(socket_test_path(Path::new(&"測".repeat(32)), name), root.join(name));
}

/// Portable permission check for a Unix socket and its parent directory.
#[must_use]
pub fn unix_acl_mode_is_safe(
    sock_mode: u32,
    allowed_mode: u32,
    strict_owner_only: bool,
    parent_mode: Option<u32>,
) -> bool {
    let sock_perm = sock_mode & 0o777;
    let allowed_perm = allowed_mode & 0o777;
    if (sock_perm & !allowed_perm) != 0 {
        return false;
    }
    if strict_owner_only {
        if (sock_perm & 0o077) != 0 {
            return false;
        }
    } else if (sock_perm & 0o002) != 0 {
        return false;
    }
    if let Some(pmode) = parent_mode {
        let sticky = (pmode & 0o1000) != 0;
        if strict_owner_only {
            if (pmode & 0o022) != 0 && !sticky {
                return false;
            }
        } else if (pmode & 0o002) != 0 && !sticky {
            return false;
        }
    }
    true
}

/// Error returned when an abstract Unix domain socket path is malformed or exceeds 107 bytes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InvalidAbstractSocketPath;

impl std::fmt::Display for InvalidAbstractSocketPath {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("invalid abstract Unix socket path")
    }
}

impl std::error::Error for InvalidAbstractSocketPath {}

/// Builds canonical Linux/Android abstract socket `sun_path` bytes (`@` tight vs `@@` 108-byte padded).
///
/// # Errors
/// Returns [`InvalidAbstractSocketPath`] when `path_str` lacks an `@` prefix, has an empty name, or exceeds the 107-byte `sun_path` limit.
pub fn build_abstract_sun_path(path_str: &str) -> Result<Vec<u8>, InvalidAbstractSocketPath> {
    if let Some(name) = path_str.strip_prefix("@@") {
        if name.is_empty() || name.len() > 107 {
            return Err(InvalidAbstractSocketPath);
        }
        let mut sun = Vec::with_capacity(108);
        sun.push(0);
        sun.extend_from_slice(name.as_bytes());
        sun.resize(108, 0);
        Ok(sun)
    } else if let Some(name) = path_str.strip_prefix('@') {
        if name.is_empty() || name.len() > 107 {
            return Err(InvalidAbstractSocketPath);
        }
        let mut sun = Vec::with_capacity(1 + name.len());
        sun.push(0);
        sun.extend_from_slice(name.as_bytes());
        Ok(sun)
    } else {
        Err(InvalidAbstractSocketPath)
    }
}

/// Bound filesystem `unixPath` `(dev, ino, owner, mode)` anchor for runtime ACL verification.
#[cfg(unix)]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UnixAclAnchor {
    pub sock_dev: u64,
    pub sock_ino: u64,
    pub parent_path: Option<PathBuf>,
    pub parent_dev_ino: Option<(u64, u64)>,
    pub expected_uid: u32,
    pub allowed_mode: u32,
    pub strict_owner_only: bool,
}

#[cfg(unix)]
impl UnixAclAnchor {
    /// Synchronously verifies socket inode, UID, mode, and parent directory invariant.
    #[must_use]
    pub fn verify_runtime(&self, path: &Path) -> bool {
        use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _};
        let Ok(meta) = std::fs::symlink_metadata(path) else {
            return false;
        };
        if !meta.file_type().is_socket()
            || meta.dev() != self.sock_dev
            || meta.ino() != self.sock_ino
            || meta.uid() != self.expected_uid
        {
            return false;
        }
        let parent_mode = if let Some(ref ppath) = self.parent_path {
            let Ok(pmeta) = std::fs::symlink_metadata(ppath) else {
                return false;
            };
            if !pmeta.is_dir() || (pmeta.uid() != self.expected_uid && pmeta.uid() != 0) {
                return false;
            }
            if let Some((pdev, pino)) = self.parent_dev_ino
                && (pmeta.dev() != pdev || pmeta.ino() != pino)
            {
                return false;
            }
            Some(pmeta.mode())
        } else {
            None
        };
        unix_acl_mode_is_safe(
            meta.mode(),
            self.allowed_mode,
            self.strict_owner_only,
            parent_mode,
        )
    }

    pub fn cleanup_owned(&self, path: &Path) {
        cleanup_owned_unix_path(path, self.sock_dev, self.sock_ino);
    }
}

#[cfg(unix)]
pub fn cleanup_owned_unix_path(path: &Path, sdev: u64, sino: u64) {
    use std::os::unix::fs::MetadataExt as _;
    if std::fs::symlink_metadata(path).is_ok_and(|m| m.dev() == sdev && m.ino() == sino) {
        let _ = std::fs::remove_file(path);
    }
}

/// Binds a Unix domain socket listener (filesystem or `@`/`@@` abstract) and enforces socket ACLs.
///
/// # Errors
/// Returns an `io::Error` if the abstract path is invalid, parent/socket ACL checks fail,
/// or binding/configuring the listener fails.
#[cfg(unix)]
pub fn bind_unix_listener_with_acl(
    path_str: &str,
    mode: Option<u32>,
    is_abstract: bool,
    strict_owner_only: bool,
    rx_buffer_bytes: Option<u64>,
    tx_buffer_bytes: Option<u64>,
) -> io::Result<(std::os::unix::net::UnixListener, Option<UnixAclAnchor>)> {
    use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _, PermissionsExt as _};

    if is_abstract || path_str.starts_with('@') {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            let sun = build_abstract_sun_path(path_str).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidInput, "invalid abstract unixPath")
            })?;
            let listener = weneed_network_source::linux::bind_abstract_unix_listener(&sun, 128)?;
            apply_unix_buf_sizes(&listener, rx_buffer_bytes, tx_buffer_bytes);
            return Ok((listener, None));
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            let _ = (rx_buffer_bytes, tx_buffer_bytes);
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "abstract unixPath is only supported on Linux and Android",
            ));
        }
    }

    let euid = weneed_network_source::effective_uid();
    let path = Path::new(path_str);
    let parent_path = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(Path::to_path_buf);
    let mut parent_dev_ino = None;
    let mut parent_mode_for_check = None;
    if let Some(ref parent) = parent_path {
        let pmeta = std::fs::symlink_metadata(parent)?;
        if !pmeta.is_dir() || (pmeta.uid() != euid && pmeta.uid() != 0) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "unixPath parent directory owner/type invalid",
            ));
        }
        parent_dev_ino = Some((pmeta.dev(), pmeta.ino()));
        parent_mode_for_check = Some(pmeta.mode());
    }

    let eff_mode = mode.unwrap_or(0o600);
    if !unix_acl_mode_is_safe(eff_mode, eff_mode, strict_owner_only, parent_mode_for_check) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "unixPath permissions or parent directory ACL insecure",
        ));
    }

    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_socket() && meta.uid() == euid {
            let _ = std::fs::remove_file(path);
        } else {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "existing unixPath is not an owned socket",
            ));
        }
    }

    let listener = std::os::unix::net::UnixListener::bind(path)?;
    if let Err(err) = listener.set_nonblocking(true) {
        let _ = std::fs::remove_file(path);
        return Err(err);
    }
    if let Err(err) = std::fs::set_permissions(path, std::fs::Permissions::from_mode(eff_mode)) {
        let _ = std::fs::remove_file(path);
        return Err(err);
    }
    let meta = std::fs::symlink_metadata(path).inspect_err(|_| {
        let _ = std::fs::remove_file(path);
    })?;
    if !meta.file_type().is_socket()
        || meta.uid() != euid
        || !unix_acl_mode_is_safe(
            meta.mode(),
            eff_mode,
            strict_owner_only,
            parent_mode_for_check,
        )
    {
        let _ = std::fs::remove_file(path);
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "bound unixPath ACL verification failed",
        ));
    }
    apply_unix_buf_sizes(&listener, rx_buffer_bytes, tx_buffer_bytes);
    let anchor = UnixAclAnchor {
        sock_dev: meta.dev(),
        sock_ino: meta.ino(),
        parent_path,
        parent_dev_ino,
        expected_uid: euid,
        allowed_mode: eff_mode & 0o777,
        strict_owner_only,
    };
    Ok((listener, Some(anchor)))
}

/// Connects an async Unix domain stream socket, supporting both filesystem paths and
/// Linux/Android `@`/`@@` abstract namespace sockets.
///
/// # Errors
/// Returns an `io::Error` if the abstract socket path is invalid or unsupported, or if connecting fails.
#[cfg(unix)]
pub async fn connect_unix_stream(path: &str) -> io::Result<tokio::net::UnixStream> {
    if path.starts_with('@') {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            let sun = build_abstract_sun_path(path).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidInput, "invalid abstract unixPath")
            })?;
            let std_stream =
                weneed_network_source::linux::connect_abstract_unix_stream(&sun, None, None)?;
            let stream = tokio::net::UnixStream::from_std(std_stream)?;
            stream.writable().await?;
            if let Some(err) = stream.take_error()? {
                return Err(err);
            }
            return Ok(stream);
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "abstract unixPath is only supported on Linux and Android",
            ));
        }
    }
    tokio::net::UnixStream::connect(path).await
}

#[cfg(unix)]
fn apply_unix_buf_sizes(
    listener: &std::os::unix::net::UnixListener,
    rx_buffer_bytes: Option<u64>,
    tx_buffer_bytes: Option<u64>,
) {
    let sock = SockRef::from(listener);
    if let Some(rx) = rx_buffer_bytes.filter(|&v| v > 0) {
        let _ = sock.set_recv_buffer_size(usize::try_from(rx).unwrap_or(i32::MAX as usize));
    }
    if let Some(tx) = tx_buffer_bytes.filter(|&v| v > 0) {
        let _ = sock.set_send_buffer_size(usize::try_from(tx).unwrap_or(i32::MAX as usize));
    }
}

fn to_network_source_tuning(
    options: &InboundSocketOptions,
    is_tcp: bool,
    is_ipv6: bool,
    is_transparent: bool,
) -> SocketTuningOptions<'_> {
    // Omitted `dualStack` defaults to `false` (IPV6_V6ONLY = 1) on every platform.
    let ipv6_only = is_ipv6.then_some(!options.dual_stack.unwrap_or(false));
    let tcp_keep_alive = options
        .tcp_keep_alive
        .filter(|ka| ka.0)
        .map(|(_, idle, interval)| (idle, interval));
    SocketTuningOptions {
        is_tcp,
        is_ipv6,
        ipv6_only,
        reuse_addr: is_tcp || is_transparent,
        reuse_port: options.reuse_addr.unwrap_or(false),
        bind_interface: options.bind_interface.as_deref(),
        routing_mark: options.routing_mark,
        routing_table: options.routing_table,
        udp_fragment: options.udp_fragment,
        tcp_no_delay: is_tcp.then(|| options.tcp_no_delay.unwrap_or(true)),
        tcp_keep_alive,
        tcp_fast_open: options.tcp_fast_open.unwrap_or(false),
        tcp_fast_open_queue_length: options.tcp_fast_open_queue_length.unwrap_or(0),
        tcp_multi_path: options.tcp_multi_path.unwrap_or(false),
        tcp_congestion: options.tcp_congestion.as_deref(),
        tcp_user_timeout_ms: options.tcp_user_timeout_ms.unwrap_or(0),
        tcp_window_clamp: options
            .tcp_window_clamp
            .and_then(|v| u32::try_from(v).ok())
            .unwrap_or(0),
        tcp_max_seg: options
            .tcp_max_seg
            .and_then(|v| u32::try_from(v).ok())
            .unwrap_or(0),
        rx_buffer_bytes: options.rx_buffer_bytes,
        tx_buffer_bytes: options.tx_buffer_bytes,
        transparent: is_transparent,
        recv_origdst: !is_tcp && is_transparent,
        bind_address_no_port: false,
        freebind: false,
    }
}

fn emit_tuning_warnings(log_runtime: Option<&LogRuntime>, warnings: Vec<String>) {
    if let Some(log) = log_runtime {
        for msg in warnings {
            log.emit_runtime(NativeLogLevel::Warn, "network.inbound", &msg);
        }
    }
}

#[cfg(windows)]
fn apply_socket2_common_options(
    socket: &Socket,
    options: &InboundSocketOptions,
    is_tcp: bool,
    is_ipv6: bool,
    is_tproxy: bool,
) -> io::Result<()> {
    if is_ipv6 {
        socket.set_only_v6(!options.dual_stack.unwrap_or(false))?;
    }
    if options.reuse_addr == Some(true) || is_tproxy {
        socket.set_reuse_address(true)?;
    }
    if let Some(rx) = options.rx_buffer_bytes.filter(|&v| v > 0) {
        let _ = socket.set_recv_buffer_size(usize::try_from(rx).unwrap_or(i32::MAX as usize));
    }
    if let Some(tx) = options.tx_buffer_bytes.filter(|&v| v > 0) {
        let _ = socket.set_send_buffer_size(usize::try_from(tx).unwrap_or(i32::MAX as usize));
    }
    if is_tcp {
        let _ = socket.set_tcp_nodelay(options.tcp_no_delay.unwrap_or(true));
        if let Some((enabled, idle, interval)) = options.tcp_keep_alive
            && enabled
        {
            let ka = TcpKeepalive::new()
                .with_time(Duration::from_secs(idle.max(1)))
                .with_interval(Duration::from_secs(interval.max(1)));
            let _ = socket.set_tcp_keepalive(&ka);
        }
    }
    Ok(())
}

/// Binds a TCP listener applying full cross-platform `InboundSocketOptions` in the caller's current netns.
///
/// # Errors
/// Returns an `io::Error` if `netns` is requested on a non-Linux platform or if socket creation, tuning, binding, or listening fails.
pub fn bind_configured_tcp_listener(
    addr: SocketAddr,
    options: &InboundSocketOptions,
    is_transparent: bool,
    backlog: i32,
    log_runtime: Option<&LogRuntime>,
) -> io::Result<std::net::TcpListener> {
    if options.netns.is_some() && !cfg!(target_os = "linux") {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "inbound netns is only supported on Linux",
        ));
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        let tuning = to_network_source_tuning(options, true, addr.is_ipv6(), is_transparent);
        let (listener, warnings) =
            weneed_network_source::linux::bind_linux_tcp_listener_tuned(addr, &tuning, backlog)?;
        emit_tuning_warnings(log_runtime, warnings);
        Ok(listener)
    }
    #[cfg(windows)]
    {
        use std::os::windows::io::AsSocket as _;
        let _ = is_transparent;
        let tuning = to_network_source_tuning(options, true, addr.is_ipv6(), false);
        let socket = Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP))?;
        apply_socket2_common_options(&socket, options, true, addr.is_ipv6(), false)?;
        let warnings = weneed_network_source::apply_windows_socket_tuning(
            socket.as_socket(),
            &tuning,
            Some(addr.ip()),
        )?;
        socket.bind(&SockAddr::from(addr))?;
        socket.listen(backlog.max(16))?;
        socket.set_nonblocking(true)?;
        emit_tuning_warnings(log_runtime, warnings);
        Ok(std::net::TcpListener::from(socket))
    }
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    {
        let _ = is_transparent;
        let tuning = to_network_source_tuning(options, true, addr.is_ipv6(), false);
        let (listener, warnings) =
            weneed_network_source::darwin::bind_darwin_tcp_listener_tuned(addr, &tuning, backlog)?;
        emit_tuning_warnings(log_runtime, warnings);
        Ok(listener)
    }
    #[cfg(target_os = "freebsd")]
    {
        let _ = is_transparent;
        let tuning = to_network_source_tuning(options, true, addr.is_ipv6(), false);
        let (listener, warnings) = weneed_network_source::freebsd::bind_freebsd_tcp_listener_tuned(
            addr, &tuning, backlog,
        )?;
        emit_tuning_warnings(log_runtime, warnings);
        Ok(listener)
    }
    #[cfg(not(any(
        windows,
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd"
    )))]
    {
        let _ = (is_transparent, backlog, log_runtime);
        let listener = std::net::TcpListener::bind(addr)?;
        listener.set_nonblocking(true)?;
        Ok(listener)
    }
}

/// Binds a UDP socket applying full cross-platform `InboundSocketOptions` in the caller's current netns.
///
/// # Errors
/// Returns an `io::Error` if `netns` is requested on a non-Linux platform or if socket creation, tuning, or binding fails.
pub fn bind_configured_udp_listener(
    addr: SocketAddr,
    options: &InboundSocketOptions,
    is_tproxy: bool,
    log_runtime: Option<&LogRuntime>,
) -> io::Result<std::net::UdpSocket> {
    if options.netns.is_some() && !cfg!(target_os = "linux") {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "inbound netns is only supported on Linux",
        ));
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        let tuning = to_network_source_tuning(options, false, addr.is_ipv6(), is_tproxy);
        let (udp, warnings) =
            weneed_network_source::linux::bind_linux_udp_listener_tuned(addr, &tuning)?;
        emit_tuning_warnings(log_runtime, warnings);
        Ok(udp)
    }
    #[cfg(windows)]
    {
        use std::os::windows::io::AsSocket as _;
        let tuning = to_network_source_tuning(options, false, addr.is_ipv6(), is_tproxy);
        let socket = Socket::new(Domain::for_address(addr), Type::DGRAM, Some(Protocol::UDP))?;
        apply_socket2_common_options(&socket, options, false, addr.is_ipv6(), is_tproxy)?;
        let warnings = weneed_network_source::apply_windows_socket_tuning(
            socket.as_socket(),
            &tuning,
            Some(addr.ip()),
        )?;
        socket.bind(&SockAddr::from(addr))?;
        socket.set_nonblocking(true)?;
        emit_tuning_warnings(log_runtime, warnings);
        Ok(std::net::UdpSocket::from(socket))
    }
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    {
        let _ = is_tproxy;
        let tuning = to_network_source_tuning(options, false, addr.is_ipv6(), false);
        let (udp, warnings) =
            weneed_network_source::darwin::bind_darwin_udp_listener_tuned(addr, &tuning)?;
        emit_tuning_warnings(log_runtime, warnings);
        Ok(udp)
    }
    #[cfg(target_os = "freebsd")]
    {
        let _ = is_tproxy;
        let tuning = to_network_source_tuning(options, false, addr.is_ipv6(), false);
        let (udp, warnings) =
            weneed_network_source::freebsd::bind_freebsd_udp_listener_tuned(addr, &tuning)?;
        emit_tuning_warnings(log_runtime, warnings);
        Ok(udp)
    }
    #[cfg(not(any(
        windows,
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd"
    )))]
    {
        let _ = (is_tproxy, log_runtime);
        let udp = std::net::UdpSocket::bind(addr)?;
        udp.set_nonblocking(true)?;
        Ok(udp)
    }
}

/// Derives temporary socket options for SOCKS5 `UDP ASSOCIATE` / `BIND` inheriting the
/// control listener's physical network domain (`netns`, `routingTable`, `bindInterface`,
/// `routingMark`, buffers, `udpFragment`, TCP tuning) without inheriting port-sharing
/// (`reuseAddr`) or `acceptProxyProtocol` flags.
#[must_use]
pub fn temp_socket_options_from_listener(options: &InboundSocketOptions) -> InboundSocketOptions {
    InboundSocketOptions {
        bind_interface: options.bind_interface.clone(),
        routing_mark: options.routing_mark,
        routing_table: options.routing_table,
        netns: options.netns.clone(),
        reuse_addr: Some(false),
        udp_fragment: options.udp_fragment,
        tcp_no_delay: options.tcp_no_delay,
        tcp_keep_alive: options.tcp_keep_alive,
        tcp_fast_open: None,
        tcp_fast_open_queue_length: None,
        tcp_multi_path: options.tcp_multi_path,
        tcp_congestion: options.tcp_congestion.clone(),
        tcp_user_timeout_ms: options.tcp_user_timeout_ms,
        tcp_window_clamp: options.tcp_window_clamp,
        tcp_max_seg: options.tcp_max_seg,
        rx_buffer_bytes: options.rx_buffer_bytes,
        tx_buffer_bytes: options.tx_buffer_bytes,
        dual_stack: Some(false),
        accept_proxy_protocol: false,
        allow_untrusted_proxy_protocol: false,
    }
}

/// Binds a temporary UDP socket (SOCKS5 `UDP ASSOCIATE`) inheriting the control listener's
/// physical network domain (`netns`, `routingTable`, `bindInterface`, `routingMark`, buffers,
/// `udpFragment`).
///
/// # Errors
/// Returns an `io::Error` if opening the configured netns or binding the UDP socket fails.
pub fn bind_configured_temp_udp_socket(
    addr: SocketAddr,
    options: &InboundSocketOptions,
    #[cfg(target_os = "linux")] netns: Option<&Arc<crate::netns_runtime::LinuxNetnsHandle>>,
) -> io::Result<std::net::UdpSocket> {
    let temp_opts = temp_socket_options_from_listener(options);
    #[cfg(target_os = "linux")]
    {
        if let Some(ns) = netns {
            return ns.run(|| bind_configured_udp_listener(addr, &temp_opts, false, None));
        }
        if let Some(spec) = temp_opts.netns.as_deref() {
            let path = weneed_config_adapter::resolve_linux_netns_path(spec);
            let handle = crate::netns_runtime::LinuxNetnsHandle::existing(&path)?;
            return handle.run(|| bind_configured_udp_listener(addr, &temp_opts, false, None));
        }
    }
    bind_configured_udp_listener(addr, &temp_opts, false, None)
}

/// Binds a temporary TCP listener (SOCKS `BIND`) inheriting the control listener's
/// physical network domain (`netns`, `routingTable`, `bindInterface`, `routingMark`, TCP
/// buffers and tuning).
///
/// # Errors
/// Returns an `io::Error` if opening the configured netns or binding the TCP listener fails.
pub fn bind_configured_temp_tcp_listener(
    addr: SocketAddr,
    options: &InboundSocketOptions,
    backlog: i32,
    #[cfg(target_os = "linux")] netns: Option<&Arc<crate::netns_runtime::LinuxNetnsHandle>>,
) -> io::Result<std::net::TcpListener> {
    let temp_opts = temp_socket_options_from_listener(options);
    #[cfg(target_os = "linux")]
    {
        if let Some(ns) = netns {
            return ns.run(|| bind_configured_tcp_listener(addr, &temp_opts, false, backlog, None));
        }
        if let Some(spec) = temp_opts.netns.as_deref() {
            let path = weneed_config_adapter::resolve_linux_netns_path(spec);
            let handle = crate::netns_runtime::LinuxNetnsHandle::existing(&path)?;
            return handle
                .run(|| bind_configured_tcp_listener(addr, &temp_opts, false, backlog, None));
        }
    }
    bind_configured_tcp_listener(addr, &temp_opts, false, backlog, None)
}

/// Applies post-`accept()` TCP options (`tcpNoDelay` default `true`, keepalive, buffers) to a connected TCP stream.
pub fn apply_accepted_tcp_options(
    stream: &tokio::net::TcpStream,
    options: &InboundSocketOptions,
) {
    let nodelay = options.tcp_no_delay.unwrap_or(true);
    let _ = stream.set_nodelay(nodelay);
    let sock = SockRef::from(stream);
    if let Some(rx) = options.rx_buffer_bytes.filter(|&v| v > 0) {
        let _ = sock.set_recv_buffer_size(usize::try_from(rx).unwrap_or(i32::MAX as usize));
    }
    if let Some(tx) = options.tx_buffer_bytes.filter(|&v| v > 0) {
        let _ = sock.set_send_buffer_size(usize::try_from(tx).unwrap_or(i32::MAX as usize));
    }
    if let Some((enabled, idle, interval)) = options.tcp_keep_alive
        && enabled
    {
        let ka = TcpKeepalive::new()
            .with_time(std::time::Duration::from_secs(idle.max(1)))
            .with_interval(std::time::Duration::from_secs(interval.max(1)));
        let _ = sock.set_tcp_keepalive(&ka);
    }
}

fn match_interface_name(iface: &HostInterfaceInfo, target: &str) -> bool {
    iface.name == target
        || iface.friendly_name.as_deref() == Some(target)
        || iface.name.eq_ignore_ascii_case(target)
        || iface
            .friendly_name
            .as_deref()
            .is_some_and(|f| f.eq_ignore_ascii_case(target))
}

/// One expanded physical listen socket specification produced by [`expand_host_selection_addrs`].
pub type ExpandedListenTarget = (
    Network,
    SocketAddr,
    Option<Arc<InboundAccessControl>>,
    InboundSocketOptions,
);

/// Expands an `InboundHostSelectionPlan` at startup against active non-TUN host interface IPs.
///
/// # Errors
/// Returns an `io::Error` if host interface enumeration fails, a term matches no host IPs,
/// the expanded socket count exceeds [`MAX_LISTEN_SOCKETS_PER_GROUP`], or port 0 is requested.
pub fn expand_host_selection_addrs(
    plan: &InboundHostSelectionPlan,
) -> io::Result<Vec<ExpandedListenTarget>>
{
    let interfaces = weneed_network_source::query_host_interfaces()?;

    let filtered: Vec<&HostInterfaceInfo> = if let Some(bind_if) = plan.options.bind_interface.as_deref() {
        let matched: Vec<&HostInterfaceInfo> = interfaces
            .iter()
            .filter(|i| i.is_up && !i.is_tunnel && match_interface_name(i, bind_if))
            .collect();
        if matched.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("inbound listen.bindInterface '{bind_if}' matched no active non-TUN interface"),
            ));
        }
        matched
    } else {
        interfaces
            .iter()
            .filter(|i| i.is_up && !i.is_tunnel)
            .collect()
    };

    let mut candidate_ips: Vec<IpAddr> = Vec::new();
    for iface in &filtered {
        for &ip in &iface.ips {
            let canon = ip.to_canonical();
            if !canon.is_unspecified() && !canon.is_multicast() && !candidate_ips.contains(&canon) {
                candidate_ips.push(canon);
            }
        }
    }

    let mut selected_ips: Vec<IpAddr> = Vec::new();
    for term in &*plan.terms {
        let mut matched_any = false;
        for &ip in &candidate_ips {
            if term.interval.contains(ip) {
                matched_any = true;
                if !selected_ips.contains(&ip) {
                    selected_ips.push(ip);
                }
            }
        }
        if !matched_any {
            return Err(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                format!(
                    "{} matched no configured host interface IP addresses",
                    term.path
                ),
            ));
        }
    }

    let mut port_count: usize = 0;
    for range in &*plan.ports {
        port_count = port_count.saturating_add(usize::from(range.to() - range.from()) + 1);
    }
    let net_count = plan.networks.len().max(1);
    let total_sockets = selected_ips
        .len()
        .saturating_mul(port_count)
        .saturating_mul(net_count);
    if total_sockets > MAX_LISTEN_SOCKETS_PER_GROUP {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "hostSelection expanded to {total_sockets} sockets, exceeding limit {MAX_LISTEN_SOCKETS_PER_GROUP}"
            ),
        ));
    }

    let mut out = Vec::with_capacity(total_sockets);
    for &network in &*plan.networks {
        for &ip in &selected_ips {
            for range in &*plan.ports {
                for port in range.from()..=range.to() {
                    if port == 0 {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "inbound listener requires non-zero port",
                        ));
                    }
                    out.push((
                        network,
                        SocketAddr::new(ip, port),
                        plan.access_control.clone(),
                        plan.options.clone(),
                    ));
                }
            }
        }
    }
    Ok(out)
}

mod stream_io {
    use std::io::{self, IoSlice};
    use std::pin::Pin;
    use std::task::{Context, Poll};

    use tokio::io::{AsyncRead, AsyncWrite, DuplexStream, ReadBuf};
    use tokio::net::TcpStream;

    /// Unified stream abstraction covering TCP, Unix domain sockets, and in-memory detour duplex pipes.
    #[derive(Debug)]
    pub enum InboundStreamIo {
        Tcp(TcpStream),
        #[cfg(unix)]
        Unix(tokio::net::UnixStream),
        Duplex(DuplexStream),
    }

    impl InboundStreamIo {
        /// Sets `TCP_NODELAY` on TCP streams; no-op for Unix and duplex streams.
        ///
        /// # Errors
        /// Propagates any `TcpStream::set_nodelay` OS error on TCP streams.
        pub fn set_nodelay(&self, nodelay: bool) -> io::Result<()> {
            match self {
                Self::Tcp(stream) => stream.set_nodelay(nodelay),
                #[cfg(unix)]
                Self::Unix(_) => Ok(()),
                Self::Duplex(_) => Ok(()),
            }
        }

        /// Unwraps the inner `TcpStream`, returning `Err(self)` for non-TCP variants.
        ///
        /// # Errors
        /// Returns `Err(self)` when this stream is a Unix or in-memory duplex transport.
        pub fn try_into_tcp(self) -> Result<TcpStream, Self> {
            match self {
                Self::Tcp(stream) => Ok(stream),
                #[cfg(unix)]
                other @ Self::Unix(_) => Err(other),
                other @ Self::Duplex(_) => Err(other),
            }
        }

        /// Extracts the underlying `TcpStream`, or spawns a loopback TCP bridge for `Unix`/`Duplex`
        /// streams needed by `TcpStream`-specialized handshakes such as `REALITY`.
        ///
        /// # Errors
        /// Propagates any loopback listener bind, connect, or accept I/O failure when bridging.
        pub async fn into_tcp_or_loopback_bridge(mut self) -> io::Result<TcpStream> {
            if let Self::Tcp(stream) = self {
                return Ok(stream);
            }
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
            let addr = listener.local_addr()?;
            let (client_res, accept_res) =
                tokio::join!(tokio::net::TcpStream::connect(addr), listener.accept());
            let client = client_res?;
            let (mut server, _) = accept_res?;
            let _ = client.set_nodelay(true);
            let _ = server.set_nodelay(true);
            tokio::spawn(async move {
                let _ = tokio::io::copy_bidirectional(&mut self, &mut server).await;
            });
            Ok(client)
        }
    }

    impl From<TcpStream> for InboundStreamIo {
        fn from(stream: TcpStream) -> Self {
            Self::Tcp(stream)
        }
    }

    #[cfg(unix)]
    impl From<tokio::net::UnixStream> for InboundStreamIo {
        fn from(stream: tokio::net::UnixStream) -> Self {
            Self::Unix(stream)
        }
    }

    impl From<DuplexStream> for InboundStreamIo {
        fn from(stream: DuplexStream) -> Self {
            Self::Duplex(stream)
        }
    }

    impl AsyncRead for InboundStreamIo {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            match &mut *self {
                Self::Tcp(stream) => Pin::new(stream).poll_read(cx, buf),
                #[cfg(unix)]
                Self::Unix(stream) => Pin::new(stream).poll_read(cx, buf),
                Self::Duplex(stream) => Pin::new(stream).poll_read(cx, buf),
            }
        }
    }

    impl AsyncWrite for InboundStreamIo {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            match &mut *self {
                Self::Tcp(stream) => Pin::new(stream).poll_write(cx, buf),
                #[cfg(unix)]
                Self::Unix(stream) => Pin::new(stream).poll_write(cx, buf),
                Self::Duplex(stream) => Pin::new(stream).poll_write(cx, buf),
            }
        }

        fn poll_write_vectored(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            bufs: &[IoSlice<'_>],
        ) -> Poll<io::Result<usize>> {
            match &mut *self {
                Self::Tcp(stream) => Pin::new(stream).poll_write_vectored(cx, bufs),
                #[cfg(unix)]
                Self::Unix(stream) => Pin::new(stream).poll_write_vectored(cx, bufs),
                Self::Duplex(stream) => Pin::new(stream).poll_write_vectored(cx, bufs),
            }
        }

        fn is_write_vectored(&self) -> bool {
            match self {
                Self::Tcp(stream) => stream.is_write_vectored(),
                #[cfg(unix)]
                Self::Unix(stream) => stream.is_write_vectored(),
                Self::Duplex(stream) => stream.is_write_vectored(),
            }
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            match &mut *self {
                Self::Tcp(stream) => Pin::new(stream).poll_flush(cx),
                #[cfg(unix)]
                Self::Unix(stream) => Pin::new(stream).poll_flush(cx),
                Self::Duplex(stream) => Pin::new(stream).poll_flush(cx),
            }
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            match &mut *self {
                Self::Tcp(stream) => Pin::new(stream).poll_shutdown(cx),
                #[cfg(unix)]
                Self::Unix(stream) => Pin::new(stream).poll_shutdown(cx),
                Self::Duplex(stream) => Pin::new(stream).poll_shutdown(cx),
            }
        }
    }
}

pub use stream_io::InboundStreamIo;

#[cfg(test)]
mod temp_socket_options_tests {
    use super::*;

    #[test]
    fn temp_socket_options_preserve_physical_domain_and_clear_port_sharing_flags() {
        let listener_opts = InboundSocketOptions {
            netns: Some("ns-edge".into()),
            routing_table: Some(7),
            bind_interface: Some("eth0".into()),
            routing_mark: 0x1234,
            rx_buffer_bytes: Some(131_072),
            tx_buffer_bytes: Some(131_072),
            udp_fragment: Some(false),
            tcp_no_delay: Some(false),
            reuse_addr: Some(true),
            dual_stack: Some(true),
            accept_proxy_protocol: true,
            ..InboundSocketOptions::default()
        };

        let temp = temp_socket_options_from_listener(&listener_opts);
        assert_eq!(temp.netns.as_deref(), Some("ns-edge"));
        assert_eq!(temp.routing_table, Some(7));
        assert_eq!(temp.bind_interface.as_deref(), Some("eth0"));
        assert_eq!(temp.routing_mark, 0x1234);
        assert_eq!(temp.rx_buffer_bytes, Some(131_072));
        assert_eq!(temp.tx_buffer_bytes, Some(131_072));
        assert_eq!(temp.udp_fragment, Some(false));
        assert_eq!(temp.tcp_no_delay, Some(false));
        assert_eq!(temp.reuse_addr, Some(false));
        assert_eq!(temp.dual_stack, Some(false));
        assert!(!temp.accept_proxy_protocol);
    }

    #[test]
    fn temp_udp_and_tcp_bind_apply_buffers_and_fail_closed_on_invalid_netns() {
        let opts = InboundSocketOptions {
            rx_buffer_bytes: Some(131_072),
            tx_buffer_bytes: Some(131_072),
            ..InboundSocketOptions::default()
        };
        let loopback = SocketAddr::from(([127, 0, 0, 1], 0));

        let udp = bind_configured_temp_udp_socket(
            loopback,
            &opts,
            #[cfg(target_os = "linux")]
            None,
        )
        .expect("temp UDP bind with buffer options must succeed");
        let udp_sock = SockRef::from(&udp);
        assert!(udp_sock.recv_buffer_size().unwrap() >= 131_072);
        assert!(udp_sock.send_buffer_size().unwrap() >= 131_072);

        let tcp = bind_configured_temp_tcp_listener(
            loopback,
            &opts,
            16,
            #[cfg(target_os = "linux")]
            None,
        )
        .expect("temp TCP bind with buffer options must succeed");
        let tcp_sock = SockRef::from(&tcp);
        assert!(tcp_sock.recv_buffer_size().unwrap() >= 131_072);
        assert!(tcp_sock.send_buffer_size().unwrap() >= 131_072);

        // Negative: setting netns fails closed (Unsupported on non-Linux, error for missing ns on Linux).
        let bad_ns = InboundSocketOptions {
            netns: Some("weneed-nonexistent-netns-test".into()),
            ..InboundSocketOptions::default()
        };
        assert!(
            bind_configured_temp_udp_socket(
                loopback,
                &bad_ns,
                #[cfg(target_os = "linux")]
                None,
            )
            .is_err()
        );
        assert!(
            bind_configured_temp_tcp_listener(
                loopback,
                &bad_ns,
                16,
                #[cfg(target_os = "linux")]
                None,
            )
            .is_err()
        );
    }
}

