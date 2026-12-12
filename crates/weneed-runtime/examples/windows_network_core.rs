// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Bounded, read-only OS notification capture with real config/builder/dispatcher IO.
//! No interface, route, DNS, or persistent system configuration is changed.
#[cfg(windows)]
mod capture {
    use std::io::{Read, Write};
    use std::net::{IpAddr, Shutdown, SocketAddr, TcpListener, TcpStream};
    use std::sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    };
    use std::thread;
    use std::time::Duration;
    use weneed_config_adapter::parse_native_config_json;
    use weneed_routing_core::FirstAddress;
    use weneed_runtime::{
        ConfiguredCoreInstanceBuilder, CoreControl, CoreHostPolicy, CoreInstance, NetworkAuthority,
        PlatformNetwork, SocksHandshakePolicy, SocksListenerPolicy, SocksSessionPolicy,
        WindowsNetworkSource,
    };

    fn view(authority: &NetworkAuthority) -> serde_json::Value {
        let state = authority.snapshot();
        let candidate = authority.begin_candidate().ok();
        serde_json::json!({
            "source_epoch":state.source_epoch,"accepted_sequence":state.accepted_sequence,
            "selection_version":state.selection_version,"path_version":state.path_version,
            "resolver_version":state.resolver_version,"active_leases":state.active_leases,
            "stopped":state.stopped,"default_present":candidate.is_some(),
            "selected_local_ipv4":candidate.as_ref().is_some_and(|c| matches!(c.path().local_address,Some(IpAddr::V4(_))))
        })
    }

    fn monitor(control: &CoreControl) -> serde_json::Value {
        control.network_monitor_status().map_or(serde_json::Value::Null, |status| serde_json::json!({
            "notifications":status.notifications,"initial_notifications":status.initial_notifications,
            "non_initial_notifications":status.non_initial_notifications,"coalesced_notifications":status.coalesced_notifications,
            "collections":status.collections,"publications":status.publications,"failures":status.failures,
            "last_sequence":status.last_sequence,"last_error":format!("{:?}",status.last_error),
            "stopped":status.stopped,"worker_joined":status.worker_joined,
            "pending_registrations":status.pending_registrations,"worker_panicked":status.worker_panicked
        }))
    }

    fn connect(
        socks: SocketAddr,
        target: SocketAddr,
    ) -> Result<TcpStream, Box<dyn std::error::Error>> {
        let SocketAddr::V4(target) = target else {
            return Err("IPv4 capture target required".into());
        };
        let mut socket = TcpStream::connect_timeout(&socks, Duration::from_secs(3))?;
        socket.set_read_timeout(Some(Duration::from_secs(3)))?;
        socket.set_write_timeout(Some(Duration::from_secs(3)))?;
        socket.write_all(&[5, 1, 0])?;
        let mut method = [0; 2];
        socket
            .read_exact(&mut method)
            .map_err(|error| format!("SOCKS method read: {error}"))?;
        if method != [5, 0] {
            return Err("SOCKS method failed".into());
        }
        let mut request = vec![5, 1, 0, 1];
        request.extend_from_slice(&target.ip().octets());
        request.extend_from_slice(&target.port().to_be_bytes());
        socket.write_all(&request)?;
        let mut reply = [0; 10];
        socket
            .read_exact(&mut reply)
            .map_err(|error| format!("SOCKS reply read: {error}"))?;
        if reply[..4] != [5, 0, 0, 1] {
            return Err("SOCKS CONNECT failed".into());
        }
        Ok(socket)
    }

    fn exchange(socket: &mut TcpStream, sequence: u64) -> Result<(), Box<dyn std::error::Error>> {
        let payload = sequence.to_be_bytes();
        socket
            .write_all(&payload)
            .map_err(|error| format!("echo sequence={sequence} upload: {error}"))?;
        let mut response = [0; 8];
        socket
            .read_exact(&mut response)
            .map_err(|error| format!("echo sequence={sequence} download: {error}"))?;
        if response != payload {
            return Err("echo payload differs".into());
        }
        Ok(())
    }

    fn start_core(
        source: Arc<WindowsNetworkSource>,
        poll: Duration,
    ) -> Result<(CoreInstance, NetworkAuthority), Box<dyn std::error::Error>> {
        let handshake = SocksHandshakePolicy::new(Duration::from_secs(3), poll)?;
        let session = SocksSessionPolicy::new(handshake, Duration::from_secs(5), poll)?;
        let listener = SocksListenerPolicy::new(8, 16, poll, Duration::from_secs(2), session)?;
        let policy = CoreHostPolicy::new(8, listener, poll, poll, Duration::from_secs(5))?;
        let reservation = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))?;
        let listen_port = reservation.local_addr()?.port();
        let config = parse_native_config_json(
            &serde_json::json!({
                "general": {"schema": {"major": 1, "minor": 0}},
                "inbound": [{
                    "tag": "capture",
                    "protocol": "socks",
                    "listen": {"address": "127.0.0.1", "port": listen_port},
                    "settings": {"versions": ["5"], "udpRelay": false}
                }],
                "outbound": [{"tag": "direct", "protocol": "direct"}],
                "route": {"final": "direct"}
            })
            .to_string(),
        )?;
        let plan = ConfiguredCoreInstanceBuilder::new(
            config,
            FirstAddress,
            PlatformNetwork::default(),
            policy,
        )
        .with_network_notifications(source)
        .prepare()?;
        let authority = plan.network_authority();
        drop(reservation);
        let core = plan.start()?;
        Ok((core, authority))
    }

    fn echo_connection(socket: &mut TcpStream, target_failures: &AtomicUsize) {
        // Windows accepts can inherit the listener's nonblocking mode. The
        // bounded blocking target must not turn a first-payload WouldBlock
        // race into a remote EOF.
        socket.set_nonblocking(false).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        socket
            .set_write_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let mut buffer = [0; 64];
        loop {
            match socket.read(&mut buffer) {
                Ok(0) => break,
                Err(_) => {
                    target_failures.fetch_add(1, Ordering::AcqRel);
                    break;
                }
                Ok(count) => {
                    if socket.write_all(&buffer[..count]).is_err() {
                        target_failures.fetch_add(1, Ordering::AcqRel);
                        break;
                    }
                }
            }
        }
    }

    struct EchoPeer {
        target: SocketAddr,
        stop: Arc<AtomicBool>,
        accepted: Arc<AtomicUsize>,
        failures: Arc<AtomicUsize>,
        owner: thread::JoinHandle<()>,
    }

    fn start_echo(local: IpAddr, poll: Duration) -> Result<EchoPeer, Box<dyn std::error::Error>> {
        let echo = TcpListener::bind((local, 0))?;
        let target = echo.local_addr()?;
        echo.set_nonblocking(true)?;
        let stop = Arc::new(AtomicBool::new(false));
        let echo_stop = stop.clone();
        let accepted = Arc::new(AtomicUsize::new(0));
        let echo_accepted = accepted.clone();
        let echo_failures = Arc::new(AtomicUsize::new(0));
        let target_failures = echo_failures.clone();
        let echo_owner = thread::spawn(move || {
            let mut children = Vec::new();
            while !echo_stop.load(Ordering::Acquire) {
                match echo.accept() {
                    Ok((mut socket, _)) => {
                        echo_accepted.fetch_add(1, Ordering::AcqRel);
                        let target_failures = target_failures.clone();
                        children.push(thread::spawn(move || {
                            echo_connection(&mut socket, &target_failures);
                        }));
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(poll);
                    }
                    Err(_) => break,
                }
            }
            for child in children {
                child.join().unwrap();
            }
        });
        Ok(EchoPeer {
            target,
            stop,
            accepted,
            failures: echo_failures,
            owner: echo_owner,
        })
    }

    #[derive(Default)]
    struct BusinessCounts {
        old_stream_exchanges: u64,
        new_stream_admissions: u64,
    }

    fn run_business(
        socks: SocketAddr,
        target: SocketAddr,
        seconds: u64,
        authority: &NetworkAuthority,
        control: &CoreControl,
        counts: &mut BusinessCounts,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let mut existing = connect(socks, target)?;
        for tick in 0..seconds {
            exchange(&mut existing, tick)?;
            counts.old_stream_exchanges += 1;
            if tick.is_multiple_of(5) {
                let mut fresh = connect(socks, target)?;
                exchange(&mut fresh, tick)?;
                fresh.shutdown(Shutdown::Write)?;
                let mut end = [0];
                if fresh.read(&mut end)? != 0 {
                    return Err("expected EOF".into());
                }
                counts.new_stream_admissions += 1;
            }
            println!(
                "{}",
                serde_json::json!({"phase":"running","tick":tick,"authority":view(authority),"old_stream_exchanges":counts.old_stream_exchanges,"new_stream_admissions":counts.new_stream_admissions,"monitor":monitor(control)})
            );
            thread::sleep(Duration::from_secs(1));
        }
        existing.shutdown(Shutdown::Both)?;
        drop(existing);
        Ok(())
    }

    pub fn run() -> Result<(), Box<dyn std::error::Error>> {
        let seconds_arg = std::env::args().nth(1);
        match seconds_arg.as_deref() {
            Some("-h" | "--help") => {
                println!(
                    "Weneed Core Windows network example\nUsage: weneed-windows-network [seconds]"
                );
                return Ok(());
            }
            Some("-V" | "--version") => {
                println!(
                    "Weneed Core {} (Windows network example)",
                    env!("CARGO_PKG_VERSION")
                );
                return Ok(());
            }
            _ => {}
        }
        let seconds = seconds_arg
            .map_or(Ok(60), |value| value.parse::<u64>())?
            .clamp(1, 180);
        let poll = Duration::from_millis(10);
        let source = WindowsNetworkSource::new();
        let (core, authority) = start_core(source.clone(), poll)?;
        let selected = authority.begin_candidate()?;
        let local = selected
            .path()
            .local_address
            .ok_or("no local IPv4 default path")?;
        let echo = start_echo(local, poll)?;
        let socks = core.listener_addrs()[0];
        let control = core.control();
        let before = view(&authority);
        println!(
            "{}",
            serde_json::json!({"phase":"started","network_mutation":false,"authority":before,"seconds":seconds,"monitor":monitor(&control)})
        );
        let mut counts = BusinessCounts::default();
        let business = run_business(
            socks,
            echo.target,
            seconds,
            &authority,
            &control,
            &mut counts,
        );
        let prior_stop = view(&authority);
        let report = core.shutdown()?;
        echo.stop.store(true, Ordering::Release);
        echo.owner.join().map_err(|_| "echo owner panic")?;
        println!(
            "{}",
            serde_json::json!({"phase":"stopped","before":before,"prior_stop":prior_stop,"after":view(&authority),"old_stream_exchanges":counts.old_stream_exchanges,"new_stream_admissions":counts.new_stream_admissions,"echo_accepted":echo.accepted.load(Ordering::Acquire),"echo_failures":echo.failures.load(Ordering::Acquire),"core_cleanup_failures":report.cleanup_failures().len(),"remaining_registrations":source.remaining_registrations(),"monitor":monitor(&control),"business_error":business.as_ref().err().map(ToString::to_string),"dispatcher":format!("{:?}",report.dispatcher()),"platform":format!("{:?}",report.platform())})
        );
        if !report.cleanup_failures().is_empty() {
            return Err("Core cleanup failed".into());
        }
        if source.remaining_registrations() != 0 {
            return Err("Windows registrations remain".into());
        }
        business
    }
}

#[cfg(windows)]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    capture::run()
}
#[cfg(not(windows))]
fn main() {
    println!("Windows OS capture requires Windows");
}
