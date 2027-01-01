// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Drain a DNS stream in the absence of any other traffic.

use serde_json::{Value, json};
use std::io::{Read, Write};
use std::net::{Ipv4Addr, TcpStream};
use std::sync::Arc;
use std::time::{Duration, Instant};
use weneed_config_adapter::NativeLifecyclePlan;

use super::{CoreReloadHost, CoreReloadOptions, build_dns_a_query_host_test};
use crate::loopback::{BOUND, core_policy};
use crate::{ConfiguredCoreInstanceBuilder, PlatformNetwork, PreparedCorePlan};
use weneed_routing_core::FirstAddress;

fn generation(inbound: &Value, address: &str) -> (PreparedCorePlan, NativeLifecyclePlan) {
    let doc = json!({
        "general":{"schema":{"major":1,"minor":0},"lifecycle":{"shutdownDrainSecs":0}},
        "dns":{"resolvers":[{"tag":"fixed","type":"hosts","settings":{"entries":{"host.test":address}}}],"final":"fixed"},
        "inbound":[inbound],
        "outbound":[{"tag":"out","protocol":"direct"}],
        "route":{"final":"out"}
    });
    let config =
        weneed_config_adapter::parse_native_config_json(&doc.to_string()).expect("stream DNS plan");
    let lifecycle = config.lifecycle();
    let prepared = ConfiguredCoreInstanceBuilder::new(
        config,
        FirstAddress,
        PlatformNetwork::default(),
        core_policy(),
    )
    .prepare()
    .expect("prepare DNS stream");
    (prepared, lifecycle)
}

fn lookup(stream: &mut (impl Read + Write), txid: u16, expected: [u8; 4]) {
    let body = build_dns_a_query_host_test(txid);
    let mut packet = u16::try_from(body.len())
        .expect("small query")
        .to_be_bytes()
        .to_vec();
    packet.extend_from_slice(&body);
    stream.write_all(&packet).expect("write DNS query");
    let mut length = [0_u8; 2];
    stream
        .read_exact(&mut length)
        .expect("response length on existing DNS connection");
    let mut reply = vec![0; usize::from(u16::from_be_bytes(length))];
    assert!(reply.len() >= 16);
    stream.read_exact(&mut reply).expect("complete DNS reply");
    assert_eq!(&reply[..2], &txid.to_be_bytes());
    assert_eq!(&reply[6..8], &1u16.to_be_bytes());
    assert_eq!(&reply[reply.len() - 4..], &expected);
}

fn drain<S: Read + Write>(inbound: &Value, connect: impl Fn() -> S) {
    let (plan, lifecycle) = generation(inbound, "127.0.0.10");
    let original = inbound.clone();
    let plan = plan.with_recovery_source(move || Some(generation(&original, "127.0.0.10").0));
    let mut host = CoreReloadHost::new(plan.start().expect("start DNS generation"), lifecycle);
    let mut old = connect();
    lookup(&mut old, 0x9211, [127, 0, 0, 10]);
    let published = host
        .reload_controlled(CoreReloadOptions::default(), false, || {
            Ok(generation(inbound, "127.0.0.20"))
        })
        .expect("reload a protected DNS stream");
    assert_eq!(
        (published.config_gen, published.draining_generations),
        (2, 1),
        "{published:?}"
    );
    let mut next = connect();
    lookup(&mut next, 0x9212, [127, 0, 0, 20]);
    lookup(&mut old, 0x9213, [127, 0, 0, 10]);
    drop(old);
    let deadline = Instant::now() + BOUND;
    while host.snapshot().draining_generations != 0 {
        assert!(
            Instant::now() < deadline,
            "DNS drain: {:?}",
            host.snapshot()
        );
        std::thread::park_timeout(Duration::from_millis(5));
    }
    let end = host.snapshot();
    assert_eq!(
        (end.retired_generations, end.retired_failed_generations),
        (1, 0),
        "{end:?}"
    );
    lookup(&mut next, 0x9214, [127, 0, 0, 20]);
    drop(next);
    let report = host
        .shutdown_and_take_control()
        .1
        .expect("shutdown DNS host")
        .expect("active DNS report");
    assert!(report.is_clean(), "{report:?}");
}

#[test]
fn dns_tcp_remains_on_the_original_resolver_without_a_proxy_session() {
    let reservation = crate::test_ports::reserve_v4_tcp().expect("reserve TCP DNS");
    let port = reservation.local_addr().expect("TCP DNS address").port();
    let inbound = json!({"tag":"local","protocol":"dns","listen":{"address":"127.0.0.1","port":port,"networks":["tcp"]}});
    drop(reservation);
    drain(&inbound, || {
        let client = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).expect("connect DNS");
        client.set_read_timeout(Some(BOUND)).expect("read bound");
        client.set_write_timeout(Some(BOUND)).expect("write bound");
        client
    });
}

fn dot(listen: &Value) -> (Value, Arc<rustls::ClientConfig>) {
    use base64ct::{Base64, Encoding};

    fn pem(kind: &str, bytes: &[u8]) -> String {
        let encoded = Base64::encode_string(bytes);
        let parts = encoded
            .as_bytes()
            .chunks(64)
            .map(|line| std::str::from_utf8(line).expect("base64"))
            .collect::<Vec<_>>()
            .join("\n");
        format!("-----BEGIN {kind}-----\n{parts}\n-----END {kind}-----\n")
    }

    let cert =
        rcgen::generate_simple_self_signed(vec!["dot.test".to_owned()]).expect("test identity");
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.cert.der().clone()).expect("test root");
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .expect("TLS 1.3")
    .with_root_certificates(roots)
    .with_no_client_auth();
    let inbound = json!({
        "tag":"local","protocol":"dns","listen":listen,
        "settings":{"mode":"dot"},
        "security":{"type":"tls","settings":{"certificates":[{
            "cert":pem("CERTIFICATE",cert.cert.der()),"key":pem("PRIVATE KEY",&cert.signing_key.serialize_der())
        }]}}
    });
    (inbound, Arc::new(config))
}

fn secure<S: Read + Write>(
    config: &Arc<rustls::ClientConfig>,
    stream: S,
) -> rustls::StreamOwned<rustls::ClientConnection, S> {
    let client =
        rustls::ClientConnection::new(Arc::clone(config), "dot.test".try_into().expect("DNS name"))
            .expect("DoT session");
    rustls::StreamOwned::new(client, stream)
}

#[test]
fn dns_tls_remains_on_the_original_resolver_without_a_proxy_session() {
    let reservation = crate::test_ports::reserve_v4_tcp().expect("reserve DoT");
    let port = reservation.local_addr().expect("DoT address").port();
    let (inbound, client) = dot(&json!({"address":"127.0.0.1","port":port}));
    drop(reservation);
    drain(&inbound, || {
        let stream = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).expect("connect DoT");
        stream.set_write_timeout(Some(BOUND)).expect("write bound");
        stream.set_read_timeout(Some(BOUND)).expect("read bound");
        secure(&client, stream)
    });
}

#[cfg(unix)]
#[test]
fn dns_unix_drains_and_releases_the_owned_path() {
    use std::os::unix::net::UnixStream;
    let folder =
        weneed_platform_net::listener_socket::create_socket_test_dir().expect("private directory");
    let path = folder.join("a");
    let (inbound, config) = dot(&json!({"unixPath":path}));
    drain(&inbound, || {
        let client = UnixStream::connect(&path).expect("connect DNS socket");
        client.set_read_timeout(Some(BOUND)).expect("read bound");
        client.set_write_timeout(Some(BOUND)).expect("write bound");
        secure(&config, client)
    });
    std::fs::remove_dir(folder).expect("DNS path released");
}

#[cfg(unix)]
#[test]
fn dns_unix_partial_bind_removes_only_the_first_socket() {
    use std::fs;
    let folder =
        weneed_platform_net::listener_socket::create_socket_test_dir().expect("private directory");
    let path = folder.join("a");
    let occupied = folder.join("b");
    fs::write(&occupied, b"other").expect("fixture");
    let listen = json!([{"unixPath":path},{"unixPath":occupied}]);
    let (inbound, _) = dot(&listen);
    let (prepared, _) = generation(&inbound, "127.0.0.10");
    let error = prepared.start().expect_err("second DNS bind should fail");
    assert!(
        matches!(error.failure(), crate::CoreStartFailure::DnsListener { .. }),
        "{error:?}"
    );
    assert!(!path.try_exists().expect("partial DNS path"));
    assert_eq!(fs::read(&occupied).expect("other file"), b"other");
    fs::remove_file(occupied).expect("remove fixture");
    fs::remove_dir(folder).expect("no socket left behind");
}
