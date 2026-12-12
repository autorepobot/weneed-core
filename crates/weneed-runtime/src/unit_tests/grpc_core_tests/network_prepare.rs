// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use std::sync::atomic::AtomicUsize;

struct CountingResolver {
    answer: IpAddr,
    calls: Arc<AtomicUsize>,
}

impl Resolver for CountingResolver {
    fn lookup(&self, domain: &DomainName, _: ResolveQuery) -> Result<Vec<IpAddr>, ResolveError> {
        assert_eq!(domain.as_str(), "node.grpc-core.invalid");
        self.calls.fetch_add(1, Ordering::AcqRel);
        Ok(vec![self.answer])
    }
}

#[test]
fn domain_grpc_prepare_defers_resolution_and_new_resolver_view_builds_new_parent() {
    let server_reservation = reservation();
    let server = start_server(
        &server_value(server_reservation.local_addr().unwrap()),
        server_reservation,
    );
    let client_reservation = reservation();
    let client_address = client_reservation.local_addr().unwrap();
    let mut value = client_value(client_address, server.listener_addrs()[0], false);
    value["outbound"][0]["server"]["address"] = json!("node.grpc-core.invalid");
    let resolver_calls = Arc::new(AtomicUsize::new(0));
    let resolver = CountingResolver {
        answer: server.listener_addrs()[0].ip(),
        calls: Arc::clone(&resolver_calls),
    };
    let platform = platform();
    let authority = platform.network_authority().clone();
    let prepared = CoreInstanceBuilder::new(
        parse_native_config_json(&value.to_string()).unwrap(),
        resolver,
        FirstAddress,
        platform,
        policy(),
    )
    .prepare()
    .unwrap();
    assert_eq!(resolver_calls.load(Ordering::Acquire), 0);
    drop(client_reservation);
    let client = prepared.start().unwrap();
    assert_eq!(resolver_calls.load(Ordering::Acquire), 0);

    let first = Target::after_upload_eof(payload(70_003, 17), payload(79_111, 18));
    exchange(client.listener_addrs()[0], first.address, 17);
    first.join();
    assert_eq!(resolver_calls.load(Ordering::Acquire), 1);
    assert_eq!(wait_client(&client.control(), 1).grpc.unwrap().h2_connections_created, 1);

    authority
        .apply_snapshot(NetworkSourceSnapshot {
            source_epoch: 1,
            accepted_sequence: 2,
            default_ipv4: Some(PathId(1)),
            paths: vec![NetworkPath::new(PathId(1), None)],
            resolver_view: 2,
        })
        .unwrap();
    let second = Target::after_upload_eof(payload(70_003, 43), payload(79_111, 44));
    exchange(client.listener_addrs()[0], second.address, 43);
    second.join();
    assert_eq!(resolver_calls.load(Ordering::Acquire), 2);
    assert_eq!(wait_client(&client.control(), 2).grpc.unwrap().h2_connections_created, 2);
    finish_client(client, 2, 0);
    finish_server(server, 2, 2);
}
