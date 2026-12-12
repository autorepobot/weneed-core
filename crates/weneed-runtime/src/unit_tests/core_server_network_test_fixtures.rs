// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

struct CountingPolicy {
    denied: Option<PlatformNetworkPurpose>,
    descriptors: Mutex<Vec<PlatformSocketDescriptor>>,
}

impl CountingPolicy {
    fn new(denied: Option<PlatformNetworkPurpose>) -> Arc<Self> {
        Arc::new(Self {
            denied,
            descriptors: Mutex::new(Vec::new()),
        })
    }

    fn purposes(&self) -> Vec<PlatformNetworkPurpose> {
        self.descriptors
            .lock()
            .unwrap()
            .iter()
            .map(|item| item.purpose())
            .collect()
    }
}

impl PlatformSocketPolicy for CountingPolicy {
    fn protect(
        &self,
        descriptor: PlatformSocketDescriptor,
        socket: PlatformSocketRef<'_>,
    ) -> Result<(), PlatformPolicyError> {
        // Windows may not expose an address for a socket that has never bound.
        // When inspectable it must still have an unspecified address/zero port.
        if let Ok(Some(address)) = socket.local_addr() {
            assert_eq!(address.port(), 0, "protection ran after source bind");
            assert!(address.ip().is_unspecified());
        }
        assert_eq!(descriptor.family(), PlatformAddressFamily::Ipv4);
        self.descriptors.lock().unwrap().push(descriptor);
        if self.denied == Some(descriptor.purpose()) {
            Err(PlatformPolicyError::Denied)
        } else {
            Ok(())
        }
    }
}

fn counted_platform(policy: &Arc<CountingPolicy>) -> PlatformNetwork {
    PlatformNetwork::new(
        Arc::clone(policy),
        PlatformNetworkCoverage::none()
            .with(PlatformNetworkPurpose::FreedomTcp)
            .with(PlatformNetworkPurpose::RealityTcp)
            .with(PlatformNetworkPurpose::VlessRawTcp)
            .with(PlatformNetworkPurpose::DnsTcp)
            .with(PlatformNetworkPurpose::DnsClassicUdp),
    )
}

fn configured_server(value: &serde_json::Value, platform: PlatformNetwork) -> PreparedCorePlan {
    ConfiguredCoreInstanceBuilder::new(
        parse_native_config_json(&value.to_string()).unwrap(),
        FirstAddress,
        platform,
        policy(),
    )
    .with_socks_execution_mode(CoreSocksExecutionMode::NativeVlessRawServerExperimental)
    .prepare()
    .unwrap()
}

fn hosts_server(port: u16, domain: &str) -> serde_json::Value {
    let mut value: serde_json::Value = serde_json::from_str(&plain_server_json(port)).unwrap();
    let mut entries = serde_json::Map::new();
    entries.insert(domain.to_owned(), serde_json::json!("127.0.0.1"));
    value["dns"] = serde_json::json!({
        "resolvers": [{
            "tag": "hosts",
            "type": "hosts",
            "settings": {"entries": entries}
        }],
        "final": "hosts"
    });
    value["outbound"][0]["dial"] = serde_json::json!({
        "bindAddress4": "127.0.0.2",
        "domainResolver": "hosts"
    });
    value
}

fn assert_no_target_connection(listener: &TcpListener) {
    listener.set_nonblocking(true).unwrap();
    match listener.accept() {
        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
        Err(error) => panic!("target accept inspection failed: {error}"),
        Ok(_) => panic!("cancelled/denied Core request connected to the target"),
    }
}
