// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Resolve a download server against the upload endpoint without inventing a network peer.

use weneed_routing_core::Host;

use super::Main;
use crate::json::JsonObject;
use crate::native::quic::HoppingPeek;
use crate::native::rules::{host, port};
use crate::native::{invalid, optional_string, required_string, server_plan, take_object};
use crate::{AddressPlan, ConfigError, OutboundServerEndpointPlan, TunHostPlatform};

pub(super) fn resolve(
    main: &Main<'_>,
    download: &mut JsonObject,
    hopping: Option<&HoppingPeek>,
    platform: TunHostPlatform,
) -> Result<OutboundServerEndpointPlan, ConfigError> {
    let server = take_object(download, "server")?;
    let server = match server {
        Some(server) if server.get_exact("unixPath").is_some() => {
            return unix_server(server, hopping, platform);
        }
        None if main.endpoint.is_unix() => return Ok(main.endpoint.clone()),
        other => other,
    };
    let main_hopping = main.xhttp.native_quic().and_then(|q| q.hopping.as_ref());
    let inherited = main.endpoint.network();
    let mut address = inherited.map(|(address, _)| address.clone());
    let mut port_number = inherited.map(|(_, port)| port);
    let mut discovery = main.endpoint.discovery().cloned();
    let seed_ip = hopping.and_then(|p| p.first_ip);
    let seed_port = hopping.and_then(|p| p.first_port);
    if let Some(mut server) = server {
        let discovery_path = server.field_path("discovery");
        let discovery_obj = take_object(&mut server, "discovery")?;
        let address_override = optional_string(&mut server, "address")?;
        if let Some(value) = &address_override {
            if seed_ip.is_some() {
                return Err(invalid(
                    server.field_path("address"),
                    "download.server.address cannot be combined with quic.hopping.ips",
                ));
            }
            address = Some(match host(value, &server.field_path("address"))? {
                Host::Ip(ip) => AddressPlan::Ip(ip.to_canonical()),
                Host::Domain(domain) => AddressPlan::Domain(domain.as_str().to_owned()),
            });
            discovery = None;
        }
        if let Some(disc) = discovery_obj {
            discovery = Some(parse_discovery(
                disc,
                &discovery_path,
                address.as_ref(),
                hopping,
            )?);
        }
        let explicit_port = server.take_exact("port");
        if let Some(value) = &explicit_port {
            if seed_port.is_some() {
                return Err(invalid(
                    server.field_path("port"),
                    "download.server.port cannot be combined with quic.hopping.ports",
                ));
            }
            port_number = Some(port(value, &server.field_path("port"))?);
        }
        server.finish()?;
        if address_override.is_none()
            && seed_ip.is_none()
            && main_hopping.is_some_and(|h| !h.ips.is_empty())
        {
            return Err(invalid(
                format!("{}.address", download.field_path("server")),
                "download.server.address is required when main hopping.ips is not inherited",
            ));
        }
        if explicit_port.is_none()
            && seed_port.is_none()
            && main_hopping.is_some_and(|h| !h.ports.is_empty())
        {
            return Err(invalid(
                format!("{}.port", download.field_path("server")),
                "download.server.port is required when main hopping.ports is not inherited",
            ));
        }
    }
    // A Unix upload provides no host to inherit, even if the download has a hopping seed.
    let missing_peer = || {
        invalid(
            download.field_path("server"),
            "download.server address and port are required when main server uses unixPath",
        )
    };
    let mut address = address.ok_or_else(missing_peer)?;
    if let Some(ip) = seed_ip {
        address = AddressPlan::Ip(ip.to_canonical());
        discovery = None;
    }
    if seed_port.is_some()
        && discovery
            .as_ref()
            .is_some_and(|d| d.override_mode.overrides_port())
    {
        return Err(invalid(
            download.field_path("server.discovery"),
            "download.server.discovery overriding port cannot be combined with quic.hopping.ports",
        ));
    }
    Ok(OutboundServerEndpointPlan::Tcp {
        address,
        port: seed_port.or(port_number).ok_or_else(missing_peer)?,
        discovery,
    })
}

fn unix_server(
    mut server: JsonObject,
    hopping: Option<&HoppingPeek>,
    platform: TunHostPlatform,
) -> Result<OutboundServerEndpointPlan, ConfigError> {
    let unix_field = server.field_path("unixPath");
    if server.get_exact("address").is_some()
        || server.get_exact("port").is_some()
        || server.get_exact("discovery").is_some()
    {
        return Err(invalid(
            &unix_field,
            "download.server.unixPath cannot be combined with address, port, or discovery",
        ));
    }
    if hopping.is_some() {
        return Err(invalid(
            &unix_field,
            "download.server.unixPath cannot be combined with quic.hopping",
        ));
    }
    let path = required_string(&mut server, "unixPath")?;
    let is_abstract = server_plan::validate_outbound_unix_path(&path, &unix_field, platform)?;
    server.finish()?;
    Ok(OutboundServerEndpointPlan::Unix {
        path: path.into_boxed_str(),
        is_abstract,
    })
}

fn parse_discovery(
    disc: JsonObject,
    discovery_path: &str,
    address: Option<&AddressPlan>,
    hopping: Option<&HoppingPeek>,
) -> Result<crate::ServerDiscoveryPlan, ConfigError> {
    if hopping.is_some_and(|h| h.first_ip.is_some()) {
        return Err(invalid(
            discovery_path,
            "download.server.discovery cannot be combined with quic.hopping.ips",
        ));
    }
    let Some(AddressPlan::Domain(base_domain)) = address else {
        return Err(invalid(
            discovery_path,
            "download.server.discovery requires server.address to be a domain name",
        ));
    };
    let parsed = server_plan::parse_discovery_object(disc, base_domain)?;
    if hopping.is_some_and(|h| h.first_port.is_some()) && parsed.override_mode.overrides_port() {
        return Err(invalid(
            discovery_path,
            "download.server.discovery overriding port cannot be combined with quic.hopping.ports; set override to \"address\"",
        ));
    }
    Ok(parsed)
}
