// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use weneed_routing_core::Host;

use crate::json::JsonObject;
use crate::{
    AddressPlan, ConfigError, OutboundServerEndpointPlan, ServerDiscoveryOverride,
    ServerDiscoveryPlan, ServerDiscoveryType, TunHostPlatform,
};

use super::rules::{host, port};
use super::{invalid, missing, optional_string, required_string, take_object};

#[derive(Clone, Debug)]
pub(super) struct ParsedServerEndpoint {
    pub(super) endpoint: OutboundServerEndpointPlan,
    pub(super) address_path: Option<String>,
}

pub(super) fn fs_unix_path_max_bytes(tun_platform: TunHostPlatform) -> usize {
    match tun_platform {
        TunHostPlatform::Linux | TunHostPlatform::Android => 107,
        TunHostPlatform::MacOs | TunHostPlatform::Ios | TunHostPlatform::FreeBsd | TunHostPlatform::Other => 103,
        TunHostPlatform::Windows => 0,
    }
}

pub(super) fn parse_discovery_object(
    mut disc: JsonObject,
    base_domain: &str,
) -> Result<ServerDiscoveryPlan, ConfigError> {
    let type_path = disc.field_path("type");
    let kind_raw = required_string(&mut disc, "type")?;
    let kind = ServerDiscoveryType::parse(&kind_raw).ok_or_else(|| {
        invalid(
            &type_path,
            "server.discovery.type must be \"srv\", \"txt\", or \"ip4p\"",
        )
    })?;

    let record_name = if let Some(raw_record) = optional_string(&mut disc, "recordName")? {
        let record_path = disc.field_path("recordName");
        super::security::hostname(&raw_record, &record_path)?.into_boxed_str()
    } else {
        base_domain.to_owned().into_boxed_str()
    };

    let override_path = disc.field_path("override");
    let override_mode = if let Some(raw_override) = optional_string(&mut disc, "override")? {
        if kind == ServerDiscoveryType::Ip4p {
            return Err(invalid(
                &override_path,
                "server.discovery.override is forbidden when type is \"ip4p\"",
            ));
        }
        ServerDiscoveryOverride::parse(&raw_override).ok_or_else(|| {
            invalid(
                &override_path,
                "server.discovery.override must be \"both\", \"address\", or \"port\"",
            )
        })?
    } else {
        ServerDiscoveryOverride::Both
    };

    disc.finish()?;
    Ok(ServerDiscoveryPlan {
        kind,
        record_name,
        override_mode,
    })
}

pub(super) fn validate_outbound_unix_path(
    unix_path: &str,
    unix_field: &str,
    tun_platform: TunHostPlatform,
) -> Result<bool, ConfigError> {
    let (is_abstract, _) = super::api::validate_unix_socket_path(
        unix_path,
        unix_field,
        None,
        None,
        tun_platform,
        "server.unixPath is only supported on Unix platforms",
    )?;
    if !is_abstract && unix_path.len() > fs_unix_path_max_bytes(tun_platform) {
        return Err(invalid(
            unix_field,
            "filesystem server.unixPath exceeds platform sockaddr_un.sun_path length limit",
        ));
    }
    Ok(is_abstract)
}

#[allow(
    clippy::too_many_lines,
    reason = "outbound server endpoint parser validates mutually exclusive unixPath, address/port, and DNS discovery forms"
)]
pub(super) fn parse_outbound_server_endpoint(
    object: &mut JsonObject,
    allow_unix: bool,
    unix_forbidden_reason: &'static str,
    hopping_peek: Option<&super::quic::HoppingPeek>,
    tun_platform: TunHostPlatform,
) -> Result<ParsedServerEndpoint, ConfigError> {
    if let Some(mut server) = take_object(object, "server")? {
        if server.get_exact("unixPath").is_some() {
            let unix_field = server.field_path("unixPath");
            if !allow_unix {
                return Err(invalid(&unix_field, unix_forbidden_reason));
            }
            if server.get_exact("address").is_some()
                || server.get_exact("port").is_some()
                || server.get_exact("discovery").is_some()
            {
                return Err(invalid(
                    &unix_field,
                    "server.unixPath cannot be combined with server.address, server.port, or server.discovery",
                ));
            }
            if hopping_peek.is_some() {
                return Err(invalid(
                    &unix_field,
                    "server.unixPath cannot be combined with hopping",
                ));
            }
            let unix_path = required_string(&mut server, "unixPath")?;
            let is_abstract = validate_outbound_unix_path(&unix_path, &unix_field, tun_platform)?;
            server.finish()?;
            return Ok(ParsedServerEndpoint {
                endpoint: OutboundServerEndpointPlan::Unix {
                    path: unix_path.into_boxed_str(),
                    is_abstract,
                },
                address_path: None,
            });
        }

        let address_path = server.field_path("address");
        let raw_address = optional_string(&mut server, "address")?;
        let discovery_path = server.field_path("discovery");
        let discovery_obj = take_object(&mut server, "discovery")?;
        let address = if let Some(seed_ip) = hopping_peek.and_then(|p| p.first_ip) {
            if raw_address.is_some() || discovery_obj.is_some() {
                return Err(invalid(
                    &address_path,
                    "server.address and server.discovery cannot be combined with hopping.ips",
                ));
            }
            AddressPlan::Ip(seed_ip.to_canonical())
        } else {
            let text = raw_address.ok_or_else(|| missing(&server, "address"))?;
            match host(&text, &address_path)? {
                Host::Ip(ip) => AddressPlan::Ip(ip.to_canonical()),
                Host::Domain(domain) => AddressPlan::Domain(domain.as_str().to_owned()),
            }
        };

        let discovery = match discovery_obj {
            None => None,
            Some(disc) => {
                let AddressPlan::Domain(ref base_domain) = address else {
                    return Err(invalid(
                        &discovery_path,
                        "server.discovery requires server.address to be a domain name",
                    ));
                };
                let plan = parse_discovery_object(disc, base_domain)?;
                if hopping_peek.and_then(|p| p.first_port).is_some()
                    && plan.override_mode.overrides_port()
                {
                    return Err(invalid(
                        &discovery_path,
                        "server.discovery overriding port cannot be combined with hopping.ports; set override to \"address\"",
                    ));
                }
                Some(plan)
            }
        };

        let port_path = server.field_path("port");
        let raw_port = server.take_exact("port");
        let server_port = if let Some(seed_port) = hopping_peek.and_then(|p| p.first_port) {
            if raw_port.is_some() {
                return Err(invalid(
                    &port_path,
                    "server.port cannot be combined with hopping.ports",
                ));
            }
            seed_port
        } else {
            let port_value = raw_port.ok_or_else(|| missing(&server, "port"))?;
            port(&port_value, &port_path)?
        };
        server.finish()?;
        return Ok(ParsedServerEndpoint {
            endpoint: OutboundServerEndpointPlan::Tcp {
                address,
                port: server_port,
                discovery,
            },
            address_path: Some(address_path),
        });
    }

    if let Some(peek) = hopping_peek
        && let (Some(seed_ip), Some(seed_port)) = (peek.first_ip, peek.first_port)
    {
        return Ok(ParsedServerEndpoint {
            endpoint: OutboundServerEndpointPlan::Tcp {
                address: AddressPlan::Ip(seed_ip.to_canonical()),
                port: seed_port,
                discovery: None,
            },
            address_path: Some(object.field_path("server")),
        });
    }

    Err(missing(object, "server"))
}
