// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use weneed_routing_core::IpPrefix;

pub const CLIENT_SUBNET: u16 = 8;

#[derive(Clone, Debug)]
pub struct EdnsOption {
    pub code: u16,
    pub value: Box<[u8]>,
}

impl EdnsOption {
    #[must_use]
    pub fn wire_len(&self) -> usize {
        4 + self.value.len()
    }

    /// Appends this EDNS option in wire format to `out`.
    ///
    /// Options whose payload exceeds `u16::MAX` bytes cannot be encoded in DNS
    /// wire format and are omitted.
    pub fn append(&self, out: &mut Vec<u8>) {
        let Ok(length) = u16::try_from(self.value.len()) else {
            return;
        };
        out.extend_from_slice(&self.code.to_be_bytes());
        out.extend_from_slice(&length.to_be_bytes());
        out.extend_from_slice(&self.value);
    }
}

/// Error returned when wire-encoded EDNS0 options or ECS payloads are malformed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EdnsParseError;

impl std::fmt::Display for EdnsParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("malformed EDNS0 option payload")
    }
}

impl std::error::Error for EdnsParseError {}

#[derive(Clone, Debug, Default)]
pub struct QueryOptions {
    pub client_subnet: Option<IpPrefix>,
    pub forwarded: Option<Arc<[EdnsOption]>>,
    pub non_simple: bool,
    pub keepalive: bool,
    pub unsupported: bool,
}

impl QueryOptions {
    /// Parses wire-encoded EDNS0 OPT RDATA options from a DNS query.
    ///
    /// # Errors
    ///
    /// Returns [`EdnsParseError`] when an option header is truncated, an EDNS Client Subnet
    /// option is malformed or duplicated, or a client subnet carries a non-zero scope.
    pub fn parse(mut bytes: &[u8]) -> Result<Self, EdnsParseError> {
        let mut options = Self::default();
        let mut forwarded = Vec::new();
        while !bytes.is_empty() {
            let (code, value) = take_option(&mut bytes)?;
            options.non_simple |= !matches!(code, CLIENT_SUBNET | 12);
            match code {
                CLIENT_SUBNET => {
                    let option = ClientSubnet::decode(value)?;
                    if option.scope != 0 || options.client_subnet.replace(option.subnet).is_some() {
                        return Err(EdnsParseError);
                    }
                }
                11 => options.keepalive = true,
                3 | 10 | 12 => {} // NSID, Cookie and padding belong to the current hop.
                // IANA unassigned and local/experimental code points.
                27..=20291 | 20293..=26945 | 26947..=65534 => {
                    forwarded.push(EdnsOption { code, value: value.into() });
                }
                _ => options.unsupported = true,
            }
        }
        if !forwarded.is_empty() {
            options.forwarded = Some(forwarded.into());
        }
        Ok(options)
    }
}

#[derive(Clone, Copy)]
pub struct ClientSubnet {
    pub subnet: IpPrefix,
    pub scope: u8,
}

impl ClientSubnet {
    /// Decodes an RFC 7871 EDNS Client Subnet option payload.
    ///
    /// # Errors
    ///
    /// Returns [`EdnsParseError`] when the payload is truncated, uses an unknown address family,
    /// specifies out-of-range prefix lengths, or carries non-zero host bits.
    pub fn decode(data: &[u8]) -> Result<Self, EdnsParseError> {
        let ([high, low, length, scope], address) =
            data.split_first_chunk::<4>().ok_or(EdnsParseError)?;
        let family = u16::from_be_bytes([*high, *low]);
        if address.len() != usize::from(*length).div_ceil(8) {
            return Err(EdnsParseError);
        }
        let ip = match family {
            1 if *length <= 32 && *scope <= 32 => {
                let mut bytes = [0; 4];
                bytes
                    .get_mut(..address.len())
                    .ok_or(EdnsParseError)?
                    .copy_from_slice(address);
                IpAddr::V4(Ipv4Addr::from(bytes))
            }
            2 if *length <= 128 && *scope <= 128 => {
                let mut bytes = [0; 16];
                bytes
                    .get_mut(..address.len())
                    .ok_or(EdnsParseError)?
                    .copy_from_slice(address);
                IpAddr::V6(Ipv6Addr::from(bytes))
            }
            _ => return Err(EdnsParseError),
        };
        let subnet = IpPrefix::new(ip, *length).map_err(|_| EdnsParseError)?;
        if subnet.network() != ip {
            return Err(EdnsParseError);
        }
        Ok(Self { subnet, scope: *scope })
    }

    #[must_use]
    pub fn wire_len(self) -> u16 {
        8 + u16::from(self.subnet.prefix_len()).div_ceil(8)
    }

    pub fn append(self, out: &mut Vec<u8>) {
        let ip = self.subnet.network();
        let family = if ip.is_ipv4() { 1_u16 } else { 2 };
        let length = self.subnet.prefix_len();
        let size = usize::from(length).div_ceil(8);
        out.extend_from_slice(&CLIENT_SUBNET.to_be_bytes());
        out.extend_from_slice(&(self.wire_len() - 4).to_be_bytes());
        out.extend_from_slice(&family.to_be_bytes());
        out.extend_from_slice(&[length, self.scope]);
        match ip {
            IpAddr::V4(ip) => {
                let octets = ip.octets();
                if let Some(prefix) = octets.get(..size) {
                    out.extend_from_slice(prefix);
                }
            }
            IpAddr::V6(ip) => {
                let octets = ip.octets();
                if let Some(prefix) = octets.get(..size) {
                    out.extend_from_slice(prefix);
                }
            }
        }
    }
}

/// Reads the next `(code, value)` EDNS option from `data`, advancing `data` past it.
///
/// # Errors
///
/// Returns [`EdnsParseError`] when fewer than 4 header bytes remain or the declared option
/// length exceeds the remaining slice.
pub fn take_option<'a>(data: &mut &'a [u8]) -> Result<(u16, &'a [u8]), EdnsParseError> {
    let ([code_high, code_low, length_high, length_low], rest) =
        data.split_first_chunk::<4>().ok_or(EdnsParseError)?;
    let code = u16::from_be_bytes([*code_high, *code_low]);
    let length = usize::from(u16::from_be_bytes([*length_high, *length_low]));
    let (option, rest) = rest.split_at_checked(length).ok_or(EdnsParseError)?;
    *data = rest;
    Ok((code, option))
}
