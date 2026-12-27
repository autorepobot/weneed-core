// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::BTreeMap;

use crate::{Error, PROTOCOL_VERSION, PaddingScheme, Result};

/// Default empty client identification sent in `AnyTLS` `cmdSettings` when omitted.
pub const DEFAULT_CLIENT_VERSION: &str = "";

/// The payload of a client `cmdSettings` frame.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Settings {
    pub version: u8,
    pub client: String,
    pub padding_md5: String,
}

impl Settings {
    /// Creates protocol-v2 settings using a scheme's MD5 fingerprint.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidClientName`] for an empty name or one containing
    /// control characters.
    pub fn new(client: impl Into<String>, scheme: &PaddingScheme) -> Result<Self> {
        Self::with_padding_md5(client, scheme.md5_hex())
    }

    /// Creates protocol-v2 settings with an explicit MD5 fingerprint.
    ///
    /// # Errors
    ///
    /// Returns an error if the client name or lowercase MD5 string is invalid.
    pub fn with_padding_md5(
        client: impl Into<String>,
        padding_md5: impl Into<String>,
    ) -> Result<Self> {
        let settings = Self {
            version: PROTOCOL_VERSION,
            client: client.into(),
            padding_md5: padding_md5.into(),
        };
        settings.validate()?;
        Ok(settings)
    }

    /// Encodes newline-separated `key=value` fields in canonical order.
    ///
    /// # Errors
    ///
    /// Returns an error if public fields were changed to invalid values.
    pub fn encode(&self) -> Result<Vec<u8>> {
        self.validate()?;
        Ok(format!(
            "v={}\nclient={}\npadding-md5={}",
            self.version, self.client, self.padding_md5
        )
        .into_bytes())
    }

    /// Decodes client settings independent of field order.
    ///
    /// Unknown fields are retained on the wire by the peer but ignored here for
    /// forward compatibility. A single trailing newline is accepted.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed UTF-8, fields, versions, names, or MD5s.
    pub fn decode(input: &[u8]) -> Result<Self> {
        let fields = parse_fields(input)?;
        let version = parse_version(&fields)?;
        let client = required(&fields, "client")?.to_owned();
        let padding_md5 = required(&fields, "padding-md5")?.to_owned();
        let settings = Self {
            version,
            client,
            padding_md5,
        };
        settings.validate()?;
        Ok(settings)
    }

    fn validate(&self) -> Result<()> {
        if self.client.len() > 255 || self.client.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return Err(Error::InvalidClientName);
        }
        if !valid_md5(&self.padding_md5) {
            return Err(Error::InvalidPaddingMd5);
        }
        Ok(())
    }
}

/// Permissively decoded client `cmdSettings` payload received by an inbound server.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ClientHelloSettings {
    pub version: u8,
    pub client: String,
    pub padding_md5: Option<String>,
}

impl ClientHelloSettings {
    /// Parses a newline-separated `StringMap` from a client `cmdSettings` frame.
    ///
    /// Empty lines, segments without '=' and unknown keys are ignored; control bytes other than
    /// `\n` are rejected. If `v` is omitted it defaults to protocol version `1`.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid UTF-8, forbidden control bytes,
    /// invalid `v`, invalid `client`, or invalid lowercase/hex `padding-md5`.
    pub fn decode_permissive(input: &[u8]) -> Result<Self> {
        let text = std::str::from_utf8(input).map_err(|_| Error::InvalidUtf8 {
            context: "settings payload",
        })?;
        if text.bytes().any(|b| (b < 0x20 && b != b'\n') || b == 0x7f) {
            return Err(Error::InvalidSettings {
                line: 1,
                reason: "control character in settings payload",
            });
        }
        let mut version: Option<u8> = None;
        let mut client = String::new();
        let mut padding_md5: Option<String> = None;
        for (idx, line) in text.split('\n').enumerate() {
            let line_number = idx + 1;
            if line.is_empty() {
                continue;
            }
            let Some((key, value)) = line.split_once('=') else { continue; };
            match key {
                "v" => {
                    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
                        return Err(Error::InvalidSettings {
                            line: line_number,
                            reason: "v must be an unsigned decimal integer",
                        });
                    }
                    let parsed = value.parse::<u8>().map_err(|_| Error::InvalidSettings {
                        line: line_number,
                        reason: "v does not fit in an unsigned 8-bit integer",
                    })?;
                    version = Some(parsed);
                }
                "client" => {
                    value.clone_into(&mut client);
                }
                "padding-md5" if !value.is_empty() => {
                    let normalized = value.to_ascii_lowercase();
                    if !valid_md5(&normalized) {
                        return Err(Error::InvalidPaddingMd5);
                    }
                    padding_md5 = Some(normalized);
                }
                _ => {}
            }
        }
        Ok(Self {
            version: version.unwrap_or(1),
            client,
            padding_md5,
        })
    }
}

/// The payload of a server `cmdServerSettings` frame.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ServerSettings {
    pub version: u8,
}

impl ServerSettings {
    /// Encodes the server protocol version.
    #[must_use]
    pub fn encode(self) -> Vec<u8> {
        format!("v={}", self.version).into_bytes()
    }

    /// Decodes the server protocol version independent of field order.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed UTF-8, fields, or a missing/invalid `v`.
    pub fn decode(input: &[u8]) -> Result<Self> {
        let fields = parse_fields(input)?;
        Ok(Self {
            version: parse_version(&fields)?,
        })
    }
}

impl Default for ServerSettings {
    fn default() -> Self {
        Self {
            version: PROTOCOL_VERSION,
        }
    }
}

type FieldMap = BTreeMap<String, (usize, String)>;

fn parse_fields(input: &[u8]) -> Result<FieldMap> {
    let text = std::str::from_utf8(input).map_err(|_| Error::InvalidUtf8 {
        context: "settings payload",
    })?;
    let mut fields = FieldMap::new();
    let lines = text.split('\n').collect::<Vec<_>>();
    for (index, line) in lines.iter().enumerate() {
        let line_number = index + 1;
        if line.is_empty() {
            if index + 1 == lines.len() && text.ends_with('\n') {
                continue;
            }
            return Err(Error::InvalidSettings {
                line: line_number,
                reason: "empty field",
            });
        }
        let (key, value) = line.split_once('=').ok_or(Error::InvalidSettings {
            line: line_number,
            reason: "missing '=' separator",
        })?;
        if key.is_empty() {
            return Err(Error::InvalidSettings {
                line: line_number,
                reason: "empty key",
            });
        }
        if fields
            .insert(key.to_owned(), (line_number, value.to_owned()))
            .is_some()
        {
            return Err(Error::InvalidSettings {
                line: line_number,
                reason: "duplicate key",
            });
        }
    }
    Ok(fields)
}

fn required<'a>(fields: &'a FieldMap, key: &'static str) -> Result<&'a str> {
    fields
        .get(key)
        .map(|(_, value)| value.as_str())
        .ok_or(Error::MissingSetting(key))
}

fn parse_version(fields: &FieldMap) -> Result<u8> {
    let (line, value) = fields.get("v").ok_or(Error::MissingSetting("v"))?;
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(Error::InvalidSettings {
            line: *line,
            reason: "v must be an unsigned decimal integer",
        });
    }
    value.parse().map_err(|_| Error::InvalidSettings {
        line: *line,
        reason: "v does not fit in an unsigned 8-bit integer",
    })
}

fn valid_md5(value: &str) -> bool {
    value.len() == 32
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

#[cfg(test)]
mod tests {
    use super::*;

    const MD5: &str = "75cff2ad89aadf5e257059ee571ebe11";

    #[test]
    fn client_settings_encode_and_decode_in_any_order() {
        let settings = Settings::with_padding_md5("weneed/test=1", MD5).unwrap();
        assert_eq!(settings.version, PROTOCOL_VERSION);
        assert_eq!(
            settings.encode().unwrap(),
            format!("v=2\nclient=weneed/test=1\npadding-md5={MD5}").as_bytes()
        );

        let decoded =
            Settings::decode(format!("padding-md5={MD5}\nclient=weneed/test=1\nv=2").as_bytes())
                .unwrap();
        assert_eq!(decoded, settings);
    }

    #[test]
    fn settings_accept_trailing_newline_and_unknown_fields() {
        let decoded = Settings::decode(
            format!("v=1\nclient=weneed/1\npadding-md5={MD5}\nfuture=x=y\n").as_bytes(),
        )
        .unwrap();
        assert_eq!(decoded.version, 1);
        assert_eq!(decoded.client, "weneed/1");
    }

    #[test]
    fn settings_reject_malformed_values() {
        assert_eq!(
            Settings::decode(b"client=x\npadding-md5=75cff2ad89aadf5e257059ee571ebe11"),
            Err(Error::MissingSetting("v"))
        );
        assert!(matches!(
            Settings::decode(b"v=x\nclient=x\npadding-md5=75cff2ad89aadf5e257059ee571ebe11"),
            Err(Error::InvalidSettings { .. })
        ));
        assert!(matches!(
            Settings::decode(b"v=2\nv=1\nclient=x\npadding-md5=75cff2ad89aadf5e257059ee571ebe11"),
            Err(Error::InvalidSettings { .. })
        ));
        assert_eq!(
            Settings::decode(b"v=2\nclient=x\npadding-md5=75CFF2AD89AADF5E257059EE571EBE11"),
            Err(Error::InvalidPaddingMd5)
        );
        assert_eq!(
            Settings::decode(b"v=2\nclient=\npadding-md5=75cff2ad89aadf5e257059ee571ebe11"),
            Ok(Settings {
                version: 2,
                client: String::new(),
                padding_md5: MD5.to_owned(),
            })
        );
        assert_eq!(
            Settings::with_padding_md5("bad\rclient", MD5),
            Err(Error::InvalidClientName)
        );
        assert_eq!(
            Settings::with_padding_md5("x".repeat(256), MD5),
            Err(Error::InvalidClientName)
        );
        assert!(matches!(
            Settings::decode(&[0xff, 0xfe]),
            Err(Error::InvalidUtf8 { .. })
        ));
    }

    #[test]
    fn client_hello_settings_decode_permissive_handles_v1_empty_client_and_ctl() {
        let hello = ClientHelloSettings::decode_permissive(
            format!("\nclient=\nextra=ignored\npadding-md5={MD5}\n\n").as_bytes(),
        )
        .unwrap();
        assert_eq!(hello.version, 1);
        assert_eq!(hello.client, "");
        assert_eq!(hello.padding_md5.as_deref(), Some(MD5));

        assert!(ClientHelloSettings::decode_permissive(b"v=2\r\nclient=ok").is_err());
    }

    #[test]
    fn server_settings_round_trip() {
        assert_eq!(ServerSettings::default().encode(), b"v=2");
        assert_eq!(
            ServerSettings::decode(b"future=value\nv=2\n"),
            Ok(ServerSettings { version: 2 })
        );
        assert_eq!(
            ServerSettings::decode(b"v=1"),
            Ok(ServerSettings { version: 1 })
        );
        assert_eq!(
            ServerSettings::decode(b"client=x"),
            Err(Error::MissingSetting("v"))
        );
    }
}

#[cfg(test)]
mod anytls_long_client_settings_tests {
    use super::*;

    const TEST_MD5: &str = "75cff2ad89aadf5e257059ee571ebe11";

    #[test]
    fn anytls_peer_long_client_metadata_accepted_on_inbound_decode() {
        let long_client = "a".repeat(300);
        let input = format!("v=2\nclient={long_client}\npadding-md5={TEST_MD5}");
        let decoded = ClientHelloSettings::decode_permissive(input.as_bytes())
            .expect("peer client metadata length must not reject cmdSettings");
        assert_eq!(decoded.version, 2);
        assert_eq!(decoded.client, long_client);
        assert_eq!(decoded.padding_md5.as_deref(), Some(TEST_MD5));
    }

    #[test]
    fn anytls_standard_client_metadata_and_input_guards_control() {
        let standard = format!("v=2\nclient=anytls/0.0.13\npadding-md5={TEST_MD5}");
        let decoded = ClientHelloSettings::decode_permissive(standard.as_bytes())
            .expect("standard official client settings must decode");
        assert_eq!(decoded.version, 2);
        assert_eq!(decoded.client, "anytls/0.0.13");
        assert_eq!(decoded.padding_md5.as_deref(), Some(TEST_MD5));

        let upper_md5 = format!("client=\npadding-md5={}", TEST_MD5.to_ascii_uppercase());
        let default_ver_view = ClientHelloSettings::decode_permissive(upper_md5.as_bytes())
            .expect("omitted v defaults to 1 and uppercase md5 normalizes");
        assert_eq!(default_ver_view.version, 1);
        assert_eq!(default_ver_view.client, "");
        assert_eq!(default_ver_view.padding_md5.as_deref(), Some(TEST_MD5));

        assert!(ClientHelloSettings::decode_permissive(b"v=2\r\nclient=ok").is_err());
        assert!(ClientHelloSettings::decode_permissive(&[0xff, 0xfe]).is_err());
        assert!(ClientHelloSettings::decode_permissive(b"v=2\nclient=bad\x01name").is_err());
        // Local outbound builder keeps its own 255-byte self-policy unchanged.
        assert!(Settings::with_padding_md5("x".repeat(256), TEST_MD5).is_err());
    }
}

#[cfg(test)]
mod anytls_stray_segment_settings_tests {
    use super::*;

    const TEST_MD5: &str = "75cff2ad89aadf5e257059ee571ebe11";

    #[test]
    fn anytls_stray_non_key_value_segment_skipped_like_string_map() {
        let expected = ClientHelloSettings {
            version: 2,
            client: "acme".to_owned(),
            padding_md5: Some(TEST_MD5.to_owned()),
        };
        let inputs: [&str; 4] = [
            "client=acme\nvpn/1.0\npadding-md5=75cff2ad89aadf5e257059ee571ebe11\nv=2",
            "v=2\nclient=acme\nstray-without-equals\npadding-md5=75cff2ad89aadf5e257059ee571ebe11",
            "\nstray\nv=2\nclient=acme\npadding-md5=75cff2ad89aadf5e257059ee571ebe11\n\n",
            "padding-md5=75cff2ad89aadf5e257059ee571ebe11\nstandalone-token\nclient=acme\nv=2",
        ];
        for input in inputs {
            let decoded = ClientHelloSettings::decode_permissive(input.as_bytes())
                .expect("stray StringMap segment without '=' must be skipped");
            assert_eq!(decoded, expected, "input bytes: {input}");
        }
    }

    #[test]
    fn anytls_stray_guard_valid_settings_and_malformed_still_checked() {
        let standard = format!("v=2\nclient=sing-box\npadding-md5={TEST_MD5}\n");
        let decoded = ClientHelloSettings::decode_permissive(standard.as_bytes())
            .expect("standard key=value settings with trailing newline must decode");
        assert_eq!(decoded.version, 2);
        assert_eq!(decoded.client, "sing-box");
        assert_eq!(decoded.padding_md5.as_deref(), Some(TEST_MD5));

        let no_version = ClientHelloSettings::decode_permissive(b"client=\nextra=ignored\n")
            .expect("omitted v defaults to 1 and empty lines are skipped");
        assert_eq!(no_version.version, 1);
        assert_eq!(no_version.client, "");
        assert_eq!(no_version.padding_md5, None);

        // Malformed v value, forbidden control chars, and invalid MD5 must still error.
        assert!(
            ClientHelloSettings::decode_permissive(b"v=x\nstray-segment\nclient=acme").is_err()
        );
        assert!(ClientHelloSettings::decode_permissive(b"v=2\r\nclient=ok").is_err());
        assert!(ClientHelloSettings::decode_permissive(&[0xff, 0xfe]).is_err());
        assert!(
            ClientHelloSettings::decode_permissive(b"v=2\nstray-segment\npadding-md5=nothex")
                .is_err()
        );
    }
}
