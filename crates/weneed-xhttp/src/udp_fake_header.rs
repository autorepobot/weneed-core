#![forbid(unsafe_code)]
// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause


use std::io;
use std::sync::atomic::{AtomicU16, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

use aws_lc_rs::rand;
use weneed_config_adapter::UdpFakeHeaderPlan;

#[derive(Debug)]
pub struct DtlsHeaderState {
    epoch: u16,
    seq_and_len: Mutex<(u32, u16)>,
}

/// Wire-compatible `V2Ray` / Xray UDP fake packet header codec shared by `quic` and `mkcp`.
#[derive(Clone, Debug, Default)]
pub enum UdpFakeHeaderCodec {
    #[default]
    None,
    Srtp {
        number: Arc<AtomicU16>,
    },
    Utp {
        connection_id: u16,
    },
    WechatVideo {
        sn: Arc<AtomicU32>,
    },
    Dtls(Arc<DtlsHeaderState>),
    Wireguard,
    Dns {
        template: Arc<[u8]>,
    },
}

fn roll_u16() -> u16 {
    let mut b = [0u8; 2];
    let _ = rand::fill(&mut b);
    u16::from_be_bytes(b)
}

impl UdpFakeHeaderCodec {
    #[must_use]
    pub fn from_plan(plan: &UdpFakeHeaderPlan) -> Self {
        match plan {
            UdpFakeHeaderPlan::None => Self::None,
            UdpFakeHeaderPlan::Srtp => Self::Srtp {
                number: Arc::new(AtomicU16::new(roll_u16())),
            },
            UdpFakeHeaderPlan::Utp => Self::Utp {
                connection_id: roll_u16(),
            },
            UdpFakeHeaderPlan::WechatVideo => Self::WechatVideo {
                sn: Arc::new(AtomicU32::new(u32::from(roll_u16()))),
            },
            UdpFakeHeaderPlan::Dtls => Self::Dtls(Arc::new(DtlsHeaderState {
                epoch: roll_u16(),
                seq_and_len: Mutex::new((0, 17)),
            })),
            UdpFakeHeaderPlan::Wireguard => Self::Wireguard,
            UdpFakeHeaderPlan::Dns { wire_header, .. } => Self::Dns {
                template: Arc::from(wire_header.as_ref()),
            },
        }
    }

    #[must_use]
    pub const fn is_enabled(&self) -> bool {
        !matches!(self, Self::None)
    }

    #[must_use]
    pub fn overhead(&self) -> usize {
        match self {
            Self::None => 0,
            Self::Srtp { .. } | Self::Utp { .. } | Self::Wireguard => 4,
            Self::WechatVideo { .. } | Self::Dtls(_) => 13,
            Self::Dns { template } => template.len(),
        }
    }

    /// # Errors
    ///
    /// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
    pub fn write_into(&self, dst: &mut [u8]) -> io::Result<()> {
        let too_small = || {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "UDP fake header buffer too small",
            )
        };
        match self {
            Self::None => {}
            Self::Srtp { number } => {
                let header = dst.first_chunk_mut::<4>().ok_or_else(too_small)?;
                let next = number.fetch_add(1, Ordering::Relaxed).wrapping_add(1);
                let [p0, p1] = 0xB5E8_u16.to_be_bytes();
                let [n0, n1] = next.to_be_bytes();
                *header = [p0, p1, n0, n1];
            }
            Self::Utp { connection_id } => {
                let header = dst.first_chunk_mut::<4>().ok_or_else(too_small)?;
                let [c0, c1] = connection_id.to_be_bytes();
                *header = [c0, c1, 0x01, 0x00];
            }
            Self::WechatVideo { sn } => {
                let header = dst.first_chunk_mut::<13>().ok_or_else(too_small)?;
                let next = sn.fetch_add(1, Ordering::Relaxed).wrapping_add(1);
                let [n0, n1, n2, n3] = next.to_be_bytes();
                *header = [
                    0xa1, 0x08, n0, n1, n2, n3, 0x00, 0x10, 0x11, 0x18, 0x30, 0x22, 0x30,
                ];
            }
            Self::Dtls(state) => {
                let header = dst.first_chunk_mut::<13>().ok_or_else(too_small)?;
                let (seq, len) = {
                    let mut guard = state
                        .seq_and_len
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    let current = *guard;
                    guard.0 = guard.0.wrapping_add(1);
                    guard.1 = guard.1.wrapping_add(17);
                    if guard.1 > 100 {
                        guard.1 -= 50;
                    }
                    current
                };
                let [e0, e1] = state.epoch.to_be_bytes();
                let [s0, s1, s2, s3] = seq.to_be_bytes();
                let [l0, l1] = len.to_be_bytes();
                *header = [23, 254, 253, e0, e1, 0, 0, s0, s1, s2, s3, l0, l1];
            }
            Self::Wireguard => {
                let header = dst.first_chunk_mut::<4>().ok_or_else(too_small)?;
                *header = [0x04, 0x00, 0x00, 0x00];
            }
            Self::Dns { template } => {
                let header = dst.get_mut(..template.len()).ok_or_else(too_small)?;
                header.copy_from_slice(template);
                let tx_id = header.first_chunk_mut::<2>().ok_or_else(too_small)?;
                rand::fill(tx_id).map_err(io::Error::other)?;
            }
        }
        Ok(())
    }

    /// # Errors
    ///
    /// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
    pub fn wrap(&self, payload: &[u8]) -> io::Result<Vec<u8>> {
        let overhead = self.overhead();
        if overhead == 0 {
            return Ok(payload.to_vec());
        }
        let mut out = vec![0u8; overhead + payload.len()];
        let (header, body) = out.split_at_mut_checked(overhead).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "UDP fake header buffer too small",
            )
        })?;
        self.write_into(header)?;
        body.copy_from_slice(payload);
        Ok(out)
    }

    #[must_use]
    pub fn strip_mut<'a>(&self, datagram: &'a mut [u8]) -> Option<&'a mut [u8]> {
        let overhead = self.overhead();
        if datagram.len() <= overhead {
            return None;
        }
        datagram.get_mut(overhead..)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn serializes_and_strips_all_fake_headers() {
        for (plan, expected_len) in [
            (UdpFakeHeaderPlan::None, 0),
            (UdpFakeHeaderPlan::Srtp, 4),
            (UdpFakeHeaderPlan::Utp, 4),
            (UdpFakeHeaderPlan::WechatVideo, 13),
            (UdpFakeHeaderPlan::Dtls, 13),
            (UdpFakeHeaderPlan::Wireguard, 4),
            (
                UdpFakeHeaderPlan::Dns {
                    domain: "example.com".into(),
                    wire_header: vec![0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 7, b'e', 0, 0, 1, 0, 1]
                        .into_boxed_slice(),
                },
                19,
            ),
        ] {
            let codec = UdpFakeHeaderCodec::from_plan(&plan);
            assert_eq!(codec.overhead(), expected_len);
            let mut framed = codec.wrap(b"payload").unwrap();
            assert_eq!(framed.len(), expected_len + 7);
            match &plan {
                UdpFakeHeaderPlan::Srtp => assert_eq!(&framed[..2], &[0xB5, 0xE8]),
                UdpFakeHeaderPlan::Utp => assert_eq!(&framed[2..4], &[0x01, 0x00]),
                UdpFakeHeaderPlan::WechatVideo => assert_eq!(&framed[..2], &[0xa1, 0x08]),
                UdpFakeHeaderPlan::Dtls => assert_eq!(&framed[..3], &[23, 254, 253]),
                UdpFakeHeaderPlan::Wireguard => assert_eq!(&framed[..4], &[0x04, 0, 0, 0]),
                UdpFakeHeaderPlan::Dns { .. } => assert_eq!(&framed[2..6], &[0x01, 0x00, 0x00, 0x01]),
                UdpFakeHeaderPlan::None => {}
            }
            let inner = codec.strip_mut(&mut framed).unwrap();
            assert_eq!(inner, b"payload");
            if expected_len > 0 {
                let mut empty_payload = vec![0u8; expected_len];
                assert!(codec.strip_mut(&mut empty_payload).is_none());
            }
        }
    }
}
