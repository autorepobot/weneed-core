// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Both fixed and per-packet destinations use the same local commit boundary.

use super::super::datagram::{Datagram, submit};
use super::{
    MAX_MUX_UDP_PAYLOAD, MUX_OPT_DATA, MuxFrame, MuxNet, MuxStatus, MuxUdpWriter, MuxWireMsg,
    RouteDest, UdpDispatchError, route_dest_to_mux_target, route_dest_to_vless,
};

impl MuxUdpWriter {
    pub(crate) async fn send(&mut self, payload: &[u8]) -> Result<(), UdpDispatchError> {
        self.send_packet(None, payload).await
    }

    pub(crate) async fn send_to(
        &mut self,
        dest: &RouteDest,
        payload: &[u8],
    ) -> Result<(), UdpDispatchError> {
        self.send_packet(Some(dest), payload).await
    }

    async fn send_packet(
        &mut self,
        dest: Option<&RouteDest>,
        payload: &[u8],
    ) -> Result<(), UdpDispatchError> {
        if payload.len() > MAX_MUX_UDP_PAYLOAD {
            return Err(UdpDispatchError::Wire);
        }
        if dest.is_some() && !self.supports_multi_target() {
            return Err(UdpDispatchError::Unsupported);
        }
        match self {
            Self::SingMux {
                tx, target, cancel, ..
            } => {
                submit(tx, cancel, |completion| Datagram {
                    target: dest.map_or_else(|| target.clone(), route_dest_to_vless),
                    payload: payload.to_vec(),
                    completion,
                })
                .await
            }
            Self::MuxCool {
                session_id,
                target,
                global_id,
                closer,
                cancel,
                ..
            } => {
                closer
                    .send_datagram(cancel, || {
                        let address = dest.map_or_else(
                            || target.clone(),
                            |d| route_dest_to_mux_target(d, MuxNet::Udp),
                        );
                        MuxWireMsg::with_global_id(
                            MuxFrame {
                                session_id: *session_id,
                                status: MuxStatus::Keep,
                                opt: MUX_OPT_DATA,
                                target: Some(address),
                                endpoints: None,
                                payload: Some(payload.to_vec()),
                            },
                            *global_id,
                        )
                    })
                    .await
            }
        }
    }

    const fn supports_multi_target(&self) -> bool {
        match self {
            Self::SingMux { multi_target, .. } | Self::MuxCool { multi_target, .. } => {
                *multi_target
            }
        }
    }
}
