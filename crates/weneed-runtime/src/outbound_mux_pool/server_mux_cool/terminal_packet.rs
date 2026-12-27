// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! DATA on a terminal frame belongs to the stream being closed.
//! Transfer that suffix before closing the corresponding upload path.

#[cfg(feature = "udp-relay")]
use super::migration;
use super::{
    AsyncSocksSessionError, BTreeMap, InboundMuxDispatchContext, InboundSubEntry, MuxWireMsg, mpsc,
};
use std::io;

fn failed<T>(error: &mpsc::error::TrySendError<T>) -> AsyncSocksSessionError {
    let kind = match error {
        mpsc::error::TrySendError::Full(_) => io::ErrorKind::WouldBlock,
        mpsc::error::TrySendError::Closed(_) => io::ErrorKind::BrokenPipe,
    };
    crate::SocksSessionError::RelayIo {
        direction: crate::SocksRelayDirection::Uplink,
        operation: crate::SocksRelayOperation::Write,
        kind,
    }
    .into()
}

pub(super) fn finish_substream(
    #[cfg(feature = "udp-relay")] ctx: &InboundMuxDispatchContext,
    #[cfg(not(feature = "udp-relay"))] _ctx: &InboundMuxDispatchContext,
    #[cfg(feature = "udp-relay")] writer: &mpsc::Sender<MuxWireMsg>,
    #[cfg(not(feature = "udp-relay"))] _writer: &mpsc::Sender<MuxWireMsg>,
    subs: &mut BTreeMap<u16, InboundSubEntry>,
    id: u16,
    payload: Option<Vec<u8>>,
) -> Result<(), AsyncSocksSessionError> {
    match subs.remove(&id) {
        Some(InboundSubEntry::Tcp(tx)) => {
            if let Some(bytes) = payload.filter(|p| !p.is_empty()) {
                tx.try_send(bytes).map_err(|error| failed(&error))?;
            }
        }
        #[cfg(feature = "udp-relay")]
        Some(InboundSubEntry::Udp {
            default_dest,
            tx,
            gid,
        }) => {
            let packet = payload.map(|bytes| (default_dest, bytes));
            if let Some(global_id) = gid {
                let key = (ctx.inbound_tag.clone(), ctx.account_user_id, global_id);
                migration::disconnect(&ctx.xudp_global, &key, id, writer, &tx, packet);
            } else {
                tx.finish_local(packet);
            }
        }
        None => {}
    }
    Ok(())
}
