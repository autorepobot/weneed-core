#![forbid(unsafe_code)]
// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Native `sing-mux` framing, padding, and multiplexed stream sessions
//! (`h2mux`, `smux`, `yamux`) shared across VLESS inbound and outbound paths.

#[cfg(test)]
use std::future::Future;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use bytes::{Buf, Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::{Mutex, mpsc};
use tokio::task::JoinHandle;
use weneed_reality_server_flight::CancellationToken;
use weneed_vless_wire::{Address, Destination};

mod admission;
mod driver;
mod feedback;
mod frame_end;
mod flow;
mod frames;
mod h2_stream;
mod opening;
mod sessions;
mod smux_yamux;
mod streams;
mod wire;
mod write_queue;

use h2_stream::{H2StreamIo, map_h2_error};
use wire::STREAM_STATUS_SUCCESS;

/// Maximum number of incomplete logical stream headers held by one carrier.
pub const MAX_PENDING_REQUESTS: usize = wire::ACCEPT_QUEUE_CAPACITY;

pub use sessions::{
    IdleCloseError, InboundMuxStream, SingMuxClientSession, SingMuxServerSession, TrojanGoSmuxServerSession,
};
pub use smux_yamux::TrackedMuxStream;
pub use streams::{MuxSubStream, SingMuxClientStream, SingMuxServerStream, SingMuxUdpStream};
pub use wire::{
    BRUTAL_EXCHANGE_DOMAIN, BRUTAL_MIN_SPEED_BPS, BrutalTcpHandle, SING_MUX_MAGIC_HOST,
    SING_MUX_MAGIC_PORT, STREAM_FLAG_ADDR, STREAM_FLAG_UDP, SessionRequest, SingMuxPaddingStream,
    SingMuxProtocol, StreamRequest, decode_socks_addr_slice, encode_brutal_error_body,
    encode_socks_addr, encode_stream_error_response, is_brutal_exchange_destination,
    is_sing_mux_destination, sing_mux_destination,
};

#[cfg(test)]
mod tests;
