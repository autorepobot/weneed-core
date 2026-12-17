#![forbid(unsafe_code)]
// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause


//! Native `sing-mux` framing, padding, and multiplexed stream sessions
//! (`h2mux`, `smux`, `yamux`) shared across VLESS inbound and outbound paths.

use std::collections::BTreeMap;
use std::future::Future;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use bytes::{Buf, BufMut, Bytes, BytesMut};
use h2::RecvStream;
use h2::SendStream;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::{Mutex, Notify, mpsc};
use tokio::task::JoinHandle;
use weneed_reality_server_flight::CancellationToken;
use weneed_vless_wire::{Address, Destination};


mod wire;
mod streams;
mod smux_yamux;
mod sessions;

use wire::{STREAM_STATUS_SUCCESS, STREAM_STATUS_ERROR, MAX_STREAM_ERROR_LEN, H2_MAX_FRAME_SIZE, SMUX_HEADER_LEN, SMUX_VERSION_2, SMUX_DEFAULT_WINDOW, SMUX_CMD_UPD, SMUX_MAX_FRAME_SIZE, SMUX_CMD_PSH, SMUX_CMD_FIN, YAMUX_TYPE_DATA, YAMUX_HEADER_LEN, YAMUX_VERSION, YAMUX_INITIAL_WINDOW, YAMUX_TYPE_WINDOW_UPDATE, YAMUX_MAX_FRAME_SIZE, YAMUX_FLAG_FIN, SESSION_VERSION_1, H2_STREAM_WINDOW, H2_CONN_WINDOW, H2_PING_INTERVAL, WRITER_QUEUE_CAPACITY, STREAM_CHANNEL_CAPACITY, SMUX_VERSION_1, SMUX_CMD_SYN, YAMUX_FLAG_SYN, read_uvarint_async, ACCEPT_QUEUE_CAPACITY, SMUX_MAX_OPEN_BUFFER, SMUX_CMD_NOP, YAMUX_TYPE_PING, YAMUX_FLAG_ACK, YAMUX_FLAG_RST};
use streams::{map_h2_error, H2ClientStreamIo, H2ServerStreamIo};
use smux_yamux::{SmuxOutboundFrame, YamuxOutboundFrame, SmuxStreamState, YamuxStreamState};

pub use wire::{SING_MUX_MAGIC_HOST, SING_MUX_MAGIC_PORT, BRUTAL_EXCHANGE_DOMAIN, BRUTAL_MIN_SPEED_BPS, BrutalTcpHandle, is_brutal_exchange_destination, STREAM_FLAG_UDP, STREAM_FLAG_ADDR, SingMuxProtocol, SessionRequest, is_sing_mux_destination, sing_mux_destination, SingMuxPaddingStream, StreamRequest, encode_socks_addr, decode_socks_addr_slice, encode_brutal_error_body, encode_stream_error_response};
pub use streams::{MuxSubStream, SingMuxClientStream, SingMuxServerStream, SingMuxUdpStream};
pub use smux_yamux::TrackedMuxStream;
pub use sessions::{SingMuxClientSession, InboundMuxStream, SingMuxServerSession, TrojanGoSmuxServerSession};

#[cfg(test)]
mod tests;
