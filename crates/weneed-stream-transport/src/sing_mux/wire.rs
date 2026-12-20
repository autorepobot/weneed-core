// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::{io, Destination, Address, Duration, SecureRandom, SystemRandom, AsyncRead, AsyncReadExt, Pin, Context, ReadBuf, Poll, AsyncWrite, Ipv4Addr, Ipv6Addr};

pub const SING_MUX_MAGIC_HOST: &str = "sp.mux.sing-box.arpa";
pub const SING_MUX_MAGIC_PORT: u16 = 444;
const SING_UOT_V1_MAGIC_HOST: &str = "sp.udp-over-tcp.arpa";
const SING_UOT_V2_MAGIC_HOST: &str = "sp.v2.udp-over-tcp.arpa";
const MUX_COOL_MAGIC_HOST: &str = "v1.mux.cool";
const PACKET_ADDR_MAGIC_HOST: &str = "sp.packet-addr.v2fly.arpa";
pub const BRUTAL_EXCHANGE_DOMAIN: &str = "_BrutalBwExchange";
pub const BRUTAL_MIN_SPEED_BPS: u64 = weneed_network_source::TCP_BRUTAL_MIN_SPEED_BPS;

/// Owns a duplicated Linux TCP fd solely long enough to apply `TCP_BRUTAL_PARAMS`
/// after `_BrutalBwExchange` completes, without extending socket lifetime past handshake.
pub struct BrutalTcpHandle {
    #[cfg(target_os = "linux")]
    pub(super) fd: std::os::fd::OwnedFd,
}

impl BrutalTcpHandle {
    pub fn from_tokio_tcp(stream: &tokio::net::TcpStream) -> Option<Self> {
        #[cfg(target_os = "linux")]
        {
            use std::os::fd::AsFd as _;
            stream.as_fd().try_clone_to_owned().ok().map(|fd| Self { fd })
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = stream;
            None
        }
    }

    /// # Errors
    ///
    /// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
    pub fn apply_rate(&self, send_bps: u64) -> io::Result<()> {
        #[cfg(target_os = "linux")]
        {
            use std::os::fd::AsFd as _;
            weneed_network_source::set_tcp_brutal_rate_fd(self.fd.as_fd(), send_bps)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = send_bps;
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "TCP Brutal is Linux-only",
            ))
        }
    }
}

#[must_use]
pub fn is_brutal_exchange_destination(dest: &Destination) -> bool {
    dest.port == 0
        && matches!(&dest.address, Address::Domain(domain) if domain == BRUTAL_EXCHANGE_DOMAIN)
}

pub(super) const SESSION_VERSION_0: u8 = 0;
pub(super) const SESSION_VERSION_1: u8 = 1;
pub(super) const MIN_PADDING_LEN: usize = 256;
pub(super) const PADDING_RANGE: usize = 512; // 256..=767
pub(super) const MAX_PADDING_HEADER_LEN: usize = 4096;
pub(super) const PADDING_FRAME_LIMIT: usize = 16;

pub const STREAM_FLAG_UDP: u16 = 0x0001;
pub const STREAM_FLAG_ADDR: u16 = 0x0002;
pub(super) const STREAM_STATUS_SUCCESS: u8 = 0x00;
pub(super) const STREAM_STATUS_ERROR: u8 = 0x01;
pub(super) const MAX_STREAM_ERROR_LEN: usize = 4096;

pub(super) const H2_STREAM_WINDOW: u32 = 256 * 1024;
pub(super) const H2_CONN_WINDOW: u32 = 1024 * 1024;
pub(super) const H2_MAX_FRAME_SIZE: u32 = 16 * 1024;
pub(super) const H2_PING_INTERVAL: Duration = Duration::from_secs(30);

pub(super) const SMUX_VERSION_1: u8 = 1;
pub(super) const SMUX_VERSION_2: u8 = 2;
pub(super) const SMUX_CMD_SYN: u8 = 0;
pub(super) const SMUX_CMD_FIN: u8 = 1;
pub(super) const SMUX_CMD_PSH: u8 = 2;
pub(super) const SMUX_CMD_NOP: u8 = 3;
pub(super) const SMUX_CMD_UPD: u8 = 4;
pub(super) const SMUX_HEADER_LEN: usize = 8;
pub(super) const SMUX_MAX_FRAME_SIZE: usize = 32 * 1024;
pub(super) const SMUX_DEFAULT_WINDOW: u32 = 65_536;
pub(super) const SMUX_MAX_OPEN_BUFFER: u32 = 4 * 1024 * 1024;

pub(super) const YAMUX_VERSION: u8 = 0;
pub(super) const YAMUX_TYPE_DATA: u8 = 0;
pub(super) const YAMUX_TYPE_WINDOW_UPDATE: u8 = 1;
pub(super) const YAMUX_TYPE_PING: u8 = 2;
// Frame type 3 (YAMUX_TYPE_GOAWAY) terminates the session loop in the wildcard arm.
pub(super) const YAMUX_FLAG_SYN: u16 = 0x0001;
pub(super) const YAMUX_FLAG_ACK: u16 = 0x0002;
pub(super) const YAMUX_FLAG_FIN: u16 = 0x0004;
pub(super) const YAMUX_FLAG_RST: u16 = 0x0008;
pub(super) const YAMUX_HEADER_LEN: usize = 12;
pub(super) const YAMUX_INITIAL_WINDOW: u32 = 256 * 1024;
pub(super) const YAMUX_MAX_FRAME_SIZE: usize = 32 * 1024;

pub(super) const STREAM_CHANNEL_CAPACITY: usize = 64;
pub(super) const WRITER_QUEUE_CAPACITY: usize = 128;
pub(super) const ACCEPT_QUEUE_CAPACITY: usize = 64;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum SingMuxProtocol {
    Smux = 0,
    Yamux = 1,
    H2Mux = 2,
}

impl SingMuxProtocol {
    /// # Errors
    ///
    /// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
    pub fn from_wire(value: u8) -> io::Result<Self> {
        match value {
            0 => Ok(Self::Smux),
            1 => Ok(Self::Yamux),
            2 => Ok(Self::H2Mux),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unsupported sing-mux protocol byte",
            )),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SessionRequest {
    pub version: u8,
    pub protocol: SingMuxProtocol,
    pub padding: bool,
}

#[must_use]
pub fn is_sing_mux_destination(dest: &Destination) -> bool {
    dest.port == SING_MUX_MAGIC_PORT
        && matches!(&dest.address, Address::Domain(domain) if domain.eq_ignore_ascii_case(SING_MUX_MAGIC_HOST))
}

#[must_use]
pub fn sing_mux_destination() -> Destination {
    Destination {
        address: Address::Domain(SING_MUX_MAGIC_HOST.to_owned()),
        port: SING_MUX_MAGIC_PORT,
    }
}

pub(super) fn random_padding_len() -> io::Result<usize> {
    let mut raw = [0u8; 2];
    SystemRandom::new()
        .fill(&mut raw)
        .map_err(|_| io::Error::other("system RNG unavailable for sing-mux padding"))?;
    let val = usize::from(u16::from_be_bytes(raw));
    Ok(MIN_PADDING_LEN + (val % PADDING_RANGE))
}

impl SessionRequest {
    /// # Errors
    ///
    /// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
    pub fn encode(&self) -> io::Result<Vec<u8>> {
        if self.version == SESSION_VERSION_0 {
            if self.padding {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "sing-mux v0 does not support padding",
                ));
            }
            return Ok(vec![SESSION_VERSION_0, self.protocol as u8]);
        }
        if self.version != SESSION_VERSION_1 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "unsupported sing-mux version",
            ));
        }
        if !self.padding {
            return Ok(vec![SESSION_VERSION_1, self.protocol as u8, 0]);
        }
        let pad_len = random_padding_len()?;
        let pad_len_u16 = u16::try_from(pad_len)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "padding length overflow"))?;
        let mut out = Vec::with_capacity(5 + pad_len);
        out.push(SESSION_VERSION_1);
        out.push(self.protocol as u8);
        out.push(1);
        out.extend_from_slice(&pad_len_u16.to_be_bytes());
        out.resize(5 + pad_len, 0);
        Ok(out)
    }

    /// # Errors
    ///
    /// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
    pub async fn read_from<R: AsyncRead + Unpin>(reader: &mut R) -> io::Result<Self> {
        let mut head = [0u8; 2];
        reader.read_exact(&mut head).await?;
        let version = head[0];
        let protocol = SingMuxProtocol::from_wire(head[1])?;
        match version {
            SESSION_VERSION_0 => Ok(Self {
                version,
                protocol,
                padding: false,
            }),
            SESSION_VERSION_1 => {
                let mut flag = [0u8; 1];
                reader.read_exact(&mut flag).await?;
                let padding = match flag[0] {
                    0 => false,
                    1 => {
                        let mut len_bytes = [0u8; 2];
                        reader.read_exact(&mut len_bytes).await?;
                        let pad_len = usize::from(u16::from_be_bytes(len_bytes));
                        if pad_len > MAX_PADDING_HEADER_LEN {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "sing-mux session padding exceeds bound",
                            ));
                        }
                        skip_exact(reader, pad_len).await?;
                        true
                    }
                    _ => {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "invalid sing-mux padding flag",
                        ));
                    }
                };
                Ok(Self {
                    version,
                    protocol,
                    padding,
                })
            }
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unsupported sing-mux session version",
            )),
        }
    }
}

pub(super) async fn skip_exact<R: AsyncRead + Unpin>(reader: &mut R, mut remaining: usize) -> io::Result<()> {
    let mut scratch = [0u8; 512];
    while remaining > 0 {
        let take = remaining.min(scratch.len());
        let Some(chunk) = scratch.get_mut(..take) else {
            break;
        };
        let n = reader.read(chunk).await?;
        if n == 0 {
            return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
        }
        remaining -= n;
    }
    Ok(())
}

/// First 16 reads and first 16 writes independently frame `[len: u16 BE][pad_len: u16 BE][data][0; pad_len]`.
pub struct SingMuxPaddingStream<S> {
    pub(super) inner: S,
    pub(super) reads_remaining: usize,
    pub(super) read_hdr_buf: [u8; 4],
    pub(super) read_hdr_filled: usize,
    pub(super) read_data_rem: usize,
    pub(super) read_pad_rem: usize,
    pub(super) writes_remaining: usize,
    pub(super) write_frame: Vec<u8>,
    pub(super) write_pos: usize,
    pub(super) write_app_len: usize,
}

impl<S> SingMuxPaddingStream<S> {
    pub fn new(inner: S) -> Self {
        Self {
            inner,
            reads_remaining: PADDING_FRAME_LIMIT,
            read_hdr_buf: [0u8; 4],
            read_hdr_filled: 0,
            read_data_rem: 0,
            read_pad_rem: 0,
            writes_remaining: PADDING_FRAME_LIMIT,
            write_frame: Vec::new(),
            write_pos: 0,
            write_app_len: 0,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for SingMuxPaddingStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        loop {
            if this.reads_remaining == 0 && this.read_data_rem == 0 && this.read_pad_rem == 0 {
                return Pin::new(&mut this.inner).poll_read(cx, buf);
            }

            if this.read_data_rem > 0 {
                let avail = buf.remaining();
                if avail == 0 {
                    return Poll::Ready(Ok(()));
                }
                let take = this.read_data_rem.min(avail);
                let before = buf.filled().len();
                let Some(slice) = buf.initialize_unfilled().get_mut(..take) else {
                    return Poll::Ready(Ok(()));
                };
                let mut sub = ReadBuf::new(slice);
                match Pin::new(&mut this.inner).poll_read(cx, &mut sub) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                    Poll::Ready(Ok(())) => {
                        let n = sub.filled().len();
                        if n == 0 {
                            return Poll::Ready(Err(io::Error::from(io::ErrorKind::UnexpectedEof)));
                        }
                        buf.advance(n);
                        debug_assert_eq!(buf.filled().len(), before + n);
                        this.read_data_rem -= n;
                        return Poll::Ready(Ok(()));
                    }
                }
            }

            if this.read_pad_rem > 0 {
                let mut scratch = [0u8; 512];
                let take = this.read_pad_rem.min(scratch.len());
                let Some(slice) = scratch.get_mut(..take) else {
                    return Poll::Ready(Ok(()));
                };
                let mut sub = ReadBuf::new(slice);
                match Pin::new(&mut this.inner).poll_read(cx, &mut sub) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                    Poll::Ready(Ok(())) => {
                        let n = sub.filled().len();
                        if n == 0 {
                            return Poll::Ready(Err(io::Error::from(io::ErrorKind::UnexpectedEof)));
                        }
                        this.read_pad_rem -= n;
                        if this.read_pad_rem == 0 {
                            this.reads_remaining = this.reads_remaining.saturating_sub(1);
                        }
                        continue;
                    }
                }
            }

            while let Some(hdr_slot) = this.read_hdr_buf.get_mut(this.read_hdr_filled..4)
                && !hdr_slot.is_empty()
            {
                let mut sub = ReadBuf::new(hdr_slot);
                match Pin::new(&mut this.inner).poll_read(cx, &mut sub) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                    Poll::Ready(Ok(())) => {
                        let n = sub.filled().len();
                        if n == 0 {
                            if this.read_hdr_filled == 0 {
                                return Poll::Ready(Ok(()));
                            }
                            return Poll::Ready(Err(io::Error::from(io::ErrorKind::UnexpectedEof)));
                        }
                        this.read_hdr_filled += n;
                    }
                }
            }
            this.read_hdr_filled = 0;
            this.read_data_rem =
                usize::from(u16::from_be_bytes([this.read_hdr_buf[0], this.read_hdr_buf[1]]));
            this.read_pad_rem =
                usize::from(u16::from_be_bytes([this.read_hdr_buf[2], this.read_hdr_buf[3]]));
            if this.read_pad_rem > MAX_PADDING_HEADER_LEN {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "sing-mux padding frame exceeds bound",
                )));
            }
            if this.read_data_rem == 0 && this.read_pad_rem == 0 {
                this.reads_remaining = this.reads_remaining.saturating_sub(1);
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for SingMuxPaddingStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        if this.writes_remaining == 0 && this.write_pos >= this.write_frame.len() {
            return Pin::new(&mut this.inner).poll_write(cx, buf);
        }
        if this.write_pos >= this.write_frame.len() {
            let take = buf.len().min(usize::from(u16::MAX));
            let pad_len = random_padding_len()?;
            let data_len_u16 = u16::try_from(take)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "frame overflow"))?;
            let pad_len_u16 = u16::try_from(pad_len)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "padding overflow"))?;
            this.write_frame.clear();
            this.write_frame.reserve(4 + take + pad_len);
            this.write_frame
                .extend_from_slice(&data_len_u16.to_be_bytes());
            this.write_frame
                .extend_from_slice(&pad_len_u16.to_be_bytes());
            if let Some(chunk) = buf.get(..take) {
                this.write_frame.extend_from_slice(chunk);
            }
            this.write_frame.resize(4 + take + pad_len, 0);
            this.write_pos = 0;
            this.write_app_len = take;
        }
        while let Some(remaining) = this.write_frame.get(this.write_pos..)
            && !remaining.is_empty()
        {
            match Pin::new(&mut this.inner).poll_write(cx, remaining) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::from(io::ErrorKind::WriteZero)));
                }
                Poll::Ready(Ok(n)) => this.write_pos += n,
            }
        }
        let consumed = this.write_app_len;
        this.write_frame.clear();
        this.write_pos = 0;
        this.write_app_len = 0;
        this.writes_remaining = this.writes_remaining.saturating_sub(1);
        Poll::Ready(Ok(consumed))
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        if this.writes_remaining == 0 && this.write_pos >= this.write_frame.len() {
            return Pin::new(&mut this.inner).poll_write_vectored(cx, bufs);
        }
        if this.write_pos >= this.write_frame.len() {
            let max_take = usize::from(u16::MAX);
            let mut take = 0_usize;
            for slice in bufs {
                let rem = max_take.saturating_sub(take);
                if rem == 0 {
                    break;
                }
                take = take.saturating_add(slice.len().min(rem));
            }
            if take == 0 {
                return Poll::Ready(Ok(0));
            }
            let pad_len = random_padding_len()?;
            let data_len_u16 = u16::try_from(take)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "frame overflow"))?;
            let pad_len_u16 = u16::try_from(pad_len)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "padding overflow"))?;
            this.write_frame.clear();
            this.write_frame.reserve(4 + take + pad_len);
            this.write_frame
                .extend_from_slice(&data_len_u16.to_be_bytes());
            this.write_frame
                .extend_from_slice(&pad_len_u16.to_be_bytes());
            let mut copied = 0_usize;
            for slice in bufs {
                let rem = take.saturating_sub(copied);
                if rem == 0 {
                    break;
                }
                let n = slice.len().min(rem);
                if let Some(chunk) = slice.get(..n) {
                    this.write_frame.extend_from_slice(chunk);
                    copied = copied.saturating_add(n);
                }
            }
            this.write_frame.resize(4 + take + pad_len, 0);
            this.write_pos = 0;
            this.write_app_len = take;
        }
        while let Some(remaining) = this.write_frame.get(this.write_pos..)
            && !remaining.is_empty()
        {
            match Pin::new(&mut this.inner).poll_write(cx, remaining) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::from(io::ErrorKind::WriteZero)));
                }
                Poll::Ready(Ok(n)) => this.write_pos += n,
            }
        }
        let consumed = this.write_app_len;
        this.write_frame.clear();
        this.write_pos = 0;
        this.write_app_len = 0;
        this.writes_remaining = this.writes_remaining.saturating_sub(1);
        Poll::Ready(Ok(consumed))
    }

    fn is_write_vectored(&self) -> bool {
        self.writes_remaining > 0
            || self.write_pos < self.write_frame.len()
            || self.inner.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        while let Some(remaining) = this.write_frame.get(this.write_pos..)
            && !remaining.is_empty()
        {
            match Pin::new(&mut this.inner).poll_write(cx, remaining) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::from(io::ErrorKind::WriteZero)));
                }
                Poll::Ready(Ok(n)) => this.write_pos += n,
            }
        }
        if !this.write_frame.is_empty() {
            this.write_frame.clear();
            this.write_pos = 0;
            this.write_app_len = 0;
            this.writes_remaining = this.writes_remaining.saturating_sub(1);
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Poll::Ready(res) = self.as_mut().poll_flush(cx) {
            if res.is_err() {
                return Poll::Ready(res);
            }
        } else {
            return Poll::Pending;
        }
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl<S: weneed_platform_net::RecordPlaintextBudget> weneed_platform_net::RecordPlaintextBudget
    for SingMuxPaddingStream<S>
{
    fn effective_max_plaintext(&self) -> Option<usize> {
        self.inner.effective_max_plaintext()
    }

    fn preferred_write_chunk(&self) -> Option<usize> {
        self.inner.preferred_write_chunk()
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StreamRequest {
    pub flags: u16,
    pub destination: Destination,
}

impl StreamRequest {
    /// Returns `true` when `dest` targets a forbidden nested-multiplex, `sing-UoT`,
    /// `Mux.Cool`, or `packetAddr` magic domain.
    #[must_use]
    pub fn is_forbidden_substream_dest(dest: &Destination) -> bool {
        let Address::Domain(domain) = &dest.address else {
            return false;
        };
        let normalized = domain.trim_end_matches('.');
        normalized.eq_ignore_ascii_case(SING_MUX_MAGIC_HOST)
            || normalized.eq_ignore_ascii_case(SING_UOT_V1_MAGIC_HOST)
            || normalized.eq_ignore_ascii_case(SING_UOT_V2_MAGIC_HOST)
            || normalized.eq_ignore_ascii_case(MUX_COOL_MAGIC_HOST)
            || normalized.eq_ignore_ascii_case(PACKET_ADDR_MAGIC_HOST)
    }

    /// Returns `true` when this `sing-mux` substream request targets a forbidden
    /// nested-multiplex, `sing-UoT`, `Mux.Cool`, or `packetAddr` magic domain.
    #[must_use]
    pub fn is_forbidden_substream_destination(&self) -> bool {
        Self::is_forbidden_substream_dest(&self.destination)
    }

    /// # Errors
    ///
    /// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
    pub fn encode(&self) -> io::Result<Vec<u8>> {
        let mut out = Vec::with_capacity(32);
        out.extend_from_slice(&self.flags.to_be_bytes());
        encode_socks_addr(&mut out, &self.destination)?;
        Ok(out)
    }

    /// # Errors
    ///
    /// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
    pub async fn read_from<R: AsyncRead + Unpin>(reader: &mut R) -> io::Result<Self> {
        let mut flag_bytes = [0u8; 2];
        reader.read_exact(&mut flag_bytes).await?;
        let flags = u16::from_be_bytes(flag_bytes);
        let destination = read_socks_addr(reader).await?;
        Ok(Self { flags, destination })
    }
}

/// # Errors
///
/// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
pub fn encode_socks_addr(out: &mut Vec<u8>, dest: &Destination) -> io::Result<()> {
    match &dest.address {
        Address::Ipv4(v4) => {
            out.push(0x01);
            out.extend_from_slice(&v4.octets());
        }
        Address::Domain(domain) => {
            let bytes = domain.as_bytes();
            if bytes.len() > 255 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "domain exceeds 255 bytes",
                ));
            }
            out.push(0x03);
            let len_u8 = u8::try_from(bytes.len())
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "domain too long"))?;
            out.push(len_u8);
            out.extend_from_slice(bytes);
        }
        Address::Ipv6(v6) => {
            out.push(0x04);
            out.extend_from_slice(&v6.octets());
        }
    }
    out.extend_from_slice(&dest.port.to_be_bytes());
    Ok(())
}

/// # Errors
///
/// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
pub fn decode_socks_addr_slice(buf: &[u8]) -> io::Result<(Destination, usize)> {
    let (&atyp, rest) = buf
        .split_first()
        .ok_or_else(|| io::Error::from(io::ErrorKind::UnexpectedEof))?;
    let (address, after_addr) = match atyp {
        0x01 => {
            let (&v4, tail) = rest
                .split_first_chunk::<4>()
                .ok_or_else(|| io::Error::from(io::ErrorKind::UnexpectedEof))?;
            (Address::Ipv4(Ipv4Addr::from(v4)), tail)
        }
        0x03 => {
            let (&dlen_u8, after_len) = rest
                .split_first()
                .ok_or_else(|| io::Error::from(io::ErrorKind::UnexpectedEof))?;
            let dlen = usize::from(dlen_u8);
            let (domain_bytes, tail) = after_len
                .split_at_checked(dlen)
                .ok_or_else(|| io::Error::from(io::ErrorKind::UnexpectedEof))?;
            let domain = String::from_utf8(domain_bytes.to_vec()).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "invalid UTF-8 domain in socks addr")
            })?;
            (Address::Domain(domain), tail)
        }
        0x04 => {
            let (&v6, tail) = rest
                .split_first_chunk::<16>()
                .ok_or_else(|| io::Error::from(io::ErrorKind::UnexpectedEof))?;
            (Address::Ipv6(Ipv6Addr::from(v6)), tail)
        }
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unsupported sing-mux address type",
            ));
        }
    };
    let (&port_bytes, tail) = after_addr
        .split_first_chunk::<2>()
        .ok_or_else(|| io::Error::from(io::ErrorKind::UnexpectedEof))?;
    let port = u16::from_be_bytes(port_bytes);
    let consumed = buf.len().saturating_sub(tail.len());
    Ok((Destination { address, port }, consumed))
}

pub(super) async fn read_socks_addr<R: AsyncRead + Unpin>(reader: &mut R) -> io::Result<Destination> {
    let mut atyp = [0u8; 1];
    reader.read_exact(&mut atyp).await?;
    let address = match atyp[0] {
        0x01 => {
            let mut v4 = [0u8; 4];
            reader.read_exact(&mut v4).await?;
            Address::Ipv4(Ipv4Addr::from(v4))
        }
        0x03 => {
            let mut len = [0u8; 1];
            reader.read_exact(&mut len).await?;
            let dlen = usize::from(len[0]);
            let mut domain = vec![0u8; dlen];
            reader.read_exact(&mut domain).await?;
            let domain = String::from_utf8(domain).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "invalid UTF-8 domain in socks addr")
            })?;
            Address::Domain(domain)
        }
        0x04 => {
            let mut v6 = [0u8; 16];
            reader.read_exact(&mut v6).await?;
            Address::Ipv6(Ipv6Addr::from(v6))
        }
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unsupported sing-mux address type",
            ));
        }
    };
    let mut port_bytes = [0u8; 2];
    reader.read_exact(&mut port_bytes).await?;
    Ok(Destination {
        address,
        port: u16::from_be_bytes(port_bytes),
    })
}

pub(super) fn encode_uvarint_into(out: &mut Vec<u8>, mut val: usize) {
    loop {
        let mut byte = u8::try_from(val & 0x7f).unwrap_or(0);
        val >>= 7;
        if val != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if val == 0 {
            break;
        }
    }
}

pub(super) async fn read_uvarint_async<R: AsyncRead + Unpin>(reader: &mut R) -> io::Result<usize> {
    let mut val = 0usize;
    let mut shift = 0u32;
    loop {
        let mut b = [0u8; 1];
        reader.read_exact(&mut b).await?;
        val |= usize::from(b[0] & 0x7f) << shift;
        if (b[0] & 0x80) == 0 {
            return Ok(val);
        }
        shift += 7;
        if shift >= 35 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "uvarint length overflow",
            ));
        }
    }
}

#[must_use]
pub fn encode_brutal_error_body(message: &str) -> Vec<u8> {
    let clipped = message.as_bytes();
    let take = clipped.len().min(MAX_STREAM_ERROR_LEN);
    let mut out = Vec::with_capacity(4 + take);
    out.push(0x00);
    encode_uvarint_into(&mut out, take);
    if let Some(prefix) = clipped.get(..take) {
        out.extend_from_slice(prefix);
    }
    out
}

#[must_use]
pub fn encode_stream_error_response(message: &str) -> Vec<u8> {
    let clipped = message.as_bytes();
    let take = clipped.len().min(MAX_STREAM_ERROR_LEN);
    let mut out = Vec::with_capacity(4 + take);
    out.push(STREAM_STATUS_ERROR);
    encode_uvarint_into(&mut out, take);
    if let Some(prefix) = clipped.get(..take) {
        out.extend_from_slice(prefix);
    }
    out
}

#[cfg(test)]
mod sing_mux_wire_edge_tests {
    use super::*;

    fn domain_dest(host: &str, port: u16) -> Destination {
        Destination {
            address: Address::Domain(host.to_owned()),
            port,
        }
    }

    #[test]
    fn rejects_nested_mux_uot_and_packet_addr_magic_domains_on_any_port() {
        for (host, port) in [
            ("sp.udp-over-tcp.arpa", 0),
            ("SP.UDP-OVER-TCP.ARPA", 443),
            ("sp.v2.udp-over-tcp.arpa", 0),
            ("sp.v2.udp-over-tcp.arpa.", 53),
            ("v1.mux.cool", 9527),
            ("V1.MUX.COOL.", 666),
            ("sp.mux.sing-box.arpa", 444),
            ("sp.mux.sing-box.arpa", 666),
            ("sp.mux.sing-box.arpa", 80),
            ("SP.MUX.SING-BOX.ARPA.", 12345),
            ("sp.packet-addr.v2fly.arpa", 0),
            ("sp.packet-addr.v2fly.arpa.", 443),
        ] {
            let req = StreamRequest {
                flags: 0,
                destination: domain_dest(host, port),
            };
            assert!(
                req.is_forbidden_substream_destination(),
                "expected {host}:{port} to be rejected as forbidden sing-mux substream target"
            );
        }
    }

    #[test]
    fn allows_normal_targets_and_preserves_outer_sing_mux_detection() {
        for dest in [
            domain_dest("example.com", 443),
            domain_dest("mux.example.com", 444),
            Destination {
                address: Address::Ipv4(Ipv4Addr::new(1, 1, 1, 1)),
                port: 53,
            },
            Destination {
                address: Address::Ipv6(Ipv6Addr::LOCALHOST),
                port: 443,
            },
        ] {
            let req = StreamRequest {
                flags: 0,
                destination: dest,
            };
            assert!(
                !req.is_forbidden_substream_destination(),
                "normal destination {:?} must be allowed",
                req.destination
            );
        }
        assert!(is_sing_mux_destination(&domain_dest(
            SING_MUX_MAGIC_HOST,
            SING_MUX_MAGIC_PORT
        )));
        assert!(!is_sing_mux_destination(&domain_dest(
            SING_MUX_MAGIC_HOST,
            666
        )));
        assert!(!is_sing_mux_destination(&domain_dest(
            "example.com",
            SING_MUX_MAGIC_PORT
        )));
    }
}

