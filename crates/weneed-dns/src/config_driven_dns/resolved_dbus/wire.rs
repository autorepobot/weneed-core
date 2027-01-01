// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! D-Bus values and alignment. Outgoing values always use little endian.

use std::io;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Endian {
    Little,
    Big,
}

impl Endian {
    pub(super) fn from_byte(b: u8) -> io::Result<Self> {
        match b {
            b'l' => Ok(Self::Little),
            b'B' => Ok(Self::Big),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid D-Bus endian marker",
            )),
        }
    }

    const fn u16_from_bytes(self, bytes: [u8; 2]) -> u16 {
        match self {
            Self::Little => u16::from_le_bytes(bytes),
            Self::Big => u16::from_be_bytes(bytes),
        }
    }

    pub(super) const fn u32_from_bytes(self, bytes: [u8; 4]) -> u32 {
        match self {
            Self::Little => u32::from_le_bytes(bytes),
            Self::Big => u32::from_be_bytes(bytes),
        }
    }

    const fn u64_from_bytes(self, bytes: [u8; 8]) -> u64 {
        match self {
            Self::Little => u64::from_le_bytes(bytes),
            Self::Big => u64::from_be_bytes(bytes),
        }
    }
}

const fn align_up(pos: usize, align: usize) -> usize {
    if align <= 1 {
        return pos;
    }
    let rem = pos % align;
    if rem == 0 { pos } else { pos + (align - rem) }
}

fn pad_to(buf: &mut Vec<u8>, align: usize) {
    let target = align_up(buf.len(), align);
    if target > buf.len() {
        buf.resize(target, 0);
    }
}

pub(super) struct WireWriter {
    buf: Vec<u8>,
}

impl WireWriter {
    pub(super) const fn new() -> Self {
        Self { buf: Vec::new() }
    }

    pub(super) fn with_capacity(capacity: usize) -> Self {
        Self {
            buf: Vec::with_capacity(capacity),
        }
    }

    pub(super) fn pad(&mut self, alignment: usize) {
        pad_to(&mut self.buf, alignment);
    }

    pub(super) fn write_u8(&mut self, v: u8) {
        self.buf.push(v);
    }

    #[cfg(test)]
    pub(super) fn write_bool(&mut self, v: bool) {
        self.write_u32(u32::from(v));
    }

    pub(super) fn write_u16(&mut self, v: u16) {
        pad_to(&mut self.buf, 2);
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    pub(super) fn write_i32(&mut self, v: i32) {
        pad_to(&mut self.buf, 4);
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    pub(super) fn write_u32(&mut self, v: u32) {
        pad_to(&mut self.buf, 4);
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    pub(super) fn write_u64(&mut self, v: u64) {
        pad_to(&mut self.buf, 8);
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    pub(super) fn write_string(&mut self, s: &str) -> io::Result<()> {
        let len = u32::try_from(s.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "D-Bus string exceeds u32"))?;
        self.write_u32(len);
        self.buf.extend_from_slice(s.as_bytes());
        self.buf.push(0);
        Ok(())
    }

    pub(super) fn write_signature(&mut self, sig: &str) -> io::Result<()> {
        let len = u8::try_from(sig.len()).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "D-Bus signature exceeds u8")
        })?;
        self.write_u8(len);
        self.buf.extend_from_slice(sig.as_bytes());
        self.buf.push(0);
        Ok(())
    }

    pub(super) fn write_byte_array(&mut self, data: &[u8]) -> io::Result<()> {
        let len = u32::try_from(data.len()).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "D-Bus byte array exceeds u32")
        })?;
        self.write_u32(len);
        self.buf.extend_from_slice(data);
        Ok(())
    }

    pub(super) fn write_array<F>(&mut self, elem_align: usize, f: F) -> io::Result<()>
    where
        F: FnOnce(&mut Self) -> io::Result<()>,
    {
        pad_to(&mut self.buf, 4);
        let len_offset = self.buf.len();
        self.buf.extend_from_slice(&0_u32.to_le_bytes());
        // D-Bus spec: array byte-length counts from the element-aligned start,
        // so element padding MUST be emitted even for empty arrays (e.g. a(iiay)).
        pad_to(&mut self.buf, elem_align);
        let start = self.buf.len();
        f(self)?;
        let len = u32::try_from(self.buf.len() - start)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "D-Bus array exceeds u32"))?;
        let len_end = len_offset.checked_add(4).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "D-Bus array length offset overflow",
            )
        })?;
        let len_slot = self.buf.get_mut(len_offset..len_end).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "D-Bus array length slot out of bounds",
            )
        })?;
        len_slot.copy_from_slice(&len.to_le_bytes());
        Ok(())
    }

    pub(super) fn write_struct<F>(&mut self, f: F) -> io::Result<()>
    where
        F: FnOnce(&mut Self) -> io::Result<()>,
    {
        pad_to(&mut self.buf, 8);
        f(self)
    }

    pub(super) fn finish(self) -> Vec<u8> {
        self.buf
    }
}

pub(super) struct WireReader<'a> {
    endian: Endian,
    data: &'a [u8],
    pos: usize,
}

impl<'a> WireReader<'a> {
    pub(super) const fn new(endian: Endian, data: &'a [u8]) -> Self {
        Self {
            endian,
            data,
            pos: 0,
        }
    }

    pub(super) fn is_empty(&self) -> bool {
        self.pos == self.data.len()
    }

    pub(super) fn align(&mut self, align: usize) -> io::Result<()> {
        let next = align_up(self.pos, align);
        if next > self.data.len() {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated D-Bus alignment padding",
            ));
        }
        self.pos = next;
        Ok(())
    }

    fn take_exact(&mut self, n: usize) -> io::Result<&'a [u8]> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "D-Bus offset overflow"))?;
        let slice = self.data.get(self.pos..end).ok_or_else(|| {
            io::Error::new(io::ErrorKind::UnexpectedEof, "truncated D-Bus payload")
        })?;
        self.pos = end;
        Ok(slice)
    }

    fn take_array<const N: usize>(&mut self) -> io::Result<[u8; N]> {
        let slice = self.take_exact(N)?;
        <[u8; N]>::try_from(slice).map_err(|_| {
            io::Error::new(io::ErrorKind::UnexpectedEof, "truncated D-Bus fixed field")
        })
    }

    pub(super) fn read_u8(&mut self) -> io::Result<u8> {
        let [byte] = self.take_array::<1>()?;
        Ok(byte)
    }

    pub(super) fn read_bool(&mut self) -> io::Result<bool> {
        match self.read_u32()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "non-boolean D-Bus bool value",
            )),
        }
    }

    pub(super) fn read_u16(&mut self) -> io::Result<u16> {
        self.align(2)?;
        let raw = self.take_array::<2>()?;
        Ok(self.endian.u16_from_bytes(raw))
    }

    pub(super) fn read_u32(&mut self) -> io::Result<u32> {
        self.align(4)?;
        let raw = self.take_array::<4>()?;
        Ok(self.endian.u32_from_bytes(raw))
    }

    pub(super) fn read_i32(&mut self) -> io::Result<i32> {
        // Interpret the sign only after honoring the wire byte order.
        self.read_u32().map(u32::cast_signed)
    }

    pub(super) fn read_u64(&mut self) -> io::Result<u64> {
        self.align(8)?;
        let raw = self.take_array::<8>()?;
        Ok(self.endian.u64_from_bytes(raw))
    }

    pub(super) fn read_string(&mut self) -> io::Result<String> {
        let len = usize::try_from(self.read_u32()?)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid D-Bus string len"))?;
        let bytes = self.take_exact(len)?;
        let nul = self.read_u8()?;
        if nul != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "missing NUL terminator on D-Bus string",
            ));
        }
        String::from_utf8(bytes.to_vec())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid UTF-8 string"))
    }

    pub(super) fn read_signature(&mut self) -> io::Result<String> {
        let len = usize::from(self.read_u8()?);
        let bytes = self.take_exact(len)?;
        let nul = self.read_u8()?;
        if nul != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "missing NUL terminator on D-Bus signature",
            ));
        }
        String::from_utf8(bytes.to_vec())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid UTF-8 signature"))
    }

    pub(super) fn read_byte_array(&mut self) -> io::Result<Vec<u8>> {
        let len = usize::try_from(self.read_u32()?)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid D-Bus array len"))?;
        Ok(self.take_exact(len)?.to_vec())
    }

    pub(super) fn read_array<T, F>(&mut self, elem_align: usize, mut f: F) -> io::Result<Vec<T>>
    where
        F: FnMut(&mut Self) -> io::Result<T>,
    {
        let byte_len = usize::try_from(self.read_u32()?).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidData, "invalid D-Bus array byte_len")
        })?;
        self.align(elem_align)?;
        let end = self.pos.checked_add(byte_len).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "D-Bus array end overflow")
        })?;
        if end > self.data.len() {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated D-Bus array",
            ));
        }
        let mut out = Vec::new();
        while self.pos < end {
            let before = self.pos;
            out.push(f(self)?);
            if self.pos <= before || self.pos > end {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "malformed D-Bus array element boundary",
                ));
            }
        }
        if self.pos != end {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "D-Bus array element overran array bounds",
            ));
        }
        Ok(out)
    }

    pub(super) fn read_struct<T, F>(&mut self, f: F) -> io::Result<T>
    where
        F: FnOnce(&mut Self) -> io::Result<T>,
    {
        self.align(8)?;
        f(self)
    }

    pub(super) fn skip_variant(&mut self, sig: &str) -> io::Result<()> {
        match sig {
            "y" => {
                self.read_u8()?;
            }
            "b" => {
                self.read_bool()?;
            }
            "n" | "q" => {
                self.read_u16()?;
            }
            "i" | "u" | "h" => {
                self.read_u32()?;
            }
            "x" | "t" => {
                self.read_u64()?;
            }
            "s" | "o" => {
                self.read_string()?;
            }
            "g" => {
                self.read_signature()?;
            }
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("unsupported D-Bus header variant signature: {sig}"),
                ));
            }
        }
        Ok(())
    }
}
