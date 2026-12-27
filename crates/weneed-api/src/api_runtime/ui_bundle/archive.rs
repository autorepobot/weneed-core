// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;

// ---------- Safe Pure-Rust Archive Extraction (.tar.gz / .tgz / .tar / .zip) ----------

struct ExtractedFile {
    rel_path: PathBuf,
    data: Vec<u8>,
}

enum ArchiveFormat {
    Zip,
    TarGz,
    Tar,
}

fn slice_at<'a>(bytes: &'a [u8], offset: usize, len: usize, err: &str) -> Result<&'a [u8], String> {
    let end = offset.checked_add(len).ok_or_else(|| err.to_owned())?;
    bytes.get(offset..end).ok_or_else(|| err.to_owned())
}

fn read_u16_le(bytes: &[u8], offset: usize, err: &str) -> Result<u16, String> {
    let raw: [u8; 2] = slice_at(bytes, offset, 2, err)?
        .try_into()
        .map_err(|_| err.to_owned())?;
    Ok(u16::from_le_bytes(raw))
}

fn read_u32_le(bytes: &[u8], offset: usize, err: &str) -> Result<u32, String> {
    let raw: [u8; 4] = slice_at(bytes, offset, 4, err)?
        .try_into()
        .map_err(|_| err.to_owned())?;
    Ok(u32::from_le_bytes(raw))
}

fn ends_with_ascii_ci(s: &str, suffix: &str) -> bool {
    s.len() >= suffix.len()
        && s.as_bytes()
            .get(s.len() - suffix.len()..)
            .is_some_and(|tail| tail.eq_ignore_ascii_case(suffix.as_bytes()))
}

fn detect_archive_format(bytes: &[u8], url_hint: Option<&str>) -> Result<ArchiveFormat, String> {
    if bytes.starts_with(b"\x1f\x8b") {
        return Ok(ArchiveFormat::TarGz);
    }
    if bytes.starts_with(b"PK\x03\x04") || bytes.starts_with(b"PK\x05\x06") {
        return Ok(ArchiveFormat::Zip);
    }
    if bytes.get(257..262) == Some(b"ustar".as_slice())
        || bytes.get(..512).is_some_and(tar_checksum_ok)
    {
        return Ok(ArchiveFormat::Tar);
    }
    if let Some(hint) = url_hint {
        let path_part = hint.split('?').next().unwrap_or(hint);
        if ends_with_ascii_ci(path_part, ".zip") {
            return Ok(ArchiveFormat::Zip);
        }
        if ends_with_ascii_ci(path_part, ".tar.gz") || ends_with_ascii_ci(path_part, ".tgz") {
            return Ok(ArchiveFormat::TarGz);
        }
        if ends_with_ascii_ci(path_part, ".tar") {
            return Ok(ArchiveFormat::Tar);
        }
    }
    Err("unsupported or corrupt UI archive format".to_owned())
}

pub(super) fn extract_archive_bytes(
    bytes: &[u8],
    dest_dir: &Path,
    max_size_bytes: u64,
    url_hint: Option<&str>,
) -> Result<(), String> {
    let (mut files, mut dirs) = match detect_archive_format(bytes, url_hint)? {
        ArchiveFormat::Zip => parse_zip_archive(bytes, max_size_bytes)?,
        ArchiveFormat::TarGz => {
            let tar_bytes = decompress_gzip_bounded(bytes, max_size_bytes)?;
            parse_tar_archive(&tar_bytes, max_size_bytes)?
        }
        ArchiveFormat::Tar => parse_tar_archive(bytes, max_size_bytes)?,
    };
    if files.is_empty() && dirs.is_empty() {
        return Err("UI archive contained no files".to_owned());
    }

    // If all extracted entries live under a single top-level wrapper dir containing `index.html`,
    // unwrap that wrapper directory so GitHub/release archives serve `/ui/index.html` cleanly.
    if let Some(top) = find_unwrap_top_dir(&files) {
        for f in &mut files {
            if let Ok(stripped) = f.rel_path.strip_prefix(&top) {
                f.rel_path = stripped.to_path_buf();
            }
        }
        dirs.retain_mut(|d| {
            if let Ok(stripped) = d.strip_prefix(&top) {
                if stripped.as_os_str().is_empty() {
                    false
                } else {
                    *d = stripped.to_path_buf();
                    true
                }
            } else {
                true
            }
        });
    }

    for d in dirs {
        let full = dest_dir.join(&d);
        fs::create_dir_all(&full)
            .map_err(|e| format!("failed creating UI extracted dir: {e}"))?;
    }
    for f in files {
        let full = dest_dir.join(&f.rel_path);
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("failed creating UI file parent dir: {e}"))?;
        }
        let mut handle = fs::File::create(&full)
            .map_err(|e| format!("failed creating UI file '{}': {e}", f.rel_path.display()))?;
        handle
            .write_all(&f.data)
            .map_err(|e| format!("failed writing UI file '{}': {e}", f.rel_path.display()))?;
        let _ = handle.sync_all();
    }
    Ok(())
}

fn find_unwrap_top_dir(files: &[ExtractedFile]) -> Option<String> {
    if files.is_empty() {
        return None;
    }
    let mut top_name: Option<String> = None;
    let mut has_nested_index = false;
    for f in files {
        let mut comps = f.rel_path.components();
        let Some(Component::Normal(first)) = comps.next() else {
            return None;
        };
        // Root-level file present -> do not strip wrapper.
        let _ = comps.clone().next()?;
        let first_s = first.to_str()?;
        match &top_name {
            Some(prev) if prev != first_s => return None,
            None => top_name = Some(first_s.to_owned()),
            _ => {}
        }
        let rest: PathBuf = comps.collect();
        if rest == Path::new("index.html") {
            has_nested_index = true;
        }
    }
    if has_nested_index { top_name } else { None }
}

fn sanitize_archive_rel_path(raw: &str, expect_dir: bool) -> Result<Option<PathBuf>, String> {
    if raw.contains('\0') {
        return Err("archive entry contains NUL byte".to_owned());
    }
    if raw.starts_with('/') || raw.starts_with('\\') || raw.contains('\\') {
        return Err(format!("archive entry uses absolute path or backslash: '{raw}'"));
    }
    if matches!(raw.as_bytes(), [first, b':', ..] if first.is_ascii_alphabetic()) {
        return Err(format!("archive entry contains Windows drive prefix: '{raw}'"));
    }
    let mut out = PathBuf::new();
    for seg in raw.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return Err(format!("archive entry contains path traversal '..': '{raw}'"));
        }
        if seg == ".releases" || seg == ".current" {
            return Err(format!("archive entry collides with reserved UI pointer name '{seg}'"));
        }
        out.push(seg);
    }
    if out.as_os_str().is_empty() {
        if expect_dir {
            return Ok(None);
        }
        return Err("archive regular file entry has empty relative path".to_owned());
    }
    Ok(Some(out))
}

// ---------- Pure-Rust CRC32 & RFC 1951 DEFLATE / GZIP ----------

fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320u32 & mask);
        }
    }
    !crc
}

fn decompress_gzip_bounded(input: &[u8], max_out: u64) -> Result<Vec<u8>, String> {
    let mut pos = 0usize;
    let mut total_out: Vec<u8> = Vec::new();
    while pos < input.len() {
        let hdr = slice_at(input, pos, 10, "truncated gzip header")?;
        let [id1, id2, cm, flags, ..] = hdr else {
            return Err("truncated gzip header".to_owned());
        };
        if *id1 != 0x1f || *id2 != 0x8b || *cm != 8 {
            return Err("invalid gzip header magic or compression method".to_owned());
        }
        let flags = *flags;
        if flags & 0xe0 != 0 {
            return Err("unsupported reserved gzip header flags".to_owned());
        }
        pos = pos
            .checked_add(10)
            .ok_or_else(|| "gzip header offset overflow".to_owned())?;
        if flags & 0x04 != 0 {
            let xlen = usize::from(read_u16_le(input, pos, "truncated gzip FEXTRA")?);
            pos = pos
                .checked_add(2)
                .ok_or_else(|| "gzip FEXTRA offset overflow".to_owned())?;
            let _ = slice_at(input, pos, xlen, "truncated gzip FEXTRA payload")?;
            pos = pos
                .checked_add(xlen)
                .ok_or_else(|| "gzip FEXTRA payload overflow".to_owned())?;
        }
        if flags & 0x08 != 0 {
            let tail = input
                .get(pos..)
                .ok_or_else(|| "unterminated gzip FNAME".to_owned())?;
            let end = tail
                .iter()
                .position(|&b| b == 0)
                .ok_or_else(|| "unterminated gzip FNAME".to_owned())?;
            pos = pos
                .checked_add(end + 1)
                .ok_or_else(|| "gzip FNAME offset overflow".to_owned())?;
        }
        if flags & 0x10 != 0 {
            let tail = input
                .get(pos..)
                .ok_or_else(|| "unterminated gzip FCOMMENT".to_owned())?;
            let end = tail
                .iter()
                .position(|&b| b == 0)
                .ok_or_else(|| "unterminated gzip FCOMMENT".to_owned())?;
            pos = pos
                .checked_add(end + 1)
                .ok_or_else(|| "gzip FCOMMENT offset overflow".to_owned())?;
        }
        if flags & 0x02 != 0 {
            let _ = slice_at(input, pos, 2, "truncated gzip FHCRC")?;
            pos = pos
                .checked_add(2)
                .ok_or_else(|| "gzip FHCRC offset overflow".to_owned())?;
        }

        let remaining_budget =
            max_out.saturating_sub(u64::try_from(total_out.len()).unwrap_or(u64::MAX));
        let deflate_input = input
            .get(pos..)
            .ok_or_else(|| "truncated gzip deflate payload".to_owned())?;
        let (member, consumed) = inflate_deflate_bounded(deflate_input, remaining_budget)?;
        pos = pos
            .checked_add(consumed)
            .ok_or_else(|| "gzip deflate offset overflow".to_owned())?;
        let expected_crc = read_u32_le(input, pos, "truncated gzip trailer")?;
        let expected_isize = read_u32_le(input, pos + 4, "truncated gzip trailer")?;
        pos = pos
            .checked_add(8)
            .ok_or_else(|| "gzip trailer offset overflow".to_owned())?;
        // RFC 1952 GZIP ISIZE is defined modulo 2^32.
        let actual_isize =
            u32::try_from(u64::try_from(member.len()).unwrap_or(0) & 0xffff_ffff).unwrap_or(0);
        if crc32_ieee(&member) != expected_crc || actual_isize != expected_isize {
            return Err("gzip member CRC32 or ISIZE mismatch".to_owned());
        }
        total_out.extend_from_slice(&member);
    }
    Ok(total_out)
}

struct BitReader<'a> {
    data: &'a [u8],
    byte_pos: usize,
    bit_buf: u64,
    bit_cnt: u8,
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            byte_pos: 0,
            bit_buf: 0,
            bit_cnt: 0,
        }
    }

    fn ensure(&mut self, n: u8) -> Result<(), String> {
        while self.bit_cnt < n {
            let Some(&b) = self.data.get(self.byte_pos) else {
                return Err("unexpected EOF in deflate stream".to_owned());
            };
            self.byte_pos += 1;
            self.bit_buf |= u64::from(b) << self.bit_cnt;
            self.bit_cnt += 8;
        }
        Ok(())
    }

    fn read_bits(&mut self, n: u8) -> Result<u32, String> {
        if n == 0 {
            return Ok(0);
        }
        if n > 32 {
            return Err("deflate bit read exceeds 32 bits".to_owned());
        }
        self.ensure(n)?;
        let mask = (1u64 << n) - 1;
        let val = u32::try_from(self.bit_buf & mask)
            .map_err(|_| "deflate bit value overflow".to_owned())?;
        self.bit_buf >>= n;
        self.bit_cnt -= n;
        Ok(val)
    }

    fn align_to_byte(&mut self) {
        let drop_bits = self.bit_cnt % 8;
        self.bit_buf >>= drop_bits;
        self.bit_cnt -= drop_bits;
        let whole_bytes = usize::from(self.bit_cnt / 8);
        self.byte_pos = self.byte_pos.saturating_sub(whole_bytes);
        self.bit_buf = 0;
        self.bit_cnt = 0;
    }

    fn bytes_consumed(&self) -> usize {
        self.byte_pos.saturating_sub(usize::from(self.bit_cnt / 8))
    }
}

struct HuffmanTree {
    counts: [u16; 16],
    symbols: Vec<u16>,
}

impl HuffmanTree {
    fn from_lengths(lengths: &[u8]) -> Result<Self, String> {
        let mut counts = [0u16; 16];
        for &len in lengths {
            if len > 15 {
                return Err("invalid deflate Huffman code length > 15".to_owned());
            }
            if len > 0 {
                let slot = counts
                    .get_mut(usize::from(len))
                    .ok_or_else(|| "invalid deflate Huffman code length".to_owned())?;
                *slot = slot
                    .checked_add(1)
                    .ok_or_else(|| "Huffman code count overflow".to_owned())?;
            }
        }
        let mut left = 1i32;
        for &count in counts.iter().skip(1) {
            left <<= 1;
            left -= i32::from(count);
            if left < 0 {
                return Err("over-subscribed deflate Huffman tree".to_owned());
            }
        }
        let mut offs = [0u16; 16];
        let mut sum = 0u16;
        for (off, &count) in offs.iter_mut().zip(counts.iter()).skip(1) {
            *off = sum;
            sum = sum
                .checked_add(count)
                .ok_or_else(|| "Huffman symbol overflow".to_owned())?;
        }
        let mut symbols = vec![0u16; usize::from(sum)];
        for (sym, &len) in lengths.iter().enumerate() {
            if len > 0 {
                let l = usize::from(len);
                let off_slot = offs
                    .get_mut(l)
                    .ok_or_else(|| "invalid deflate Huffman code length".to_owned())?;
                let idx = usize::from(*off_slot);
                let sym_u16 =
                    u16::try_from(sym).map_err(|_| "Huffman symbol index overflow".to_owned())?;
                let sym_slot = symbols
                    .get_mut(idx)
                    .ok_or_else(|| "Huffman symbol table overflow".to_owned())?;
                *sym_slot = sym_u16;
                *off_slot += 1;
            }
        }
        Ok(Self { counts, symbols })
    }

    fn decode(&self, br: &mut BitReader<'_>) -> Result<u16, String> {
        let mut code = 0i32;
        let mut first = 0i32;
        let mut index = 0i32;
        for &count_u16 in self.counts.iter().skip(1) {
            code |= i32::from(br.read_bits(1)? != 0);
            let count = i32::from(count_u16);
            if code - count < first {
                let sym_idx = usize::try_from(index + (code - first))
                    .map_err(|_| "corrupt Huffman index".to_owned())?;
                return self
                    .symbols
                    .get(sym_idx)
                    .copied()
                    .ok_or_else(|| "Huffman symbol out of range".to_owned());
            }
            index += count;
            first = (first + count) << 1;
            code <<= 1;
        }
        Err("invalid deflate Huffman code".to_owned())
    }
}

fn fixed_huffman_trees() -> Result<(HuffmanTree, HuffmanTree), String> {
    let mut lit_lens = [0u8; 288];
    lit_lens[..=143].fill(8);
    lit_lens[144..=255].fill(9);
    lit_lens[256..=279].fill(7);
    lit_lens[280..=287].fill(8);
    let dist_lens = [5u8; 32];
    Ok((
        HuffmanTree::from_lengths(&lit_lens)?,
        HuffmanTree::from_lengths(&dist_lens)?,
    ))
}

fn dynamic_huffman_trees(br: &mut BitReader<'_>) -> Result<(HuffmanTree, HuffmanTree), String> {
    const ORDER: [usize; 19] = [
        16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
    ];
    let hlit = br.read_bits(5)? as usize + 257;
    let hdist = br.read_bits(5)? as usize + 1;
    let hclen = br.read_bits(4)? as usize + 4;
    if hlit > 286 || hdist > 30 {
        return Err("invalid dynamic deflate HLIT/HDIST".to_owned());
    }
    let mut cl_lens = [0u8; 19];
    for &idx in ORDER.iter().take(hclen) {
        let bits = u8::try_from(br.read_bits(3)?)
            .map_err(|_| "deflate code length overflow".to_owned())?;
        if let Some(slot) = cl_lens.get_mut(idx) {
            *slot = bits;
        }
    }
    let cl_tree = HuffmanTree::from_lengths(&cl_lens)?;
    let total = hlit + hdist;
    let mut lens = Vec::with_capacity(total);
    while lens.len() < total {
        let sym = cl_tree.decode(br)?;
        match sym {
            0..=15 => lens.push(
                u8::try_from(sym).map_err(|_| "deflate code length overflow".to_owned())?,
            ),
            16 => {
                let prev = *lens
                    .last()
                    .ok_or_else(|| "deflate repeat 16 with no previous length".to_owned())?;
                let repeat = br.read_bits(2)? as usize + 3;
                if lens.len() + repeat > total {
                    return Err("deflate code length table overflow".to_owned());
                }
                lens.extend(std::iter::repeat_n(prev, repeat));
            }
            17 => {
                let repeat = br.read_bits(3)? as usize + 3;
                if lens.len() + repeat > total {
                    return Err("deflate zero run 17 overflow".to_owned());
                }
                lens.extend(std::iter::repeat_n(0, repeat));
            }
            18 => {
                let repeat = br.read_bits(7)? as usize + 11;
                if lens.len() + repeat > total {
                    return Err("deflate zero run 18 overflow".to_owned());
                }
                lens.extend(std::iter::repeat_n(0, repeat));
            }
            _ => return Err("invalid deflate code length symbol".to_owned()),
        }
    }
    let (lit_lens, dist_lens) = lens
        .split_at_checked(hlit)
        .ok_or_else(|| "invalid dynamic deflate length split".to_owned())?;
    Ok((
        HuffmanTree::from_lengths(lit_lens)?,
        HuffmanTree::from_lengths(dist_lens)?,
    ))
}

fn inflate_stored_block(
    br: &mut BitReader<'_>,
    out: &mut Vec<u8>,
    max_out: u64,
) -> Result<(), String> {
    br.align_to_byte();
    let len = read_u16_le(br.data, br.byte_pos, "truncated stored deflate block")?;
    let nlen = read_u16_le(br.data, br.byte_pos + 2, "truncated stored deflate block")?;
    br.byte_pos = br
        .byte_pos
        .checked_add(4)
        .ok_or_else(|| "stored deflate block offset overflow".to_owned())?;
    if len ^ nlen != 0xFFFF {
        return Err("corrupt stored deflate block length".to_owned());
    }
    let len_usize = usize::from(len);
    let next_len = u64::try_from(out.len())
        .unwrap_or(u64::MAX)
        .saturating_add(u64::from(len));
    if next_len > max_out {
        return Err("decompressed UI archive exceeds maxSizeBytes".to_owned());
    }
    let payload = slice_at(br.data, br.byte_pos, len_usize, "truncated stored deflate payload")?;
    out.extend_from_slice(payload);
    br.byte_pos = br
        .byte_pos
        .checked_add(len_usize)
        .ok_or_else(|| "stored deflate payload offset overflow".to_owned())?;
    Ok(())
}

fn inflate_deflate_bounded(input: &[u8], max_out: u64) -> Result<(Vec<u8>, usize), String> {
    const LEN_BASE: [usize; 29] = [
        3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115,
        131, 163, 195, 227, 258,
    ];
    const LEN_EXTRA: [u8; 29] = [
        0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
    ];
    const DIST_BASE: [usize; 30] = [
        1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025,
        1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
    ];
    const DIST_EXTRA: [u8; 30] = [
        0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12,
        12, 13, 13,
    ];

    let mut br = BitReader::new(input);
    let mut out = Vec::new();
    let max_out_usize = usize::try_from(max_out).unwrap_or(usize::MAX);

    loop {
        let bfinal = br.read_bits(1)?;
        let btype = br.read_bits(2)?;
        match btype {
            0 => inflate_stored_block(&mut br, &mut out, max_out)?,
            1 | 2 => {
                let (lit_tree, dist_tree) = if btype == 1 {
                    fixed_huffman_trees()?
                } else {
                    dynamic_huffman_trees(&mut br)?
                };
                loop {
                    let sym = lit_tree.decode(&mut br)?;
                    match sym {
                        0..=255 => {
                            if out.len() >= max_out_usize {
                                return Err("decompressed UI archive exceeds maxSizeBytes".to_owned());
                            }
                            out.push(
                                u8::try_from(sym)
                                    .map_err(|_| "deflate literal symbol overflow".to_owned())?,
                            );
                        }
                        256 => break,
                        257..=285 => {
                            let idx = usize::from(sym - 257);
                            let (&len_base, &len_extra) = LEN_BASE
                                .get(idx)
                                .zip(LEN_EXTRA.get(idx))
                                .ok_or_else(|| "invalid deflate length symbol".to_owned())?;
                            let length = len_base + br.read_bits(len_extra)? as usize;
                            let d_sym = usize::from(dist_tree.decode(&mut br)?);
                            let (&dist_base, &dist_extra) = DIST_BASE
                                .get(d_sym)
                                .zip(DIST_EXTRA.get(d_sym))
                                .ok_or_else(|| "invalid deflate distance symbol".to_owned())?;
                            let dist = dist_base + br.read_bits(dist_extra)? as usize;
                            if dist == 0 || dist > out.len() {
                                return Err("deflate back-reference exceeds output window".to_owned());
                            }
                            let next_len = u64::try_from(out.len())
                                .unwrap_or(u64::MAX)
                                .saturating_add(u64::try_from(length).unwrap_or(u64::MAX));
                            if next_len > max_out {
                                return Err("decompressed UI archive exceeds maxSizeBytes".to_owned());
                            }
                            for _ in 0..length {
                                let src_idx = out.len().checked_sub(dist).ok_or_else(|| {
                                    "deflate back-reference exceeds output window".to_owned()
                                })?;
                                let b = *out.get(src_idx).ok_or_else(|| {
                                    "deflate back-reference exceeds output window".to_owned()
                                })?;
                                out.push(b);
                            }
                        }
                        _ => return Err("invalid deflate literal/length symbol".to_owned()),
                    }
                }
            }
            _ => return Err("invalid deflate block type 3".to_owned()),
        }
        if bfinal == 1 {
            break;
        }
    }
    let consumed = br.bytes_consumed();
    Ok((out, consumed))
}

// ---------- Safe TAR Parser ----------

fn tar_checksum_ok(hdr: &[u8]) -> bool {
    let Some(chk_field) = hdr.get(148..156) else {
        return false;
    };
    if hdr.len() < 512 {
        return false;
    }
    let expected = parse_tar_octal(chk_field).unwrap_or(u64::MAX);
    let mut sum = 0u64;
    for (idx, &b) in hdr.iter().enumerate() {
        let v = if (148..156).contains(&idx) { b' ' } else { b };
        sum += u64::from(v);
    }
    sum == expected && sum > 0
}

fn parse_tar_octal(field: &[u8]) -> Result<u64, String> {
    if let Some((&first, rest)) = field.split_first()
        && (first & 0x80) != 0
    {
        let mut v = 0u64;
        for &b in rest {
            v = (v << 8) | u64::from(b);
        }
        return Ok(v);
    }
    let s = std::str::from_utf8(field)
        .unwrap_or("")
        .trim_matches(|c: char| c == '\0' || c.is_ascii_whitespace());
    if s.is_empty() {
        return Ok(0);
    }
    u64::from_str_radix(s, 8).map_err(|_| format!("invalid octal field in tar header: '{s}'"))
}

fn cstr_trim(bytes: &[u8]) -> &str {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    let trimmed = bytes.get(..end).unwrap_or(bytes);
    std::str::from_utf8(trimmed).unwrap_or("")
}

fn parse_pax_records(data: &[u8]) -> (Option<String>, Option<u64>) {
    let mut pax_path = None;
    let mut pax_size = None;
    let text = String::from_utf8_lossy(data);
    for line in text.lines() {
        let Some((_, kv)) = line.split_once(' ') else {
            continue;
        };
        if let Some((k, v)) = kv.split_once('=') {
            match k {
                "path" => pax_path = Some(v.to_owned()),
                "size" => pax_size = v.parse::<u64>().ok(),
                _ => {}
            }
        }
    }
    (pax_path, pax_size)
}

fn resolve_tar_entry_name(
    hdr: &[u8],
    next_pax_path: &mut Option<String>,
    next_gnu_longname: &mut Option<String>,
) -> String {
    if let Some(p) = next_pax_path.take() {
        return p;
    }
    if let Some(l) = next_gnu_longname.take() {
        return l;
    }
    let name = hdr.get(0..100).map_or("", cstr_trim);
    let prefix = if hdr.get(257..263) == Some(b"ustar\0".as_slice()) {
        hdr.get(345..500).map_or("", cstr_trim)
    } else {
        ""
    };
    if prefix.is_empty() {
        name.to_owned()
    } else {
        format!("{prefix}/{name}")
    }
}

fn append_tar_regular_file(
    files: &mut Vec<ExtractedFile>,
    rel_path: PathBuf,
    payload: &[u8],
    effective_size: u64,
    max_size_bytes: u64,
    total_uncompressed: &mut u64,
) -> Result<(), String> {
    if effective_size > max_size_bytes {
        return Err(format!(
            "tar entry '{}' size {effective_size} exceeds maxSizeBytes {max_size_bytes}",
            rel_path.display()
        ));
    }
    *total_uncompressed = total_uncompressed.saturating_add(effective_size);
    if *total_uncompressed > max_size_bytes {
        return Err(format!(
            "tar cumulative uncompressed size exceeds maxSizeBytes {max_size_bytes}"
        ));
    }
    files.push(ExtractedFile {
        rel_path,
        data: payload.to_vec(),
    });
    Ok(())
}

fn parse_tar_archive(
    bytes: &[u8],
    max_size_bytes: u64,
) -> Result<(Vec<ExtractedFile>, Vec<PathBuf>), String> {
    let mut pos = 0usize;
    let mut files = Vec::new();
    let mut dirs = Vec::new();
    let mut entries = 0usize;
    let mut total_uncompressed = 0u64;
    let mut next_pax_path: Option<String> = None;
    let mut next_pax_size: Option<u64> = None;
    let mut next_gnu_longname: Option<String> = None;

    while let Some(hdr) = pos.checked_add(512).and_then(|end| bytes.get(pos..end)) {
        pos += 512;
        if hdr.iter().all(|&b| b == 0) {
            break;
        }
        if !tar_checksum_ok(hdr) {
            return Err("corrupt tar header checksum".to_owned());
        }
        let typeflag = *hdr
            .get(156)
            .ok_or_else(|| "truncated tar header typeflag".to_owned())?;
        let size_field = hdr
            .get(124..136)
            .ok_or_else(|| "truncated tar header size".to_owned())?;
        let hdr_size = parse_tar_octal(size_field)?;
        let effective_size = next_pax_size.take().unwrap_or(hdr_size);
        let padded_blocks = usize::try_from(effective_size.div_ceil(512))
            .map_err(|_| "tar entry size overflow".to_owned())?;
        let payload_len = usize::try_from(effective_size)
            .map_err(|_| "tar entry size exceeds addressable memory".to_owned())?;
        let total_padded = padded_blocks
            .checked_mul(512)
            .ok_or_else(|| "tar entry padding overflow".to_owned())?;
        let _ = slice_at(bytes, pos, total_padded, "truncated tar entry payload")?;
        let payload = slice_at(bytes, pos, payload_len, "truncated tar entry payload")?;
        pos = pos
            .checked_add(total_padded)
            .ok_or_else(|| "tar entry offset overflow".to_owned())?;

        match typeflag {
            b'x' => {
                let (p, s) = parse_pax_records(payload);
                next_pax_path = p;
                next_pax_size = s;
                continue;
            }
            b'g' => continue,
            b'L' => {
                next_gnu_longname = Some(cstr_trim(payload).to_owned());
                continue;
            }
            b'1' | b'2' | b'K' => {
                return Err("tar archive contains forbidden symlink or hardlink entry".to_owned());
            }
            b'3' | b'4' | b'6' => {
                return Err("tar archive contains unsupported special device/FIFO entry".to_owned());
            }
            _ => {}
        }

        entries += 1;
        if entries > MAX_UI_ARCHIVE_ENTRIES {
            return Err(format!(
                "tar archive exceeds maximum entry count limit {MAX_UI_ARCHIVE_ENTRIES}"
            ));
        }
        let raw_name = resolve_tar_entry_name(hdr, &mut next_pax_path, &mut next_gnu_longname);

        let is_dir = typeflag == b'5' || raw_name.ends_with('/');
        if !matches!(typeflag, b'0' | 0 | b'5') {
            return Err(format!("unsupported tar entry type '{}'", typeflag as char));
        }
        let Some(rel_path) = sanitize_archive_rel_path(&raw_name, is_dir)? else {
            continue;
        };
        if is_dir {
            dirs.push(rel_path);
        } else {
            append_tar_regular_file(
                &mut files,
                rel_path,
                payload,
                effective_size,
                max_size_bytes,
                &mut total_uncompressed,
            )?;
        }
    }
    Ok((files, dirs))
}

// ---------- Safe ZIP Parser ----------

struct ZipCdEntry<'a> {
    flags: u16,
    method: u16,
    expected_crc: u32,
    comp_size: u64,
    uncomp_size: u64,
    ext_attr: u32,
    local_off: usize,
    raw_name: &'a str,
}

fn find_zip_eocd(bytes: &[u8]) -> Result<(usize, usize, usize, usize), String> {
    let max_off = bytes
        .len()
        .checked_sub(22)
        .ok_or_else(|| "truncated zip archive".to_owned())?;
    let min_off = bytes.len().saturating_sub(22 + 65535);
    let eocd_off = (min_off..=max_off)
        .rev()
        .find(|&i| bytes.get(i..i + 4) == Some(b"PK\x05\x06".as_slice()))
        .ok_or_else(|| "missing zip End of Central Directory".to_owned())?;
    let total_entries = usize::from(read_u16_le(
        bytes,
        eocd_off + 10,
        "truncated zip EOCD entry count",
    )?);
    if total_entries > MAX_UI_ARCHIVE_ENTRIES {
        return Err(format!(
            "zip archive exceeds maximum entry count limit {MAX_UI_ARCHIVE_ENTRIES}"
        ));
    }
    let cd_size = usize::try_from(read_u32_le(
        bytes,
        eocd_off + 12,
        "truncated zip EOCD directory size",
    )?)
    .map_err(|_| "zip Central Directory size overflow".to_owned())?;
    let cd_offset = usize::try_from(read_u32_le(
        bytes,
        eocd_off + 16,
        "truncated zip EOCD directory offset",
    )?)
    .map_err(|_| "zip Central Directory offset overflow".to_owned())?;
    let cd_end = cd_offset
        .checked_add(cd_size)
        .ok_or_else(|| "corrupt zip Central Directory bounds".to_owned())?;
    if cd_end > eocd_off {
        return Err("corrupt zip Central Directory bounds".to_owned());
    }
    Ok((total_entries, cd_offset, cd_end, eocd_off))
}

fn parse_zip_cd_entry<'a>(
    bytes: &'a [u8],
    pos: &mut usize,
    cd_end: usize,
) -> Result<ZipCdEntry<'a>, String> {
    let cur = *pos;
    let header_end = cur
        .checked_add(46)
        .ok_or_else(|| "corrupt zip Central Directory record".to_owned())?;
    if header_end > cd_end || bytes.get(cur..cur + 4) != Some(b"PK\x01\x02".as_slice()) {
        return Err("corrupt zip Central Directory record".to_owned());
    }
    let err = "corrupt zip Central Directory record";
    let flags = read_u16_le(bytes, cur + 8, err)?;
    let method = read_u16_le(bytes, cur + 10, err)?;
    let expected_crc = read_u32_le(bytes, cur + 16, err)?;
    let comp_size = u64::from(read_u32_le(bytes, cur + 20, err)?);
    let uncomp_size = u64::from(read_u32_le(bytes, cur + 24, err)?);
    let name_len = usize::from(read_u16_le(bytes, cur + 28, err)?);
    let extra_len = usize::from(read_u16_le(bytes, cur + 30, err)?);
    let comment_len = usize::from(read_u16_le(bytes, cur + 32, err)?);
    let ext_attr = read_u32_le(bytes, cur + 38, err)?;
    let local_off = usize::try_from(read_u32_le(bytes, cur + 42, err)?)
        .map_err(|_| "zip Local File Header offset overflow".to_owned())?;

    let var_total = name_len
        .checked_add(extra_len)
        .and_then(|v| v.checked_add(comment_len))
        .ok_or_else(|| "truncated zip Central Directory variable fields".to_owned())?;
    let next_pos = header_end
        .checked_add(var_total)
        .ok_or_else(|| "truncated zip Central Directory variable fields".to_owned())?;
    if next_pos > cd_end {
        return Err("truncated zip Central Directory variable fields".to_owned());
    }
    let name_bytes = slice_at(
        bytes,
        header_end,
        name_len,
        "truncated zip Central Directory variable fields",
    )?;
    let raw_name = std::str::from_utf8(name_bytes).map_err(|_| "non-UTF8 zip entry path".to_owned())?;
    *pos = next_pos;
    Ok(ZipCdEntry {
        flags,
        method,
        expected_crc,
        comp_size,
        uncomp_size,
        ext_attr,
        local_off,
        raw_name,
    })
}

fn extract_zip_entry_data(
    bytes: &[u8],
    cd_offset: usize,
    entry: &ZipCdEntry<'_>,
    rel_path: &Path,
    per_file_budget: u64,
) -> Result<Vec<u8>, String> {
    let lfh_end = entry
        .local_off
        .checked_add(30)
        .ok_or_else(|| "corrupt zip Local File Header".to_owned())?;
    if lfh_end > cd_offset
        || bytes.get(entry.local_off..entry.local_off + 4) != Some(b"PK\x03\x04".as_slice())
    {
        return Err("corrupt zip Local File Header".to_owned());
    }
    let lfh_name_len = usize::from(read_u16_le(
        bytes,
        entry.local_off + 26,
        "corrupt zip Local File Header",
    )?);
    let lfh_extra_len = usize::from(read_u16_le(
        bytes,
        entry.local_off + 28,
        "corrupt zip Local File Header",
    )?);
    let data_start = lfh_end
        .checked_add(lfh_name_len)
        .and_then(|v| v.checked_add(lfh_extra_len))
        .ok_or_else(|| "truncated zip compressed entry payload".to_owned())?;
    let compressed_len = usize::try_from(entry.comp_size)
        .map_err(|_| "zip compressed size overflow".to_owned())?;
    let data_end = data_start
        .checked_add(compressed_len)
        .ok_or_else(|| "truncated zip compressed entry payload".to_owned())?;
    if data_end > cd_offset {
        return Err("truncated zip compressed entry payload".to_owned());
    }
    let compressed = slice_at(
        bytes,
        data_start,
        compressed_len,
        "truncated zip compressed entry payload",
    )?;
    let data = match entry.method {
        0 => {
            if entry.comp_size > per_file_budget {
                return Err("zip stored entry exceeds maxSizeBytes".to_owned());
            }
            compressed.to_vec()
        }
        8 => {
            let (out, _) = inflate_deflate_bounded(compressed, per_file_budget)?;
            out
        }
        other => return Err(format!("unsupported zip compression method {other}")),
    };
    let actual_len = u64::try_from(data.len()).unwrap_or(u64::MAX);
    if actual_len != entry.uncomp_size || crc32_ieee(&data) != entry.expected_crc {
        return Err(format!(
            "zip entry '{}' size or CRC32 mismatch",
            rel_path.display()
        ));
    }
    Ok(data)
}

fn parse_zip_archive(
    bytes: &[u8],
    max_size_bytes: u64,
) -> Result<(Vec<ExtractedFile>, Vec<PathBuf>), String> {
    let (total_entries, cd_offset, cd_end, _eocd_off) = find_zip_eocd(bytes)?;
    let mut pos = cd_offset;
    let mut files = Vec::new();
    let mut dirs = Vec::new();
    let mut total_uncompressed = 0u64;

    for _ in 0..total_entries {
        let entry = parse_zip_cd_entry(bytes, &mut pos, cd_end)?;
        if entry.flags & 0x01 != 0 {
            return Err("encrypted zip entries are unsupported".to_owned());
        }
        let unix_mode = (entry.ext_attr >> 16) & 0o170_000;
        if unix_mode == 0o120_000 {
            return Err("zip archive contains forbidden symlink entry".to_owned());
        }

        let is_dir = entry.raw_name.ends_with('/') || unix_mode == 0o040_000;
        let Some(rel_path) = sanitize_archive_rel_path(entry.raw_name, is_dir)? else {
            continue;
        };
        if is_dir {
            dirs.push(rel_path);
            continue;
        }
        if entry.uncomp_size > max_size_bytes {
            return Err(format!(
                "zip entry '{}' declared size {} exceeds maxSizeBytes {max_size_bytes}",
                rel_path.display(),
                entry.uncomp_size
            ));
        }
        let remaining_budget = max_size_bytes.saturating_sub(total_uncompressed);
        let per_file_budget = remaining_budget.min(max_size_bytes);
        let data = extract_zip_entry_data(bytes, cd_offset, &entry, &rel_path, per_file_budget)?;
        total_uncompressed =
            total_uncompressed.saturating_add(u64::try_from(data.len()).unwrap_or(u64::MAX));
        if total_uncompressed > max_size_bytes {
            return Err(format!(
                "zip cumulative uncompressed size exceeds maxSizeBytes {max_size_bytes}"
            ));
        }
        files.push(ExtractedFile { rel_path, data });
    }
    Ok((files, dirs))
}

#[cfg(test)]
#[path = "../../unit_tests/gnu_tar_prefix_tests.rs"]
mod gnu_tar_prefix_tests;

#[cfg(test)]
#[path = "../../unit_tests/ui_tar_eoa_termination_tests.rs"]
mod ui_tar_eoa_termination_tests;
