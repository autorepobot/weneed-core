// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;

fn write_octal(mut value: u64, field: &mut [u8]) {
    let last = field.len() - 1;
    field[last] = 0;
    for slot in field[..last].iter_mut().rev() {
        let digit = u8::try_from(value % 8).expect("octal remainder fits in u8");
        *slot = b'0' + digit;
        value /= 8;
    }
}

fn push_regular(out: &mut Vec<u8>, name: &str, payload: &[u8]) {
    let mut hdr = [0u8; 512];
    hdr[..name.len()].copy_from_slice(name.as_bytes());
    write_octal(0o644, &mut hdr[100..108]);
    write_octal(0, &mut hdr[108..116]);
    write_octal(0, &mut hdr[116..124]);
    let size_u64 = u64::try_from(payload.len()).expect("payload length fits in u64");
    write_octal(size_u64, &mut hdr[124..136]);
    write_octal(1_700_000_000, &mut hdr[136..148]);
    hdr[148..156].fill(b' ');
    hdr[156] = b'0';
    hdr[257..265].copy_from_slice(&[b'u', b's', b't', b'a', b'r', 0, b'0', b'0']);
    let sum: u64 = hdr.iter().map(|&byte| u64::from(byte)).sum();
    write_octal(sum, &mut hdr[148..155]);
    hdr[155] = b' ';
    out.extend_from_slice(&hdr);
    out.extend_from_slice(payload);
    let rem = payload.len() % 512;
    if rem != 0 {
        out.resize(out.len() + (512 - rem), 0);
    }
}

#[test]
fn trailing_bytes_after_eoa_are_ignored() {
    let mut raw_bytes = Vec::new();
    push_regular(&mut raw_bytes, "index.html", b"<h1>ok</h1>");
    push_regular(&mut raw_bytes, "app.js", b"var x=1;");
    raw_bytes.resize(raw_bytes.len() + 1024, 0);
    raw_bytes.resize(raw_bytes.len() + 1024, 0x5a);
    raw_bytes.resize(raw_bytes.len() + 1024, 0x41);
    let parsed = parse_tar_archive(&raw_bytes, 65_536);
    let mut ok = false;
    if let Ok((files, dirs)) = parsed {
        ok = files.len() == 2
            && dirs.is_empty()
            && files[0].rel_path.as_path() == Path::new("index.html")
            && files[1].rel_path.as_path() == Path::new("app.js")
            && files[0].data == b"<h1>ok</h1>"
            && files[1].data == b"var x=1;";
    }
    assert!(ok, "ui_tar_eoa_zero_block_termination_marker");
}

#[test]
fn clean_and_multi_zero_eoa_archives_still_extract() {
    let mut raw_bytes = Vec::new();
    push_regular(&mut raw_bytes, "a.txt", b"alpha");
    push_regular(&mut raw_bytes, "dir/b.txt", b"beta");
    push_regular(&mut raw_bytes, "c.txt", b"gamma");
    raw_bytes.resize(raw_bytes.len() + 2048, 0);
    let parsed = parse_tar_archive(&raw_bytes, 65_536);
    let mut ok = false;
    if let Ok((files, dirs)) = parsed {
        ok = dirs.is_empty()
            && files.len() == 3
            && files[0].rel_path.as_path() == Path::new("a.txt")
            && files[1].rel_path.as_path() == Path::new("dir/b.txt")
            && files[2].rel_path.as_path() == Path::new("c.txt")
            && files[0].data == b"alpha"
            && files[1].data == b"beta"
            && files[2].data == b"gamma";
    }
    assert!(ok, "ui_tar_eoa_clean_controls_hold");
}
