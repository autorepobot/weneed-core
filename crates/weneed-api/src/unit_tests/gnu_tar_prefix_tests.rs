// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;

const USTAR_MAGIC_VERSION: [u8; 8] = [b'u', b's', b't', b'a', b'r', 0, b'0', b'0'];
const GNU_MAGIC_VERSION: [u8; 8] = [b'u', b's', b't', b'a', b'r', b' ', b' ', 0];

fn write_octal_field(field: &mut [u8], mut value: u64) {
    let last = field.len() - 1;
    field[last] = 0;
    for slot in field[..last].iter_mut().rev() {
        let digit = u8::try_from(value % 8).expect("octal remainder fits in u8");
        *slot = b'0' + digit;
        value /= 8;
    }
}

fn append_entry(
    out: &mut Vec<u8>,
    name: &str,
    magic_version: [u8; 8],
    prefix: &str,
    atime: Option<u64>,
    payload: &[u8],
) {
    let mut hdr = [0u8; 512];
    hdr[..name.len()].copy_from_slice(name.as_bytes());
    write_octal_field(&mut hdr[100..108], 0o644);
    write_octal_field(&mut hdr[108..116], 0);
    write_octal_field(&mut hdr[116..124], 0);
    let size_u64 = u64::try_from(payload.len()).expect("payload length fits in u64");
    write_octal_field(&mut hdr[124..136], size_u64);
    write_octal_field(&mut hdr[136..148], 1_700_000_000);
    hdr[148..156].fill(b' ');
    hdr[156] = b'0';
    hdr[257..265].copy_from_slice(&magic_version);
    if !prefix.is_empty() {
        hdr[345..345 + prefix.len()].copy_from_slice(prefix.as_bytes());
    }
    if let Some(seconds) = atime {
        write_octal_field(&mut hdr[345..357], seconds);
        write_octal_field(&mut hdr[357..369], seconds);
    }
    let sum: u64 = hdr.iter().map(|&byte| u64::from(byte)).sum();
    write_octal_field(&mut hdr[148..155], sum);
    hdr[155] = b' ';
    out.extend_from_slice(&hdr);
    out.extend_from_slice(payload);
    let rem = payload.len() % 512;
    if rem != 0 {
        let pad_len = 512 - rem;
        out.resize(out.len() + pad_len, 0);
    }
}

fn finish_tar(mut out: Vec<u8>) -> Vec<u8> {
    out.resize(out.len() + 1024, 0);
    out
}

#[test]
fn gnu_atime_fields_do_not_prefix_entry_paths() {
    let mut raw = Vec::new();
    append_entry(
        &mut raw,
        "dist/index.html",
        GNU_MAGIC_VERSION,
        "",
        Some(1_700_000_000),
        b"<h1>gnu</h1>",
    );
    append_entry(
        &mut raw,
        "dist/app.js",
        GNU_MAGIC_VERSION,
        "",
        Some(1_700_003_600),
        b"console.log(1);",
    );
    let archive = finish_tar(raw);
    let parsed = parse_tar_archive(&archive, 65_536);
    let mut matched = false;
    if let Ok((files, _dirs)) = parsed {
        let paths: Vec<&Path> = files.iter().map(|entry| entry.rel_path.as_path()).collect();
        matched = paths.len() == 2
            && paths[0] == Path::new("dist/index.html")
            && paths[1] == Path::new("dist/app.js")
            && files[0].data == b"<h1>gnu</h1>"
            && files[1].data == b"console.log(1);";
    }
    assert!(matched, "arch_cert_enc_gnu_atime_prefix_shared_marker");
}

#[test]
fn posix_ustar_prefix_fields_still_join_names() {
    let mut tar_bytes = Vec::new();
    append_entry(
        &mut tar_bytes,
        "index.html",
        USTAR_MAGIC_VERSION,
        "release-1.0",
        None,
        b"<h1>ustar</h1>",
    );
    append_entry(
        &mut tar_bytes,
        "app.js",
        USTAR_MAGIC_VERSION,
        "release-1.0",
        None,
        b"var x = 1;",
    );
    let outcome = parse_tar_archive(&finish_tar(tar_bytes), 65_536);
    let mut layout_ok = false;
    if let Ok((files, _dirs)) = outcome {
        layout_ok = files.len() == 2
            && files[0].rel_path.as_path() == Path::new("release-1.0/index.html")
            && files[1].rel_path.as_path() == Path::new("release-1.0/app.js")
            && files[0].data == b"<h1>ustar</h1>"
            && files[1].data == b"var x = 1;";
    }
    assert!(layout_ok, "posix ustar prefix join regressed");
}
