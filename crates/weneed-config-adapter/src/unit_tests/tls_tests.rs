// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::supported_material_path;

#[cfg(windows)]
#[test]
fn raw_tls_material_paths_reject_explicit_remote_and_device_namespaces() {
    // Pure string parsing; none of these paths is queried or opened.
    for value in [
        r"\\raw-tls-test.invalid\share\ca.pem",
        "//raw-tls-test.invalid/share/ca.pem",
        r"\\?\UNC\raw-tls-test.invalid\share\ca.pem",
        r"\\.\pipe\raw-tls-test",
        r"\\?\GLOBALROOT\Device\HarddiskVolume1\ca.pem",
        r"\\?\Volume{00000000-0000-0000-0000-000000000000}\ca.pem",
        r"C:ca.pem",
    ] {
        assert!(!supported_material_path(value));
    }
    for value in [
        r"C:\raw-tls-test\ca.pem",
        "C:/raw-tls-test/ca.pem",
        r"\\?\C:\raw-tls-test\ca.pem",
    ] {
        assert!(supported_material_path(value));
    }
}

#[cfg(not(windows))]
#[test]
fn raw_tls_material_paths_preserve_unix_absolute_paths() {
    assert!(supported_material_path("/tmp/raw-tls-test/ca.pem"));
    assert!(!supported_material_path("relative/ca.pem"));
    assert!(!supported_material_path("/tmp/ca\0.pem"));
}

#[cfg(unix)]
#[test]
fn supported_material_os_path_accepts_non_utf8_unix_absolute_path_and_rejects_nul() {
    use std::ffi::OsString;
    use std::os::unix::ffi::OsStringExt;
    use std::path::PathBuf;

    let non_utf8_abs = PathBuf::from(OsString::from_vec(
        b"/tmp/\xd6\xd0\xce\xc4/rules.json".to_vec(),
    ));
    assert!(super::supported_material_os_path(&non_utf8_abs));

    let non_utf8_rel = PathBuf::from(OsString::from_vec(
        b"\xd6\xd0\xce\xc4/rules.json".to_vec(),
    ));
    assert!(!super::supported_material_os_path(&non_utf8_rel));

    let embedded_nul = PathBuf::from(OsString::from_vec(
        b"/tmp/\xd6\xd0\x00/rules.json".to_vec(),
    ));
    assert!(!super::supported_material_os_path(&embedded_nul));
}
