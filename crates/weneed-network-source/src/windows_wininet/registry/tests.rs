// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use windows_sys::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_KEY_DELETED};
use windows_sys::Win32::System::Registry::REG_BINARY;

fn string(text: &str) -> RawValue {
    RawValue {
        kind: REG_SZ,
        data: text.encode_utf16().flat_map(u16::to_le_bytes).collect(),
    }
}

#[test]
fn double_byte_child_is_not_a_nested_path() {
    let parent = r"HKCU\Software";
    for child in ["\u{4e57}", "\u{4e88}", "\u{4e48}"] {
        // CP936 81 5c, CP932 97 5c and CP950 a4 5c have one Unicode scalar each.
        let direct = format!("{parent}\\{child}");
        let nested = format!("{direct}\\Child");
        let path = |key: &str| subkey(key).expect("terminated Unicode subkey");
        let wide_child = path(&direct);
        let wide_grandchild = path(&nested);
        assert_eq!(wide_child.iter().filter(|&&c| c == 0x5c).count(), 1);
        assert_eq!(wide_grandchild.iter().filter(|&&c| c == 0x5c).count(), 2);
        assert_ne!(wide_child, wide_grandchild);
        assert_eq!(
            path(parent),
            "Software\0".encode_utf16().collect::<Vec<_>>()
        );
    }
    for bad in ["HKCU", "HKCU\\", "HKCU\\\\", "HKCU\\A\0B", "HKLM\\Other"] {
        assert!(subkey(bad).is_err());
    }
}

#[test]
fn only_direct_managed_values_contribute_to_the_snapshot() {
    let mut names = Vec::new();
    let bypass = "\u{4e57};\u{4e88};\u{4e48};\u{1f600}";
    let snapshot = observe(None, |name| {
        names.push(name.to_owned());
        Ok(match name {
            "ProxyEnable" => Some(RawValue {
                kind: REG_DWORD,
                data: vec![1, 0, 0, 0],
            }),
            "ProxyServer" => None,
            "ProxyOverride" => Some(string(&format!("{bypass}\0"))),
            _ => return Err(io::Error::other("unrelated names cannot authorize a match")),
        })
    })
    .expect("only query the known value names");
    assert_eq!(names, ["ProxyEnable", "ProxyServer", "ProxyOverride"]);
    assert_eq!(snapshot.enable, Some(1));
    assert_eq!(snapshot.server, None);
    let value = snapshot.bypass.expect("present bypass");
    assert_eq!(value.raw, bypass);
    assert!(!value.expandable);
}

#[test]
fn failed_observations_are_not_missing_values() {
    for status in [ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND] {
        assert!(!found(status).expect("absent key"));
        assert!(
            read_value(|_, _, _| status)
                .expect("absent value")
                .is_none()
        );
    }
    for status in [ERROR_ACCESS_DENIED, ERROR_KEY_DELETED] {
        assert!(found(status).is_err());
        assert!(observe(None, |_| read_value(|_, _, _| status)).is_err());
    }
    assert!(observe(None, |_| Ok(Some(string("not a DWORD")))).is_err());
    assert!(
        dword(RawValue {
            kind: REG_DWORD,
            data: vec![1]
        })
        .is_err()
    );
    assert!(
        text(&RawValue {
            kind: REG_BINARY,
            data: vec![0; 2]
        })
        .is_err()
    );
    assert!(
        text(&RawValue {
            kind: REG_SZ,
            data: vec![0]
        })
        .is_err()
    );
    assert!(
        text(&RawValue {
            kind: REG_SZ,
            data: vec![0, 0xd8]
        })
        .is_err()
    );
    assert!(text(&string("A\0B")).is_err());
    assert_eq!(text(&string("")).expect("present empty value").raw, "");
    let mut expandable = string("%VARIABLE%");
    expandable.kind = REG_EXPAND_SZ;
    let decoded = text(&expandable).expect("no expansion");
    assert_eq!(decoded.raw, "%VARIABLE%");
    assert!(decoded.expandable);
}

#[test]
fn stored_strings_round_trip_their_raw_text_and_storage_type() {
    let long = "%TEMP%;".repeat(8192);
    for raw in [
        "",
        " %SystemRoot%\\Folder;*.example ",
        "\u{4e57};\u{1f600}",
        &long,
    ] {
        for expandable in [true, false] {
            let encoded = encode_text(raw, expandable).expect("representable string");
            assert_eq!(
                encoded.kind,
                if expandable { REG_EXPAND_SZ } else { REG_SZ }
            );
            assert!(encoded.data.ends_with(&[0, 0]));
            let decoded = text(&encoded).expect("typed string");
            assert_eq!(decoded.raw, raw);
            assert_eq!(decoded.expandable, expandable);
        }
    }
    assert!(encode_text("a\0b", true).is_err());
}

#[test]
fn an_unterminated_value_without_room_for_replay_is_rejected() {
    let raw = "x".repeat(MAX_VALUE_BYTES / 2);
    assert!(encode_text(&raw, true).is_err());
    assert!(text(&string(&raw)).is_err());
    let fitting = &raw[1..];
    let encoded = encode_text(fitting, true).expect("one unit reserved for termination");
    assert_eq!(encoded.data.len(), MAX_VALUE_BYTES);
    assert_eq!(text(&encoded).expect("replayable string").raw, fitting);
}

#[test]
fn changing_sizes_are_bounded_and_only_the_final_bytes_are_decoded() {
    let mut queries = 0;
    let read = read_value(|data, kind, bytes| {
        queries += 1;
        assert_eq!(
            data.len(),
            usize::try_from(*bytes).expect("actual capacity")
        );
        if queries == 1 {
            *bytes = 2048;
            *kind = REG_BINARY;
            ERROR_MORE_DATA
        } else {
            *kind = REG_SZ;
            data[0] = b'X';
            *bytes = 2;
            ERROR_SUCCESS
        }
    })
    .expect("second query succeeded")
    .expect("value is present");
    assert_eq!(queries, 2);
    assert_eq!(text(&read).expect("shorter valid data").raw, "X");

    let mut exhausted = 0;
    assert!(
        read_value(|_, _, size| {
            exhausted += 1;
            *size += 2;
            ERROR_MORE_DATA
        })
        .is_err()
    );
    assert_eq!(exhausted, 4);
    for status in [ERROR_MORE_DATA, ERROR_SUCCESS] {
        assert!(
            read_value(|_, _, size| {
                *size = u32::MAX;
                status
            })
            .is_err()
        );
    }
}

#[test]
fn a_malformed_bypass_is_strict_at_install_and_local_to_one_reverse_read() {
    let fixture = |name: &str| -> io::Result<Option<RawValue>> {
        Ok(match name {
            "ProxyEnable" => Some(RawValue {
                kind: REG_DWORD,
                data: 1u32.to_le_bytes().to_vec(),
            }),
            "ProxyServer" => Some(string("127.0.0.1:18080")),
            "ProxyOverride" => Some(RawValue {
                kind: REG_BINARY,
                data: vec![0xff],
            }),
            _ => return Err(io::ErrorKind::InvalidInput.into()),
        })
    };
    assert!(observe(None, fixture).is_err());
    for field in ["ProxyEnable", "ProxyServer", "ProxyOverride"] {
        let mut calls = 0;
        let result = observe(Some(field), |name| {
            assert_eq!(name, field, "must not touch another value");
            calls += 1;
            fixture(name)
        });
        assert_eq!(calls, 1);
        match field {
            "ProxyEnable" => assert_eq!(result.expect("enable").enable, Some(1)),
            "ProxyServer" => assert_eq!(
                result.expect("server").server.expect("set").raw,
                "127.0.0.1:18080"
            ),
            _ => assert_eq!(
                result.expect_err("unexpected type").kind(),
                io::ErrorKind::InvalidData
            ),
        }
        assert_eq!(
            observe(Some(field), |_| Err(io::ErrorKind::PermissionDenied.into()))
                .expect_err("denied field")
                .kind(),
            io::ErrorKind::PermissionDenied
        );
        assert_eq!(
            observe(Some(field), |_| Ok(None)).expect("actually absent"),
            ProxySettings::default()
        );
    }
}
