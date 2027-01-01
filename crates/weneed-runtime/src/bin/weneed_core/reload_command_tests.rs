// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::path::PathBuf;

use super::{
    CliReloadRequest, CoreReloadPermissions, ReloadParseOutcome, parse_reload_command_line, tokenize_reload_args,
};

#[test]
fn alternating_quotes_preserve_literal_path_characters() {
    for (args, path) in [
        (r#" "/tmp/a'b"'"c.json'"#, r#"/tmp/a'b"c.json"#),
        (r#" '/tmp/a"b'"'c.json""#, r#"/tmp/a"b'c.json"#),
        (
            " 'D:\\my dir\\'\"\u{4e2d}\"'.json'",
            "D:\\my dir\\\u{4e2d}.json",
        ),
    ] {
        // Compare the raw token before PathBuf equality can normalize separators.
        assert_eq!(
            tokenize_reload_args(args),
            Ok(vec![path.to_owned()]),
            "{args:?}"
        );
    }
}

#[test]
fn joined_path_keeps_surrounding_controls_separate() {
    assert_eq!(
        parse_reload_command_line(r#" expectedGen=7 "my "'config'".json" discardMutations signal"#),
        ReloadParseOutcome::Request(CliReloadRequest {
            path_arg: Some(PathBuf::from("my config.json")),
            expected_gen: Some(7),
            discard_mutations: true,
            is_signal_reload: true,
            permissions: CoreReloadPermissions::default(),
        })
    );
}

#[test]
fn malformed_segments_and_multiple_paths_are_rejected() {
    for args in [
        r#" """#,
        r#" ""'a'"#,
        r#" "a"''"#,
        r#" 'a'""'b'"#,
        r#" "a""b""#,
        " 'a''b'",
        r#" "a"'b"#,
        r#" "a"'b'c"#,
        r#" a"b"#,
        r#" "a" 'b'"#,
        r#" "a"'b' other.json"#,
    ] {
        assert_eq!(
            parse_reload_command_line(args),
            ReloadParseOutcome::Malformed,
            "{args:?}"
        );
    }
}

#[test]
fn single_segment_quotes_preserve_control_arguments() {
    assert_eq!(
        parse_reload_command_line(r#" "signal""#),
        ReloadParseOutcome::Request(CliReloadRequest::signal_default())
    );
    assert_eq!(
        parse_reload_command_line(r#" "next.json" 'expectedGen=7' "discardMutations""#),
        ReloadParseOutcome::Request(CliReloadRequest {
            path_arg: Some(PathBuf::from("next.json")),
            expected_gen: Some(7),
            discard_mutations: true,
            is_signal_reload: false,
            permissions: CoreReloadPermissions::default(),
        })
    );
    assert_eq!(
        parse_reload_command_line(r#" "expectedGen=my'file.json""#),
        ReloadParseOutcome::InvalidExpectedGen
    );
}

#[test]
fn joined_segments_cannot_form_reload_controls() {
    for args in [
        r#" "--allow-"'interruption'"#,
        r#" '--allow-'"without-recovery""#,
        r#" "sig"'nal'"#,
        r#" 'discard'"Mutations""#,
        r#" "expectedGen="'7'"#,
        r#" "expectedGen=a'b"'"c.json'"#,
    ] {
        assert_eq!(
            parse_reload_command_line(args),
            ReloadParseOutcome::Malformed,
            "{args:?}"
        );
    }
}

#[test]
fn reload_grants_are_exact_independent_and_per_command() {
    for (args, interrupt, extra) in [
        ("", false, false),
        ("signal", false, false),
        ("--allow-interruption", true, false),
        ("--allow-without-recovery", false, true),
        ("signal --allow-interruption", true, false),
        ("--allow-without-recovery next.json --allow-interruption", true, true),
        ("--allow-interruption --allow-without-recovery expectedGen=8", true, true),
        ("signal", false, false),
        ("", false, false),
    ] {
        let ReloadParseOutcome::Request(request) = parse_reload_command_line(args) else {
            panic!("invalid command: {args}");
        };
        assert_eq!(request.permissions.allow_interruption, interrupt, "{args}");
        assert_eq!(request.permissions.allow_without_recovery, extra, "{args}");
        assert_eq!(request.is_default_signal_reload(), args == "signal");
        assert!(!request.discard_mutations);
        assert_eq!(request.expected_gen, args.contains("expectedGen=8").then_some(8));
    }
    for args in [
        "--allow-interruption --allow-interruption",
        "--allow-without-recovery --allow-without-recovery",
        "--allow-interruption=false",
        "--allow-without-recovery=true",
    ] {
        assert_eq!(parse_reload_command_line(args), ReloadParseOutcome::Malformed);
    }
}

#[test]
fn paths_resembling_reload_controls_stay_literal() {
    for (args, path) in [
        (r#" "signal"'.json'"#, "signal.json"),
        (r#" 'discardMutations'".json""#, "discardMutations.json"),
        (" ./signal", "./signal"),
        (" ./--allow-interruption", "./--allow-interruption"),
        (" ./--allow-without-recovery", "./--allow-without-recovery"),
        (" ./discardMutations", "./discardMutations"),
        (" ./expectedGen=7", "./expectedGen=7"),
        (
            r#" "./expectedGen=a'b"'"c.json'"#,
            r#"./expectedGen=a'b"c.json"#,
        ),
    ] {
        assert_eq!(
            parse_reload_command_line(args),
            ReloadParseOutcome::Request(CliReloadRequest {
                path_arg: Some(PathBuf::from(path)),
                expected_gen: None,
                discard_mutations: false,
                is_signal_reload: false,
                permissions: CoreReloadPermissions::default(),
            }),
            "{args:?}"
        );
    }
}
