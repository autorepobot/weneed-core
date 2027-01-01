// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Pair the plan before setup. Only confirmed commands transfer their
//! inverse to the lease. Device destruction always belongs to the owner.

use std::io::{self, Write};
use std::process::{Command, Stdio};
use std::time::Instant;

use super::{FreeBsdPlannedCommand, FreeBsdTeardownPhase};
use crate::tun_hooks::{SystemTunRollback, SystemTunRollbackOutcome};

pub(super) type SetupCommand = (String, Vec<String>, Option<String>);

/// Only the historical capture-FIB default, loopback and split-default
/// entries permit pre-cleaning. Escape routes are never pre-cleaned.
pub(super) fn stale_capture_route(command: &SetupCommand, capture: &str) -> Option<Vec<String>> {
    let (program, args, _) = command;
    let [fib, route, quiet, action, tail @ ..] = args.as_slice() else {
        return None;
    };
    if program != "/usr/sbin/setfib"
        || fib != capture
        || route != "/sbin/route"
        || quiet != "-q"
        || action != "add"
    {
        return None;
    }
    let v6 = tail.first().is_some_and(|arg| arg == "-inet6");
    let family = usize::from(v6);
    let target = &tail[family..];
    let length = match target {
        [kind, ..] if kind == "default" => 1,
        [kind, host, ..] if kind == "-host" && host == if v6 { "::1" } else { "127.0.0.1" } => 2,
        [kind, network, ..]
            if kind == "-net"
                && matches!(
                    (v6, network.as_str()),
                    (true, "::/1" | "8000::/1") | (false, "0.0.0.0/1" | "128.0.0.0/1")
                ) =>
        {
            2
        }
        _ => return None,
    };
    let mut delete = args[..3].to_vec();
    delete.push("delete".to_owned());
    delete.extend_from_slice(&tail[..family + length]);
    Some(delete)
}

fn invalid_pairing() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "FreeBSD TUN rollback does not match the setup plan or device ownership",
    )
}

pub(super) fn bind(
    setup: &[SetupCommand],
    teardown: Vec<FreeBsdPlannedCommand>,
    owned: bool,
) -> io::Result<Vec<Option<FreeBsdPlannedCommand>>> {
    let mut paired = vec![None; setup.len()];
    let mut release = false;
    for step in teardown {
        if step.phase == FreeBsdTeardownPhase::CloseFdAndDestroyInterface {
            if release || step.setup_index.is_some() {
                return Err(invalid_pairing());
            }
            release = true;
            continue;
        }
        let index = step.setup_index.ok_or_else(invalid_pairing)?;
        let (program, _, _) = setup.get(index).ok_or_else(invalid_pairing)?;
        if step.program != *program || paired[index].is_some() {
            return Err(invalid_pairing());
        }
        paired[index] = Some(step);
    }
    if release != owned {
        return Err(invalid_pairing());
    }
    Ok(paired)
}

enum CommandOutcome {
    NotStarted(io::Error),
    Unconfirmed(io::Error),
    // A successful exit can follow a failed input write. Preserve that
    // first error while rolling back the state the child did acknowledge.
    Acknowledged(io::Result<()>),
}

impl CommandOutcome {
    fn result(self) -> io::Result<()> {
        match self {
            Self::NotStarted(error) | Self::Unconfirmed(error) => Err(error),
            Self::Acknowledged(input) => input,
        }
    }

    fn record(
        self,
        undo: Option<FreeBsdPlannedCommand>,
        applied: &mut Vec<FreeBsdPlannedCommand>,
    ) -> io::Result<()> {
        let Some(undo) = undo else {
            return self.result();
        };
        match self {
            Self::NotStarted(error) => Err(error),
            Self::Acknowledged(input) => {
                applied.push(undo);
                input
            }
            Self::Unconfirmed(error) => {
                // An unsuccessful add can mean an existing foreign route.
                // A publisher can also fail after writing partial state.
                // Neither admits blind deletion or a clean rollback receipt.
                let cleanup = io::Error::other(format!(
                    "unconfirmed FreeBSD setup for {:?}, inverse withheld",
                    undo.phase
                ));
                Err(SystemTunRollback {
                    started_at: Instant::now(),
                    outcome: SystemTunRollbackOutcome::Incomplete,
                }
                .attach(error, Some(cleanup)))
            }
        }
    }
}

fn invoke(program: &str, args: &[String], stdin: Option<&str>) -> CommandOutcome {
    let mut cmd = Command::new(program);
    cmd.args(args);
    if stdin.is_some() {
        cmd.stdin(Stdio::piped());
    }
    let mut child = match cmd.stdout(Stdio::null()).stderr(Stdio::piped()).spawn() {
        Ok(child) => child,
        Err(error) => return CommandOutcome::NotStarted(error),
    };
    let input = match stdin {
        Some(data) => child
            .stdin
            .take()
            .ok_or_else(|| io::Error::other("FreeBSD setup stdin pipe unavailable"))
            .and_then(|mut pipe| pipe.write_all(data.as_bytes())),
        None => Ok(()),
    };
    // Close stdin and reap the child even when a write failed. Releasing
    // the device while its setup process is still running is unsafe.
    let failure = match child.wait_with_output() {
        Ok(out) if out.status.success() => return CommandOutcome::Acknowledged(input),
        Ok(out) => io::Error::other(format!(
            "{program} {} failed ({:?}): {}",
            args.join(" "),
            out.status.code(),
            String::from_utf8_lossy(&out.stderr).trim()
        )),
        Err(error) => error,
    };
    CommandOutcome::Unconfirmed(match input {
        Ok(()) => failure,
        Err(error) => io::Error::new(error.kind(), format!("{error} ({failure})")),
    })
}

pub(super) fn run(program: &str, args: &[String], stdin: Option<&str>) -> io::Result<()> {
    invoke(program, args, stdin).result()
}

pub(super) fn apply(
    command: &SetupCommand,
    undo: Option<FreeBsdPlannedCommand>,
    applied: &mut Vec<FreeBsdPlannedCommand>,
) -> io::Result<()> {
    invoke(&command.0, &command.1, command.2.as_deref()).record(undo, applied)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tun_hooks::{SystemTunShutdownError, SystemTunStartError, SystemTunStartFailure};

    fn undo(phase: FreeBsdTeardownPhase, index: Option<usize>) -> FreeBsdPlannedCommand {
        FreeBsdPlannedCommand {
            setup_index: index,
            phase,
            program: match phase {
                FreeBsdTeardownPhase::RemoveDns => "/sbin/resolvconf",
                FreeBsdTeardownPhase::CloseFdAndDestroyInterface => "/sbin/ifconfig",
                _ => "/usr/sbin/setfib",
            }
            .to_owned(),
            args: Vec::new(),
            stdin: None,
        }
    }

    #[test]
    fn preclean_remains_limited_to_stale_capture_targets() {
        for (tail, expected) in [
            ("default 192.0.2.1", Some("default")),
            ("-inet6 default fe80::1", Some("-inet6 default")),
            ("-host 127.0.0.1 -iface lo0", Some("-host 127.0.0.1")),
            ("-inet6 -host ::1 -iface lo0", Some("-inet6 -host ::1")),
            ("-net 128.0.0.0/1 -interface tun7", Some("-net 128.0.0.0/1")),
            ("-inet6 -net ::/1 ::1 -blackhole", Some("-inet6 -net ::/1")),
            ("-net 192.0.2.0/24 -interface tun7", None),
            ("-inet6 -host 127.0.0.1", None),
            ("-net ::/1", None),
            ("-inet6", None),
        ] {
            let args = format!("2 /sbin/route -q add {tail}")
                .split_whitespace()
                .map(str::to_owned)
                .collect();
            let step = ("/usr/sbin/setfib".to_owned(), args, None);
            assert!(stale_capture_route(&step, "0").is_none());
            assert_eq!(
                stale_capture_route(&step, "2").map(|args| args.join(" ")),
                expected.map(|target| format!("2 /sbin/route -q delete {target}"))
            );
        }
    }

    #[test]
    fn planning_does_not_arm_unstarted_dns_or_routes() {
        use FreeBsdTeardownPhase::{
            CloseFdAndDestroyInterface, DeleteCaptureRoutesWhileTunOpen, DeleteOwnedEscapeRoutes,
            RemoveDns,
        };
        let setup = [
            "/sbin/ifconfig",
            "/sbin/resolvconf",
            "/usr/sbin/setfib",
            "/usr/sbin/setfib",
            "/usr/sbin/setfib",
        ]
        .map(|program| (program.to_owned(), Vec::new(), None));
        let teardown = vec![
            undo(RemoveDns, Some(1)),
            undo(DeleteCaptureRoutesWhileTunOpen, Some(2)),
            undo(DeleteOwnedEscapeRoutes, Some(3)),
            undo(CloseFdAndDestroyInterface, None),
            undo(DeleteCaptureRoutesWhileTunOpen, Some(4)),
        ];
        for stop in 0..=setup.len() {
            let mut recorded = Vec::new();
            let paired = bind(&setup, teardown.clone(), true).expect("valid plan");
            for (index, step) in paired.into_iter().enumerate() {
                if index == stop {
                    let error = CommandOutcome::NotStarted(io::ErrorKind::NotFound.into())
                        .record(step, &mut recorded)
                        .expect_err("spawn failed");
                    assert_eq!(error.kind(), io::ErrorKind::NotFound);
                    assert!(SystemTunRollback::from_start_error(&error).is_none());
                    break;
                }
                CommandOutcome::Acknowledged(Ok(()))
                    .record(step, &mut recorded)
                    .expect("command acknowledged");
            }
            let expected = teardown
                .iter()
                .filter(|step| step.setup_index.is_some_and(|i| i < stop))
                .cloned()
                .collect::<Vec<_>>();
            assert_eq!(recorded, expected, "setup stopped at {stop}");
        }
        assert!(bind(&setup, teardown, false).is_err());
    }

    #[test]
    fn unknown_command_result_never_authorizes_deletion_or_recovery() {
        use FreeBsdTeardownPhase::{
            DeleteCaptureRoutesWhileTunOpen, DeleteOwnedEscapeRoutes, RemoveDns,
        };
        for phase in [
            RemoveDns,
            DeleteCaptureRoutesWhileTunOpen,
            DeleteOwnedEscapeRoutes,
        ] {
            let mut recorded = vec![undo(RemoveDns, Some(0))];
            let error = CommandOutcome::Unconfirmed(io::ErrorKind::AlreadyExists.into())
                .record(Some(undo(phase, Some(1))), &mut recorded)
                .expect_err("unconfirmed add");
            assert_eq!(recorded, [undo(RemoveDns, Some(0))]);
            let failure = SystemTunStartFailure::roll_back_io(&error, false, || Ok(()));
            assert_eq!(
                failure.cause,
                SystemTunStartError::Io {
                    kind: io::ErrorKind::AlreadyExists
                }
            );
            assert_eq!(
                failure.rollback.expect("rollback").outcome,
                SystemTunRollbackOutcome::Incomplete
            );
        }
    }

    #[test]
    fn acknowledged_input_failure_arms_cleanup_and_keeps_the_write_error() {
        let mut recorded = Vec::new();
        let dns = undo(FreeBsdTeardownPhase::RemoveDns, Some(0));
        let error = CommandOutcome::Acknowledged(Err(io::ErrorKind::BrokenPipe.into()))
            .record(Some(dns.clone()), &mut recorded)
            .expect_err("short input");
        assert_eq!(recorded, [dns]);
        let failure =
            SystemTunStartFailure::roll_back_io(&error, false, || Err(SystemTunShutdownError));
        assert_eq!(
            failure.cause,
            SystemTunStartError::Io {
                kind: io::ErrorKind::BrokenPipe
            }
        );
        assert_eq!(
            failure.rollback.expect("rollback").outcome,
            SystemTunRollbackOutcome::Incomplete
        );
    }

    #[test]
    fn inconsistent_plans_are_rejected_before_setup() {
        use FreeBsdTeardownPhase::{
            CloseFdAndDestroyInterface, DeleteOwnedEscapeRoutes, RemoveDns,
        };
        let setup = [("/sbin/resolvconf".to_owned(), Vec::new(), None)];
        let dns = undo(RemoveDns, Some(0));
        let close = undo(CloseFdAndDestroyInterface, None);
        assert!(bind(&setup, vec![dns.clone()], false).is_ok());
        assert!(bind(&setup, vec![dns.clone(), dns.clone()], false).is_err());
        assert!(bind(&setup, vec![dns], true).is_err());
        assert!(bind(&setup, vec![undo(RemoveDns, None)], false).is_err());
        assert!(bind(&setup, vec![undo(RemoveDns, Some(1))], false).is_err());
        assert!(bind(&setup, vec![undo(DeleteOwnedEscapeRoutes, Some(0))], false).is_err());
        assert!(bind(&setup, vec![close.clone(), close], true).is_err());
        assert!(
            bind(
                &setup,
                vec![undo(CloseFdAndDestroyInterface, Some(0))],
                true
            )
            .is_err()
        );
    }
}
