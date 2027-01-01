// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! In-memory configuration session. The production publication path controls
//! the disk boundary, live notification, verification and conditional rollback.

use super::publication::{Intent, Store, Update, publish};
use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::io::{self, Result};

type Table = BTreeMap<String, &'static str>;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Failure {
    NoCommit,
    AfterCommit,
    AfterApply,
    ChangedDisk,
    DenyCompensation,
    StopInsideRead,
    StopInsideCommit,
}

struct Session {
    staged: RefCell<Table>,
    disk: RefCell<Table>,
    live: RefCell<Table>,
    failure: Failure,
    commits: Cell<usize>,
    applications: Cell<usize>,
    stopped: Cell<bool>,
    confirmed: RefCell<Vec<String>>,
    released: RefCell<Vec<String>>,
}

impl Session {
    fn prepare(ids: &[&str], failure: Failure) -> (Self, Vec<Update<&'static str>>) {
        let original: Table = ids.iter().map(|id| ((*id).to_owned(), "before")).collect();
        let staged = ids
            .iter()
            .map(|id| ((*id).to_owned(), "requested"))
            .collect();
        let updates = ids
            .iter()
            .map(|id| Update {
                id: (*id).to_owned(),
                before: "before",
                requested: "requested",
                groups: vec!["HTTP"],
            })
            .collect();
        (
            Self {
                staged: RefCell::new(staged),
                disk: RefCell::new(original.clone()),
                live: RefCell::new(original),
                failure,
                commits: Cell::new(0),
                applications: Cell::new(0),
                stopped: Cell::new(false),
                confirmed: RefCell::default(),
                released: RefCell::default(),
            },
            updates,
        )
    }

    fn observed(&self, id: &str) -> (&'static str, &'static str) {
        (self.disk.borrow()[id], self.live.borrow()[id])
    }
}

impl Store for Session {
    type Image = &'static str;
    type Group = &'static str;

    fn group(image: &Self::Image, name: &str) -> Result<Self::Group> {
        assert_eq!(name, "HTTP");
        Ok(*image)
    }

    fn merge(_: &Self::Image, edits: &[(&str, Self::Group)]) -> Result<Self::Image> {
        assert_eq!(edits.len(), 1);
        Ok(edits[0].1)
    }

    fn retiring(&self) -> bool {
        self.stopped.get()
    }

    fn confirmed(&self, id: &str, _: &'static str) {
        self.confirmed.borrow_mut().push(id.to_owned());
    }

    fn released(&self, id: &str, _: &'static str) {
        self.released.borrow_mut().push(id.to_owned());
    }

    fn rollback_target(&self, _id: &str, _: &'static str, before: Self::Group) -> Self::Group {
        if self.retiring() && before == "requested" {
            "user"
        } else {
            before
        }
    }

    fn current(&self, id: &str) -> Result<Self::Image> {
        if self.failure == Failure::StopInsideRead {
            self.stopped.set(true);
        }
        self.staged
            .borrow()
            .get(id)
            .copied()
            .ok_or_else(|| io::ErrorKind::NotFound.into())
    }

    fn stage(&self, id: &str, image: &Self::Image) -> Result<()> {
        if self.failure == Failure::DenyCompensation && id == "a" {
            return Err(io::Error::other("restore denied"));
        }
        self.staged.borrow_mut().insert(id.to_owned(), image);
        Ok(())
    }

    fn commit(&self) -> Result<()> {
        let first = self.commits.get() == 0;
        self.commits.set(self.commits.get() + 1);
        if first && self.failure == Failure::NoCommit {
            return Err(io::Error::other("commit"));
        }
        self.disk.replace(self.staged.borrow().clone());
        if self.failure == Failure::StopInsideCommit {
            self.stopped.set(true);
        }
        if first && self.failure == Failure::ChangedDisk {
            self.disk.borrow_mut().insert("a".into(), "external");
        }
        if first && self.failure == Failure::AfterCommit {
            return Err(io::Error::other("commit"));
        }
        Ok(())
    }

    fn synchronize(&self) {
        self.staged.replace(self.disk.borrow().clone());
    }

    fn apply(&self) -> Result<()> {
        let first = self.applications.get() == 0;
        self.applications.set(self.applications.get() + 1);
        self.live.replace(self.disk.borrow().clone());
        if first
            && matches!(
                self.failure,
                Failure::AfterApply | Failure::DenyCompensation
            )
        {
            return Err(io::Error::other("apply"));
        }
        Ok(())
    }
}

pub(super) fn failed_publish(phase: &str) -> Result<()> {
    let point = if phase == "commit" {
        Failure::AfterCommit
    } else {
        Failure::AfterApply
    };
    let (session, updates) = Session::prepare(&["a"], point);
    let result = publish(&session, updates, Intent::Install);
    assert_eq!(session.commits.get(), 2);
    assert_eq!(session.observed("a"), ("before", "before"));
    result
}

#[test]
fn synchronized_native_release_keeps_the_successful_prefix_after_a_later_error() {
    let (session, updates) = Session::prepare(&["b", "a"], Failure::ChangedDisk);
    assert!(publish(&session, updates, Intent::Release).is_err());
    assert_eq!(*session.released.borrow(), ["b"]);
    let (unpublished, updates) = Session::prepare(&["a"], Failure::NoCommit);
    assert!(publish(&unpublished, updates, Intent::Release).is_err());
    assert_eq!(*unpublished.released.borrow(), Vec::<String>::new());
}

#[test]
fn a_stop_during_native_inverse_prevents_a_retired_notification() {
    for point in [Failure::StopInsideRead, Failure::StopInsideCommit] {
        let (session, updates) = Session::prepare(&["a"], point);
        publish(&session, updates, Intent::Release).expect("terminal release");
        assert_eq!(session.observed("a"), ("user", "user"));
        assert_eq!(session.applications.get(), 1);
        assert_eq!(
            session.commits.get(),
            if point == Failure::StopInsideRead {
                1
            } else {
                2
            }
        );
    }
}

#[test]
fn only_synchronized_matching_native_writes_supply_recovery_evidence() {
    let (session, updates) = Session::prepare(&["a", "b"], Failure::DenyCompensation);
    assert!(publish(&session, updates, Intent::Install).is_err());
    assert!(session.confirmed.borrow().iter().any(|id| id == "a"));
    let (uncommitted, updates) = Session::prepare(&["a"], Failure::NoCommit);
    assert!(publish(&uncommitted, updates, Intent::Install).is_err());
    assert_eq!(*uncommitted.confirmed.borrow(), Vec::<String>::new());
    let (external, updates) = Session::prepare(&["a", "b"], Failure::ChangedDisk);
    assert!(publish(&external, updates, Intent::Install).is_err());
    assert!(!external.confirmed.borrow().iter().any(|id| id == "a"));
}

#[test]
fn commit_and_apply_failures_both_restore_the_previous_value() {
    for phase in ["commit", "apply"] {
        assert_eq!(
            failed_publish(phase)
                .expect_err("publication failed")
                .to_string(),
            phase
        );
    }
}

#[test]
fn failed_refresh_after_shutdown_must_not_reinstall_the_retiring_proxy() {
    let (session, updates) = Session::prepare(&["a"], Failure::AfterApply);
    let failure = publish(&session, updates, Intent::Release).expect_err("failed notification");
    assert_eq!(failure.to_string(), "apply");
    assert_eq!(session.observed("a"), ("requested", "requested"));
    assert_eq!((session.commits.get(), session.applications.get()), (1, 1));
}

#[test]
fn compensation_errors_preserve_both_causes_and_restore_other_services() {
    let (session, updates) = Session::prepare(&["a", "b"], Failure::DenyCompensation);
    let failure = publish(&session, updates, Intent::Install).expect_err("partial rollback");
    assert_eq!(
        failure.to_string(),
        "apply; macOS proxy rollback failed: restore denied"
    );
    assert_eq!(session.observed("a"), ("requested", "requested"));
    assert_eq!(session.observed("b"), ("before", "before"));
}

#[test]
fn post_commit_readback_protects_an_external_edit_and_recovers_another_service() {
    let (session, updates) = Session::prepare(&["a", "b"], Failure::ChangedDisk);
    let failure = publish(&session, updates, Intent::Install).expect_err("mismatched disk");
    let message = failure.to_string();
    assert!(
        message.contains("verification mismatch") && message.contains("changed before rollback"),
        "{message}"
    );
    assert_eq!(session.observed("a"), ("external", "external"));
    assert_eq!(session.observed("b"), ("before", "before"));
    assert_eq!(session.applications.get(), 1);
}

#[test]
fn invalid_staging_and_a_failed_initial_commit_do_not_publish() {
    let (session, updates) = Session::prepare(&["a"], Failure::NoCommit);
    session.staged.borrow_mut().insert("a".into(), "unexpected");
    assert!(publish(&session, updates, Intent::Install).is_err());
    assert_eq!((session.commits.get(), session.applications.get()), (0, 0));
    let (session, updates) = Session::prepare(&["a"], Failure::NoCommit);
    assert!(publish(&session, updates, Intent::Install).is_err());
    assert_eq!((session.commits.get(), session.applications.get()), (1, 0));
    assert_eq!(session.observed("a"), ("before", "before"));
}

#[test]
fn unrelated_service_edit_cannot_strand_owned_groups() {
    type Fields = [&'static str; 4];
    const BEFORE: Fields = ["user-http", "user-https", "user-bypass", "off"];
    const REQUESTED: Fields = ["http", "https", "bypass", "off"];
    fn index(name: &str) -> usize {
        ["HTTP", "HTTPS", "ExceptionsList"]
            .iter()
            .position(|k| *k == name)
            .expect("known group")
    }
    struct Memory(RefCell<Fields>);
    impl Store for Memory {
        type Image = Fields;
        type Group = &'static str;
        fn group(image: &Fields, name: &str) -> Result<Self::Group> {
            Ok(image[index(name)])
        }
        fn merge(image: &Fields, edits: &[(&str, Self::Group)]) -> Result<Fields> {
            let mut merged = *image;
            for &(name, value) in edits {
                merged[index(name)] = value;
            }
            Ok(merged)
        }
        fn current(&self, _: &str) -> Result<Fields> {
            Ok(*self.0.borrow())
        }
        fn stage(&self, _: &str, image: &Fields) -> Result<()> {
            self.0.replace(*image);
            Ok(())
        }
        fn commit(&self) -> Result<()> {
            self.0.borrow_mut()[3] = "on";
            Ok(())
        }
        fn synchronize(&self) {}
        fn apply(&self) -> Result<()> {
            Err(io::Error::other("notification failed"))
        }
    }
    let memory = Memory(RefCell::new(REQUESTED));
    let updates = vec![Update {
        id: "a".into(),
        before: BEFORE,
        requested: REQUESTED,
        groups: vec!["HTTP", "HTTPS", "ExceptionsList"],
    }];
    assert!(publish(&memory, updates, Intent::Install).is_err());
    assert_eq!(
        *memory.0.borrow(),
        ["user-http", "user-https", "user-bypass", "on"]
    );
}
