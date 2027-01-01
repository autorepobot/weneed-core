// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! A service can have a protected endpoint, another restorable endpoint,
//! and unmanaged properties in one dictionary.
use super::publication::{Intent, Store, Update, publish};
use super::{Changes, Edit as Receipt, Value, rollback_target};
use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::io::{self, Result};
use std::sync::atomic::{AtomicBool, Ordering};

type Image = BTreeMap<String, Value>;

fn proxy(host: &str, port: i32) -> Value {
    Value::Endpoint(Some(1), Some(host.into()), Some(port))
}

fn image(host: &str, port: i32) -> Image {
    Image::from([
        ("HTTP".into(), proxy(host, port)),
        ("HTTPS".into(), proxy(host, port)),
        (
            "ExceptionsList".into(),
            Value::Bypass(Some(vec![host.into()])),
        ),
        ("PAC".into(), Value::Endpoint(Some(0), None, None)),
    ])
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Edit {
    Unrelated,
    Address,
    Authenticated,
}

struct Session {
    state: RefCell<BTreeMap<String, Image>>,
    commits: Cell<usize>,
    applications: Cell<usize>,
    change: Edit,
    handoff: Option<(Changes, AtomicBool)>,
}

impl Store for Session {
    type Image = Image;
    type Group = Value;

    fn group(record: &Image, key: &str) -> Result<Value> {
        if key == "HTTP" && record.contains_key("HTTPUser") {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "authenticated group",
            ));
        }
        record
            .get(key)
            .cloned()
            .ok_or_else(|| io::ErrorKind::InvalidData.into())
    }

    fn merge(record: &Image, values: &[(&str, Value)]) -> Result<Image> {
        let mut copy = record.clone();
        for &(key, ref value) in values {
            copy.insert(key.to_owned(), value.clone());
        }
        Ok(copy)
    }

    fn rollback_target(&self, id: &str, group: &'static str, before: Value) -> Value {
        rollback_target(
            self.handoff.as_ref().map(|(p, s)| (p, s)),
            id,
            group,
            before,
        )
    }

    fn current(&self, id: &str) -> Result<Image> {
        self.state
            .borrow()
            .get(id)
            .cloned()
            .ok_or_else(|| io::ErrorKind::NotFound.into())
    }

    fn stage(&self, id: &str, record: &Image) -> Result<()> {
        self.state.borrow_mut().insert(id.into(), record.clone());
        Ok(())
    }

    fn commit(&self) -> Result<()> {
        self.commits.set(self.commits.get() + 1);
        if self.commits.get() == 1 {
            let mut services = self.state.borrow_mut();
            let a = services.get_mut("a").expect("first service");
            a.insert("PAC".into(), Value::Endpoint(Some(1), None, None));
            if let Some((_, stopped)) = &self.handoff {
                stopped.store(true, Ordering::Release);
                return Err(io::Error::other("commit error during stop"));
            }
            match self.change {
                Edit::Unrelated => {}
                Edit::Address => {
                    a.insert("HTTP".into(), proxy("external", 18080));
                }
                Edit::Authenticated => {
                    a.insert("HTTPUser".into(), Value::Bypass(None));
                }
            }
        }
        Ok(())
    }

    fn synchronize(&self) {}
    fn apply(&self) -> Result<()> {
        self.applications.set(self.applications.get() + 1);
        Ok(())
    }
}

#[test]
fn a_new_pac_setting_is_ignored_but_edited_and_authenticated_groups_remain_untouched() {
    for change in [Edit::Unrelated, Edit::Address, Edit::Authenticated] {
        let store = Session {
            state: RefCell::new(BTreeMap::new()),
            change,
            handoff: None,
            commits: Cell::new(0),
            applications: Cell::new(0),
        };
        let original = image("prior", 3128);
        let desired = image("localhost", 18080);
        let mut updates = Vec::new();
        for id in ["a", "b"] {
            store.stage(id, &desired).expect("stage proxy");
            updates.push(Update {
                id: id.into(),
                before: original.clone(),
                requested: desired.clone(),
                groups: vec!["HTTP", "HTTPS", "ExceptionsList"],
            });
        }
        let result = publish(&store, updates, Intent::Install);
        let mut expected = if change == Edit::Unrelated {
            desired.clone()
        } else {
            original.clone()
        };
        expected.insert("PAC".into(), Value::Endpoint(Some(1), None, None));
        match change {
            Edit::Unrelated => result.expect("unowned data must not abort the install"),
            Edit::Address => {
                let message = result.expect_err("external edit conflicts").to_string();
                assert!(
                    message.contains("HTTP:") && message.contains("changed before rollback"),
                    "{message}"
                );
                expected.insert("HTTP".into(), proxy("external", 18080));
            }
            Edit::Authenticated => {
                let message = result.expect_err("credential change").to_string();
                assert!(message.contains("HTTP: authenticated group"), "{message}");
                expected.insert("HTTP".into(), proxy("localhost", 18080));
                expected.insert("HTTPUser".into(), Value::Bypass(None));
            }
        }
        assert_eq!(store.current("a").expect("service a"), expected);
        assert_eq!(
            store.current("b").expect("service b"),
            if change == Edit::Unrelated {
                desired
            } else {
                original
            }
        );
        assert_eq!(
            store.commits.get(),
            if change == Edit::Unrelated { 1 } else { 2 }
        );
        assert_eq!(store.applications.get(), 1);
    }
}

#[test]
fn stop_during_publication_compensates_only_matching_groups_to_the_user_baseline() {
    let mut previous = Changes::default();
    for group in ["HTTP", "HTTPS"] {
        previous.edits.insert(
            ("a".into(), group),
            Receipt {
                before: proxy("user", 3128),
                written: proxy("old", 18080),
            },
        );
    }
    let mut before = image("old", 18080);
    before.insert("HTTPS".into(), proxy("manual", 9200));
    let requested = image("new", 18081);
    let expected = Image::from([
        ("HTTP".into(), proxy("user", 3128)),
        ("HTTPS".into(), proxy("manual", 9200)),
        ("ExceptionsList".into(), before["ExceptionsList"].clone()),
        ("PAC".into(), Value::Endpoint(Some(1), None, None)),
    ]);
    let store = Session {
        state: RefCell::new(BTreeMap::new()),
        change: Edit::Unrelated,
        handoff: Some((previous, AtomicBool::new(false))),
        commits: Cell::new(0),
        applications: Cell::new(0),
    };
    store.stage("a", &requested).expect("candidate");
    let updates = vec![Update {
        id: "a".into(),
        before,
        requested,
        groups: vec!["HTTP", "HTTPS", "ExceptionsList"],
    }];
    let error = publish(&store, updates, Intent::Install).expect_err("interrupted");
    assert_eq!(error.to_string(), "commit error during stop");
    assert_eq!(store.current("a").expect("recovery"), expected);
    assert_eq!((store.commits.get(), store.applications.get()), (2, 1));
}
