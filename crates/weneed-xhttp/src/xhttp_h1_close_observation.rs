// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Opt-in, bounded in-memory timing for the H1 qualification fixture.
//!
//! The normal path allocates no trace. A caller installs one on its owned
//! synchronous client thread; explicitly inherited ACK/link workers share that
//! trace. Nothing is printed while an operation or worker is running.

use std::cell::RefCell;
use std::marker::PhantomData;
use std::rc::Rc;
use std::sync::{Arc, Mutex};
use std::time::Instant;

const MAX_EVENTS: usize = 8192;

struct Event {
    owner: usize,
    name: &'static str,
    micros: u128,
}

struct State {
    owners: Vec<String>,
    events: Vec<Event>,
    overflow: usize,
}

struct Trace {
    started: Instant,
    state: Mutex<State>,
}

#[derive(Clone)]
pub struct Context {
    trace: Arc<Trace>,
    owner: usize,
}

thread_local! {
    static CURRENT: RefCell<Option<Context>> = const { RefCell::new(None) };
}

/// An explicit diagnostic scope bound to the caller's current thread.
/// It is neither a product cancellation authority nor a worker owner.
pub struct H1CloseObservation {
    context: Context,
    previous: Option<Context>,
    _thread_bound: PhantomData<Rc<()>>,
}

fn owner_name(role: &str) -> String {
    let thread = std::thread::current();
    format!(
        "{role}:{:?}:{}",
        thread.id(),
        thread.name().unwrap_or("unnamed")
    )
    .replace(['|', '/', ';', ','], "_")
}

impl H1CloseObservation {
    /// Installs a fresh trace; all entries use this scope's monotonic origin.
    #[must_use]
    pub fn start() -> Self {
        let context = Context {
            trace: Arc::new(Trace {
                started: Instant::now(),
                state: Mutex::new(State {
                    owners: vec![owner_name("client")],
                    events: Vec::new(),
                    overflow: 0,
                }),
            }),
            owner: 0,
        };
        Self::install(context)
    }

    fn install(context: Context) -> Self {
        let previous = CURRENT.with(|current| current.replace(Some(context.clone())));
        Self {
            context,
            previous,
            _thread_bound: PhantomData,
        }
    }

    /// Records a fixture event without performing output or I/O.
    pub fn record(&self, event: &'static str) {
        self.context.record(event);
    }

    /// Serializes the bounded trace after business and joined worker completion.
    /// A nonzero overflow value means the diagnostic timeline is incomplete.
    #[must_use]
    pub fn snapshot(&self) -> String {
        let state = self
            .context
            .trace
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let owners = state
            .owners
            .iter()
            .enumerate()
            .map(|(id, name)| format!("{id}:{name}"))
            .collect::<Vec<_>>()
            .join(";");
        let events = state
            .events
            .iter()
            .map(|event| format!("{},{},{}", event.owner, event.name, event.micros))
            .collect::<Vec<_>>()
            .join(";");
        format!(
            "v1/overflow:{}/owners:{owners}/events:{events}",
            state.overflow
        )
    }
}

impl Drop for H1CloseObservation {
    fn drop(&mut self) {
        CURRENT.with(|current| {
            current.replace(self.previous.take());
        });
    }
}

impl Context {
    fn record(&self, name: &'static str) {
        let micros = self.trace.started.elapsed().as_micros();
        let mut state = self
            .trace
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.events.len() < MAX_EVENTS {
            state.events.push(Event {
                owner: self.owner,
                name,
                micros,
            });
        } else {
            state.overflow += 1;
        }
    }

    pub fn inherit(&self, role: &str) -> H1CloseObservation {
        let owner = {
            let mut state = self
                .trace
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if state.owners.len() < MAX_EVENTS {
                let owner = state.owners.len();
                state.owners.push(owner_name(role));
                owner
            } else {
                state.overflow += 1;
                usize::MAX
            }
        };
        H1CloseObservation::install(Self {
            trace: Arc::clone(&self.trace),
            owner,
        })
    }
}

#[must_use]
pub fn current() -> Option<Context> {
    CURRENT.with(|current| current.borrow().clone())
}

pub fn record(event: &'static str) {
    CURRENT.with(|current| {
        if let Some(context) = current.borrow().as_ref() {
            context.record(event);
        }
    });
}
