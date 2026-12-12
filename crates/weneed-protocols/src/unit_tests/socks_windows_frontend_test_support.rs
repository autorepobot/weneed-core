// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Shared deterministic socket and clock for Windows frontend boundary controls.

use std::cell::Cell;
use std::collections::VecDeque;
use std::io;
use std::rc::Rc;
use std::time::{Duration, Instant};

use weneed_reality_server_flight::CancellationToken;

use crate::SocksFrontendSocketOperation;
use crate::socks_frontend_io::FrontendSocket;
use crate::socks_handshake::{HandshakeClock, HandshakeIo};

#[derive(Clone)]
pub struct TestClock(Rc<Cell<Instant>>);

impl TestClock {
    pub fn new() -> Self {
        Self(Rc::new(Cell::new(Instant::now())))
    }

    pub fn instant(&self) -> Instant {
        self.0.get()
    }

    pub fn advance(&self, elapsed: Duration) {
        self.0.set(self.instant() + elapsed);
    }
}

impl HandshakeClock for TestClock {
    fn now(&mut self) -> Instant {
        self.instant()
    }
}

pub enum ReadStep {
    Bytes(Vec<u8>),
    Error(io::ErrorKind),
}

pub enum WriteStep {
    Count(usize),
    Error(io::ErrorKind),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Event {
    ReadTimeout(Option<Duration>),
    WriteTimeout(Option<Duration>),
    Nonblocking(bool),
    ShutdownBoth,
    Read,
    Write(Vec<u8>),
    Wait(Duration),
}

#[allow(
    clippy::struct_excessive_bools,
    reason = "Independent fault triggers and socket states form the deterministic test seam"
)]
pub struct TestSocket<'a> {
    pub clock: TestClock,
    pub cancellation: &'a CancellationToken,
    pub reads: VecDeque<ReadStep>,
    pub writes: VecDeque<WriteStep>,
    pub events: Vec<Event>,
    pub output: Vec<u8>,
    pub failures: Vec<(SocksFrontendSocketOperation, i32)>,
    pub cancel_on_error: bool,
    pub cancel_on_control_failure: bool,
    pub cancel_on_wait: bool,
    pub advance_on_write: Duration,
    pub advance_on_restore: Duration,
    pub nonblocking: bool,
    pub shutdown: bool,
    read_timeout: Option<Duration>,
    write_timeout: Option<Duration>,
}

impl<'a> TestSocket<'a> {
    pub fn new(clock: &TestClock, cancellation: &'a CancellationToken) -> Self {
        Self {
            clock: clock.clone(),
            cancellation,
            reads: VecDeque::new(),
            writes: VecDeque::new(),
            events: Vec::new(),
            output: Vec::new(),
            failures: Vec::new(),
            cancel_on_error: false,
            cancel_on_control_failure: false,
            cancel_on_wait: false,
            advance_on_write: Duration::ZERO,
            advance_on_restore: Duration::ZERO,
            nonblocking: false,
            shutdown: false,
            // Preparation must clear inherited timeouts before any actual I/O.
            read_timeout: Some(Duration::from_millis(1)),
            write_timeout: Some(Duration::from_millis(1)),
        }
    }

    pub fn waits(&self) -> Vec<Duration> {
        self.events
            .iter()
            .filter_map(|event| match event {
                Event::Wait(duration) => Some(*duration),
                _ => None,
            })
            .collect()
    }

    pub fn write_offers(&self) -> Vec<&[u8]> {
        self.events
            .iter()
            .filter_map(|event| match event {
                Event::Write(bytes) => Some(bytes.as_slice()),
                _ => None,
            })
            .collect()
    }

    pub fn read_calls(&self) -> usize {
        self.events
            .iter()
            .filter(|event| matches!(event, Event::Read))
            .count()
    }

    pub fn controls(&self) -> Vec<Event> {
        self.events
            .iter()
            .filter(|event| {
                matches!(
                    event,
                    Event::ReadTimeout(_)
                        | Event::WriteTimeout(_)
                        | Event::Nonblocking(_)
                        | Event::ShutdownBoth
                )
            })
            .cloned()
            .collect()
    }

    pub fn assert_restored(&self) {
        assert!(
            !self.nonblocking,
            "borrowed socket was not restored to blocking mode"
        );
        assert!(
            !self.shutdown,
            "normal cleanup must not shut down a restored socket"
        );
        assert_eq!(
            self.controls(),
            [
                Event::ReadTimeout(None),
                Event::WriteTimeout(None),
                Event::Nonblocking(true),
                Event::Nonblocking(false),
            ]
        );
    }

    fn control_failure(&mut self, operation: SocksFrontendSocketOperation) -> io::Result<()> {
        if let Some(index) = self
            .failures
            .iter()
            .position(|(candidate, _)| *candidate == operation)
        {
            let (_, raw) = self.failures.remove(index);
            if self.cancel_on_control_failure {
                self.cancellation.cancel();
            }
            return Err(io::Error::from_raw_os_error(raw));
        }
        Ok(())
    }

    fn assert_io_mode(&self) {
        assert!(
            self.nonblocking,
            "actual I/O must use the prepared nonblocking socket"
        );
        assert_eq!(self.read_timeout, None);
        assert_eq!(self.write_timeout, None);
        assert!(!self.shutdown);
    }

    fn scripted_error(&self, kind: io::ErrorKind) -> io::Error {
        if self.cancel_on_error {
            self.cancellation.cancel();
        }
        io::Error::from(kind)
    }
}

impl HandshakeIo for TestSocket<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.assert_io_mode();
        self.events.push(Event::Read);
        match self
            .reads
            .pop_front()
            .expect("unexpected additional frontend read")
        {
            ReadStep::Bytes(bytes) => {
                assert!(bytes.len() <= buffer.len());
                buffer[..bytes.len()].copy_from_slice(&bytes);
                Ok(bytes.len())
            }
            ReadStep::Error(kind) => Err(self.scripted_error(kind)),
        }
    }

    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.assert_io_mode();
        self.events.push(Event::Write(bytes.to_vec()));
        match self
            .writes
            .pop_front()
            .unwrap_or(WriteStep::Count(bytes.len()))
        {
            WriteStep::Count(count) => {
                assert!(count <= bytes.len());
                self.output.extend_from_slice(&bytes[..count]);
                self.clock.advance(self.advance_on_write);
                Ok(count)
            }
            WriteStep::Error(kind) => Err(self.scripted_error(kind)),
        }
    }

    fn set_read_timeout(&mut self, timeout: Option<Duration>) -> io::Result<()> {
        self.events.push(Event::ReadTimeout(timeout));
        self.control_failure(SocksFrontendSocketOperation::ClearReadTimeout)?;
        self.read_timeout = timeout;
        Ok(())
    }

    fn set_write_timeout(&mut self, timeout: Option<Duration>) -> io::Result<()> {
        self.events.push(Event::WriteTimeout(timeout));
        self.control_failure(SocksFrontendSocketOperation::ClearWriteTimeout)?;
        self.write_timeout = timeout;
        Ok(())
    }

    fn wait_slice(&mut self, duration: Duration) {
        assert!(!duration.is_zero());
        self.events.push(Event::Wait(duration));
        self.clock.advance(duration);
        if self.cancel_on_wait {
            self.cancellation.cancel();
        }
    }
}

impl FrontendSocket for TestSocket<'_> {
    fn set_nonblocking(&mut self, nonblocking: bool) -> io::Result<()> {
        self.events.push(Event::Nonblocking(nonblocking));
        if !nonblocking {
            self.clock.advance(self.advance_on_restore);
        }
        self.control_failure(if nonblocking {
            SocksFrontendSocketOperation::EnterNonblocking
        } else {
            SocksFrontendSocketOperation::RestoreBlocking
        })?;
        self.nonblocking = nonblocking;
        Ok(())
    }

    fn shutdown_both(&mut self) -> io::Result<()> {
        self.events.push(Event::ShutdownBoth);
        self.control_failure(SocksFrontendSocketOperation::ShutdownBoth)?;
        self.shutdown = true;
        Ok(())
    }
}
