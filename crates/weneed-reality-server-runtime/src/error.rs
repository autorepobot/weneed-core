// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::error::Error;
use std::fmt;
use std::io;

use weneed_reality_server_flight::FlightError;
use weneed_reality_server::{ClientHelloError, RealityServerAuthError, ShapeAdapterError};

use crate::FlightPhase;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DeadlineError {
    Cancelled { phase: FlightPhase },
    TotalExpired { phase: FlightPhase },
    PhaseExpired { phase: FlightPhase },
}

impl fmt::Display for DeadlineError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Cancelled { phase } => write!(formatter, "{phase} was cancelled"),
            Self::TotalExpired { phase } => {
                write!(
                    formatter,
                    "total Reality flight deadline expired during {phase}"
                )
            }
            Self::PhaseExpired { phase } => write!(formatter, "{phase} deadline expired"),
        }
    }
}

impl Error for DeadlineError {}

#[derive(Debug)]
pub enum RuntimeError {
    InvalidPolicy(&'static str),
    Deadline(DeadlineError),
    Io {
        operation: &'static str,
        source: io::Error,
    },
    ClientHello(ClientHelloError),
    Authentication(RealityServerAuthError),
    TargetFlight(FlightError),
    TargetShape(ShapeAdapterError),
    Rustls(rustls::Error),
    InvalidTargetShape(&'static str),
    UnexpectedEof(&'static str),
    RelayThreadPanicked(&'static str),
    SystemClockBeforeUnixEpoch,
}

impl RuntimeError {
    pub(crate) fn io(operation: &'static str, source: io::Error) -> Self {
        Self::Io { operation, source }
    }
}

impl fmt::Display for RuntimeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPolicy(reason) => write!(formatter, "invalid runtime policy: {reason}"),
            Self::Deadline(error) => error.fmt(formatter),
            Self::Io { operation, source } => write!(formatter, "{operation}: {source}"),
            Self::ClientHello(error) => write!(formatter, "ClientHello capture failed: {error}"),
            Self::Authentication(error) => {
                write!(formatter, "Reality authentication failed locally: {error}")
            }
            Self::TargetFlight(error) => write!(formatter, "target flight failed: {error}"),
            Self::TargetShape(error) => error.fmt(formatter),
            Self::Rustls(error) => write!(formatter, "Rustls failed: {error}"),
            Self::InvalidTargetShape(reason) => {
                write!(formatter, "target flight cannot shape Reality: {reason}")
            }
            Self::UnexpectedEof(context) => write!(formatter, "unexpected EOF during {context}"),
            Self::RelayThreadPanicked(direction) => {
                write!(formatter, "{direction} thread panicked")
            }
            Self::SystemClockBeforeUnixEpoch => {
                formatter.write_str("system clock is before the Unix epoch")
            }
        }
    }
}

impl Error for RuntimeError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Deadline(error) => Some(error),
            Self::Io { source, .. } => Some(source),
            Self::ClientHello(error) => Some(error),
            Self::Authentication(error) => Some(error),
            Self::TargetFlight(error) => Some(error),
            Self::TargetShape(error) => Some(error),
            Self::Rustls(error) => Some(error),
            Self::InvalidPolicy(_)
            | Self::InvalidTargetShape(_)
            | Self::UnexpectedEof(_)
            | Self::RelayThreadPanicked(_)
            | Self::SystemClockBeforeUnixEpoch => None,
        }
    }
}

impl From<ClientHelloError> for RuntimeError {
    fn from(error: ClientHelloError) -> Self {
        Self::ClientHello(error)
    }
}

impl From<RealityServerAuthError> for RuntimeError {
    fn from(error: RealityServerAuthError) -> Self {
        Self::Authentication(error)
    }
}

impl From<FlightError> for RuntimeError {
    fn from(error: FlightError) -> Self {
        Self::TargetFlight(error)
    }
}

impl From<ShapeAdapterError> for RuntimeError {
    fn from(error: ShapeAdapterError) -> Self {
        Self::TargetShape(error)
    }
}

impl From<rustls::Error> for RuntimeError {
    fn from(error: rustls::Error) -> Self {
        Self::Rustls(error)
    }
}
