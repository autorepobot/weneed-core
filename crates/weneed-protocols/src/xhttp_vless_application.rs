// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::error::Error;
use std::fmt;
use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use tokio::task::JoinError;
use weneed_routing_core::{AddressSelector, Dialer, Resolver};
use weneed_vision_core::RawBypassCapability;

use crate::plain_vless_tcp::{VlessTcpDispatch, VlessTcpService};
use crate::server_network::ServerTcpTarget;
use weneed_stream_transport::vision_direct::VisionDirectIo;
#[cfg(test)]
use weneed_stream_transport::vision_transforms::vision_direction_transforms_with_capability;
use weneed_stream_transport::vision_transforms::{
    VisionDownlink, VisionUplink, vision_direction_transforms_with_options,
};
use weneed_xhttp::xhttp_h1_application_router::XhttpH1VlessApplication;
use weneed_xhttp::xhttp_h2_legacy::{LegacySessionControl, XhttpH2LegacyApplication, XhttpH2LegacyDuplex};
use crate::{EstablishedVlessInbound, PlainVlessTcpServiceError, VisionRelayError, VlessBodyMode};

const RELAY_BUFFER_BYTES: usize = 16 * 1024;
const LEGACY_DOWNLINK_READ_POLL_INTERVAL: Duration = Duration::from_millis(250);

/// Terminal outcome of one XHTTP-to-VLESS application lifecycle.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum XhttpVlessApplicationTermination {
    EndOfStream,
    Cancelled,
    Blocked,
}

/// Direction of a terminal application worker result.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum XhttpVlessDirection {
    Uplink,
    Downlink,
}

/// One direction-local relay failure.
#[derive(Debug)]
pub enum XhttpVlessDirectionError {
    Io(io::Error),
    Vision(VisionRelayError),
}

impl fmt::Display for XhttpVlessDirectionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => error.fmt(formatter),
            Self::Vision(error) => error.fmt(formatter),
        }
    }
}

impl Error for XhttpVlessDirectionError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            Self::Vision(error) => Some(error),
        }
    }
}

/// Failure before or during one XHTTP VLESS lifecycle.
#[derive(Debug)]
pub enum XhttpVlessApplicationError {
    Establish(PlainVlessTcpServiceError),
    TargetClone(io::Error),
    Direction {
        direction: XhttpVlessDirection,
        source: XhttpVlessDirectionError,
    },
    Worker {
        phase: &'static str,
        source: JoinError,
    },
}

impl fmt::Display for XhttpVlessApplicationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Establish(error) => {
                write!(formatter, "XHTTP VLESS establishment failed: {error}")
            }
            Self::TargetClone(error) => {
                write!(formatter, "cloning the target socket failed: {error}")
            }
            Self::Direction { direction, source } => {
                write!(formatter, "XHTTP VLESS {direction:?} failed: {source}")
            }
            Self::Worker { phase, source } => {
                write!(formatter, "XHTTP VLESS {phase} worker failed: {source}")
            }
        }
    }
}

impl Error for XhttpVlessApplicationError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Establish(error) => Some(error),
            Self::TargetClone(error) => Some(error),
            Self::Direction { source, .. } => Some(source),
            Self::Worker { source, .. } => Some(source),
        }
    }
}

enum UplinkTransform {
    Plain,
    Vision(Box<VisionUplink>),
}

enum DownlinkTransform {
    Plain,
    Vision(Box<VisionDownlink>),
}

struct DirectionCompletion {
    result: Result<(), XhttpVlessDirectionError>,
    completed_before_shutdown: bool,
}

trait RelayAbortControl {
    fn abort_relay(&self);
}

impl RelayAbortControl for LegacySessionControl {
    fn abort_relay(&self) {
        self.cancel();
    }
}

struct ApplicationRelayGuard<C>
where
    C: RelayAbortControl,
{
    control: C,
    target_shutdown: Option<Arc<ServerTcpTarget<TcpStream>>>,
    shutdown_started: Arc<AtomicBool>,
    armed: bool,
}

impl<C> ApplicationRelayGuard<C>
where
    C: RelayAbortControl,
{
    fn new(control: C, shutdown_started: Arc<AtomicBool>) -> Self {
        Self {
            control,
            target_shutdown: None,
            shutdown_started,
            armed: true,
        }
    }

    fn attach_target(&mut self, target_shutdown: Arc<ServerTcpTarget<TcpStream>>) {
        debug_assert!(self.target_shutdown.is_none());
        self.target_shutdown = Some(target_shutdown);
    }

    fn begin_shutdown(&self) {
        self.shutdown_started.store(true, Ordering::SeqCst);
        if let Some(target) = self.target_shutdown.as_ref() {
            let _ = target.shutdown(Shutdown::Both);
        }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl<C> Drop for ApplicationRelayGuard<C>
where
    C: RelayAbortControl,
{
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        self.begin_shutdown();
        self.control.abort_relay();
    }
}

struct PreparedVlessConnection<T> {
    established: EstablishedVlessInbound<T>,
    target: Arc<ServerTcpTarget<TcpStream>>,
    target_uplink: Arc<ServerTcpTarget<TcpStream>>,
    target_shutdown: Arc<ServerTcpTarget<TcpStream>>,
}

fn prepare_vless_dispatch<R, D, S, T>(
    service: &VlessTcpService<R, D, S>,
    duplex: T,
) -> Result<Option<PreparedVlessConnection<T>>, XhttpVlessApplicationError>
where
    R: Resolver,
    D: Dialer<Connection = TcpStream>,
    S: AddressSelector,
    T: Read + Write,
{
    let dispatch = service
        .dispatch_stream(duplex)
        .map_err(XhttpVlessApplicationError::Establish)?;
    let VlessTcpDispatch::Connected { accepted, target } = dispatch else {
        return Ok(None);
    };
    let (accepted, target) = (*accepted, *target);

    // Share the original connected descriptor across both directions and
    // shutdown. Windows duplicate descriptors can report NotConnected while
    // the original still serves I/O; ownership must not depend on those copies.
    let target = Arc::new(target);
    let target_uplink = Arc::clone(&target);
    let target_shutdown = Arc::clone(&target);
    let established = accepted
        .send_response()
        .map_err(PlainVlessTcpServiceError::from)
        .map_err(XhttpVlessApplicationError::Establish)?;

    Ok(Some(PreparedVlessConnection {
        established,
        target,
        target_uplink,
        target_shutdown,
    }))
}

impl<R, D, S> VlessTcpService<R, D, S>
where
    R: Resolver + 'static,
    D: Dialer<Connection = TcpStream> + 'static,
    S: AddressSelector + 'static,
{
    /// Dispatches one response-committed H1 XHTTP application.
    ///
    /// # Errors
    ///
    /// Returns the application's typed establishment, relay, or
    /// worker-lifecycle failure.
    pub async fn handle_xhttp_h1_application(
        self: Arc<Self>,
        application: XhttpH1VlessApplication,
    ) -> Result<XhttpVlessApplicationTermination, XhttpVlessApplicationError> {
        self.handle_xhttp_legacy_application(application.into_inner())
            .await
    }

    async fn establish_legacy_application(
        self: Arc<Self>,
        application: XhttpH2LegacyApplication,
    ) -> Result<Option<PreparedVlessConnection<XhttpH2LegacyDuplex>>, XhttpVlessApplicationError>
    {
        let duplex = application.into_duplex();
        tokio::task::spawn_blocking(move || {
            prepare_vless_dispatch(self.as_ref(), duplex)
        })
        .await
        .map_err(|source| XhttpVlessApplicationError::Worker {
            phase: "Legacy establishment",
            source,
        })?
    }

    /// Authenticates, routes, dials, responds, and relays one XHTTP application session.
    ///
    /// # Errors
    ///
    /// Returns a typed establishment, direction, or worker-lifecycle failure if the session fails.
    pub async fn handle_xhttp_legacy_application(
        self: Arc<Self>,
        application: XhttpH2LegacyApplication,
    ) -> Result<XhttpVlessApplicationTermination, XhttpVlessApplicationError> {
        let control = application.control();
        let shutdown_started = Arc::new(AtomicBool::new(false));
        let mut relay_guard =
            ApplicationRelayGuard::new(control.clone(), Arc::clone(&shutdown_started));
        let dispatch = Arc::clone(&self)
            .establish_legacy_application(application)
            .await?;
        let Some(PreparedVlessConnection {
            established,
            target,
            target_uplink,
            target_shutdown,
        }) = dispatch
        else {
            return Ok(XhttpVlessApplicationTermination::Blocked);
        };
        relay_guard.attach_target(target_shutdown);

        let body_mode = established.body_mode();
        let vision_padding = weneed_stream_transport::vless::vision_padding_params(established.vision_padding());
        let (upload, downlink, application_control) = established
            .into_inner()
            .split_with(XhttpH2LegacyDuplex::into_parts);
        let (uplink_transform, downlink_transform) =
            body_transforms(body_mode, downlink.direct_capability(), vision_padding);

        let uplink_shutdown = Arc::clone(&shutdown_started);
        let downlink_shutdown = Arc::clone(&shutdown_started);
        let downlink_control = application_control.clone();
        // Configure the downlink read poll timeout BEFORE spawning `uplink`, so
        // fast request-response peers cannot close `target` first and trigger
        // Darwin XNU `EINVAL` on `SO_RCVTIMEO`.
        let downlink_timeout = ignore_peer_closed_timeout_sockopt(
            target.set_read_timeout(Some(LEGACY_DOWNLINK_READ_POLL_INTERVAL)),
        );
        let mut uplink = tokio::task::spawn_blocking(move || {
            let target = target_uplink.as_ref();
            run_legacy_uplink(upload, target, uplink_transform, &uplink_shutdown)
        });
        let mut downlink = tokio::task::spawn_blocking(move || {
            run_legacy_downlink(
                target.as_ref(),
                downlink,
                downlink_transform,
                downlink_timeout,
                &downlink_control,
                &downlink_shutdown,
            )
        });

        let first = tokio::select! {
            result = &mut uplink => LegacyFirstCompletion::Uplink(result),
            result = &mut downlink => LegacyFirstCompletion::Downlink(result),
        };

        let first_outcome = legacy_first_outcome(first);
        let preserve_downlink = preserve_legacy_downlink(&first_outcome);
        if !preserve_downlink {
            relay_guard.begin_shutdown();
            // Only a genuine direction/worker failure (observed before any
            // shutdown) error-terminates the session; normal end-of-stream,
            // caller cancellation and teardown keep the graceful mapping.
            if legacy_failed_before_shutdown(&first_outcome) {
                control.cancel_with_error();
            } else {
                control.cancel();
            }
        }
        let mut cancelled_while_preserving_downlink = false;
        let second_outcome = match first_outcome.direction() {
            XhttpVlessDirection::Uplink if preserve_downlink => {
                let (result, cancelled) = await_preserved_legacy_downlink(
                    &mut downlink,
                    &application_control,
                    &relay_guard,
                )
                .await;
                cancelled_while_preserving_downlink = cancelled;
                worker_outcome(XhttpVlessDirection::Downlink, "Legacy downlink", result)
            }
            XhttpVlessDirection::Uplink => worker_outcome(
                XhttpVlessDirection::Downlink,
                "Legacy downlink",
                downlink.await,
            ),
            XhttpVlessDirection::Downlink => {
                worker_outcome(XhttpVlessDirection::Uplink, "Legacy uplink", uplink.await)
            }
        };
        // A client-initiated upload reset (a peer stream CANCEL surfaced
        // through the legacy upload channel as ConnectionReset) is caller
        // cancellation, not an uplink failure — unless the target-driven
        // downlink also failed with a real target reset, which only a
        // genuine fault produces (channel teardown surfaces BrokenPipe and
        // session cancellation surfaces ConnectionAborted).
        let downlink_target_fault = legacy_target_reset(&first_outcome, &second_outcome);
        let first_outcome = legacy_cancel_uplink_reset(first_outcome, downlink_target_fault);
        let second_outcome = legacy_cancel_uplink_reset(second_outcome, downlink_target_fault);
        relay_guard.begin_shutdown();
        control.cancel();
        relay_guard.disarm();
        resolve_legacy_lifecycle(
            first_outcome,
            second_outcome,
            cancelled_while_preserving_downlink,
        )
    }
}

fn legacy_first_outcome(first: LegacyFirstCompletion) -> WorkerOutcome {
    match first {
        LegacyFirstCompletion::Uplink(result) => {
            worker_outcome(XhttpVlessDirection::Uplink, "Legacy uplink", result)
        }
        LegacyFirstCompletion::Downlink(result) => {
            worker_outcome(XhttpVlessDirection::Downlink, "Legacy downlink", result)
        }
    }
}

fn resolve_legacy_lifecycle(
    first: WorkerOutcome,
    second: WorkerOutcome,
    cancelled_while_preserving_downlink: bool,
) -> Result<XhttpVlessApplicationTermination, XhttpVlessApplicationError> {
    let termination = resolve_lifecycle(first, second)?;
    if cancelled_while_preserving_downlink {
        Ok(XhttpVlessApplicationTermination::Cancelled)
    } else {
        Ok(termination)
    }
}

fn preserve_legacy_downlink(outcome: &WorkerOutcome) -> bool {
    matches!(
        outcome,
        WorkerOutcome::Direction {
            outcome: DirectionOutcome::End(XhttpVlessDirection::Uplink),
            completed_before_shutdown: true,
        }
    )
}

fn legacy_failed_before_shutdown(outcome: &WorkerOutcome) -> bool {
    matches!(
        outcome,
        WorkerOutcome::Failed { .. }
            | WorkerOutcome::Direction {
                outcome: DirectionOutcome::Failed { .. },
                completed_before_shutdown: true,
            }
    )
}

fn legacy_target_reset(first: &WorkerOutcome, second: &WorkerOutcome) -> bool {
    [first, second].iter().any(|outcome| {
        matches!(outcome, WorkerOutcome::Direction {
            outcome: DirectionOutcome::Failed {
                direction: XhttpVlessDirection::Downlink,
                source: XhttpVlessDirectionError::Io(error),
            },
            completed_before_shutdown: true,
        } if error.kind() == io::ErrorKind::ConnectionReset)
    })
}

fn body_transforms(
    body_mode: VlessBodyMode,
    capability: RawBypassCapability,
    vision_padding: weneed_vision_core::PaddingParameters,
) -> (UplinkTransform, DownlinkTransform) {
    match body_mode {
        VlessBodyMode::Plain => (UplinkTransform::Plain, DownlinkTransform::Plain),
        VlessBodyMode::Vision { user_id } => {
            let (uplink, downlink) = vision_direction_transforms_with_options(
                user_id,
                capability,
                vision_padding,
                false,
            );
            (
                UplinkTransform::Vision(Box::new(uplink)),
                DownlinkTransform::Vision(Box::new(downlink)),
            )
        }
    }
}

async fn await_preserved_legacy_downlink(
    downlink: &mut tokio::task::JoinHandle<DirectionCompletion>,
    control: &LegacySessionControl,
    relay_guard: &ApplicationRelayGuard<LegacySessionControl>,
) -> (Result<DirectionCompletion, JoinError>, bool) {
    tokio::select! {
        result = &mut *downlink => (result, false),
        () = control.cancelled() => {
            relay_guard.begin_shutdown();
            let result = (&mut *downlink).await;
            let cancellation_preceded_completion = !matches!(
                &result,
                Ok(DirectionCompletion {
                    result: Ok(()),
                    completed_before_shutdown: true,
                })
            );
            (result, cancellation_preceded_completion)
        }
    }
}

enum LegacyFirstCompletion {
    Uplink(Result<DirectionCompletion, JoinError>),
    Downlink(Result<DirectionCompletion, JoinError>),
}

enum DirectionOutcome {
    End(XhttpVlessDirection),
    Cancelled(XhttpVlessDirection),
    Failed {
        direction: XhttpVlessDirection,
        source: XhttpVlessDirectionError,
    },
}

enum WorkerOutcome {
    Direction {
        outcome: DirectionOutcome,
        completed_before_shutdown: bool,
    },
    Failed {
        direction: XhttpVlessDirection,
        phase: &'static str,
        source: JoinError,
    },
}

impl WorkerOutcome {
    const fn direction(&self) -> XhttpVlessDirection {
        match self {
            Self::Direction { outcome, .. } => outcome.direction(),
            Self::Failed { direction, .. } => *direction,
        }
    }
}

fn worker_outcome(
    direction: XhttpVlessDirection,
    phase: &'static str,
    result: Result<DirectionCompletion, JoinError>,
) -> WorkerOutcome {
    match result {
        Ok(completion) => WorkerOutcome::Direction {
            outcome: classify_direction_result(direction, completion.result),
            completed_before_shutdown: completion.completed_before_shutdown,
        },
        Err(source) => WorkerOutcome::Failed {
            direction,
            phase,
            source,
        },
    }
}

fn completed_direction(
    result: Result<(), XhttpVlessDirectionError>,
    shutdown_started: &AtomicBool,
) -> DirectionCompletion {
    DirectionCompletion {
        result,
        completed_before_shutdown: !shutdown_started.load(Ordering::SeqCst),
    }
}

fn legacy_cancel_uplink_reset(
    outcome: WorkerOutcome,
    downlink_target_fault: bool,
) -> WorkerOutcome {
    match outcome {
        WorkerOutcome::Direction {
            outcome:
                DirectionOutcome::Failed {
                    direction: XhttpVlessDirection::Uplink,
                    source: XhttpVlessDirectionError::Io(error),
                },
            completed_before_shutdown: true,
        } if !downlink_target_fault && error.kind() == io::ErrorKind::ConnectionReset => {
            WorkerOutcome::Direction {
                outcome: DirectionOutcome::Cancelled(XhttpVlessDirection::Uplink),
                completed_before_shutdown: true,
            }
        }
        other => other,
    }
}

fn resolve_lifecycle(
    first: WorkerOutcome,
    second: WorkerOutcome,
) -> Result<XhttpVlessApplicationTermination, XhttpVlessApplicationError> {
    let first_cancelled = assess_worker(first)?;
    let second_cancelled = assess_worker(second)?;
    if first_cancelled || second_cancelled {
        Ok(XhttpVlessApplicationTermination::Cancelled)
    } else {
        Ok(XhttpVlessApplicationTermination::EndOfStream)
    }
}

fn assess_worker(outcome: WorkerOutcome) -> Result<bool, XhttpVlessApplicationError> {
    match outcome {
        WorkerOutcome::Failed { phase, source, .. } => {
            Err(XhttpVlessApplicationError::Worker { phase, source })
        }
        WorkerOutcome::Direction {
            outcome: DirectionOutcome::Failed { direction, source },
            completed_before_shutdown,
        } if completed_before_shutdown || !is_expected_after_shutdown(&source) => {
            Err(XhttpVlessApplicationError::Direction { direction, source })
        }
        WorkerOutcome::Direction {
            outcome: DirectionOutcome::Cancelled(_),
            completed_before_shutdown,
        } => Ok(completed_before_shutdown),
        WorkerOutcome::Direction {
            outcome: DirectionOutcome::End(_) | DirectionOutcome::Failed { .. },
            ..
        } => Ok(false),
    }
}

impl DirectionOutcome {
    const fn direction(&self) -> XhttpVlessDirection {
        match self {
            Self::End(direction) | Self::Cancelled(direction) | Self::Failed { direction, .. } => {
                *direction
            }
        }
    }
}

fn classify_direction_result(
    direction: XhttpVlessDirection,
    result: Result<(), XhttpVlessDirectionError>,
) -> DirectionOutcome {
    match result {
        Ok(()) => DirectionOutcome::End(direction),
        Err(source) if is_cancellation(&source) => DirectionOutcome::Cancelled(direction),
        Err(source) => DirectionOutcome::Failed { direction, source },
    }
}

fn is_cancellation(error: &XhttpVlessDirectionError) -> bool {
    match error {
        XhttpVlessDirectionError::Io(error) => error.kind() == io::ErrorKind::ConnectionAborted,
        XhttpVlessDirectionError::Vision(_) => false,
    }
}

fn is_expected_after_shutdown(error: &XhttpVlessDirectionError) -> bool {
    match error {
        XhttpVlessDirectionError::Io(error) => matches!(
            error.kind(),
            io::ErrorKind::BrokenPipe
                | io::ErrorKind::ConnectionAborted
                | io::ErrorKind::ConnectionReset
                | io::ErrorKind::NotConnected
                | io::ErrorKind::UnexpectedEof
        ),
        XhttpVlessDirectionError::Vision(_) => false,
    }
}

fn run_legacy_uplink<R: Read + VisionDirectIo>(
    mut upload: R,
    mut target: &TcpStream,
    transform: UplinkTransform,
    shutdown_started: &AtomicBool,
) -> DirectionCompletion {
    let result = match transform {
        UplinkTransform::Plain => copy_uplink_plain(&mut upload, &mut target),
        UplinkTransform::Vision(transform) => {
            copy_uplink_vision(&mut upload, &mut target, *transform)
        }
    }
    .and_then(|()| {
        target
            .shutdown(Shutdown::Write)
            .map_err(XhttpVlessDirectionError::Io)
    });
    completed_direction(result, shutdown_started)
}

fn read_slice(buffer: &[u8], read: usize) -> Result<&[u8], XhttpVlessDirectionError> {
    buffer.get(..read).ok_or_else(|| {
        XhttpVlessDirectionError::Io(io::Error::new(
            io::ErrorKind::InvalidData,
            "XHTTP relay read exceeded buffer length",
        ))
    })
}

fn copy_uplink_plain<R>(
    application: &mut R,
    target: &mut impl Write,
) -> Result<(), XhttpVlessDirectionError>
where
    R: Read,
{
    let mut buffer = [0_u8; RELAY_BUFFER_BYTES];
    loop {
        let read = application
            .read(&mut buffer)
            .map_err(XhttpVlessDirectionError::Io)?;
        if read == 0 {
            return Ok(());
        }
        let chunk = read_slice(&buffer, read)?;
        target
            .write_all(chunk)
            .map_err(XhttpVlessDirectionError::Io)?;
    }
}

fn copy_uplink_vision<R>(
    application: &mut R,
    target: &mut impl Write,
    mut transform: VisionUplink,
) -> Result<(), XhttpVlessDirectionError>
where
    R: Read + VisionDirectIo,
{
    let mut buffer = [0_u8; RELAY_BUFFER_BYTES];
    loop {
        while !transform.is_idle() {
            let written = target
                .write(transform.output())
                .map_err(XhttpVlessDirectionError::Io)?;
            if written == 0 {
                return Err(XhttpVlessDirectionError::Io(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "Vision uplink target write returned zero",
                )));
            }
            transform
                .consume(written)
                .map_err(|error| XhttpVlessDirectionError::Vision(VisionRelayError::from(error)))?;
        }
        if transform.take_direct_transition() {
            application
                .enter_direct_read()
                .map_err(XhttpVlessDirectionError::Io)?;
        }
        if !transform.can_accept_input() {
            return Ok(());
        }
        let read = application
            .read(&mut buffer)
            .map_err(XhttpVlessDirectionError::Io)?;
        if read == 0 {
            transform
                .finish()
                .map_err(|error| XhttpVlessDirectionError::Vision(VisionRelayError::from(error)))?;
        } else {
            let chunk = read_slice(&buffer, read)?;
            transform
                .push(chunk)
                .map_err(|error| XhttpVlessDirectionError::Vision(VisionRelayError::from(error)))?;
        }
    }
}

fn is_peer_closed_timeout_sockopt_error(error: &io::Error) -> bool {
    #[cfg(target_vendor = "apple")]
    let apple_closed_socket =
        error.raw_os_error().is_some() && error.kind() == io::ErrorKind::InvalidInput;
    #[cfg(not(target_vendor = "apple"))]
    let apple_closed_socket = false;

    matches!(
        error.kind(),
        io::ErrorKind::NotConnected
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::BrokenPipe
    ) || apple_closed_socket
}

fn ignore_peer_closed_timeout_sockopt(result: io::Result<()>) -> io::Result<()> {
    match result {
        Ok(()) => Ok(()),
        Err(error) if is_peer_closed_timeout_sockopt_error(&error) => Ok(()),
        Err(error) => Err(error),
    }
}

fn run_legacy_downlink<W: Write + VisionDirectIo>(
    mut target: &TcpStream,
    mut downlink: W,
    transform: DownlinkTransform,
    downlink_timeout: io::Result<()>,
    control: &LegacySessionControl,
    shutdown_started: &AtomicBool,
) -> DirectionCompletion {
    let result = downlink_timeout
        .map_err(XhttpVlessDirectionError::Io)
        .and_then(|()| match transform {
            DownlinkTransform::Plain => {
                copy_legacy_downlink_plain(&mut target, &mut downlink, control)
            }
            DownlinkTransform::Vision(transform) => {
                copy_legacy_downlink_vision(&mut target, &mut downlink, *transform, control)
            }
        });
    if let Err(error) = &result {
        // A genuine target failure (not cancellation, not shutdown teardown)
        // error-terminates this legacy session. Mark it here, before the
        // downlink writer drop can close the response channel, so the
        // connection-side pumps reset the affected streams instead of the
        // graceful END_STREAM used for normal end-of-stream.
        if !is_cancellation(error) && !shutdown_started.load(Ordering::SeqCst) {
            control.mark_error_termination();
        }
    }
    completed_direction(result, shutdown_started)
}

fn copy_legacy_downlink_plain<W>(
    target: &mut impl Read,
    downlink: &mut W,
    control: &LegacySessionControl,
) -> Result<(), XhttpVlessDirectionError>
where
    W: Write + VisionDirectIo,
{
    let mut buffer = [0_u8; RELAY_BUFFER_BYTES];
    let read_cap =
        weneed_platform_net::aligned_read_len(RELAY_BUFFER_BYTES, downlink.preferred_write_chunk());
    loop {
        let Some(buf_slice) = buffer.get_mut(..read_cap) else {
            return Ok(());
        };
        let read = read_legacy_target(target, buf_slice, control)?;
        if read == 0 {
            return Ok(());
        }
        let chunk = read_slice(&buffer, read)?;
        downlink
            .write_all(chunk)
            .map_err(XhttpVlessDirectionError::Io)?;
    }
}

fn copy_legacy_downlink_vision<W>(
    target: &mut impl Read,
    downlink: &mut W,
    mut transform: VisionDownlink,
    control: &LegacySessionControl,
) -> Result<(), XhttpVlessDirectionError>
where
    W: Write + VisionDirectIo,
{
    let mut buffer = [0_u8; RELAY_BUFFER_BYTES];
    loop {
        if transform.is_idle() {
            let read = read_legacy_target(target, &mut buffer, control)?;
            if read == 0 {
                return Ok(());
            }
            let chunk = read_slice(&buffer, read)?;
            transform
                .start(chunk)
                .map_err(|error| XhttpVlessDirectionError::Vision(VisionRelayError::from(error)))?;
        }
        let output_len = transform.output().len();
        if let Err(error) = downlink.write_all(transform.output()) {
            transform.fail_pending_frame();
            return Err(XhttpVlessDirectionError::Io(error));
        }
        transform
            .consume(output_len)
            .map_err(|error| XhttpVlessDirectionError::Vision(VisionRelayError::from(error)))?;
        if transform.take_direct_transition() {
            downlink.flush().map_err(XhttpVlessDirectionError::Io)?;
            downlink
                .enter_direct_write()
                .map_err(XhttpVlessDirectionError::Io)?;
        }
    }
}

fn read_legacy_target(
    target: &mut impl Read,
    buffer: &mut [u8],
    control: &LegacySessionControl,
) -> Result<usize, XhttpVlessDirectionError> {
    loop {
        match target.read(buffer) {
            Ok(read) => return Ok(read),
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                ) =>
            {
                if control.is_cancelled() {
                    return Err(XhttpVlessDirectionError::Io(io::Error::new(
                        io::ErrorKind::ConnectionAborted,
                        "Legacy XHTTP downlink was cancelled",
                    )));
                }
            }
            Err(error) => return Err(XhttpVlessDirectionError::Io(error)),
        }
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
#[path = "unit_tests/xhttp_vless_direct_tests.rs"]
mod direct_tests;
