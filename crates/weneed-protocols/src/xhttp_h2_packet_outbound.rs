// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Conventional finite POSTs for the native H2 packet-up upload leg.

use std::future::{Future, poll_fn};
use std::io;
use std::num::NonZeroUsize;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};

use bytes::{Buf, Bytes};
use http::Version;
use tokio::io::AsyncWrite;
use tokio::time::Instant;
use weneed_config_adapter::{Int32Range, NativeXhttpHeaderLimits};

use super::{PacketRedial, PostResponse, Reservation, UploadData, poll_h2_send};
use weneed_xhttp::xhttp_packet_encode::{PreparedRequest, prepare_native_packet, request_fits_header_budget};
use weneed_xhttp::xhttp_packet_pipeline::{Direction, PacketFlight, PacketFlights, PostPacing, PostStart};
use weneed_xhttp::xhttp_packet_request::{
    NativePacketLayout, PacketRequestTemplate, SystemPacketRequestRandom,
};

type Sending = Pin<Box<dyn Future<Output = io::Result<PacketSender>> + Send>>;

enum State {
    Ready(PacketSender),
    Sending(Sending),
    Closed,
}

pub(super) struct PacketUpload {
    state: State,
    max_payload: usize,
    preferred_chunk: Option<usize>,
    pub(super) flights: Arc<PacketFlights>,
}

impl PacketUpload {
    pub(super) fn new(
        template: Arc<PacketRequestTemplate>,
        session: String,
        max_payload: usize,
        interval: Int32Range,
        depth: NonZeroUsize,
        mut slot: Reservation,
        redial: PacketRedial,
    ) -> io::Result<Self> {
        let budget = template.header_limits().unwrap_or(NativeXhttpHeaderLimits {
            application: 8192,
            protocol: 16_384,
        });
        let max_payload = if template.carries_payload_in_headers() {
            max_payload.min(budget.application as usize)
        } else {
            max_payload
        };
        let preferred_chunk = slot
            .parent()
            .max_send_data_frame
            .map(|limit| max_payload.min(limit))
            .filter(|&limit| limit < super::UPLOAD_CHUNK);
        let mut sender = PacketSender {
            template,
            session,
            pacing: Arc::new(PostPacing::new(interval)),
            writer: Some(slot.split_packet_writer()),
            first_slot: Some(slot),
            redial,
            sequence: 0,
            budget,
            first_packet: None,
        };
        let first = sender.freeze(max_payload)?;
        sender.fit(&first, &[0])?;
        sender.first_packet = Some(Box::new(first));
        Ok(Self {
            state: State::Ready(sender),
            max_payload,
            preferred_chunk,
            flights: PacketFlights::new(depth),
        })
    }

    pub(super) fn observe_read(&self, cx: &Context<'_>) -> io::Result<()> {
        self.flights.observe(Direction::Read, cx)
    }

    pub(super) const fn preferred_write_chunk(&self) -> Option<usize> {
        self.preferred_chunk
    }
}

impl AsyncWrite for PacketUpload {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        if bytes.is_empty() {
            return Poll::Ready(Ok(0));
        }
        ready!(self.as_mut().poll_flush(cx))?;
        let flight = ready!(self.flights.reserve(cx))?;
        let State::Ready(mut sender) = std::mem::replace(&mut self.state, State::Closed) else {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        };
        let maximum = bytes.len().min(self.max_payload);
        let Some(chunk) = bytes.get(..maximum) else {
            return Poll::Ready(Ok(0));
        };
        let (count, request) = sender
            .prepare(chunk)
            .map_err(|error| self.flights.fail(error))?;
        let flights = Arc::clone(&self.flights);
        self.state = State::Sending(Box::pin(async move {
            let cancellation = flights.cancellation().clone();
            tokio::select! {
                biased;
                () = cancellation.cancelled() => Err(io::ErrorKind::Interrupted.into()),
                result = sender.send(request, flight, flights) => result,
            }
        }));
        Poll::Ready(Ok(count))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.flights.observe(Direction::Write, cx)?;
        if let State::Sending(sending) = &mut self.state {
            let result = ready!(sending.as_mut().poll(cx));
            self.state = State::Closed;
            self.state = State::Ready(result.map_err(|error| self.flights.fail(error))?);
        }
        Poll::Ready(self.flights.observe(Direction::Write, cx))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.as_mut().poll_flush(cx))?;
        ready!(self.flights.drained(cx))?;
        self.state = State::Closed;
        Poll::Ready(Ok(()))
    }
}

impl Drop for PacketUpload {
    fn drop(&mut self) {
        self.flights.cancellation().cancel();
    }
}

struct PacketSender {
    template: Arc<PacketRequestTemplate>,
    session: String,
    pacing: Arc<PostPacing>,
    writer: Option<Reservation>,
    first_slot: Option<Reservation>,
    redial: PacketRedial,
    sequence: u64,
    budget: NativeXhttpHeaderLimits,
    first_packet: Option<Box<NativePacketLayout>>,
}

impl PacketSender {
    fn freeze(&self, maximum: usize) -> io::Result<NativePacketLayout> {
        self.template
            .freeze_native_layout(
                &self.session,
                self.sequence,
                maximum,
                &mut SystemPacketRequestRandom::new(),
            )
            .map_err(io::Error::other)
    }

    fn fit(
        &self,
        layout: &NativePacketLayout,
        data: &[u8],
    ) -> io::Result<(usize, PreparedRequest)> {
        let peer = self.writer.as_ref().and_then(Reservation::peer_header_limit);
        layout.fit(data, |length, parts| {
            let prepared = prepare_native_packet(parts, Version::HTTP_2, length)
                .map_err(|_| io::Error::other("invalid XHTTP/H2 packet request"))?;
            Ok(
                request_fits_header_budget(&prepared.request, self.budget, peer)
                    .then_some(prepared),
            )
        })
    }

    fn prepare(&mut self, data: &[u8]) -> io::Result<(usize, PreparedRequest)> {
        if self.sequence == u64::MAX {
            return Err(io::Error::other(weneed_transport_core::PacketSendError::SequenceExhausted));
        }
        let layout = match self.first_packet.take() {
            Some(layout) => *layout,
            None => self.freeze(data.len())?,
        };
        self.fit(&layout, data)
    }

    async fn send(
        mut self,
        prepared: PreparedRequest,
        mut flight: PacketFlight,
        flights: Arc<PacketFlights>,
    ) -> io::Result<Self> {
        let pacing = Arc::clone(&self.pacing);
        let start = pacing.ready().await?;
        let write_deadline = Instant::now() + prepared.write_timeout;
        let total_deadline = write_deadline + prepared.response_timeout;
        let mut slot = match self.first_slot.take() {
            Some(slot) => slot,
            None => self
                .writer
                .as_ref()
                .ok_or_else(|| io::Error::other("packet writer registration missing"))?
                .packet_request(),
        };
        let reserved = tokio::time::timeout_at(write_deadline, slot.reserve_next_packet())
            .await
            .map_err(|_| io::ErrorKind::TimedOut)?
            .map_err(io::Error::other)?;
        if !reserved {
            drop(slot);
            slot = self.rotate(write_deadline).await?;
        }
        let (submitted, retried) = match submit_packet(
            &mut slot,
            &prepared,
            self.budget,
            write_deadline,
            total_deadline,
            start,
            Some(&mut flight),
        )
        .await
        {
            Ok(submitted) => (submitted, false),
            Err(error) if error.excluded => {
                drop(slot);
                let start = pacing.ready_before(write_deadline).await?;
                slot = self.rotate(write_deadline).await?;
                let submitted = submit_packet(
                    &mut slot,
                    &prepared,
                    self.budget,
                    write_deadline,
                    total_deadline,
                    start,
                    Some(&mut flight),
                )
                .await
                .map_err(|error| error.io)?;
                (submitted, true)
            }
            Err(error) => return Err(error.io),
        };
        let registry = self.redial.registry.upgrade().ok_or(io::ErrorKind::Interrupted)?;
        let stop = registry.stop().clone();
        let completion = PacketCompletion {
            pacing,
            redial: self.redial.clone(),
            prepared,
            budget: self.budget,
            write_deadline,
            total_deadline,
            retried,
        };
        registry.launch(async move {
            let _flight = flight;
            let result = tokio::select! {
                biased;
                () = stop.cancelled() => return,
                () = flights.cancellation().cancelled() => return,
                result = completion.finish(slot, submitted) => result,
            };
            if let Err(error) = result {
                flights.fail(error);
            }
        }).map_err(io::Error::other)?;
        self.sequence += 1;
        Ok(self)
    }

    async fn rotate(&mut self, deadline: Instant) -> io::Result<Reservation> {
        drop(self.writer.take());
        let mut slot = (self.redial.dial)(deadline.into_std()).await.map_err(io::Error::other)?;
        self.writer = Some(slot.split_packet_writer());
        Ok(slot)
    }
}

struct PacketCompletion {
    pacing: Arc<PostPacing>,
    redial: PacketRedial,
    prepared: PreparedRequest,
    budget: NativeXhttpHeaderLimits,
    write_deadline: Instant,
    total_deadline: Instant,
    retried: bool,
}

impl PacketCompletion {
    async fn finish(self, slot: Reservation, submitted: SubmittedPost) -> io::Result<()> {
        match submitted.finish(&slot).await {
            Ok(()) => return Ok(()),
            Err(error) if error.excluded && !self.retried => drop(slot),
            Err(error) => return Err(error.io),
        }
        let start = self.pacing.ready_before(self.write_deadline).await?;
        let mut slot = (self.redial.dial)(self.write_deadline.into_std()).await.map_err(io::Error::other)?;
        let submitted = submit_packet(
            &mut slot, &self.prepared, self.budget, self.write_deadline, self.total_deadline, start, None,
        ).await.map_err(|error| error.io)?;
        submitted.finish(&slot).await.map_err(|error| error.io)
    }
}

struct AttemptFailure {
    io: io::Error,
    excluded: bool,
}

impl From<io::Error> for AttemptFailure {
    fn from(io: io::Error) -> Self {
        Self {
            io,
            excluded: false,
        }
    }
}

struct SubmittedPost {
    response: h2::client::ResponseFuture,
    stream: h2::SendStream<Bytes>,
    deadline: Instant,
}

fn classify(io: io::Error, stream: &h2::SendStream<Bytes>, slot: &Reservation) -> AttemptFailure {
    let excluded = stream.send_state().peer_excluded_by_goaway;
    if excluded {
        slot.parent().drain();
    }
    AttemptFailure { io, excluded }
}

async fn submit_packet(
    slot: &mut Reservation,
    prepared: &PreparedRequest,
    budget: NativeXhttpHeaderLimits,
    write_deadline: Instant,
    total_deadline: Instant,
    start: PostStart<'_>,
    flight: Option<&mut PacketFlight>,
) -> Result<SubmittedPost, AttemptFailure> {
    if !request_fits_header_budget(&prepared.request, budget, slot.peer_header_limit()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "XHTTP/H2 request exceeds a current header limit",
        )
        .into());
    }
    let body = prepared.body.as_ref().filter(|body| !body.is_empty());
    let (response, mut stream) = tokio::time::timeout_at(
        write_deadline,
        slot.submit_packet(prepared.request.clone(), body.is_none()),
    )
    .await
    .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))?
    .map_err(io::Error::other)?;
    if let Some(flight) = flight { flight.handoff(); }
    start.submitted();
    if let Some(body) = body {
        let path = slot.parent().path.clone();
        let max_frame = slot.parent().max_send_data_frame;
        tokio::time::timeout_at(write_deadline, async {
            let mut body = Bytes::from_owner(Arc::clone(body));
            while !body.is_empty() {
                let sent = poll_fn(|cx| {
                    poll_h2_send(
                        &mut stream,
                        cx,
                        UploadData::Packet(&body),
                        path.as_ref(),
                        max_frame,
                    )
                })
                .await?;
                body.advance(sent);
            }
            Ok::<(), io::Error>(())
        })
        .await
        .map_err(|_| classify(io::ErrorKind::TimedOut.into(), &stream, slot))?
        .map_err(|error| classify(error, &stream, slot))?;
    }
    Ok(SubmittedPost {
        response,
        stream,
        deadline: total_deadline.min(Instant::now() + prepared.response_timeout),
    })
}

impl SubmittedPost {
    async fn finish(self, slot: &Reservation) -> Result<(), AttemptFailure> {
        let Self { response, stream, deadline } = self;
        let response = tokio::time::timeout_at(deadline, response)
            .await
            .map_err(|_| classify(io::ErrorKind::TimedOut.into(), &stream, slot))?
            .map_err(|error| classify(io::Error::other(error), &stream, slot))?;
        let mut response = PostResponse::body(response)?;
        tokio::time::timeout_at(deadline, poll_fn(|cx| response.poll(cx)))
            .await
            .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??;
        Ok(())
    }
}
