//! Single-primary typed business routing for one Hub session (R06 task15, C batch).
//!
//! Before this module the Hub moved every sealed envelope through one broadcast
//! fan-out and parked a second copy in the response-only POST queue. That is a
//! *fan-out*, not an ownership model: the same ciphertext could be written by two
//! carriers at once, a parked copy could be the only surviving copy of an
//! unstarted instance, and the physical retry budget could not tell "the same
//! business record left twice" from "two records".
//!
//! This module adds the missing ownership model on the Hub side:
//!
//! * [`BusinessBacklog`] is the bounded, ordered, single-owner queue for accounted
//!   *business* envelopes. Each entry owns its cached [`PreparedOutbound`] (or a
//!   retryable [`PreparedInstance`] handed back by a definite refusal), so an
//!   unstarted copy can never be silently dropped by a carrier switch.
//! * [`RouteAuthority`] nominates exactly ONE ready carrier generation
//!   (WebSocket, SSE subscription or POST response) at a time. A superseding or
//!   released nomination stops the old route from taking new items; an item that
//!   was already taken is handed back to the front of the backlog instead of being
//!   started under a route that no longer owns delivery.
//! * [`AxumWsTarget`] is the real WebSocket adapter, applied to the WHOLE unsplit
//!   socket. It reaches the inner `tokio-tungstenite` sink directly (the outer
//!   `SplitSink` slot accepts an item without writing it, so charging that slot
//!   would be accounting a queue insertion), classifies the locked 0.24 error enum
//!   through `axum::Error::source`, and never writes after a definite refusal.
//!   It also drives the transport's OWN native flush immediately after a
//!   successful handoff: `tokio-tungstenite` 0.24 queues a message in a 128 KiB
//!   user-space buffer (`start_send` reports success even when the socket write
//!   would block), so a queued frame is not a delivered frame until that buffer
//!   is flushed. A flush that is still `Pending` stays accepted/charged and owed;
//!   the owning task finishes it outside the sender gate before it starts any
//!   further business, and it never restarts or re-charges the same frame.
//! * [`LeasedPostBody`] wraps the core's one-shot accounted body with the owned
//!   logical items it was frozen from: a response that is dropped, cancelled or
//!   refused before its first DATA handoff hands those items back to the backlog
//!   with zero start and zero charge.
//!
//! # Compatibility boundary
//!
//! Only envelopes whose engine provenance is `OutboundProvenance::Business` enter
//! this route. Legacy byte output and true control keep their existing independent
//! lane and fan-out, because this slice must not re-route or weaken the lanes that
//! are still authoritative for the shipped engine send paths. The production
//! engine still seals its `send_data`/`send_fin`/... paths as legacy bytes, so this
//! module is the Hub half of the typed integration; the engine half is the next
//! serial C/D gap (see `target/r06-flash-C-code.md`).

use std::collections::VecDeque;
use std::error::Error as StdError;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll, Waker};

use axum::extract::ws::{Message, WebSocket};
use bytes::Bytes;
use futures_util::sink::Sink;
use http_body::Body as HttpBody;
use tokio_tungstenite::tungstenite::error::ProtocolError;
use tokio_tungstenite::tungstenite::Error as WsError;
use wsnet_limits::{MAX_IN_FLIGHT_RECORDS, SESSION_WINDOW_BYTES};
use wsnet_session::{
    AccountedPostBody, AttemptId, AuditedSink, BusinessRecord, PreparedInstance, PreparedOutbound,
    RawStart, SenderGeneration, StartOutcome, SubmissionBodyError, SubmissionCore, SubmissionError,
};
use wsnet_transport::ws as ws_carrier;
use wsnet_transport::Carrier;

use crate::session::{PhysicalStart, SharedSession};

/// The framing overhead one retained envelope costs the backlog, matching the
/// four-byte length prefix the POST/profile carriers use.
const ENVELOPE_PREFIX_BYTES: usize = 4;

/// Which ready carrier currently owns delivery for a session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RouteKind {
    /// A bound or bootstrapped WebSocket that passed the authenticated barrier.
    Ws,
    /// A live SSE subscription.
    Sse,
    /// The response of one authenticated POST request.
    PostResponse,
}

impl RouteKind {
    /// Stable name for diagnostics and tests.
    pub(crate) const fn name(self) -> &'static str {
        match self {
            RouteKind::Ws => "ws",
            RouteKind::Sse => "sse",
            RouteKind::PostResponse => "post-response",
        }
    }
}

/// One nominated delivery generation.
///
/// The generation is monotone per session, so a route that lost ownership cannot
/// mistake itself for the current one after a supersede. `epoch` is the same
/// statement in the form a native start adapter can read with one atomic load
/// while the sender gate is held; see [`RouteGuard`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct RouteNomination {
    kind: RouteKind,
    generation: u64,
    epoch: u64,
}

impl RouteNomination {
    /// Which carrier kind owns delivery.
    pub(crate) const fn kind(self) -> RouteKind {
        self.kind
    }

    /// The nomination generation, for diagnostics.
    pub(crate) const fn generation(self) -> u64 {
        self.generation
    }

    /// The route-ownership epoch a native start adapter must observe.
    pub(crate) const fn epoch(self) -> u64 {
        self.epoch
    }
}

/// The route-ownership capability a native start adapter checks INSIDE the
/// sender gate.
///
/// The check is one atomic load: no pump lock, no budget/cache lock and no
/// callback. A nomination that superseded this route after an item was dequeued
/// is therefore observed at the same gate the physical start wins, and the start
/// refuses with zero bytes and zero charge instead of charging a route that no
/// longer owns delivery.
#[derive(Clone, Debug, Default)]
pub(crate) struct RouteGuard {
    signal: Option<Arc<AtomicU64>>,
    epoch: u64,
}

impl RouteGuard {
    /// A guard for one nomination of `signal`.
    pub(crate) fn for_epoch(signal: &Arc<AtomicU64>, epoch: u64) -> Self {
        Self {
            signal: Some(Arc::clone(signal)),
            epoch,
        }
    }

    /// Whether the nomination this guard was minted for still owns delivery.
    pub(crate) fn owns(&self) -> bool {
        match &self.signal {
            Some(signal) => signal.load(Ordering::Acquire) == self.epoch,
            // No route signal: a test or a legacy caller that never nominated a
            // route is not constrained by supersession.
            None => true,
        }
    }
}

/// At most one nominated ready route per session.
#[derive(Debug, Default)]
pub(crate) struct RouteAuthority {
    next_generation: u64,
    current: Option<RouteNomination>,
    /// Monotone route-ownership epoch. Bumped under the pump lock on every
    /// nomination change and read by native start adapters inside the sender gate.
    signal: Arc<AtomicU64>,
    /// The frozen POST batch this nomination currently owns, if any.
    ///
    /// A POST response is the one route whose first DATA handoff can be refused
    /// by the accepted B transaction rather than by the route guard (the body is
    /// polled by the HTTP stack, outside this crate): the superseding nomination
    /// therefore cancels the batch's capability, and the gated first-DATA
    /// revalidation refuses it with zero charge.
    pending_cancel: Option<AttemptId>,
}

impl RouteAuthority {
    /// Nominates `kind`, superseding any earlier nomination.
    ///
    /// Returns the new nomination and the superseded nomination's registered
    /// cancellation, which the caller must apply OUTSIDE the pump lock.
    pub(crate) fn nominate(&mut self, kind: RouteKind) -> (RouteNomination, Option<AttemptId>) {
        self.next_generation = self.next_generation.wrapping_add(1);
        let epoch = self.signal.fetch_add(1, Ordering::AcqRel).wrapping_add(1);
        let nomination = RouteNomination {
            kind,
            generation: self.next_generation,
            epoch,
        };
        self.current = Some(nomination);
        (nomination, self.pending_cancel.take())
    }

    /// The current nomination, if any.
    pub(crate) fn current(&self) -> Option<RouteNomination> {
        self.current
    }

    /// The shared route-ownership signal, for native start adapters.
    pub(crate) fn signal(&self) -> &Arc<AtomicU64> {
        &self.signal
    }

    /// Registers `attempt` as the capability that must be cancelled if
    /// `nomination` is superseded. Returns whether the registration took, i.e.
    /// whether `nomination` still owns delivery.
    pub(crate) fn attach_cancel(
        &mut self,
        nomination: RouteNomination,
        attempt: AttemptId,
    ) -> bool {
        if self.current == Some(nomination) {
            self.pending_cancel = Some(attempt);
            true
        } else {
            false
        }
    }

    /// Whether `nomination` still owns delivery.
    pub(crate) fn is_current(&self, nomination: RouteNomination) -> bool {
        self.current == Some(nomination)
    }

    /// Releases `nomination` only if it is still the current one, so a stale route
    /// cannot clear its replacement.
    pub(crate) fn release(&mut self, nomination: RouteNomination) -> bool {
        if self.current == Some(nomination) {
            self.current = None;
            self.pending_cancel = None;
            // A released route must stop owning delivery for an in-flight start.
            self.signal.fetch_add(1, Ordering::AcqRel);
            true
        } else {
            false
        }
    }
}

/// One owned, not-yet-delivered business item.
///
/// A `Queued` item still holds the engine queue permit it arrived with. A `Retry`
/// item was handed back by a definite refusal (or detached for a different
/// immutable framing); its reservation is gone, but its cached ciphertext, packet
/// number and retained business identity are the same, so the Hub's own bounded
/// backlog is what keeps this representation finite.
#[allow(clippy::large_enum_variant)]
#[derive(Debug)]
pub(crate) enum BacklogItem {
    /// Straight from the engine queue, permit still held.
    Queued(PreparedOutbound),
    /// Unstarted and retryable with the SAME cached bytes.
    Retry(PreparedInstance),
}

impl BacklogItem {
    /// The immutable sealed envelope this item will write.
    pub(crate) fn bytes(&self) -> &Bytes {
        match self {
            BacklogItem::Queued(prepared) => prepared.bytes(),
            BacklogItem::Retry(instance) => instance.bytes(),
        }
    }

    /// The retained business identity, if this is a business item.
    pub(crate) fn record(&self) -> Option<&BusinessRecord> {
        match self {
            BacklogItem::Queued(prepared) => prepared.record(),
            BacklogItem::Retry(instance) => instance.record(),
        }
    }

    /// The sender generation this capability was minted in.
    pub(crate) fn generation(&self) -> SenderGeneration {
        match self {
            BacklogItem::Queued(prepared) => prepared.generation(),
            BacklogItem::Retry(instance) => instance.generation(),
        }
    }

    /// The cancellable capability id.
    pub(crate) fn attempt(&self) -> wsnet_session::AttemptId {
        match self {
            BacklogItem::Queued(prepared) => prepared.attempt(),
            BacklogItem::Retry(instance) => instance.attempt(),
        }
    }

    /// Takes the identity-owning instance. For a `Queued` item this releases the
    /// engine queue permit; the Hub's own bounded backlog is the remaining owner.
    pub(crate) fn into_instance(self) -> PreparedInstance {
        match self {
            BacklogItem::Queued(prepared) => prepared.into_instance(),
            BacklogItem::Retry(instance) => instance,
        }
    }

    /// What this item costs the finite backlog ledger, including its prefix.
    fn framed_size(&self) -> usize {
        self.bytes().len().saturating_add(ENVELOPE_PREFIX_BYTES)
    }
}

/// The bounded, ordered, single-owner backlog of accounted business items.
///
/// The bounds are the frozen ones: at most `MAX_IN_FLIGHT_RECORDS` records and at
/// most `SESSION_WINDOW_BYTES` of framed wire bytes. Overflow is recorded instead
/// of silently dropping a record, exactly like the legacy response-only queue.
#[derive(Debug, Default)]
pub(crate) struct BusinessBacklog {
    items: VecDeque<BacklogItem>,
    wire_bytes: usize,
    overflowed: bool,
}

impl BusinessBacklog {
    /// Whether one more `framed`-byte record fits both frozen bounds.
    fn fits(len: usize, wire_bytes: usize, framed: usize) -> bool {
        len < MAX_IN_FLIGHT_RECORDS as usize
            && wire_bytes.saturating_add(framed) <= SESSION_WINDOW_BYTES as usize
    }

    /// Queues one owned item at the back, or reports that the bound was reached.
    pub(crate) fn push(&mut self, item: BacklogItem) -> bool {
        let framed = item.framed_size();
        if !Self::fits(self.items.len(), self.wire_bytes, framed) {
            self.overflowed = true;
            return false;
        }
        self.wire_bytes += framed;
        self.items.push_back(item);
        true
    }

    /// Puts an item back at the front, preserving FIFO after a refused start.
    ///
    /// This is only ever called with an item that was just taken out, so it cannot
    /// exceed the bound.
    pub(crate) fn push_front(&mut self, item: BacklogItem) {
        self.wire_bytes = self.wire_bytes.saturating_add(item.framed_size());
        self.items.push_front(item);
    }

    /// Takes the oldest item.
    pub(crate) fn pop_front(&mut self) -> Option<BacklogItem> {
        let item = self.items.pop_front()?;
        self.wire_bytes = self.wire_bytes.saturating_sub(item.framed_size());
        Some(item)
    }

    /// Takes at most `max_records` oldest items within `max_bytes` of envelopes.
    pub(crate) fn take_front(&mut self, max_records: usize, max_bytes: usize) -> Vec<BacklogItem> {
        let mut taken = Vec::new();
        let mut bytes = 0usize;
        while taken.len() < max_records {
            let Some(front) = self.items.front() else {
                break;
            };
            let framed = front.framed_size();
            if bytes.saturating_add(framed) > max_bytes {
                break;
            }
            bytes += framed;
            let Some(item) = self.pop_front() else {
                break;
            };
            taken.push(item);
        }
        taken
    }

    /// How many records are waiting.
    ///
    /// Read-only observation. The settlement paths that decide delivery read
    /// `is_empty`/`is_overflowed`, so this accessor is a ledger figure for the R08
    /// residence account and the backlog tests rather than a production input: it
    /// neither grants nor releases anything.
    pub(crate) fn len(&self) -> usize {
        self.items.len()
    }

    /// Whether the backlog holds no business item.
    pub(crate) fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    /// Framed wire bytes currently owned by the backlog.
    ///
    /// Read-only observation. The bound is enforced by [`Self::fits`] against the
    /// private field, so this accessor is a ledger figure for the R08 residence
    /// account, not an admission decision.
    pub(crate) fn wire_bytes(&self) -> usize {
        self.wire_bytes
    }

    /// Whether a bounded push was refused and the session must fail explicitly.
    pub(crate) fn is_overflowed(&self) -> bool {
        self.overflowed
    }
}

/// The synchronous frame handoff a WebSocket route needs from its sink.
///
/// This is deliberately a two-call handoff rather than a callback: the route can
/// ask whether the sink is ready WITHOUT handing over bytes, and it can hand over
/// exactly the bytes the core authorized. A third call drives the transport's own
/// buffer to the socket, because a queued frame is not a delivered frame.
pub(crate) trait WsFrameHandoff {
    /// Whether one more frame can be accepted without waiting.
    fn poll_frame_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), axum::Error>>;
    /// Hands one already-authorized frame to the sink.
    fn start_frame_send(&mut self, frame: Vec<u8>) -> Result<(), axum::Error>;
    /// Drives the sink's OWN write buffer to the underlying socket.
    ///
    /// `start_frame_send` may only queue the frame inside the transport's
    /// user-space buffer (`tokio-tungstenite` 0.24 writes eagerly only past
    /// `write_buffer_size`, 128 KiB by default), so this call is the explicit
    /// physical flush that makes an accepted frame leave the process. It never
    /// re-sends: the message is already buffered, and a `Pending` result means
    /// the transport registered this task's waker for real write readiness.
    fn poll_frame_flush(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), axum::Error>>;
}

impl WsFrameHandoff for WebSocket {
    fn poll_frame_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), axum::Error>> {
        Pin::new(self).poll_ready(cx)
    }

    fn start_frame_send(&mut self, frame: Vec<u8>) -> Result<(), axum::Error> {
        // TRAFFIC.md section 6 item 6: the record rides in a JSON text frame. An
        // envelope the carrier cannot frame is a definite non-start, which is what
        // `start_frame_send`'s `Err` means to its caller.
        let text = ws_carrier::encode_text(ws_carrier::TEXT_KIND_MESSAGE, &frame)
            .map_err(axum::Error::new)?;
        Pin::new(self).start_send(Message::Text(text))
    }

    fn poll_frame_flush(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), axum::Error>> {
        Pin::new(self).poll_flush(cx)
    }
}

/// The real WebSocket adapter, applied to the WHOLE unsplit socket.
///
/// `tokio-tungstenite` 0.24 writes the message inside `start_send` (a `WouldBlock`
/// write is buffered by the transport and reported as success, which is why the
/// adapter treats an `Ok` as accepted/queued). It never flushes inside
/// `start_send` itself, so the adapter drives `poll_frame_flush` immediately
/// after the handoff: an accepted frame must actually leave the transport's
/// user-space buffer, and a flush that is still `Pending` leaves the frame
/// charged and owed to the owning task instead of pretending it was delivered.
pub(crate) struct AxumWsTarget<'a, S: ?Sized> {
    sink: &'a mut S,
    /// The owning task's waker. Passed through to `poll_frame_ready`, so a sink
    /// that is not writable registers THIS task for readiness.
    waker: Waker,
    /// The route nomination this start belongs to.
    route: RouteGuard,
    /// Whether the last start was refused because the TRANSPORT was not writable
    /// (`Pending`), as opposed to a definite refusal error. Only the first kind
    /// retries on writability; the second waits for a genuine change, so a sink
    /// that answers `WriteBufferFull` immediately after `poll_ready` cannot spin.
    pending_transport: bool,
    /// Whether the last accepted frame is still inside the transport's own write
    /// buffer. The frame is charged; the owning task must finish this flush
    /// outside the sender gate before it starts ANY further business, and it must
    /// never hand the frame back as a new start.
    flush_owed: bool,
}

impl<'a, S: ?Sized> AxumWsTarget<'a, S> {
    /// Wraps one unsplit sink without a route or a task waker. Test-only: every
    /// production start goes through [`Self::for_route`] so it carries the route
    /// epoch and the owning task's waker.
    #[cfg(test)]
    pub(crate) fn new(sink: &'a mut S) -> Self {
        Self {
            sink,
            waker: futures_util::task::noop_waker(),
            route: RouteGuard::default(),
            pending_transport: false,
            flush_owed: false,
        }
    }

    /// Wraps one unsplit sink together with the owning task's waker and the route
    /// nomination this start belongs to.
    pub(crate) fn for_route(
        sink: &'a mut S,
        waker: Waker,
        signal: &Arc<AtomicU64>,
        epoch: u64,
    ) -> Self {
        Self {
            sink,
            waker,
            route: RouteGuard::for_epoch(signal, epoch),
            pending_transport: false,
            flush_owed: false,
        }
    }

    /// Whether the last start was refused with the transport not writable.
    pub(crate) fn saw_pending_transport(&self) -> bool {
        self.pending_transport
    }

    /// Whether the last accepted frame still owes a native flush.
    pub(crate) fn owes_flush(&self) -> bool {
        self.flush_owed
    }
}

impl<S: WsFrameHandoff + ?Sized> AuditedSink for AxumWsTarget<'_, S> {
    /// Writes one authorized frame and classifies the raw outcome.
    fn start(&mut self, envelope: &[u8]) -> RawStart {
        self.pending_transport = false;
        self.flush_owed = false;
        // The common-gate route check: it runs while the sender gate is held, so a
        // nomination that superseded this route after the item was dequeued cannot
        // still charge a physical start. Nothing is written on refusal.
        if !self.route.owns() {
            return RawStart::NotStarted;
        }
        let mut cx = Context::from_waker(&self.waker);
        match self.sink.poll_frame_ready(&mut cx) {
            // A full sink is a definite non-acceptance: the frame was not handed
            // over, so the instance stays retryable with its cached ciphertext. The
            // sink registered this task's waker, so the route resumes on real
            // transport readiness rather than on unrelated traffic.
            Poll::Pending => {
                self.pending_transport = true;
                return RawStart::NotStarted;
            }
            Poll::Ready(Err(error)) => return classify_ws_error(&error),
            Poll::Ready(Ok(())) => {}
        }
        match self.sink.start_frame_send(envelope.to_vec()) {
            Ok(()) => match self.sink.poll_frame_flush(&mut cx) {
                // The frame left the transport's user-space buffer.
                Poll::Ready(Ok(())) => RawStart::Accepted,
                // The handoff already succeeded, so this is not a refusal: the
                // frame may have left. It is charged as uncertain and never
                // retried, because retrying would write a second copy.
                Poll::Ready(Err(error)) => {
                    tracing::warn!(
                        %error,
                        "an accounted websocket frame failed to flush after its handoff"
                    );
                    RawStart::Uncertain
                }
                // Accepted and charged: the frame is inside the transport's buffer
                // and this task now owes the flush. Returning `NotStarted` here
                // would re-send and double-charge the SAME start, which is exactly
                // what the frozen native-acceptance accounting forbids.
                Poll::Pending => {
                    self.flush_owed = true;
                    RawStart::Accepted
                }
            },
            Err(error) => classify_ws_error(&error),
        }
    }
}

/// Classifies one `axum::Error` from a WebSocket sink into the core's raw outcome.
///
/// A definite refusal is a refusal only when the locked `tungstenite` 0.24 error
/// enum says the bytes never left the process. An unclassifiable error after the
/// handoff attempt is `Uncertain`: it is charged, never refunded.
pub(crate) fn classify_ws_error(error: &axum::Error) -> RawStart {
    match ws_error_of(error) {
        Some(WsError::ConnectionClosed | WsError::AlreadyClosed) => RawStart::NotStarted,
        Some(WsError::Protocol(ProtocolError::SendAfterClosing)) => RawStart::NotStarted,
        // The transport returns the frame inside this variant, which is how the
        // design knows the frame was NOT written. The returned frame is discarded:
        // a retry re-uses the instance's own immutable ciphertext, never transport
        // bytes that may have been masked or partially transformed.
        Some(WsError::WriteBufferFull(_)) => RawStart::NotStarted,
        Some(_) | None => RawStart::Uncertain,
    }
}

/// The locked `tungstenite` error inside an `axum::Error`, if it is one.
///
/// `axum` boxes the inner error, so the classification goes through
/// `Error::source`; `Error::into_inner` is the equivalent owning form used in a
/// unit test.
fn ws_error_of(error: &axum::Error) -> Option<&WsError> {
    let source: &(dyn StdError + 'static) = error.source()?;
    source.downcast_ref::<WsError>()
}

/// One accounted POST response body that still owns the logical items it carries.
///
/// The core's [`AccountedPostBody`] charges the whole surviving batch at its first
/// DATA handoff. This wrapper adds the Hub half of the contract: an item that was
/// detached from its pre-reservation and frozen into the batch is handed back to
/// the session's backlog unless the batch actually reached that handoff. A body
/// that is dropped unpolled, cancelled or refused therefore costs zero start and
/// zero charge and loses no unstarted copy.
pub(crate) struct LeasedPostBody {
    inner: AccountedPostBody,
    session: SharedSession,
    /// The route this response held while it streamed, so a switch can revoke it.
    route: RouteNomination,
    retryable: Vec<BacklogItem>,
    charged: bool,
}

impl LeasedPostBody {
    fn new(
        inner: AccountedPostBody,
        session: SharedSession,
        route: RouteNomination,
        retryable: Vec<BacklogItem>,
    ) -> Self {
        Self {
            inner,
            session,
            route,
            retryable,
            charged: false,
        }
    }

    /// The exact signed bytes, before or after polling.
    #[cfg(test)]
    pub(crate) fn bytes(&self) -> &Bytes {
        self.inner.bytes()
    }
}

impl HttpBody for LeasedPostBody {
    type Data = Bytes;
    type Error = SubmissionBodyError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Bytes>, SubmissionBodyError>>> {
        let this = self.get_mut();
        match Pin::new(&mut this.inner).poll_frame(cx) {
            Poll::Ready(Some(Ok(frame))) => {
                // The authoritative charge point. A later transport error cannot
                // refund it, so the lease stops owning these items here.
                if !this.charged {
                    // R08 E4: the POST route's physical start is the first DATA
                    // handoff, which the frozen contract classifies `Accepted`.
                    this.session.note_physical_start(PhysicalStart::Accepted);
                }
                this.charged = true;
                Poll::Ready(Some(Ok(frame)))
            }
            Poll::Ready(Some(Err(error))) => Poll::Ready(Some(Err(error))),
            Poll::Ready(None) => Poll::Ready(None),
            Poll::Pending => Poll::Pending,
        }
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> http_body::SizeHint {
        self.inner.size_hint()
    }
}

impl Drop for LeasedPostBody {
    fn drop(&mut self) {
        if !self.charged && !self.retryable.is_empty() {
            // Zero start and zero charge: the unstarted copies return to the
            // session backlog, in their original FIFO order. R08 E4 observes this
            // hand-back as a count, so a dropped/cancelled/superseded body is
            // distinguishable from one that reached its first DATA.
            self.session.note_unstarted_body_requeued();
            self.session
                .requeue_accounted(std::mem::take(&mut self.retryable));
        }
        // The response no longer streams, so it stops owning delivery. A stale
        // release is a no-op, which is exactly the superseded case.
        self.session.release_route(self.route);
    }
}

/// Builds one accounted POST response body from owned backlog items.
///
/// The framing is computed once, immutably, by the same carrier encoder the legacy
/// path uses, so the signed bytes are exactly the wire bytes. Each item's
/// unstarted pre-reservation is released first, and the frozen batch re-reserves
/// those exact identities once at its first DATA handoff; a freeze refusal returns
/// the still-owned items so the caller can requeue them and release the route.
pub(crate) fn prepare_accounted_post(
    session: &SharedSession,
    core: &SubmissionCore,
    carrier: Carrier,
    route: RouteNomination,
    items: Vec<BacklogItem>,
) -> Result<LeasedPostBody, Vec<BacklogItem>> {
    let mut envelopes = Vec::with_capacity(items.len());
    let mut records = Vec::with_capacity(items.len());
    for item in &items {
        envelopes.push(item.bytes().to_vec());
        if let Some(record) = item.record() {
            records.push(record.clone());
        }
    }
    let Ok(encoded) = carrier.encode(&envelopes) else {
        return Err(items);
    };
    let mut retryable = Vec::with_capacity(items.len());
    for item in items {
        let mut instance = item.into_instance();
        // Keep the identity and the packet number; release only the unstarted
        // budget hold, because the frozen batch is the representation that
        // charges this record.
        instance.detach_unstarted_reservation();
        retryable.push(BacklogItem::Retry(instance));
    }
    match core.freeze_post_batch(Bytes::from(encoded), records) {
        Ok(batch) => {
            // A superseding route must be able to refuse this batch's first DATA
            // without polling the body: registering the batch capability lets the
            // same-gate first-DATA revalidation do it. A registration that lost the
            // race cancels the batch immediately.
            session.register_route_cancel(route, batch.attempt());
            Ok(LeasedPostBody::new(
                batch.into_body(),
                Arc::clone(session),
                route,
                retryable,
            ))
        }
        Err(_) => Err(retryable),
    }
}

/// What one accounted WebSocket drain round did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum WsDrainReport {
    /// The route started what it could and has nothing left it may start.
    Drained,
    /// The transport reported itself not writable (`Pending`). The item is back at
    /// the front of the backlog, and the caller must wait for the sink's own
    /// readiness wake before retrying. The start registered the owning task's
    /// waker, so that wake is real transport readiness, not unrelated traffic.
    TransportBlocked,
    /// A definite refusal (a classified transport error, revocation or close). The
    /// item is back at the front; the caller must wait for a genuine change rather
    /// than for writability, which is what keeps a sink that answers
    /// `WriteBufferFull` right after `poll_ready` from spinning this loop.
    Refused,
    /// A definite refusal by the shared recovery budget: the item is back at the
    /// front with zero charge and the caller must additionally arm the budget's own
    /// finite next-change deadline. A pure window exhaustion publishes no change of
    /// its own, so waiting only on a revocation/close would stall delivery until
    /// unrelated carrier activity; the deadline is a wake hint, never a grant (the
    /// retry re-runs the fresh authoritative gate).
    BudgetRefused,
    /// The last accepted frame is charged, but its native flush is still `Pending`:
    /// it sits inside the transport's own write buffer. The caller MUST finish that
    /// flush for real write readiness BEFORE it starts any further business, and it
    /// must never requeue, restart, refund or re-charge this frame.
    FlushPending,
}

/// Drains the session's backlog over one unsplit WebSocket while `route` owns it.
///
/// Each item is taken under the session's pump lock but STARTED after that lock is
/// released, so a native start never runs under a Hub queue lock. The start itself
/// re-checks route ownership INSIDE the sender gate through [`RouteGuard`], which
/// closes the dequeue-versus-supersede window. A definite refusal hands the same
/// identity back to the front of the backlog and ends this round, so a full socket
/// buffer cannot spin.
///
/// An accepted frame whose native flush is still owed ends the round with
/// [`WsDrainReport::FlushPending`]: the frame is already charged, so nothing is
/// requeued, and the owning task finishes the physical flush outside the sender gate
/// before the next business item is started.
///
/// `waker` must be the owning task's waker: the sink registers it when it is not
/// writable, which is what lets this route resume on transport readiness instead of
/// on unrelated incoming or legacy traffic.
pub(crate) fn drain_accounted_ws<S: WsFrameHandoff + ?Sized>(
    session: &SharedSession,
    route: RouteNomination,
    socket: &mut S,
    waker: &Waker,
) -> WsDrainReport {
    let core = session.handle.submission();
    let signal = session.route_epoch_signal();
    while session.route_is_current(route) {
        let Some(item) = session.take_accounted_item(route) else {
            return WsDrainReport::Drained;
        };
        if !session.route_is_current(route) {
            // Ownership changed between the pop and the start: give the item back
            // instead of starting it under a route that no longer owns delivery.
            tracing::debug!(
                attempt = item.attempt().get(),
                generation = item.generation().get(),
                "a superseded route handed its business item back to the backlog"
            );
            session.requeue_accounted_front(item);
            return WsDrainReport::Drained;
        }
        // The target borrows the socket only for the synchronous start, so the
        // owning-task flush below can use the socket again outside the gate.
        let (receipt, flush_owed, pending_transport) = {
            let mut target =
                AxumWsTarget::for_route(&mut *socket, waker.clone(), &signal, route.epoch());
            let receipt = core.start(item.into_instance(), &mut target);
            (receipt, target.owes_flush(), target.saw_pending_transport())
        };
        // R08 E4: record the Hub's own classification of this physical start from the
        // actual `StartOutcome`, before the arm-specific handling below.
        session.note_physical_start(physical_start_of(
            &receipt.outcome,
            pending_transport,
            receipt.error.is_some(),
        ));
        match receipt.outcome {
            StartOutcome::Accepted | StartOutcome::Uncertain => {
                if flush_owed {
                    // The frame is charged and inside the transport buffer. The
                    // caller finishes this flush before any further business; the
                    // SAME start is never re-run, so the frame is never written or
                    // charged twice.
                    return WsDrainReport::FlushPending;
                }
            }
            StartOutcome::NotStarted => {
                let budget_refused = receipt
                    .error
                    .as_ref()
                    .is_some_and(|error| matches!(error, SubmissionError::Budget(_)));
                let refused_by_core = receipt.error.is_some();
                // Only a transport that reported "not writable" resumes on
                // writability. A definite refusal (including `WriteBufferFull`
                // immediately after a successful `poll_ready`) waits for a genuine
                // change, so this loop can never spin on its own willingness.
                if let Some(retryable) = receipt.retryable {
                    session.requeue_accounted_front_quiet(BacklogItem::Retry(retryable));
                } else if let Some(error) = receipt.error {
                    tracing::warn!(%error, "an accounted websocket start was refused");
                }
                if !session.route_is_current(route) {
                    // The guard refused while a supersede was in flight; ownership
                    // is gone, so this round is simply over.
                    return WsDrainReport::Drained;
                }
                return if !refused_by_core && pending_transport {
                    WsDrainReport::TransportBlocked
                } else if budget_refused {
                    WsDrainReport::BudgetRefused
                } else {
                    WsDrainReport::Refused
                };
            }
        }
    }
    WsDrainReport::Drained
}

/// The R08 E4 typed classification of one physical start, from the core's own
/// `StartOutcome` plus the adapter's transport-readiness observation.
///
/// This is the Hub's *actual* classification, not a JSON flag: the counter the
/// residence snapshot reports is incremented with exactly the verdict the frozen
/// contract used, so a test can assert that a real failed generation produced
/// `NotStarted`/`Uncertain` rather than inferring it from echoed bytes.
fn physical_start_of(
    outcome: &StartOutcome,
    pending_transport: bool,
    refused_by_core: bool,
) -> PhysicalStart {
    match outcome {
        StartOutcome::Accepted => PhysicalStart::Accepted,
        StartOutcome::Uncertain => PhysicalStart::Uncertain,
        StartOutcome::NotStarted => {
            if pending_transport && !refused_by_core {
                PhysicalStart::TransportPending
            } else {
                PhysicalStart::NotStarted
            }
        }
    }
}

/// Whether one engine envelope carries an owned business identity.
pub(crate) fn is_accounted_business(provenance: &wsnet_session::OutboundProvenance) -> bool {
    matches!(
        provenance,
        wsnet_session::OutboundProvenance::Business { .. }
    )
}

/// The SSE route's start target: one authorized envelope becomes one SSE event.
///
/// An SSE subscription hands bytes to the HTTP stack instead of to a socket sink,
/// so the adapter owns the event payload rather than a transport buffer. It works
/// on an immutable copy of the core's cached ciphertext, and it is reached only
/// through [`SubmissionCore::start`], so the charge still happens at exactly the
/// first DATA handoff and nowhere else.
#[derive(Debug, Default)]
struct SseEventTarget {
    payload: Option<Vec<u8>>,
    /// The nomination this start belongs to, checked inside the sender gate.
    route: RouteGuard,
}

impl SseEventTarget {
    /// A target bound to one route nomination.
    fn for_route(signal: &Arc<AtomicU64>, epoch: u64) -> Self {
        Self {
            payload: None,
            route: RouteGuard::for_epoch(signal, epoch),
        }
    }
}

impl AuditedSink for SseEventTarget {
    fn start(&mut self, envelope: &[u8]) -> RawStart {
        if !self.route.owns() {
            return RawStart::NotStarted;
        }
        self.payload = Some(envelope.to_vec());
        RawStart::Accepted
    }
}

/// Starts and encodes at most ONE owned business item for the SSE route.
///
/// `None` means either "no item is ready" or "this nomination no longer owns
/// delivery"; either way the caller keeps serving its legacy fan-out and retries
/// on the next wake. A definite refusal hands the same identity back and stops.
pub(crate) fn drain_accounted_sse(
    session: &SharedSession,
    route: RouteNomination,
) -> Option<Vec<u8>> {
    let core = session.handle.submission();
    if !session.route_is_current(route) {
        return None;
    }
    let item = session.take_accounted_item(route)?;
    if !session.route_is_current(route) {
        session.requeue_accounted_front(item);
        return None;
    }
    let signal = session.route_epoch_signal();
    let mut target = SseEventTarget::for_route(&signal, route.epoch());
    let receipt = core.start(item.into_instance(), &mut target);
    // R08 E4: the SSE route's physical start is classified from the same
    // `StartOutcome`; "accepted here" means the event payload was handed to the HTTP
    // stack, which is the SSE analogue of a transport handoff.
    session.note_physical_start(physical_start_of(
        &receipt.outcome,
        false,
        receipt.error.is_some(),
    ));
    match receipt.outcome {
        StartOutcome::Accepted | StartOutcome::Uncertain => {
            let payload = target.payload?;
            match wsnet_transport::sse::encode(&[payload]) {
                Ok(event) => Some(event),
                Err(error) => {
                    tracing::warn!(%error, "cannot frame an accounted SSE event");
                    None
                }
            }
        }
        StartOutcome::NotStarted => {
            if let Some(retryable) = receipt.retryable {
                session.requeue_accounted_front_quiet(BacklogItem::Retry(retryable));
            } else if let Some(error) = receipt.error {
                tracing::warn!(%error, "an accounted SSE start was refused");
            }
            None
        }
    }
}

/// One accounted POST response batch is bounded by the frozen record limit.
pub(crate) const MAX_ACCOUNTED_BATCH_RECORDS: usize = wsnet_limits::MAX_POST_BATCH_RECORDS;

/// One accounted POST response batch is bounded by the frozen byte limit.
pub(crate) const MAX_ACCOUNTED_BATCH_BYTES: usize = wsnet_limits::MAX_POST_BATCH_BYTES;

#[cfg(test)]
mod tests {
    use super::*;
    use wsnet_crypto::{Psk, SessionKeys};
    use wsnet_protocol::MessageKind;
    use wsnet_session::{
        business_lane, empty_metadata, FrozenPostBatch, Session, SessionConfig, Side, TrafficClass,
    };

    use crate::session::SessionEntry;

    fn keys() -> SessionKeys {
        SessionKeys::derive(&Psk::from_bytes([7; 32]), b"auth", b"authok")
    }

    fn session_entry(session_id: [u8; 16], epoch: [u8; 16]) -> SharedSession {
        let config = SessionConfig::new("hub-a", "node-a", session_id, epoch, Side::Hub);
        let session = Session::new(config, keys());
        Arc::new(SessionEntry::new(
            session_id,
            epoch,
            "node-a".to_string(),
            "key-a".to_string(),
            [3; 16],
            [4; 16],
            1_900_000_000,
            Arc::new(keys()),
            session,
        ))
    }

    /// Builds one real owned business item from a standalone engine session.
    fn owned_item(payload: &[u8]) -> BacklogItem {
        let config = SessionConfig::new("hub-a", "node-a", [1; 16], [2; 16], Side::Hub);
        let mut session = Session::new(config, keys());
        session
            .handle
            .send_business(
                MessageKind::Data,
                empty_metadata(),
                payload.to_vec(),
                Some(1),
            )
            .expect("typed business is enqueued");
        let outbound = session.outbound.try_recv().expect("one typed envelope");
        assert!(
            !outbound.provenance().is_legacy(),
            "a typed business envelope must carry an accounted identity"
        );
        BacklogItem::Queued(outbound.into_prepared().expect("owned prepared identity"))
    }

    /// Queues one typed business record on this session and moves it to the backlog.
    fn enqueue_owned(entry: &SharedSession, payload: &[u8]) {
        entry
            .handle
            .send_business(
                MessageKind::Data,
                empty_metadata(),
                payload.to_vec(),
                Some(1),
            )
            .expect("typed business is enqueued");
        entry.flush_outbound();
    }

    /// Nominates a POST response and takes a bounded batch, as the handler does.
    fn take_batch(entry: &SharedSession) -> Vec<BacklogItem> {
        let route = entry.nominate_route(RouteKind::PostResponse);
        entry.take_accounted_batch(
            route,
            MAX_ACCOUNTED_BATCH_RECORDS,
            MAX_ACCOUNTED_BATCH_BYTES,
        )
    }

    #[test]
    fn route_authority_nominates_one_ready_route_and_stale_routes_lose_it() {
        let mut authority = RouteAuthority::default();
        let (ws, superseded) = authority.nominate(RouteKind::Ws);
        assert!(
            superseded.is_none(),
            "the first nomination supersedes nothing"
        );
        assert_eq!(ws.kind(), RouteKind::Ws);
        assert_eq!(ws.kind().name(), "ws");
        assert!(authority.is_current(ws));
        assert!(RouteGuard::for_epoch(authority.signal(), ws.epoch()).owns());

        let (post, superseded) = authority.nominate(RouteKind::PostResponse);
        assert!(superseded.is_none());
        assert!(!authority.is_current(ws), "the newer route supersedes");
        assert!(authority.is_current(post));
        assert!(
            !RouteGuard::for_epoch(authority.signal(), ws.epoch()).owns(),
            "a superseded route loses ownership at the gate-readable epoch"
        );
        assert!(RouteGuard::for_epoch(authority.signal(), post.epoch()).owns());
        assert!(
            !authority.release(ws),
            "a stale route cannot clear its replacement"
        );
        assert!(authority.is_current(post));
        assert!(authority.release(post));
        assert_eq!(authority.current(), None);
        assert!(
            !RouteGuard::for_epoch(authority.signal(), post.epoch()).owns(),
            "a released route stops owning delivery"
        );
        let (sse, _) = authority.nominate(RouteKind::Sse);
        assert!(sse.generation() > post.generation());
    }

    #[test]
    fn a_superseded_route_cancels_its_registered_post_batch() {
        let entry = session_entry([41; 16], [42; 16]);
        let core = entry.handle.submission();
        let record = core.new_business_record(1);
        let batch = core
            .freeze_post_batch(Bytes::from_static(b"x"), vec![record])
            .expect("a frozen accounted batch");
        let attempt = batch.attempt();

        let mut authority = RouteAuthority::default();
        let (post, _) = authority.nominate(RouteKind::PostResponse);
        // A frozen POST batch registers its capability while it owns the route.
        assert!(authority.attach_cancel(post, attempt));
        let (_, superseded) = authority.nominate(RouteKind::Ws);
        assert_eq!(
            superseded.map(|cancelled| cancelled.get()),
            Some(attempt.get()),
            "the superseding nomination must return the batch capability"
        );
        // A registration that lost the race reports that it did not take.
        let (stale, _) = authority.nominate(RouteKind::Sse);
        assert!(!authority.attach_cancel(post, attempt));
        assert!(authority.attach_cancel(stale, attempt));
    }

    #[test]
    fn the_backlog_ledger_keeps_both_frozen_bounds() {
        assert!(BusinessBacklog::fits(0, 0, 1));
        assert!(!BusinessBacklog::fits(MAX_IN_FLIGHT_RECORDS as usize, 0, 1));
        assert!(!BusinessBacklog::fits(0, SESSION_WINDOW_BYTES as usize, 1));

        let mut backlog = BusinessBacklog::default();
        for payload in [
            b"first".as_slice(),
            b"second".as_slice(),
            b"third".as_slice(),
        ] {
            assert!(backlog.push(owned_item(payload)));
        }
        assert_eq!(backlog.len(), 3);
        assert!(backlog.wire_bytes() > 0);
        assert!(!backlog.is_overflowed());
        assert!(!backlog.is_empty());

        let taken = backlog.pop_front().expect("oldest item");
        let taken_len = taken.bytes().len();
        backlog.push_front(taken);
        assert_eq!(backlog.len(), 3, "a refused start must not lose the item");
        assert_eq!(
            backlog.pop_front().expect("oldest item").bytes().len(),
            taken_len,
            "the requeued item is still the oldest"
        );

        let batch = backlog.take_front(1, usize::MAX);
        assert_eq!(batch.len(), 1, "bounded batches keep FIFO");
        assert_eq!(backlog.len(), 1);
    }

    #[test]
    fn all_five_ordered_kinds_are_business_and_control_kinds_are_not() {
        for kind in [
            MessageKind::Data,
            MessageKind::Datagram,
            MessageKind::Fin,
            MessageKind::OpenResult,
            MessageKind::Ready,
        ] {
            assert!(
                business_lane(kind).is_some(),
                "{kind:?} is ordered business"
            );
            assert!(matches!(
                wsnet_session::traffic_class(kind),
                TrafficClass::Business(_)
            ));
        }
        for kind in [
            MessageKind::Progress,
            MessageKind::Resume,
            MessageKind::Reset,
            MessageKind::Ping,
        ] {
            assert!(business_lane(kind).is_none(), "{kind:?} is control");
            assert!(matches!(
                wsnet_session::traffic_class(kind),
                TrafficClass::Control
            ));
        }
    }

    #[test]
    fn session_flush_sends_accounted_business_to_the_backlog_not_the_broadcast() {
        let entry = session_entry([5; 16], [6; 16]);
        let mut downlink = entry.downlink.subscribe();

        entry
            .handle
            .send_business(
                MessageKind::Data,
                empty_metadata(),
                b"accounted".to_vec(),
                Some(1),
            )
            .expect("typed business");
        entry.flush_outbound();
        assert_eq!(entry.accounted_backlog_len(), 1);
        assert!(
            downlink.try_recv().is_err(),
            "an accounted business record must not be broadcast as well"
        );

        // Legacy byte output keeps the existing fan-out path and is never
        // represented as an accounted identity.
        entry
            .handle
            .send(MessageKind::Ping, empty_metadata(), Vec::new())
            .expect("legacy control");
        entry.flush_outbound();
        assert!(downlink.try_recv().is_ok(), "legacy bytes still fan out");
        assert_eq!(entry.accounted_backlog_len(), 1);

        let route = entry.nominate_route(RouteKind::Ws);
        assert!(entry.take_accounted_item(route).is_some());
        assert_eq!(entry.accounted_backlog_len(), 0);
    }

    #[test]
    fn typed_control_keeps_its_independent_lane_out_of_the_business_backlog() {
        let entry = session_entry([7; 16], [8; 16]);
        let mut downlink = entry.downlink.subscribe();
        entry
            .handle
            .send_control_typed(MessageKind::Ping, empty_metadata(), Vec::new(), None)
            .expect("typed control");
        entry.flush_outbound();
        assert!(
            downlink.try_recv().is_ok(),
            "control stays on its own independent lane"
        );
        assert_eq!(
            entry.accounted_backlog_len(),
            0,
            "control never borrows ordered business capacity"
        );
    }

    #[test]
    fn stale_route_cannot_take_an_item_and_losing_ownership_requeues_it() {
        let entry = session_entry([9; 16], [10; 16]);
        entry
            .handle
            .send_business(
                MessageKind::Data,
                empty_metadata(),
                b"owned".to_vec(),
                Some(1),
            )
            .expect("typed business");
        entry.flush_outbound();

        let ws = entry.nominate_route(RouteKind::Ws);
        let item = entry
            .take_accounted_item(ws)
            .expect("the nominated route takes it");
        let _post = entry.nominate_route(RouteKind::PostResponse);
        assert!(!entry.route_is_current(ws));
        entry.requeue_accounted_front(item);
        assert_eq!(
            entry.accounted_backlog_len(),
            1,
            "no unstarted copy is lost"
        );
        assert!(
            entry.take_accounted_item(ws).is_none(),
            "a stale nomination may not take new items"
        );
        let current = entry.nominate_route(RouteKind::PostResponse);
        assert!(entry.take_accounted_item(current).is_some());
    }

    #[derive(Debug)]
    struct ScriptedSink {
        ready: Poll<()>,
        outcome: Option<axum::Error>,
        /// How many `poll_frame_flush` calls still answer `Pending` before the
        /// transport's own write buffer is considered drained.
        flush_pending: usize,
        /// A terminal error reported by `poll_frame_flush` after a handoff.
        flush_error: Option<axum::Error>,
        /// Every frame handed to `start_frame_send`.
        seen: Vec<Vec<u8>>,
        /// Every `poll_frame_flush` call, so a test can prove the native flush was
        /// actually driven (and not skipped or repeated through a second start).
        flushes: usize,
        /// The waker the adapter passed into the transport, so a test can prove a
        /// non-noop task waker reached the sink.
        saw_waker: Option<Waker>,
    }

    impl ScriptedSink {
        fn ready(outcome: Option<axum::Error>) -> Self {
            Self {
                ready: Poll::Ready(()),
                outcome,
                flush_pending: 0,
                flush_error: None,
                seen: Vec::new(),
                flushes: 0,
                saw_waker: None,
            }
        }
    }

    impl WsFrameHandoff for ScriptedSink {
        fn poll_frame_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), axum::Error>> {
            self.saw_waker = Some(cx.waker().clone());
            match self.ready {
                Poll::Pending => Poll::Pending,
                Poll::Ready(()) => Poll::Ready(Ok(())),
            }
        }

        fn start_frame_send(&mut self, frame: Vec<u8>) -> Result<(), axum::Error> {
            self.seen.push(frame);
            match self.outcome.take() {
                Some(error) => Err(error),
                None => Ok(()),
            }
        }

        fn poll_frame_flush(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), axum::Error>> {
            self.saw_waker = Some(cx.waker().clone());
            self.flushes += 1;
            if let Some(error) = self.flush_error.take() {
                return Poll::Ready(Err(error));
            }
            if self.flush_pending > 0 {
                self.flush_pending -= 1;
                return Poll::Pending;
            }
            Poll::Ready(Ok(()))
        }
    }

    #[test]
    fn write_buffer_full_refusal_charges_nothing_and_keeps_the_ciphertext() {
        let entry = session_entry([11; 16], [12; 16]);
        let core = entry.handle.submission();
        let record = core.new_business_record(15);
        let prepared = core
            .prepare(&record, wsnet_session::BusinessLane::Data, b"fifteen bytes")
            .expect("prepared");
        let cached = prepared.bytes().clone();
        let mut sink = ScriptedSink::ready(Some(axum::Error::new(WsError::WriteBufferFull(
            tokio_tungstenite::tungstenite::Message::Binary(vec![1, 2, 3]),
        ))));
        let mut target = AxumWsTarget::new(&mut sink);
        let receipt = core.start(prepared, &mut target);
        assert_eq!(receipt.outcome, StartOutcome::NotStarted);
        assert_eq!(
            core.snapshot().original_payload,
            0,
            "a definite refusal is not charged"
        );
        assert_eq!(core.attempts(), 0);
        let retryable = receipt.retryable.expect("the same identity is retryable");
        assert_eq!(
            retryable.bytes(),
            &cached,
            "a retry re-uses the original immutable ciphertext"
        );
    }

    #[test]
    fn an_unclassifiable_error_after_the_handoff_is_uncertain_and_charged() {
        let entry = session_entry([13; 16], [14; 16]);
        let core = entry.handle.submission();
        let record = core.new_business_record(4);
        let prepared = core
            .prepare(&record, wsnet_session::BusinessLane::Data, b"four")
            .expect("prepared");
        let mut sink = ScriptedSink::ready(Some(axum::Error::new(std::io::Error::other(
            "unknown transport failure",
        ))));
        let mut target = AxumWsTarget::new(&mut sink);
        let receipt = core.start(prepared, &mut target);
        assert_eq!(receipt.outcome, StartOutcome::Uncertain);
        assert_eq!(core.snapshot().original_payload, 4);
        assert_eq!(core.attempts(), 1);
        assert!(
            receipt.retryable.is_none(),
            "an uncertain write is not refunded"
        );
    }

    #[test]
    fn accepted_websocket_frame_carries_exactly_the_authorized_bytes() {
        let entry = session_entry([15; 16], [16; 16]);
        let core = entry.handle.submission();
        let record = core.new_business_record(5);
        let prepared = core
            .prepare(&record, wsnet_session::BusinessLane::Data, b"bytes")
            .expect("prepared");
        let expected = prepared.bytes().clone();
        let mut sink = ScriptedSink::ready(None);
        let mut target = AxumWsTarget::new(&mut sink);
        let receipt = core.start(prepared, &mut target);
        assert_eq!(receipt.outcome, StartOutcome::Accepted);
        assert_eq!(core.snapshot().original_payload, 5);
        assert_eq!(core.attempts(), 1);
        assert!(!expected.is_empty());
        assert_eq!(
            sink.seen,
            vec![expected.to_vec()],
            "the accepted frame is byte-identical to the authorized envelope"
        );
    }

    #[test]
    fn the_axum_error_downcast_classifies_the_locked_error_enum() {
        let write_full = axum::Error::new(WsError::WriteBufferFull(
            tokio_tungstenite::tungstenite::Message::Binary(Vec::new()),
        ));
        assert_eq!(classify_ws_error(&write_full), RawStart::NotStarted);
        assert_eq!(classify_ws_error_owned(write_full), RawStart::NotStarted);

        assert_eq!(
            classify_ws_error(&axum::Error::new(WsError::AlreadyClosed)),
            RawStart::NotStarted
        );
        assert_eq!(
            classify_ws_error(&axum::Error::new(WsError::ConnectionClosed)),
            RawStart::NotStarted
        );
        assert_eq!(
            classify_ws_error(&axum::Error::new(WsError::Protocol(
                ProtocolError::SendAfterClosing
            ))),
            RawStart::NotStarted
        );
        assert_eq!(
            classify_ws_error(&axum::Error::new(WsError::AttackAttempt)),
            RawStart::Uncertain
        );
        assert_eq!(
            classify_ws_error(&axum::Error::new(std::io::Error::other(
                "not a websocket error"
            ))),
            RawStart::Uncertain
        );
    }

    /// R08 E4: the Hub's start classification comes from the **actual** core outcome
    /// and the adapter's transport observation, and recording it changes no
    /// accounting.
    ///
    /// Each arm drives a real `SubmissionCore::start` through the real
    /// `AxumWsTarget` adapter (the same adapter the shipped WebSocket route uses) and
    /// classifies the receipt it returns. The counters are plain observations: they
    /// grant, reserve, refund and advance nothing.
    #[test]
    fn the_typed_start_classification_is_read_from_the_real_outcome() {
        let entry = session_entry([17; 16], [18; 16]);
        let core = entry.handle.submission();
        let baseline = entry.residency_snapshot();

        // Accepted: the adapter handed the frame over and the native flush completed.
        let record = core.new_business_record(6);
        let prepared = core
            .prepare(&record, wsnet_session::BusinessLane::Data, b"accepted")
            .expect("prepared");
        let mut sink = ScriptedSink::ready(None);
        let mut target = AxumWsTarget::new(&mut sink);
        let receipt = core.start(prepared, &mut target);
        assert_eq!(receipt.outcome, StartOutcome::Accepted);
        let pending = target.saw_pending_transport();
        entry.note_physical_start(physical_start_of(
            &receipt.outcome,
            pending,
            receipt.error.is_some(),
        ));
        assert_eq!(entry.residency_snapshot().physical_starts_accepted, 1);

        // NotStarted: a definite pre-write refusal (`AlreadyClosed`), zero charge.
        let record = core.new_business_record(7);
        let prepared = core
            .prepare(&record, wsnet_session::BusinessLane::Data, b"refused")
            .expect("prepared");
        let mut sink = ScriptedSink::ready(Some(axum::Error::new(WsError::AlreadyClosed)));
        let mut target = AxumWsTarget::new(&mut sink);
        let receipt = core.start(prepared, &mut target);
        assert_eq!(receipt.outcome, StartOutcome::NotStarted);
        let pending = target.saw_pending_transport();
        assert!(!pending, "a definite refusal is not transport readiness");
        entry.note_physical_start(physical_start_of(
            &receipt.outcome,
            pending,
            receipt.error.is_some(),
        ));
        assert_eq!(entry.residency_snapshot().physical_starts_not_started, 1);

        // TransportPending: the native transport was not writable, so nothing was
        // written and the instance stays retryable.
        let record = core.new_business_record(8);
        let prepared = core
            .prepare(&record, wsnet_session::BusinessLane::Data, b"pending")
            .expect("prepared");
        let mut sink = ScriptedSink::ready(None);
        sink.ready = Poll::Pending;
        let mut target = AxumWsTarget::new(&mut sink);
        let receipt = core.start(prepared, &mut target);
        assert_eq!(receipt.outcome, StartOutcome::NotStarted);
        let pending = target.saw_pending_transport();
        assert!(pending, "a full native sink is the transport-pending state");
        entry.note_physical_start(physical_start_of(
            &receipt.outcome,
            pending,
            receipt.error.is_some(),
        ));
        assert_eq!(
            entry.residency_snapshot().physical_starts_transport_pending,
            1
        );

        // Uncertain: an unclassifiable post-handoff error is charged, never refunded.
        let record = core.new_business_record(9);
        let prepared = core
            .prepare(&record, wsnet_session::BusinessLane::Data, b"uncertain")
            .expect("prepared");
        let mut sink = ScriptedSink::ready(Some(axum::Error::new(std::io::Error::other(
            "unknown transport failure",
        ))));
        let mut target = AxumWsTarget::new(&mut sink);
        let receipt = core.start(prepared, &mut target);
        assert_eq!(receipt.outcome, StartOutcome::Uncertain);
        let pending = target.saw_pending_transport();
        entry.note_physical_start(physical_start_of(
            &receipt.outcome,
            pending,
            receipt.error.is_some(),
        ));
        assert_eq!(entry.residency_snapshot().physical_starts_uncertain, 1);

        let after = entry.residency_snapshot();
        assert_eq!(after.physical_starts_accepted, 1);
        assert_eq!(after.physical_starts_uncertain, 1);
        assert_eq!(after.physical_starts_not_started, 1);
        assert_eq!(after.physical_starts_transport_pending, 1);
        // Observations changed no accounting term.
        assert_eq!(after.post_pending_bytes, baseline.post_pending_bytes);
        assert_eq!(after.backlog_wire_bytes, baseline.backlog_wire_bytes);
        assert_eq!(
            after.physical_starts_accepted
                + after.physical_starts_uncertain
                + after.physical_starts_not_started
                + after.physical_starts_transport_pending,
            4,
            "every real start was classified exactly once"
        );
    }

    /// The same classification, through the owning `into_inner` accessor.
    fn classify_ws_error_owned(error: axum::Error) -> RawStart {
        match error.into_inner().downcast::<WsError>() {
            Ok(error) => classify_ws_error(&axum::Error::new(*error)),
            Err(_) => RawStart::Uncertain,
        }
    }

    /// A real in-memory `tokio-tungstenite` sink, so the adapter is exercised
    /// against the actual locked transport rather than a mock only.
    struct RealSink(tokio_tungstenite::WebSocketStream<tokio::io::DuplexStream>);

    impl WsFrameHandoff for RealSink {
        fn poll_frame_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), axum::Error>> {
            match Pin::new(&mut self.0).poll_ready(cx) {
                Poll::Ready(result) => Poll::Ready(result.map_err(axum::Error::new)),
                Poll::Pending => Poll::Pending,
            }
        }

        fn start_frame_send(&mut self, frame: Vec<u8>) -> Result<(), axum::Error> {
            // The real adapter frames a record as JSON text; the test sink does the
            // same so the adapter is exercised against the shipped shape.
            let text = ws_carrier::encode_text(ws_carrier::TEXT_KIND_MESSAGE, &frame)
                .map_err(axum::Error::new)?;
            Pin::new(&mut self.0)
                .start_send(tokio_tungstenite::tungstenite::Message::Text(text))
                .map_err(axum::Error::new)
        }

        fn poll_frame_flush(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), axum::Error>> {
            match Pin::new(&mut self.0).poll_flush(cx) {
                Poll::Ready(Ok(())) => Poll::Ready(Ok(())),
                Poll::Ready(Err(error)) => Poll::Ready(Err(axum::Error::new(error))),
                Poll::Pending => Poll::Pending,
            }
        }
    }

    #[tokio::test]
    async fn a_real_websocket_sink_receives_the_exact_cached_envelope() {
        use futures_util::StreamExt;
        use tokio_tungstenite::tungstenite::protocol::Role;

        let (server_io, client_io) = tokio::io::duplex(1 << 16);
        let sink =
            tokio_tungstenite::WebSocketStream::from_raw_socket(server_io, Role::Server, None)
                .await;
        let mut client =
            tokio_tungstenite::WebSocketStream::from_raw_socket(client_io, Role::Client, None)
                .await;

        let entry = session_entry([17; 16], [18; 16]);
        let core = entry.handle.submission();
        let record = core.new_business_record(6);
        let prepared = core
            .prepare(&record, wsnet_session::BusinessLane::Data, b"sealed")
            .expect("prepared");
        let expected = prepared.bytes().clone();
        let mut real = RealSink(sink);
        let mut target = AxumWsTarget::new(&mut real);
        let receipt = core.start(prepared, &mut target);
        assert_eq!(receipt.outcome, StartOutcome::Accepted);

        let frame = client
            .next()
            .await
            .expect("one frame")
            .expect("a valid frame");
        match frame {
            tokio_tungstenite::tungstenite::Message::Text(text) => {
                let (_kind, bytes) = ws_carrier::decode_text(&text).expect("a record frame");
                assert_eq!(Bytes::from(bytes), expected)
            }
            other => panic!("unexpected frame: {other:?}"),
        }
    }

    /// The dequeue-versus-supersede window: a route that lost ownership after the
    /// item was taken must refuse at the native-start gate, charge nothing, and
    /// hand the item back to the front of the FIFO.
    #[test]
    fn a_route_superseded_after_the_dequeue_starts_nothing() {
        let entry = session_entry([39; 16], [40; 16]);
        enqueue_owned(&entry, b"race");
        let ws = entry.nominate_route(RouteKind::Ws);
        let item = entry
            .take_accounted_item(ws)
            .expect("the nominated route takes it");
        // A ready carrier supersedes the route after the dequeue and before the
        // start, exactly the window the review asked about.
        let _post = entry.nominate_route(RouteKind::PostResponse);

        let signal = entry.route_epoch_signal();
        let mut sink = ScriptedSink {
            ready: Poll::Ready(()),
            outcome: None,
            flush_pending: 0,
            flush_error: None,
            seen: Vec::new(),
            flushes: 0,
            saw_waker: None,
        };
        let mut target = AxumWsTarget::for_route(
            &mut sink,
            futures_util::task::noop_waker(),
            &signal,
            ws.epoch(),
        );
        let receipt = entry
            .handle
            .submission()
            .start(item.into_instance(), &mut target);
        assert_eq!(receipt.outcome, StartOutcome::NotStarted);
        assert_eq!(receipt.charge, wsnet_session::SubmissionCharge::default());
        assert_eq!(entry.handle.submission().attempts(), 0);
        assert!(receipt.error.is_none(), "the refusal is the route guard");
        assert!(
            sink.seen.is_empty(),
            "no frame may be written by a dead route"
        );
        let retryable = receipt.retryable.expect("the unstarted copy is returned");
        entry.requeue_accounted_front(BacklogItem::Retry(retryable));
        assert_eq!(entry.accounted_backlog_len(), 1);
        assert_eq!(entry.handle.submission().attempts(), 0);
    }

    /// The gated target must pass the owning task's waker to the sink: a native
    /// start is not a bridge inside the gate that can substitute a noop waker.
    #[test]
    fn the_native_start_hands_the_task_waker_to_the_transport() {
        let entry = session_entry([43; 16], [44; 16]);
        enqueue_owned(&entry, b"waker");
        let ws = entry.nominate_route(RouteKind::Ws);
        let waker = futures_util::task::noop_waker();
        let mut sink = ScriptedSink {
            ready: Poll::Ready(()),
            outcome: None,
            flush_pending: 0,
            flush_error: None,
            seen: Vec::new(),
            flushes: 0,
            saw_waker: None,
        };
        let report = drain_accounted_ws(&entry, ws, &mut sink, &waker);
        assert_eq!(report, WsDrainReport::Drained);
        let saw = sink.saw_waker.expect("the transport observed a waker");
        assert!(saw.will_wake(&waker));
        assert_eq!(sink.seen.len(), 1, "exactly one authorized frame");
        assert_eq!(entry.handle.submission().attempts(), 1);
    }

    /// A transport that is not writable reports `TransportBlocked`, and the copy
    /// returns to the FIFO without any charge.
    #[test]
    fn a_blocked_transport_requeues_without_charging() {
        let entry = session_entry([45; 16], [46; 16]);
        enqueue_owned(&entry, b"blocked");
        let ws = entry.nominate_route(RouteKind::Ws);
        let mut sink = ScriptedSink {
            ready: Poll::Pending,
            outcome: None,
            flush_pending: 0,
            flush_error: None,
            seen: Vec::new(),
            flushes: 0,
            saw_waker: None,
        };
        let waker = futures_util::task::noop_waker();
        let report = drain_accounted_ws(&entry, ws, &mut sink, &waker);
        assert_eq!(report, WsDrainReport::TransportBlocked);
        assert_eq!(entry.accounted_backlog_len(), 1, "no copy is lost");
        assert_eq!(entry.handle.submission().attempts(), 0);
        assert!(sink.seen.is_empty());
    }

    /// A definite transport refusal right after `poll_ready` must be classified as
    /// `Refused` rather than `TransportBlocked`, so the route waits for a genuine
    /// change instead of immediately retrying a sink that answers `WriteBufferFull`.
    #[test]
    fn a_write_buffer_full_after_readiness_is_a_definite_refusal() {
        let entry = session_entry([49; 16], [50; 16]);
        enqueue_owned(&entry, b"full-buffer");
        let ws = entry.nominate_route(RouteKind::Ws);
        let mut sink = ScriptedSink::ready(Some(axum::Error::new(WsError::WriteBufferFull(
            tokio_tungstenite::tungstenite::Message::Binary(vec![9, 9, 9]),
        ))));
        let waker = futures_util::task::noop_waker();
        let report = drain_accounted_ws(&entry, ws, &mut sink, &waker);
        assert_eq!(report, WsDrainReport::Refused);
        assert_eq!(entry.accounted_backlog_len(), 1, "no copy is lost");
        assert_eq!(entry.handle.submission().attempts(), 0);
        assert_eq!(entry.handle.submission().snapshot().original_payload, 0);
        // The same sink's readiness was queried before the refused write.
        assert!(sink.saw_waker.is_some());
    }

    /// An accepted frame whose native flush is still `Pending` is CHARGED and owed:
    /// it is not requeued, not restarted and not charged twice, and the owning task
    /// finishes the physical flush afterwards.
    #[test]
    fn a_pending_native_flush_stays_accepted_and_owed_without_a_second_start() {
        let entry = session_entry([55; 16], [56; 16]);
        enqueue_owned(&entry, b"flush-owed");
        let declared = entry.handle.submission().snapshot().original_payload;
        assert!(declared > 0);
        let ws = entry.nominate_route(RouteKind::Ws);
        let mut sink = ScriptedSink {
            ready: Poll::Ready(()),
            outcome: None,
            flush_pending: 1,
            flush_error: None,
            seen: Vec::new(),
            flushes: 0,
            saw_waker: None,
        };
        let waker = futures_util::task::noop_waker();
        let report = drain_accounted_ws(&entry, ws, &mut sink, &waker);
        assert_eq!(report, WsDrainReport::FlushPending);
        assert_eq!(sink.seen.len(), 1, "the frame is handed over exactly once");
        assert_eq!(sink.flushes, 1, "the adapter drove the native flush once");
        assert_eq!(entry.handle.submission().attempts(), 1);
        assert_eq!(
            entry.handle.submission().snapshot().original_payload,
            declared,
            "a queued frame is charged exactly once"
        );
        assert_eq!(
            entry.accounted_backlog_len(),
            0,
            "a charged frame is never requeued or restarted"
        );

        // The owning task finishes the owed flush outside the sender gate: this must
        // not re-send the frame and must not charge a second attempt.
        let mut cx = Context::from_waker(&waker);
        assert!(matches!(
            sink.poll_frame_flush(&mut cx),
            Poll::Ready(Ok(()))
        ));
        assert_eq!(sink.seen.len(), 1);
        assert_eq!(entry.handle.submission().attempts(), 1);
        assert_eq!(
            entry.handle.submission().snapshot().original_payload,
            declared
        );
    }

    /// A native flush error after the handoff is not a refusal: the frame may have
    /// left, so the start is `Uncertain` and charged, never refunded or retried.
    #[test]
    fn a_native_flush_error_after_the_handoff_is_uncertain_and_charged() {
        let entry = session_entry([57; 16], [58; 16]);
        enqueue_owned(&entry, b"flush-error");
        let declared = entry.handle.submission().snapshot().original_payload;
        let ws = entry.nominate_route(RouteKind::Ws);
        let mut sink = ScriptedSink {
            ready: Poll::Ready(()),
            outcome: None,
            flush_pending: 0,
            flush_error: Some(axum::Error::new(std::io::Error::other(
                "flush failed after handoff",
            ))),
            seen: Vec::new(),
            flushes: 0,
            saw_waker: None,
        };
        let waker = futures_util::task::noop_waker();
        let report = drain_accounted_ws(&entry, ws, &mut sink, &waker);
        assert_eq!(report, WsDrainReport::Drained);
        assert_eq!(sink.seen.len(), 1, "the frame is handed over exactly once");
        assert_eq!(
            sink.flushes, 1,
            "the failed native flush was actually driven"
        );
        assert_eq!(entry.handle.submission().attempts(), 1);
        assert_eq!(
            entry.handle.submission().snapshot().original_payload,
            declared,
            "an accepted-but-unflushed frame is charged, not refunded"
        );
        assert_eq!(
            entry.accounted_backlog_len(),
            0,
            "an uncertain frame is neither restarted nor requeued"
        );
    }

    /// The Hub-facing read-only budget observer: a subscriber sees a real change and
    /// the next self-change deadline is finite. Neither is a grant.
    #[test]
    fn the_hub_observer_reports_a_finite_budget_deadline_without_granting_credit() {
        let entry = session_entry([59; 16], [60; 16]);
        let observer = entry.handle.subscribe_submission_budget();
        assert!(!observer.has_changed().unwrap());
        enqueue_owned(&entry, b"budget-observer");
        let ws = entry.nominate_route(RouteKind::Ws);
        let mut sink = ScriptedSink::ready(None);
        let waker = futures_util::task::noop_waker();
        assert_eq!(
            drain_accounted_ws(&entry, ws, &mut sink, &waker),
            WsDrainReport::Drained
        );
        assert_eq!(entry.handle.submission().attempts(), 1);
        assert!(
            observer.has_changed().unwrap(),
            "the carrier observes the real credit change"
        );
        let deadline = entry
            .handle
            .next_submission_budget_change()
            .expect("a finite self-driven budget change");
        assert!(
            deadline > std::time::Instant::now(),
            "the budget deadline is finite and strictly future"
        );
        assert_eq!(
            entry.handle.submission().attempts(),
            1,
            "reading the observer grants nothing"
        );
    }

    /// Bounded discriminator for the owner's narrowed budget arm: a generic
    /// transport refusal publishes a REAL budget change through its own rollback
    /// (a refused start returns its reservation), but the owner must not arm the
    /// budget watch on that self-publication, because the round would wake on it
    /// immediately and hot-reenter the same native refusal without waiting for any
    /// transport change. A genuine budget refusal is still armed, so the narrowing
    /// is not a blanket disable of the real change/finite-deadline wake.
    #[test]
    fn a_transport_refusals_own_budget_publish_cannot_hot_reenter_the_budget_wake() {
        let entry = session_entry([61; 16], [62; 16]);
        enqueue_owned(&entry, b"self-publish");
        let ws = entry.nominate_route(RouteKind::Ws);
        // Subscribed AFTER the prepare's own charge publish, so the only change this
        // receiver can observe below is the refusal round's.
        let budget_change = entry.handle.subscribe_submission_budget();
        assert!(!budget_change.has_changed().unwrap());
        let mut sink = ScriptedSink::ready(Some(axum::Error::new(WsError::WriteBufferFull(
            tokio_tungstenite::tungstenite::Message::Binary(vec![9, 9, 9]),
        ))));
        let waker = futures_util::task::noop_waker();
        let report = drain_accounted_ws(&entry, ws, &mut sink, &waker);
        assert_eq!(report, WsDrainReport::Refused);
        assert_eq!(entry.accounted_backlog_len(), 1, "no copy is lost");
        assert!(
            budget_change.has_changed().unwrap(),
            "the refused start returned its reservation and published a real change"
        );
        // The arm decision comes from the report kind, not from the watch version:
        // the self-published change is real, yet this round must not arm it.
        assert!(
            !crate::server::budget_wake_armed(report),
            "a transport refusal must not arm the budget wake"
        );
        assert!(
            crate::server::budget_wake_armed(WsDrainReport::BudgetRefused),
            "a genuine budget refusal still arms the real change and finite deadline"
        );
        assert!(!crate::server::budget_wake_armed(
            WsDrainReport::TransportBlocked
        ));
        assert!(!crate::server::budget_wake_armed(WsDrainReport::Drained));
    }

    /// A superseding route cancels a frozen POST batch's capability, so the batch's
    /// gated first DATA refuses with zero charge instead of paying for a route that
    /// no longer owns delivery.
    #[test]
    fn a_superseding_route_refuses_a_frozen_post_batch_at_first_data() {
        let entry = session_entry([47; 16], [48; 16]);
        enqueue_owned(&entry, b"post-race");
        let items = take_batch(&entry);
        let route = entry.nominate_route(RouteKind::PostResponse);
        let mut body = prepare_accounted_post(
            &entry,
            entry.handle.submission(),
            Carrier::Post,
            route,
            items,
        )
        .expect("frozen body");
        // A ready WebSocket supersedes the response route before any DATA poll.
        let _ws = entry.nominate_route(RouteKind::Ws);
        let waker = futures_util::task::noop_waker();
        let mut cx = Context::from_waker(&waker);
        match Pin::new(&mut body).poll_frame(&mut cx) {
            Poll::Ready(Some(Err(SubmissionBodyError::Revoked))) => {}
            other => panic!("a superseded batch must refuse before DATA: {other:?}"),
        }
        assert_eq!(entry.handle.submission().snapshot().original_payload, 0);
        assert_eq!(entry.handle.submission().attempts(), 0);
        drop(body);
        assert_eq!(
            entry.accounted_backlog_len(),
            1,
            "the unstarted copy survives"
        );
    }

    #[test]
    fn a_parallel_ordinary_post_does_not_revoke_an_existing_response_body() {
        use bytes::Buf;
        let entry = session_entry([73; 16], [74; 16]);
        enqueue_owned(&entry, b"first healthy response");
        let first_route = crate::server::post_response_route(&entry).unwrap();
        let items = entry.take_accounted_batch(
            first_route,
            MAX_ACCOUNTED_BATCH_RECORDS,
            MAX_ACCOUNTED_BATCH_BYTES,
        );
        let mut first = prepare_accounted_post(
            &entry,
            entry.handle.submission(),
            Carrier::Post,
            first_route,
            items,
        )
        .unwrap();
        let expected = first.bytes().to_vec();
        // The HTTP stack has not polled this accepted response's first DATA yet.
        // A second normal request arrives with more genuine business queued.
        enqueue_owned(&entry, b"second healthy response");
        let competing = crate::server::post_response_route(&entry);
        let waker = futures_util::task::noop_waker();
        let mut cx = Context::from_waker(&waker);
        match Pin::new(&mut first).poll_frame(&mut cx) {
            Poll::Ready(Some(Ok(frame))) => {
                let data = frame.into_data().expect("a DATA frame");
                assert_eq!(data.chunk(), expected.as_slice());
            }
            other => {
                panic!("a healthy parallel POST must not break the first HTTP body: {other:?}")
            }
        }
        assert!(
            competing.is_none(),
            "an ordinary poll waits for the existing owner"
        );
        assert!(entry.route_is_current(first_route));
        drop(first);
        let next = crate::server::post_response_route(&entry)
            .expect("released route is available to POST");
        assert_eq!(next.kind(), RouteKind::PostResponse);
        assert_eq!(entry.accounted_backlog_len(), 1);
    }

    #[test]
    fn ordinary_post_keeps_streaming_owner_and_explicit_recovery_can_take_over() {
        for (kind, identity) in [(RouteKind::Sse, 75), (RouteKind::Ws, 77)] {
            let entry = session_entry([identity; 16], [identity + 1; 16]);
            enqueue_owned(
                &entry,
                b"a streaming carrier may be attached but blackholed",
            );
            let streaming = entry.nominate_route(kind);
            assert!(
                crate::server::post_response_route(&entry).is_none(),
                "an ordinary poll must not stripe healthy streaming Data"
            );
            assert!(entry.route_is_current(streaming));
            // The HTTP handler may force this only after accepted Resume queued
            // retained bytes; explicit generation replacement uses the same gate.
            let post = entry.nominate_route(RouteKind::PostResponse);
            assert!(!entry.route_is_current(streaming));
            assert!(entry.route_is_current(post));
            assert!(crate::server::post_response_route(&entry).is_none());
            assert_eq!(entry.accounted_backlog_len(), 1);
            assert!(entry.release_route(post));
            let next = crate::server::post_response_route(&entry)
                .expect("released response route is reclaimable");
            assert_eq!(next.kind(), RouteKind::PostResponse);
            assert!(entry.take_accounted_item(next).is_some());
        }
    }

    #[test]
    fn an_unpolled_accounted_post_body_requeues_with_zero_start_and_zero_charge() {
        let entry = session_entry([19; 16], [20; 16]);
        let baseline = entry.handle.submission().snapshot();
        assert_eq!(baseline.original_payload, 0, "the session starts uncharged");
        enqueue_owned(&entry, b"post-body");

        let items = take_batch(&entry);
        assert_eq!(items.len(), 1);
        let record = items[0].record().expect("identity").clone();
        let declared = record.payload_bytes();
        let route = entry.nominate_route(RouteKind::PostResponse);
        let body = prepare_accounted_post(
            &entry,
            entry.handle.submission(),
            Carrier::Post,
            route,
            items,
        )
        .expect("frozen body");
        assert!(!body.bytes().is_empty());
        assert_eq!(entry.accounted_backlog_len(), 0);
        // The freeze pre-reserves the whole batch, so its debit IS visible to
        // concurrent admission (that is the overdraw guard). It is a PENDING
        // original, not a committed charge: this body produced no DATA, spent no
        // repeat/initial allowance and did not mark the original submitted.
        let pending = entry.handle.submission().snapshot();
        assert_eq!(pending.original_payload, declared);
        assert_eq!(pending.repeated_payload, 0);
        assert_eq!(pending.rolling_used, 0);
        assert_eq!(pending.initial_remaining, baseline.initial_remaining);
        assert!(
            !record.is_submitted(),
            "an unpolled body has submitted nothing"
        );
        assert_eq!(entry.handle.submission().attempts(), 0);

        // Dropped unpolled: the pending original reservation is rolled back to the
        // exact baseline, the copy returns to the backlog, and the original stays
        // unsubmitted. This is the pending side of the committed-vs-pending pair.
        drop(body);
        assert_eq!(entry.accounted_backlog_len(), 1);
        let after = entry.handle.submission().snapshot();
        assert_eq!(after.original_payload, baseline.original_payload);
        assert_eq!(after.repeated_payload, 0);
        assert_eq!(after.rolling_used, 0);
        assert_eq!(after.initial_remaining, baseline.initial_remaining);
        assert!(!record.is_submitted());
        assert_eq!(entry.handle.submission().attempts(), 0);
        assert!(declared > 0);
    }

    #[test]
    fn the_first_data_handoff_of_the_accounted_post_body_charges_exactly_once() {
        let entry = session_entry([21; 16], [22; 16]);
        enqueue_owned(&entry, b"post-body");
        let items = take_batch(&entry);
        let record = items[0].record().expect("identity").clone();
        let declared = record.payload_bytes();
        let route = entry.nominate_route(RouteKind::PostResponse);
        let mut body = prepare_accounted_post(
            &entry,
            entry.handle.submission(),
            Carrier::Post,
            route,
            items,
        )
        .expect("frozen body");
        // The freeze pre-reserve is visible, but it is still PENDING: no DATA frame
        // has been produced and the original is not submitted yet.
        let pending = entry.handle.submission().snapshot();
        assert_eq!(pending.original_payload, declared);
        assert!(!record.is_submitted(), "the freeze is not a submission");

        // The first DATA handoff is the single authoritative commit point: it
        // releases the exact immutable signed bytes, charges the whole batch as this
        // original exactly once, and marks the original submitted.
        let signed = body.bytes().clone();
        let waker = futures_util::task::noop_waker();
        let mut cx = Context::from_waker(&waker);
        let first = Pin::new(&mut body).poll_frame(&mut cx);
        let first_bytes = match first {
            Poll::Ready(Some(Ok(frame))) => frame
                .into_data()
                .expect("the first DATA frame carries the frozen body"),
            other => panic!("the first DATA handoff must be accepted: {other:?}"),
        };
        assert_eq!(
            first_bytes, signed,
            "the emitted DATA frame is byte-identical to the frozen body"
        );
        assert_eq!(
            body.bytes(),
            &signed,
            "the signed bytes are never rewritten"
        );
        assert!(body.charged, "the first DATA handoff is the charge point");
        let committed = entry.handle.submission().snapshot();
        assert_eq!(committed.original_payload, declared);
        assert_eq!(committed.repeated_payload, 0);
        assert!(
            record.is_submitted(),
            "the first DATA handoff commits the original"
        );
        // The frozen counter is start-class only (`start_locked` is its only
        // increment): the POST first-DATA commit is not a `start`, so it must not
        // advance it. The charge itself is proven above by the committed original
        // debit and the submitted flag, not by this counter.
        assert_eq!(entry.handle.submission().attempts(), 0);

        // A later poll and the drop cannot refund or re-charge that one commit.
        let second = Pin::new(&mut body).poll_frame(&mut cx);
        assert!(matches!(second, Poll::Ready(None)));
        drop(body);
        assert_eq!(
            entry.accounted_backlog_len(),
            0,
            "a charged body does not hand its copies back"
        );
        let after = entry.handle.submission().snapshot();
        assert_eq!(after.original_payload, committed.original_payload);
        assert_eq!(after.repeated_payload, committed.repeated_payload);
        assert_eq!(after.rolling_used, committed.rolling_used);
        assert_eq!(after.initial_remaining, committed.initial_remaining);
        assert!(
            record.is_submitted(),
            "a committed original stays submitted after the body is dropped"
        );
        assert_eq!(entry.handle.submission().attempts(), 0);
    }

    #[test]
    fn a_cancelled_generation_leaves_the_accounted_post_body_unstarted() {
        let entry = session_entry([23; 16], [24; 16]);
        enqueue_owned(&entry, b"post-body");
        let items = take_batch(&entry);
        let generation = items[0].generation();
        let route = entry.nominate_route(RouteKind::PostResponse);
        let mut body = prepare_accounted_post(
            &entry,
            entry.handle.submission(),
            Carrier::Post,
            route,
            items,
        )
        .expect("frozen body");

        assert!(entry.handle.cancel_sender_generation(generation));
        let waker = futures_util::task::noop_waker();
        let mut cx = Context::from_waker(&waker);
        match Pin::new(&mut body).poll_frame(&mut cx) {
            Poll::Ready(Some(Err(SubmissionBodyError::Revoked))) => {}
            other => panic!("a revoked generation must refuse before DATA: {other:?}"),
        }
        assert_eq!(entry.handle.submission().snapshot().original_payload, 0);
        drop(body);
        assert_eq!(
            entry.accounted_backlog_len(),
            1,
            "the unstarted copy is requeued"
        );
    }

    #[test]
    fn the_hub_backlog_ledger_is_finite_and_the_session_holds_no_cycle() {
        let entry = session_entry([25; 16], [26; 16]);
        for _ in 0..3 {
            entry
                .handle
                .send_business(MessageKind::Data, empty_metadata(), b"x".to_vec(), Some(1))
                .expect("typed business");
        }
        entry.flush_outbound();
        assert_eq!(entry.accounted_backlog_len(), 3);
        assert!(entry.accounted_backlog_bytes() > 0);
        assert!(entry.accounted_backlog_bytes() <= SESSION_WINDOW_BYTES as usize);
        let weak = Arc::downgrade(&entry);
        drop(entry);
        assert!(
            weak.upgrade().is_none(),
            "the Hub session owns no strong reference to itself"
        );
    }

    #[test]
    fn the_sse_route_starts_and_frames_one_owned_item() {
        let entry = session_entry([29; 16], [30; 16]);
        enqueue_owned(&entry, b"sse-body");
        let declared = entry.handle.submission().snapshot().original_payload;
        assert!(declared > 0, "the retained identity declares its payload");
        let route = entry.nominate_route(RouteKind::Sse);
        let event = drain_accounted_sse(&entry, route).expect("one framed event");
        assert!(event.starts_with(b"data: "));
        assert!(event.ends_with(b"\n\n"));
        assert_eq!(entry.accounted_backlog_len(), 0);
        assert_eq!(
            entry.handle.submission().snapshot().original_payload,
            declared
        );
        assert_eq!(entry.handle.submission().attempts(), 1);
        assert!(
            Carrier::Sse.decode(&event).is_ok(),
            "the accounted SSE event must be a decodable carrier body"
        );

        // No second item: the route starts nothing further.
        assert!(drain_accounted_sse(&entry, route).is_none());
        assert_eq!(entry.handle.submission().attempts(), 1);
    }

    #[test]
    fn a_superseded_route_starts_nothing_and_the_new_route_takes_the_item() {
        let entry = session_entry([31; 16], [32; 16]);
        enqueue_owned(&entry, b"switch");
        let sse = entry.nominate_route(RouteKind::Sse);
        let ws = entry.nominate_route(RouteKind::Ws);
        assert!(
            drain_accounted_sse(&entry, sse).is_none(),
            "a superseded route must not start an item"
        );
        assert_eq!(entry.accounted_backlog_len(), 1);
        assert_eq!(entry.handle.submission().attempts(), 0);
        assert!(entry.take_accounted_item(sse).is_none());
        let item = entry
            .take_accounted_item(ws)
            .expect("the current route takes it");
        entry.requeue_accounted_front(item);
        assert_eq!(entry.accounted_backlog_len(), 1);
    }

    #[test]
    fn a_free_route_is_reclaimed_by_a_ready_carrier() {
        let entry = session_entry([33; 16], [34; 16]);
        let ws = entry.nominate_route(RouteKind::Ws);
        assert!(
            entry.acquire_route_if_free(RouteKind::Sse).is_none(),
            "a live route cannot be stolen by a reclaim"
        );
        assert!(entry.release_route(ws));
        let sse = entry
            .acquire_route_if_free(RouteKind::Sse)
            .expect("the free route is reclaimed");
        assert_eq!(sse.kind(), RouteKind::Sse);
    }

    #[test]
    fn a_superseded_post_body_requeues_and_releases_its_route() {
        let entry = session_entry([35; 16], [36; 16]);
        enqueue_owned(&entry, b"switch-body");
        let items = take_batch(&entry);
        let route = entry.nominate_route(RouteKind::PostResponse);
        let body = prepare_accounted_post(
            &entry,
            entry.handle.submission(),
            Carrier::Post,
            route,
            items,
        )
        .expect("frozen body");
        // A newly ready WebSocket supersedes the response route before any DATA.
        let ws = entry.nominate_route(RouteKind::Ws);
        assert!(!entry.route_is_current(route));
        drop(body);
        assert_eq!(
            entry.accounted_backlog_len(),
            1,
            "the unstarted copy survives"
        );
        assert_eq!(entry.handle.submission().attempts(), 0);
        assert!(entry.route_is_current(ws), "a stale release is a no-op");
        assert!(entry.take_accounted_item(ws).is_some());
    }

    /// R08 E4: a body that is dropped before its first DATA returns its unstarted
    /// copy, records zero physical start, and is visible as a hand-back in the
    /// residence snapshot.
    ///
    /// The counter is the *actual* Drop path of [`LeasedPostBody`], not a flag a
    /// caller sets: the test builds a real frozen body through
    /// [`prepare_accounted_post`] and never polls it.
    #[test]
    fn a_dropped_post_body_counts_its_unstarted_hand_back() {
        let entry = session_entry([37; 16], [38; 16]);
        enqueue_owned(&entry, b"unstarted-body");
        let items = take_batch(&entry);
        let route = entry.nominate_route(RouteKind::PostResponse);
        let body = prepare_accounted_post(
            &entry,
            entry.handle.submission(),
            Carrier::Post,
            route,
            items,
        )
        .expect("frozen body");
        let before = entry.residency_snapshot();
        assert_eq!(before.unstarted_bodies_requeued, 0);
        assert_eq!(before.physical_starts_accepted, 0);

        drop(body);

        let after = entry.residency_snapshot();
        assert_eq!(
            after.unstarted_bodies_requeued, 1,
            "the unstarted hand-back is recorded once"
        );
        assert_eq!(
            after.physical_starts_accepted
                + after.physical_starts_uncertain
                + after.physical_starts_not_started
                + after.physical_starts_transport_pending,
            0,
            "a body that never reached its first DATA produced no physical start"
        );
        assert_eq!(entry.accounted_backlog_len(), 1, "the copy is owned again");
        assert_eq!(entry.handle.submission().attempts(), 0);
    }

    /// Guards the "old literal raw bytes cannot secretly lack identity" rule: the
    /// legacy byte path produces no owned identity, so it can never enter the
    /// accounted backlog.
    #[test]
    fn legacy_bytes_carry_no_accounted_identity() {
        let config = SessionConfig::new("hub-a", "node-a", [27; 16], [28; 16], Side::Hub);
        let mut session = Session::new(config, keys());
        session
            .handle
            .send(MessageKind::Ping, empty_metadata(), Vec::new())
            .expect("legacy control");
        let outbound = session.outbound.try_recv().expect("one legacy envelope");
        assert!(outbound.provenance().is_legacy());
        assert!(!is_accounted_business(outbound.provenance()));
        assert!(outbound.into_prepared().is_none());
    }

    #[test]
    fn the_leased_accounted_body_is_send_and_static() {
        fn assert_send_static<T: Send + 'static>() {}
        assert_send_static::<LeasedPostBody>();
        assert_send_static::<AccountedPostBody>();
        assert_send_static::<FrozenPostBatch>();
    }
}
