//! One session stream, exposed as an async byte stream.
//!
//! DESIGN.md section 7.2 fixes the half-close rule this type implements:
//!
//! > Fin 携带 final_offset；只有 `[0,final_offset)` 字节全部连续写给本地 TCP 后才
//! > shutdown(Write)，不能因跨载体 Fin 先到而截断数据。
//!
//! and section 7.5 fixes the other direction: sending is bounded by the peer's
//! granted `limit_offset` (`offset + payload_len <= limit_offset`), and credit is
//! replenished from bytes the *application consumed*, never from bytes that
//! merely arrived. Both rules are properties of this type rather than something
//! its callers have to remember.
//!
//! The driver that owns the session pushes [`StreamMsg`] values here, so this is
//! the only place that translates between "session stream" and `AsyncRead`
//! plus `AsyncWrite`. No read on the local socket ever starts before the remote
//! `Open` and `Ready` completed, because the SOCKS5 and Local Forward layers only
//! obtain this value from a successful open.

use std::collections::VecDeque;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Instant;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::mpsc;

use wsnet_limits::{
    MAX_QUEUED_DATAGRAMS_PER_ASSOCIATION, MAX_QUEUED_DATAGRAM_BYTES, STREAM_MAX_CREDIT,
};
use wsnet_session::{
    BudgetAdmissionError, DatagramFields, DatagramWindow, ResetReason, SessionError, SessionHandle,
    SubmissionError,
};
use wsnet_stream::StreamError;

use crate::carrier::InboundCharge;

/// One update the session driver hands to a single stream.
#[derive(Debug)]
pub(crate) enum StreamMsg {
    /// Ordered business bytes.
    Data(Vec<u8>),
    /// One complete datagram on this stream's UDP route (section 7.4), with the
    /// instant the driver admitted it.
    ///
    /// The instant travels with the message because the wait §7.4 charges this
    /// hop starts when the record arrives, not when the stream happens to read it:
    /// a stream that drains its channel late would otherwise under-report its own
    /// queueing and hand the next hop a deadline that has already passed.
    Datagram(Box<DatagramFields>, Vec<u8>, Instant),
    /// The peer raised the granted credit.
    Credit,
    /// The peer half-closed at this exclusive offset.
    Fin(u64),
    /// The peer terminated the stream.
    Reset(ResetReason),
}

/// One stream message together with the ingress charge of the payload it carries.
///
/// The charge is the session ledger's own RAII permit pair (R08 E2): a payload may
/// not sit in a stream queue without one, and the charge returns when the consumer
/// has absorbed the bytes — or when the message is dropped, which is what makes a
/// closed stream, a reset or a cancelled task release its residence with no
/// separate bookkeeping step.
#[derive(Debug)]
pub(crate) struct Delivered {
    message: StreamMsg,
    charge: Option<InboundCharge>,
}

impl Delivered {
    /// Pairs one stream message with the charge covering its payload.
    pub(crate) fn new(message: StreamMsg, charge: Option<InboundCharge>) -> Self {
        Delivered { message, charge }
    }

    /// Splits the message from the charge that covers its payload.
    pub(crate) fn into_parts(self) -> (StreamMsg, Option<InboundCharge>) {
        (self.message, self.charge)
    }
}

/// Bytes still held in the read buffer, and the ingress charge covering them.
///
/// The charge is kept per message rather than per byte so releasing it is
/// proportional to how the bytes arrived, and the running total stays exact: a
/// message's charge is released when the last of its bytes has been handed to the
/// application, which is the point section 7.5 already defines as consumption.
struct RetainedBytes {
    remaining: usize,
    /// Held only for its `Drop`, which returns the bytes to the session ledger.
    _charge: Option<InboundCharge>,
}

impl RetainedBytes {
    fn new(remaining: usize, charge: Option<InboundCharge>) -> Self {
        RetainedBytes {
            remaining,
            _charge: charge,
        }
    }
}

/// The sending half of one UDP route (section 7.4).
///
/// It holds the session handle and the route's id, so it can be moved into the task
/// that owns a route while the receiving half stays borrowed in the same `select!`.
#[derive(Clone)]
pub struct DatagramSender {
    handle: SessionHandle,
    stream_id: u64,
}

impl DatagramSender {
    /// The route this sender writes to.
    pub fn stream_id(&self) -> u64 {
        self.stream_id
    }

    /// Sends one datagram, with the same contract as
    /// [`SessionStream::send_datagram`].
    pub fn send(&self, fields: DatagramFields, payload: &[u8]) -> Result<(), SessionError> {
        self.handle
            .send_datagram_business(fields.to_canonical(), payload.to_vec())
    }
}

/// One TCP-like stream carried by a hub session.
pub struct SessionStream {
    handle: SessionHandle,
    stream_id: u64,
    rx: mpsc::UnboundedReceiver<Delivered>,
    /// Bytes received in order but not yet handed to the application.
    read_buf: VecDeque<u8>,
    /// The ingress charges backing the bytes still in `read_buf` (R08 E2).
    ///
    /// One entry per absorbed `Data` message, decremented as the application reads;
    /// an entry's charge returns when its last byte leaves `read_buf`. That is what
    /// keeps the session's ledger held for as long as the payload really is stored
    /// rather than until the driver merely handed it over.
    retained: VecDeque<RetainedBytes>,
    /// Bytes already handed to the application.
    delivered: u64,
    /// The peer's half-close offset, once `Fin` arrived.
    fin_at: Option<u64>,
    /// Set once the peer terminated the stream.
    reset: Option<ResetReason>,
    /// Bytes accepted from the application but not yet inside a `Data` record,
    /// because the granted credit did not cover them.
    write_buf: Vec<u8>,
    /// History expiry can be the only event that permits the next Data or Fin.
    history_retry: Option<Pin<Box<tokio::time::Sleep>>>,
    fin_sent: bool,
    write_closed: bool,
    /// Datagrams that arrived for this stream's UDP route but have not been taken.
    ///
    /// Section 7.4 keeps datagrams out of the byte path on purpose ("不与 TCP
    /// offset 混用"), so they queue here rather than in `read_buf`; the same section
    /// bounds the queue by count and by bytes.
    /// Queued datagrams, each with the instant it was admitted.
    ///
    /// The instant is what makes §7.4's "逐跳扣除真实排队耗时" real rather than
    /// nominal: this queue is the one place a datagram genuinely waits, so it is the
    /// one place the remaining budget can be reduced by a measured amount.
    datagrams: VecDeque<(DatagramFields, Vec<u8>, Instant, Option<InboundCharge>)>,
    /// Bytes held in `datagrams`, so the section 7.4 byte budget is enforced without
    /// summing the queue on every arrival.
    datagram_bytes: usize,
    /// The ingress charge covering the datagram last handed to the caller (R08 E2).
    ///
    /// A taken datagram's payload is owned by the caller, and this keeps the ledger
    /// honest about it until the next take. It is released by the next
    /// `recv_datagram`, or by this stream's drop — both of which are the moment the
    /// caller no longer holds the bytes.
    handed_datagram: Option<InboundCharge>,
    /// `datagram_id`s admitted recently, for §7.4's bounded duplicate suppression.
    ///
    /// The window itself lives in `wsnet-session` because §7.4's rule has to hold at
    /// every place a datagram arrives — this route, a Hub exit, and both directions of a
    /// relay bridge — and three copies of it would be three chances for one to drift.
    window: DatagramWindow,
    /// Datagrams dropped because their remaining TTL was already spent.
    expired_datagrams_dropped: u64,
}

impl SessionStream {
    /// Builds the application-facing half of one stream.
    pub(crate) fn new(
        handle: SessionHandle,
        stream_id: u64,
        rx: mpsc::UnboundedReceiver<Delivered>,
    ) -> Self {
        SessionStream {
            handle,
            stream_id,
            rx,
            read_buf: VecDeque::new(),
            retained: VecDeque::new(),
            delivered: 0,
            fin_at: None,
            reset: None,
            write_buf: Vec::new(),
            history_retry: None,
            fin_sent: false,
            write_closed: false,
            datagrams: VecDeque::new(),
            datagram_bytes: 0,
            handed_datagram: None,
            window: DatagramWindow::new(),
            expired_datagrams_dropped: 0,
        }
    }

    /// Datagrams waiting to be taken.
    pub fn queued_datagrams(&self) -> usize {
        self.datagrams.len()
    }

    /// Bytes held in the datagram queue (section 7.4's 256 KiB budget).
    pub fn queued_datagram_bytes(&self) -> usize {
        self.datagram_bytes
    }

    /// Bytes this application half holds that no `Data` record carries yet (R08 F1).
    ///
    /// Read-only: `write_buf` is the payload accepted from the application while the
    /// peer's credit did not cover it. A half-close cannot be sent while it is
    /// non-empty (§7.2's `Fin` offset would exclude those bytes), so this number is
    /// what tells "the application half-close is waiting for credit" from "the stream
    /// was really cancelled and gone".
    pub fn write_buf_bytes(&self) -> usize {
        self.write_buf.len()
    }

    /// Whether this half already sent its `Fin` (read-only, R08 F1).
    pub fn fin_sent(&self) -> bool {
        self.fin_sent
    }

    /// Whether the driver reported the stream over (read-only, R08 F1).
    ///
    /// This is the *receive* half: it turns true when every carrier/driver sender is
    /// gone, not when the application stopped writing.
    pub fn write_closed(&self) -> bool {
        self.write_closed
    }

    /// Bytes handed to the application so far (read-only, R08 F1).
    pub fn delivered_bytes(&self) -> u64 {
        self.delivered
    }

    /// Bytes received but not yet handed to the application (read-only, R08 F1).
    pub fn read_buf_bytes(&self) -> usize {
        self.read_buf.len()
    }

    /// Sends one complete datagram on this stream's UDP route (section 7.4).
    ///
    /// The caller supplies `association_id` and `datagram_id`; this type only
    /// carries them, because the association those numbers describe lives above the
    /// stream (one association, many routes). An oversized payload is refused by the
    /// record layer, which is the layer section 7.4 gives the "one datagram, one
    /// record, never split" rule to.
    ///
    /// The typed producer: a datagram is one of the five ordered business kinds, so
    /// it is minted as a retained identity with a cached envelope and started by the
    /// accounted carrier rather than written as an unaccounted raw byte string.
    pub fn send_datagram(
        &self,
        fields: DatagramFields,
        payload: &[u8],
    ) -> Result<(), SessionError> {
        self.handle
            .send_datagram_business(fields.to_canonical(), payload.to_vec())
    }

    /// The sending half of this route, as a value that borrows nothing.
    ///
    /// A route handler has to send outgoing datagrams and wait for incoming ones at
    /// the same time, and one `&mut SessionStream` cannot appear in both halves of a
    /// `select!`. Splitting the sender out is what makes that legal rather than
    /// clever.
    pub fn datagram_sender(&self) -> DatagramSender {
        DatagramSender {
            handle: self.handle.clone(),
            stream_id: self.stream_id,
        }
    }

    /// Takes the next datagram, waiting for one to arrive.
    ///
    /// Returns `None` once the stream is over and no datagram is left. Byte data
    /// that arrives meanwhile is kept for the byte path rather than discarded, and
    /// counts as delivered only when a read takes it, exactly as section 7.5
    /// requires of credit.
    pub async fn recv_datagram(&mut self) -> Option<(DatagramFields, Vec<u8>)> {
        loop {
            // Absorb everything already queued before taking one, so section 7.4's
            // count and byte budgets apply to a *burst*: absorbing a single message
            // per call would leave the queue one entry deep and make the budgets
            // unreachable, which is the opposite of what they are for.
            while let Ok(delivered) = self.rx.try_recv() {
                let (message, charge) = delivered.into_parts();
                self.absorb(message, charge);
            }
            if let Some((fields, payload, charge)) = self.take_datagram() {
                // The caller now owns the payload, so its ingress charge is held
                // until the next take (or until this stream drops). Returning it
                // here would release bytes that are still in the caller's hand.
                self.handed_datagram = charge;
                return Some((fields, payload));
            }
            match self.rx.recv().await {
                Some(delivered) => {
                    let (message, charge) = delivered.into_parts();
                    self.absorb(message, charge);
                }
                None => return None,
            }
        }
    }

    /// The session stream id, for diagnostics and tests.
    pub fn stream_id(&self) -> u64 {
        self.stream_id
    }

    /// Folds one driver message into the local state.
    ///
    /// `charge` is the session ledger's ingress charge for the payload, and it is
    /// **retained** wherever the payload is retained: bytes go to `read_buf` with a
    /// [`RetainedBytes`] entry, a datagram keeps its charge in the queue, and an
    /// event that stores nothing drops it here.
    fn absorb(&mut self, message: StreamMsg, charge: Option<InboundCharge>) {
        match message {
            StreamMsg::Data(payload) => {
                if !payload.is_empty() {
                    self.retained
                        .push_back(RetainedBytes::new(payload.len(), charge));
                }
                self.read_buf.extend(payload);
            }
            StreamMsg::Datagram(fields, payload, admitted_at) => {
                self.queue_datagram(*fields, payload, admitted_at, charge)
            }
            StreamMsg::Credit => {}
            StreamMsg::Fin(final_offset) => {
                // Section 7.2: the offset, not the arrival order, decides when the
                // write half may be shut down.
                self.fin_at = Some(match self.fin_at {
                    Some(previous) => previous.max(final_offset),
                    None => final_offset,
                });
            }
            StreamMsg::Reset(reason) => self.reset = Some(reason),
        }
    }

    /// Returns the charges of bytes the application has just taken.
    ///
    /// The read buffer is drained in the same order it was filled, so the front of
    /// `retained` covers the front of `read_buf` and no charge outlives its bytes.
    fn release_consumed(&mut self, taken: usize) {
        let mut left = taken;
        while left > 0 {
            let Some(front) = self.retained.front_mut() else {
                break;
            };
            if front.remaining > left {
                front.remaining -= left;
                return;
            }
            left -= front.remaining;
            self.retained.pop_front();
        }
    }

    /// Queues one datagram inside section 7.4's count and byte budgets.
    ///
    /// When the queue is full the *oldest* datagram is dropped, not the new one:
    /// UDP has no delivery promise here (section 7.4 says so explicitly), and for a
    /// real-time-ish flow the datagram that has been waiting longest is the one
    /// least worth keeping. A refusal would instead hand the sender backpressure it
    /// cannot use, since a datagram cannot be retried without changing the
    /// protocol's meaning.
    ///
    /// Two §7.4 rules are enforced *before* it is queued:
    ///
    /// * an id this route has already admitted is a duplicate and is dropped —
    ///   "`datagram_id` 只用于同 epoch 的有界重复抑制";
    /// * a datagram whose `remaining_ttl_ms` is already zero spent its whole queue
    ///   budget upstream and is dropped rather than delivered late.
    fn queue_datagram(
        &mut self,
        fields: DatagramFields,
        payload: Vec<u8>,
        admitted_at: Instant,
        charge: Option<InboundCharge>,
    ) {
        if fields.remaining_ttl_ms == 0 {
            self.expired_datagrams_dropped += 1;
            return;
        }
        if !self.window.admit(fields.datagram_id) {
            return;
        }
        while self.datagrams.len() >= MAX_QUEUED_DATAGRAMS_PER_ASSOCIATION
            || self.datagram_bytes + payload.len() > MAX_QUEUED_DATAGRAM_BYTES
        {
            let Some((_, dropped, _, _)) = self.datagrams.pop_front() else {
                break;
            };
            self.datagram_bytes -= dropped.len();
        }
        // A single payload larger than the whole budget was already refused by the
        // record layer, so this can only be reached with a legal payload.
        self.datagram_bytes += payload.len();
        self.datagrams
            .push_back((fields, payload, admitted_at, charge));
    }

    /// Datagrams dropped because their id had already been admitted (§7.4).
    pub fn duplicate_datagrams_dropped(&self) -> u64 {
        self.window.duplicates_dropped()
    }

    /// Datagrams dropped because their remaining TTL was already spent (§7.4).
    pub fn expired_datagrams_dropped(&self) -> u64 {
        self.expired_datagrams_dropped
    }

    /// Removes the next queued datagram, if any.
    ///
    /// The datagram's ingress charge leaves with it: the value returned to the
    /// caller owns the payload, and the charge is released when the caller drops
    /// it, so a taken datagram is still covered until it is really consumed.
    fn take_datagram(&mut self) -> Option<(DatagramFields, Vec<u8>, Option<InboundCharge>)> {
        let (mut fields, payload, admitted_at, charge) = self.datagrams.pop_front()?;
        self.datagram_bytes -= payload.len();
        // §7.4: the budget is per hop and starts at the first queue, so what this
        // hop actually made the datagram wait is deducted here. `as_millis`
        // truncates, which is the conservative direction for a deadline: a
        // datagram is never handed on with more time than it really has.
        let waited = admitted_at.elapsed().as_millis().min(u128::from(u64::MAX)) as u64;
        fields.remaining_ttl_ms = fields.remaining_ttl_ms.saturating_sub(waited);
        Some((fields, payload, charge))
    }

    /// Drains every queued driver message, registering a waker when the channel
    /// runs dry, and flushes whatever the current credit allows.
    fn pump(&mut self, cx: &mut Context<'_>) -> io::Result<()> {
        loop {
            match self.rx.poll_recv(cx) {
                Poll::Ready(Some(delivered)) => {
                    let (message, charge) = delivered.into_parts();
                    self.absorb(message, charge);
                }
                Poll::Ready(None) => {
                    self.write_closed = true;
                    break;
                }
                Poll::Pending => break,
            }
        }
        self.flush_writes(cx)
    }

    // A staging release just before registration leaves no notification.
    // Recheck once after registering, then park on any second refusal.
    fn try_fin(&self, register: impl FnOnce()) -> Result<u64, SessionError> {
        let send = || self.handle.send_fin_business(self.stream_id);
        match send() {
            Err(SessionError::Submission(SubmissionError::StagingFull)) => {
                register();
                send()
            }
            result => result,
        }
    }

    // A recheck is a hint, never a grant. Keep a single timer per blocked
    // writer and always submit through the same budget on the next poll.
    fn wait_for_history(&mut self, cx: &mut Context<'_>, at: Instant) {
        let deadline = tokio::time::Instant::from_std(at);
        let timer = self
            .history_retry
            .get_or_insert_with(|| Box::pin(tokio::time::sleep_until(deadline)));
        if timer.deadline() != deadline {
            timer.as_mut().reset(deadline);
        }
        if std::future::Future::poll(timer.as_mut(), cx).is_ready() {
            cx.waker().wake_by_ref();
        }
    }

    /// Sends as much buffered output as the granted credit covers.
    ///
    /// Sections 7.5's two limits stop this loop in different ways, and both are
    /// waits rather than failures:
    ///
    /// * the peer's credit is spent, so the answer is a `Progress` — registered by
    ///   the driver message that carries it;
    /// * this side's own queue budget is spent, so the answer is the carrier
    ///   writing the queue out — registered here, because nothing else would wake
    ///   the task. Treating it as a broken pipe (as this used to) turned a slow
    ///   carrier into a killed local connection.
    /// * the engine's bounded business staging cache is full (R17 F1), which is the
    ///   same transient backpressure: the carrier's hand-off releases a staged
    ///   identity together with the queue permit it held, and the queue release
    ///   above is what wakes this task. It is not a protocol error and must not
    ///   drop the bytes or kill the stream.
    fn flush_writes(&mut self, cx: &mut Context<'_>) -> io::Result<()> {
        // A release that happens between a refusal and the registration is not
        // remembered, so the refusal registers and then lets the loop try once
        // more. `registered` is what keeps that from becoming a spin: the second
        // refusal in a row waits instead of retrying.
        let mut registered = false;
        while !self.write_buf.is_empty() {
            match self
                .handle
                .send_data_business(self.stream_id, &self.write_buf)
            {
                // An empty payload is a no-op, so zero progress means the peer's
                // window is zero; waiting for `Progress` is the correct answer.
                Ok(0) => break,
                Ok(sent) => {
                    self.write_buf.drain(..sent);
                    registered = false;
                }
                Err(SessionError::Stream(StreamError::CreditExceeded { .. })) => break,
                Err(SessionError::Submission(SubmissionError::Budget(
                    BudgetAdmissionError::HistoryFull {
                        recheck_at: Some(at),
                    },
                ))) => {
                    self.wait_for_history(cx, at);
                    break;
                }
                Err(SessionError::QueueFull { .. })
                | Err(SessionError::Submission(SubmissionError::StagingFull)) => {
                    if registered {
                        break;
                    }
                    self.handle.register_queue_waker(cx);
                    registered = true;
                }
                Err(SessionError::UnknownStream(_)) => {
                    self.write_buf.clear();
                    return Err(broken_pipe("the session stream is gone"));
                }
                Err(error) => return Err(broken_pipe(&error.to_string())),
            }
        }
        Ok(())
    }
}

impl Drop for SessionStream {
    fn drop(&mut self) {
        // Dropping the application half ends the stream's engine state; the
        // driver notices through its channel and stops tracking it.
        //
        // R08 R-4: forgetting the local state is not enough when the owner abandons
        // a stream that never reached a clean two-way end. Section 7.2 releases a
        // stream only once **both** directions half-closed, so a stream whose local
        // half-close was still waiting for credit (or was never sent at all) leaves
        // the peer owning its leg — and every byte, record and permit that leg holds
        // — until the peer's own deadline. The terminal event §7.2 names for an
        // abandoned stream is `Reset`, so the same cancellation the engine already
        // sends for a protocol error is published here for the real owner going
        // away. This is the application's own cancel: no timer converts a healthy
        // half-close into one, and no already-handed-over byte is dropped — the
        // unacknowledged data stays the peer's to release.
        //
        // The clean cases stay untouched: a stream whose local `Fin` was sent and
        // whose peer `Fin` was fully delivered has already ended, and a stream the
        // peer already reset has its one terminal event. Both keep the plain local
        // teardown, so an ordinary half-close is still a `Fin` and never a `Reset`.
        //
        // The engine not owning the stream any more (a refused `Open`, a peer
        // `Reset` seen by the driver, a degraded session's `give_up`) means the
        // release edge already ran: sending a second terminal event there would name
        // a stream the peer has finished with, so only the local teardown remains.
        let ended_cleanly = self.reset.is_none()
            && self.fin_sent
            && self
                .fin_at
                .is_some_and(|final_offset| self.delivered >= final_offset);
        if self.handle.offsets(self.stream_id).is_some() && self.reset.is_none() && !ended_cleanly {
            // `send_reset` publishes the terminal event and forgets the stream as
            // part of doing so, so the local teardown below is not repeated. The
            // enqueue is best-effort: a closed or full carrier still tears the
            // local half down, and nothing held for this stream outlives its owner.
            // The owner-side decision is counted before the attempt, so a release
            // case can state that a real cancel happened even if the carrier was
            // already gone.
            self.handle.note_owner_cancel();
            let _ = self
                .handle
                .send_reset(self.stream_id, ResetReason::Canceled);
            return;
        }
        self.handle.close_stream(self.stream_id);
    }
}

fn broken_pipe(reason: &str) -> io::Error {
    io::Error::new(io::ErrorKind::BrokenPipe, reason.to_string())
}

impl AsyncRead for SessionStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        loop {
            if !this.read_buf.is_empty() {
                let contiguous = this.read_buf.make_contiguous();
                let take = buf.remaining().min(contiguous.len());
                buf.put_slice(&contiguous[..take]);
                this.read_buf.drain(..take);
                this.delivered += take as u64;
                // The ingress charge covering these bytes is returned only now:
                // the payload was resident in `read_buf` until this instant.
                this.release_consumed(take);
                // Section 7.5: credit is earned by consumption, which is exactly
                // this point — the bytes left the session buffer for the local
                // socket.
                let _ = this.handle.consume(this.stream_id, take as u64);
                return Poll::Ready(Ok(()));
            }
            if let Some(reason) = this.reset {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::ConnectionReset,
                    format!("the peer reset the stream: {reason:?}"),
                )));
            }
            if this
                .fin_at
                .is_some_and(|final_offset| this.delivered >= final_offset)
            {
                // Everything below `final_offset` was delivered, so the peer's
                // half-close is now visible as end-of-file (section 7.2).
                return Poll::Ready(Ok(()));
            }
            match this.rx.poll_recv(cx) {
                Poll::Ready(Some(delivered)) => {
                    let (message, charge) = delivered.into_parts();
                    this.absorb(message, charge);
                }
                Poll::Ready(None) => {
                    // The driver is gone: every carrier ended, or the session was
                    // torn down. Section 5.3 makes that an explicit failure for
                    // streams that are still open, and section 7.2 makes the `Fin`
                    // offset — not the arrival order — the thing that ends a
                    // stream cleanly. Reporting end-of-file here would tell the
                    // application a truncated transfer completed.
                    if this
                        .fin_at
                        .is_some_and(|final_offset| this.delivered >= final_offset)
                    {
                        return Poll::Ready(Ok(()));
                    }
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::ConnectionReset,
                        "the session ended before the peer finished the stream",
                    )));
                }
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl AsyncWrite for SessionStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.as_mut().get_mut();
        if this.write_closed {
            return Poll::Ready(Err(broken_pipe("the write half is already closed")));
        }
        if let Err(error) = this.pump(cx) {
            return Poll::Ready(Err(error));
        }
        if !this.write_buf.is_empty() {
            if this.write_closed {
                // The session ended with bytes still unsent, and no `Progress`
                // can ever arrive to release them, so reporting backpressure
                // would hang the writer forever.
                return Poll::Ready(Err(broken_pipe("the session ended with unsent data")));
            }
            // The peer's window is full. `pump` registered the waker, so a
            // `Progress` message will wake this task (section 7.5).
            return Poll::Pending;
        }
        if this.write_buf.len() + buf.len() > STREAM_MAX_CREDIT as usize {
            // Never buffer more than the maximum window: beyond it the honest
            // answer is backpressure, not unbounded memory. The waker still has to
            // be registered, or the caller that comes back for the rest would wait
            // for a wakeup nobody arranged.
            if let Err(error) = this.pump(cx) {
                return Poll::Ready(Err(error));
            }
            return Poll::Pending;
        }
        match this.handle.send_data_business(this.stream_id, buf) {
            Ok(sent) => Poll::Ready(Ok(sent)),
            Err(SessionError::Stream(StreamError::CreditExceeded { .. }))
            | Err(SessionError::QueueFull { .. })
            | Err(SessionError::Submission(SubmissionError::StagingFull)) => {
                // Both are "not now" rather than "never": the peer's window is
                // spent, this session's queue budget is, or the engine's bounded
                // business staging cache is temporarily full (R17 F1). Taking the
                // bytes into `write_buf` is what the `AsyncWrite` contract requires
                // once the call has decided to wait, and `pump` registers both
                // wakeups.
                this.write_buf.extend_from_slice(buf);
                if let Err(error) = this.pump(cx) {
                    return Poll::Ready(Err(error));
                }
                Poll::Ready(Ok(buf.len()))
            }
            Err(SessionError::Submission(SubmissionError::Budget(
                BudgetAdmissionError::HistoryFull {
                    recheck_at: Some(at),
                },
            ))) => {
                this.wait_for_history(cx, at);
                Poll::Pending
            }
            Err(SessionError::UnknownStream(_)) => {
                Poll::Ready(Err(broken_pipe("the session stream is gone")))
            }
            Err(error) => Poll::Ready(Err(broken_pipe(&error.to_string()))),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        if let Err(error) = this.pump(cx) {
            return Poll::Ready(Err(error));
        }
        if this.write_buf.is_empty() {
            return Poll::Ready(Ok(()));
        }
        if this.write_closed {
            // No `Progress` can arrive any more, so a pending flush would hang.
            return Poll::Ready(Err(broken_pipe("the session ended with unsent data")));
        }
        Poll::Pending
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        if this.fin_sent {
            return Poll::Ready(Ok(()));
        }
        if let Err(error) = this.pump(cx) {
            return Poll::Ready(Err(error));
        }
        if !this.write_buf.is_empty() {
            if this.write_closed {
                // The session ended with bytes still unsent, and no `Progress`
                // can release them, so waiting would hang the writer forever.
                return Poll::Ready(Err(broken_pipe("the session ended with unsent data")));
            }
            // Section 7.2: `Fin` carries `final_offset`, and section 7.5 only
            // counts bytes as sent once the peer's credit covered them. Sending
            // the half-close now would declare an offset that excludes bytes the
            // application already handed over, and the peer would treat them as
            // post-`Fin` data and drop them. `pump` registered the waker, so a
            // `Progress` message re-runs this poll.
            return Poll::Pending;
        }
        match this.try_fin(|| this.handle.register_queue_waker(cx)) {
            Ok(_) => {
                this.fin_sent = true;
                Poll::Ready(Ok(()))
            }
            Err(SessionError::Submission(SubmissionError::Budget(
                BudgetAdmissionError::HistoryFull {
                    recheck_at: Some(at),
                },
            ))) => {
                this.wait_for_history(cx, at);
                Poll::Pending
            }
            Err(SessionError::UnknownStream(_)) => Poll::Ready(Ok(())),
            Err(SessionError::Submission(SubmissionError::StagingFull)) => Poll::Pending,
            Err(error) => Poll::Ready(Err(broken_pipe(&error.to_string()))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::task::Waker;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use wsnet_crypto::{Psk, SessionKeys};
    use wsnet_limits::DATAGRAM_DEDUP_WINDOW;
    use wsnet_session::{
        AuditedSink, RawStart, Session, SessionConfig, SessionState, Side, StartOutcome,
    };

    /// A carrier sink that accepts every physical start, for the hand-off
    /// sequences the tests drive by hand.
    struct AcceptingSink;

    impl AuditedSink for AcceptingSink {
        fn start(&mut self, _envelope: &[u8]) -> RawStart {
            RawStart::Accepted
        }
    }

    fn keys() -> SessionKeys {
        SessionKeys::derive(&Psk::from_bytes([0x5a; 32]), br#"{"a":1}"#, br#"{"b":2}"#)
    }

    /// Builds a paired node/hub session plus a stream on the node side, with the
    /// envelope pump running between them.
    fn pair() -> (SessionHandle, SessionStream) {
        pair_with_window(wsnet_limits::FLOW_WINDOW_BYTES)
    }

    /// The same pair with an explicit per-stream window.
    ///
    /// A test that has to fill the window exactly does not need the production
    /// 256 KiB for that: a small window reaches the same code with far fewer
    /// bytes and without landing on the reorder budget's edge.
    fn pair_with_window(window: u64) -> (SessionHandle, SessionStream) {
        pair_with_budgets(window, None)
    }

    /// The same pair, additionally able to pin the node's carrier lane small.
    ///
    /// `lane` narrows `queue_window_bytes` so a few hundred bytes can fill the
    /// session's queue budget without writing 8 MiB. It is only the *lane*: the
    /// flow-window ledger keeps the default, which is what `budgeted_config` does
    /// in the engine's own tests and for the same reason.
    fn pair_with_budgets(window: u64, lane: Option<u64>) -> (SessionHandle, SessionStream) {
        let mut node_config =
            SessionConfig::new("hub-a", "client-a", [1u8; 16], [2u8; 16], Side::Node);
        node_config.flow_window = window;
        node_config.queue_window_bytes = lane;
        let mut hub_config =
            SessionConfig::new("hub-a", "client-a", [1u8; 16], [2u8; 16], Side::Hub);
        hub_config.flow_window = window;
        hub_config.queue_window_bytes = lane;
        let node: Session = Session::new(node_config, keys());
        let hub: Session = Session::new(hub_config, keys());
        let node_handle = node.handle.clone();
        let hub_handle = hub.handle.clone();
        let node_for_task = hub_handle.clone();
        let hub_for_task = node_handle.clone();
        let mut node_session = node;
        let mut hub_session = hub;
        // The driver channel stays open for as long as the pump task runs, which
        // is what a real carrier driver does. Dropping it here would latch the
        // stream's `write_closed` on the first poll and make every later write
        // fail with a broken pipe.
        let (driver, rx) = mpsc::unbounded_channel();
        tokio::spawn(async move {
            let _driver = driver;
            loop {
                tokio::select! {
                    Some(envelope) = node_session.outbound.recv() => {
                        let _ = node_for_task.feed_lossy(envelope.as_bytes());
                    }
                    Some(envelope) = hub_session.outbound.recv() => {
                        let _ = hub_for_task.feed_lossy(envelope.as_bytes());
                    }
                    else => break,
                }
            }
        });
        node_handle.set_state(SessionState::Ready);
        hub_handle.set_state(SessionState::Ready);
        let (stream_id, _) = node_handle
            .open(
                wsnet_routing::Destination::address("example.com", 80),
                Vec::new(),
                wsnet_routing::Proto::Tcp,
                [9u8; 16],
            )
            .unwrap();
        let stream = SessionStream::new(node_handle, stream_id, rx);
        (hub_handle, stream)
    }

    /// Section 7.5: a full carrier lane is backpressure, not a broken pipe.
    ///
    /// `send_data` refuses with `QueueFull` when the session's own queue budget is
    /// spent — a slow or stalled carrier, not a protocol error. The stream used to
    /// funnel that into `broken_pipe`, so a carrier that fell behind killed every
    /// local connection on it instead of slowing them down. It also left the
    /// waiting task with no waker: nothing about a carrier *writing* the queue out
    /// is a session event, so without the queue's own release notification the task
    /// would sit on its buffered bytes forever.
    ///
    /// Both halves are asserted here: the write is accepted, and the flush that can
    /// only finish on a queue release really finishes.
    #[tokio::test]
    async fn a_full_carrier_lane_is_backpressure_rather_than_a_broken_pipe() {
        // One 16 KiB record fits the lane; two do not. That is the shape a slow
        // carrier produces: the first stream's bytes are queued and not yet
        // written, so the second stream's record has nowhere to go.
        let window = 16 * 1024_u64;
        let lane = 21_024_u64;
        let mut node_config =
            SessionConfig::new("hub-a", "client-a", [1u8; 16], [2u8; 16], Side::Node);
        node_config.flow_window = window;
        node_config.queue_window_bytes = Some(lane);
        node_config.control_queue_bytes = 1024;
        let mut hub_config =
            SessionConfig::new("hub-a", "client-a", [1u8; 16], [2u8; 16], Side::Hub);
        hub_config.flow_window = window;
        hub_config.queue_window_bytes = Some(lane);
        hub_config.control_queue_bytes = 1024;
        assert_eq!(node_config.data_budget_bytes(), lane - 1024);

        let node: Session = Session::new(node_config, keys());
        let hub: Session = Session::new(hub_config, keys());
        let node_handle = node.handle.clone();
        let hub_handle = hub.handle.clone();
        hub_handle.set_state(SessionState::Ready);
        node_handle.set_state(SessionState::Ready);
        let open = |request_id: [u8; 16]| {
            node_handle
                .open(
                    wsnet_routing::Destination::address("example.com", 80),
                    Vec::new(),
                    wsnet_routing::Proto::Tcp,
                    request_id,
                )
                .unwrap()
                .0
        };
        let first_id = open([9u8; 16]);
        let second_id = open([10u8; 16]);

        // No pump task: the test decides when the lane is drained, which is the
        // whole point — the carrier is stalled.
        let (driver, rx) = mpsc::unbounded_channel();
        let mut node_session = node;
        let mut first = SessionStream::new(node_handle.clone(), first_id, rx);
        // The second driver channel has to stay open too: a dropped sender is how
        // the stream learns the session ended, and it would fail the flush for the
        // wrong reason.
        let (second_tx, second_rx) = mpsc::unbounded_channel();
        let mut second = SessionStream::new(node_handle.clone(), second_id, second_rx);
        let _driver = driver;
        let _second_driver = second_tx;

        let payload = vec![0x61_u8; window as usize];
        first
            .write_all(&payload)
            .await
            .expect("the first record fits the lane");
        second
            .write_all(&payload)
            .await
            .expect("a full lane must not be reported as a broken pipe");

        // Nothing more was queued, so the second stream's flush can only finish
        // once the carrier takes the first record out — and, as the hand-polled
        // half below asserts, nothing but the queue's own release can wake it.
        //
        // Polling by hand rather than awaiting a `timeout` is deliberate: any
        // unrelated wakeup of the test task would re-poll the flush and make a
        // missing waker invisible. A private waker that only records that it ran
        // leaves the release as the single thing that can set it.
        let woken = Arc::new(WakeFlag::default());
        let waker = Waker::from(Arc::clone(&woken));
        let mut cx = Context::from_waker(&waker);
        let mut flush = std::pin::pin!(second.flush());
        assert!(
            matches!(
                std::future::Future::poll(flush.as_mut(), &mut cx),
                Poll::Pending
            ),
            "the flush cannot finish while the lane is full"
        );
        assert!(
            !woken.tripped(),
            "nothing has been released, so nothing may have woken this task"
        );

        let hub_for_drain = hub_handle.clone();
        let drain = tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            while let Some(envelope) = node_session.outbound.recv().await {
                let _ = hub_for_drain.feed_lossy(envelope.as_bytes());
                drop(envelope);
            }
        });
        for _ in 0..400 {
            if woken.tripped() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        assert!(
            woken.tripped(),
            "the queue release must wake a sender the budget refused"
        );
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            std::future::poll_fn(|cx| std::future::Future::poll(flush.as_mut(), cx)),
        )
        .await
        .expect("the flush must finish once the lane drains")
        .unwrap();

        // And both records arrived, once, in full. The drain task hands the second
        // one over after this task woke, so wait for it rather than assuming the
        // two halves of the handoff happened in this order.
        wait_for(|| {
            [first_id, second_id].iter().all(|stream_id| {
                hub_handle
                    .offsets(*stream_id)
                    .is_some_and(|(_, _, received)| received == window)
            })
        })
        .await;
        for (name, stream_id) in [("first", first_id), ("second", second_id)] {
            let delivered = hub_handle
                .offsets(stream_id)
                .map(|(_, _, received)| received)
                .expect("the hub must still hold the stream");
            assert_eq!(
                delivered, window,
                "the {name} stream's bytes must reach the peer after the lane drains"
            );
        }
        drain.abort();
    }

    /// A waker that only records that it ran, so a test can tell "this future was
    /// woken" from "the task happened to be polled again".
    #[derive(Default)]
    struct WakeFlag(std::sync::atomic::AtomicBool);

    impl WakeFlag {
        fn tripped(&self) -> bool {
            self.0.load(std::sync::atomic::Ordering::SeqCst)
        }

        /// Forgets an earlier wake so the next one can be attributed to the event
        /// the test just performed.
        fn reset(&self) {
            self.0.store(false, std::sync::atomic::Ordering::SeqCst);
        }
    }

    impl std::task::Wake for WakeFlag {
        fn wake(self: Arc<Self>) {
            self.0.store(true, std::sync::atomic::Ordering::SeqCst);
        }

        fn wake_by_ref(self: &Arc<Self>) {
            self.0.store(true, std::sync::atomic::Ordering::SeqCst);
        }
    }

    /// R17 F1 / section 7.5: a saturated business staging cache is backpressure.
    ///
    /// The engine stages at most `staged_business_capacity()` unstarted business
    /// records (`SubmissionError::StagingFull`). This producer used to funnel that
    /// transient refusal into `broken_pipe`, so a carrier that had not rotated its
    /// queue out yet killed the local relay — and a half-close in the same window
    /// was reset instead of sent. Both are waits now: the carrier's hand-off frees
    /// the staged identity together with the queue permit it held, and the queue's
    /// existing release waker — no timer, no polling — is what resumes the stopped
    /// producer.
    #[tokio::test]
    async fn a_saturated_staging_cache_is_backpressure_rather_than_a_broken_pipe() {
        let node: Session = Session::new(
            SessionConfig::new("hub-a", "client-a", [1u8; 16], [2u8; 16], Side::Node),
            keys(),
        );
        let hub: Session = Session::new(
            SessionConfig::new("hub-a", "client-a", [1u8; 16], [2u8; 16], Side::Hub),
            keys(),
        );
        let node_handle = node.handle.clone();
        let hub_handle = hub.handle.clone();
        hub_handle.set_state(SessionState::Ready);
        node_handle.set_state(SessionState::Ready);
        let (stream_id, _) = node_handle
            .open(
                wsnet_routing::Destination::address("example.com", 80),
                Vec::new(),
                wsnet_routing::Proto::Tcp,
                [9u8; 16],
            )
            .unwrap();
        // No pump: as in the QueueFull case above, the stalled carrier is the point,
        // and the test decides when a queued envelope leaves the lane.
        let (driver, rx) = mpsc::unbounded_channel();
        let mut node_session = node;
        let mut stream = SessionStream::new(node_handle.clone(), stream_id, rx);
        let _driver = driver;

        let staged = node_handle.submission().staged_business_capacity();
        let chunk = vec![0x61u8; 1024];
        for _ in 0..staged {
            stream
                .write_all(&chunk)
                .await
                .expect("a small record fits the staging cache");
        }
        assert_eq!(
            node_handle.submission().live_business_instances(),
            staged,
            "the case must bind the staging cache, not another budget"
        );

        // The record that hits the bound is accepted and buffered: nothing about it
        // is queued, and no byte is dropped.
        stream
            .write_all(&chunk)
            .await
            .expect("a saturated staging cache must not be reported as a broken pipe");
        assert_eq!(
            node_handle.submission().live_business_instances(),
            staged,
            "a refused record must not mint an identity"
        );
        assert_eq!(
            stream.write_buf_bytes(),
            chunk.len(),
            "the refused bytes must be kept for the retry"
        );

        // Hand-poll the flush: any unrelated wakeup would re-poll it, and only a
        // private waker can tell "the queue released" from "the task ran again".
        let woken = Arc::new(WakeFlag::default());
        let waker = Waker::from(Arc::clone(&woken));
        let mut cx = Context::from_waker(&waker);
        let mut flush = Box::pin(stream.flush());
        assert!(
            matches!(
                std::future::Future::poll(flush.as_mut(), &mut cx),
                Poll::Pending
            ),
            "the flush cannot finish while the staging cache is full"
        );
        assert!(
            !woken.tripped(),
            "nothing has been released, so nothing may have woken this task"
        );

        // The carrier takes the next business record in production order: the
        // queue permit returns at `into_instance`, the physical start runs, and
        // dropping the started attempt frees the staged identity. The stream's own
        // `Open` travels on the control lane and frees no business slot, so the
        // helper skips it. Nothing else about the session changes, so the waker
        // tripping proves the release notification resumes the producer.
        assert!(
            hand_off_one_business_record(&mut node_session, &hub_handle, &node_handle).await,
            "a business record must be queued to release a staging slot"
        );
        assert_eq!(
            node_handle.submission().live_business_instances(),
            staged - 1,
            "the carrier's hand-off must release one staged identity"
        );
        assert!(
            woken.tripped(),
            "releasing a staging slot must wake the stopped producer"
        );
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            std::future::poll_fn(|cx| std::future::Future::poll(flush.as_mut(), cx)),
        )
        .await
        .expect("the flush must finish once a staging slot is free")
        .unwrap();
        drop(flush);
        assert_eq!(
            stream.write_buf_bytes(),
            0,
            "the buffered bytes must be sent"
        );
        assert_eq!(
            node_handle.offsets(stream_id).map(|o| o.0),
            Some((staged as u64 + 1) * chunk.len() as u64),
            "the retried record must be queued exactly once"
        );

        // Hand the rest of the window to the peer: the byte path must not lose or
        // repeat anything, and the staging cache must return to zero before the
        // half-close case refills it.
        drain_outbound(&mut node_session, &hub_handle, &node_handle);
        wait_for(|| {
            hub_handle
                .offsets(stream_id)
                .is_some_and(|o| o.2 == (staged as u64 + 1) * chunk.len() as u64)
        })
        .await;
        assert_eq!(
            node_handle.submission().live_business_instances(),
            0,
            "the drained carrier must release every staged identity"
        );

        // Section 7.2: the half-close waits for the staging window the same way.
        // The engine keeps a refused `Fin` retryable (R17 N1), so this poll asks
        // directly, gets the zero-consumption `StagingFull` refusal and waits; the
        // retry after the release is a fresh attempt, not a silent `Ok`.
        for _ in 0..staged {
            stream
                .write_all(&chunk)
                .await
                .expect("a second window of records");
        }
        assert_eq!(
            node_handle.submission().live_business_instances(),
            staged,
            "the second window must saturate the staging cache again"
        );
        let fins_before = node_handle.stream_lifecycle_counts().fins_sent;
        let fin_woken = Arc::new(WakeFlag::default());
        let fin_waker = Waker::from(Arc::clone(&fin_woken));
        let mut fin_cx = Context::from_waker(&fin_waker);
        let mut shutdown = Box::pin(stream.shutdown());
        assert!(
            matches!(
                std::future::Future::poll(shutdown.as_mut(), &mut fin_cx),
                Poll::Pending
            ),
            "the half-close cannot finish while the staging cache is full"
        );
        assert!(
            !fin_woken.tripped(),
            "nothing has been released for the half-close either"
        );
        assert!(
            hand_off_one_business_record(&mut node_session, &hub_handle, &node_handle).await,
            "a second-window business record must be queued"
        );
        assert!(
            fin_woken.tripped(),
            "releasing a staging slot must wake the waiting half-close"
        );
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            std::future::poll_fn(|cx| std::future::Future::poll(shutdown.as_mut(), cx)),
        )
        .await
        .expect("the half-close must finish once a staging slot is free")
        .unwrap();
        assert!(stream.fin_sent(), "the half-close must really send its Fin");
        assert!(
            node_handle.stream_lifecycle_counts().fins_sent > fins_before,
            "the engine must have queued a Fin record, not just latched a declaration"
        );

        // Drain the second window plus the `Fin` to the peer: every byte, once, with
        // the stream still alive afterwards.
        drain_outbound(&mut node_session, &hub_handle, &node_handle);
        wait_for(|| {
            hub_handle
                .offsets(stream_id)
                .is_some_and(|o| o.2 == (2 * staged as u64 + 1) * chunk.len() as u64)
        })
        .await;
        assert!(
            hub_handle.offsets(stream_id).is_some(),
            "a half-close must not tear the stream down"
        );
    }

    #[tokio::test]
    async fn fin_rechecks_a_staging_release_just_before_registration() {
        let mut node = Session::new(
            SessionConfig::new("hub-a", "client-a", [1; 16], [2; 16], Side::Node),
            keys(),
        );
        let handle = node.handle.clone();
        handle.set_state(SessionState::Ready);
        let (id, _) = handle
            .open(
                wsnet_routing::Destination::address("example.com", 80),
                vec![],
                wsnet_routing::Proto::Tcp,
                [9; 16],
            )
            .unwrap();
        drop(node.outbound.try_recv().unwrap());
        let (_driver, rx) = mpsc::unbounded_channel();
        let stream = SessionStream::new(handle.clone(), id, rx);
        let capacity = handle.submission().staged_business_capacity();
        for _ in 0..capacity {
            assert_eq!(handle.send_data_business(id, b"x").unwrap(), 1);
        }
        let woken = Arc::new(WakeFlag::default());
        let waker = Waker::from(Arc::clone(&woken));
        let mut cx = Context::from_waker(&waker);
        let mut registered = false;
        let offset = stream
            .try_fin(|| {
                // No later release will wake the writer. This is the exact gap
                // between a real StagingFull and installing the real queue waker.
                drop(node.outbound.try_recv().unwrap());
                handle.register_queue_waker(&mut cx);
                registered = true;
            })
            .unwrap();
        assert!(registered);
        assert!(!woken.tripped());
        assert_eq!(offset, capacity as u64);
        assert_eq!(handle.send_fin_business(id).unwrap(), offset);
        assert_eq!(handle.stream_lifecycle_counts().fins_sent, 1);
    }

    /// R17 N2: the *staging slot* release — a different, later event than the
    /// queue permit release — is what a refused half-close has to be woken by.
    ///
    /// The carrier's production order is asserted step by step: `into_instance`
    /// returns the queue permit (the existing capacity notification fires) while
    /// the staged identity is still held by the instance; `start` performs the
    /// physical attempt; only dropping the started attempt frees the staging slot.
    /// Without the second notification the half-close stays Pending forever even
    /// though capacity really came back, and no timer or polling is allowed to
    /// paper over that.
    #[tokio::test]
    async fn a_staging_slot_release_in_carrier_order_wakes_the_half_close() {
        let node: Session = Session::new(
            SessionConfig::new("hub-a", "client-a", [1u8; 16], [2u8; 16], Side::Node),
            keys(),
        );
        let node_handle = node.handle.clone();
        node_handle.set_state(SessionState::Ready);
        let (stream_id, _) = node_handle
            .open(
                wsnet_routing::Destination::address("example.com", 80),
                Vec::new(),
                wsnet_routing::Proto::Tcp,
                [9u8; 16],
            )
            .unwrap();
        // No pump: the stalled carrier is the point. The driver channel stays open
        // so the stream does not latch `write_closed`.
        let (driver, rx) = mpsc::unbounded_channel();
        let mut node_session = node;
        let mut stream = SessionStream::new(node_handle.clone(), stream_id, rx);
        let _driver = driver;

        let staged = node_handle.submission().staged_business_capacity();
        let chunk = vec![0x62u8; 1024];
        for _ in 0..staged {
            stream
                .write_all(&chunk)
                .await
                .expect("a small record fits the staging cache");
        }
        assert_eq!(
            node_handle.submission().live_business_instances(),
            staged,
            "the case must bind the staging cache, not another budget"
        );

        // The half-close is refused (zero consumption) and waits.
        let woken = Arc::new(WakeFlag::default());
        let waker = Waker::from(Arc::clone(&woken));
        let mut cx = Context::from_waker(&waker);
        let mut shutdown = Box::pin(stream.shutdown());
        assert!(
            matches!(
                std::future::Future::poll(shutdown.as_mut(), &mut cx),
                Poll::Pending
            ),
            "a full staging cache must make the half-close wait, not fail"
        );
        assert!(
            !woken.tripped(),
            "nothing has been released, so nothing may have woken this task"
        );
        assert_eq!(
            node_handle.stream_lifecycle_counts().fins_sent,
            0,
            "a refused Fin must not be latched or counted"
        );

        // Carrier hand-off, stopped between the two release events.
        let envelope = loop {
            let envelope = node_session
                .outbound
                .recv()
                .await
                .expect("a queued business record");
            if envelope.record().is_some() {
                break envelope;
            }
        };
        let prepared = envelope.into_prepared().expect("business record");
        assert_eq!(
            node_handle.submission().live_business_instances(),
            staged,
            "into_prepared itself frees no staging slot"
        );
        let instance = prepared.into_instance();
        assert!(
            woken.tripped(),
            "the queue permit release must still wake the existing capacity waiter"
        );
        assert_eq!(
            node_handle.submission().live_business_instances(),
            staged,
            "the queue permit release must not be mistaken for the staging release"
        );
        woken.reset();

        let mut sink = AcceptingSink;
        let receipt = node_handle.submission().start(instance, &mut sink);
        assert_eq!(
            receipt.outcome,
            StartOutcome::Accepted,
            "the test sink accepts the physical start"
        );
        assert_eq!(
            node_handle.submission().live_business_instances(),
            staged,
            "a started attempt still owns its staged identity"
        );
        assert!(
            !woken.tripped(),
            "a start that has not released the slot must not produce a staging wake"
        );
        drop(receipt);
        assert_eq!(
            node_handle.submission().live_business_instances(),
            staged - 1,
            "dropping the started attempt frees the staged identity"
        );
        assert!(
            woken.tripped(),
            "R17 N2: releasing the staging slot must wake the refused half-close"
        );

        // The retry is a real Fin, not a fake Ok.
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            std::future::poll_fn(|cx| std::future::Future::poll(shutdown.as_mut(), cx)),
        )
        .await
        .expect("the half-close must finish once the staging slot is released")
        .unwrap();
        drop(shutdown);
        assert!(stream.fin_sent(), "the half-close must really send its Fin");
        assert_eq!(
            node_handle.stream_lifecycle_counts().fins_sent,
            1,
            "exactly one Fin lifecycle edge"
        );
        assert_eq!(
            node_handle.offsets(stream_id).map(|offsets| offsets.0),
            Some(staged as u64 * chunk.len() as u64),
            "the Fin must name the bytes already declared"
        );
        let mut fins = 0usize;
        while let Ok(envelope) = node_session.outbound.try_recv() {
            if matches!(
                envelope.provenance(),
                wsnet_session::OutboundProvenance::Business {
                    lane: wsnet_session::BusinessLane::Fin,
                    ..
                }
            ) {
                fins += 1;
            }
        }
        assert_eq!(fins, 1, "exactly one Fin record must be queued");
        assert_eq!(
            node_handle.send_fin_business(stream_id).unwrap(),
            staged as u64 * chunk.len() as u64,
            "a repeat reports the same declared offset"
        );
        assert_eq!(
            node_handle.stream_lifecycle_counts().fins_sent,
            1,
            "a repeat must not add a second Fin lifecycle edge"
        );
    }

    /// R17 N1/N2: a concurrent producer that steals the last staging slot must
    /// leave the half-close waiting on a zero-consumption refusal, and the retry
    /// after a real release must queue exactly one `Fin`.
    ///
    /// This is the deterministic form of the narrow race the pre-R17 pre-check
    /// could not cover: the slot is freed by a real carrier hand-off and is
    /// re-occupied immediately, so the `Fin` producer sees `StagingFull` instead
    /// of room. It must wait (not `BrokenPipe`, not a fake `Ok`) and must recover
    /// when a released identity wakes it.
    #[tokio::test]
    async fn a_stolen_last_staging_slot_keeps_the_half_close_pending_then_recovers() {
        let node: Session = Session::new(
            SessionConfig::new("hub-a", "client-a", [1u8; 16], [2u8; 16], Side::Node),
            keys(),
        );
        let hub: Session = Session::new(
            SessionConfig::new("hub-a", "client-a", [1u8; 16], [2u8; 16], Side::Hub),
            keys(),
        );
        let node_handle = node.handle.clone();
        let hub_handle = hub.handle.clone();
        hub_handle.set_state(SessionState::Ready);
        node_handle.set_state(SessionState::Ready);
        let (stream_id, _) = node_handle
            .open(
                wsnet_routing::Destination::address("example.com", 80),
                Vec::new(),
                wsnet_routing::Proto::Tcp,
                [9u8; 16],
            )
            .unwrap();
        let (driver, rx) = mpsc::unbounded_channel();
        let mut node_session = node;
        let mut stream = SessionStream::new(node_handle.clone(), stream_id, rx);
        let _driver = driver;

        let staged = node_handle.submission().staged_business_capacity();
        let chunk = vec![0x63u8; 1024];
        for _ in 0..staged {
            stream
                .write_all(&chunk)
                .await
                .expect("a small record fits the staging cache");
        }

        // Free one slot through the production hand-off ...
        let envelope = loop {
            let envelope = node_session
                .outbound
                .recv()
                .await
                .expect("a queued business record");
            if envelope.record().is_some() {
                break envelope;
            }
        };
        let prepared = envelope.into_prepared().expect("business record");
        let instance = prepared.into_instance();
        let mut sink = AcceptingSink;
        let receipt = node_handle.submission().start(instance, &mut sink);
        assert_eq!(receipt.outcome, StartOutcome::Accepted);
        drop(receipt);
        assert_eq!(
            node_handle.submission().live_business_instances(),
            staged - 1
        );
        // ... and immediately let another producer (a datagram sender) take it.
        node_handle
            .send_datagram_business(wsnet_session::message::empty_metadata(), vec![0x64u8; 64])
            .expect("the stolen slot must find room");
        assert_eq!(
            node_handle.submission().live_business_instances(),
            staged,
            "the concurrent producer must re-saturate the staging cache"
        );

        // The half-close now sees the refusal the old pre-check could not see.
        assert!(
            !stream.fin_sent(),
            "no earlier poll may have latched the half-close"
        );
        let woken = Arc::new(WakeFlag::default());
        let waker = Waker::from(Arc::clone(&woken));
        let mut cx = Context::from_waker(&waker);
        let mut shutdown = Box::pin(stream.shutdown());
        assert!(
            matches!(
                std::future::Future::poll(shutdown.as_mut(), &mut cx),
                Poll::Pending
            ),
            "a stolen last slot must be a wait, never a broken pipe"
        );
        assert!(
            !woken.tripped(),
            "nothing has been released for the half-close"
        );
        assert_eq!(
            node_handle.stream_lifecycle_counts().fins_sent,
            0,
            "the refused Fin must not create a lifecycle edge"
        );

        // A real release wakes it; the retry then queues the one Fin.
        assert!(
            hand_off_one_business_record(&mut node_session, &hub_handle, &node_handle).await,
            "a business record must be released to free the slot"
        );
        assert!(
            woken.tripped(),
            "releasing a staging slot must wake the waiting half-close"
        );
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            std::future::poll_fn(|cx| std::future::Future::poll(shutdown.as_mut(), cx)),
        )
        .await
        .expect("the half-close must recover after the stolen slot is released")
        .unwrap();
        drop(shutdown);
        assert!(
            stream.fin_sent(),
            "the recovered half-close must send its Fin"
        );
        assert_eq!(
            node_handle.stream_lifecycle_counts().fins_sent,
            1,
            "exactly one Fin lifecycle edge, from the successful retry"
        );
        assert_eq!(
            node_handle.offsets(stream_id).map(|offsets| offsets.0),
            Some(staged as u64 * chunk.len() as u64),
            "the Fin must name the declared bytes, not an offset changed by the refusal"
        );
        let mut fins = 0usize;
        while let Ok(envelope) = node_session.outbound.try_recv() {
            if matches!(
                envelope.provenance(),
                wsnet_session::OutboundProvenance::Business {
                    lane: wsnet_session::BusinessLane::Fin,
                    ..
                }
            ) {
                fins += 1;
            }
        }
        assert_eq!(fins, 1, "exactly one Fin record must be queued");
    }

    /// Hands one queued *business* envelope to the peer and the carrier in the
    /// production order, and reports whether the staged identity was released.
    ///
    /// The order is what the real carrier does and is the point of the test: the
    /// queue permit returns at `into_instance`, the physical attempt happens in
    /// `start`, and only dropping the started attempt (the owned instance) frees
    /// the business staging slot — a *later* event than the queue release. A test
    /// that dropped the whole envelope at once would release both resources at
    /// the same instant and could not tell a lost staging wake from a lost queue
    /// wake. The stream's `Open` is a control record and frees no business slot,
    /// so it is skipped.
    async fn hand_off_one_business_record(
        session: &mut Session,
        hub_handle: &SessionHandle,
        node_handle: &SessionHandle,
    ) -> bool {
        let before_business = node_handle.submission().live_business_instances();
        for _ in 0..(before_business + 8) {
            let envelope = match session.outbound.recv().await {
                Some(envelope) => envelope,
                None => return false,
            };
            let bytes = envelope.as_bytes().to_vec();
            let Some(prepared) = envelope.into_prepared() else {
                let _ = hub_handle.feed_lossy(&bytes);
                continue;
            };
            // Carrier hand-off: the permit returns here, the staged identity does
            // not.
            let instance = prepared.into_instance();
            let _ = hub_handle.feed_lossy(&bytes);
            // The physical start; the returned receipt owns the instance.
            let receipt = node_handle.submission().start(instance, &mut AcceptingSink);
            assert_eq!(
                receipt.outcome,
                StartOutcome::Accepted,
                "the test sink accepts every physical start"
            );
            // Dropping the started attempt is the real staging-slot release.
            drop(receipt);
            return node_handle.submission().live_business_instances() < before_business;
        }
        false
    }

    /// Drains every queued outbound record to the peer in carrier order, so the
    /// queue budget and every staged identity return through the real events.
    fn drain_outbound(
        session: &mut Session,
        hub_handle: &SessionHandle,
        node_handle: &SessionHandle,
    ) -> usize {
        let mut drained = 0;
        while let Ok(envelope) = session.outbound.try_recv() {
            let bytes = envelope.as_bytes().to_vec();
            match envelope.into_prepared() {
                Some(prepared) => {
                    let instance = prepared.into_instance();
                    let _ = hub_handle.feed_lossy(&bytes);
                    let receipt = node_handle.submission().start(instance, &mut AcceptingSink);
                    assert_eq!(
                        receipt.outcome,
                        StartOutcome::Accepted,
                        "the test sink accepts every physical start"
                    );
                    drop(receipt);
                }
                None => {
                    let _ = hub_handle.feed_lossy(&bytes);
                }
            }
            drained += 1;
        }
        drained
    }

    /// Section 7.2: a `Fin` that arrives before the buffered bytes are handed to
    /// the application must not look like end-of-file yet.
    #[tokio::test]
    async fn fin_waits_for_the_declared_offsets() {
        let session: Session = Session::new(
            SessionConfig::new("hub-a", "client-a", [1u8; 16], [2u8; 16], Side::Node),
            keys(),
        );
        let handle = session.handle.clone();
        let stream_id = 1;
        let (tx, rx) = mpsc::unbounded_channel();
        let mut stream = SessionStream::new(handle, stream_id, rx);

        tx.send(Delivered::new(StreamMsg::Fin(5), None)).unwrap();
        tx.send(Delivered::new(StreamMsg::Data(b"hello".to_vec()), None))
            .unwrap();
        drop(tx);

        let mut got = Vec::new();
        stream.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, b"hello");
    }

    /// A `Fin` beyond the received bytes keeps the reader waiting rather than
    /// truncating the stream.
    #[tokio::test]
    async fn a_fin_beyond_the_received_bytes_does_not_end_the_stream() {
        let session: Session = Session::new(
            SessionConfig::new("hub-a", "client-a", [1u8; 16], [2u8; 16], Side::Node),
            keys(),
        );
        let handle = session.handle.clone();
        let (tx, rx) = mpsc::unbounded_channel();
        let mut stream = SessionStream::new(handle, 1, rx);

        tx.send(Delivered::new(StreamMsg::Data(b"abc".to_vec()), None))
            .unwrap();
        tx.send(Delivered::new(StreamMsg::Fin(10), None)).unwrap();
        let mut buf = [0u8; 8];
        assert_eq!(stream.read(&mut buf).await.unwrap(), 3);
        // The remaining seven bytes never arrive, so the read is still pending:
        // the local half must not be shut down on a premature `Fin`.
        let pending =
            tokio::time::timeout(std::time::Duration::from_millis(50), stream.read(&mut buf)).await;
        assert!(pending.is_err(), "the stream ended before final_offset");
    }

    /// A reset surfaces as a connection reset instead of a clean end-of-file.
    #[tokio::test]
    async fn a_reset_is_reported_as_an_error() {
        let session: Session = Session::new(
            SessionConfig::new("hub-a", "client-a", [1u8; 16], [2u8; 16], Side::Node),
            keys(),
        );
        let handle = session.handle.clone();
        let (tx, rx) = mpsc::unbounded_channel();
        let mut stream = SessionStream::new(handle, 1, rx);
        tx.send(Delivered::new(
            StreamMsg::Reset(ResetReason::Unreachable),
            None,
        ))
        .unwrap();
        let mut buf = [0u8; 8];
        let error = stream.read(&mut buf).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::ConnectionReset);
    }

    /// Writes smaller than the initial credit go straight out; consuming them on
    /// the hub side grants more (section 7.5).
    #[tokio::test]
    async fn consumption_grants_more_credit() {
        let (hub, mut stream) = pair();
        stream.write_all(b"0123456789").await.unwrap();
        stream.flush().await.unwrap();

        wait_for(|| hub.offsets(stream.stream_id()).map(|o| o.2) == Some(10)).await;
        // Ten bytes is a small grant, so §7.5 holds the record for the tick; the
        // granted window is already updated, which is what this asserts.
        assert!(
            hub.consume(stream.stream_id(), 10).unwrap().is_none(),
            "a ten-byte grant is coalesced rather than sent on its own"
        );
        let progress = hub.progress_fields(stream.stream_id()).unwrap();
        assert_eq!(progress.consumed_offset, 10);
        // The granted window grew by exactly what was consumed.
        assert!(progress.limit_offset > wsnet_limits::STREAM_INITIAL_CREDIT);
    }

    async fn wait_for(mut condition: impl FnMut() -> bool) {
        for _ in 0..200 {
            if condition() {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        panic!("condition never became true");
    }

    #[tokio::test]
    async fn shutdown_sends_a_fin_with_the_final_offset() {
        let (hub, mut stream) = pair();
        stream.write_all(b"abc").await.unwrap();
        // The hub sees the bytes arrive before the half-close is sent, which is
        // the ordering section 7.2 requires.
        wait_for(|| hub.offsets(stream.stream_id()).map(|o| o.2) == Some(3)).await;
        stream.shutdown().await.unwrap();
        // `send_fin` reports the offset of everything already sent, and is
        // idempotent.
        assert_eq!(stream.handle.offsets(stream.stream_id()).unwrap().0, 3);
        assert_eq!(stream.handle.send_fin(stream.stream_id()).unwrap(), 3);
    }

    /// Section 7.2: the half-close may not declare a `final_offset` that skips
    /// bytes the application already wrote.
    ///
    /// `poll_write` legitimately accepts bytes it can only buffer when the
    /// peer's window is full, so `poll_shutdown` has to wait for those bytes to
    /// be sent. Sending `Fin` immediately would name an offset that excludes
    /// them, and the receiver would drop them as post-`Fin` data — a silent
    /// truncation the application never sees.
    #[tokio::test]
    async fn shutdown_waits_for_bytes_buffered_by_a_full_window() {
        let window = 4096_u64;
        let (hub, mut stream) = pair_with_window(window);

        // Fill the window exactly, then hand over four more bytes. The engine has
        // no credit for them, so the stream buffers them and the write still
        // succeeds — that is the `AsyncWrite` contract.
        stream
            .write_all(&vec![0x61_u8; window as usize])
            .await
            .unwrap();
        stream.write_all(b"LOST").await.unwrap();
        wait_for(|| hub.offsets(stream.stream_id()).map(|o| o.2) == Some(window)).await;

        // While those four bytes are buffered, the half-close must not complete.
        let early =
            tokio::time::timeout(std::time::Duration::from_millis(150), stream.shutdown()).await;
        assert!(
            early.is_err(),
            "shutdown completed while four written bytes were still unsent"
        );

        // Once the peer consumes what it has, the window reopens, the buffered
        // bytes go out, and only then is the `Fin` sent.
        //
        // The grant is coalesced (§7.5), and it is the driver's periodic tick that
        // flushes it — there is no driver in this harness, so the test plays that
        // part. Without it the peer would never learn about the consumption, which is
        // exactly the delay the 500 ms tick bounds in production.
        hub.consume(stream.stream_id(), window).unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(
            wsnet_limits::PROGRESS_COALESCE_MS + 20,
        ))
        .await;
        assert_eq!(hub.flush_progress(), 1, "the tick must release the grant");
        tokio::time::timeout(std::time::Duration::from_secs(5), stream.shutdown())
            .await
            .expect("shutdown must finish once the buffered bytes were sent")
            .unwrap();
        wait_for(|| hub.offsets(stream.stream_id()).map(|o| o.2) == Some(window + 4)).await;
        // The declared final offset covers every byte the application wrote.
        assert_eq!(
            stream.handle.offsets(stream.stream_id()).unwrap().0,
            window + 4,
            "the Fin must not skip the bytes that were buffered"
        );
    }

    /// A half-close whose bytes all fit is still the ordinary §7.2 `Fin`, with no
    /// `Reset` and no lost byte.
    #[tokio::test]
    async fn a_half_close_with_room_still_sends_a_fin_and_no_reset() {
        let (hub, mut stream) = pair_with_window(4096);
        let stream_id = stream.stream_id();
        let node = stream.handle.clone();
        let lifecycle_before = node.stream_lifecycle_counts();
        stream.write_all(b"abc").await.unwrap();
        wait_for(|| hub.offsets(stream_id).map(|o| o.2) == Some(3)).await;

        stream
            .shutdown()
            .await
            .expect("the half-close must complete");
        assert!(stream.fin_sent, "the ordinary half-close must send a Fin");
        let lifecycle_after = node.stream_lifecycle_counts();
        assert!(
            lifecycle_after.fins_sent > lifecycle_before.fins_sent,
            "the ordinary half-close must be a Fin: {lifecycle_before:?} -> {lifecycle_after:?}"
        );
        assert_eq!(
            lifecycle_after.resets_sent, lifecycle_before.resets_sent,
            "a complete half-close must not reset the stream"
        );
        assert!(
            hub.offsets(stream_id).is_some(),
            "a completed half-close must not tear the stream down"
        );
    }

    /// The driver channel closing without a `Fin` is an abnormal end, not a
    /// clean one: the application must not read a truncated transfer as success.
    #[tokio::test]
    async fn a_closed_driver_without_a_fin_is_an_error() {
        let session: Session = Session::new(
            SessionConfig::new("hub-a", "client-a", [1u8; 16], [2u8; 16], Side::Node),
            keys(),
        );
        let (tx, rx) = mpsc::unbounded_channel();
        let mut stream = SessionStream::new(session.handle, 1, rx);

        // Some bytes arrived, then the carrier died before the peer's `Fin`.
        tx.send(Delivered::new(StreamMsg::Data(b"part".to_vec()), None))
            .unwrap();
        drop(tx);

        let mut buf = [0u8; 8];
        assert_eq!(stream.read(&mut buf).await.unwrap(), 4);
        let error = stream.read(&mut buf).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::ConnectionReset);
    }

    /// A `Fin` that covers everything delivered still ends the stream cleanly,
    /// so the check above refuses only the truncation case.
    #[tokio::test]
    async fn a_fin_before_the_driver_closes_is_a_clean_end() {
        let session: Session = Session::new(
            SessionConfig::new("hub-a", "client-a", [1u8; 16], [2u8; 16], Side::Node),
            keys(),
        );
        let (tx, rx) = mpsc::unbounded_channel();
        let mut stream = SessionStream::new(session.handle, 1, rx);

        tx.send(Delivered::new(StreamMsg::Data(b"part".to_vec()), None))
            .unwrap();
        tx.send(Delivered::new(StreamMsg::Fin(4), None)).unwrap();
        drop(tx);

        let mut got = Vec::new();
        stream.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, b"part");
    }

    // ------------------------------------------------------------- section 7.4

    fn datagram(id: u64, payload: &[u8]) -> (DatagramFields, Vec<u8>) {
        (
            DatagramFields {
                stream_id: 1,
                association_id: 2,
                datagram_id: id,
                host: "example.com".to_string(),
                port: 53,
                remaining_ttl_ms: 1_000,
            },
            payload.to_vec(),
        )
    }

    /// Section 7.4: `datagram_id` is for bounded duplicate suppression inside one
    /// epoch, and a datagram whose TTL is already spent is not delivered late.
    ///
    /// Both rules were documented and neither was implemented: a repeated record —
    /// a replayed envelope, or a carrier that delivered the same one twice — reached
    /// the local target twice, and a datagram that had spent its whole queue budget
    /// upstream was still handed over.
    #[tokio::test]
    async fn a_duplicate_or_expired_datagram_is_not_delivered_twice() {
        let session: Session = Session::new(
            SessionConfig::new("hub-a", "client-a", [1u8; 16], [2u8; 16], Side::Node),
            keys(),
        );
        let (tx, rx) = mpsc::unbounded_channel();
        let mut stream = SessionStream::new(session.handle, 1, rx);

        // The same id three times: one delivery, two drops.
        for _ in 0..3 {
            let (fields, payload) = datagram(7, b"once");
            tx.send(Delivered::new(
                StreamMsg::Datagram(Box::new(fields), payload, Instant::now()),
                None,
            ))
            .unwrap();
        }
        // A different id is a different datagram.
        let (fields, payload) = datagram(8, b"twice");
        tx.send(Delivered::new(
            StreamMsg::Datagram(Box::new(fields), payload, Instant::now()),
            None,
        ))
        .unwrap();
        // And one whose budget was spent upstream is dropped, not delivered late.
        let (mut spent, payload) = datagram(9, b"late");
        spent.remaining_ttl_ms = 0;
        tx.send(Delivered::new(
            StreamMsg::Datagram(Box::new(spent), payload, Instant::now()),
            None,
        ))
        .unwrap();

        let first = stream.recv_datagram().await.expect("a queued datagram");
        assert_eq!(first.0.datagram_id, 7, "the first id is delivered");
        let second = stream.recv_datagram().await.expect("a queued datagram");
        assert_eq!(second.0.datagram_id, 8, "a distinct id is delivered");
        assert_eq!(
            stream.datagrams.len(),
            0,
            "the duplicate and the expired datagram must not be queued"
        );
        assert_eq!(
            stream.duplicate_datagrams_dropped(),
            2,
            "both repeats of id 7 are counted as duplicates"
        );
        assert_eq!(
            stream.expired_datagrams_dropped(),
            1,
            "the spent TTL is counted separately from duplication"
        );

        // The window is bounded, not a memory of every id: once an id has fallen out
        // it is admitted again. Asserting the bound keeps the claim honest — the
        // alternative reading, "suppression lasts forever", is not what §7.4 asks
        // for, and an unbounded set would be memory spent on a protocol that
        // promises no delivery.
        //
        // One take absorbs the whole burst, which is also why the check needs only
        // one: `recv_datagram` drains the channel before handing back a datagram.
        let before = stream.duplicate_datagrams_dropped();
        for id in 0..(DATAGRAM_DEDUP_WINDOW as u64 + 2) {
            let (fields, payload) = datagram(10_000 + id, b"x");
            tx.send(Delivered::new(
                StreamMsg::Datagram(Box::new(fields), payload, Instant::now()),
                None,
            ))
            .unwrap();
        }
        let _ = stream.recv_datagram().await;
        let (fields, payload) = datagram(7, b"again");
        tx.send(Delivered::new(
            StreamMsg::Datagram(Box::new(fields), payload, Instant::now()),
            None,
        ))
        .unwrap();
        let _ = stream.recv_datagram().await;
        assert_eq!(
            stream.duplicate_datagrams_dropped(),
            before,
            "an id that fell out of the bounded window must be admitted again"
        );
    }

    /// §7.4: "逐跳扣除真实排队耗时" — the budget a datagram leaves this hop with is
    /// what it entered with, minus what this hop actually made it wait.
    ///
    /// The queue is the one place a datagram genuinely waits inside this node, so it
    /// is the one place the deduction can be measured rather than nominal. Before
    /// this, a datagram spent however long the queue held it and still went out
    /// claiming its full `remaining_ttl_ms`: the budget was decoration, and a target
    /// could be handed a datagram that had been queued far past its deadline.
    #[tokio::test]
    async fn a_queued_datagram_leaves_with_less_budget_than_it_arrived_with() {
        let session: Session = Session::new(
            SessionConfig::new("hub-a", "client-a", [1u8; 16], [2u8; 16], Side::Node),
            keys(),
        );
        let (tx, rx) = mpsc::unbounded_channel();
        let mut stream = SessionStream::new(session.handle, 1, rx);

        let arrived_with = 5_000u64;
        let (mut fields, payload) = datagram(1, b"queued");
        fields.remaining_ttl_ms = arrived_with;
        tx.send(Delivered::new(
            StreamMsg::Datagram(Box::new(fields), payload, Instant::now()),
            None,
        ))
        .unwrap();

        // Long enough for the millisecond clock to have moved, short enough that the
        // datagram is plainly still inside its budget.
        tokio::time::sleep(std::time::Duration::from_millis(120)).await;

        let (out, _) = stream.recv_datagram().await.expect("a queued datagram");
        assert!(
            out.remaining_ttl_ms < arrived_with,
            "the wait must be deducted: arrived with {arrived_with}, left with {}",
            out.remaining_ttl_ms
        );
        assert!(
            out.remaining_ttl_ms >= arrived_with - 1_000,
            "only the real wait may be deducted, got {}",
            out.remaining_ttl_ms
        );
        // The deduction is a budget change and nothing else: identity is preserved,
        // which is what keeps §7.4's association and duplicate suppression meaning
        // the same thing at both ends of a chain.
        assert_eq!(
            out.association_id, 2,
            "the association label is the caller's, not this hop's"
        );
        assert_eq!(out.datagram_id, 1);
        assert_eq!(out.port, 53);
    }

    /// Section 7.4 bounds a queue by count *and* by bytes, and drops rather than
    /// blocking: a datagram has no delivery promise to break.
    #[tokio::test]
    async fn the_datagram_queue_honours_the_section_7_4_budgets() {
        let session: Session = Session::new(
            SessionConfig::new("hub-a", "client-a", [1u8; 16], [2u8; 16], Side::Node),
            keys(),
        );
        let (tx, rx) = mpsc::unbounded_channel();
        let mut stream = SessionStream::new(session.handle, 1, rx);

        // One past the count budget. Nothing is absorbed until the first take, and
        // that take drains the whole burst first: the budgets exist for a burst, so
        // applying them one message at a time would make them unreachable.
        let overflow = MAX_QUEUED_DATAGRAMS_PER_ASSOCIATION + 8;
        for id in 0..overflow as u64 {
            let (fields, payload) = datagram(id, b"x");
            tx.send(Delivered::new(
                StreamMsg::Datagram(Box::new(fields), payload, Instant::now()),
                None,
            ))
            .unwrap();
        }
        let first = stream.recv_datagram().await.expect("a queued datagram");
        assert_eq!(
            first.0.datagram_id, 8,
            "the oldest datagrams must be the ones dropped"
        );
        assert_eq!(
            stream.queued_datagrams(),
            MAX_QUEUED_DATAGRAMS_PER_ASSOCIATION - 1,
            "the count budget must bind at {MAX_QUEUED_DATAGRAMS_PER_ASSOCIATION}"
        );

        // Then the byte budget, with a small count so only bytes can bind.
        let session: Session = Session::new(
            SessionConfig::new("hub-a", "client-a", [1u8; 16], [2u8; 16], Side::Node),
            keys(),
        );
        let (tx, rx) = mpsc::unbounded_channel();
        let mut stream = SessionStream::new(session.handle, 1, rx);
        let chunk = vec![0u8; MAX_QUEUED_DATAGRAM_BYTES / 4];
        for id in 0..8u64 {
            let (fields, payload) = datagram(id, &chunk);
            tx.send(Delivered::new(
                StreamMsg::Datagram(Box::new(fields), payload, Instant::now()),
                None,
            ))
            .unwrap();
        }
        let first = stream.recv_datagram().await.expect("a queued datagram");
        assert_eq!(
            first.0.datagram_id, 4,
            "only four chunks fit the byte budget"
        );
        assert!(
            stream.queued_datagram_bytes() <= MAX_QUEUED_DATAGRAM_BYTES,
            "held {} bytes, budget is {MAX_QUEUED_DATAGRAM_BYTES}",
            stream.queued_datagram_bytes()
        );
        assert_eq!(stream.queued_datagrams(), 3, "three chunks are left");

        // Draining restores the byte accounting, so the budget is not a one-way
        // leak of the structure's capacity. The sender has to go first: an empty
        // queue with a live channel is simply "nothing yet", which is a wait, not an
        // end.
        drop(tx);
        while stream.recv_datagram().await.is_some() {}
        assert_eq!(stream.queued_datagram_bytes(), 0);
        assert_eq!(stream.queued_datagrams(), 0);
    }

    /// A datagram and byte data share one channel without either being lost.
    #[tokio::test]
    async fn datagrams_and_bytes_do_not_consume_each_other() {
        let session: Session = Session::new(
            SessionConfig::new("hub-a", "client-a", [1u8; 16], [2u8; 16], Side::Node),
            keys(),
        );
        let (tx, rx) = mpsc::unbounded_channel();
        let mut stream = SessionStream::new(session.handle, 1, rx);

        let (fields, payload) = datagram(7, b"dgram");
        tx.send(Delivered::new(StreamMsg::Data(b"bytes".to_vec()), None))
            .unwrap();
        tx.send(Delivered::new(
            StreamMsg::Datagram(Box::new(fields.clone()), payload, Instant::now()),
            None,
        ))
        .unwrap();
        tx.send(Delivered::new(StreamMsg::Fin(5), None)).unwrap();
        drop(tx);

        // Reading the byte path must not swallow the datagram that arrived in
        // between, which is what "不与 TCP offset 混用" means in practice.
        let mut got = Vec::new();
        stream.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, b"bytes");
        let taken = stream.recv_datagram().await.expect("the datagram survived");
        assert_eq!(taken.0, fields);
        assert_eq!(taken.1, b"dgram");
        assert!(stream.recv_datagram().await.is_none());
    }
}
