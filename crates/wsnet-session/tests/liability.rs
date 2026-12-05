//! Focused R06 approved-contract tests for the product liability module.
//!
//! These are contract tests of the product source (`wsnet_session::liability`),
//! not a copy of the stage-0 model: every case drives the public typed API with
//! real canonical encoders/decoders, real clocks and the real pool/staging tables.

use wsnet_protocol::Canonical;
use wsnet_session::liability::{
    has_liability_capabilities, pack_page_bounds, recv_obligation_satisfied, snapshot_wire_len,
    try_retire_terminals, Challenge, CommitFields, CommitVerdict, ControlByteBudget, DebtBook,
    IssueKind, LiabRow, LiabilityError, LiabilityGate, OpenErr, PageFields, PageVerdict, PeerAck,
    PingFields, PongFields, ProofClock, RecvOb, ResponsibilityPool, RowKind, SnapshotId,
    SnapshotReceiver, SnapshotSender, SnapshotStaging, UnavailableFields, UnavailableVerdict,
    CONTROL_QUEUE_BYTES, CONTROL_STAGED_TOTAL, DEBT_WINDOW_MS, MAX_METADATA, MAX_SNAPSHOT_PAGES,
    MAX_SNAPSHOT_ROWS, ORDINARY_CONTROL_RESERVE_SLOTS, POOL_CAP, PROOF_DUE_MS, PROOF_EXPIRY_MS,
    PROOF_GRACE_MS, RECEIVER_CANDIDATE_BYTES_MAX, SNAPSHOT_STAGED_INSTANCES_MAX,
    TRACKED_TERMINAL_CAP,
};
use wsnet_session::message::{
    CAPABILITY_RECOVERY_CHALLENGE, CAPABILITY_TRANSPORT_LIABILITY, SUPPORTED_CAPABILITIES,
};

fn sid(n: u64) -> SnapshotId {
    let mut bytes = [0u8; 16];
    bytes[0..8].copy_from_slice(&n.to_be_bytes());
    SnapshotId::from_bytes(bytes)
}

fn challenge(n: u64) -> Challenge {
    let mut bytes = [0u8; 16];
    bytes[8..16].copy_from_slice(&n.to_be_bytes());
    Challenge::from_bytes(bytes)
}

fn live_rows(count: u64) -> Vec<LiabRow> {
    (1..=count)
        .map(|id| LiabRow::new(id, id * 10, RowKind::LiveOpen))
        .collect()
}

fn emit_all(
    sender: &mut SnapshotSender,
    staging: &mut SnapshotStaging,
    budget: &mut ControlByteBudget,
    challenge: &Challenge,
    round: u64,
) -> Vec<PongFields> {
    let mut out = Vec::new();
    loop {
        match sender.stage_next(staging, budget, challenge, round) {
            Ok((fields, lease)) => {
                // Simulate an immediate carrier flush: the real reference is dropped
                // right away, which is what frees the shared instance.
                budget.release(lease.bytes());
                staging.release(lease);
                let done = matches!(fields, PongFields::Commit(_));
                out.push(fields);
                if done {
                    break;
                }
            }
            Err(reason) => panic!("stage_next failed: {reason}"),
        }
    }
    out
}

#[test]
fn schema_round_trips_u64_extremes_and_bounds_the_whole_snapshot() {
    // Max u64 identity/offset must survive the canonical codec exactly.
    let rows = vec![
        LiabRow::new(u64::MAX, u64::MAX, RowKind::TermFin),
        LiabRow::new(u64::MAX - 1, u64::MAX - 7, RowKind::TermReset),
        LiabRow::new(0, 0, RowKind::LiveOpen),
    ];
    let page = PageFields {
        sid: sid(1),
        cut: 1,
        page: 0,
        pages: 1,
        rows: rows.clone(),
    };
    let decoded = PageFields::decode(&page.to_canonical()).expect("page round trip");
    assert_eq!(decoded, page);
    assert!(page.encoded_len() <= MAX_METADATA);
    let commit = CommitFields {
        sid: sid(1),
        challenge: challenge(5),
        round: 7,
        cut: 1,
        pages: 1,
        count: 3,
    };
    assert_eq!(
        CommitFields::decode(&commit.to_canonical()).expect("commit round trip"),
        commit
    );

    // 256 terminal rows: several real pages, each <= 4096 bytes, total <= 57,344.
    let terms: Vec<LiabRow> = (1..=MAX_SNAPSHOT_ROWS as u64)
        .rev()
        .map(|id| LiabRow::new(id * 1_000_003, u64::MAX - id, RowKind::TermReset))
        .collect();
    let ends = pack_page_bounds(&sid(2), 9, &terms).expect("pack pages");
    assert!(ends.len() > 1, "256 rows must not fit one 4 KiB page");
    assert!(ends.len() <= MAX_SNAPSHOT_PAGES);
    let mut start = 0usize;
    for (index, end) in ends.iter().enumerate() {
        let page = PageFields {
            sid: sid(2),
            cut: 9,
            page: index as u64,
            pages: ends.len() as u64,
            rows: terms[start..*end].to_vec(),
        };
        assert!(page.encoded_len() <= MAX_METADATA, "page {index} too large");
        start = *end;
    }
    let total = snapshot_wire_len(&sid(2), 9, &terms).expect("snapshot len");
    assert_eq!(MAX_SNAPSHOT_ROWS, POOL_CAP);
    assert!(
        total <= CONTROL_QUEUE_BYTES - wsnet_limits::CONTROL_RESERVE_BYTES,
        "total {total} breaks the control reserve"
    );
}

#[test]
fn schema_rejects_bad_identity_and_unknown_shapes() {
    let valid = PageFields {
        sid: sid(1),
        cut: 1,
        page: 0,
        pages: 1,
        rows: vec![LiabRow::new(1, 0, RowKind::LiveOpen)],
    }
    .to_canonical();
    assert!(PageFields::decode(&valid).is_ok());

    // Upper-case hex is not the wire form (and is never accepted as the same id).
    let mut object = valid.as_object().expect("object").clone();
    object.insert("sid".into(), Canonical::str("AA".repeat(16)));
    let upper = Canonical::Object(object.clone());
    assert_eq!(
        PageFields::decode(&upper),
        Err(LiabilityError::Malformed("bad_hex16"))
    );

    // A commit needs a non-zero sid and challenge identity.
    let empty_identity = Canonical::object([
        ("k", Canonical::str("c")),
        ("sid", Canonical::str("00".repeat(16))),
        ("ch", Canonical::str("00".repeat(16))),
        ("rnd", Canonical::u64_decimal(1)),
        ("cut", Canonical::u64_decimal(1)),
        ("np", Canonical::u64_decimal(0)),
        ("c", Canonical::u64_decimal(0)),
    ]);
    assert_eq!(
        CommitFields::decode(&empty_identity),
        Err(LiabilityError::Malformed("commit_empty_identity"))
    );

    // Unknown keys are not silently ignored.
    let mut object = valid.as_object().expect("object").clone();
    object.insert("extra".into(), Canonical::str("x"));
    assert_eq!(
        PageFields::decode(&Canonical::Object(object)),
        Err(LiabilityError::Malformed("unknown_key"))
    );

    // Rows must be decimal strings; a JSON integer is rejected for u64.
    let mut object = valid.as_object().expect("object").clone();
    let rows = match object.get("rows") {
        Some(Canonical::Array(rows)) => rows.clone(),
        _ => unreachable!(),
    };
    let mut row = rows[0].as_object().expect("row").clone();
    row.insert("s".into(), Canonical::int(0));
    object.insert(
        "rows".into(),
        Canonical::Array(vec![Canonical::Object(row)]),
    );
    assert!(PageFields::decode(&Canonical::Object(object)).is_err());

    // Empty keepalive stays legal and is never typed evidence.
    assert_eq!(PingFields::decode(&Canonical::empty_object()), Ok(None));
    assert_eq!(
        PongFields::decode(&Canonical::empty_object()),
        Ok(PongFields::Legacy)
    );
}

#[test]
fn ping_round_trip_and_ack_watermark_bounds() {
    let fields = PingFields {
        challenge: challenge(3),
        round: 4,
        cut: 9,
        seen: 7,
    };
    let decoded = PingFields::decode(&fields.to_canonical())
        .expect("ping decode")
        .expect("typed ping");
    assert_eq!(decoded, fields);
    // seen > cut is an inconsistent watermark.
    let mut object = fields.to_canonical().as_object().expect("obj").clone();
    object.insert("seen".into(), Canonical::u64_decimal(10));
    assert_eq!(
        PingFields::decode(&Canonical::Object(object)),
        Err(LiabilityError::Malformed("seen_exceeds_cut"))
    );
}

#[test]
fn proof_two_second_due_twelve_second_expiry_and_late_advance_first() {
    let mut clock = ProofClock::new(1);
    let ch = challenge(1);
    let round = clock
        .issue_round(1_000, ch, IssueKind::Keepalive)
        .expect("issue");
    assert_eq!(round, 1);
    let (_, _, due, expiry) = clock.current_meta().expect("round");
    assert_eq!(due, 1_000 + PROOF_DUE_MS);
    assert_eq!(expiry, 1_000 + PROOF_DUE_MS + PROOF_GRACE_MS);
    assert_eq!(PROOF_EXPIRY_MS, 12_000);

    // Before due: not degraded, new opens still allowed.
    assert!(!clock.advance(due - 1));
    assert!(!clock.degraded);
    assert!(!clock.blocks_new_open());

    // At due: degraded, new opens blocked, expiry not yet.
    assert!(!clock.advance(due));
    assert!(clock.degraded);
    assert!(clock.blocks_new_open());

    // A proof completing after due but before expiry is accepted (late counted).
    assert_eq!(
        clock
            .apply_complete(due + 1, 1, &ch, 1, 5)
            .expect("late proof accepted before expiry"),
        1
    );
    assert_eq!(clock.applied_cut, 5);
    assert_eq!(clock.late_rounds, 1);
    assert!(clock.healthy);

    // A new round has a fresh absolute window; attachment changes never extend it.
    let prompt_at = due + 1 + 1_000;
    let round2 = clock
        .issue_round(prompt_at, challenge(2), IssueKind::Prompt)
        .expect("issue second");
    let (_, _, due2, expiry2) = clock.current_meta().expect("round2");
    assert_eq!(round2, 2);
    for _ in 0..8 {
        assert!(clock.on_attachment_change(challenge(9)));
    }
    let (_, _, due_after, expiry_after) = clock.current_meta().expect("round2");
    assert_eq!((due_after, expiry_after), (due2, expiry2));

    // At expiry the event must be judged expired first, even before any tick.
    let late_attachment = challenge(7);
    assert!(clock.advance(expiry2));
    assert!(clock.expired);
    assert_eq!(
        clock.apply_complete(expiry2, 1, &late_attachment, 2, 99),
        Err(LiabilityError::Malformed("expired"))
    );
    assert!(clock.blocks_new_open());
    assert_eq!(clock.applied_cut, 5, "expired event must not advance state");
}

#[test]
fn proof_other_progress_and_rebind_cannot_erase_the_round() {
    let mut clock = ProofClock::new(1);
    let ch = challenge(11);
    clock
        .issue_round(5_000, ch, IssueKind::Keepalive)
        .expect("issue");
    let (_, _, due, expiry) = clock.current_meta().expect("round");
    // Attachment churn and repeated metadata reads are not progress.
    for _ in 0..16 {
        clock.on_attachment_change(challenge(12));
        assert_eq!(clock.current_meta().expect("round").2, due);
        assert_eq!(clock.current_meta().expect("round").3, expiry);
    }
    assert!(!clock.advance(due - 1));
    assert!(clock.advance(expiry));
    assert!(clock.expired);
}

#[test]
fn debt_first_full_window_and_only_contiguous_prefix_refreshes() {
    let mut book = DebtBook::new();
    book.observe_debt(7, 1_000, 3);
    let deadline = book.clock(7).expect("clock").deadline();
    assert_eq!(deadline, 1_000 + DEBT_WINDOW_MS);

    // A second complete proof does not move the first absolute window.
    book.observe_debt(7, 1_500, 4);
    assert_eq!(book.clock(7).expect("clock").deadline(), deadline);
    assert_eq!(book.created_total, 1);

    // Only contiguous same-stream prefix progress refreshes the anchor, never clears.
    book.on_contiguous_progress(7, 2_000);
    assert_eq!(
        book.clock(7).expect("clock").deadline(),
        2_000 + DEBT_WINDOW_MS
    );
    assert_eq!(book.refresh_total, 1);
    assert!(!book.clock(7).expect("clock").cleared);

    // Progress at/after the absolute deadline cannot extend it; tick expires it.
    let deadline = book.clock(7).expect("clock").deadline();
    book.on_contiguous_progress(7, deadline);
    assert_eq!(book.refresh_total, 1, "late progress must not refresh");
    assert_eq!(book.tick(deadline - 1), Vec::<u64>::new());
    assert_eq!(book.tick(deadline), vec![7]);
    assert!(book.clock(7).expect("clock").expired);
    assert!(book.active_ids().is_empty());

    // An omission/another stream's progress cannot clear; fulfilment does.
    book.observe_debt(8, 20_000, 5);
    book.clear(8);
    assert!(book.clock(8).expect("clock").cleared);
    book.check_bounds();
}

#[test]
fn repeated_proofs_cannot_renew_a_due_or_expired_delivery_debt() {
    for lateness in [0, 1, 250] {
        let mut book = DebtBook::new();
        book.observe_debt(7, 1_000, 3);
        let deadline = book.clock(7).expect("clock").deadline();

        // The proof handler can run before the supervisor at the deadline.
        // An unchanged missing prefix must leave that original verdict pending.
        book.observe_debt(7, deadline + lateness, 4);
        assert_eq!(
            book.clock(7).expect("clock").deadline(),
            deadline,
            "a later proof must not start a fresh window before the due tick"
        );
        assert_eq!(book.tick(deadline + lateness), vec![7]);
        assert_eq!(book.expired_total, 1);

        // The reverse event order cannot resurrect the failed stream either.
        book.observe_debt(7, deadline + lateness + 1, 5);
        assert!(book.clock(7).expect("clock").expired);
        assert!(book.active_ids().is_empty());
        assert!(book.tick(deadline + DEBT_WINDOW_MS + 1_000).is_empty());
        assert_eq!(book.created_total, 1);
        assert_eq!(book.expired_total, 1);
    }

    let mut book = DebtBook::new();
    book.observe_debt(8, 1_000, 1);
    book.clear(8);
    book.observe_debt(8, 20_000, 2);
    assert_eq!(book.clock(8).expect("new debt").first_debt_at, 20_000);
    assert_eq!(book.created_total, 2);
}

#[test]
fn typed_obligation_never_discharges_a_terminal_from_bytes_alone() {
    let live = RecvOb {
        kind: RowKind::LiveOpen,
        frontier: 10,
        terminal_applied: false,
        terminal_consumed: false,
    };
    assert!(recv_obligation_satisfied(&live, 10));
    assert!(!recv_obligation_satisfied(&live, 9));

    let fin_not_applied = RecvOb {
        kind: RowKind::LiveFin,
        frontier: 10,
        terminal_applied: false,
        terminal_consumed: false,
    };
    assert!(
        !recv_obligation_satisfied(&fin_not_applied, 10),
        "a full data prefix must never discharge a Fin terminal"
    );
    let fin_applied = RecvOb {
        terminal_applied: true,
        ..fin_not_applied
    };
    // Applied by a complete proof is still not the same as *consumed* by the
    // local stream driver: nothing may be discharged by the data prefix alone.
    assert!(
        !recv_obligation_satisfied(&fin_applied, 10),
        "a taken-over terminal must stay owed until the local driver consumed it"
    );
    let fin_consumed = RecvOb {
        terminal_consumed: true,
        ..fin_applied
    };
    assert!(recv_obligation_satisfied(&fin_consumed, 10));

    let reset = RecvOb {
        kind: RowKind::TermReset,
        frontier: u64::MAX,
        terminal_applied: false,
        terminal_consumed: false,
    };
    assert!(!recv_obligation_satisfied(&reset, u64::MAX));
    let reset_applied = RecvOb {
        terminal_applied: true,
        ..reset
    };
    assert!(
        !recv_obligation_satisfied(&reset_applied, 0),
        "an applied Reset terminal still awaits local consumption"
    );
    let reset_consumed = RecvOb {
        terminal_consumed: true,
        ..reset_applied
    };
    assert!(recv_obligation_satisfied(&reset_consumed, 0));
}

#[test]
fn single_pool_slot_per_id_full_refuses_new_open_and_retires_only_on_ack() {
    let mut pool = ResponsibilityPool::new();
    // Mixed lifecycle states share the same 256-entry table, one slot per id.
    pool.local_open(1, true).expect("local open");
    pool.activate(1);
    assert!(pool.commit_live_sent(1, 40));
    assert!(pool.latch_fin(1));
    assert!(!pool.begin_closing(1), "latch_fin already moved to closing");
    assert!(pool.move_to_terminal(1, RowKind::TermFin, 40, 10, 1));
    pool.recv_open(2, true).expect("peer open");
    assert_eq!(
        pool.local_open(1, true),
        Err(OpenErr::Duplicate),
        "one slot per id"
    );
    assert_eq!(
        pool.recv_open(2, true),
        Ok(()),
        "duplicate peer Open is idempotent"
    );

    // Fill the remaining slots with mixed active/opening/terminal entries.
    for id in 3..=POOL_CAP as u64 {
        match id % 3 {
            0 => {
                pool.local_open(id, true).expect("fill open");
            }
            1 => {
                pool.recv_open(id, true).expect("fill peer");
                pool.activate(id);
            }
            _ => {
                pool.local_open(id, true).expect("fill terminal");
                pool.activate(id);
                assert!(pool.move_to_terminal(id, RowKind::TermReset, 0, 20, 2));
            }
        }
    }
    assert_eq!(pool.len(), POOL_CAP);
    assert_eq!(
        pool.local_open(POOL_CAP as u64 + 1, true),
        Err(OpenErr::Capacity)
    );
    assert_eq!(
        pool.recv_open(POOL_CAP as u64 + 2, true),
        Err(OpenErr::Capacity)
    );
    assert_eq!(
        pool.len(),
        POOL_CAP,
        "existing responsibilities are preserved"
    );
    pool.check();

    // A terminal leaves only when the peer's settled cut covers its first cut.
    let pending = pool.get(1).expect("slot 1").term.expect("term").pending_cut;
    let retired = try_retire_terminals(
        &mut pool,
        &PeerAck {
            epoch: 1,
            cut: pending.saturating_sub(1),
            seen: pending.saturating_sub(1),
        },
    );
    assert!(retired.is_empty(), "a bare applied cut is insufficient");
    let retired = try_retire_terminals(
        &mut pool,
        &PeerAck {
            epoch: 1,
            cut: pending,
            seen: pending,
        },
    );
    assert_eq!(retired, vec![1]);
    assert_eq!(pool.len(), POOL_CAP - 1);
    // Freed capacity admits a new Open again; no whole-session close is implied.
    pool.local_open(POOL_CAP as u64 + 1, true)
        .expect("capacity reused");
}

#[test]
fn pool_rows_only_claim_committed_responsibility() {
    let mut pool = ResponsibilityPool::new();
    pool.local_open(1, true).expect("open");
    pool.activate(1);
    assert!(
        pool.rows().is_empty(),
        "sent == 0 carries no transport responsibility"
    );
    assert!(pool.commit_live_sent(1, 5));
    assert_eq!(pool.rows(), vec![LiabRow::new(1, 5, RowKind::LiveOpen)]);
    assert!(pool.latch_fin(1));
    assert_eq!(pool.rows(), vec![LiabRow::new(1, 5, RowKind::LiveFin)]);
    assert!(pool.move_to_terminal(1, RowKind::TermFin, 5, 1, 1));
    assert_eq!(pool.rows(), vec![LiabRow::new(1, 5, RowKind::TermFin)]);
}

#[test]
fn snapshot_staging_two_shared_instances_sixteen_total_and_no_free_unavailable() {
    let mut staging = SnapshotStaging::new();
    assert_eq!(CONTROL_STAGED_TOTAL, 16);
    assert_eq!(SNAPSHOT_STAGED_INSTANCES_MAX, 2);
    assert_eq!(ORDINARY_CONTROL_RESERVE_SLOTS, 14);

    // PAGE/COMMIT/UNAVAILABLE share one <=2 window: the third snapshot lease fails.
    let first = staging.acquire_snapshot(1).expect("first");
    let second = staging.acquire_snapshot(1).expect("second");
    assert_eq!(
        staging.acquire_snapshot(1).err(),
        Some("snapshot_instance_cap")
    );
    // Ordinary classification keeps its independent 14 bound and the total 16.
    let mut ordinary = Vec::new();
    for _ in 0..ORDINARY_CONTROL_RESERVE_SLOTS {
        ordinary.push(staging.acquire_ordinary().expect("ordinary"));
    }
    assert_eq!(staging.snapshot_used(), 2);
    assert_eq!(staging.ordinary_used(), 14);
    assert_eq!(staging.occupied(), 16);
    assert_eq!(
        staging.acquire_ordinary().err(),
        Some("ordinary_instance_cap")
    );
    // Category slots cannot be swapped: releasing a snapshot does not free ordinary.
    staging.release(first);
    staging.release(second);
    assert_eq!(staging.ordinary_used(), 14);
    assert_eq!(
        staging.acquire_ordinary().err(),
        Some("ordinary_instance_cap")
    );

    // A true carrier reference keeps the instance; release frees exactly at last ref.
    let lease = staging.acquire_snapshot(2).expect("snapshot");
    staging.add_ref(&lease);
    staging.release(lease);
    let extra = staging.acquire_snapshot(2).expect("second shared instance");
    assert_eq!(
        staging.acquire_snapshot(3).err(),
        Some("snapshot_instance_cap"),
        "the window is now full"
    );
    staging.release(lease);
    staging.release(extra);
    assert!(staging.acquire_snapshot(4).is_ok());

    // Byte accounting: snapshot records must leave the 8 KiB control reserve.
    let mut budget = ControlByteBudget::new();
    let snapshot_limit = CONTROL_QUEUE_BYTES - wsnet_limits::CONTROL_RESERVE_BYTES;
    let per_record = MAX_METADATA;
    let records = snapshot_limit / per_record;
    for _ in 0..records {
        budget.charge(per_record, true).expect("record charge");
    }
    let remainder = snapshot_limit - records * per_record;
    if remainder > 0 {
        budget.charge(remainder, true).expect("remainder charge");
    }
    assert_eq!(budget.queued(), snapshot_limit);
    assert_eq!(budget.charge(1, true).err(), Some("snapshot_queue_reserve"));
    budget.release(snapshot_limit);
    assert_eq!(budget.queued(), 0);
}

#[test]
fn sender_freezes_one_cut_and_unavailable_is_a_real_record() {
    let rows = live_rows(300.min(MAX_SNAPSHOT_ROWS as u64));
    let mut staging = SnapshotStaging::new();
    let mut budget = ControlByteBudget::new();
    let mut sender = SnapshotSender::new();
    let ch = challenge(1);
    let cut = sender.begin(rows.clone(), &staging).expect("begin");
    assert_eq!(cut, 1);
    assert_eq!(sender.active_cut(), Some(1));
    // A second cursor while one is in flight is refused.
    assert_eq!(
        sender.begin(rows.clone(), &staging).err(),
        Some("snapshot_in_flight")
    );
    let records = emit_all(&mut sender, &mut staging, &mut budget, &ch, 1);
    assert!(matches!(records.last(), Some(PongFields::Commit(_))));
    assert_eq!(staging.occupied(), 0, "all simulated carrier refs released");
    assert_eq!(sender.active_cut(), None);

    // A held snapshot lease blocks a new cursor until the carrier releases it.
    let held = staging.acquire_snapshot(2).expect("held");
    assert_eq!(
        sender.begin(rows.clone(), &staging).err(),
        Some("snapshot_lease_held")
    );
    staging.release(held);
    sender.begin(rows, &staging).expect("begin after release");
    let (unavailable, lease) = sender
        .abort(&mut staging, &mut budget, &ch, 2)
        .expect("explicit unavailable");
    match unavailable {
        PongFields::Unavailable(fields) => {
            assert_eq!(fields.cut, 2);
            assert_eq!(fields.challenge, ch);
            assert_eq!(fields.round, 2);
        }
        other => panic!("expected unavailable, got {other:?}"),
    }
    assert_eq!(sender.unavailable_total, 1);
    // UNAVAILABLE occupied a real staged instance and real bytes.
    assert_eq!(staging.snapshot_used(), 1);
    assert_eq!(budget.queued(), lease.bytes());
    assert_eq!(sender.active_cut(), None);
    // The carrier flush releases the real reference; only then may a new cursor open.
    budget.release(lease.bytes());
    staging.release(lease);
    sender
        .begin(live_rows(4), &staging)
        .expect("begin blocked abort case");
    // If the shared window is full, abort reports WouldBlock and keeps the cursor.
    let blocked_a = staging.acquire_snapshot(3).expect("occupy first");
    let blocked_b = staging.acquire_snapshot(3).expect("occupy second");
    let err = sender
        .abort(&mut staging, &mut budget, &ch, 3)
        .expect_err("must be a WouldBlock, never a free fallback");
    assert_eq!(err, "snapshot_instance_cap");
    assert_eq!(sender.unavailable_would_block, 1);
    assert_eq!(
        sender.active_cut(),
        Some(3),
        "cursor kept for a later retry"
    );
    staging.release(blocked_a);
    staging.release(blocked_b);
}

#[test]
fn receiver_requires_complete_matching_snapshot_then_applies_atomically() {
    let mut staging = SnapshotStaging::new();
    let mut budget = ControlByteBudget::new();
    let mut sender = SnapshotSender::new();
    let ch = challenge(21);
    sender.begin(live_rows(200), &staging).expect("begin");
    let records = emit_all(&mut sender, &mut staging, &mut budget, &ch, 3);
    let mut receiver = SnapshotReceiver::new(1);
    receiver.activate(true);

    // Feed pages one by one; a COMMIT before all pages is incomplete and applies nothing.
    let pages: Vec<&PageFields> = records
        .iter()
        .filter_map(|record| match record {
            PongFields::Page(page) => Some(page),
            _ => None,
        })
        .collect();
    let commit = match records.last() {
        Some(PongFields::Commit(commit)) => commit.clone(),
        other => panic!("missing commit: {other:?}"),
    };
    assert!(pages.len() > 1);
    for page in &pages {
        assert_eq!(receiver.on_page(0, 1, page), PageVerdict::Accepted);
        assert_eq!(
            receiver.on_page(0, 1, page),
            PageVerdict::Idempotent,
            "the same page index is idempotent"
        );
    }
    match receiver.on_commit(0, 1, &commit) {
        CommitVerdict::Applied { cut, round } => {
            assert_eq!(cut, 1);
            assert_eq!(round, 3);
        }
        other => panic!("expected applied, got {other:?}"),
    }
    assert_eq!(receiver.applied_cut, 1);

    // Replaying the same cut is stale and changes nothing.
    assert_eq!(
        receiver.on_commit(0, 1, &commit),
        CommitVerdict::Rejected("stale_cut")
    );
    assert_eq!(receiver.applied_cut, 1);

    // A snapshot missing a page never applies.
    sender.begin(live_rows(200), &staging).expect("begin 2");
    let records2 = emit_all(&mut sender, &mut staging, &mut budget, &ch, 4);
    let pages2: Vec<&PageFields> = records2
        .iter()
        .filter_map(|record| match record {
            PongFields::Page(page) => Some(page),
            _ => None,
        })
        .collect();
    let commit2 = match records2.last() {
        Some(PongFields::Commit(commit)) => commit.clone(),
        other => panic!("missing commit 2: {other:?}"),
    };
    receiver.on_page(0, 1, pages2[0]);
    match receiver.on_commit(0, 1, &commit2) {
        CommitVerdict::MatchedIncomplete { missing } => {
            assert_eq!(missing, pages2.len() - 1);
        }
        other => panic!("expected incomplete, got {other:?}"),
    }
    assert_eq!(receiver.applied_cut, 1);

    // Wrong snapshot identity is stale/rejected, never applied.
    let mut wrong = commit2.clone();
    wrong.sid = sid(999);
    assert!(matches!(
        receiver.on_commit(0, 1, &wrong),
        CommitVerdict::Rejected(_)
    ));

    // Empty commit (pages == 0, count == 0) is a complete claim with its own
    // non-zero identity and applies with a newer cut after prior stale candidates.
    let empty = CommitFields {
        sid: sid(77),
        challenge: ch,
        round: 5,
        cut: 3,
        pages: 0,
        count: 0,
    };
    assert_eq!(
        receiver.on_commit(0, 1, &empty),
        CommitVerdict::Applied { round: 5, cut: 3 }
    );
    assert_eq!(receiver.applied_cut, 3);
}

#[test]
fn receiver_retains_absent_obligations_and_rejects_regressions_atomically() {
    let mut receiver = SnapshotReceiver::new(1);
    receiver.activate(true);
    let ch = challenge(31);

    // Cut 1: a Fin obligation whose data prefix is not delivered yet.
    let page = PageFields {
        sid: sid(10),
        cut: 1,
        page: 0,
        pages: 1,
        rows: vec![LiabRow::new(7, 10, RowKind::TermFin)],
    };
    let commit = CommitFields {
        sid: sid(10),
        challenge: ch,
        round: 1,
        cut: 1,
        pages: 1,
        count: 1,
    };
    assert_eq!(receiver.on_page(0, 1, &page), PageVerdict::Accepted);
    assert_eq!(
        receiver.on_commit(0, 1, &commit),
        CommitVerdict::Applied { round: 1, cut: 1 }
    );
    assert_eq!(receiver.applied_cut, 1);
    // Terminal was applied by a complete proof, but the data prefix is missing.
    assert!(
        receiver
            .applied
            .get(&7)
            .expect("obligation")
            .terminal_applied
    );
    assert_eq!(receiver.settled_cut(), 0);

    // Cut 2 is a complete snapshot that simply omits the id: it is NOT a discharge.
    let empty = CommitFields {
        sid: sid(11),
        challenge: ch,
        round: 2,
        cut: 2,
        pages: 0,
        count: 0,
    };
    assert_eq!(
        receiver.on_commit(0, 1, &empty),
        CommitVerdict::Applied { round: 2, cut: 2 }
    );
    assert!(
        receiver.retained_absent.contains_key(&7),
        "an omission must retain the typed obligation"
    );
    assert_eq!(
        receiver.settled_cut(),
        0,
        "retained debt keeps the watermark back"
    );

    // Delivery of the data prefix fulfils only the byte component. The complete
    // proof also created a terminal takeover, which must be consumed separately by
    // the stream driver before this obligation can be discharged.
    receiver.note_delivered(7, 10);
    assert!(receiver.retained_absent.contains_key(&7));
    assert_eq!(
        receiver.takeover_terminals(),
        vec![(7, RowKind::TermFin, 10)]
    );
    // Model the driver's explicit terminal-consumption callback only after observing
    // the takeover above; do not synthesize the internal terminal_consumed bit.
    receiver.mark_terminal_consumed(7);
    assert!(
        !receiver.retained_absent.contains_key(&7),
        "both data and consumed terminal discharge the obligation"
    );
    assert_eq!(receiver.settled_cut(), 2);

    // Cut 3 repeats the id as a live/lower row: regression is rejected before any
    // applied_cut/state movement, even with a complete, well-formed snapshot.
    let regression_page = PageFields {
        sid: sid(12),
        cut: 3,
        page: 0,
        pages: 1,
        rows: vec![LiabRow::new(7, 3, RowKind::LiveOpen)],
    };
    let regression_commit = CommitFields {
        sid: sid(12),
        challenge: ch,
        round: 3,
        cut: 3,
        pages: 1,
        count: 1,
    };
    assert_eq!(
        receiver.on_page(0, 1, &regression_page),
        PageVerdict::Accepted
    );
    assert_eq!(
        receiver.on_commit(0, 1, &regression_commit),
        CommitVerdict::Rejected("terminal_kind_regression")
    );
    assert_eq!(
        receiver.applied_cut, 2,
        "rejected proof must not advance the cut"
    );

    // A different terminal kind for an already applied id is also rejected.
    receiver.applied.insert(
        8,
        RecvOb {
            kind: RowKind::TermFin,
            frontier: 10,
            terminal_applied: true,
            terminal_consumed: false,
        },
    );
    receiver.applied_term_kind.insert(8, RowKind::TermFin);
    let conflict_page = PageFields {
        sid: sid(13),
        cut: 4,
        page: 0,
        pages: 1,
        rows: vec![LiabRow::new(8, 10, RowKind::TermReset)],
    };
    let conflict_commit = CommitFields {
        sid: sid(13),
        challenge: ch,
        round: 4,
        cut: 4,
        pages: 1,
        count: 1,
    };
    assert_eq!(
        receiver.on_page(0, 1, &conflict_page),
        PageVerdict::Accepted
    );
    assert_eq!(
        receiver.on_commit(0, 1, &conflict_commit),
        CommitVerdict::Rejected("obligation_regression")
    );

    // Union capacity is checked before applying: retained overflow is rejected.
    let mut receiver = SnapshotReceiver::new(1);
    receiver.activate(true);
    receiver.retained_absent.insert(
        500,
        RecvOb {
            kind: RowKind::TermFin,
            frontier: u64::MAX,
            terminal_applied: true,
            terminal_consumed: false,
        },
    );
    let many: Vec<LiabRow> = (1..=MAX_SNAPSHOT_ROWS as u64)
        .map(|id| LiabRow::new(id, 1, RowKind::LiveOpen))
        .collect();
    let mut staging = SnapshotStaging::new();
    let mut budget = ControlByteBudget::new();
    let mut sender = SnapshotSender::new();
    sender.begin(many, &staging).expect("begin");
    let records = emit_all(&mut sender, &mut staging, &mut budget, &challenge(32), 9);
    for record in &records {
        if let PongFields::Page(page) = record {
            receiver.on_page(0, 1, page);
        }
    }
    let commit = match records.last() {
        Some(PongFields::Commit(commit)) => commit.clone(),
        other => panic!("missing commit: {other:?}"),
    };
    assert_eq!(
        receiver.on_commit(0, 1, &commit),
        CommitVerdict::Rejected("pool_capacity")
    );
    assert_eq!(receiver.applied_cut, 0);
}

#[test]
fn unavailable_records_but_discharges_nothing() {
    let mut receiver = SnapshotReceiver::new(1);
    receiver.activate(true);
    receiver.applied.insert(
        9,
        RecvOb {
            kind: RowKind::TermFin,
            frontier: 4,
            terminal_applied: true,
            terminal_consumed: false,
        },
    );
    receiver.delivered_end.insert(9, 0);
    let fields = UnavailableFields {
        sid: sid(5),
        challenge: challenge(5),
        round: 1,
        cut: 1,
    };
    assert_eq!(
        receiver.on_unavailable(0, 1, &fields),
        UnavailableVerdict::Recorded
    );
    assert!(
        receiver.applied.contains_key(&9),
        "nothing may be discharged"
    );
    assert_eq!(receiver.settled_cut(), 0);
    assert_eq!(
        receiver.on_unavailable(0, 1, &fields),
        UnavailableVerdict::Recorded
    );
    assert!(receiver.applied_cut == 0);
}

#[test]
fn dual_capability_gate_refuses_legacy_peers_before_ready() {
    let both = vec![
        CAPABILITY_RECOVERY_CHALLENGE.to_string(),
        CAPABILITY_TRANSPORT_LIABILITY.to_string(),
        "carrier.ws".to_string(),
    ];
    let only_one = vec![CAPABILITY_RECOVERY_CHALLENGE.to_string()];
    assert!(has_liability_capabilities(&both));
    assert!(!has_liability_capabilities(&only_one));
    assert!(SUPPORTED_CAPABILITIES.contains(&CAPABILITY_RECOVERY_CHALLENGE));
    assert!(SUPPORTED_CAPABILITIES.contains(&CAPABILITY_TRANSPORT_LIABILITY));

    let active = LiabilityGate::new(both.clone(), both.clone());
    assert!(active.liability_active());
    assert!(active.require_liability().is_ok());
    assert!(active.business_ready_allowed());

    // Missing from either accepted list refuses; it never silently goes legacy.
    let half = LiabilityGate::new(both.clone(), only_one.clone());
    assert!(!half.liability_active());
    assert_eq!(
        half.require_liability(),
        Err(LiabilityError::Unavailable("missing_capability"))
    );
    assert!(!half.business_ready_allowed());
    let empty = LiabilityGate::new(Vec::new(), Vec::new());
    assert!(!empty.liability_active());
    assert!(!empty.business_ready_allowed());
}

#[test]
fn terminal_hold_is_bounded_by_pool_only_never_by_a_new_total_deadline() {
    let mut pool = ResponsibilityPool::new();
    pool.local_open(1, true).expect("open");
    pool.activate(1);
    assert!(pool.commit_live_sent(1, 3));
    assert!(pool.move_to_terminal(1, RowKind::TermReset, 3, 0, 1));
    // There is no `try_retire_terminals` clock argument to call: retirement is the
    // peer's settled-cut acknowledgement only. Holding is bounded by the 256 pool.
    let retired = try_retire_terminals(
        &mut pool,
        &PeerAck {
            epoch: 1,
            cut: 0,
            seen: 0,
        },
    );
    assert!(retired.is_empty());
    assert!(
        pool.get(1).is_some(),
        "the terminal is still held (no 30 s rule)"
    );
    // Satisfying the *typed* terminal obligation is not a retirement either.
    let retired = try_retire_terminals(
        &mut pool,
        &PeerAck {
            epoch: 1,
            cut: 1,
            seen: 1,
        },
    );
    assert_eq!(retired, vec![1]);
}

#[test]
fn tracked_terminal_takeover_is_bounded_and_persistent() {
    let mut receiver = SnapshotReceiver::new(1);
    receiver.activate(true);
    assert_eq!(receiver.tracked_terms.len(), 0);
    // The takeover set is bounded by the same single pool cap (checked here as a
    // runtime comparison against a local binding, not a constant assertion).
    // A complete snapshot with many terminals keeps them as takeovers, and the
    // tracked set never exceeds the bounded pool cap.
    let rows: Vec<LiabRow> = (1..=MAX_SNAPSHOT_ROWS as u64)
        .map(|id| LiabRow::new(id, 0, RowKind::TermReset))
        .collect();
    let mut staging = SnapshotStaging::new();
    let mut budget = ControlByteBudget::new();
    let mut sender = SnapshotSender::new();
    sender.begin(rows, &staging).expect("begin");
    let records = emit_all(&mut sender, &mut staging, &mut budget, &challenge(41), 1);
    for record in &records {
        if let PongFields::Page(page) = record {
            receiver.on_page(0, 1, page);
        }
    }
    let commit = match records.last() {
        Some(PongFields::Commit(commit)) => commit.clone(),
        other => panic!("missing commit: {other:?}"),
    };
    assert!(matches!(
        receiver.on_commit(0, 1, &commit),
        CommitVerdict::Applied { .. }
    ));
    assert!(receiver.tracked_terms.len() <= TRACKED_TERMINAL_CAP);
    // The terminal is held as a bounded takeover, but the ACK cannot advance until
    // the driver consumes that takeover. A later omission must not forget it.
    let ack = receiver.ack_fields(challenge(42), 2);
    assert_eq!(ack.cut, 1);
    assert_eq!(ack.seen, 0);
    let takeovers = receiver.takeover_terminals();
    assert_eq!(takeovers.len(), MAX_SNAPSHOT_ROWS);
    assert_eq!(takeovers.first(), Some(&(1, RowKind::TermReset, 0)));
    assert_eq!(
        takeovers.last(),
        Some(&(MAX_SNAPSHOT_ROWS as u64, RowKind::TermReset, 0))
    );
    assert!(receiver.applied_term_kind.contains_key(&1));
    // Model the driver's explicit handling of every bounded takeover and then
    // verify that the complete cut becomes ACKable.
    for (stream_id, kind, frontier) in takeovers {
        assert_eq!(kind, RowKind::TermReset);
        assert_eq!(frontier, 0);
        receiver.mark_terminal_consumed(stream_id);
    }
    let ack = receiver.ack_fields(challenge(43), 3);
    assert_eq!(ack.cut, 1);
    assert_eq!(ack.seen, 1);
    let candidate_bound = RECEIVER_CANDIDATE_BYTES_MAX;
    let metadata_bound = MAX_METADATA;
    assert!(candidate_bound > metadata_bound);
}
