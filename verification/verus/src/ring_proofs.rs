//! Byte cursor and pin accounting for PV-01 and PV-02.
use vstd::prelude::*;

#[path = "capability_proofs.rs"]
pub mod capability_proofs;
#[path = "escrow_proofs.rs"]
pub mod escrow_proofs;
#[path = "wire_proofs.rs"]
pub mod wire_proofs;

use vstd::arithmetic::div_mod::lemma_fundamental_div_mod;

verus! {

pub spec const MIN_CAP: nat = 4_194_304;
pub spec const MAX_CAP: nat = 268_435_456;
pub spec const MAX_CURSOR: nat = 0x8000_0000_0000_0000;

pub spec const REC_ALIGN: nat = 64;
pub spec const MAX_FRAME_BYTES: nat = 1_048_576;

// These values survive ghost erasure so the native test can check each pin.
#[verifier::rlimit(20)]
pub exec fn exec_ring_limits() -> (v: (u64, u64, u64, u64, usize))
    ensures
        v.0 == MIN_CAP, v.1 == MAX_CAP, v.2 == MAX_CURSOR,
        v.3 == REC_ALIGN, v.4 == MAX_FRAME_BYTES,
{
    (4_194_304, 268_435_456, 0x8000_0000_0000_0000, 64, 1_048_576)
}

// total includes PAD. The final record may end at the exhausted cursor.
// Widen both sums so the comparison is exact even for arbitrary u64 inputs.
#[verifier::rlimit(20)]
pub exec fn exec_plan_bounds(head: u64, tail: u64, cap: u64, total: u64) -> (ok: bool)
    ensures ok <==> (head + total - tail <= cap && head + total <= MAX_CURSOR),
{
    let end = head as u128 + total as u128;
    end <= tail as u128 + cap as u128 && end <= 0x8000_0000_0000_0000u128
}

// A split at the physical wrap point precedes this check. Reject either
// overflowing endpoint, even if the other interval happens to be empty.
#[verifier::rlimit(30)]
pub exec fn exec_is_slot_disjoint(
    prod_start: u64, prod_len: u64, cons_start: u64, cons_len: u64,
) -> (ok: bool)
    ensures
        ok <==> prod_start + prod_len <= u64::MAX && cons_start + cons_len <= u64::MAX
            && (prod_len == 0 || cons_len == 0
                || prod_start + prod_len <= cons_start || cons_start + cons_len <= prod_start),
{
    let p = prod_start as u128 + prod_len as u128;
    let c = cons_start as u128 + cons_len as u128;
    p <= u64::MAX as u128 && c <= u64::MAX as u128
        && (prod_len == 0 || cons_len == 0 || p <= cons_start as u128 || c <= prod_start as u128)
}

pub open spec fn pow2_spec(k: nat) -> nat
    decreases k,
{
    if k == 0 { 1 } else { 2 * pow2_spec((k - 1) as nat) }
}

pub open spec fn is_pow2(x: nat) -> bool {
    exists|k: nat| x == #[trigger] pow2_spec(k)
}

pub open spec fn ring_inv(head: nat, tail: nat, cap: nat) -> bool {
    tail <= head && head - tail <= cap && is_pow2(cap)
        && cap >= MIN_CAP && cap <= MAX_CAP && head <= MAX_CURSOR
}

// PV-01. n includes any alignment slack and wrap padding.
#[verifier::rlimit(20)]
pub proof fn lemma_push(head: nat, tail: nat, cap: nat, n: nat)
    requires
        ring_inv(head, tail, cap),
        n > 0,
        head + n - tail <= cap,
        head + n <= MAX_CURSOR,
    ensures
        ring_inv(head + n, tail, cap),
        head + n > head,
        (head + n) - tail == (head - tail) + n,
{
    assert(tail <= head + n);
}

#[verifier::rlimit(20)]
pub proof fn lemma_pop(head: nat, tail: nat, cap: nat, n: nat)
    requires
        ring_inv(head, tail, cap),
        0 < n <= head - tail,
    ensures
        ring_inv(head, tail + n, cap),
        tail + n > tail,
        head - (tail + n) == (head - tail) - n,
{
    assert(head - (tail + n) <= cap);
}

pub struct RingStateSpec {
    pub head: nat,
    pub tail: nat,
    pub cap: nat,
    pub pending: nat,
}

pub open spec fn state_inv(s: RingStateSpec) -> bool {
    ring_inv(s.head, s.tail, s.cap)
        && s.head + s.pending - s.tail <= s.cap && s.head + s.pending <= MAX_CURSOR
}

// pending is a private plan. Only commit publishes bytes to the consumer.
pub open spec fn reserve(s: RingStateSpec, n: nat) -> RingStateSpec {
    if s.pending == 0 && n > 0 && s.head + n - s.tail <= s.cap && s.head + n <= MAX_CURSOR {
        RingStateSpec { pending: n, ..s }
    } else {
        s
    }
}

pub open spec fn commit(s: RingStateSpec) -> RingStateSpec {
    RingStateSpec { head: s.head + s.pending, pending: 0, ..s }
}

// n is the contiguous prefix eligible for publication after an unpin.
pub open spec fn release(s: RingStateSpec, n: nat) -> RingStateSpec {
    if s.tail + n <= s.head { RingStateSpec { tail: s.tail + n, ..s } } else { s }
}

// The cursor invariant includes exhausted snapshots. Native recovery also
// requires a reusable cursor, even though publication can exhaust it.
pub open spec fn recover(s: RingStateSpec, durable: nat) -> RingStateSpec {
    if s.head <= durable && durable <= MAX_CURSOR {
        RingStateSpec { head: durable, tail: durable, pending: 0, ..s }
    } else {
        s
    }
}

#[verifier::rlimit(20)]
pub proof fn lemma_reserve_commit_release(s: RingStateSpec, n: nat, freed: nat)
    requires
        state_inv(s),
        s.pending == 0,
        0 < n,
        s.head + n - s.tail <= s.cap,
        s.head + n <= MAX_CURSOR,
        0 < freed <= s.head + n - s.tail,
    ensures
        state_inv(reserve(s, n)),
        reserve(s, n).head == s.head && reserve(s, n).pending == n,
        state_inv(commit(reserve(s, n))),
        commit(reserve(s, n)).head == s.head + n,
        commit(reserve(s, n)).tail == s.tail,
        state_inv(release(commit(reserve(s, n)), freed)),
        release(commit(reserve(s, n)), freed).tail == s.tail + freed,
        ring_inv(s.head + n, s.tail + freed, s.cap),
{
    let plan = reserve(s, n);
    assert(plan.tail == s.tail && plan.head == s.head);
    lemma_push(s.head, s.tail, s.cap, n);
    let published = commit(plan);
    assert(published.pending == 0);
    lemma_pop(published.head, published.tail, published.cap, freed);
}

#[verifier::rlimit(20)]
pub proof fn lemma_recover_preserves_ring_inv(s: RingStateSpec, durable: nat)
    requires
        state_inv(s),
    ensures
        state_inv(recover(s, durable)),
        ring_inv(recover(s, durable).head, recover(s, durable).tail, s.cap),
        recover(s, durable).head >= s.head,
        (s.head <= durable && durable <= MAX_CURSOR) ==> recover(s, durable).head == durable
            && recover(s, durable).tail == durable && recover(s, durable).pending == 0,
        (durable < s.head || durable > MAX_CURSOR) ==> recover(s, durable) == s,
{
    if s.head <= durable && durable <= MAX_CURSOR {
        assert(ring_inv(durable, durable, s.cap));
    }
}

// PV-02. New bytes [head, head+n) and unread bytes [tail, head) are
// strictly less than one revolution apart, including a wrap at offset zero.
#[verifier::rlimit(30)]
pub proof fn lemma_disjoint(head: nat, tail: nat, cap: nat, n: nat, i: nat, j: nat)
    requires
        ring_inv(head, tail, cap),
        head + n - tail <= cap,
        head <= i < head + n,
        tail <= j < head,
    ensures
        i % cap != j % cap,
        0 < i - j < cap,
{
    assert(cap > 0);
    assert(0 < i - j < cap);
    lemma_fundamental_div_mod(i as int, cap as int);
    lemma_fundamental_div_mod(j as int, cap as int);
    let q1 = i / cap;
    let q2 = j / cap;
    if i % cap == j % cap {
        assert(i - j == cap * q1 - cap * q2);
        assert(cap * q1 - cap * q2 == (q1 - q2) * cap) by (nonlinear_arith);
        if q1 <= q2 {
            assert((q1 - q2) * cap <= 0) by (nonlinear_arith)
                requires q1 <= q2, cap > 0;
        } else {
            assert((q1 - q2) * cap >= cap) by (nonlinear_arith)
                requires q1 >= q2 + 1, cap > 0;
        }
    }
}

// Absent epochs have zero pins. A retirement may skip several empty epochs.
pub open spec fn epoch_inv(retire: nat, cons: nat, pins: Map<nat, nat>) -> bool {
    retire < cons && (forall|k: nat| pins.dom().contains(k) && #[trigger] pins[k] > 0
        ==> retire < k <= cons)
}

#[verifier::rlimit(30)]
pub proof fn lemma_retire(retire: nat, cons: nat, pins: Map<nat, nat>, e: nat)
    requires
        epoch_inv(retire, cons, pins),
        retire < e < cons,
        forall|k: nat| retire < k <= e && pins.dom().contains(k) ==> #[trigger] pins[k] == 0,
    ensures
        epoch_inv(e, cons, pins),
        e > retire,
        forall|k: nat| pins.dom().contains(k) && k <= e ==> #[trigger] pins[k] == 0,
{
    assert forall|k: nat| pins.dom().contains(k) && #[trigger] pins[k] > 0
        implies e < k <= cons by {
        assert(retire < k <= cons);
        if k <= e {
            assert(pins[k] == 0);
        }
    }
}

pub open spec fn pin_conserved(issued: nat, released: nat, live: nat, prev: nat) -> bool {
    issued >= released && issued - released == live + prev
}

// One induction hypothesis covers the four possible successor states.
// Rotation is enabled only after every previous-epoch pin has been dropped.
#[verifier::rlimit(30)]
pub proof fn lemma_pin_conservation(issued: nat, released: nat, live: nat, prev: nat)
    requires
        pin_conserved(issued, released, live, prev),
    ensures
        pin_conserved(issued + 1, released, live + 1, prev),
        live > 0 ==> pin_conserved(issued, released + 1, (live - 1) as nat, prev),
        prev > 0 ==> pin_conserved(issued, released + 1, live, (prev - 1) as nat),
        prev == 0 ==> pin_conserved(issued, released, 0, live),
{
    if live > 0 || prev > 0 {
        assert(released + 1 <= issued);
        assert(issued - (released + 1) == live + prev - 1);
    }
    if prev == 0 {
        assert(issued - released == live);
    }
}

pub struct PinCounts {
    pub issued: nat,
    pub released: nat,
    pub live: nat,
    pub prev: nat,
}

pub enum PinEvent {
    Pin,
    UnpinLive,
    UnpinPrev,
    Advance,
}

pub open spec fn balanced(p: PinCounts) -> bool {
    pin_conserved(p.issued, p.released, p.live, p.prev)
}

// Failed releases and blocked rotations leave the accounting unchanged.
pub open spec fn pin_step(p: PinCounts, ev: PinEvent) -> PinCounts {
    match ev {
        PinEvent::Pin => PinCounts { issued: p.issued + 1, live: p.live + 1, ..p },
        PinEvent::UnpinLive if p.live > 0 => PinCounts {
            released: p.released + 1, live: (p.live - 1) as nat, ..p
        },
        PinEvent::UnpinPrev if p.prev > 0 => PinCounts {
            released: p.released + 1, prev: (p.prev - 1) as nat, ..p
        },
        PinEvent::Advance if p.prev == 0 => PinCounts { live: 0, prev: p.live, ..p },
        _ => p,
    }
}

pub open spec fn pin_trace(p: PinCounts, events: Seq<PinEvent>) -> PinCounts
    decreases events.len(),
{
    if events.len() == 0 {
        p
    } else {
        pin_step(pin_trace(p, events.drop_last()), events.last())
    }
}

#[verifier::rlimit(30)]
pub proof fn lemma_pin_trace(p: PinCounts, events: Seq<PinEvent>)
    requires balanced(p),
    ensures
        balanced(pin_trace(p, events)),
        pin_trace(p, events).issued >= p.issued,
        pin_trace(p, events).released >= p.released,
        pin_trace(p, events).issued + pin_trace(p, events).released
            <= p.issued + p.released + events.len(),
    decreases events.len(),
{
    if events.len() > 0 {
        let prefix = events.drop_last();
        let q = pin_trace(p, prefix);
        lemma_pin_trace(p, prefix);
        lemma_pin_conservation(q.issued, q.released, q.live, q.prev);
        assert(balanced(pin_step(q, events.last())));
    }
}

#[verifier::rlimit(20)]
pub proof fn witness_ring_and_epoch()
    ensures
        ring_inv(MIN_CAP + 64, MIN_CAP, MIN_CAP),
        ring_inv(MAX_CURSOR, MAX_CURSOR, MIN_CAP),
        epoch_inv(2, 3, Map::empty().insert(3, 1)),
        pin_conserved(1, 1, 0, 0),
{
    assert(pow2_spec(22) == MIN_CAP) by (compute);
    assert(is_pow2(MIN_CAP));
    let h = MIN_CAP;
    let t = (h - 64) as nat;
    let s = RingStateSpec { head: h, tail: t, cap: MIN_CAP, pending: 0 };
    assert(ring_inv(h, t, MIN_CAP) && state_inv(s));
    assert(h + 64 - t <= MIN_CAP && h + 64 <= MAX_CURSOR);
    lemma_push(h, t, MIN_CAP, 64);
    lemma_pop(h + 64, t, MIN_CAP, 64);
    lemma_reserve_commit_release(s, 64, 64);
    lemma_recover_preserves_ring_inv(reserve(s, 64), h + 64);
    lemma_recover_preserves_ring_inv(s, t);
    assert(t < h && h < h + 64);
    lemma_disjoint(h, t, MIN_CAP, 64, h, t);
    assert(h % MIN_CAP != t % MIN_CAP);

    let edge = (MAX_CURSOR - 64) as nat;
    let last = RingStateSpec { head: edge, tail: edge, cap: MIN_CAP, pending: 0 };
    assert(state_inv(last) && edge + 64 == MAX_CURSOR);
    lemma_reserve_commit_release(last, 64, 64);
    assert(commit(reserve(last, 64)).head == MAX_CURSOR);
    assert(reserve(last, 65) == last);
    lemma_recover_preserves_ring_inv(last, MAX_CURSOR);
    assert(recover(last, MAX_CURSOR).tail == MAX_CURSOR);
    lemma_recover_preserves_ring_inv(last, MAX_CURSOR + 1);
    assert(recover(last, MAX_CURSOR + 1) == last);

    let pins: Map<nat, nat> = Map::empty().insert(3, 1);
    assert(epoch_inv(1, 3, pins));
    assert forall|k: nat| 1 < k <= 2 && pins.dom().contains(k) implies #[trigger] pins[k] == 0 by {
        assert(k != 3);
    }
    lemma_retire(1, 3, pins, 2);
    assert(pin_conserved(0, 0, 0, 0));
    lemma_pin_conservation(0, 0, 0, 0);
    lemma_pin_conservation(1, 0, 1, 0);
    lemma_pin_conservation(1, 0, 0, 1);

    let start = PinCounts { issued: 0, released: 0, live: 0, prev: 0 };
    let events = seq![PinEvent::Pin, PinEvent::Pin, PinEvent::UnpinLive,
        PinEvent::Advance, PinEvent::Advance, PinEvent::UnpinPrev];
    lemma_pin_trace(start, events);
    reveal_with_fuel(pin_trace, 7);
    let end = pin_trace(start, events);
    assert(end.issued == 2 && end.released == 2 && end.live == 0 && end.prev == 0);
}

} // verus!

#[test]
fn refine_pv01_capacity_exact_boundary() {
    use csl_ring_verus::ring_state::{
        RingError, RingState, MAX_CAPACITY, MAX_CURSOR, MAX_FRAME_BYTES, MIN_CAPACITY, REC_ALIGN,
    };
    assert_eq!(exec_ring_limits(), (MIN_CAPACITY, MAX_CAPACITY, MAX_CURSOR, REC_ALIGN, MAX_FRAME_BYTES));
    let cap = MIN_CAPACITY;
    let mut ring = RingState::new(cap, 1).unwrap();
    // Four equal, aligned records fill the ring without a wrap or a PAD.
    let total = cap / 4;
    let payload = total as usize - csl_ring_verus::RECORD_LEN;
    for seq in 0..4 {
        let c = ring.counters();
        let plan = RingState::plan(cap, c, payload, false).unwrap();
        assert_eq!(plan.is_some(), exec_plan_bounds(c.head, c.tail, cap, total));
        if seq == 3 {
            assert_eq!(c.head + total - c.tail, cap);
            assert!(plan.is_some());
        }
        assert_eq!(ring.push(payload, false).unwrap(), plan);
        let r = plan.unwrap();
        assert_eq!((r.seq, r.total_bytes, r.pad_bytes), (seq, total, 0));
    }
    let full = ring.counters();
    assert_eq!(full.head - full.tail, cap);
    let blocked = RingState::plan(cap, full, 0, false).unwrap();
    assert_eq!(blocked.is_some(), exec_plan_bounds(full.head, full.tail, cap, REC_ALIGN));
    assert_eq!(ring.push(0, false).unwrap(), None);
    assert_eq!(ring.counters(), full);
    assert_eq!(ring.pop(total, 0, 1).unwrap().end_cursor, total);
    let c = ring.counters();
    assert_eq!(c.head + total - c.tail, cap);
    assert_eq!(RingState::plan(cap, c, payload, false).unwrap().is_some(),
        exec_plan_bounds(c.head, c.tail, cap, total));
    assert_eq!(ring.push(payload, false).unwrap().unwrap().offset, 0);
    for seq in 1..5 {
        assert_eq!(ring.pop(total, seq, 1).unwrap().end_cursor, (seq + 1) * total);
    }
    assert_eq!(ring.counters().head, ring.counters().tail);
    assert!(ring.ring_inv());

    // Native publication can exhaust the cursor exactly once at this edge.
    let edge = MAX_CURSOR - REC_ALIGN;
    let mut last = RingState::new(cap, 1).unwrap();
    last.recover(edge, edge / REC_ALIGN, 2).unwrap();
    let c = last.counters();
    let plan = RingState::plan(cap, c, 0, false).unwrap();
    assert_eq!(edge + REC_ALIGN, MAX_CURSOR);
    assert!(exec_plan_bounds(edge, edge, cap, REC_ALIGN));
    assert_eq!(plan.is_some(), exec_plan_bounds(c.head, c.tail, cap, REC_ALIGN));
    // A one-byte overrun is meaningful for the byte predicate. Native
    // records round up to alignment and need PAD before the larger record.
    assert_eq!(edge + REC_ALIGN + 1, MAX_CURSOR + 1);
    assert!(!exec_plan_bounds(edge, edge, cap, REC_ALIGN + 1));
    let larger = REC_ALIGN as usize + 1 - csl_ring_verus::RECORD_LEN;
    assert_eq!(RingState::plan(cap, c, larger, false), Err(RingError::Exhausted));
    assert!(!exec_plan_bounds(c.head, c.tail, cap, 3 * REC_ALIGN));
    assert_eq!(last.push(0, false).unwrap(), plan);
    assert_eq!(last.counters().head, MAX_CURSOR);
    assert!(last.ring_inv());
    assert_eq!(last.reserve(0, false), Err(RingError::Exhausted));
    assert_eq!(last.recover(MAX_CURSOR, MAX_CURSOR / REC_ALIGN, 2), Err(RingError::Rollback));
}

#[test]
fn refine_pv02_reserve_commit_release_and_disjoint() {
    use csl_ring_verus::ring_state::{RingState, MIN_CAPACITY};
    let mut ring = RingState::new(MIN_CAPACITY, 1).unwrap();
    let before = ring.counters();
    let plan = ring.reserve(1, true).unwrap().unwrap();
    assert_eq!(ring.counters().head, before.head);
    assert_eq!(ring.counters(), before);
    assert!(ring.pop_lease(plan.total_bytes, plan.seq, plan.epoch).is_err());
    assert_eq!(ring.commit(plan).unwrap(), plan.seq);
    let published = ring.counters();
    assert_eq!((published.head, published.tail), (plan.total_bytes, before.tail));
    assert_eq!((published.prod_seq, published.cons_seq), (1, 0));
    let lease = ring.pop_lease(plan.total_bytes, plan.seq, plan.epoch).unwrap();
    assert!(lease.pinned);
    assert_eq!((ring.counters().tail, ring.counters().pins_live), (0, 1));
    ring.check_pin_conservation().unwrap();
    assert!(ring.recover(published.head, 1, 2).is_err());

    let next = ring.reserve(1, false).unwrap().unwrap();
    for (p, n, c, m, expected) in [
        (next.offset, next.total_bytes, plan.offset, plan.total_bytes, true),
        (0, 64, 64, 64, true), (64, 64, 63, 2, false), (0, 64, 0, 64, false),
        (1, 0, 0, 3, true), (0, 3, 1, 0, true),
        (u64::MAX, 1, 0, 0, false), (0, 0, u64::MAX, 1, false),
    ] {
        let ok = exec_is_slot_disjoint(p, n, c, m);
        assert_eq!(ok, expected);
        assert_eq!(RingState::is_slot_disjoint(p, n, c, m), ok);
    }
    ring.release(lease.epoch, lease.end_cursor, lease.seq + 1).unwrap();
    let released = ring.counters();
    assert_eq!((released.head, released.tail), (published.head, lease.end_cursor));
    assert_eq!((released.pins_issued, released.pins_released), (1, 1));
    assert_eq!(ring.advance_cons_epoch().unwrap(), 2);
    assert_eq!(ring.retire(1).unwrap(), 1);
    ring.check_pin_conservation().unwrap();
    ring.recover(released.head + 64, released.prod_seq + 1, 2).unwrap();
    let c = ring.counters();
    assert_eq!((c.head, c.tail), (released.head + 64, released.head + 64));
    assert_eq!((c.prod_seq, c.cons_seq, c.prod_epoch, c.cons_epoch), (2, 2, 2, 2));
    assert!(ring.ring_inv());
}
