//! Single-writer model. A reservation is a checked plan, not a published cursor.
//! A consumer may read past a pin but may only publish a contiguous free prefix.

use crate::record_size;
use std::collections::VecDeque;

pub const MIN_CAPACITY: u64 = 4 * 1024 * 1024;
pub const MAX_CAPACITY: u64 = 256 * 1024 * 1024;
pub const MAX_CURSOR: u64 = 1u64 << 63;
pub const REC_ALIGN: u64 = 64;
pub const MAX_FRAME_BYTES: usize = 1_048_576;
const MAX_RECORD: u64 = MAX_FRAME_BYTES as u64 + REC_ALIGN;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RingError {
    Geometry,
    Corrupt,
    Exhausted,
    Oversize,
    StaleEpoch,
    StaleLease,
    PinLeak,
    Rollback,
    Dead,
    Draining,
}

impl RingError {
    pub const fn code(self) -> &'static str {
        match self {
            Self::Geometry => "E_RING_DESCRIPTOR",
            Self::Corrupt => "E_RING_FRAME_CORRUPT",
            Self::Exhausted => "E_RING_EXHAUSTED",
            Self::Oversize => "E_RING_OVERSIZE",
            Self::StaleEpoch => "E_RING_STALE_EPOCH",
            Self::StaleLease => "E_LEASE_STALE_EPOCH",
            Self::PinLeak => "E_RING_PIN_LEAK",
            Self::Rollback => "E_RING_ROLLBACK",
            Self::Dead => "E_RING_DEAD",
            Self::Draining => "E_RING_DRAIN",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Counters {
    pub head: u64,
    pub tail: u64,
    pub prod_seq: u64,
    pub cons_seq: u64,
    pub prod_epoch: u64,
    pub cons_epoch: u64,
    pub retire_epoch: u64,
    pub pins_live: u64,
    pub pins_prev: u64,
    pub pins_issued: u64,
    pub pins_released: u64,
}

impl Counters {
    pub const fn head(&self) -> u64 {
        self.head
    }

    pub const fn tail(&self) -> u64 {
        self.tail
    }

    pub const fn prod_seq(&self) -> u64 {
        self.prod_seq
    }

    pub const fn cons_seq(&self) -> u64 {
        self.cons_seq
    }

    pub const fn prod_epoch(&self) -> u64 {
        self.prod_epoch
    }

    pub const fn cons_epoch(&self) -> u64 {
        self.cons_epoch
    }

    pub const fn retire_epoch(&self) -> u64 {
        self.retire_epoch
    }

    pub const fn pins_live(&self) -> u64 {
        self.pins_live
    }

    pub const fn pins_prev(&self) -> u64 {
        self.pins_prev
    }

    pub const fn pins_issued(&self) -> u64 {
        self.pins_issued
    }

    pub const fn pins_released(&self) -> u64 {
        self.pins_released
    }

    fn balanced(&self) -> bool {
        let Some(outstanding) = self.pins_issued.checked_sub(self.pins_released) else {
            return false;
        };
        self.pins_live.checked_add(self.pins_prev) == Some(outstanding)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Reservation {
    pub offset: u64,
    pub total_bytes: u64,
    pub pad_bytes: u64,
    pub seq: u64,
    pub epoch: u64,
    payload_bytes: usize,
    has_tag: bool,
}

impl Reservation {
    /// PAD consumes a sequence number even when its payload is empty. The
    /// producer must seal it with the same epoch and tag policy as the frame.
    pub fn pad_record(&self) -> Result<Option<(u64, usize)>, RingError> {
        if self.pad_bytes == 0 {
            return Ok(None);
        }
        if self.offset != 0
            || self.pad_bytes >= self.total_bytes
            || self.pad_bytes & (REC_ALIGN - 1) != 0
            || self.total_bytes != record_size(self.payload_bytes, self.has_tag)? as u64
        {
            return Err(RingError::Corrupt);
        }
        let overhead = crate::RECORD_LEN + usize::from(self.has_tag) * crate::TAG_LEN;
        let size = (self.pad_bytes as usize)
            .checked_sub(overhead)
            .ok_or(RingError::Corrupt)?;
        let seq = self.seq.checked_sub(1).ok_or(RingError::Corrupt)?;
        Ok(Some((seq, size)))
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CommitRecord {
    pub seq: u64,
    pub epoch: u64,
    pub end_cursor: u64,
    pub pinned: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Mode {
    Run,
    Drain,
    Dead,
}

#[derive(Debug)]
pub struct RingState {
    capacity: u64,
    counts: Counters,
    mode: Mode,
    pending: VecDeque<CommitRecord>,
}

// Every physical record, PAD included, consumes one sequence number.
fn span_ok(bytes: u64, records: u64) -> bool {
    bytes & (REC_ALIGN - 1) == 0
        && records <= bytes / REC_ALIGN
        && records >= bytes.div_ceil(MAX_RECORD)
}

impl RingState {
    pub fn new(capacity: u64, epoch_base: u64) -> Result<Self, RingError> {
        let counts = Counters {
            prod_epoch: epoch_base,
            cons_epoch: epoch_base,
            ..Counters::default()
        };
        Self::from_snapshot(capacity, counts)
    }

    /// A counter image alone cannot restore the identity of outstanding leases.
    pub fn from_snapshot(capacity: u64, counts: Counters) -> Result<Self, RingError> {
        if !Self::is_pow2(capacity) || !(MIN_CAPACITY..=MAX_CAPACITY).contains(&capacity) {
            return Err(RingError::Geometry);
        }
        let state = Self {
            capacity,
            counts,
            mode: Mode::Run,
            pending: VecDeque::new(),
        };
        state.check_pin_conservation()?;
        if counts.pins_prev != 0 || counts.pins_live != 0 {
            return Err(RingError::PinLeak);
        }
        if !state.ring_inv() {
            return Err(RingError::Corrupt);
        }
        Ok(state)
    }

    pub const fn is_pow2(value: u64) -> bool {
        value.is_power_of_two()
    }

    pub const fn counters(&self) -> Counters {
        self.counts
    }

    pub const fn capacity(&self) -> u64 {
        self.capacity
    }

    pub fn check_pin_conservation(&self) -> Result<(), RingError> {
        if !self.counts.balanced() {
            return Err(RingError::PinLeak);
        }
        Ok(())
    }

    /// Full audit for snapshot admission and state-machine checks off the hot path.
    pub fn ring_inv(&self) -> bool {
        let c = self.counts;
        if !Self::is_pow2(self.capacity)
            || !(MIN_CAPACITY..=MAX_CAPACITY).contains(&self.capacity)
            || c.tail > c.head
            || c.head > MAX_CURSOR
            || c.head - c.tail > self.capacity
            || c.tail & (REC_ALIGN - 1) != 0
            || c.cons_seq > c.prod_seq
            || !span_ok(c.head - c.tail, c.prod_seq - c.cons_seq)
            || c.prod_epoch == 0
            || c.retire_epoch >= c.cons_epoch
            || !c.balanced()
            || self.pending.front().is_some_and(|r| !r.pinned)
        {
            return false;
        }
        let (mut cursor, mut seq) = (c.tail, c.cons_seq);
        let (mut live, mut prev) = (0, 0);
        for record in &self.pending {
            if record.seq != seq
                || seq >= c.prod_seq
                || record.end_cursor <= cursor
                || record.end_cursor > c.head
                || !span_ok(record.end_cursor - cursor, 1)
                || (cursor & (self.capacity - 1)) + (record.end_cursor - cursor) > self.capacity
            {
                return false;
            }
            if record.pinned {
                if record.epoch <= c.retire_epoch {
                    return false;
                }
                match c.cons_epoch.checked_sub(record.epoch) {
                    Some(0) => live += 1,
                    Some(1) => prev += 1,
                    _ => return false,
                }
            }
            cursor = record.end_cursor;
            seq += 1;
        }
        live == c.pins_live && prev == c.pins_prev && span_ok(c.head - cursor, c.prod_seq - seq)
    }

    fn active(&self, producer: bool) -> Result<(), RingError> {
        match self.mode {
            Mode::Dead => Err(RingError::Dead),
            Mode::Drain if producer => Err(RingError::Draining),
            _ => Ok(()),
        }
    }

    pub fn reserve(
        &self,
        payload_bytes: usize,
        has_tag: bool,
    ) -> Result<Option<Reservation>, RingError> {
        self.active(true)?;
        let c = self.counts;
        if c.prod_epoch <= c.retire_epoch {
            return Err(RingError::StaleEpoch);
        }
        Self::plan(self.capacity, c, payload_bytes, has_tag)
    }

    /// Planning from a live writer snapshot uses only the published tail.
    /// The consumer can update its sequence before releasing that cursor.
    pub fn plan(
        capacity: u64, c: Counters, payload_bytes: usize, has_tag: bool,
    ) -> Result<Option<Reservation>, RingError> {
        if c.head >= MAX_CURSOR {
            return Err(RingError::Exhausted);
        }
        if !capacity.is_power_of_two() || !(MIN_CAPACITY..=MAX_CAPACITY).contains(&capacity) {
            return Err(RingError::Geometry);
        }
        if c.tail > c.head || c.head - c.tail > capacity || (c.head | c.tail) & (REC_ALIGN - 1) != 0 {
            return Err(RingError::Corrupt);
        }
        let total_bytes = record_size(payload_bytes, has_tag)? as u64;
        let remaining = capacity - (c.head & (capacity - 1));
        let pad_bytes = if remaining < total_bytes {
            remaining
        } else {
            0
        };
        let start = c.head + pad_bytes;
        let end = start + total_bytes;
        if end - c.tail > capacity {
            return Ok(None);
        }
        let seq = c
            .prod_seq
            .checked_add(u64::from(pad_bytes != 0))
            .ok_or(RingError::Exhausted)?;
        if start >= MAX_CURSOR || seq == u64::MAX {
            return Err(RingError::Exhausted);
        }
        Ok(Some(Reservation {
            offset: start & (capacity - 1),
            total_bytes,
            pad_bytes,
            seq,
            epoch: c.prod_epoch,
            payload_bytes,
            has_tag,
        }))
    }

    pub fn commit(&mut self, res: Reservation) -> Result<u64, RingError> {
        if self.reserve(res.payload_bytes, res.has_tag)? != Some(res) {
            return Err(RingError::Rollback);
        }
        self.publish(res);
        Ok(res.seq)
    }

    fn publish(&mut self, res: Reservation) {
        self.counts.prod_seq = res.seq + 1;
        self.counts.head += res.pad_bytes + res.total_bytes;
    }

    pub fn push(
        &mut self,
        payload_bytes: usize,
        has_tag: bool,
    ) -> Result<Option<Reservation>, RingError> {
        let plan = self.reserve(payload_bytes, has_tag)?;
        if let Some(res) = plan {
            self.publish(res);
        }
        Ok(plan)
    }

    pub fn pop(
        &mut self,
        record_total: u64,
        seq: u64,
        epoch: u64,
    ) -> Result<CommitRecord, RingError> {
        self.take(record_total, seq, epoch, false)
    }

    pub fn pop_lease(
        &mut self,
        record_total: u64,
        seq: u64,
        epoch: u64,
    ) -> Result<CommitRecord, RingError> {
        self.take(record_total, seq, epoch, true)
    }

    fn take(
        &mut self,
        total: u64,
        seq: u64,
        epoch: u64,
        pinned: bool,
    ) -> Result<CommitRecord, RingError> {
        self.active(false)?;
        let c = self.counts;
        let (cursor, next) = self
            .pending
            .back()
            .map_or((c.tail, c.cons_seq), |last| (last.end_cursor, last.seq + 1));
        if seq != next
            || seq >= c.prod_seq
            || !span_ok(total, 1)
            || total > c.head - cursor
            || (cursor & (self.capacity - 1)) + total > self.capacity
            || !span_ok(c.head - cursor - total, c.prod_seq - seq - 1)
        {
            return Err(RingError::Corrupt);
        }
        if epoch <= c.retire_epoch || epoch > c.prod_epoch {
            return Err(RingError::StaleEpoch);
        }
        if pinned && epoch != c.cons_epoch {
            return Err(RingError::StaleLease);
        }
        let record = CommitRecord {
            seq,
            epoch,
            end_cursor: cursor + total,
            pinned,
        };
        if pinned || !self.pending.is_empty() {
            self.pending
                .try_reserve(1)
                .map_err(|_| RingError::Exhausted)?;
            if pinned {
                self.counts.pins_issued =
                    c.pins_issued.checked_add(1).ok_or(RingError::Exhausted)?;
                self.counts.pins_live += 1;
            }
            self.pending.push_back(record);
        } else {
            self.consume(record);
        }
        Ok(record)
    }

    fn consume(&mut self, record: CommitRecord) {
        self.counts.cons_seq = record.seq + 1;
        self.counts.tail = record.end_cursor;
    }

    pub fn release(
        &mut self,
        lease_epoch: u64,
        end_cursor: u64,
        next_seq: u64,
    ) -> Result<(), RingError> {
        let c = self.counts;
        let index = next_seq
            .checked_sub(c.cons_seq)
            .and_then(|delta| delta.checked_sub(1))
            .and_then(|n| usize::try_from(n).ok())
            .ok_or(RingError::StaleLease)?;
        let ticket = self.pending.get_mut(index).ok_or(RingError::StaleLease)?;
        if !ticket.pinned || ticket.epoch != lease_epoch || ticket.end_cursor != end_cursor {
            return Err(RingError::StaleLease);
        }
        match c.cons_epoch.checked_sub(lease_epoch) {
            Some(0) if c.pins_live > 0 => self.counts.pins_live -= 1,
            Some(1) if c.pins_prev > 0 => self.counts.pins_prev -= 1,
            _ => return Err(RingError::StaleLease),
        }
        self.counts.pins_released += 1;
        ticket.pinned = false;
        while self.pending.front().is_some_and(|r| !r.pinned) {
            if let Some(done) = self.pending.pop_front() {
                self.consume(done);
            }
        }
        self.check_pin_conservation()
    }

    pub fn advance_prod_epoch(&mut self) -> Result<u64, RingError> {
        self.active(true)?;
        let next = self
            .counts
            .prod_epoch
            .checked_add(1)
            .ok_or(RingError::Exhausted)?;
        self.counts.prod_epoch = next;
        Ok(next)
    }

    pub fn advance_cons_epoch(&mut self) -> Result<u64, RingError> {
        self.active(false)?;
        let c = &mut self.counts;
        if c.pins_prev != 0 {
            return Err(RingError::StaleEpoch);
        }
        c.cons_epoch = c.cons_epoch.checked_add(1).ok_or(RingError::StaleEpoch)?;
        c.pins_prev = c.pins_live;
        c.pins_live = 0;
        Ok(c.cons_epoch)
    }

    pub fn retire(&mut self, epoch: u64) -> Result<u64, RingError> {
        self.active(true)?;
        let c = &mut self.counts;
        if epoch < c.retire_epoch
            || epoch >= c.cons_epoch
            || (epoch == c.cons_epoch - 1 && c.pins_prev != 0)
        {
            return Err(RingError::StaleEpoch);
        }
        c.retire_epoch = epoch;
        Ok(epoch)
    }

    /// Rebase an idle or failed writer at an externally authenticated durable
    /// checkpoint. Neither unread storage nor sequence numbers may be reused.
    pub fn recover(
        &mut self,
        durable_cursor: u64,
        durable_seq: u64,
        durable_epoch: u64,
    ) -> Result<(), RingError> {
        let c = self.counts;
        if !self.pending.is_empty() {
            return Err(RingError::PinLeak);
        }
        if durable_cursor < c.head
            || durable_cursor >= MAX_CURSOR
            || durable_seq < c.prod_seq
            || !span_ok(durable_cursor - c.head, durable_seq - c.prod_seq)
            || durable_epoch < c.prod_epoch.max(c.cons_epoch)
            || (self.mode == Mode::Dead && durable_epoch == c.prod_epoch)
        {
            return Err(RingError::Rollback);
        }
        self.counts = Counters {
            head: durable_cursor,
            tail: durable_cursor,
            prod_seq: durable_seq,
            cons_seq: durable_seq,
            prod_epoch: durable_epoch,
            cons_epoch: durable_epoch,
            ..c
        };
        self.mode = Mode::Run;
        Ok(())
    }

    /// Inputs are contiguous half-open physical intervals after PAD splitting.
    pub fn is_slot_disjoint(
        prod_start: u64,
        prod_len: u64,
        cons_start: u64,
        cons_len: u64,
    ) -> bool {
        match (
            prod_start.checked_add(prod_len),
            cons_start.checked_add(cons_len),
        ) {
            (Some(p), Some(c)) => {
                prod_len == 0 || cons_len == 0 || p <= cons_start || c <= prod_start
            }
            _ => false,
        }
    }

    pub fn drain(&mut self) {
        if self.mode == Mode::Run {
            self.mode = Mode::Drain;
        }
    }

    pub fn mark_dead(&mut self) {
        self.mode = Mode::Dead;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wrap_and_replay() -> Result<(), RingError> {
        let cursor = MIN_CAPACITY - 64;
        let counts = Counters {
            head: cursor,
            tail: cursor,
            prod_epoch: 1,
            cons_epoch: 1,
            prod_seq: 4,
            cons_seq: 4,
            ..Counters::default()
        };
        let mut ring = RingState::from_snapshot(MIN_CAPACITY, counts)?;
        let plan = ring.reserve(1, true)?.ok_or(RingError::Corrupt)?;
        assert_eq!(plan.pad_record()?, Some((4, 0)));
        assert_eq!(
            (plan.offset, plan.pad_bytes, plan.total_bytes),
            (0, 64, 128)
        );
        assert_eq!(ring.commit(plan)?, 5);
        assert_eq!(ring.commit(plan), Err(RingError::Rollback));
        ring.pop(64, 4, 1)?;
        ring.pop(128, 5, 1)?;
        assert!(ring.ring_inv());
        Ok(())
    }

    #[test]
    fn a_hole_blocks_publication() -> Result<(), RingError> {
        let mut r = RingState::new(MIN_CAPACITY, 1)?;
        for _ in 0..3 {
            assert!(r.push(2, false)?.is_some());
        }
        r.pop_lease(64, 0, 1)?;
        r.pop(64, 1, 1)?;
        r.pop_lease(64, 2, 1)?;
        r.advance_cons_epoch()?;
        assert!(r.advance_cons_epoch().is_err());
        assert!(r.retire(1).is_err());
        r.release(1, 192, 3)?;
        assert!(r.release(1, 192, 3).is_err());
        assert!(r.release(1, 128, 1).is_err());
        assert_eq!(r.counters().tail(), 0);
        assert!(r.ring_inv());
        r.release(1, 64, 1)?;
        assert_eq!(r.counters().tail(), 192);
        r.advance_prod_epoch()?;
        r.retire(1)?;
        assert!(r.recover(192, 3, 1).is_err());
        assert!(r.ring_inv());
        Ok(())
    }

    #[test]
    fn exhaustion_and_lifecycle() -> Result<(), RingError> {
        let mut ring = RingState::new(MIN_CAPACITY, 1)?;
        let edge = MAX_CURSOR - REC_ALIGN;
        ring.recover(edge, edge / REC_ALIGN, 2)?;
        let mut full = ring.counters();
        full.tail = edge - MIN_CAPACITY;
        full.prod_seq = u64::MAX;
        assert_eq!(RingState::plan(MIN_CAPACITY, full, 33, false), Ok(None));
        assert_eq!(ring.push(33, false), Err(RingError::Exhausted));
        assert!(ring.push(0, false)?.is_some());
        assert_eq!(ring.counters().head(), MAX_CURSOR);
        assert!(ring.ring_inv());
        assert_eq!(ring.push(0, false), Err(RingError::Exhausted));
        ring.pop(64, edge / REC_ALIGN, 2)?;
        assert!(ring.ring_inv());
        let mut ring = RingState::new(MIN_CAPACITY, 1)?;
        ring.recover(edge, edge / REC_ALIGN, 2)?;
        ring.mark_dead();
        ring.drain();
        assert_eq!(ring.reserve(1, false), Err(RingError::Dead));
        assert!(ring.recover(edge, edge / REC_ALIGN, 2).is_err());
        ring.recover(edge, edge / REC_ALIGN, 3)?;
        assert!(ring.ring_inv());
        Ok(())
    }
}
