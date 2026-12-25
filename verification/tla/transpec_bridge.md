# Lease publication, delivery and recovery

Each row maps one model action or property to a proof and its implementation
counterparts. Commas separate symbols within a cell.

| TLA Action / Property | Proof ID | Verus Spec / Lemma | Rust Symbol | Python Symbol |
| --- | --- | --- | --- | --- |
| Acquire | PT-01 | ring_inv | RingState::reserve | SlabPool.alloc |
| Write | PT-01 | lemma_disjoint | RingState::plan | SlabPool.view |
| Commit | PT-01 | lemma_push | RingState::commit | ShmRing.push |
| Deliver | PT-01 | lemma_pop | RingState::pop | ShmRing.pop |
| Abort | PT-01 | state_inv | RingState::mark_dead | SlabPool.free |
| Pin | PT-02 | lemma_pin_conservation | RingState::pop_lease | SlabPool.pin, ShmRing.pop_lease |
| Unpin | PT-02 | pin_conserved | RingState::release | SlabPool.unpin |
| Advance | PT-02 | epoch_inv | RingState::advance_prod_epoch, RingState::advance_cons_epoch | SlabPool.advance_epoch |
| Retire | PT-02 | lemma_retire | RingState::retire | SlabPool.retire, ShmRing.retire |
| Reclaim | PT-02 | lemma_reserve_commit_release | RingState::release | SlabPool.reclaim |
| Crash | PT-02 | lemma_recover_preserves_ring_inv | RingState::drain | classify_terminal_status |
| Recover | PT-02 | lemma_recover_preserves_ring_inv | RingState::recover | ConsumeOnceResumeGate.consume |
| CommitPoint | PT-01 | lemma_reserve_commit_release | RingState::commit | ShmRing.push |
| NoSeqReissue | PT-01 | lemma_push | RingState::push | ShmRing.push |
| CommittedDurable | PT-02 | lemma_recover_preserves_ring_inv | RingState::recover | ConsumeOnceResumeGate.consume |
| CrashRecoveryLiveness | PT-02 | lemma_recover_preserves_ring_inv | RingState::recover | ConsumeOnceResumeGate.consume |
| CommittedEventuallyDelivered | PT-02 | lemma_pop | RingState::pop | ShmRing.pop |

The proof definitions live in `verification/verus/src/ring_proofs.rs`.
Rust symbols target `native/crates/csl-ring-verus/src/ring_state.rs`.
The Python paths under `core/recursion_core/` are `plugin_host/shm_ring.py`,
`plugin_host/ring_lease.py` and `workspace/replay.py`.

## PT-01

A reservation takes the next sequence number even if its writer later
aborts. A stale writer can abort but cannot commit. `Reclaim` requires
delivery of the current sequence and retirement of its epoch. It clears
the slot's commit count and sequence while preserving both history sets.

The driver checks the slab bytes, producer head and sequence around each
push. It also inspects the payload at the Python head store. A pop must
validate the CRC and return the same payload, kind, sequence and epoch.
A failed publication or read yields a delivery attempt without a matching
commit, which both checkers reject with `E_AV_TRACE_REJECT`.

## PT-02

The driver compares pin counts, both ring epochs and the pool epoch.
Retirement advances one unpinned epoch at a time below the current epoch.
A returned slot must change generation.

Crash discards unfinished writes. A committed frame remains eligible for
one delivery after recovery. The live scenario simulates a missing terminal
event, consumes a resume token, checks that replay fails, then reads the
pending frame. Its ledger is in memory. Disk persistence and process
failure are outside this trace.

`Spec` assumes `WF_vars(Recover)` and `WF_vars(Deliver(s))` for each slab.
Crashes are bounded. After the last recovery, an undelivered commit keeps
its slab and stays eligible for delivery. Weak fairness then gives
`CommittedEventuallyDelivered`. The temporal guarantee belongs to the
model. `lemma_pop` checks the cursor change for a single delivery.

## Trace format

Each NDJSON object names an `action`. Slab actions require `slab` equal to
`s1`, `s2` or `s3`. Their optional `seq` is the one-based reservation number.
The live projection adds one and the count of earlier aborted reservations
to the zero-based ring sequence. An optional `epoch` records the slab's
birth epoch, the current epoch for `Pin`, or the resulting epoch for
`Advance` and `Retire`. `Unpin` requires the pin epoch. `Crash` and
`Recover` carry no fields beyond the action. The model allows up to two
concurrent pins per epoch (`MaxPins = 2`), matching the packet bounds
(`Slabs = {s1, s2, s3}`, `MaxEpoch = 3`, `MaxPins = 2`). Each run allows
two crashes and three reservations.

The batch checker selects a trace with `tid` and an event with `pc`. A
disabled event deadlocks at that position. Error steps start at zero.
Python checks the observed prefix. Only after its last event may TLC
recover and deliver outstanding commits before stuttering. These model
steps do not count as observed deliveries.
