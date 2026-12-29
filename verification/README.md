# Formal verification suite

Verify the pinned Linux x86-64 digests and revisions against the [lock and waivers](toolchains.lock.json).
Verus 0.2026.12.20 bundles Z3 4.16.0, replacing the draft >=5.0 pin.

| Check | Pinned Linux x86-64 toolchain |
| --- | --- |
| PV-01 through PV-08 | Verus 0.2026.12.20.7c69201 on Rust 1.100.1 stable |
| PK-01 through PK-05 | Kani 0.69.0 on beta-2026-12-22, CBMC 6.11.0, `cadical` and `kissat` |
| Tree Borrows | Miri `-Zmiri-tree-borrows` on nightly-2026-12-22 |
| PT-01 and PT-02 | TLC v1.8.0 with Java 21, [LeaseCommitPoint](tla/LeaseCommitPoint.tla) and the [action map](tla/transpec_bridge.md) |

`soteria_rust` is deferred until a prebuilt Linux CI binary ships. Miri runs the
aliasing checks. Attestation reports must record only observed tools; never synthesize Soteria observations from pins.

## Proof inventory

| ID | Claim | Check |
| --- | --- | --- |
| PV-01 | Cursor bounds | Fill to exact capacity, block the next push, pop and refill across wrap. |
| PV-02 | Publication and pins | Check reservation, commit, pinned reads, release, retirement, recovery and disjoint slots. |
| PV-03 | Seal binding | Check Castagnoli CRC32C and compare the expected epoch and sequence independently. |
| PV-04 | Capability lattice | Meet, join, attenuation through a chain of masks and host-only grants |
| PV-05 | Revocation | Invalidate a grant and its descendants, including a grandchild. |
| PV-06 | Conservation | Sum six balances to issuance. Forfeit, timeout and SIGKILL give no refund in any held state. |
| PV-07 | Release | Move one quarantined unit to committed only with sufficient evidence and the approved card hash. |
| PV-08 | Wire bounds | Bound IPC slots and capacity, check record geometry before copying and prove both endian inverses. |
| PK-01 | Shared views | Snapshot under peer mutation and disjoint mutable splits |
| PK-02 | Frame decoding | Panic freedom for symbolic input prefixes |
| PK-03 | LZ4 | Exact output length, caller limit and expansion bound |
| PK-04 | Mapped ranges | Checked end offset without overflow |
| PK-05 | Borrow lifetimes | Guarded owner, disjoint views and independent snapshot under Tree Borrows |
| PT-01 | Publication | Write precedes commit, at most once per slab generation. |
| PT-02 | Delivery and reclamation | Under weak fairness, commits survive recovery and reach delivery. Reclaim requires delivery and retirement without pins. |

## Run from the repository root

Use one Bash shell with Python 3.12+ and the pinned tools on PATH.
Set `TLA_JAR` to the absolute path of the pinned jar. Both verified native crates (`csl-ring-verus` and `csl-ffi-kani`) live in `native/crates`.

```bash
set -eu
SCRATCH="$(mktemp -d /tmp/csl-verify.XXXXXXXX)"
export CARGO_TARGET_DIR="$SCRATCH/cargo-out"
export PYTHONPATH="$PWD/core:$PWD"
export PYTHONDONTWRITEBYTECODE=1
```

### Verus and executable refinement

`PV-01..PV-08` are classified as model proofs with executable refinement. Crate
isolation keeps `csl-ring-verus` Verus-free. Verus proves
the model invariants and executable helpers in `verification/verus/src/*.rs`.
Each `witness_*` reaches its module's lemmas with preconditions. The binary runs
8 executable differential refinement tests against the linked `csl_ring_verus`
library on concrete inputs. The 78 obligations reported by `verus --time-expanded`
include 44 verified `proof`/`exec` functions and 34 module, body and termination checks.

```bash
rustc +1.100.1 --edition=2021 --crate-name csl_ring_verus --crate-type=rlib \
  native/crates/csl-ring-verus/src/lib.rs -o "$SCRATCH/libcsl_ring_verus.rlib"
verus --compile --test --no-cheating --time-expanded --extern csl_ring_verus="$SCRATCH/libcsl_ring_verus.rlib" \
  verification/verus/src/ring_proofs.rs -o "$SCRATCH/refinements"
"$SCRATCH/refinements"
```

For `M-01..M-08` the expected result is `expect: "refinement_fail"`. The mutated
library must build and the matching test must fail an assertion. Surface B's
whole-module production digests must bind every helper, including `plan`,
`publish` and `span_ok`. A digest detects changes without proving the code.

PV-01 accepts exact capacity and `end == MAX_CURSOR`. The byte predicate rejects
one byte over. Native records are aligned, so the native overrun test includes PAD.
The recovery model includes the exhausted cursor. Native `RingState::recover`
requires a reusable cursor and rejects that endpoint.

PV-06 models `ForfeitInterrupted` as a sweep of all held units. Native
`EscrowLedger::forfeit_interrupted` drains only Transit. The proof decomposes
the sweep into that transfer and explicit forfeits of Reserved and Quarantined
units. The test checks the native sweep and the combined result on a mixed ledger.

CSLRING2 masks CRC32C over the first 24 header bytes, payload and optional
32-byte tag. CRC collisions remain possible. CSLIPC01 allows up to 8 slots and 1,048,576 bytes per slot.

### Kani and Miri

Kani runs 11 harnesses with 29 covers. Miri runs 17 tests under Tree Borrows.

PK-02 checks all four header formats with prefixes of a symbolic 64-byte input.
Two harnesses check `decode` dispatch. `frame_codec_dispatch_decode_panic_free`
covers complete and short Lease inputs and short Ring controls.
`frame_codec_dispatch_ipc_raw_panic_free` checks short IPC and raw record inputs
before payload CRC loops. Unit and Miri tests cover images up to 4,096 bytes.

Toolchain waivers in `toolchains.lock.json` cover `z3`, `rust`, and `soteria_rust`.
A separate recorded maintainer waiver (outside `toolchains.lock.json`) covers splitting
Kani's `unwind(80)`/`unwind(40)` cases into 24B/64B symbolic preflight (`Bound` before
`Ratio`), 6B->7B match copy, 4B bounded decode and four dispatch paths, and using the
deterministic AST/token mutator (`G-01..G-30`, two per target) in place of
`cargo-mutants` in offline CI.

Use a populated dependency cache and stage the harness and its lockfile in scratch.

```bash
work="$SCRATCH/kani-work"
mkdir -p "$work/verification"
cp -a native "$work/"
cp -a verification/kani "$work/verification/"
cp native/Cargo.lock "$work/verification/kani/Cargo.lock"
manifest="$work/verification/kani/Cargo.toml"
export CARGO_NET_OFFLINE=true
cargo +1.100.1 test --offline --lib --manifest-path "$manifest"
for solver in cadical kissat; do cargo kani --manifest-path "$manifest" --target-dir "$CARGO_TARGET_DIR" --solver "$solver"; done
MIRIFLAGS="-Zmiri-tree-borrows" cargo +nightly-2026-12-22 miri test --offline --lib --manifest-path "$manifest"
```

### TLC and Specular

Check the state space, then replay 200 real-ring traces and eight faults in Python and TLC.
For a recorded prefix, replace `--self-test --count 200` with `--trace path/to/lease.ndjson`.

```bash
(
  cd verification/tla
  java -XX:+UseParallelGC -Djava.io.tmpdir="$SCRATCH" -cp "$TLA_JAR" tlc2.TLC \
    -workers auto -metadir "$SCRATCH/tlc-states" -cleanup LeaseCommitPoint
)
python -X utf8 -B -W error verification/tla/specular_trace_driver.py --self-test --count 200 --tla-jar "$TLA_JAR" --json
```

### Surfaces A, B and C

CI runs `anti-vacuity` against `native/` with a 45-minute timeout. The first live
command writes results for 16 seeded mutants (`M-01..M-16`) and 30 generated
mutants (`G-01..G-30`) to one JSON file for replay via `W31B_MUTATION_RESULTS`.

```bash
runner=verification/anti_vacuity/run_all_surfaces.py
python -X utf8 -B "$runner" --mode static --skip-role-check
python -X utf8 -B "$runner" --mode live --run-mutations --write-mutations "$SCRATCH/mutations.json" \
  --base origin/master --tla-jar "$TLA_JAR" --json
W31B_MUTATION_RESULTS="$SCRATCH/mutations.json" python -X utf8 -B "$runner" --mode live \
  --base origin/master --tla-jar "$TLA_JAR" --json
python -X utf8 -B -m unittest tests/verification/test_anti_vacuity_gate.py
```

Live review enforces role separation. CI reads two repository variables.
It passes a nonempty `W31B_SPEC_FREEZE_SHA` to `--spec-freeze-sha` to reject
later specification edits and enables `--require-signed` when
`W31B_REQUIRE_SIGNED` is `true`. The repository maintainers waive both checks for
unsigned local and web commits until branch protection requires signed commits.

## Native Rust contracts

In `csl-ring-verus`, `GrantId` is `usize` and `CardHash` is `[u8; 32]`. The model counts
wrap padding. Release advances the tail through the contiguous unpinned prefix.

```rust
// ring_state::RingState
pub fn new(capacity: u64, epoch_base: u64) -> Result<Self, RingError>
pub const fn is_pow2(value: u64) -> bool
pub fn ring_inv(&self) -> bool
pub fn plan(capacity: u64, c: Counters, payload_bytes: usize, has_tag: bool) -> Result<Option<Reservation>, RingError>
pub fn reserve(&self, payload_bytes: usize, has_tag: bool) -> Result<Option<Reservation>, RingError>
pub fn commit(&mut self, res: Reservation) -> Result<u64, RingError>
pub fn push(&mut self, payload_bytes: usize, has_tag: bool) -> Result<Option<Reservation>, RingError>
pub fn pop(&mut self, record_total: u64, seq: u64, epoch: u64) -> Result<CommitRecord, RingError>
pub fn pop_lease(&mut self, record_total: u64, seq: u64, epoch: u64) -> Result<CommitRecord, RingError>
pub fn release(&mut self, lease_epoch: u64, end_cursor: u64, next_seq: u64) -> Result<(), RingError>
pub fn recover(&mut self, durable_cursor: u64, durable_seq: u64, durable_epoch: u64) -> Result<(), RingError>
pub fn is_slot_disjoint(prod_start: u64, prod_len: u64, cons_start: u64, cons_len: u64) -> bool
pub fn advance_prod_epoch(&mut self) -> Result<u64, RingError>
pub fn advance_cons_epoch(&mut self) -> Result<u64, RingError>
pub fn retire(&mut self, epoch: u64) -> Result<u64, RingError>
pub fn check_pin_conservation(&self) -> Result<(), RingError>

// capability_lattice
pub fn meet(left: &CapSet, right: &CapSet) -> CapSet
pub fn join(left: &CapSet, right: &CapSet) -> CapSet
pub fn derive(current: &CapSet, restriction: &CapSet) -> CapSet
pub fn grantable(principal: &Principal, requested: &CapSet) -> CapSet
// CapSet
pub fn attenuate(&mut self, restriction: &Self)
// DelegationTree
pub fn grant_root(&mut self, principal: Principal, requested: &CapSet) -> Result<GrantId, CapError>
pub fn delegate(&mut self, parent: GrantId, principal: Principal, requested: &CapSet) -> Result<GrantId, CapError>
pub fn revoke(&mut self, root: GrantId) -> Result<usize, CapError>
pub fn is_valid(&self, id: GrantId) -> bool

// escrow_ledger::EscrowLedger
pub fn mint(&mut self, token_id: u64, approved_hash: CardHash) -> Result<EscrowToken, EscrowError>
pub fn mint_at_level(&mut self, token_id: u64, approved_hash: CardHash, minimum_level: EvidenceLevel) -> Result<EscrowToken, EscrowError>
pub fn apply(&mut self, token_id: u64, event: EscrowEvent) -> Result<EscrowState, EscrowError>
pub fn forfeit(&mut self, token_id: u64) -> Result<EscrowState, EscrowError>
pub fn forfeit_interrupted(&mut self) -> Result<u64, EscrowError>
pub fn release_at_level(&mut self, token_id: u64, level: EvidenceLevel, evidence: EvidenceLevel, card_hash: CardHash) -> Result<EscrowState, EscrowError>
pub fn conserved(&self) -> bool

// wire_bounds
pub fn crc32c(data: &[u8]) -> u32
pub fn mask_crc32c(c: u32) -> u32
pub fn verify_seal(hdr: &WireHeader, payload: &[u8], xm: u64, vc: u64) -> bool
pub fn decode_header(bytes: &[u8]) -> Result<WireHeader, WireError>
pub fn serialize_record(record: &WireRecord) -> Result<Vec<u8>, WireError>
pub fn parse_record(bytes: &[u8]) -> Result<(WireRecord, usize), WireError>
```

The Kani harnesses call `csl-ffi-kani` directly.

```rust
// shm_view
pub fn snapshot_with<F: FnOnce(&mut [u8])>(shm: &mut [u8], peer_write: F) -> Vec<u8>
pub fn split(buf: &mut [u8], mid: usize) -> Result<(&mut [u8], &mut [u8]), ShmError>
pub fn view_mut(buf: &mut [u8], off: usize, len: usize) -> Result<&mut [u8], ShmError>
pub fn bounds_check(off: u64, len: u64, map_len: usize) -> Option<usize>
// GuardedBuf
pub fn new(len: usize, cap: usize) -> Result<Self, ShmError>
pub const fn len(&self) -> usize
pub fn write_from_slice(&mut self, off: usize, src: &[u8]) -> Result<(), ShmError>
pub fn copy_to_vec(&self) -> Result<Vec<u8>, ShmError>
// frame_codec
pub fn validate(snap: &[u8]) -> Result<RingRecordHeader, CodecError>
pub fn crc_ok(snap: &[u8]) -> bool
pub fn parse_ring_record_header(buf: &[u8]) -> Result<RingRecordHeader, CodecError>
pub fn decode(buf: &[u8]) -> Result<DecodedFrame<'_>, CodecError>
// lz4_bounded
pub fn decompress_into(src: &[u8], out: &mut [u8], expected_len: usize, max_out: usize) -> Result<usize, Lz4Error>
```

## Tier 0 Python contracts

Paths are relative to `core/recursion_core`. The trace observes ring publication,
slab reclamation and consume-once replay decisions.

```python
# plugin_host/shm_ring.py
def crc32c(data, crc=0):
def crc32c_masked(data):
# ShmRing
def create(cls, buf, *, data_len=MIN_DATA_LEN, ring_id=None, epoch_base=1, mac_key=None, role="both", descriptor=None, seal_checker=None):
def attach(cls, buf, *, mac_key=None, role="consumer", descriptor=None, seal_checker=None):
def push(self, kind, payload, *, commit_tuple=None) -> int | None:
def pop(self, *, commit_tuple=None) -> RingRecord | None:
def pop_lease(self, *, commit_tuple=None) -> RingLease | None:
def _release(self, lease):
def advance_prod_epoch(self) -> int:
def advance_cons_epoch(self) -> int:
def retire(self, epoch: int) -> int:
def check_pin_conservation(self):

# plugin_host/ring_lease.py
# LeasedRing
def put(self, payload, *, wait=None) -> int:
def put_staged(self, chunks, *, wait=None) -> int:
def lease(self, *, wait=None) -> Lease:
def release(self, lease) -> None:
def sealed(self, seq) -> bool:
# SlabPool
def __init__(self, slot_count, slot_size) -> None:
def alloc(self) -> tuple:
def view(self, slot_id, generation) -> memoryview:
def slot_epoch(self, slot_id) -> int:
def pin(self, slot_id, generation) -> int:
def unpin(self, slot_id, generation) -> int:
def advance_epoch(self) -> int:
def retire(self, epoch: int) -> bool:
def reclaim(self, slot_id, generation, *, retire_epoch: int | None = None) -> None:

# workspace/replay.py
def verify_tbw1_chain(frames: Sequence[bytes]) -> list[dict]:
def compute_verdict_binding_digest(workspace_tree_oid: str, check_spec_oid: str, epoch_id: int, *, oid_format: str = "sha256") -> str:
def classify_terminal_status(exit_code: int, terminal_event_seen: bool, *, strict: bool = False) -> str:
# ConsumeOnceResumeGate
def consume(self, token: ResumeToken, *, workspace_tree_oid: str, check_spec_oid: str, min_epoch_id: int = 0) -> ResumeToken:
```
