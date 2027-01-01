# Optional Rust Micro-Kernel (`native/`)

Recursion separates its pure-Python core from its optional Rust accelerator:

- **`csl-recursion` (`v0.1.0b1`, pure Python):** zero-dependency core package
  (`dependencies = []` in the root `pyproject.toml`). JCS, deterministic CBOR,
  BLAKE3 (including keyed, derive-key and XOF modes), Bao/IBLT, the RSL fence,
  masked Castagnoli CRC32C, bounded LZ4 and the unkeyed shared-memory ring
  have Python implementations. Signature checks still require a backend.
  `ed25519_verify_strict` uses the optional `cryptography` package and
  `mldsa65_verify` requires a post-quantum signature backend.
- **`csl-recursion-native` (`native/pyproject.toml`, optional companion):**
  PyO3 native wheel accelerating byte-level cryptographic, canonical encoding,
  and shared-memory ring hot paths. Companion native wheels are planned as a
  separate beta package and are not bundled in the pure-Python `v0.1.0b1` wheel.

## Workspace Crates

Workspace manifest: `native/Cargo.toml` (Rust edition 2021, MSRV `1.85`,
`panic = "unwind"`, `overflow-checks = true`, `lto = "fat"`).

| Crate | Path | Responsibility |
|---|---|---|
| `csl-crypto-jcs` | `native/crates/csl-crypto-jcs/` | Strict RFC 8785 JCS (`jcs.rs`), canonical CBOR (`cbor.rs`), BLAKE3 and masked Castagnoli CRC32C (`blake3_crc32c.rs`), strict Ed25519 and ML-DSA-65 verification (`ed25519_strict.rs`), Bao/IBLT sync primitives (`bao_iblt.rs`), and DSSE quorum verification (`dsse_multisig.rs`). |
| `csl-ffi-kani` | `native/crates/csl-ffi-kani/` | Shared-memory slice views (`shm_view.rs`), panic-free frame header decoding (`frame_codec.rs`), and bounded LZ4 compression/decompression (`lz4_bounded.rs`). Checked directly by Kani harnesses and Miri Tree Borrows tests in `verification/kani/`. |
| `csl-ring-verus` | `native/crates/csl-ring-verus/` | Verus-free Rust models for lock-free SPSC ring cursor bounds (`ring_state.rs`), capability attenuation lattice (`capability_lattice.rs`), escrow conservation ledger (`escrow_ledger.rs`), and wire record bounds (`wire_bounds.rs`), linked against Verus model proofs and executable refinement tests in `verification/verus/`; plus `rsl_fence.rs`, which holds an inline `cfg(verus_keep_ghost)` Verus proof block (`vstd`) alongside a separate compiled `cfg(not(verus_keep_ghost)) mod runtime` checked by `.github/workflows/wave3b-w32c-mesh.yml`. |
| `csl-recursion-native` | `native/crates/csl-recursion-native/` | PyO3 extension (`#[pymodule(gil_used = false)]`, module `csl_recursion_native`) exposing `NativeSpscRing`, `NativeLease`, JCS/CBOR codecs, strict Ed25519/ML-DSA-65, BLAKE3, Bao/IBLT, Merkle, RSL, masked CRC32C, and bounded LZ4, with a POSIX fork-poison guard (`alloc_guard.rs`) and `BUILD_TAG` / version metadata. |

Honest binding note: `csl-recursion-native/src/py_ring.rs` imports `Counters`,
`RingState`, and `KIND_PAD` from `csl-ring-verus`, and `csl-recursion-native/src/lib.rs`
maps `RingError` into Python contract errors. Production escrow accounting runs
in Python (`core/recursion_core/`), while `escrow_ledger.rs`,
`capability_lattice.rs`, `wire_bounds.rs`, and `rsl_fence.rs` are maintained in
lockstep with their respective verification suites.

Supporting workspace directories:

- `native/benches_gungraun/`: deterministic Callgrind instruction-count benchmarks.
- `native/fuzz/`: libFuzzer targets for Ed25519, JCS parity, bounded LZ4, and
  ring frames (`exclude = ["fuzz"]` in `native/Cargo.toml`).
- `native/deny.toml`: `cargo-deny` licence and dependency policy.

## Runtime Selection and Fallback (`RECURSION_NATIVE`)

Native probing lives in `core/recursion_core/_native.py` and admission lives in
`core/recursion_core/plugin_security/_native_dispatch.py`:

- `RECURSION_NATIVE=0`: skips native import completely and stays on pure Python
  (`MODE_PY`).
- `RECURSION_NATIVE=auto` (or unset, default): probes `csl_recursion_native`,
  verifies exact interpreter `BUILD_TAG` (`cp312`, `cp313`, `cp314`, or
  `cp314t`), version parity with `csl-recursion`, fork-poison status, and
  free-threaded GIL status, then uses native acceleration (`MODE_NATIVE_ACCEL`)
  or falls back cleanly to `MODE_PY` if the companion wheel is absent or
  mismatched.
- `RECURSION_NATIVE=1`: strict native mode (`MODE_NATIVE_STRICT`), raising
  `NativeDispatchError` (`E_NATIVE_UNAVAILABLE`, `E_NATIVE_VERSION_SKEW`,
  `E_NATIVE_FORK_POISONED`, or `E_FT_GIL_REENABLED`) instead of falling back.
- `RECURSION_NATIVE_SHADOW=1`: runs differential shadow comparisons against the
  pure-Python reference oracle and disables native dispatch on any divergence
  (`E_NATIVE_SHADOW_DIVERGENCE`).

### Value types at the wheel boundary

Use `_native_dispatch.impl(name)` for either backend. The wheel exports the
same functions directly. `cbor_canonicalize(obj)` encodes null, booleans,
safe integers, Unicode text, lists, tuples and string-keyed dicts. It sorts
map keys by their encoded CBOR bytes and rejects floats and lone surrogates.

The mesh functions take plain values so the companion can run independently.
Sequences may be lists or tuples. Results use tuples and exact `bytes` digests.

- `bao_create_outboard(data)` returns `(root, outboard)`. The range functions
  `bao_encode_range` and `bao_verify_range` use half-open byte ranges within
  a payload of at most 1 MiB.
- `iblt_encode(keys, symbol_count=24)` returns rows of
  `(count, key_xor, hash_xor)`. `iblt_decode(local_sketch, peer_sketch)`
  returns `(local_only, peer_only)`. Inventories and sketches are bounded
  at 65,536 items. Verify reconciliation hints against authenticated roots.
- `merkle_root_keys` returns a digest. `merkle_walk_diff` returns
  `((local_only, peer_only), local_root, peer_root)`.
- `rsl_entry_digest`, `rsl_fence_check` and `rsl_verify_chain` take entries in
  `(seq, epoch, ref_name_hash, target_oid, prev_digest)` order. Chain inputs
  are bounded to 1 MiB of 112-byte entries. Each operation returns the final
  entry digest.

## Building Locally (`CSL_BUILD_TAG` and `CARGO_TARGET_DIR`)

`native/crates/csl-recursion-native/src/lib.rs` requires a compile-time
`CSL_BUILD_TAG` environment variable matching one of the four supported tags
(`cp312`, `cp313`, `cp314`, or `cp314t`) and enforces free-threaded ABI
agreement at compile time (`FREE_THREADED_ABI == matches!(BUILD_TAG.as_bytes(),
[.., b't'])` against the compiled PyO3 `PyObject` / `Py_GIL_DISABLED` layout).
At runtime, `core/recursion_core/_native.py` (`probe()`) checks
`RECURSION_NATIVE=0`, importability, and exact `BUILD_TAG == build_tag()`, while
`core/recursion_core/plugin_security/_native_dispatch.py` enforces package
version parity (`NATIVE_VERSION`), fork-poison state, and runtime GIL status
before admitting the native module.

Always set `CARGO_TARGET_DIR` outside the repository checkout: `native/target/`
is intentionally not ignored in `.gitignore`, and CI fails if a `target/`
directory exists inside the tree. On Windows PowerShell, set the environment
variables before invoking `cargo` or `maturin`, matching `CSL_BUILD_TAG` to your
target interpreter (`cp312`, `cp313`, `cp314`, or `cp314t`; for example, when
building for free-threaded Python 3.14t:
`$env:CARGO_TARGET_DIR = "$env:TEMP\csl-native-target"` and
`$env:CSL_BUILD_TAG = "cp314t"`).

Rust workspace tests (excluding the PyO3 extension crate, matching CI):

```bash
CARGO_TARGET_DIR=/tmp/csl-native-target CSL_BUILD_TAG=cp314 \
  cargo test --locked --manifest-path native/Cargo.toml \
  --workspace --exclude csl-recursion-native
```

Clippy across all workspace targets (matching CI):

```bash
CARGO_TARGET_DIR=/tmp/csl-native-target CSL_BUILD_TAG=cp314 \
  cargo clippy --locked --manifest-path native/Cargo.toml \
  --workspace --all-targets \
  --features csl-recursion-native/extension-module -- -D warnings
```

Companion wheel build with `maturin` (`maturin>=1.9,<2.0`):

```bash
CARGO_TARGET_DIR=/tmp/csl-native-target CSL_BUILD_TAG=cp314t \
  maturin build --release --locked \
  --manifest-path native/crates/csl-recursion-native/Cargo.toml \
  --interpreter python3.14t --out /tmp/csl-native-wheels
```

Also run `python -X utf8 -B -m unittest discover -s tests/native_parity` after
any change touching `native/`.
