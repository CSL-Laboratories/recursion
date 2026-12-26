"""Core immutable data models and constants for the workspace causal flight recorder.

Python standard library only; pure 7-bit ASCII, zero external dependencies.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
from collections.abc import Mapping
from dataclasses import dataclass, field, replace
from typing import NamedTuple

from recursion_core.vfs import names as vfs_names
from recursion_core.vfs import ops as vfs_ops
from recursion_core.vfs.capture import BlobRef, make_blob
from recursion_core.vfs.overlay import Head, Mount, VfsError, View, WHITEOUT, avl_items

__all__ = [
    "AmbientBoundary", "BUNDLE_SCHEMA", "BoundarySnapshot", "DEFAULT_MAX_DWPD",
    "DEFAULT_MAX_RAM_BYTES", "DEFAULT_MAX_SSD_BYTES_PER_DAY", "DEFAULT_SSD_CAPACITY_BYTES",
    "EvidenceProvenance", "FlightBundle", "MAX_ALLOWED_DWPD", "PromotionPolicy",
    "PromotionReceipt", "RamBudgetExceeded", "RecorderStats", "ToolStep",
    "boundary_maps_ram_bytes", "canonical_json", "check_partial_write_conflicts",
    "clone_json_value", "emptied_ancestor_dir_listings", "failed_vfs_prerequisite_paths",
    "has_uncaptured_search_scope", "is_dir_listed_file", "overlay_partial_dir_listing",
    "partial_dir_absent_at_t0", "preview_patch_files", "scanned_search_paths",
]

BUNDLE_SCHEMA = "causal_flight_bundle.v1"
DEFAULT_MAX_RAM_BYTES = 32 * 1024 * 1024
DEFAULT_SSD_CAPACITY_BYTES = 512 * 1024 * 1024 * 1024
MAX_ALLOWED_DWPD = 0.01
DEFAULT_MAX_DWPD = 0.005
DEFAULT_MAX_SSD_BYTES_PER_DAY = 256 * 1024 * 1024  # 0.000488 DWPD on 512 GiB SSD
_SECRET_KEY_TOKENS = (
    "TOKEN", "SECRET", "KEY", "PASSWORD", "PASSWD", "CREDENTIAL", "AUTH", "PRIVATE",
    "SIGNING", "DATABASE_URL", "DB_URL", "PGPASS", "BEARER", "CONNECTION_STRING",
    "CONN_STR", "SESSION_ID", "COOKIE", "JWT",
)
_SECRET_KEY_WORDS = frozenset({
    "KEY", "AUTH", "DSN", "COOKIE", "PAT", "JWT", "CERT", "APIKEY", "PASS",
})
# Split at the first colon only. Further colons belong to the password.
_URL_CRED_RE = re.compile(r"://[^/\s:@]*:[^/\s@]+@")
_SECRET_HEADER_RE = re.compile(
    r"(?im)^[ \t]*(?:(?:(?:proxy-)?authorization[ \t]*:[ \t]*)?(?:bearer|basic)[ \t]+\S+"
    r"|(?:set-)?cookie[ \t]*:[ \t]*\S+)"
)
_BEARER_START_RE = re.compile(r"(?i)(?:bearer|basic)\s+\S")
_INLINE_BEARER_RE = re.compile(r"(?i)bearer(?=[ \t]++[A-Za-z0-9._~+/=-]{6})")
_INLINE_TOKEN_RE = re.compile(r"(?i)token=(?=[^\s&;]{3})")
_API_TOKEN_RE = re.compile(r"(?:sk_(?:live|test)_|npm_)[A-Za-z0-9]{8,}")
_PRIVATE_KEY_RE = re.compile(r"-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?-----")
# Share the literal prefixes between the quick substring check and the full pattern.
_TOKEN_FORMS = (
    ("sk-", r"(?:(?:ant|proj)-[A-Za-z0-9_-]{8,}|[A-Za-z0-9_-]{16,})"),
    ("gh", r"[pousr]_[A-Za-z0-9]{16,}"),
    ("github_", r"pat_[A-Za-z0-9_]{16,}"),
    ("AKIA", r"[0-9A-Z]{16}"), ("ASIA", r"[0-9A-Z]{16}"),
    ("AI" + "za", r"[0-9A-Za-z_-]{20,}"),
    ("xox", r"[baprs]-[A-Za-z0-9-]{10,}"),
    ("glpat", r"-[A-Za-z0-9_-]{12,}"),
    ("hf_", r"[A-Za-z0-9]{16,}"),
    ("eyJ", r"[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"),
)
_SECRET_VALUE_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(?:" + "|".join(re.escape(p) + suffix for p, suffix in _TOKEN_FORMS) + ")"
)
_QUERY_SECRET_RE = re.compile(
    r"(?i)[?&#](?:api_?key|access_?token|refresh_?token|id_?token|auth_?token|token|secret|password|passwd|client_secret)=[^&#\s]+"
)


class RamBudgetExceeded(RuntimeError):
    """Raised when an active recording session exceeds ``max_ram_bytes``."""


_CANONICAL_ENCODE = json.JSONEncoder(
    sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False,
).encode


def canonical_json(obj) -> str:
    return _CANONICAL_ENCODE(obj)


_JSON_SCALARS = (str, int, bool, type(None))


def clone_json_value(obj, _depth: int = 0):
    """Fast deep-copy and JSON-compliance check equivalent to ``json.loads(canonical_json(obj))``."""
    t = type(obj)
    if t in _JSON_SCALARS:
        return obj
    if t is float:
        if math.isfinite(obj):
            return obj
        raise ValueError("Out of range float values are not JSON compliant")
    if _depth > 32:
        return json.loads(_CANONICAL_ENCODE(obj))
    if t is dict or isinstance(obj, Mapping):
        out = {}
        for k, v in obj.items():
            if type(k) is not str:
                return json.loads(_CANONICAL_ENCODE(dict(obj)))
            vt = type(v)
            if vt in _JSON_SCALARS:
                out[k] = v
            elif vt is float and math.isfinite(v):
                out[k] = v
            else:
                out[k] = clone_json_value(v, _depth + 1)
        return out
    if t is list or t is tuple:
        return [
            item if type(item) in _JSON_SCALARS else clone_json_value(item, _depth + 1)
            for item in obj
        ]
    return json.loads(_CANONICAL_ENCODE(obj))


def _is_secret_env_key(key: str) -> bool:
    upper = key.upper()
    if any(tok in upper for tok in _SECRET_KEY_TOKENS):
        return True
    words = {w for w in re.split(r"[^A-Z0-9]+", upper) if w}
    return bool(words & _SECRET_KEY_WORDS)


def _inline_secret(value: str, pattern: re.Pattern[str], delimiters: str) -> bool:
    # Search by literal prefix. Lookahead leaves later candidates visible.
    for match in pattern.finditer(value):
        pos = match.start()
        if not pos or value[pos - 1].isspace() or value[pos - 1] in delimiters:
            return True
    return False


def is_sensitive_env_entry(key: str, value: str) -> bool:
    """Return True when an ambient env/constraint key or value carries credential material."""
    if _is_secret_env_key(key):
        return True
    value = value.strip()
    if not value:
        return False
    if _BEARER_START_RE.match(value) or ("@" in value and _URL_CRED_RE.search(value)):
        return True
    lower = value.lower()
    if "hooks.slack.com/services/" in lower:
        return True
    if "bearer" in lower and _inline_secret(value, _INLINE_BEARER_RE, ",;:"):
        return True
    # Skip lines before the first possible header. Unicode case folding can change offsets.
    first = 0
    if value.isascii():
        positions = (lower.find(word) for word in ("bearer", "basic", "cookie"))
        first = min((pos for pos in positions if pos >= 0), default=-1)
    if first >= 0 and _SECRET_HEADER_RE.search(value, value.rfind("\n", 0, first) + 1):
        return True
    if "=" in value and (_QUERY_SECRET_RE.search(value) or _inline_secret(value, _INLINE_TOKEN_RE, ",&;?")):
        return True
    if "PRIVATE KEY" in value and _PRIVATE_KEY_RE.search(value):
        return True
    if "_" in value and _API_TOKEN_RE.search(value):
        return True
    return any(prefix in value for prefix, _ in _TOKEN_FORMS) and _SECRET_VALUE_RE.search(value) is not None


@dataclass(frozen=True)
class AmbientBoundary:
    """Explicit non-filesystem boundary state at run start (permissions, flags, env, constraints)."""

    permissions: tuple[str, ...] = ()
    feature_flags: tuple[tuple[str, bool], ...] = ()
    env_boundary: tuple[tuple[str, str], ...] = ()
    target_constraints: tuple[tuple[str, str], ...] = ()

    @classmethod
    def create(cls, *, permissions=(), feature_flags=None, env_boundary=None, target_constraints=None) -> "AmbientBoundary":
        return cls(
            permissions=tuple(sorted({str(p) for p in permissions})),
            feature_flags=tuple(sorted((str(k), bool(v)) for k, v in (feature_flags or {}).items())),
            env_boundary=tuple(sorted((str(k), str(v)) for k, v in (env_boundary or {}).items())),
            target_constraints=tuple(sorted((str(k), str(v)) for k, v in (target_constraints or {}).items())),
        )

    def flags_dict(self) -> dict[str, bool]:
        return dict(self.feature_flags)

    def env_dict(self) -> dict[str, str]:
        return dict(self.env_boundary)

    def constraints_dict(self) -> dict[str, str]:
        return dict(self.target_constraints)

    def with_updates(self, *, permissions=None, feature_flags=None, env_boundary=None, target_constraints=None) -> "AmbientBoundary":
        new_flags = {**self.flags_dict(), **{str(k): bool(v) for k, v in (feature_flags or {}).items()}}
        new_env = {**self.env_dict(), **{str(k): str(v) for k, v in (env_boundary or {}).items()}}
        new_cons = {**self.constraints_dict(), **{str(k): str(v) for k, v in (target_constraints or {}).items()}}
        return AmbientBoundary.create(
            permissions=self.permissions if permissions is None else permissions,
            feature_flags=new_flags,
            env_boundary=new_env,
            target_constraints=new_cons,
        )

    def to_dict(self, *, redact_env_secrets: bool = False) -> dict:
        def entries(pairs):
            if not redact_env_secrets:
                return dict(pairs)
            return {k: "<redacted>" if is_sensitive_env_entry(k, v) else v for k, v in pairs}

        return {
            "permissions": list(self.permissions),
            "feature_flags": dict(self.feature_flags),
            "env_boundary": entries(self.env_boundary),
            "target_constraints": entries(self.target_constraints),
        }

    def digest(self) -> str:
        return hashlib.sha256(canonical_json(self.to_dict(redact_env_secrets=False)).encode("ascii")).hexdigest()


class ToolStep(NamedTuple):
    """One recorded tool or nested subagent step with zero truncation and full byte accounting."""

    step_index: int
    turn_id: str
    tool: str
    path: str | None
    args: dict
    output: str
    exit_code: int = 0
    span_id: str = "span-root"
    parent_span_id: str | None = None
    pre_blob_sha256: str | None = None
    post_blob_sha256: str | None = None

    @property
    def output_digest(self) -> str:
        return hashlib.sha256(self.output.encode("utf-8")).hexdigest()

    def approx_bytes(self) -> int:
        args_len = len(canonical_json(self.args))
        out_len = len(self.output) if self.output.isascii() else len(self.output.encode("utf-8"))
        meta_len = (len(self.tool) + len(self.turn_id) + len(self.path or "")
                    + len(self.span_id) + len(self.parent_span_id or ""))
        return args_len + out_len + meta_len + 128

    def to_turn_payload(self, run_id: str) -> dict:
        """Strict TBW1 payload (keys match ``[a-z][a-z0-9_]{0,31}``; large strings become SHA-256 blobs)."""
        return {
            "run_id": run_id,
            "step_index": self.step_index,
            "tool": self.tool,
            "path": self.path or "",
            "args_json": canonical_json(self.args),
            "output": self.output,
            "output_sha256": self.output_digest,
            "exit_code": self.exit_code,
            "span_id": self.span_id,
            "parent_span_id": self.parent_span_id or "",
            "pre_sha256": self.pre_blob_sha256 or "",
            "post_sha256": self.post_blob_sha256 or "",
        }

    def to_dict(self) -> dict:
        out = self._asdict()
        out["args"] = clone_json_value(self.args)
        out["output_digest"] = self.output_digest
        return out


class BoundarySnapshot(NamedTuple):
    """Lazy O(|ReadSet| + |WriteSet|) boundary state for one causal run."""

    pre_state_hash: str
    post_state_hash: str
    boundary_pre_hash: str
    boundary_post_hash: str
    pre_generation: int
    post_generation: int
    total_workspace_files: int
    read_set: tuple[str, ...]
    write_set: tuple[str, ...]
    read_pre_values: dict[str, str | None]
    write_pre_values: dict[str, str | None]
    write_post_values: dict[str, str | None]
    content_blobs: dict[str, bytes]
    dir_listings: tuple[tuple[str, tuple[tuple[str, str], ...]], ...] = ()

    @property
    def touched_paths(self) -> tuple[str, ...]:
        return tuple(sorted(set(self.read_set) | set(self.write_set)))

    @property
    def captured_blob_bytes(self) -> int:
        return sum(len(data) for data in self.content_blobs.values())

    def dir_listings_dict(self) -> dict[str, tuple[tuple[str, str], ...]]:
        return dict(self.dir_listings)

    def modified_paths(self) -> tuple[str, ...]:
        return tuple(sorted(p for p in self.write_set if self.write_pre_values.get(p) != self.write_post_values.get(p)))


def boundary_maps_ram_bytes(read_set, write_set, read_pre_values: dict, write_pre_values: dict,
                            write_post_values: dict, dir_listings) -> int:
    """Canonical RAM byte accounting for all touched-set and directory-listing boundary maps."""
    if not dir_listings:
        dl_len = 2
    else:
        dl_obj = ({d: [[n, k] for n, k in ents] for d, ents in sorted(dir_listings.items())}
                  if isinstance(dir_listings, dict)
                  else {d: [[n, k] for n, k in ents] for d, ents in dir_listings})
        dl_len = len(canonical_json(dl_obj))
    return (
        (len(canonical_json(sorted(read_set))) if read_set else 2)
        + (len(canonical_json(sorted(write_set))) if write_set else 2)
        + (len(canonical_json(read_pre_values)) if read_pre_values else 2)
        + (len(canonical_json(write_pre_values)) if write_pre_values else 2)
        + (len(canonical_json(write_post_values)) if write_post_values else 2)
        + dl_len
    )


@dataclass(frozen=True)
class EvidenceProvenance:
    """Captured evidence provenance carried from a partial source bundle across detached replay."""

    known_contents: tuple[tuple[str, str], ...] = ()
    known_absent: tuple[str, ...] = ()
    known_dirs: tuple[tuple[str, tuple[tuple[str, str], ...]], ...] = ()
    known_blobs: tuple[tuple[str, bytes], ...] = ()

    def approx_bytes(self, exclude_shas=()) -> int:
        meta = canonical_json({
            "known_contents": [[p, s] for p, s in self.known_contents],
            "known_absent": list(self.known_absent),
            "known_dirs": {d: [[n, k] for n, k in ents] for d, ents in self.known_dirs},
        })
        return len(meta) + sum(len(raw) for sha, raw in self.known_blobs if sha not in exclude_shas)


@dataclass(frozen=True)
class FlightBundle:
    """Complete causal flight-recorder bundle for one run."""

    schema: str
    run_id: str
    outcome: str
    hard_task: bool
    ambient_boundary: AmbientBoundary
    boundary: BoundarySnapshot
    steps: tuple[ToolStep, ...]
    assistant_claim: str = ""
    cot_trace: str = ""
    t0_mount: Mount | None = field(default=None, repr=False, compare=False)
    t0_head: Head | None = field(default=None, repr=False, compare=False)
    post_head: Head | None = field(default=None, repr=False, compare=False)
    persisted_turn_seqs: tuple[int, ...] = ()
    partial_workspace: bool = False
    evidence_provenance: EvidenceProvenance | None = field(default=None, repr=False, compare=False)

    def approx_ram_bytes(self) -> int:
        b = self.boundary
        steps_bytes = sum(s.approx_bytes() for s in self.steps)
        claim_len = len(self.assistant_claim) if self.assistant_claim.isascii() else len(self.assistant_claim.encode("utf-8"))
        cot_len = len(self.cot_trace) if self.cot_trace.isascii() else len(self.cot_trace.encode("utf-8"))
        amb_bytes = len(canonical_json(self.ambient_boundary.to_dict()))
        maps_bytes = boundary_maps_ram_bytes(
            b.read_set, b.write_set, b.read_pre_values, b.write_pre_values, b.write_post_values, b.dir_listings,
        )
        prov_bytes = (self.evidence_provenance.approx_bytes(exclude_shas=b.content_blobs)
                      if self.evidence_provenance is not None else 0)
        return max(b.captured_blob_bytes + claim_len + cot_len + steps_bytes + amb_bytes + maps_bytes + prov_bytes, 256)

    def t0_view(self) -> View | None:
        return None if (self.t0_mount is None or self.t0_head is None) else View(self.t0_mount.base, self.t0_head)

    def post_view(self) -> View | None:
        return None if (self.t0_mount is None or self.post_head is None) else View(self.t0_mount.base, self.post_head)

    def with_persisted_seqs(self, seqs: tuple[int, ...]) -> "FlightBundle":
        return replace(self, persisted_turn_seqs=tuple(seqs))


@dataclass(frozen=True)
class PromotionPolicy:
    """Stratified promotion policy: 100% fails, 100% fail-to-recover, 5%-10% hard passes."""

    promote_failed: bool = True
    promote_fail_to_recover: bool = True
    hard_pass_sample_rate: float = 0.08
    salt: str = "recursion.causal_flight.v1"

    def __post_init__(self) -> None:
        r = self.hard_pass_sample_rate
        if not isinstance(r, (int, float)) or isinstance(r, bool) or not 0.0 <= float(r) <= 1.0:
            raise ValueError("hard_pass_sample_rate must be a float in [0.0, 1.0]")

    def sample_bucket(self, run_id: str) -> float:
        return int.from_bytes(hashlib.sha256(f"{self.salt}:{run_id}".encode("utf-8")).digest()[:8], "big") / float(1 << 64)

    def decide(self, bundle: FlightBundle) -> tuple[bool, str]:
        if bundle.outcome == "fail":
            return (True, "failed_run_100pct") if self.promote_failed else (False, "failed_policy_off")
        if bundle.outcome == "fail_to_recover":
            return (True, "fail_to_recover_100pct") if self.promote_fail_to_recover else (False, "recover_policy_off")
        if bundle.hard_task:
            picked = self.sample_bucket(bundle.run_id) < float(self.hard_pass_sample_rate)
            return (True, "hard_pass_sampled") if picked else (False, "hard_pass_not_sampled")
        return False, "trivial_pass_dropped"


class PromotionReceipt(NamedTuple):
    """Result of submitting a completed run to ``CausalFlightRecorder``."""

    run_id: str
    outcome: str
    promoted: bool
    reason: str
    ssd_bytes_written: int
    turn_seqs: tuple[int, ...]
    ram_evicted: int
    zdr_local_only: bool = True


class RecorderStats(NamedTuple):
    """Snapshot of recorder RAM ring, promotion, and SSD write-budget telemetry."""

    ram_entries: int
    ram_bytes_used: int
    max_ram_bytes: int
    ram_evicted_count: int
    trivial_dropped_count: int
    promoted_count: int
    ssd_bytes_written_today: int
    max_ssd_bytes_per_day: int
    ssd_budget_deferred_count: int
    dwpd_ceiling: float
    dwpd_used_today: float


def preview_patch_files(view: View, patch_text: str) -> tuple[list[str], list[tuple[str, BlobRef | None]]]:
    """Dry-run ``patch_text`` against ``view`` in memory to compute exact post-patch image blobs."""
    parsed = vfs_ops.parse_patch(patch_text)
    touched: list[str] = []
    post_items: list[tuple[str, BlobRef | None]] = []
    for old_name, new_name, hunks in parsed:
        name = new_name if new_name is not None else old_name
        if name is None:
            continue
        touched.append(name)
        cur = view.lookup(name)
        data: bytes | None = (b"" if cur is None else None) if old_name is None else (cur.data if cur is not None else None)
        if data is None:
            post_items.append((name, None))
            continue
        lines = data.splitlines(keepends=True)
        out: list[bytes] = []
        upto = 0
        valid = True
        for hunk in hunks:
            start = hunk.old_start if hunk.old_count == 0 else hunk.old_start - 1
            if start < upto or start + hunk.old_count > len(lines) or tuple(lines[start:start + hunk.old_count]) != hunk.old:
                valid = False
                break
            out.extend(lines[upto:start])
            out.extend(hunk.new)
            upto = start + hunk.old_count
        if not valid or new_name is None:
            post_items.append((name, None))
        else:
            out.extend(lines[upto:])
            post_items.append((name, make_blob(b"".join(out))))
    return touched, post_items


def is_dir_listed_file(canon: str, partial_dir_listings: dict[str, tuple[tuple[str, str], ...]]) -> bool:
    """Return True if ``canon`` appears as a ``'file'`` in its parent's captured ``dir_listings``."""
    parts = canon.lstrip("/").split("/")
    parent = "/" if len(parts) <= 1 else "/" + "/".join(parts[:-1])
    leaf = parts[-1]
    entries = partial_dir_listings.get(parent)
    return entries is not None and any(n == leaf and k == "file" for n, k in entries)


_VFS_PREREQ_TOOLS = frozenset({"vfs.cat", "vfs.ls", "vfs.search", "vfs.write", "vfs.delete", "vfs.apply_patch"})


def _safe_canon(raw) -> str | None:
    if not isinstance(raw, str) or not raw:
        return None
    try:
        return vfs_names.canonical(raw)
    except ValueError:
        return None


def _patch_candidate_paths(patch_text: str) -> list[str]:
    paths: list[str] = []
    try:
        for old_name, new_name, _hunks in vfs_ops.parse_patch(patch_text):
            target = new_name if new_name is not None else old_name
            if target:
                paths.append(target)
        return paths
    except VfsError:
        pass
    for line in patch_text.splitlines():
        if line.startswith(("--- ", "+++ ")):
            raw = line[4:].split("\t", 1)[0].strip()
            if raw == "/dev/null":
                continue
            if raw.startswith(("a/", "b/")):
                raw = "/" + raw[2:]
            canon = _safe_canon(raw)
            if canon is not None:
                paths.append(canon)
    return paths


def _witness_for_path(t0_view: View, live_view: View, target: str) -> str | None:
    if t0_view.lookup(target) is not None:
        return target
    for name, _ in live_view.iter_files(target):
        if t0_view.lookup(name) is not None:
            return name
    first = next(t0_view.iter_files(target), None)
    return first[0] if first is not None else None


def _case_conflict_peers(t0_view: View, live_view: View, cand: str) -> list[str]:
    parts = cand.lstrip("/").split("/")
    probes = ["/" + "/".join(parts[:depth]) for depth in range(1, len(parts) + 1)]
    probe_lower = {p.lower(): p for p in probes}
    peers: list[str] = []
    for p in probes:
        folded = t0_view.base.case_index.get(p.lower())
        if folded is not None and folded != p:
            w = _witness_for_path(t0_view, live_view, folded)
            if w is not None:
                peers.append(w)
    if t0_view.head.root is not None:
        for name, val in avl_items(t0_view.head.root):
            if val is WHITEOUT:
                continue
            n_parts = name.lstrip("/").split("/")
            for depth in range(1, len(n_parts) + 1):
                seg = "/" + "/".join(n_parts[:depth])
                orig = probe_lower.get(seg.lower())
                if orig is not None and seg != orig:
                    peers.append(name)
                    break
    return peers


def _search_budget_prereqs(t0_view: View, live_view: View, cand: str, args: dict, output: str) -> list[str]:
    want_b, want_f = ("byte_budget" in output), ("file_budget" in output)
    probe = not want_b and not want_f
    if probe:
        if any(code in output for code in ("bad_pattern", "pattern_too_complex", "bad_bound")):
            return []
        pat = args.get("pattern") if isinstance(args, dict) else None
        if isinstance(pat, str):
            try:
                vfs_ops.compile_pattern(pat)
            except VfsError:
                return []
    out: list[str] = []
    acc = count = 0
    for name, blob in live_view.iter_files(cand):
        count += 1
        acc += blob.size
        if t0_view.lookup(name) is not None:
            out.append(name)
        if (want_f or probe) and count > vfs_ops.SEARCH_MAX_FILES:
            return out
        if (want_b or probe) and acc > vfs_ops.SEARCH_MAX_BYTES:
            return out
    return []


def failed_vfs_prerequisite_paths(t0_view: View, tool: str, path: str | None, args: dict, *,
                                  cur_view: View | None = None, output: str = "") -> tuple[str, ...]:
    """Collect t0 prerequisite paths (targets, blocking ancestors, surviving dir witnesses, case peers, search budgets)."""
    if tool not in _VFS_PREREQ_TOOLS:
        return ()
    live_view = cur_view if cur_view is not None else t0_view
    candidates: list[str] = []
    if tool == "vfs.apply_patch":
        patch_text = args.get("patch") if isinstance(args, dict) else None
        if isinstance(patch_text, str):
            candidates.extend(_patch_candidate_paths(patch_text))
    else:
        raw_target = path if path is not None else (args.get("path") if isinstance(args, dict) else None)
        canon = _safe_canon(raw_target)
        if canon is not None:
            candidates.append(canon)
        if tool == "vfs.search" and isinstance(args, dict):
            pfx = _safe_canon(args.get("prefix"))
            if pfx is not None:
                candidates.append(pfx)
        if tool == "vfs.search" and not candidates:
            candidates.append(vfs_names.ROOT)
    reqs: set[str] = set()
    for cand in dict.fromkeys(candidates):
        if tool == "vfs.search":
            reqs.update(_search_budget_prereqs(t0_view, live_view, cand, args, output))
            if cand == vfs_names.ROOT:
                continue
        if cand == vfs_names.ROOT:
            continue
        reqs.add(cand)
        if t0_view.lookup(cand) is None:
            witness = _witness_for_path(t0_view, live_view, cand)
            if witness is not None:
                reqs.add(witness)
        parts = cand.lstrip("/").split("/")
        for depth in range(1, len(parts)):
            anc = "/" + "/".join(parts[:depth])
            if t0_view.lookup(anc) is not None:
                reqs.add(anc)
        reqs.update(_case_conflict_peers(t0_view, live_view, cand))
    return tuple(sorted(reqs))


def scanned_search_paths(cur_view: View, canon_prefix: str) -> tuple[str, ...]:
    """Return every path scanned by ``vfs_ops.search(cur_view, ..., prefix=canon_prefix)``."""
    if canon_prefix != vfs_names.ROOT and cur_view.lookup(canon_prefix) is not None:
        return (canon_prefix,)
    return tuple(name for name, _ in cur_view.iter_files(canon_prefix))


def has_uncaptured_search_scope(canon_prefix: str, cur_view: View,
                                partial_dir_listings: dict[str, tuple[tuple[str, str], ...]] | None,
                                write_post: dict[str, str | None]) -> bool:
    """Return True if ``partial_dir_listings`` proves uncaptured entries exist under ``canon_prefix``."""
    if partial_dir_listings is None:
        return False
    if (canon_prefix != vfs_names.ROOT and cur_view.lookup(canon_prefix) is None
            and write_post.get(canon_prefix, "UNTOUCHED") is not None
            and is_dir_listed_file(canon_prefix, partial_dir_listings)):
        return True
    pfx = "/" if canon_prefix == "/" else f"{canon_prefix}/"
    for dir_path, entries in partial_dir_listings.items():
        if dir_path != canon_prefix and not dir_path.startswith(pfx):
            continue
        for name, kind in entries:
            child = f"/{name}" if dir_path == "/" else f"{dir_path}/{name}"
            if kind == "file" and cur_view.lookup(child) is None and write_post.get(child, "UNTOUCHED") is not None:
                return True
            if kind == "dir" and child not in partial_dir_listings and next(cur_view.iter_files(child), None) is None:
                return True
    return False


def emptied_ancestor_dir_listings(t0_view: View, cur_view: View, deleted_paths,
                                  existing_dirs: dict[str, tuple[tuple[str, str], ...]], *,
                                  live_paths=()) -> dict[str, tuple[tuple[str, str], ...]]:
    """Capture t0 listings ONLY for non-root ancestors of ``deleted_paths`` that become empty post-commit."""
    deleted_set = set(deleted_paths)
    live_set = set(live_paths)
    ancestors: set[str] = set()
    for path in deleted_set:
        parts = path.lstrip("/").split("/")
        for depth in range(1, len(parts)):
            ancestors.add("/" + "/".join(parts[:depth]))
    out: dict[str, tuple[tuple[str, str], ...]] = {}
    for anc in sorted(ancestors):
        if anc in existing_dirs:
            continue
        prefix = f"{anc}/"
        if any(p.startswith(prefix) for p in live_set):
            continue
        if any(name not in deleted_set for name, _ in cur_view.iter_files(anc)):
            continue
        try:
            t0_entries = tuple((str(n), str(k)) for n, k in vfs_ops.ls(t0_view, anc))
        except Exception:
            t0_entries = ()
        if t0_entries:
            out[anc] = t0_entries
    return out


def _dir_is_nonempty(dir_path: str, all_dir_listings: dict[str, tuple[tuple[str, str], ...]],
                     write_post: dict[str, str | None]) -> bool:
    prefix = "/" if dir_path == "/" else f"{dir_path}/"
    if any(p.startswith(prefix) and sha is not None for p, sha in write_post.items()):
        return True
    if dir_path not in all_dir_listings:
        return True
    for name, kind in all_dir_listings[dir_path]:
        child = f"/{name}" if dir_path == "/" else f"{dir_path}/{name}"
        if kind == "file":
            if write_post.get(child, "UNTOUCHED") is not None:
                return True
        elif kind == "dir" and _dir_is_nonempty(child, all_dir_listings, write_post):
            return True
    return False


def check_partial_write_conflicts(
    paths,
    partial_dir_listings: dict[str, tuple[tuple[str, str], ...]],
    write_post: dict[str, str | None],
    deleted_paths=(),
    patch_text: str | None = None,
) -> None:
    """Reject writes onto captured dirs, beneath live files, existing patch creates, or case conflicts."""
    proj_wp = {**write_post, **{p: None for p in deleted_paths}} if deleted_paths else write_post
    live_files: set[str] = set()
    live_dirs: set[str] = set()
    case_map: dict[str, str] = {}
    for dir_path, entries in partial_dir_listings.items():
        for name, kind in entries:
            child = f"/{name}" if dir_path == "/" else f"{dir_path}/{name}"
            if kind == "file" and proj_wp.get(child, "UNTOUCHED") is not None:
                live_files.add(child)
            elif kind == "dir" and _dir_is_nonempty(child, partial_dir_listings, proj_wp):
                live_dirs.add(child)
            else:
                continue
            ancs = vfs_names.ancestors(child)
            live_dirs.update(ancs)
            for spelled in ancs + (child,):
                case_map.setdefault(spelled.lower(), spelled)
    create_set = (
        {new for old, new, _ in vfs_ops.parse_patch(patch_text) if old is None and new is not None}
        if patch_text is not None else ()
    )
    for canon in ((paths,) if isinstance(paths, str) else paths):
        if canon in create_set and canon in live_files:
            raise VfsError("exists", f"{canon} is created by the patch but exists")
        ancs = vfs_names.ancestors(canon)
        for anc in ancs:
            if anc in live_files:
                raise VfsError("not_a_directory", f"{anc} is a file")
        if canon in live_dirs:
            raise VfsError("is_a_directory", f"{canon} is a directory")
        for spelled in ancs + (canon,):
            other = case_map.get(spelled.lower())
            if other is not None and other != spelled:
                raise vfs_names.NameRefused("case_conflict", "%r and %r differ only in case" % (other, spelled))


def partial_dir_absent_at_t0(
    canon: str,
    partial_dir_listings: dict[str, tuple[tuple[str, str], ...]] | None,
    t0_view: View,
    known_absent: frozenset[str] = frozenset(),
) -> bool:
    """Return True if ``canon`` (non-root) is proven to have had no directory entries at t0."""
    if canon == vfs_names.ROOT:
        return False
    pdirs = partial_dir_listings or {}
    for prefix in vfs_names.ancestors(canon) + (canon,):
        parent = vfs_names.parent_of(prefix)
        leaf = prefix.rsplit("/", 1)[-1]
        parent_entries = pdirs.get(parent)
        listed_dir = parent_entries is not None and any(n == leaf and k == "dir" for n, k in parent_entries)
        if parent_entries is not None and not listed_dir:
            return True
        if prefix in known_absent and not listed_dir and prefix not in pdirs and not t0_view.has_files_under(prefix):
            return True
    return False


def overlay_partial_dir_listing(
    canon: str,
    all_dir_listings: dict[str, tuple[tuple[str, str], ...]],
    write_post: dict[str, str | None],
) -> tuple[tuple[str, str], ...]:
    """Overlay live session writes/deletes onto captured partial t0 listings, pruning emptied dirs."""
    merged = dict(all_dir_listings[canon])
    prefix = "/" if canon == "/" else f"{canon}/"
    for path, post_sha in write_post.items():
        if not path.startswith(prefix) or post_sha is not None:
            continue
        head, sep, _ = path[len(prefix):].partition("/")
        if head and not sep and merged.get(head) == "file":
            merged.pop(head, None)
    for path, post_sha in write_post.items():
        if not path.startswith(prefix) or post_sha is None:
            continue
        head, sep, _ = path[len(prefix):].partition("/")
        if head:
            merged[head] = "dir" if sep else "file"
    for head, kind in list(merged.items()):
        if kind == "dir":
            sub_path = f"/{head}" if canon == "/" else f"{canon}/{head}"
            if not _dir_is_nonempty(sub_path, all_dir_listings, write_post):
                merged.pop(head, None)
    return tuple(sorted(merged.items()))
