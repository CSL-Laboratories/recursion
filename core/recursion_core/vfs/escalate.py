"""The ``lazy_vfs.v1`` handoff record, the contract-only WASM adapter and the import of escalation results.

A plan that ``classify`` sends to ``REMOTE_HAND`` or ``OS_SANDBOX`` leaves the fast path with one record.
The schema is closed: a ``dict`` with exactly these keys, each of its exact type.

* ``schema``              ``"lazy_vfs.v1"``;
* ``plan``                the plan, exactly ``classify.PLAN_FIELDS``;
* ``generation``          the branch generation the record was built at (an ``int``, never a ``bool``);
* ``visible_tree_digest`` the SHA-256 (64 lower hex) of the branch's visible tree;
* ``ro_mount_hashes``     ``{canonical mount name: 64 lower hex}``, 1 to 64 read-only mounts;
* ``grants``              the sorted, unique fast-path verbs the escalated code may use;
* ``expected_writes``     the sorted, unique canonical names it may write, each beneath a declared mount
                          (any write needs ``apply_patch`` in ``grants``);
* ``reason``              the reason ``classify`` gives for ``plan``, which must be an escalation;
* ``adapter``             ``remote_hand.v1`` for ``REMOTE_HAND``; for ``OS_SANDBOX``, ``wasm_contract.v1``
                          when the plan's executable is ``wasm`` and ``os_sandbox.v1`` otherwise.

``validate_record`` refuses (``RecordRefused``) a missing or extra key, a wrong type, a malformed hash,
an unknown grant (``network`` among them: ``network_refused``), a non-canonical name and any field that
does not agree with ``classify(plan)``.

``WasmAdapterContract`` is a contract only, until the host crate that runs WASM lands: it runs nothing.
It maps each granted verb to exactly one WASI capability (``WASI_CAPABILITIES``, one to one), admits them
through ``plugin_host.polyglot_abi.admit`` (so the host's reserved names stay refused), refuses
``network`` and every host path or virtual path the record does not declare.

``import_result(mount, parent_branch, result_files)`` lands escalation outputs on a new fork of the
parent; the parent branch is never changed.
"""

from __future__ import annotations

import copy
import itertools
from types import MappingProxyType

import json
import re

from recursion_core.vfs import classify, names
from recursion_core.vfs.overlay import Branch, Mount

SCHEMA = "lazy_vfs.v1"
FIELDS = ("schema", "plan", "generation", "visible_tree_digest", "ro_mount_hashes", "grants", "expected_writes",
          "reason", "adapter")
ADAPTER_WASM = "wasm_contract.v1"
ADAPTER_OS = "os_sandbox.v1"
ADAPTER_REMOTE = "remote_hand.v1"
ADAPTERS = (ADAPTER_WASM, ADAPTER_OS, ADAPTER_REMOTE)
MAX_MOUNTS = 64
MAX_WRITES = 4096
MAX_GENERATION = classify.MAX_INT
MAX_RECORD_BYTES = 1 << 20
WASI_CAPABILITIES = {
    "ls": "wasi.fs_readdir",
    "cat": "wasi.fs_read",
    "stat": "wasi.fs_stat",
    "glob": "wasi.fs_glob",
    "search": "wasi.fs_search",
    "apply_patch": "wasi.fs_write",
}
_HEX = re.compile(r"[0-9a-f]{64}")


class RecordRefused(Exception):
    """A record, an adapter use or an import was refused. ``code`` is one stable word."""

    def __init__(self, code: str, detail: str) -> None:
        super().__init__("%s: %s" % (code, detail))
        self.code = code
        self.detail = detail


def _hex(value, what: str) -> str:
    if type(value) is not str or not _HEX.fullmatch(value):
        raise RecordRefused("bad_hash", "%s is 64 lower-case hex characters" % what)
    return value


def _name(value, what: str) -> str:
    try:
        return names.canonical(value)
    except names.NameRefused as exc:
        raise RecordRefused("bad_name", "%s: %s" % (what, exc.detail)) from None


def _listed(values) -> str:
    """At most eight untrusted names, each bounded and escaped, for a refusal's detail."""
    shown = [names._shown(value) for value in itertools.islice(values, 9)]
    return ", ".join(shown[:8] + ["..."] * (len(shown) > 8))


def _ordered(values, code: str, what: str) -> list:
    """The sorted, unique form of at most ``MAX_WRITES`` given values."""
    try:
        items = list(itertools.islice(values, MAX_WRITES + 1))
        if len(items) <= MAX_WRITES:
            return sorted(set(items))
    except TypeError:
        raise RecordRefused(code, "%s holds names" % what) from None
    raise RecordRefused(code, "%s holds at most %d names" % (what, MAX_WRITES))


def _copied(record):
    """A private copy, so that nothing checked here can change before it is used."""
    try:
        return copy.deepcopy(record)
    except (RecursionError, TypeError):
        raise RecordRefused("bad_record", "a record holds plain values only") from None


def _beneath(name: str, mount: str) -> bool:
    return mount == names.ROOT or name == mount or name.startswith(mount + "/")


def adapter_for(plan) -> str:
    destination, _ = classify.classify(plan)
    if destination == classify.REMOTE_HAND:
        return ADAPTER_REMOTE
    if destination == classify.OS_SANDBOX:
        return ADAPTER_WASM if plan["executable"] == "wasm" else ADAPTER_OS
    raise RecordRefused("not_an_escalation", "%s plans do not escalate" % destination)


def validate_record(record) -> dict:
    """Return ``record`` when it is exactly a ``lazy_vfs.v1`` record; raise ``RecordRefused`` otherwise."""
    if type(record) is not dict:
        raise RecordRefused("bad_record", "a record is a dict")
    extra = [key for key in record if key not in FIELDS]
    if extra:
        raise RecordRefused("unknown_field", "the record holds %s" % _listed(extra))
    missing = [key for key in FIELDS if key not in record]
    if missing:
        raise RecordRefused("missing_field", "the record lacks %s" % ", ".join(missing))
    if record["schema"] != SCHEMA or type(record["schema"]) is not str:
        raise RecordRefused("bad_schema", "the schema is %s" % SCHEMA)
    plan = record["plan"]
    if classify.malformed(plan):
        raise RecordRefused("bad_plan", classify.malformed(plan))
    destination, reason = classify.classify(plan)
    if destination not in (classify.REMOTE_HAND, classify.OS_SANDBOX):
        raise RecordRefused("not_an_escalation", "%s plans do not escalate" % destination)
    if type(record["reason"]) is not str or record["reason"] != reason:
        raise RecordRefused("reason_mismatch", "the plan's reason is %s" % reason)
    if type(record["adapter"]) is not str or record["adapter"] != adapter_for(plan):
        raise RecordRefused("adapter_mismatch", "the plan's adapter is %s" % adapter_for(plan))
    if type(record["generation"]) is not int or not 0 <= record["generation"] <= MAX_GENERATION:
        raise RecordRefused("bad_generation", "generation is a non-negative int")
    _hex(record["visible_tree_digest"], "visible_tree_digest")
    mounts = record["ro_mount_hashes"]
    if type(mounts) is not dict or not 1 <= len(mounts) <= MAX_MOUNTS:
        raise RecordRefused("bad_mounts", "ro_mount_hashes maps 1 to %d mount names to hashes" % MAX_MOUNTS)
    for mount, digest in mounts.items():
        _name(mount, "a mount")
        _hex(digest, "the hash of %s" % mount)
    grants = record["grants"]
    if type(grants) is not list or any(type(g) is not str for g in grants):
        raise RecordRefused("bad_grants", "grants is a list of verb names")
    if "network" in grants:
        raise RecordRefused("network_refused", "the record never grants network")
    unknown = sorted(g for g in grants if g not in WASI_CAPABILITIES)
    if unknown:
        raise RecordRefused("bad_grants", "%s are not fast-path verbs" % _listed(unknown))
    if grants != sorted(set(grants)):
        raise RecordRefused("bad_grants", "grants are sorted and unique")
    writes = record["expected_writes"]
    if type(writes) is not list or len(writes) > MAX_WRITES:
        raise RecordRefused("bad_writes", "expected_writes is a list of at most %d names" % MAX_WRITES)
    for write in writes:
        _name(write, "an expected write")
        if write == names.ROOT or not any(_beneath(write, mount) for mount in mounts):
            raise RecordRefused("undeclared_write", "%s is beneath no declared mount" % write)
    if writes != sorted(set(writes)):
        raise RecordRefused("bad_writes", "expected_writes are sorted and unique")
    if writes and "apply_patch" not in grants:
        raise RecordRefused("bad_writes", "writes need the apply_patch grant")
    return record


def build_record(branch, plan, *, grants, expected_writes=(), ro_mounts=None) -> dict:
    """The record for escalating ``plan`` from ``branch``'s current head."""
    if type(branch) is not Branch:
        raise RecordRefused("bad_branch", "build_record takes a Branch")
    view = branch.view()
    digest = view.tree_digest()
    try:
        mounts = {names.ROOT: digest} if ro_mounts is None else dict(ro_mounts)
    except (TypeError, ValueError):
        raise RecordRefused("bad_mounts", "ro_mounts maps mount names to hashes") from None
    record = {
        "schema": SCHEMA,
        "plan": dict(plan) if type(plan) is dict else plan,
        "generation": view.generation,
        "visible_tree_digest": digest,
        "ro_mount_hashes": mounts,
        "grants": _ordered(grants, "bad_grants", "grants"),
        "expected_writes": _ordered(expected_writes, "bad_writes", "expected_writes"),
        "reason": classify.classify(plan)[1],
        "adapter": adapter_for(plan) if not classify.malformed(plan) else "",
    }
    return validate_record(record)


def encode_record(record) -> bytes:
    validate_record(record)
    encoded = json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")
    if len(encoded) > MAX_RECORD_BYTES:
        raise RecordRefused("bad_record", "a record is at most %d bytes" % MAX_RECORD_BYTES)
    return encoded


def _no_duplicates(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            raise RecordRefused("duplicate_field", "the record names %r twice" % key)
        out[key] = value
    return out


def decode_record(raw) -> dict:
    if type(raw) is not bytes or len(raw) > MAX_RECORD_BYTES:
        raise RecordRefused("bad_record", "a record is at most %d bytes" % MAX_RECORD_BYTES)
    try:
        record = json.loads(raw.decode("ascii"), object_pairs_hook=_no_duplicates)
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise RecordRefused("bad_record", "a record is ASCII JSON") from None
    return validate_record(record)


class WasmAdapterContract:
    """The contract a WASM host will meet. Contract only: it maps and checks, and runs nothing."""

    contract_only = True

    def __init__(self, record) -> None:
        from recursion_core.plugin_host import polyglot_abi

        record = _copied(record)
        validate_record(record)
        if record["adapter"] != ADAPTER_WASM:
            raise RecordRefused("wrong_adapter", "this adapter takes %s records" % ADAPTER_WASM)
        record["grants"] = tuple(record["grants"])
        record["expected_writes"] = frozenset(record["expected_writes"])
        record["ro_mount_hashes"] = MappingProxyType(record["ro_mount_hashes"])
        record["plan"] = MappingProxyType(record["plan"])
        self.record = MappingProxyType(record)
        self.capabilities = tuple(sorted(WASI_CAPABILITIES[g] for g in record["grants"]))
        try:
            declaration = polyglot_abi.Declaration(needs=self.capabilities)
            grant = polyglot_abi.HostGrant(capabilities=self.capabilities)
            self.admission = polyglot_abi.admit(declaration, grant)
        except polyglot_abi.Refused as exc:
            raise RecordRefused("not_admitted", str(exc)) from None
        self._refused = polyglot_abi.Refused

    def capability_for(self, verb) -> str:
        if verb == "network":
            raise RecordRefused("network_refused", "a WASM guest never gets the network")
        if type(verb) is not str or verb not in self.record["grants"]:
            raise RecordRefused("not_granted", "%r is not granted" % (verb,))
        capability = WASI_CAPABILITIES[verb]
        try:
            return self.admission.check_use(capability)
        except self._refused as exc:
            raise RecordRefused("not_admitted", str(exc)) from None

    def check(self, verb, path) -> str:
        """The WASI capability for ``verb`` on virtual ``path``, or a refusal."""
        capability = self.capability_for(verb)
        try:
            path = names.canonical(path)
        except names.NameRefused as exc:
            raise RecordRefused("undeclared_path", "only declared virtual paths pass: %s" % exc.detail) from None
        if verb == "apply_patch":
            if path not in self.record["expected_writes"]:
                raise RecordRefused("undeclared_path", "%s is not an expected write" % path)
            return capability
        if not any(_beneath(path, mount) for mount in self.record["ro_mount_hashes"]):
            raise RecordRefused("undeclared_path", "%s is beneath no declared mount" % path)
        return capability

    def preopens(self) -> tuple:
        """``(mount, "ro", hash)`` for each declared mount, then ``(name, "rw", "")`` for each write."""
        mounts = tuple((m, "ro", h) for m, h in sorted(self.record["ro_mount_hashes"].items()))
        return mounts + tuple((w, "rw", "") for w in sorted(self.record["expected_writes"]))

    def run(self, *args, **kwargs):
        raise RecordRefused("contract_only", "no WASM host is linked: this adapter runs nothing")


def import_result(mount, parent_branch, result_files, *, record=None) -> Branch:
    """A new fork of ``parent_branch`` holding ``result_files``; the parent is left as it was."""
    if type(mount) is not Mount or type(parent_branch) is not Branch or parent_branch.mount is not mount:
        raise RecordRefused("bad_branch", "import_result takes a mount and one of its branches")
    if type(result_files) is not dict:
        raise RecordRefused("bad_result", "result_files maps names to bytes, or to None for a removal")
    result_files = dict(result_files)  # the names checked below are the names that land
    view = parent_branch.view()
    if record is not None:
        record = validate_record(_copied(record))
        if (record["generation"] != view.generation
                or record["visible_tree_digest"] != view.tree_digest()):
            raise RecordRefused("stale_generation", "the parent moved on after the record was built")
        for name in result_files:
            if name not in record["expected_writes"]:
                raise RecordRefused("undeclared_write", "%r is not an expected write" % (name,))
    return mount._fork_with_changes(parent_branch, view.head, result_files)
