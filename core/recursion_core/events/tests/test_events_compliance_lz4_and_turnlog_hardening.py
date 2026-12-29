"""Hardening tests for verified compliance export, LZ4 codec bounds, and turnlog finalizers."""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass
from decimal import Decimal
import gc
import hashlib
import json
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import tracemalloc
from types import MappingProxyType, SimpleNamespace
import unittest
from unittest import mock
import weakref
import zlib

from recursion_core.events import compliance_export as export
from recursion_core.events import db as events_db
from recursion_core.events import hooks
from recursion_core.events import turn_codec as codec


class _WeakHooks:
    pass


@dataclass(slots=True)
class _SlottedVerdict:
    ok: bool


class _CustomAwaitable:
    def __await__(self):
        yield None
        return True


def _build_rle_block(pattern: bytes, total_len: int) -> bytes:
    """Build a valid raw LZ4 block expanding ``pattern`` by overlapping self-copy to ``total_len``."""
    offset = len(pattern)
    assert 1 <= offset <= 65535
    match_len = total_len - offset - codec.LZ4_LASTLITERALS
    assert match_len >= codec.LZ4_MINMATCH
    tail = bytes(pattern[(offset + match_len + i) % offset] for i in range(codec.LZ4_LASTLITERALS))
    out = bytearray()
    codec._lz4_sequence(out, pattern, offset, match_len)
    codec._lz4_last(out, tail)
    return bytes(out)


def _has_signing_backend() -> bool:
    try:
        from recursion_core.plugin_security import signing
        signing.signing_backend()
        return True
    except Exception:
        return False


def _crypto_and_wal_ready() -> tuple[bool, str]:
    if events_db.sqlite_wal_affected(sqlite3.sqlite_version):
        return False, f"SQLite {sqlite3.sqlite_version} affected by WAL bug"
    if not _has_signing_backend():
        return False, "signing backend unavailable"
    return True, ""


def _make_signed_ledger(ledger_dir: Path, test_case: unittest.TestCase):
    from recursion_core.events import plane_b_ledger as pb

    priv_a, pub_a = pb.generate_ed25519_keypair()
    priv_b, pub_b = pb.generate_ed25519_keypair()
    keys = {"agent:alpha": pub_a, "agent:beta": pub_b}
    signers = [("agent:alpha", priv_a), ("agent:beta", priv_b)]
    ledger = pb.PlaneBLedger(ledger_dir, keys)
    test_case.addCleanup(ledger.close)
    for idx in (1, 2):
        payload = json.dumps({"seq": idx, "kind": "turn"}, sort_keys=True).encode("utf-8")
        env = pb.sign_dsse_envelope(pb.IN_TOTO_PAYLOAD_TYPE, payload, signers)
        ledger.append_entry(env, created_ms=1_700_000_000_000 + idx)
    return ledger, signers


class ComplianceExportLedgerVerificationTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="events-compliance-harden-"))
        self.addCleanup(shutil.rmtree, self.tmp)

    def _assert_mismatch(self, fn, *args, **kwargs) -> None:
        with self.assertRaises(export.ComplianceExportError) as ctx:
            fn(*args, **kwargs)
        self.assertEqual(ctx.exception.code, export.E_COMPLIANCE_SEAL_MISMATCH)

    def test_verifier_return_values_fail_shut(self) -> None:
        log_path = self.tmp / "verdict.jsonl"
        log_path.write_text(json.dumps({"kind": "entry", "dsse": {"seq": 1}}) + "\n", encoding="utf-8")

        async def coro_verify():
            return True

        def gen_verify():
            yield True

        async def agen_verify():
            yield True

        bad_verifiers = (
            ("none", lambda: None),
            ("false", lambda: False),
            ("zero", lambda: 0),
            ("int-one", lambda: 1),
            ("decimal-one", lambda: Decimal(1)),
            ("complex-one", lambda: complex(1, 0)),
            ("range-one", lambda: range(1)),
            ("memoryview", lambda: memoryview(b"x")),
            ("deque", lambda: deque([1])),
            ("empty-dict", lambda: {}),
            ("dict-ok-false", lambda: {"ok": False}),
            ("dict-ok-int", lambda: {"ok": 1}),
            ("dict-verified-false", lambda: {"verified": False}),
            ("dict-missing-ok", lambda: {"status": "failed"}),
            ("dict-error", lambda: {"ok": True, "error": "bad"}),
            ("dict-empty-error", lambda: {"ok": True, "error": ""}),
            ("dict-empty-errors", lambda: {"ok": True, "errors": []}),
            ("proxy-empty-errors", lambda: MappingProxyType({"ok": True, "errors": []})),
            ("ns-ok-false", lambda: SimpleNamespace(ok=False)),
            ("ns-no-verdict", lambda: SimpleNamespace(status="ok")),
            ("ns-empty-errors", lambda: SimpleNamespace(ok=True, errors=[])),
            ("bare-object", object),
            ("slotted-ok-false", lambda: _SlottedVerdict(ok=False)),
            ("slotted-ok-int", lambda: _SlottedVerdict(ok=1)),  # type: ignore[arg-type]
            ("string-error", lambda: "failed"),
            ("returned-exc", lambda: ValueError("tampered")),
            ("coroutine", coro_verify),
            ("custom-awaitable", _CustomAwaitable),
            ("generator", gen_verify),
            ("async-generator", agen_verify),
        )
        for name, fn in bad_verifiers:
            with self.subTest(verifier=name):
                stub = SimpleNamespace(log_path=log_path, verify_ledger=fn)
                self._assert_mismatch(hooks.export_compliance_bundle, f"bad-ver-{name}", self.tmp, ledger=stub)

        # Accepted positive verdicts: True, mappings with ok=True, and explicit ok=True verdict objects.
        for name, fn in (
            ("bool-true", lambda: True),
            ("dict-ok-true", lambda: {"ok": True}),
            ("proxy-ok-true", lambda: MappingProxyType({"ok": True})),
            ("ns-ok-true", lambda: SimpleNamespace(ok=True)),
            ("slotted-ok-true", lambda: _SlottedVerdict(ok=True)),
        ):
            with self.subTest(ok_verifier=name):
                stub = SimpleNamespace(log_path=log_path, verify_ledger=fn)
                bundle = hooks.export_compliance_bundle(f"ok-ver-{name}", self.tmp, ledger=stub)
                self.assertTrue(export.verify_bundle(bundle, allow_unsigned=not _has_signing_backend())["ok"])

        from recursion_core.events.plane_b_ledger import LedgerVerificationReport

        @dataclass(frozen=True)
        class _DerivedFailReport(LedgerVerificationReport):
            ok: bool = False

        derived_stub = SimpleNamespace(log_path=log_path, verify_ledger=lambda: _DerivedFailReport(1, 0, "UNVERIFIED"))
        self._assert_mismatch(hooks.export_compliance_bundle, "bad-ver-derived", self.tmp, ledger=derived_stub)
        exact_stub = SimpleNamespace(log_path=log_path, verify_ledger=lambda: LedgerVerificationReport(1, 0, "UNVERIFIED"))
        exact_bundle = hooks.export_compliance_bundle("ok-ver-exact-report", self.tmp, ledger=exact_stub)
        self.assertTrue(export.verify_bundle(exact_bundle, allow_unsigned=not _has_signing_backend())["ok"])

    def test_stub_ledger_verification_malformed_and_rogue_rows_fail_shut(self) -> None:
        log_path = self.tmp / "stub.jsonl"
        valid_row = json.dumps({"kind": "entry", "dsse": {"seq": 1}}, sort_keys=True) + "\n"
        log_path.write_text(valid_row, encoding="utf-8")

        # Missing or non-callable verify_ledger or raising verify_ledger must fail shut.
        self._assert_mismatch(
            hooks.export_compliance_bundle, "no-verify", self.tmp, ledger=SimpleNamespace(log_path=log_path)
        )
        self._assert_mismatch(
            hooks.export_compliance_bundle,
            "noncallable-verify",
            self.tmp,
            ledger=SimpleNamespace(log_path=log_path, verify_ledger=True),
        )
        self._assert_mismatch(
            hooks.export_compliance_bundle,
            "raising-verify",
            self.tmp,
            ledger=SimpleNamespace(log_path=log_path, verify_ledger=mock.Mock(side_effect=RuntimeError("tampered"))),
        )

        # Malformed JSON/UTF-8 and rogue/malformed generic ledger rows fail shut even alongside valid rows.
        malformed_cases = (
            ("corrupt-json", b"{not-json\n"),
            ("dup-key", b'{"kind":"entry","kind":"entry","dsse":{"seq":1}}\n'),
            ("nan-value", b'{"kind":"entry","dsse":{"seq":NaN}}\n'),
            ("non-object", b"[1, 2, 3]\n"),
            ("blank-line", valid_row.encode("utf-8") + b"\n"),
            ("bad-utf8", b"\xff\xfe\n"),
            ("rogue-kind", valid_row.encode("utf-8") + b'{"kind":"rogue","dsse":{"seq":2}}\n'),
            ("missing-kind", valid_row.encode("utf-8") + b'{"dsse":{"seq":2}}\n'),
            ("missing-dsse", valid_row.encode("utf-8") + b'{"kind":"entry"}\n'),
            ("empty-dsse", valid_row.encode("utf-8") + b'{"kind":"entry","dsse":{}}\n'),
            ("string-dsse", valid_row.encode("utf-8") + b'{"kind":"entry","dsse":"bad"}\n'),
        )
        for name, raw in malformed_cases:
            with self.subTest(case=name):
                bad_path = self.tmp / f"{name}.jsonl"
                bad_path.write_bytes(raw)
                stub = SimpleNamespace(log_path=bad_path, verify_ledger=lambda: True)
                self._assert_mismatch(hooks.export_compliance_bundle, f"bad-{name}", self.tmp, ledger=stub)

        missing_verify = mock.Mock(return_value=True)
        missing_stub = SimpleNamespace(log_path=self.tmp / "absent.jsonl", verify_ledger=missing_verify)
        self._assert_mismatch(hooks.export_compliance_bundle, "missing-log", self.tmp, ledger=missing_stub)
        missing_verify.assert_not_called()

        # Offline egress attempts inside verify_ledger must preserve E_COMPLIANCE_NETWORK_EGRESS.
        import socket

        egress_stub = SimpleNamespace(log_path=log_path, verify_ledger=lambda: socket.socket())
        with self.assertRaises(export.ComplianceExportError) as egress_ctx:
            hooks.export_compliance_bundle("egress-verify", self.tmp, ledger=egress_stub)
        self.assertEqual(egress_ctx.exception.code, export.E_COMPLIANCE_NETWORK_EGRESS)

        # Valid verifying stub succeeds and invokes verify_ledger exactly once.
        calls = []
        good_stub = SimpleNamespace(log_path=log_path, verify_ledger=lambda: calls.append(1) or True)
        bundle = hooks.export_compliance_bundle("good-stub", self.tmp, ledger=good_stub)
        self.assertEqual(calls, [1])
        self.assertTrue(export.verify_bundle(bundle, allow_unsigned=not _has_signing_backend())["ok"])

    def test_symlink_and_fifo_refused_before_verify(self) -> None:
        # Directory path is non-regular and must be refused before verify_ledger runs.
        dir_verify = mock.Mock(return_value=True)
        self._assert_mismatch(
            hooks.export_compliance_bundle,
            "dir-ledger",
            self.tmp,
            ledger=SimpleNamespace(log_path=self.tmp, verify_ledger=dir_verify),
        )
        dir_verify.assert_not_called()

        # POSIX FIFO must be refused before verify_ledger runs so verify cannot block.
        if hasattr(os, "mkfifo"):
            fifo = self.tmp / "pipe.jsonl"
            os.mkfifo(fifo)
            fifo_verify = mock.Mock(return_value=True)
            self._assert_mismatch(
                hooks.export_compliance_bundle,
                "fifo-ledger",
                self.tmp,
                ledger=SimpleNamespace(log_path=fifo, verify_ledger=fifo_verify),
            )
            fifo_verify.assert_not_called()

        # Symlink must be refused before verify_ledger runs.
        target = self.tmp / "real.jsonl"
        target.write_text(json.dumps({"kind": "entry", "dsse": {"seq": 1}}) + "\n", encoding="utf-8")
        link = self.tmp / "link.jsonl"
        try:
            link.symlink_to(target)
        except OSError as exc:
            if getattr(exc, "winerror", None) == 1314:
                self.skipTest("Windows symlink privilege unavailable")
            raise
        link_verify = mock.Mock(return_value=True)
        self._assert_mismatch(
            hooks.export_compliance_bundle,
            "symlink-ledger",
            self.tmp,
            ledger=SimpleNamespace(log_path=link, verify_ledger=link_verify),
        )
        link_verify.assert_not_called()

    def test_inode_swap_during_verify_refused_on_generic_ledger(self) -> None:
        orig = self.tmp / "swap_target.jsonl"
        repl = self.tmp / "swap_other.jsonl"
        row_a = json.dumps({"kind": "entry", "dsse": {"seq": 1}}, sort_keys=True) + "\n"
        row_b = json.dumps({"kind": "entry", "dsse": {"seq": 9}}, sort_keys=True) + "\n"
        self.assertEqual(len(row_a), len(row_b))
        orig.write_text(row_a, encoding="utf-8")
        repl.write_text(row_b, encoding="utf-8")
        orig_stat = os.lstat(orig)
        os.utime(repl, ns=(orig_stat.st_atime_ns, orig_stat.st_mtime_ns))

        swapped = []

        def swap_during_verify():
            os.replace(repl, orig)
            swapped.append(True)
            return True

        stub = SimpleNamespace(log_path=orig, verify_ledger=swap_during_verify)
        self._assert_mismatch(hooks.export_compliance_bundle, "inode-swap", self.tmp, ledger=stub)
        self.assertEqual(swapped, [True])

    def test_real_plane_b_ledger_valid_and_tamper_modes(self) -> None:
        ready, reason = _crypto_and_wal_ready()
        if not ready:
            self.skipTest(reason)

        # 1. Valid real PlaneBLedger (including a sealed batch) exports cleanly.
        ledger_ok, signers = _make_signed_ledger(self.tmp / "pb_ok", self)
        ledger_ok.close_batch_seal(signers)
        bundle = hooks.export_compliance_bundle("pb-valid", self.tmp / "out_ok", ledger=ledger_ok)
        verdict = export.verify_bundle(bundle)
        self.assertTrue(verdict["ok"])
        self.assertEqual(verdict["line_count"], 2)

        # 2. Tampered prev_sha256 on disk is refused.
        ledger_hash, _ = _make_signed_ledger(self.tmp / "pb_hash", self)
        raw = ledger_hash.log_path.read_bytes()
        tampered = raw.replace(b'"prev_sha256":"0000', b'"prev_sha256":"ffff', 1)
        self.assertNotEqual(raw, tampered)
        ledger_hash.log_path.write_bytes(tampered)
        self._assert_mismatch(hooks.export_compliance_bundle, "pb-hash", self.tmp / "out_hash", ledger=ledger_hash)

        # 3. Truncated ledger file is refused.
        ledger_trunc, _ = _make_signed_ledger(self.tmp / "pb_trunc", self)
        ledger_trunc.log_path.write_bytes(ledger_trunc.log_path.read_bytes()[:40])
        self._assert_mismatch(hooks.export_compliance_bundle, "pb-trunc", self.tmp / "out_trunc", ledger=ledger_trunc)

        # 4. Injected rogue row is refused.
        ledger_rogue, _ = _make_signed_ledger(self.tmp / "pb_rogue", self)
        with open(ledger_rogue.log_path, "ab") as handle:
            handle.write(b'{"kind":"rogue","dsse":{"seq":99}}\n')
        self._assert_mismatch(hooks.export_compliance_bundle, "pb-rogue", self.tmp / "out_rogue", ledger=ledger_rogue)

        # 5. Corrupt JSON line appended to ledger is refused cleanly.
        ledger_json, _ = _make_signed_ledger(self.tmp / "pb_json", self)
        with open(ledger_json.log_path, "ab") as handle:
            handle.write(b"{broken-json\n")
        self._assert_mismatch(hooks.export_compliance_bundle, "pb-json", self.tmp / "out_json", ledger=ledger_json)

        # 6. Shut-down PlaneBLedger fails shut instead of leaking sqlite3.ProgrammingError.
        ledger_shut, _ = _make_signed_ledger(self.tmp / "pb_shut", self)
        ledger_shut.close()
        self._assert_mismatch(hooks.export_compliance_bundle, "pb-shut", self.tmp / "out_shut", ledger=ledger_shut)

        # 7. Equal-length, same-mtime in-place entry mutation right after verify_ledger() is caught.
        ledger_race, _ = _make_signed_ledger(self.tmp / "pb_race", self)
        orig_verify = ledger_race.verify_ledger
        race_state = {"called": False, "same_len": False, "changed": False}

        def mutate_entry_after_verify():
            report = orig_verify()
            st_before = os.lstat(ledger_race.log_path)
            content = ledger_race.log_path.read_bytes()
            swapped = content.replace(b'"prev_sha256":"0000', b'"prev_sha256":"ffff', 1)
            ledger_race.log_path.write_bytes(swapped)
            os.utime(ledger_race.log_path, ns=(st_before.st_atime_ns, st_before.st_mtime_ns))
            race_state["called"] = True
            race_state["same_len"] = len(swapped) == len(content)
            race_state["changed"] = swapped != content
            return report

        with mock.patch.object(ledger_race, "verify_ledger", side_effect=mutate_entry_after_verify):
            self._assert_mismatch(hooks.export_compliance_bundle, "pb-race", self.tmp / "out_race", ledger=ledger_race)
        self.assertEqual(race_state, {"called": True, "same_len": True, "changed": True})

        # 8. Equal-length, same-mtime in-place seal mutation right after verify_ledger() is caught.
        ledger_seal, seal_signers = _make_signed_ledger(self.tmp / "pb_seal_race", self)
        ledger_seal.close_batch_seal(seal_signers)
        orig_seal_verify = ledger_seal.verify_ledger
        seal_state = {"called": False, "same_len": False, "changed": False}

        def mutate_seal_after_verify():
            report = orig_seal_verify()
            st_before = os.lstat(ledger_seal.log_path)
            lines = ledger_seal.log_path.read_bytes().splitlines(keepends=True)
            seal_idx = next(i for i, ln in enumerate(lines) if b'"kind":"seal"' in ln)
            target_line = lines[seal_idx]
            marker = b'"lines_sha256":"'
            pos = target_line.index(marker) + len(marker)
            flipped = b"0" if target_line[pos:pos + 1] != b"0" else b"1"
            mutated_line = target_line[:pos] + flipped + target_line[pos + 1:]
            lines[seal_idx] = mutated_line
            swapped = b"".join(lines)
            ledger_seal.log_path.write_bytes(swapped)
            os.utime(ledger_seal.log_path, ns=(st_before.st_atime_ns, st_before.st_mtime_ns))
            seal_state["called"] = True
            seal_state["same_len"] = len(mutated_line) == len(target_line)
            seal_state["changed"] = mutated_line != target_line
            return report

        with mock.patch.object(ledger_seal, "verify_ledger", side_effect=mutate_seal_after_verify):
            self._assert_mismatch(
                hooks.export_compliance_bundle, "pb-seal-race", self.tmp / "out_seal_race", ledger=ledger_seal
            )
        self.assertEqual(seal_state, {"called": True, "same_len": True, "changed": True})


class TurnLogFinalizerCleanupTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="events-turnlog-fin-"))
        self.addCleanup(shutil.rmtree, self.tmp)

    def test_mock_turnlog_finalizer_gc_detach_replace_and_refusal_non_orphaning(self) -> None:
        closed = []

        class FakeTurnLog:
            def __init__(self, tag: int, *, fail_close: bool = False) -> None:
                self.tag = tag
                self.fail_close = fail_close
                self.closed_count = 0

            def close(self) -> None:
                if self.fail_close:
                    raise RuntimeError("close refused")
                self.closed_count += 1
                closed.append(self.tag)

        seq = iter((FakeTurnLog(1), FakeTurnLog(2), FakeTurnLog(3), FakeTurnLog(4)))
        with mock.patch.object(hooks, "open_turnlog", side_effect=lambda *a, **kw: next(seq)):
            # GC without explicit unbind invokes close() exactly once.
            h1 = _WeakHooks()
            log1 = hooks.bind_turnlog(h1, self.tmp)
            self.assertIs(hooks.turnlog_of(h1), log1)
            del h1
            gc.collect()
            self.assertEqual(log1.closed_count, 1)

            # Explicit unbind detaches finalizer so subsequent GC never double-closes.
            h2 = _WeakHooks()
            log2 = hooks.bind_turnlog(h2, self.tmp)
            hooks.unbind_turnlog(h2)
            self.assertIsNone(hooks.turnlog_of(h2))
            self.assertEqual(log2.closed_count, 1)
            del h2
            gc.collect()
            self.assertEqual(log2.closed_count, 1)

            # replace=True closes old handle once and closes new handle on GC.
            h3 = _WeakHooks()
            log3 = hooks.bind_turnlog(h3, self.tmp)
            log4 = hooks.bind_turnlog(h3, self.tmp, replace=True)
            self.assertEqual(log3.closed_count, 1)
            self.assertEqual(log4.closed_count, 0)
            self.assertIs(hooks.turnlog_of(h3), log4)
            del h3
            gc.collect()
            self.assertEqual(log3.closed_count, 1)
            self.assertEqual(log4.closed_count, 1)

        self.assertEqual(closed, [1, 2, 3, 4])

        # Refused close during unbind or failed replacement open keeps existing binding live in turnlog_of().
        stubborn = FakeTurnLog(9, fail_close=True)
        with mock.patch.object(hooks, "open_turnlog", return_value=stubborn):
            h4 = _WeakHooks()
            bound = hooks.bind_turnlog(h4, self.tmp)
            with self.assertRaisesRegex(RuntimeError, "close refused"):
                hooks.unbind_turnlog(h4)
            self.assertIs(hooks.turnlog_of(h4), bound)

        # Failed replacement open leaves previous binding live and untouched.
        with mock.patch.object(hooks, "open_turnlog", side_effect=RuntimeError("open failed")):
            with self.assertRaisesRegex(RuntimeError, "open failed"):
                hooks.bind_turnlog(h4, self.tmp, replace=True)
            self.assertIs(hooks.turnlog_of(h4), bound)

        # Allow clean teardown once close succeeds.
        stubborn.fail_close = False
        hooks.unbind_turnlog(h4)
        self.assertIsNone(hooks.turnlog_of(h4))
        self.assertEqual(stubborn.closed_count, 1)

    def test_real_turnlog_gc_closes_sqlite_handle_and_writer_thread(self) -> None:
        if events_db.sqlite_wal_affected(sqlite3.sqlite_version):
            self.skipTest(f"SQLite {sqlite3.sqlite_version} affected by WAL bug")
        from recursion_core.events import turnlog

        before = turnlog.open_handles()
        work_dir = Path(tempfile.mkdtemp(prefix="events-turnlog-gc-"))
        self.addCleanup(shutil.rmtree, work_dir)
        owner = _WeakHooks()
        handle = hooks.bind_turnlog(owner, work_dir, filename="gc_test.tbw1.sqlite3")
        handle_ref = weakref.ref(handle)
        self.addCleanup(lambda r=handle_ref: (h := r()) is not None and hooks._run_close_quietly(h))
        writer = handle._writer
        self.assertIsNotNone(writer)
        self.assertTrue(writer.is_alive())
        hooks.append_flight_turn(handle, turn_id="turn-gc-1", kind="turn", payload={"ok": True})
        del handle
        del owner
        gc.collect()
        self.assertEqual(turnlog.open_handles(), before)
        self.assertFalse(writer.is_alive())

        # File lock and WAL must be released so a fresh opener succeeds and verifies the persisted turn.
        reopened = hooks.open_turnlog(work_dir, filename="gc_test.tbw1.sqlite3")
        try:
            self.assertEqual(reopened.verify(), 1)
        finally:
            reopened.close()
        self.assertEqual(turnlog.open_handles(), before)

    def test_real_turnlog_writer_thread_finalization_handoff(self) -> None:
        if events_db.sqlite_wal_affected(sqlite3.sqlite_version):
            self.skipTest(f"SQLite {sqlite3.sqlite_version} affected by WAL bug")
        from recursion_core.events import turnlog

        before = turnlog.open_handles()
        work_dir = Path(tempfile.mkdtemp(prefix="events-turnlog-writer-gc-"))
        self.addCleanup(shutil.rmtree, work_dir)
        box: list[_WeakHooks] = [_WeakHooks()]
        dropped_on_writer = []

        def drop_owner_on_writer() -> float:
            if box:
                box.clear()
                gc.collect()
                dropped_on_writer.append(threading.current_thread().name)
            return 1_700_000_000.0

        h2 = hooks.bind_turnlog(box[0], work_dir, filename="writer_gc.tbw1.sqlite3", clock=drop_owner_on_writer)
        h2_ref = weakref.ref(h2)
        self.addCleanup(lambda r=h2_ref: (h := r()) is not None and hooks._run_close_quietly(h))
        writer = h2._writer
        self.assertIsNotNone(writer)
        # Finalization on the writer thread must use the pre-started reaper without spawning a new OS thread.
        with mock.patch.object(threading.Thread, "start", side_effect=RuntimeError("thread exhausted")):
            hooks.append_flight_turn(h2, turn_id="turn-writer-gc-1", kind="turn", payload={"ok": True})
            writer.join(timeout=10.0)
            deadline = time.monotonic() + 10.0
            while (not h2._closed or turnlog.open_handles() != before) and time.monotonic() < deadline:
                time.sleep(0.02)
        self.assertEqual(dropped_on_writer, ["turnlog-writer"])
        self.assertTrue(h2._closed)
        self.assertFalse(writer.is_alive())
        self.assertEqual(turnlog.open_handles(), before)
        # Blocked reaper thread must not retain a reference to the last closed TurnLog.
        del h2
        gc_deadline = time.monotonic() + 5.0
        while h2_ref() is not None and time.monotonic() < gc_deadline:
            gc.collect()
            time.sleep(0.01)
        self.assertIsNone(h2_ref())

    def test_real_turnlog_same_path_bad_replace_preserves_binding(self) -> None:
        if events_db.sqlite_wal_affected(sqlite3.sqlite_version):
            self.skipTest(f"SQLite {sqlite3.sqlite_version} affected by WAL bug")
        from recursion_core.events import turnlog

        before = turnlog.open_handles()
        owner = _WeakHooks()
        first = hooks.bind_turnlog(owner, self.tmp, filename="keep.tbw1.sqlite3")
        self.addCleanup(hooks.unbind_turnlog, owner)
        for bad_kwargs, exc_cls, reason in (
            ({"codec": "invalid"}, turnlog.TurnLogRefusal, "codec_unknown"),
            ({"k": 10}, turnlog.TurnLogRefusal, "config_mismatch"),
            ({"inline_threshold": 1024}, turnlog.TurnLogRefusal, "config_mismatch"),
            ({"clock": 123}, TypeError, None),
        ):
            with self.subTest(bad_kwargs=bad_kwargs):
                with self.assertRaises(exc_cls) as ctx:
                    hooks.bind_turnlog(owner, self.tmp, filename="keep.tbw1.sqlite3", replace=True, **bad_kwargs)
                if reason is not None:
                    self.assertEqual(ctx.exception.reason, reason)
                self.assertIs(hooks.turnlog_of(owner), first)
        self.assertEqual(hooks.append_flight_turn(first, turn_id="turn-keep-1", kind="turn", payload={"ok": 1}), 1)
        hooks.unbind_turnlog(owner)
        self.assertEqual(turnlog.open_handles(), before)

    def test_real_turnlog_replace_through_directory_alias_succeeds(self) -> None:
        if events_db.sqlite_wal_affected(sqlite3.sqlite_version):
            self.skipTest(f"SQLite {sqlite3.sqlite_version} affected by WAL bug")
        from recursion_core.events import turnlog

        before = turnlog.open_handles()
        real_dir = self.tmp / "alias_real"
        alias_dir = self.tmp / "alias_link"
        real_dir.mkdir()
        if os.name == "nt":
            res = subprocess.run(
                ["cmd", "/c", "mklink", "/J", str(alias_dir), str(real_dir)],
                capture_output=True, text=True, check=False, timeout=30,
            )
            if res.returncode != 0:
                self.skipTest(f"Windows directory junction unavailable: {res.stderr.strip()}")
            self.addCleanup(lambda p=alias_dir: p.exists() and os.rmdir(p))
        else:
            alias_dir.symlink_to(real_dir, target_is_directory=True)
            self.addCleanup(lambda p=alias_dir: p.is_symlink() and p.unlink())

        owner = _WeakHooks()
        self.addCleanup(hooks.unbind_turnlog, owner)
        first = hooks.bind_turnlog(owner, real_dir, filename="alias.tbw1.sqlite3")
        with self.assertRaises(turnlog.TurnLogRefusal) as ctx:
            hooks.bind_turnlog(owner, alias_dir, filename="alias.tbw1.sqlite3", replace=True, k=10)
        self.assertEqual(ctx.exception.reason, "config_mismatch")
        self.assertIs(hooks.turnlog_of(owner), first)
        second = hooks.bind_turnlog(owner, alias_dir, filename="alias.tbw1.sqlite3", replace=True)
        self.assertTrue(first._closed)
        self.assertIs(hooks.turnlog_of(owner), second)
        self.assertEqual(hooks.append_flight_turn(second, turn_id="turn-alias-1", kind="turn", payload={"ok": 1}), 1)
        # abspath-first comparison must not conflate alias/../file with real_dir/../file.
        parent_a, parent_b = self.tmp / "path_a", self.tmp / "path_b"
        child_b = parent_b / "child"
        parent_a.mkdir()
        child_b.mkdir(parents=True)
        nested_link = parent_a / "link"
        if os.name == "nt":
            if subprocess.run(["cmd", "/c", "mklink", "/J", str(nested_link), str(child_b)],
                              capture_output=True, check=False, timeout=30).returncode == 0:
                self.addCleanup(lambda p=nested_link: p.exists() and os.rmdir(p))
        else:
            nested_link.symlink_to(child_b, target_is_directory=True)
            self.addCleanup(lambda p=nested_link: p.is_symlink() and p.unlink())
        if nested_link.exists():
            self.assertFalse(hooks._same_turnlog_path(str(parent_b / "x.sqlite3"), str(nested_link / ".." / "x.sqlite3")))
            self.assertTrue(hooks._same_turnlog_path(str(child_b / "x.sqlite3"), str(nested_link / "x.sqlite3")))
        hooks.unbind_turnlog(owner)
        self.assertEqual(turnlog.open_handles(), before)

    def test_real_turnlog_concurrent_bind_and_gc_stress(self) -> None:
        if events_db.sqlite_wal_affected(sqlite3.sqlite_version):
            self.skipTest(f"SQLite {sqlite3.sqlite_version} affected by WAL bug")
        from recursion_core.events import turnlog

        before = turnlog.open_handles()
        errors = []

        def worker(idx: int) -> None:
            try:
                for step in range(4):
                    holder = _WeakHooks()
                    log_h = hooks.bind_turnlog(holder, self.tmp, filename=f"stress_{idx}_{step}.tbw1.sqlite3")
                    hooks.append_flight_turn(log_h, turn_id=f"turn-{idx}-{step}", kind="turn", payload={"i": idx})
                    if step % 2 == 0:
                        hooks.unbind_turnlog(holder)
                    del log_h
                    del holder
            except BaseException as exc:
                errors.append(exc)

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(6)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        gc.collect()
        self.assertEqual(errors, [])
        self.assertEqual(turnlog.open_handles(), before)


class Lz4AndTimestampHardeningTest(unittest.TestCase):
    def test_lz4_overlapping_decompress_speed_and_exact_parity(self) -> None:
        target_size = 4 * 1024 * 1024
        for pattern in (b"A", b"AB", b"XYZ", b"0123456", b"abcdefghijklm"):
            with self.subTest(offset=len(pattern)):
                block = _build_rle_block(pattern, target_size)
                t0 = time.perf_counter()
                decoded = codec.lz4_block_decompress(block, target_size)
                elapsed_ms = (time.perf_counter() - t0) * 1000.0
                expected = (pattern * ((target_size // len(pattern)) + 1))[:target_size]
                self.assertEqual(len(decoded), target_size)
                self.assertEqual(decoded, expected)
                self.assertLess(elapsed_ms, 250.0, f"overlapping decompress took {elapsed_ms:.1f} ms")

    def test_lz4_decompress_bounds_and_non_overlapping_boundaries(self) -> None:
        with self.assertRaises(codec.TurnFrameError) as ctx:
            codec.lz4_block_decompress(b"", 0)
        self.assertEqual(ctx.exception.reason, "lz4_truncated")

        with self.assertRaises(codec.TurnFrameError) as ctx:
            codec.lz4_block_decompress(b"\x00", -1)
        self.assertEqual(ctx.exception.reason, "lz4_overrun")

        # Exact boundary offset == match_len (16 == 16) and strict non-overlap offset > match_len (24 > 12).
        lit16 = b"0123456789ABCDEF"
        eq_block = bytearray()
        codec._lz4_sequence(eq_block, lit16, 16, 16)
        codec._lz4_last(eq_block, b"zzzzz")
        self.assertEqual(codec.lz4_block_decompress(bytes(eq_block), 37), lit16 + lit16 + b"zzzzz")

        lit24 = b"ABCDEFGHIJKLMNOPQRSTUVWX"
        gt_block = bytearray()
        codec._lz4_sequence(gt_block, lit24, 24, 12)
        codec._lz4_last(gt_block, b"12345")
        self.assertEqual(codec.lz4_block_decompress(bytes(gt_block), 41), lit24 + lit24[:12] + b"12345")

    def test_lz4_compress_bounded_memory_and_roundtrip_edge_cases(self) -> None:
        cases = [
            b"",
            b"x",
            b"short12bytes",
            b"exactly13byte",
            b"A" * 65535 + b"B" * 64,
            b"01234567" * 9000,
            b"".join(hashlib.sha256(i.to_bytes(4, "little")).digest() for i in range(1024)),
        ]
        for idx, data in enumerate(cases):
            with self.subTest(case=idx, size=len(data)):
                compressed = codec.lz4_block_compress(data)
                self.assertEqual(codec.lz4_block_decompress(compressed, len(data)), data)

        # Verify bounded memory while compressing 256 KiB of incompressible noise without altering runner tracemalloc.
        if not tracemalloc.is_tracing():
            noise = b"".join(hashlib.sha256(i.to_bytes(4, "little")).digest() for i in range(8192))
            tracemalloc.start()
            try:
                packed = codec.lz4_block_compress(noise)
                _, peak_bytes = tracemalloc.get_traced_memory()
            finally:
                tracemalloc.stop()
            self.assertEqual(codec.lz4_block_decompress(packed, len(noise)), noise)
            self.assertLess(peak_bytes, 4 * 1024 * 1024, f"compress peak memory too high: {peak_bytes}")
        else:
            code = (
                "import hashlib, tracemalloc\n"
                "from recursion_core.events import turn_codec as C\n"
                "noise = b''.join(hashlib.sha256(i.to_bytes(4, 'little')).digest() for i in range(8192))\n"
                "tracemalloc.start()\n"
                "packed = C.lz4_block_compress(noise)\n"
                "_, peak = tracemalloc.get_traced_memory()\n"
                "tracemalloc.stop()\n"
                "assert C.lz4_block_decompress(packed, len(noise)) == noise\n"
                "assert peak < 4 * 1024 * 1024, peak\n"
            )
            env = dict(os.environ, PYTHONPATH=str(Path(__file__).resolve().parents[3]), PYTHONDONTWRITEBYTECODE="1")
            subprocess.run([sys.executable, "-B", "-X", "utf8", "-c", code], env=env, check=True, timeout=60)

    def test_non_ascii_unicode_digits_refused_in_timestamps(self) -> None:
        base_record = {
            "seq": 1,
            "turn_id": "turn-ts-1",
            "kind": "turn",
            "at": "2026-04-12T10:00:00.000Z",
            "payload": {"msg": "ok"},
            "refs": {},
        }
        codec.validate_record(base_record)

        bad_timestamps = (
            "\u0662\u0660\u0662\u0666-\u0660\u0664-\u0661\u0662T\u0661\u0660:\u0660\u0660:\u0660\u0660.\u0660\u0660\u0660Z",
            "\u0968\u0966\u0968\u096c-\u0966\u096a-\u0967\u0968T\u0967\u0966:\u0966\u0966:\u0966\u0966.\u0966\u0966\u0966Z",
            "\uff12\uff10\uff12\uff16-\uff10\uff14-\uff11\uff12T\uff11\uff10:\uff10\uff10:\uff10\uff10.\uff10\uff10\uff10Z",
            "2026-04-12T10:00:00.00\u0660Z",
        )
        for bad_at in bad_timestamps:
            with self.subTest(bad_at=bad_at):
                rec = dict(base_record, at=bad_at)
                with self.assertRaises(codec.TurnFrameError) as ctx:
                    codec.validate_record(rec)
                self.assertEqual(ctx.exception.reason, "at_malformed")
                with self.assertRaises(codec.TurnFrameError) as ctx:
                    codec.encode_frame(rec, codec.GENESIS)
                self.assertEqual(ctx.exception.reason, "at_malformed")
                raw_json = codec.canonical(rec)
                forged = (
                    codec._HEADER.pack(
                        codec.MAGIC, codec.CODEC_ZLIB, len(raw_json), zlib.crc32(raw_json), codec.GENESIS
                    )
                    + zlib.compress(raw_json, 6)
                )
                with self.assertRaises(codec.TurnFrameError) as ctx:
                    codec.decode_frame(forged, codec.GENESIS)
                self.assertEqual(ctx.exception.reason, "at_malformed")


class EventsModuleHygieneTest(unittest.TestCase):
    def test_hooks_lazy_import_and_file_budgets(self) -> None:
        code = (
            "import sys\n"
            "from recursion_core.events import hooks\n"
            "banned = {'recursion_core.events.compliance_export', 'recursion_core.events.plane_b_ledger', 'cryptography'}\n"
            "assert not banned.intersection(sys.modules), banned.intersection(sys.modules)\n"
            "assert hooks.__all__ == sorted(hooks.__all__)\n"
        )
        env = dict(os.environ, PYTHONPATH=str(Path(__file__).resolve().parents[3]), PYTHONDONTWRITEBYTECODE="1")
        subprocess.run([sys.executable, "-B", "-X", "utf8", "-c", code], env=env, check=True, timeout=60)

        root = Path(__file__).resolve().parents[1]
        for rel in ("hooks.py", "turn_codec.py", "tests/test_events_compliance_lz4_and_turnlog_hardening.py"):
            raw = (root / rel).read_bytes()
            norm = raw.replace(b"\r\n", b"\n")
            self.assertNotIn(b"\r", norm, rel)
            self.assertTrue(norm.isascii(), rel)
            self.assertLessEqual(len(norm.splitlines()), 800, rel)


if __name__ == "__main__":
    unittest.main()
