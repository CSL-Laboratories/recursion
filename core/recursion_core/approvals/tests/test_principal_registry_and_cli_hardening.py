"""Security hardening tests for PrincipalRegistry replay/binding/atomicity and approval CLI boundaries."""

from __future__ import annotations

import base64
import errno
import io
import json
import tempfile
import unittest
from collections import OrderedDict
from pathlib import Path
from unittest import mock

from recursion_core.approvals import effect_card, principal_registry
from recursion_core.control import cli
from recursion_core.control.commands import approval as approval_cmd
from recursion_core.workspace._durable_io import DioState, DurableIOError

HUMAN = "human:alice"
DIGEST_A = "sha256:" + "a" * 64
DIGEST_B = "sha256:" + "b" * 64
DIGEST_F = "sha256:" + "f" * 64
PUB_H = base64.urlsafe_b64encode(b"h" * 32).rstrip(b"=").decode("ascii")
SIG_OK = base64.urlsafe_b64encode(b"s" * 64).rstrip(b"=").decode("ascii")


def _new_registry(path: Path | None = None) -> principal_registry.PrincipalRegistry:
    reg = principal_registry.PrincipalRegistry(replay_path=path)
    reg.register_human(HUMAN, PUB_H)
    return reg


def _signoff(reg: principal_registry.PrincipalRegistry, nonce: str, *, issued: int = 100, now: int = 100,
             ttl: int = 10_000, verifier=None, **extra):
    return reg.verify_human_signoff(
        principal_id=HUMAN,
        card_digest=DIGEST_A,
        decision="approve",
        nonce=nonce,
        sig_b64u=SIG_OK,
        user_presence_attested=True,
        issued_at_ms=issued,
        ttl_ms=ttl,
        now_ms=now,
        verifier=(lambda *a: True) if verifier is None else verifier,
        **extra,
    )


class FakeCLIAPI:
    def __init__(self, answer) -> None:
        self.answer = answer

    def call(self, method: str, params: dict):
        return self.answer


def _run_approval(argv: list[str], answer) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    code = cli.main(argv, FakeCLIAPI(answer), out, err, commands=cli.shipped_commands())
    return code, out.getvalue(), err.getvalue()


class PrincipalRegistryHardeningTests(unittest.TestCase):
    def test_disk_watermark_rollback_fails_closed_and_preserves_memory_nonces(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            rp = Path(td) / "replay.json"
            reg = _new_registry(rp)
            res = _signoff(reg, "nonce-rollback", issued=100, now=100, ttl=10_000)
            self.assertEqual(res["trailer"], f"Approved-By: {HUMAN}")

            # Roll disk ledger back to an earlier watermark with empty entries.
            rp.write_text(json.dumps({"watermark": 50, "entries": {}}), encoding="ascii")

            with self.assertRaises(principal_registry.PrincipalRegistryError) as caught:
                _signoff(reg, "nonce-2", issued=101, now=101, ttl=10_000)
            self.assertEqual(caught.exception.code, principal_registry.E_CARD_AGENT_APPROVER)

            # Live in-memory consumed set must still reject immediate replay of nonce-rollback.
            with self.assertRaises(principal_registry.PrincipalRegistryError) as replay_err:
                _signoff(reg, "nonce-rollback", issued=100, now=102, ttl=10_000)
            self.assertEqual(replay_err.exception.code, principal_registry.E_CARD_AGENT_APPROVER)
            self.assertEqual(len(reg._consumed_signoffs), 1)

    def test_same_watermark_stripped_disk_entries_union_and_heal_ledger(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            rp = Path(td) / "replay.json"
            reg = _new_registry(rp)
            _signoff(reg, "nonce-keep", issued=100, now=100, ttl=10_000)
            key = json.dumps([HUMAN, DIGEST_A, "nonce-keep"])

            # Attacker strips entries while keeping watermark equal to live watermark.
            rp.write_text(json.dumps({"watermark": 100, "entries": {}}), encoding="ascii")

            # Next valid signoff unions memory + disk, preserving nonce-keep and healing disk.
            _signoff(reg, "nonce-next", issued=101, now=101, ttl=10_000)
            on_disk = json.loads(rp.read_text(encoding="ascii"))
            self.assertIn(key, on_disk["entries"])
            self.assertEqual(on_disk["entries"][key], 10_100)

            # Replay is refused on both the live instance and a brand-new instance.
            for instance in (reg, _new_registry(rp)):
                with self.assertRaises(principal_registry.PrincipalRegistryError):
                    _signoff(instance, "nonce-keep", issued=100, now=102, ttl=10_000)

    def test_disk_entry_expiry_truncation_keeps_max_expiry_and_deletion_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            rp = Path(td) / "replay.json"
            reg = _new_registry(rp)
            _signoff(reg, "nonce-long", issued=100, now=100, ttl=10_000)
            key = json.dumps([HUMAN, DIGEST_A, "nonce-long"])

            # Lowering expiry on disk cannot prematurely expire a live in-memory nonce.
            rp.write_text(json.dumps({"watermark": 100, "entries": {key: 105}}), encoding="ascii")
            _signoff(reg, "nonce-after", issued=200, now=200, ttl=10_000)
            on_disk = json.loads(rp.read_text(encoding="ascii"))
            self.assertEqual(on_disk["entries"][key], 10_100)

            # Deleting the replay ledger under a live instance fails closed.
            rp.unlink()
            with self.assertRaises(principal_registry.PrincipalRegistryError):
                _signoff(reg, "nonce-deleted", issued=201, now=201, ttl=10_000)
            with self.assertRaises(principal_registry.PrincipalRegistryError):
                _signoff(reg, "nonce-long", issued=100, now=202, ttl=10_000)

    def test_corrupt_disk_entry_types_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            rp = Path(td) / "replay.json"
            for bad in (
                {"watermark": True, "entries": {}},
                {"watermark": 10, "entries": {"k": True}},
                {"watermark": 10, "entries": {"k": -1}},
            ):
                rp.write_text(json.dumps(bad), encoding="ascii")
                reg = _new_registry(rp)
                with self.subTest(bad=bad), self.assertRaises(principal_registry.PrincipalRegistryError):
                    _signoff(reg, "nonce-bad-disk", issued=100, now=100, ttl=10_000)

    def test_approval_frame_with_params_digest_fails_closed_when_caller_omits_or_mismatches(self) -> None:
        reg = _new_registry()
        verifier = mock.Mock(return_value=True)
        base_body = dict(
            approver={"principal_id": HUMAN},
            card_digest=DIGEST_A,
            decision="approve",
            nonce="nonce-params",
            user_presence_attested=True,
            issued_at_ms=100,
            ttl_ms=10_000,
        )

        # Frame binds params_digest while caller passes params_digest=None -> MUST refuse before verifier.
        for bound_val in (DIGEST_F, None, "", 123):
            frame = effect_card.APPROVAL_SIGN_PREFIX + json.dumps(dict(base_body, params_digest=bound_val)).encode()
            with self.subTest(bound_val=bound_val), self.assertRaises(principal_registry.PrincipalRegistryError):
                _signoff(reg, "nonce-params", message=frame, params_digest=None, verifier=verifier)

        # Frame binds DIGEST_F while caller passes DIGEST_B -> MUST refuse.
        frame_f = effect_card.APPROVAL_SIGN_PREFIX + json.dumps(dict(base_body, params_digest=DIGEST_F)).encode()
        with self.assertRaises(principal_registry.PrincipalRegistryError):
            _signoff(reg, "nonce-params", message=frame_f, params_digest=DIGEST_B, verifier=verifier)

        # Frame omits params_digest while caller requires DIGEST_F -> MUST refuse.
        frame_no_pd = effect_card.APPROVAL_SIGN_PREFIX + json.dumps(base_body).encode()
        with self.assertRaises(principal_registry.PrincipalRegistryError):
            _signoff(reg, "nonce-params", message=frame_no_pd, params_digest=DIGEST_F, verifier=verifier)

        # Conflicting top-level principal_id or non-dict approver -> MUST refuse.
        for spoof in (
            dict(base_body, principal_id="agent:evil"),
            dict(base_body, approver="human:alice"),
            dict(base_body, approver={}),
        ):
            bad_frame = effect_card.APPROVAL_SIGN_PREFIX + json.dumps(spoof).encode()
            with self.subTest(spoof=spoof), self.assertRaises(principal_registry.PrincipalRegistryError):
                _signoff(reg, "nonce-params", message=bad_frame, params_digest=None, verifier=verifier)

        verifier.assert_not_called()

        # Matching params_digest succeeds.
        ok_res = _signoff(reg, "nonce-params", message=frame_f, params_digest=DIGEST_F, verifier=verifier)
        self.assertEqual(ok_res["principal_id"], HUMAN)
        verifier.assert_called_once()

    def test_failed_publish_ledger_runs_zero_side_effects_and_zero_deferred_callbacks(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            rp = Path(td) / "replay.json"
            reg = _new_registry(rp)
            side_effects: list[str] = []
            deferred_fired: list[str] = []

            def before_commit():
                side_effects.append("mutated_external_state")
                principal_registry.defer_post_consume(lambda: deferred_fired.append("default_cb"))
                principal_registry.defer_post_consume(
                    lambda: deferred_fired.append("commit_only_cb"), on_failure=False,
                )
                return "should-not-happen"

            with mock.patch.object(principal_registry, "publish_ledger", side_effect=OSError("disk full")):
                with self.assertRaises(principal_registry.PrincipalRegistryError) as caught:
                    _signoff(reg, "nonce-enospc", before_commit=before_commit)
            self.assertEqual(caught.exception.code, principal_registry.E_CARD_AGENT_APPROVER)
            self.assertEqual(side_effects, [])
            self.assertEqual(deferred_fired, [])
            self.assertEqual(len(reg._consumed_signoffs), 0)
            self.assertEqual(reg._watermark, 0)

    def test_before_commit_abort_rolls_back_disk_and_skips_commit_only_deferred(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            rp = Path(td) / "replay.json"
            reg = _new_registry(rp)

            # Case 1: no prior ledger file exists -> rollback removes tentative file.
            commit_only: list[str] = []
            cleanup_ran: list[str] = []

            def abort_fresh():
                principal_registry.defer_post_consume(lambda: commit_only.append("ran"), on_failure=False)
                principal_registry.defer_post_consume(lambda: cleanup_ran.append("ran"), on_failure=True)
                raise effect_card.EffectCardError("E_HEM05_SURGE_COOLDOWN")

            with self.assertRaises(effect_card.EffectCardError):
                _signoff(reg, "nonce-fresh-abort", issued=100, now=100, before_commit=abort_fresh)
            self.assertFalse(rp.exists())
            self.assertEqual(commit_only, [])
            self.assertEqual(cleanup_ran, ["ran"])
            self.assertEqual(len(reg._consumed_signoffs), 0)

            # Case 2: prior ledger exists -> rollback restores exact prior snapshot and allows retry.
            _signoff(reg, "nonce-committed", issued=100, now=100)
            before_bytes = rp.read_bytes()

            def abort_existing():
                principal_registry.defer_post_consume(lambda: commit_only.append("ran2"), on_failure=False)
                raise KeyboardInterrupt("aborted")

            with self.assertRaises(KeyboardInterrupt):
                _signoff(reg, "nonce-retryable", issued=120, now=120, before_commit=abort_existing)
            self.assertEqual(json.loads(rp.read_bytes()), json.loads(before_bytes))
            self.assertEqual(commit_only, [])

            # Subsequent commit with the same nonce succeeds and fires commit-only callback outside lock.
            lock_state: list[bool] = []

            def succeed_bc():
                principal_registry.defer_post_consume(
                    lambda: (commit_only.append("committed"), lock_state.append(reg._consume_lock.locked())),
                    on_failure=False,
                )
                return "ok"

            out = _signoff(reg, "nonce-retryable", issued=120, now=120, before_commit=succeed_bc)
            self.assertEqual(out["outcome"], "ok")
            self.assertEqual(commit_only, ["committed"])
            self.assertEqual(lock_state, [False])

    def test_post_replacement_publish_failure_rolls_back_or_taints_fail_closed(self) -> None:
        real_publish = principal_registry.publish_ledger

        # Case 1: transient post-replacement OSError on fresh and existing ledgers rolls back disk so retry succeeds.
        for seed in (False, True):
            with self.subTest(seed_existing=seed), tempfile.TemporaryDirectory() as td:
                rp = Path(td) / "replay.json"
                reg = _new_registry(rp)
                if seed:
                    _signoff(reg, "nonce-seed", issued=100, now=100)
                before_bytes = rp.read_bytes() if seed else None
                calls = [0]
                bc_calls: list[str] = []
                deferred_calls: list[str] = []

                def publish_fail_after_replace(path, state, latch, *, sync, replace):
                    calls[0] += 1
                    real_publish(path, state, latch, sync=sync, replace=replace)
                    if calls[0] == 1:
                        raise OSError("simulated dir fsync failure after replace")

                def bc():
                    bc_calls.append("ran")
                    principal_registry.defer_post_consume(lambda: deferred_calls.append("cb"))
                    return "ok"

                with mock.patch.object(principal_registry, "publish_ledger", side_effect=publish_fail_after_replace):
                    with self.assertRaises(principal_registry.PrincipalRegistryError):
                        _signoff(reg, "nonce-post-replace", issued=110, now=110, before_commit=bc)
                self.assertEqual(bc_calls, [])
                self.assertEqual(deferred_calls, [])
                self.assertEqual(reg._latch.state, DioState.CLEAN)
                if seed:
                    self.assertEqual(json.loads(rp.read_bytes()), json.loads(before_bytes))
                else:
                    self.assertFalse(rp.exists())
                # Retry succeeds because tentative entry was cleanly reverted.
                res = _signoff(reg, "nonce-post-replace", issued=110, now=110, before_commit=bc)
                self.assertEqual(res["outcome"], "ok")
                self.assertEqual(bc_calls, ["ran"])
                self.assertEqual(deferred_calls, ["cb"])

        # Case 2: post-replacement EIO already taints latch -> reports indeterminate persistence and stays tainted.
        with tempfile.TemporaryDirectory() as td:
            rp = Path(td) / "replay.json"
            reg = _new_registry(rp)
            _signoff(reg, "nonce-prior", issued=100, now=100)

            def publish_taint_after_replace(path, state, latch, *, sync, replace):
                real_publish(path, state, latch, sync=sync, replace=replace)
                eio = OSError(errno.EIO, "dir fsync EIO")
                latch.taint(eio)
                raise DurableIOError.from_error("dir fsync EIO", "E_DIO_TAINTED_EIO", eio) from eio

            with mock.patch.object(principal_registry, "publish_ledger", side_effect=publish_taint_after_replace):
                with self.assertRaises(principal_registry.PrincipalRegistryError) as caught:
                    _signoff(reg, "nonce-taint", issued=110, now=110, before_commit=lambda: self.fail("must not run"))
            self.assertIn("indeterminate", caught.exception.detail)
            self.assertIsInstance(caught.exception.__cause__, DurableIOError)
            self.assertEqual(reg._latch.state, DioState.TAINTED_EIO)
            with self.assertRaises(principal_registry.PrincipalRegistryError):
                _signoff(reg, "nonce-after-taint", issued=120, now=120)

        # Case 3: post-replacement OSError followed by failed rollback taints latch and reports indeterminate state.
        with tempfile.TemporaryDirectory() as td:
            rp = Path(td) / "replay.json"
            reg = _new_registry(rp)
            _signoff(reg, "nonce-base", issued=100, now=100)

            def always_fail_after_replace(path, state, latch, *, sync, replace):
                real_publish(path, state, latch, sync=sync, replace=replace)
                raise PermissionError("persistent dir fsync failure")

            with mock.patch.object(principal_registry, "publish_ledger", side_effect=always_fail_after_replace):
                with self.assertRaises(principal_registry.PrincipalRegistryError) as caught:
                    _signoff(reg, "nonce-both-fail", issued=110, now=110)
            self.assertIn("indeterminate", caught.exception.detail)
            self.assertIsInstance(caught.exception.__cause__, PermissionError)
            self.assertEqual(reg._latch.state, DioState.TAINTED_EIO)

        # Case 4: real publish_ledger where replace_atomic completes rename then raises on dir sync.
        with tempfile.TemporaryDirectory() as td:
            rp = Path(td) / "replay.json"
            reg = _new_registry(rp)
            real_replace = principal_registry.replace_atomic
            calls = [0]

            def replace_fail_dir_sync(src, dst, *, latch, **kw):
                calls[0] += 1
                real_replace(src, dst, latch=latch, **kw)
                if calls[0] == 1:
                    raise OSError("post-rename dir fsync failed")

            with mock.patch.object(principal_registry, "replace_atomic", side_effect=replace_fail_dir_sync):
                with self.assertRaises(principal_registry.PrincipalRegistryError):
                    _signoff(reg, "nonce-real-pub", issued=110, now=110,
                             before_commit=lambda: self.fail("must not run"))
            self.assertFalse(rp.exists())
            self.assertEqual(reg._latch.state, DioState.CLEAN)
            self.assertEqual(_signoff(reg, "nonce-real-pub", issued=110, now=110)["principal_id"], HUMAN)

    def test_rollback_oserror_taints_latch_and_preserves_exception_chain(self) -> None:
        real_publish = principal_registry.publish_ledger

        # Branch A: fresh ledger rollback unlink raises PermissionError after RuntimeError abort.
        with tempfile.TemporaryDirectory() as td:
            rp = Path(td) / "replay.json"
            reg = _new_registry(rp)
            orig_abort = RuntimeError("callback failed on fresh ledger")
            real_unlink = Path.unlink

            def fail_unlink(self_path, missing_ok=False):
                if self_path == rp:
                    raise PermissionError("unlink denied")
                return real_unlink(self_path, missing_ok=missing_ok)

            with mock.patch.object(Path, "unlink", autospec=True, side_effect=fail_unlink):
                with self.assertRaises(principal_registry.PrincipalRegistryError) as caught:
                    _signoff(reg, "nonce-fresh-rb-err", issued=100, now=100,
                             before_commit=lambda: (_ for _ in ()).throw(orig_abort))
            self.assertEqual(caught.exception.code, principal_registry.E_CARD_AGENT_APPROVER)
            self.assertIn("rollback failed", caught.exception.detail)
            self.assertIsInstance(caught.exception.__cause__, PermissionError)
            self.assertIs(caught.exception.__cause__.__context__, orig_abort)
            self.assertEqual(reg._latch.state, DioState.TAINTED_EIO)
            self.assertEqual(len(reg._consumed_signoffs), 0)
            with self.assertRaises(principal_registry.PrincipalRegistryError):
                _signoff(reg, "nonce-subsequent-1", issued=110, now=110)

        # Branch B: existing ledger rollback restore raises PermissionError after KeyboardInterrupt abort.
        with tempfile.TemporaryDirectory() as td:
            rp = Path(td) / "replay.json"
            reg = _new_registry(rp)
            _signoff(reg, "nonce-existing", issued=100, now=100)
            orig_interrupt = KeyboardInterrupt("callback interrupted on existing ledger")
            calls = [0]

            def fail_on_restore(path, state, latch, *, sync, replace):
                calls[0] += 1
                if calls[0] == 1:
                    return real_publish(path, state, latch, sync=sync, replace=replace)
                raise PermissionError("restore denied")

            with mock.patch.object(principal_registry, "publish_ledger", side_effect=fail_on_restore):
                with self.assertRaises(principal_registry.PrincipalRegistryError) as caught:
                    _signoff(reg, "nonce-existing-rb-err", issued=110, now=110,
                             before_commit=lambda: (_ for _ in ()).throw(orig_interrupt))
            self.assertEqual(caught.exception.code, principal_registry.E_CARD_AGENT_APPROVER)
            self.assertIn("rollback failed", caught.exception.detail)
            self.assertIsInstance(caught.exception.__cause__, PermissionError)
            self.assertIs(caught.exception.__cause__.__context__, orig_interrupt)
            self.assertEqual(reg._latch.state, DioState.TAINTED_EIO)
            with self.assertRaises(principal_registry.PrincipalRegistryError):
                _signoff(reg, "nonce-subsequent-2", issued=120, now=120)

        # Branch C: BaseException interruption during rollback taints latch fail-closed.
        with tempfile.TemporaryDirectory() as td:
            rp = Path(td) / "replay.json"
            reg = _new_registry(rp)
            real_unlink = Path.unlink

            def interrupt_unlink(self_path, missing_ok=False):
                if self_path == rp:
                    raise KeyboardInterrupt("interrupted during rollback")
                return real_unlink(self_path, missing_ok=missing_ok)

            with mock.patch.object(Path, "unlink", autospec=True, side_effect=interrupt_unlink):
                with self.assertRaises(KeyboardInterrupt):
                    _signoff(reg, "nonce-rb-interrupt", issued=100, now=100,
                             before_commit=lambda: (_ for _ in ()).throw(RuntimeError("cb abort")))
            self.assertEqual(reg._latch.state, DioState.TAINTED_EIO)
            self.assertIsInstance(reg._latch.taint_error, OSError)
            with self.assertRaises(DurableIOError) as dio:
                reg._latch.check_writable()
            self.assertEqual(dio.exception.code, "E_DIO_TAINTED_EIO")
            with self.assertRaises(principal_registry.PrincipalRegistryError):
                _signoff(reg, "nonce-subsequent-3", issued=130, now=130)

    def test_nested_transactions_resolve_deferred_callbacks_against_originating_tx(self) -> None:
        outer_reg = _new_registry(None)
        inner_reg = _new_registry(None)

        # Case 1: inner commits (on_failure=False) while outer aborts -> inner commit callback MUST still run.
        events: list[str] = []

        def outer_aborts():
            principal_registry.defer_post_consume(lambda: events.append("outer_commit_only"), on_failure=False)
            principal_registry.defer_post_consume(lambda: events.append("outer_always"), on_failure=True)

            def inner_commits():
                principal_registry.defer_post_consume(lambda: events.append("inner_commit_only"), on_failure=False)
                principal_registry.defer_post_consume(lambda: events.append("inner_always"), on_failure=True)
                return "inner-ok"

            self.assertEqual(_signoff(inner_reg, "inner-ok-1", before_commit=inner_commits)["outcome"], "inner-ok")
            raise ValueError("outer failed")

        with self.assertRaises(ValueError):
            _signoff(outer_reg, "outer-fail-1", before_commit=outer_aborts)
        self.assertEqual(events, ["outer_always", "inner_commit_only", "inner_always"])

        # Case 2: inner aborts (on_failure=False) while outer commits -> inner commit callback MUST NOT run.
        events2: list[str] = []

        def outer_commits():
            principal_registry.defer_post_consume(lambda: events2.append("outer_commit_only"), on_failure=False)

            def inner_aborts():
                principal_registry.defer_post_consume(lambda: events2.append("inner_commit_only"), on_failure=False)
                principal_registry.defer_post_consume(lambda: events2.append("inner_cleanup"), on_failure=True)
                raise RuntimeError("inner failed")

            with self.assertRaises(RuntimeError):
                _signoff(inner_reg, "inner-fail-2", before_commit=inner_aborts)
            return "outer-ok"

        out = _signoff(outer_reg, "outer-ok-2", before_commit=outer_commits)
        self.assertEqual(out["outcome"], "outer-ok")
        self.assertEqual(events2, ["outer_commit_only", "inner_cleanup"])

    def test_in_memory_cap_full_refuses_before_running_before_commit(self) -> None:
        class _CountingStore(OrderedDict):
            def __init__(self) -> None:
                super().__init__()
                self.scans = 0

            def __iter__(self):
                self.scans += 1
                return super().__iter__()

            def values(self):
                self.scans += 1
                return super().values()

            def items(self):
                self.scans += 1
                return super().items()

        reg = _new_registry(None)
        store = _CountingStore()
        reg._consumed_signoffs = store
        side_effects: list[str] = []
        with mock.patch.object(principal_registry, "_CAP", 16):
            # Fill to capacity: one entry expires at 200, remaining 15 expire at 10_100.
            _signoff(reg, "nonce-0", issued=100, now=100, ttl=100)
            for i in range(1, 16):
                _signoff(reg, f"nonce-{i}", issued=100, now=100, ttl=10_000)

            store.scans = 0
            # Unexpired at capacity: must refuse via O(1) heap peek with zero store scans and zero callback calls.
            with self.assertRaises(principal_registry.PrincipalRegistryError):
                _signoff(
                    reg, "nonce-full-1", issued=150, now=150, ttl=10_000,
                    before_commit=lambda: side_effects.append("mutated"),
                )
            # Boundary expiry == watermark (200 == 200): entry is still live, so must refuse with zero scans.
            with self.assertRaises(principal_registry.PrincipalRegistryError):
                _signoff(
                    reg, "nonce-boundary", issued=200, now=200, ttl=10_000,
                    before_commit=lambda: side_effects.append("mutated"),
                )
            self.assertEqual(side_effects, [])
            self.assertEqual(store.scans, 0)

            # Once watermark advances past 200 (201 > 200), expired entry is evicted and new signoff is admitted.
            admitted = _signoff(
                reg, "nonce-admitted", issued=201, now=201, ttl=10_000,
                before_commit=lambda: side_effects.append("admitted") or "ok",
            )
            self.assertEqual(admitted["outcome"], "ok")
            self.assertEqual(side_effects, ["admitted"])
            self.assertEqual(len(reg._consumed_signoffs), 16)
            self.assertEqual(store.scans, 0)


class ApprovalCLIBoundaryHardeningTests(unittest.TestCase):
    def _valid_open(self, **overrides) -> dict:
        approval = {
            "rendered": [
                {"trust": "trusted", "text": "Run the tool?"},
                {"trust": "untrusted", "text": "echo hello"},
            ],
            "revision": 2,
            "digest": "abc123",
            "state": "pending",
        }
        approval.update(overrides)
        return {"code": "ok", "approval": approval}

    def test_rejects_embedded_newlines_and_footer_spoofing_in_rendered_fields(self) -> None:
        payloads = (
            "innocent\nrevision: 99\ndigest: spoofed\nstate: approved",
            "innocent\rrevision: 99",
            "innocent\r\nFAKE TRUSTED",
            "line\x0bbreak",
            "line\x0cbreak",
            "line\x85break",
            "line\u2028break",
            "line\u2029break",
        )
        for text in payloads:
            for trust in ("untrusted", "trusted"):
                with self.subTest(trust=trust, text=text):
                    ans = self._valid_open(rendered=[{"trust": trust, "text": text}])
                    code, out, err = _run_approval(["approval", "open", "a1"], ans)
                    self.assertEqual((code, out), (1, ""))
                    self.assertEqual(json.loads(err)["detail"], "daemon:invalid_approval")

    def test_rejects_ansi_c0_c1_and_bidi_controls_in_rendered_digest_and_state(self) -> None:
        hostile = (
            "\x1b[2K\rFAKE TRUSTED",
            "\x1b[31mred\x1b[0m",
            "\x1b]0;spoof\x07ok",
            "nul\x00byte",
            "bel\x07beep",
            "bs\x08overwrite",
            "del\x7fchar",
            "\x9b2KFAKE",
            "bidi\u202espoof",
        )
        for sample in hostile:
            with self.subTest(field="rendered", sample=sample):
                code, out, err = _run_approval(
                    ["approval", "open", "a1"],
                    self._valid_open(rendered=[{"trust": "untrusted", "text": sample}]),
                )
                self.assertEqual((code, out), (1, ""))
                self.assertEqual(json.loads(err)["detail"], "daemon:invalid_approval")

        for field in ("digest", "state"):
            for sample in ("ok\nstate: approved", "ok\x1b[2K", "ok\rspoof", ""):
                with self.subTest(field=field, sample=sample):
                    code, out, err = _run_approval(["approval", "open", "a1"], self._valid_open(**{field: sample}))
                    self.assertEqual((code, out), (1, ""))
                    self.assertEqual(json.loads(err)["detail"], "daemon:invalid_approval")

    def test_rejects_nonpositive_revision_unknown_trust_and_non_dict_replies(self) -> None:
        for bad_rev in (0, -1, -5, True, False, "2", None):
            with self.subTest(revision=bad_rev):
                code, out, err = _run_approval(["approval", "open", "a1"], self._valid_open(revision=bad_rev))
                self.assertEqual((code, out), (1, ""))
                self.assertEqual(json.loads(err)["detail"], "daemon:invalid_approval")

        for bad_trust in ("bogus_trust", "", "TRUSTED", "UNTRUSTED", None, 1):
            with self.subTest(trust=bad_trust):
                code, out, err = _run_approval(
                    ["approval", "open", "a1"],
                    self._valid_open(rendered=[{"trust": bad_trust, "text": "safe"}]),
                )
                self.assertEqual((code, out), (1, ""))
                self.assertEqual(json.loads(err)["detail"], "daemon:invalid_approval")

        for argv in (
            ["approval", "list"],
            ["approval", "open", "a1"],
            ["approval", "answer", "a1", "deny", "--revision", "1", "--digest", "d"],
        ):
            for non_dict in (None, [], "oops", 42):
                with self.subTest(argv=argv, non_dict=non_dict):
                    code, out, err = _run_approval(argv, non_dict)
                    self.assertEqual((code, out), (1, ""))
                    self.assertEqual(json.loads(err)["code"], "control_api_unavailable")

    def test_print_lines_defense_in_depth_sanitizes_and_marks_untrusted_lines(self) -> None:
        buf = io.StringIO()
        approval_cmd._print_lines(buf, {
            "rendered": [
                {"trust": "trusted", "text": "Header"},
                {"trust": "untrusted", "text": "innocent\nrevision: 99\r\x1b[2KFAKE\x9b2K\u202e"},
            ],
            "revision": 7,
            "digest": "d\x1b[31m1",
            "state": "pending\napproved",
        })
        output = buf.getvalue()
        self.assertNotIn("\x1b", output)
        self.assertNotIn("\x9b", output)
        self.assertNotIn("\u202e", output)
        self.assertNotIn("\r", output)
        lines = output.splitlines()
        self.assertEqual(lines[0], "Header")
        self.assertEqual(lines[1], "  | innocent")
        self.assertEqual(lines[2], "  | revision: 99")
        self.assertTrue(lines[3].startswith("  | FAKE"))
        self.assertEqual(lines[-3:], ["revision: 7", "digest: d1", "state: pending approved"])


if __name__ == "__main__":
    unittest.main()
