"""The DST campaign and its parts: pinned seeds, determinism, defect variants, reducer, witness, guard.

Run from the repository root with core/ on PYTHONPATH:

    python -W error::ResourceWarning -m unittest discover -s core/tests/dst -t core -v
"""

import importlib.util
import io
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

if __package__:
    from . import campaign, faults, guard, ports, reduce, sim
else:                       # loaded by file path (the CI gate's runner): load this folder as a package
    import importlib.util
    _HERE = os.path.dirname(os.path.abspath(__file__))
    _SPEC = importlib.util.spec_from_file_location("recursion_dst", os.path.join(_HERE, "__init__.py"),
                                                   submodule_search_locations=[_HERE])
    _PACKAGE = importlib.util.module_from_spec(_SPEC)
    sys.modules["recursion_dst"] = _PACKAGE
    _SPEC.loader.exec_module(_PACKAGE)
    from recursion_dst import campaign, faults, guard, ports, reduce, sim

FAMILIES = faults.FAMILIES
Recipe = sim.Recipe
CORE = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

# Each defect variant, the recipe that shows it, the invariant it breaks and its first failing step.
PINS = {
    "lost_approval": (Recipe(0, FAMILIES, "lost_approval"), "approval_before_dispatch", 8),
    "late_stop": (Recipe(1, FAMILIES, "late_stop"), "stop_barrier", 44),
    "replay_after_crash": (Recipe(5, FAMILIES, "replay_after_crash"), "execution_unique", 31),
    "stale_lease": (Recipe(13, FAMILIES, "stale_lease"), "lease_fencing", 24),
    "chunk_reorder": (Recipe(1, ("reorder",), "chunk_reorder"), "ordered_chunks", 38),
}


def free_threaded_run() -> bool:
    return str(sys._xoptions.get("gil", "")) == "0"


def check_c_module():
    path = os.path.join(os.path.dirname(CORE), "tools", "check_c_w2_1a_dst.py")
    spec = importlib.util.spec_from_file_location("dst_check_c", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class DstCampaignTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.pool = campaign.StorePool()

    @classmethod
    def tearDownClass(cls):
        cls.pool.close()

    def run_recipe(self, recipe):
        return self.pool.run(recipe)

    def assertViolation(self, outcome, code, step=None):
        self.assertIsNotNone(outcome.violation, "expected %s, the run passed" % code)
        self.assertEqual(outcome.violation.code, code, outcome.violation)
        if step is not None:
            self.assertEqual(outcome.violation.step, step, outcome.violation)

    def assertClean(self, outcome):
        self.assertIsNone(outcome.violation, "seed %d: %r" % (outcome.seed, outcome.violation))

    def assertGilState(self):
        if free_threaded_run():
            self.assertIs(sys._is_gil_enabled(), False)

    def assertPinned(self, recipe, code, step):
        """Fails at exactly ``step``; the prefix before it is clean; the same run without the defect is clean."""
        self.assertViolation(self.run_recipe(recipe), code, step)
        self.assertClean(self.run_recipe(recipe._replace(max_steps=step - 1)))
        self.assertClean(self.run_recipe(recipe._replace(defect=None)))

    def test_dst_check_c_malformed_reports(self):
        check = check_c_module()
        frame = '  File "test.py", line 12, in test_example'
        report = "\n".join([
            "test_example (suite.Case.test_example) ... FAIL", "", check.SEP_EQ,
            "FAIL: test_example (suite.Case.test_example)", check.SEP_DASH,
            "Traceback (most recent call last):", frame, "    self.assertTrue(False)",
            "AssertionError: False is not true", "", check.SEP_DASH,
            "Ran 1 test in 0.001s", "", "FAILED (failures=1)", "",
        ])
        self.assertIsNone(check.classify_killed(1, "", report))
        caret = report.replace("    self.assertTrue(False)", "    self.assertTrue(False)\n    ~~~~^^^^^^^^^^^^^^^^^")
        self.assertIsNone(check.classify_killed(1, "", caret))
        for stdout in (" ", "\n", "\t"):
            self.assertIsNotNone(check.classify_killed(1, stdout, report))
            self.assertIsNotNone(check.classify_ok(0, stdout, "\nRan 20 tests in 0.001s\n\nOK\n"))
        diff = report.replace("AssertionError: False is not true",
                              "AssertionError: before != after\n- before\n+ after")
        self.assertIsNone(check.classify_killed(1, "", diff))
        continued = caret.replace("AssertionError:", "                     False)\n                     ^^^^^^\n"
                                  "AssertionError:")
        self.assertIsNone(check.classify_killed(1, "", continued))
        for parent_failure in (False, True):
            class ReportCase(unittest.TestCase):
                def test_report(case):
                    with case.subTest(part=1):
                        case.assertEqual([1, 2], [3])
                    if parent_failure:
                        case.fail("parent failure")
            ReportCase.__qualname__ = "ReportCase"
            output = io.StringIO()
            unittest.TextTestRunner(stream=output, verbosity=2).run(ReportCase("test_report"))
            self.assertIsNone(check.classify_killed(1, "", output.getvalue()), output.getvalue())
        bad = [
            report.replace(frame, '  File "test.py", line nope, in test_example'),
            report.replace(frame, '  File "test.py"'),
            report.replace("    self.assertTrue(False)\n", ""),
            report.replace("    self.assertTrue(False)", "    RuntimeError: unrelated"),
            report.replace(frame, frame + "\n    Traceback (most recent call last):"),
            report.replace("AssertionError: False is not true",
                           "AssertionError: embedded Traceback (most recent call last):"),
            report.replace("AssertionError: False is not true", "AssertionError: bad\nRuntimeError: unrelated"),
            report.replace("AssertionError: False is not true", "AssertionError: bad\n    RuntimeError: unrelated"),
            report.replace("AssertionError: False is not true", "AssertionError: bad\nunrelated output"),
            report.replace("AssertionError: False is not true", "AssertionError: bad\n123"),
            report.replace("AssertionError: False is not true", "AssertionError: bad\n- unrelated\n+ output"),
            report.replace(frame, '  File "test.py", line 0, in test_example'),
            report.replace("FAIL: test_example", "FAIL: test_unrelated"),
            report.replace("... FAIL", "... ok"),
            report.replace("... FAIL", "..."),
            report.replace("failures=1", "failures=2"),
            report.replace("Ran 1 test", "Ran 2 tests"),
        ]
        for index, broken in enumerate(bad):
            with self.subTest(case=index):
                self.assertIsNotNone(check.classify_killed(1, "", broken))

    def test_dst_check_c_write_failure_isolated(self):
        check = check_c_module()
        before = check.tree_digest()
        real_open = open
        writes = []

        def fail_write(path, mode="r", *args, **kwargs):
            if mode == "wb":
                self.assertFalse(os.path.abspath(path).startswith(check.CORE + os.sep))
                writes.append(path)
                with real_open(path, mode) as handle:
                    handle.write(b"partial")
                raise OSError("injected partial write failure")
            return real_open(path, mode, *args, **kwargs)

        _, name, original, replacement, _ = check.MUTANTS[2]
        with mock.patch.object(check, "open", fail_write, create=True):
            with self.assertRaisesRegex(OSError, "injected partial write failure"):
                check.run_mutant(name, original, replacement, check.MODULE)
        self.assertEqual(len(writes), 1)
        self.assertEqual(check.tree_digest(), before)
        real_relpath = os.path.relpath
        def _cross_drive(p, start=os.curdir):
            if not os.path.abspath(p).startswith(os.path.abspath(start)):
                raise ValueError("path is on mount C:, start on mount D:")
            return real_relpath(p, start)
        with mock.patch.object(os.path, "relpath", side_effect=_cross_drive):
            with self.assertRaises(SystemExit):
                check.run_mutant(name, "__missing_mutant_line__", replacement, check.MODULE)
        with tempfile.TemporaryDirectory(prefix="cw21-eol-") as scratch:
            for label, eol in (("lf", b"\n"), ("crlf", b"\r\n")):
                with self.subTest(eol=label):
                    sample = os.path.join(scratch, f"sample_{label}.py")
                    raw = eol.join((b"header", original.encode("ascii"), b"footer")) + eol
                    with open(sample, "wb") as handle:
                        handle.write(raw)
                    saved = check.apply(sample, original, replacement)
                    self.assertEqual(saved, raw)
                    with open(sample, "rb") as handle:
                        mutated = handle.read()
                    expected = eol.join((b"header", replacement.encode("ascii"), b"footer")) + eol
                    self.assertEqual(mutated, expected)

    def test_dst_reducer_preserves_cap_liveness(self):
        recipe = Recipe(0, ())
        with mock.patch.object(sim, "DEFAULT_MAX_STEPS", 1):
            self.assertViolation(self.run_recipe(recipe), "liveness", 1)
            witness = reduce.reduce(recipe, self.run_recipe)
            self.assertIsNone(witness.recipe.max_steps)
            self.assertEqual(witness.violation, ("liveness", 1))
            self.assertViolation(reduce.replay(witness, self.run_recipe), "liveness", 1)

    def test_dst_reducer_rejects_lost_violation(self):
        recipe = Recipe(0, (), "lost_approval")
        base = self.run_recipe(recipe)
        self.assertViolation(base, "approval_before_dispatch")
        for violation in (None, sim.Violation("liveness", base.steps, "different")):
            with self.subTest(violation=violation):
                run = mock.Mock(side_effect=[base, base._replace(violation=violation)])
                with self.assertRaisesRegex(ValueError, "reduction lost the original violation"):
                    reduce.reduce(recipe, run)

    def test_dst_ack_requires_durable_stop(self):
        original = sim.Writer._on_stop
        violating_steps = []

        def early_ack(writer):
            label = original(writer)
            if label.endswith(":stop:latched"):
                self.assertGreater(writer.sink.stop_epoch, 0)
                self.assertFalse(writer.sim.verifier.durable_stops)
                # Even dishonest daemon bookkeeping cannot stand in for durable evidence.
                writer.stop_persisted = True
                writer._ack_stop()
                violating_steps.append(writer.sim.step_no)
            return label

        with mock.patch.object(sim.Writer, "_on_stop", early_ack):
            outcome = self.run_recipe(Recipe(1, ()))
        self.assertEqual(violating_steps, [outcome.steps])
        self.assertViolation(outcome, "stop_barrier", violating_steps[0])
        self.assertEqual(outcome.violation.detail, "Stop ACK issued before durable Stop persistence")

    def test_dst_guard_refuses_dir_fd(self):
        with tempfile.TemporaryDirectory(prefix="dst-dir-fd-") as scratch:
            path = os.path.join(scratch, "allowed")
            with guard.active(scratch):
                with self.assertRaisesRegex(guard.GuardViolation, "os.open:dir_fd"):
                    os.open(path, os.O_CREAT | os.O_WRONLY, dir_fd=0)
                with self.assertRaisesRegex(guard.GuardViolation, "os.open:dir_fd"):
                    os.open("relative", os.O_RDONLY, dir_fd=0)
                fd = os.open(path, os.O_CREAT | os.O_WRONLY, dir_fd=None)
                os.close(fd)
            self.assertTrue(os.path.isfile(path))

    # -- the campaign

    def test_dst_2000_seeds_zero_violations(self):
        report = campaign.run_campaign(campaign.FULL)
        self.assertEqual(len(report.outcomes), 2000)
        self.assertEqual([o.seed for o in report.outcomes], list(range(2000)))
        first = report.violations[:3]
        self.assertEqual(first, [], [(o.seed, o.violation) for o in first])
        for family in FAMILIES:
            self.assertGreater(report.injected[family], 0, family)

    def test_dst_serial_equals_parallel(self):
        self.assertGilState()
        forward = campaign.run_campaign(campaign.SHORT)
        backward = campaign.run_campaign(campaign.SHORT, reverse=True)
        parallel = campaign.run_campaign(campaign.SHORT, workers=4)
        self.assertEqual(forward.digest, backward.digest)
        self.assertEqual(forward.digest, parallel.digest)
        self.assertEqual([o.record() for o in forward.outcomes], [o.record() for o in parallel.outcomes])

    def test_dst_corpus_digest_pinned(self):
        self.assertGilState()
        pins = campaign.pinned()
        self.assertEqual(sorted(pins), ["0..199", "0..1999"])
        full = campaign.run_campaign(campaign.FULL, workers=4)
        self.assertEqual(full.digest, pins["0..1999"])
        self.assertEqual(campaign.run_campaign(campaign.SHORT).digest, pins["0..199"])
        flags = ["-X", "gil=%s" % sys._xoptions["gil"]] if "gil" in sys._xoptions else []
        for hashseed in ("0", "4242"):
            env = dict(os.environ, PYTHONHASHSEED=hashseed, PYTHONPATH=CORE, PYTHONDONTWRITEBYTECODE="1")
            child = subprocess.run([sys.executable, *flags, "-B", "-m", "tests.dst.campaign", "--seeds", "0..199"],
                                   cwd=CORE, env=env, capture_output=True, text=True, timeout=300)
            self.assertEqual(child.returncode, 0, child.stderr)
            self.assertIn("digest=" + pins["0..199"], child.stdout, (hashseed, child.stdout))

    # -- defects and invariants

    def test_dst_reproduces_known_defects(self):
        for name, (recipe, code, step) in PINS.items():
            with self.subTest(defect=name):
                self.assertPinned(recipe, code, step)

    def test_dst_torn_group_rejected(self):
        store, log = self.pool.lease()
        for script in ({"partial_write": [0]}, {"wal_cut": [0]}):
            with self.subTest(script=sorted(script)):
                durable = ports.StoreDurable(store, log + "-" + sorted(script)[0].replace("_", "-"),
                                             faults.ScriptedFaults(script))
                durable.grant(1)
                with self.assertRaises(faults.Crash):
                    durable.write("approval", 1, 1, "approval-1")
                self.assertEqual(durable.write("approval", 2, 1, "approval-2"), ("ok", 2))
                scan = durable.scan()
                self.assertEqual(scan.accepted, [(2, "approval", 2, 1)])
                self.assertEqual(scan.rejected, [1])
        torn = rejected = 0
        for seed in range(40):
            outcome = self.run_recipe(Recipe(seed, ("crash", "partial_write", "wal_cut")))
            self.assertClean(outcome)
            torn += outcome.stats["verifier"]["torn_seen"]
            rejected += outcome.stats["verifier"]["rejected"]
        self.assertGreater(torn, 0)
        self.assertGreater(rejected, 0)

    def test_dst_reorder_defect_found(self):
        recipe, code, step = PINS["chunk_reorder"]
        self.assertPinned(recipe, code, step)
        reordered = 0
        for seed in range(40):
            outcome = self.run_recipe(Recipe(seed, ("reorder",)))
            self.assertClean(outcome)
            reordered += outcome.stats["wire"]["reordered"]
        self.assertGreater(reordered, 0)

    def test_dst_partition_heal_keeps_packets(self):
        wire = ports.SimWire(faults.ScriptedFaults())
        wire.send("daemon", {"op": "control", "id": 1})
        wire.partition()
        wire.send("daemon", {"op": "control", "id": 2})
        wire.send("client", {"op": "ack", "id": 3})
        self.assertFalse(wire.busy())
        self.assertEqual(wire.stats["held"], 2)
        wire.heal()
        delivered = []
        while wire.busy():
            delivered.append(wire.next_delivery())
        self.assertEqual([(dest, packet["id"]) for dest, packet in delivered],
                         [("daemon", 1), ("daemon", 2), ("client", 3)])
        held = 0
        for seed in range(40):
            outcome = self.run_recipe(Recipe(seed, ("partition",)))
            self.assertClean(outcome)
            held += outcome.stats["wire"]["held"]
        self.assertGreater(held, 0)

    def test_dst_late_stop_first_step(self):
        recipe, code, step = PINS["late_stop"]
        outcome = self.run_recipe(recipe)
        self.assertViolation(outcome, code, step)
        self.assertEqual(outcome.violation.detail, "Stop ACK issued before the epoch latched")
        self.assertClean(self.run_recipe(recipe._replace(max_steps=step - 1)))
        latched = self.run_recipe(recipe._replace(defect=None))
        self.assertClean(latched)
        self.assertTrue(latched.stopped)

    def test_dst_violation_reported_at_first_step(self):
        for name in ("lost_approval", "stale_lease"):
            recipe, code, step = PINS[name]
            with self.subTest(defect=name):
                self.assertViolation(self.run_recipe(recipe), code, step)
                self.assertViolation(self.run_recipe(recipe._replace(max_steps=step)), code, step)
                self.assertClean(self.run_recipe(recipe._replace(max_steps=step - 1)))
        store, log = self.pool.lease()
        run = sim.Sim(Recipe(2), store, log)
        outcome = run.run()
        self.assertClean(outcome)
        self.assertEqual(run.verifier.stats["checks"], outcome.steps + 1)

    def test_dst_duplicate_execution_caught(self):
        recipe, code, step = PINS["replay_after_crash"]
        outcome = self.run_recipe(recipe)
        self.assertViolation(outcome, "execution_unique", step)
        self.assertIn("ran 2 times", outcome.violation.detail)
        self.assertClean(self.run_recipe(recipe._replace(defect=None)))

    # -- the guard

    def test_dst_guard_blocks_real_io(self):
        here = os.path.abspath(__file__)
        seen = []
        go = threading.Event()

        def other_thread():
            go.wait(30)
            seen.append(type(time.monotonic()).__name__)

        helper = threading.Thread(target=other_thread)
        helper.start()
        with tempfile.TemporaryDirectory(prefix="dst-guard-") as scratch:
            inside = os.path.join(scratch, "allowed.txt")
            with guard.active(scratch):
                with self.assertRaises(guard.GuardViolation):
                    socket.socket()
                with self.assertRaises(guard.GuardViolation):
                    socket.create_connection(("127.0.0.1", 9))
                with self.assertRaises(guard.GuardViolation):
                    time.sleep(0)
                with self.assertRaises(guard.GuardViolation):
                    time.time()
                with self.assertRaises(guard.GuardViolation):
                    time.monotonic()
                with self.assertRaises(guard.GuardViolation):
                    time.perf_counter()
                with self.assertRaises(guard.GuardViolation):
                    threading.Thread(target=lambda: None).start()
                with self.assertRaises(guard.GuardViolation):
                    open(here, "rb")
                with self.assertRaises(guard.GuardViolation):
                    os.open(here, os.O_RDONLY)
                with open(inside, "w", encoding="ascii") as handle:
                    handle.write("scratch\n")
                go.set()
                helper.join(30)
            self.assertEqual(seen, ["float"])
            time.sleep(0)
            self.assertIsInstance(time.time(), float)
            self.assertFalse(hasattr(time.sleep, "__wrapped__"))
            self.assertFalse(hasattr(time.time, "__wrapped__"))
            with open(inside, "r", encoding="ascii") as handle:
                self.assertEqual(handle.read(), "scratch\n")

    # -- the reducer and the witness

    def test_dst_reducer_local_minimal(self):
        recipe, code, _ = PINS["replay_after_crash"]
        witness = None
        try:
            witness = reduce.reduce(recipe, self.run_recipe)
        except ValueError:
            pass
        self.assertIsNotNone(witness, "the reducer lost the original violation")
        self.assertIsNotNone(witness.violation, "the reduced recipe no longer fails")
        self.assertEqual(witness.violation[0], code)
        self.assertEqual(witness.violation[1], witness.recipe.max_steps)
        self.assertIn("crash", witness.recipe.families)
        self.assertLess(len(witness.recipe.families), len(FAMILIES))
        self.assertTrue(set(witness.recipe.families) <= set(recipe.families))
        self.assertClean(self.run_recipe(witness.recipe._replace(max_steps=witness.recipe.max_steps - 1)))
        for family in witness.recipe.families:
            fewer = witness.recipe._replace(families=tuple(f for f in witness.recipe.families if f != family),
                                            max_steps=None)
            outcome = self.run_recipe(fewer)
            self.assertFalse(outcome.violation is not None and outcome.violation.code == code, family)
        reduce.replay(witness, self.run_recipe)
        self.assertEqual(reduce.reduce(recipe, self.run_recipe), witness)

    def test_dst_witness_roundtrip(self):
        recipe, code, step = PINS["lost_approval"]
        witness = reduce.witness_of(recipe, self.run_recipe(recipe))
        self.assertEqual(witness.violation, (code, step))
        text = reduce.dump_witness(witness)
        self.assertTrue(text.isascii())
        self.assertEqual(reduce.parse_witness(text), witness)
        self.assertEqual(reduce.dump_witness(reduce.parse_witness(text)), text)
        reduce.replay(witness, self.run_recipe)
        with self.assertRaises(AssertionError):
            reduce.replay(witness._replace(trace="0" * 64), self.run_recipe)
        clean = Recipe(7, ("loss_dup", "reorder"), None, 50)
        self.assertEqual(reduce.parse_recipe(reduce.dump_recipe(clean)), clean)

    def test_dst_recipe_closed_schema(self):
        good = reduce.recipe_object(Recipe(3, ("crash", "reorder"), "late_stop", 40))
        self.assertEqual(reduce.recipe_from(dict(good)), Recipe(3, ("crash", "reorder"), "late_stop", 40))
        bad = [
            dict(good, note="extra"),
            {k: v for k, v in good.items() if k != "defect"},
            dict(good, seed=True),
            dict(good, seed=-1),
            dict(good, families=["crash", "bogus"]),
            dict(good, families=["reorder", "crash"]),
            dict(good, families=["crash", "crash"]),
            dict(good, defect="unknown_defect"),
            dict(good, max_steps=0),
            dict(good, schema="recursion-dst/recipe/v0"),
        ]
        for obj in bad:
            with self.subTest(obj=obj):
                with self.assertRaises(ValueError):
                    reduce.recipe_from(obj)
        text = reduce.dump_recipe(Recipe(3))
        for broken in ('{"seed":1,' + text[1:], text[:-1] + ',"note":1}', text.replace("3", chr(0x663)),
                       text.replace('"max_steps":null', '"max_steps":NaN')):
            with self.subTest(text=broken.encode("ascii", "backslashreplace")):
                with self.assertRaises(ValueError):
                    reduce.parse_recipe(broken)
        recipe, _, _ = PINS["lost_approval"]
        witness = reduce.dump_witness(reduce.witness_of(recipe, self.run_recipe(recipe)))
        for broken in (witness[:-1] + ',"extra":0}', witness.replace('"step":', '"note":0,"step":')):
            with self.subTest(witness=broken):
                with self.assertRaises(ValueError):
                    reduce.parse_witness(broken)


if __name__ == "__main__":
    unittest.main()
