"""Portable regression tests for the W3.1b proof and evidence gates."""

import inspect, io, json, re, subprocess, sys, tempfile, time, unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

REPO = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(REPO), str(REPO / "core")]

from recursion_core.plugin_host.shm_ring import ShmRing
from verification.anti_vacuity import run_all_surfaces, surface_a_anticheat as a
from verification.anti_vacuity import surface_b_ast_binder as b, surface_c_mutation_gate as c
from verification.tla import specular_trace_driver as traces

VERIFY = REPO / "verification"
VERUS = VERIFY / "verus/src"
KANI = VERIFY / "kani/src"
LOCK = VERIFY / "toolchains.lock.json"
CATALOG = VERIFY / "anti_vacuity/mutants_catalog.json"

class AntiVacuityGateTests(unittest.TestCase):
    def setUp(self):
        self.catalog = json.loads(CATALOG.read_text("ascii"))
        self.inventory = self.catalog["inventory"]
        self.bindings = {row["target_id"]: row for row in self.catalog["bindings"]}
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))

    def write(self, relative, text):
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8", newline="\n")
        return path

    def copy_proof(self, binding):
        relative = binding["proof_file"]
        return self.write(relative, (REPO / relative).read_text("utf-8"))

    def assertCodes(self, violations, *codes):
        self.assertCountEqual([v.code for v in violations], codes, violations)

    def killed_seeds(self):
        return [dict(id=r["id"], target_id=r["target_id"], status="killed", exit_code=1, evidence="assertion failed")
                for r in self.catalog["seeded"]]

    def test_seeded_assume_false(self):
        """AT-W31B-01. Reject proof shortcuts but allow a scoped Kani assumption."""
        ring = VERUS / "ring_proofs.rs"
        clean = ring.read_text("ascii")
        self.assertEqual(a.check_a1_forbidden_tokens([ring]), [])
        harness = KANI / "shm_aliasing_harnesses.rs"
        self.assertIn("kani::assume(", harness.read_text("ascii"))
        self.assertEqual(a.check_a1_forbidden_tokens([harness]), [])
        start = clean.index("pub proof fn lemma_push")
        body = clean.index("{", start) + 1
        for token in ("assume(false);", "admit();", "let x = n; assume(x > 0);", "#[verifier::truncate]"):
            with self.subTest(token=token):
                pos = start if token.startswith("#") else body
                path = self.write(ring.name, clean[:pos] + token + "\n" + clean[pos:])
                self.assertCodes(a.check_a1_forbidden_tokens([path]), "E_AV_FORBIDDEN_TOKEN")

        # Text in diagnostics and nested comments is not an executable assumption.
        inert = '/* admit(); /* assume(false); */ */ let note = "assume(x > 0)";'
        path = self.write(ring.name, clean[:body] + inert + clean[body:])
        self.assertEqual(a.check_a1_forbidden_tokens([path]), [])

    def test_seeded_external_body(self):
        """AT-W31B-02. An unlisted trust boundary on capability_lattice::meet fails."""
        manifest = self.catalog["tcb_allowlist"]
        function = "fn meet(left: u64, right: u64) -> u64 { left & right }\n"
        name = "capability_lattice.rs"
        path = self.write(name, "pub " + function)
        self.assertEqual(a.check_a2_tcb_manifest([path], manifest), [])
        for marker in ("#[verifier::external_body]", "#[verifier::external]", 'extern "C"',
                       "#[verifier(external_body)]", "#[cfg_attr(verus_keep_ghost, verifier::external_body)]",
                       "#[verifier::external_fn_specification]", "#![verifier::external_body]",
                       "#[verifier::assume_specification]", "#[verifier::external_type_specification]",
                       "#[verifier::external_trait_specification]", "#[verifier::external_derive]"):
            with self.subTest(marker=marker):
                prefix = marker + "\npub " if marker.startswith("#") else "pub " + marker + " "
                path = self.write(name, prefix + function)
                drift = a.check_a2_tcb_manifest([path], manifest)
                self.assertCodes(drift, "E_AV_TCB_DRIFT")
                self.assertTrue(drift[0].detail.startswith("meet "))
                if marker.startswith("#"):
                    self.assertCodes(a.check_a1_forbidden_tokens([path]), "E_AV_FORBIDDEN_TOKEN")
        path = self.write(name, "pub assume_specification [ f ](x: u64) ensures x == x;")
        self.assertCodes(a.check_a1_forbidden_tokens([path]), "E_AV_FORBIDDEN_TOKEN")
        self.assertCodes(a.check_a2_tcb_manifest([path], manifest), "E_AV_TCB_DRIFT")

    def test_weakened_postcondition(self):
        """AT-W31B-03. Detect a weakened PV-06 even if its verifier reports success."""
        binding = self.bindings["PV-06"]
        self.assertEqual(binding["proof_fn"], "lemma_step_conserves")
        path = self.copy_proof(binding)
        self.assertEqual(path.name, "escrow_proofs.rs")
        original = path.read_text("ascii")
        self.assertEqual(b.check_spec(binding, original), [])
        start = original.index("proof fn lemma_step_conserves")
        post = original.index("ensures", start)
        body = original.index("{", post)
        self.assertIn("conserved(step(g, ev))", original[post:body])
        weakened = original[:post] + "ensures true,\n" + original[body:]
        self.write(binding["proof_file"], weakened)
        drift = b.check_spec(binding, path.read_text("ascii"))
        self.assertCodes(drift, "E_AV_SPEC_DRIFT")
        self.assertIn("PV-06", drift[0].detail)

        rows = self.killed_seeds()
        self.assertTrue(c.evaluate_seeded_results(self.catalog, rows).ok)
        survivor = next(row for row in rows if row["id"] == "M-06")
        self.assertEqual(survivor["target_id"], "PV-06")
        survivor.update(status="survived", exit_code=0)
        result = c.evaluate_seeded_results(self.catalog, rows)
        self.assertFalse(result.ok)
        self.assertEqual(result.metrics["survivors"], ["M-06"])
        self.assertCodes(result.violations, "E_AV_SEEDED_SURVIVOR", "E_AV_KILL_FLOOR")

    def test_vacuous_requires(self):
        """AT-W31B-04. Check contradictions separately from a missing witness."""
        lemma = ("proof fn lemma_positive(x: int, a: bool, n: nat)\n"
                 "    requires x > 0, a,\n    ensures x >= 0,\n{}\n")
        witness = "proof fn witness_positive() { lemma_positive(1, true, 0); }\n"
        path = self.write("positive.rs", lemma + witness)
        self.assertEqual(a.check_a6_requires_witness([path]), [])
        for clause in ("requires false", "requires x != x", "requires a && !a", "requires n < 0",
                       "requires 0 > 1", "requires !true", "requires x > 1, x < 1",
                       "requires x == 1, x != 1", "requires x != 1, x >= 1, x <= 1"):
            with self.subTest(clause=clause):
                changed = lemma.replace("requires x > 0, a", clause)
                self.write(path.name, changed + witness)
                errors = a.check_a6_requires_witness([path])
                self.assertCodes(errors, "E_AV_VACUOUS_PRE")
                self.assertEqual(errors[0].detail, "lemma_positive")

        # A witness in another file must not satisfy the unwitnessed module.
        missing = self.write("missing.rs", lemma)
        errors = a.check_a6_requires_witness([missing, VERUS / "ring_proofs.rs"])
        self.assertCodes(errors, "E_AV_VACUOUS_PRE")
        self.assertEqual(errors[0].detail, "missing concrete witness")
        self.assertTrue(errors[0].path.endswith(missing.name))
        indirect = "proof fn relay() { lemma_positive(1, true, 0); }\n"
        for call, expected in (("relay();", []), ("", ["E_AV_VACUOUS_PRE"])):
            with self.subTest(call=call):
                code = lemma.replace("x > 0, a", "x >= 1, x != 2, x <= 1")
                self.write(path.name, code + indirect + "proof fn witness_local() { " + call + " }\n")
                self.assertCodes(a.check_a6_requires_witness([path]), *expected)

    def test_stale_binding_under_10ms(self):
        """AT-W31B-05. Time each stale bind, including disk reads and source indexing."""
        rust = self.bindings["PV-01"].copy()
        self.copy_proof(rust)
        source = ("struct RingState { head: u64 }\nimpl RingState {\n"
                  "    pub fn push(&mut self, n: u64) -> u64 { self.head += n; self.head }\n}\n")
        self.assertEqual(rust["prod_symbol"], "RingState::push")
        rust["prod_body_hash"] = b.extract_rust_fn_body_hash(source, rust["prod_symbol"])
        python = self.bindings["PT-01"]
        self.copy_proof(python)
        self.assertEqual(python["prod_symbol"], "ShmRing.push")
        method = "class ShmRing:\n" + inspect.getsource(ShmRing.push)
        self.assertEqual(b.extract_python_symbol_hash(method, python["prod_symbol"]), python["prod_body_hash"])

        cases = ((rust, source, "self.head += n;", "self.head += 1;"),
                 (python, method, "self._words[8] = head + pad + total", "self._words[8] = head + total"))
        for binding, clean, before, after in cases:
            with self.subTest(symbol=binding["prod_symbol"]):
                self.assertEqual(clean.count(before), 1)
                path = binding["prod_file"]
                catalog = {"bindings": [binding]}
                self.write(path, clean)
                baseline = b.bind_all(catalog, self.root, require_native=True)
                self.assertTrue(baseline.ok, baseline.violations)
                changed = clean.replace(before, after)
                # Verify the mutation on disk before timing the binding itself.
                mutated = self.write(path, changed)
                self.assertEqual(mutated.read_text("utf-8"), changed)
                start = time.perf_counter()
                stale = b.bind_all(catalog, self.root, require_native=True)
                elapsed_ms = (time.perf_counter() - start) * 1000
                self.assertFalse(stale.ok)
                self.assertCodes(stale.violations, "E_AV_STALE_BINDING")
                self.assertEqual(stale.violations[0].path, path)
                self.assertIn("production body hash changed", stale.violations[0].detail)
                self.assertLess(elapsed_ms, 10.0, stale.metrics)

    def test_python_binding_ignores_docs_but_tracks_blocks(self):
        code = "def f(x):\n    if x:\n        x += 1\n        return x\n"
        docs = '"""module"""\n' + code.replace("    if", '    "doc"\n    if').replace("if x:", "if x:  # guard")
        self.assertEqual(b._prod_module_hash("m.py", code), b._prod_module_hash("m.py", docs))
        self.assertEqual(original := b.extract_python_symbol_hash(code, "f"), b.extract_python_symbol_hash(docs, "f"))
        self.assertNotEqual(original, b.extract_python_symbol_hash(code.replace("        return", "    return"), "f"))
        self.assertNotIn(original, [b.extract_python_symbol_hash(code.replace("    if", body + "    if"), "f") for body in ('    "doc"; evil()\n', '    "doc"\n    "second"\n', '    f"{evil()}"\n')])

    def test_kani_unreachable_cover(self):
        """AT-W31B-06. Distinguish vacuous covers from dead panic checks."""
        harness = "#[kani::proof]\nfn h() { kani::cover!(true); }\n"
        path = self.write("cover.rs", harness)
        self.assertEqual(a.check_a4_kani_reachability([path]), [])
        self.write(path.name, harness.replace("kani::cover!(true);", "assert!(true);"))
        self.assertCodes(a.check_a4_kani_reachability([path]), "E_AV_UNREACHABLE")
        status = "Check 6: h.cover.1\n\t - Status: UNREACHABLE"
        incomplete = "** 1 of 2 cover properties satisfied"
        for output in (status, incomplete, "Status: UNREACHABLE", "Status: UNSATISFIABLE",
                       "    Check  6 : h.COVER.1\n  - Status: unsatisfiable",
                       "** 0 of 2 cover properties satisfied", "** 0 of 0 cover properties satisfied",
                       "cover property was UNREACHABLE", "cover: UNSATISFIABLE",
                       "Check 3: h.panic.1\n - Status: SUCCESS\n" + status):
            with self.subTest(output=output):
                errors = a.check_a4_kani_reachability([], output)
                self.assertCodes(errors, "E_AV_UNREACHABLE")
        combined = a.check_a4_kani_reachability([], status + "\n" + incomplete)
        self.assertCodes(combined, "E_AV_UNREACHABLE", "E_AV_UNREACHABLE")
        self.assertEqual([v.detail for v in combined], ["- Status: UNREACHABLE", incomplete])

        passed = "".join(f"Check {i}: {name}\n - Status: {state}\n" for i, (name, state) in enumerate((
            ("h.cover.1", "SATISFIED"), ("h.cover.2", "SATISFIED"), ("core::fmt.panic.1", "UNREACHABLE"),
            ("h.unreachable.1", "UNREACHABLE"), ("std::fmt::Arguments::<'_>::from_str.panic.1", "UNREACHABLE")), 6))
        passed += "** 0 of 118 failed (3 unreachable)\n** 2 of 2 cover properties satisfied\n"
        self.assertEqual(a.check_a4_kani_reachability([], passed), [])
        self.assertEqual(a.check_a4_kani_reachability([], "** 4 of 4 cover properties satisfied"), [])

        # Inline cover evidence and the summary still matter in a non-cover block.
        panic = "Check 8: core::fmt.panic.1\n\t - Status: UNREACHABLE\n"
        self.assertEqual(a.check_a4_kani_reachability([], panic + "** 2 of 2 cover properties satisfied"), [])
        for suffix in (incomplete, "cover property UNSATISFIABLE"):
            with self.subTest(suffix=suffix):
                errors = a.check_a4_kani_reachability([], panic + suffix)
                self.assertCodes(errors, "E_AV_UNREACHABLE")
                self.assertEqual(errors[0].detail, suffix)

    def test_timeout_not_success(self):
        """AT-W31B-07. A successful process exit cannot excuse incomplete evidence."""
        verus = "verification results:: 78 verified, 0 errors"
        kani = "Complete - 11 successfully verified harnesses, 0 failures, 11 total"
        tlc = "Model checking completed. No error has been found."
        check = a.check_a8_verifier_output_and_argv
        transcript = "Target: x86_64-unknown-linux-gnu\nVERIFICATION:- SUCCESSFUL\n" + kani
        self.assertEqual(check(self.inventory, kani_output=transcript), [])
        self.assertEqual(check(self.inventory, verus_output=verus, kani_output=kani, tlc_output=tlc), [])
        for tool, success in (("verus", verus), ("kani", kani), ("tlc", tlc)):
            for status in ("TIMEOUT", "UNKNOWN", "SKIPPED", "Status: unknown", "VERIFICATION:- UNDETERMINED"):
                with self.subTest(tool=tool, status=status):
                    completed = subprocess.CompletedProcess([tool], 0, stdout=success + "\n" + status)
                    completed.check_returncode()
                    errors = check(self.inventory, **{tool + "_output": completed.stdout})
                    self.assertCodes(errors, "E_AV_COUNT_MISMATCH")
                    self.assertEqual(errors[0].path, tool)
        for summary in ("verification results:: 77 verified, 0 errors", "verification results:: 78 verified, 1 error",
                        verus + "\n" + verus, ""):
            with self.subTest(summary=summary):
                self.assertCodes(check(self.inventory, verus_output=summary), "E_AV_COUNT_MISMATCH")
        short = "Complete - 10 successfully verified harnesses, 0 failures, 10 total"
        self.assertCodes(check(self.inventory, kani_output=short), "E_AV_COUNT_MISMATCH")
        names = self.inventory["kani_harnesses"]
        self.assertEqual(len(names), 11)
        reports = [f"Checking harness {name}\nVERIFICATION:- SUCCESSFUL\n" for name in names]
        self.assertEqual(check(self.inventory, kani_output="".join(reports)), [])
        reports[-1] = reports[0]
        self.assertCodes(check(self.inventory, kani_output="".join(reports)), "E_AV_COUNT_MISMATCH")
        files = sorted(KANI.glob("*.rs"))
        self.assertEqual(check(self.inventory, kani_files=files), [])
        partial = [p for p in files if p.name != "lz4_bounds.rs"]
        errors = check(self.inventory, kani_files=partial, kani_output=kani)
        self.assertCodes(errors, "E_AV_COUNT_MISMATCH")
        self.assertIn("lz4_decompress_bounded_in_bounds", errors[0].detail)

    def test_toolchain_drift(self):
        """AT-W31B-08. Compare observations to exact pins and reject range pins."""
        lock = json.loads(LOCK.read_text("ascii"))
        verus, kani, tla = lock["verus"], lock["kani"], lock["tla"]
        observed = dict(verus_version=verus["version"], verus_binary_sha256=verus["binary_sha256"],
                        z3_version=verus["z3"]["version"], z3_sha256=verus["z3"]["sha256"],
                        kani_version=kani["version"], cbmc_version=kani["cbmc"], rust_nightly=lock["rust"]["nightly"],
                        tla2tools_sha256=tla["tla2tools_sha256"], java_major=tla["java"])
        self.assertEqual(a.check_a7_toolchain_lock(LOCK, observed), [])
        for key, value in (("z3_version", "4.15.0"), ("kani_version", "0.68.0"), ("cbmc_version", "6.10.0"),
                           ("rust_nightly", "nightly-2026-12-21"), ("tla2tools_sha256", "0" * 64)):
            with self.subTest(pin=key):
                self.assertNotEqual(observed[key], value)
                errors = a.check_a7_toolchain_lock(LOCK, {**observed, key: value})
                self.assertCodes(errors, "E_AV_TOOLCHAIN_DRIFT")
                self.assertIn(key, errors[0].detail)
        for section, key, value in (("soteria_rust", "status", "unknown"), ("soteria_rust", "waiver", "  "),
                                    ("soteria_rust", "status", None), ("soteria_rust", "status", ...),
                                    ("rust", "nightly", "beta-2026-12-22"),
                                    ("verus", "z3", dict(verus["z3"], version=">=5.0.0"))):
            with self.subTest(section=section, key=key, value=value):
                invalid = json.loads(LOCK.read_text("ascii"))
                if value is ...:
                    del invalid[section][key]
                else:
                    invalid[section][key] = value
                self.assertCodes(a.check_a7_toolchain_lock(self.write(LOCK.name, json.dumps(invalid))), "E_AV_TOOLCHAIN_DRIFT")

    def test_specular_trace_reject(self):
        """AT-W31B-09. Accept real publications and reject every injected fault."""
        self.assertRegex((REPO / b.CONFIG).read_text("ascii"), r"(?m)^ +MaxPins = 2$")
        self.assertEqual(traces.MAX_PINS, 2)
        pins = [dict(action="Pin", epoch=1)] * 3
        self.assertTrue(traces.validate_trace_python(pins[:2])["ok"])
        with self.assertRaises(traces.TraceValidationError):
            traces.validate_trace_python(pins)
        clean = traces.generate_clean_traces(200)
        self.assertEqual(len(clean), 200)
        self.assertTrue(any(x["action"] == y["action"] == "Pin" for t in clean for x, y in zip(t, t[1:])))
        for index, trace in enumerate(clean):
            with self.subTest(trace=index):
                self.assertTrue(any(e["action"] == "Commit" and "seq" in e for e in trace))
                self.assertEqual(traces.validate_trace_python(trace), dict(ok=True, engine="python", steps=len(trace)))
        live = traces.record_live_shm_ring_trace()
        self.assertIn("Commit", [event["action"] for event in live])
        self.assertIs(traces.validate_trace_python(live)["ok"], True)

        # A disabled action must fail at the injected step, after a legal prefix.
        expected_steps = dict(commit_before_write=1, duplicate_commit=3, stale_epoch_commit=3, reclaim_pinned=5,
                              reclaim_unretired=3, deliver_uncommitted=2, resume_uncommitted_after_crash=4, retire_non_monotone=3)
        caught = set()
        for kind, step in expected_steps.items():
            with self.subTest(kind=kind):
                bad = traces.inject_commit_point_violation(clean[0], kind)
                self.assertIs(traces.validate_trace_python(bad[:step])["ok"], True)
                with self.assertRaises(traces.TraceValidationError) as error:
                    traces.validate_trace_python(bad)
                self.assertEqual(error.exception.code, "E_AV_TRACE_REJECT")
                self.assertEqual(error.exception.step, step)
                caught.add(kind)
        self.assertEqual(caught, set(expected_steps))

    def test_budget_inflation(self):
        budgets = self.catalog["budgets"]
        for tool, template, limit, inflated in (
            ("verus", "#[verifier::rlimit({})]\nproof fn lemma_push() {{}}\n",
             budgets["verus"]["lemma_push"], ("infinity", 21)),
            ("kani", "#[kani::proof]\n#[kani::unwind({})]\nfn shm_view_split_disjoint() {{}}\n",
             budgets["kani"]["shm_view_split_disjoint"], (9,)),
        ):
            path = self.write(tool + ".rs", template.format(limit))
            self.assertEqual(a.check_a3_budgets([path], budgets), [])
            for value in inflated:
                with self.subTest(tool=tool, value=value):
                    self.write(path.name, template.format(value))
                    errors = a.check_a3_budgets([path], budgets)
                    self.assertEqual({v.code for v in errors}, {"E_AV_BUDGET_INFLATED"})

    def test_ensures_false_probe(self):
        source = (VERUS / "escrow_proofs.rs").read_text("ascii")
        mutant = a.inject_ensures_false_source(source, "lemma_step_conserves")
        self.assertIn("ensures false,", mutant)
        probe = dict(target_id="PV-06", exit_code=1, output="postcondition not satisfied")
        self.assertEqual(a.check_a5_ensures_false_probe([probe]), [])
        probe.update(exit_code=0, output="verification results:: 78 verified, 0 errors")
        self.assertCodes(a.check_a5_ensures_false_probe([probe]), "E_AV_VACUOUS_POST")

    def test_verus_argv_requires_no_cheating_and_all_proofs(self):
        argv = self.catalog["locked_ci_argv"]["verus"]
        check = dict(tool="verus", locked_argv=argv, actual_argv=argv.copy())
        self.assertEqual(a.check_a8_verifier_output_and_argv(self.inventory, argv_checks=[check]), [])
        unsafe = [arg for arg in argv if arg != "--no-cheating"]
        missing = dict(tool="verus", locked_argv=unsafe, actual_argv=unsafe)
        self.assertCodes(a.check_a8_verifier_output_and_argv(self.inventory, argv_checks=[missing]), "E_AV_ARGV")
        check["actual_argv"].extend(["--exclude", "lemma_step_conserves"])
        # Even a matching lock cannot authorize a forbidden switch.
        for locked in (argv, check["actual_argv"]):
            with self.subTest(locked=locked):
                check["locked_argv"] = locked
                errors = a.check_a8_verifier_output_and_argv(self.inventory, argv_checks=[check])
                self.assertCodes(errors, "E_AV_ARGV")

    def test_generated_kill_floors_by_target_and_aggregate(self):
        def check(rows, *failed, allow=()):
            self.catalog["generated"]["equivalent_allowlist"] = [dict(id=mid, rationale="audit") for mid in allow]
            result = c.evaluate_generated_results(self.catalog, rows)
            self.assertEqual(result.ok, not failed, result.violations)
            self.assertCountEqual([(v.path, v.code) for v in result.violations], [(t, "E_AV_KILL_FLOOR") for t in failed])
            return result.metrics

        rows = [dict(id=mid, target_id=t, status="killed", exit_code=1, evidence="test failed")
                for mid, (t, _) in c._GENERATED.items()]
        self.assertEqual([r["id"] for r in rows], [f"G-{i:02d}" for i in range(1, 31)])
        self.assertEqual([r["target_id"] for r in rows], c._TARGETS * 2)
        metrics = check(rows)
        self.assertEqual((metrics["killed"], metrics["total"], metrics["aggregate_rate"]), (30, 30, 1.0))
        self.assertEqual(check(rows, allow=("G-01",))["excluded"], 1)
        check(rows, "PV-01", allow=("G-01", "G-16"))
        check(rows, "equivalent_allowlist", allow=("G-31",))
        check(rows[1:], "generated", allow=("G-01",))
        check(rows[:15], "generated")
        check(rows[:1], "generated", *c._TARGETS[1:])
        check([], "generated", *c._TARGETS)
        check(tuple(rows), "generated", "generated", *c._TARGETS)
        check([*rows, None], "generated")
        check([*rows, dict(rows[0], id=[])], "[]")
        check([*rows, dict(rows[0], id="G-31")], "G-31")
        check([*rows, rows[0]], "G-01")
        check([*rows, rows[0]], "G-01", allow=("G-01",))
        for change in (dict(target_id="PK-02"), dict(target_id=[]), dict(priority="P1"),
                       dict(compile_error=0), dict(status="unknown")):
            changed = [rows[0] | change, *rows[1:]]
            check(changed, "G-01")
            check(changed, "G-01", allow=("G-01",))
        base = {k: v for k, v in rows[0].items() if k != "exit_code"}
        for bad in (base, dict(base, exit_code=True), dict(base, exit_code=0), dict(rows[0], evidence=""),
                    dict(rows[0], evidence=" \n"), dict(rows[0], compile_error=True), dict(rows[0], status="compile_error")):
            check([bad, *rows[1:]], "PV-01")
        for index, target in ((0, "PV-01"), (9, "PK-02")):
            rows[index]["status"] = "survived"
            self.assertEqual(check(rows, target)["per_target"][target], 0.5)
            rows[index]["status"] = "killed"
        for row in rows[:7]:
            row["status"] = "survived"
        self.assertEqual(check(rows, *c._TARGETS[:7])["aggregate_rate"], 23 / 30)
        self.assertEqual(check(rows, *c._TARGETS[:7], allow=("G-09", "G-10"))["aggregate_rate"], 0.75)
        rows[7]["status"] = "survived"
        self.assertEqual(check(rows, *c._TARGETS[:8], "aggregate")["aggregate_rate"], 22 / 30)

    def test_role_trailers_signatures_and_freeze(self):
        ring = self.bindings["PV-01"]
        spec = dict(sha="111", author="one", files=[ring["proof_file"]], message="Proof\n\nCSL-Role: specifier")
        impl = dict(sha="222", author="two", files=[ring["prod_file"]], message="Code\n\nCSL-Role: implementer")
        roles = run_all_surfaces.check_commit_role_separation
        self.assertEqual(roles([spec, impl]), [])
        self.assertCodes(roles([spec, dict(impl, author="ONE")]), "E_AV_ROLE")
        self.assertCodes(roles([dict(spec, files=spec["files"] + impl["files"])]), "E_AV_ROLE")
        self.assertCodes(roles([dict(spec, message="No trailer")]), "E_AV_ROLE")
        self.assertCodes(roles([dict(spec, message="CSL-Role: specifier")]), "E_AV_ROLE")
        for path in ("verification/kani/src/lz4_bounds.rs", "tests/verification/test_anti_vacuity_gate.py",
                     ".github/workflows/wave3a-w31b-formal.yml"):
            with self.subTest(path=path):
                row = dict(spec, files=[path])
                self.assertEqual(roles([row]), [])
                for message in ("Subject\nCSL-Role: specifier", "Title\n\nCSL-Role: specifier\n\nMore prose"):
                    self.assertCodes(roles([dict(row, message=message)]), "E_AV_ROLE")
        self.assertCodes(roles([], spec_freeze_sha="111"), "E_AV_ROLE")
        self.assertCodes(roles([impl], spec_freeze_sha="111"), "E_AV_ROLE")
        self.assertEqual(roles([dict(impl, freeze_verified="111")], spec_freeze_sha="111"), [])
        self.assertEqual(roles([spec, impl], spec_freeze_sha="111"), [])
        self.assertCodes(roles([spec, dict(spec, sha="333")], spec_freeze_sha="111"), "E_AV_ROLE")
        self.assertCodes(roles([dict(spec, signature="N")], require_signed=True), "E_AV_ROLE")
        self.assertEqual(roles([dict(spec, signature="G")], require_signed=True), [])

    def test_reject_conditional_proofs_and_qualified_assumptions(self):
        for marker in ("#[cfg(kani)]", "#[cfg(test)]", "#[cfg(any(kani, test))]"):
            self.assertEqual(a.forbidden_in_source("h.rs", marker + "\nfn h() {}"), [])
        for marker in ("#[cfg(any())]", '#[cfg(feature = "off")]', "#[cfg(not(kani))]",
                       "#[cfg_attr(all(), inline)]", "#[cfg_attr(kani, kani::proof)]",
                       "#[should_panic]", '#[should_panic(expected = "panic")]',
                       "#[kani::stub(a, b)]", "#[kani::should_panic]", "#[ignore]", '#[ignore = "slow"]', "#![cfg(test)]"):
            with self.subTest(marker=marker):
                source = marker + "\n#[kani::proof]\nfn h() { kani::cover!(true); }"
                self.assertCodes(a.forbidden_in_source("h.rs", source), "E_AV_FORBIDDEN_TOKEN")
        for call in ("::builtin::assume_(false)", "vstd::pervasive::assume(1 == 2)",
                     "macro_rules! m { () => { kani::assume(true); }; }"):
            with self.subTest(call=call):
                source = "proof fn lemma() { " + call + "; }"
                self.assertCodes(a.forbidden_in_source("lemma.rs", source), "E_AV_FORBIDDEN_TOKEN")

    def test_kani_contradiction_despite_cover(self):
        harness = "#[kani::proof] fn interval() { %s; kani::cover!(true); }"
        path = self.write("interval.rs", harness % "let x: u8 = kani::any(); kani::assume(x > 5 && x < 7)")
        self.assertEqual(a.check_a4_kani_reachability([path]), [])
        for predicate in ("kani::any_where(|_| false)", "kani::any_where(|n| n < 2 && n > 2)",
                          "kani::any_where(|n: u64| n < 0)", "kani::any_where(|v: &u8| *v > 5 && *v < 3)",
                          "let x = kani::any::<usize>(); kani::assume(x < 0)",
                          "let mut x = kani::any::<u128>(); kani::assume(x < 0)",
                          "let x: u8 = kani::any(); kani::assume(x > 5 && x < 3)",
                          "kani::assume(false)", "let map_len: usize = kani::any(); kani::assume(map_len < 0)"):
            with self.subTest(predicate=predicate):
                self.write(path.name, harness % predicate)
                errors = a.check_a4_kani_reachability([path])
                self.assertCodes(errors, "E_AV_UNREACHABLE")
                self.assertEqual(errors[0].detail, "interval")
                if predicate.startswith("kani::"):
                    self.assertCodes(a.check_a1_forbidden_tokens([path]), "E_AV_FORBIDDEN_TOKEN")

    def test_binding_digest_required_even_when_native_is_deferred(self):
        row = self.bindings["PV-01"]
        self.copy_proof(row)
        self.assertFalse((self.root / row["prod_file"]).exists())
        catalog = {"bindings": [row]}
        deferred = b.bind_all(catalog, self.root, require_native=False)
        self.assertTrue(deferred.ok, deferred.violations)
        self.assertEqual(deferred.metrics["deferred_files"], [row["prod_file"]])
        missing = b.bind_all(catalog, self.root, require_native=True)
        self.assertCodes(missing.violations, "E_AV_STALE_BINDING")
        for required in (False, True):
            for value in ("PENDING_W31A_BIND", "", "a" * 63, "a" * 65, "g" * 64, None):
                with self.subTest(required=required, digest=value):
                    row["prod_body_hash"] = value
                    result = b.bind_all(catalog, self.root, require_native=required)
                    self.assertFalse(result.ok)
                    self.assertCodes(result.violations, "E_AV_STALE_BINDING")
                    if isinstance(value, str):
                        self.assertIn("invalid production digest", result.violations[0].detail)

    def test_seeded_kill_requires_decisive_evidence(self):
        for updates in ({}, dict(exit_code=0), dict(exit_code=True), dict(evidence=""), dict(evidence=" \n"),
                        dict(compile_error=True), dict(status="compile_error")):
            reason = "E_AV_MUTANT_COMPILE_ERROR" if "compile_error" in updates or "status" in updates else "E_AV_SEEDED_SURVIVOR"
            with self.subTest(updates=updates):
                rows = self.killed_seeds()
                if not updates:
                    del rows[0]["exit_code"]
                rows[0].update(updates)
                result = c.evaluate_seeded_results(self.catalog, rows)
                self.assertFalse(result.ok)
                self.assertCodes(result.violations, reason, "E_AV_KILL_FLOOR")
                self.assertEqual(result.metrics["survivors"], ["M-01"])
                self.assertNotIn("M-01", result.metrics["killed"])
                self.assertEqual(result.metrics["kill_rate"], 15 / 16)

    def test_generated_edits_are_deterministic_and_distinct(self):
        for relative in (*self.catalog["prod_module_hashes"], b.MANIFEST, "native/Cargo.lock"):
            self.write(relative, (REPO / relative).read_text("ascii"))
        seen = {c.apply_mutant_patch((REPO / s["file"]).read_text("ascii"), s["patch"]) for s in self.catalog["seeded"]}
        for binding in self.bindings.values():
            source = (REPO / binding["prod_file"]).read_text("ascii")
            for variant in range(2):
                changed = c._generate(binding, source, variant)
                self.assertEqual(c._generate(binding, source, variant), changed)
                self.assertNotEqual(changed, source)
                self.assertNotIn(changed, seen)
                if binding["target_id"] == "PV-08" and variant == 1:
                    self.assertIn("cap as usize > MAX_FRAME_BYTES - 1", changed)
                seen.add(changed)
        self.assertEqual(len(seen), 46)

        def native(argv, *, cwd, env, **kwargs):
            self.assertEqual(env["CARGO_NET_OFFLINE"], "true")
            self.assertEqual((cwd / "verification/kani/Cargo.lock").read_bytes(), (cwd / "native/Cargo.lock").read_bytes())
            if argv[0] == "cargo":
                self.assertEqual(argv[1:3], ["+1.100.1", "test"])
                self.assertIn("--offline", argv)
            if argv in (c.RUSTC, c.VERUS) or "--no-run" in argv:
                return subprocess.CompletedProcess(argv, 0, "")
            return subprocess.CompletedProcess(argv, 1, "assertion failed\ntest result: FAILED. 0 passed; 1 failed")

        # Exercise all four real Python mutants and simulate only the native subprocesses.
        with patch.object(c.subprocess, "run", side_effect=native) as invoke:
            result = c.run_live_generated_mutations(self.catalog, self.root)
        self.assertTrue(result.ok, result.violations)
        rows = result.metrics["rows"]
        self.assertEqual(invoke.call_count, 2 * (8 * 3 + 5 * 2))
        self.assertEqual([r["target_id"] for r in rows], c._TARGETS * 2)
        self.assertEqual([r["id"] for r in rows], [f"G-{i:02d}" for i in range(1, 31)])
        self.assertEqual([r["evidence"] for r in rows if r["target_id"].startswith("PT-")], ["E_AV_TRACE_REJECT"] * 4)
        self.assertTrue(all(c._killed(r) for r in rows))

    def test_unique_nonempty_mutations_and_timeout_refund(self):
        for source, change in (("x x", {"old": "x", "new": "y"}), ("z", {"old": "x", "new": "y"}),
                               ("x", {"old": "x", "new": "x"}), ("x", {"old": "x", "new": ""}), ("x", {})):
            with self.subTest(source=source, change=change):
                with self.assertRaisesRegex(ValueError, "E_AV_MUTANT_COMPILE_ERROR"):
                    c.apply_mutant_patch(source, change)
        seed = next(row for row in self.catalog["seeded"] if row["id"] == "M-06")
        self.assertEqual(seed["mutation"], "Timeout/SIGKILL path refunds Transit -> Avail instead of Transit -> Forfeited")
        arm = "(Reserved | Transit | Quarantined, Forfeit | Timeout | Sigkill) => Ok(Forfeited),"
        self.assertEqual(c.apply_mutant_patch(arm, seed["patch"]), "(Transit, Timeout | Sigkill) => Ok(Avail), " + arm)

    def test_portable_controls_execute_original_and_patched_source(self):
        with patch.object(c, "_portable", wraps=c._portable) as exercise:
            result = c.run_static_mutation_checks(self.catalog, REPO)
        self.assertTrue(result.ok, result.violations)
        self.assertEqual(result.metrics["evidence"], {
            "M-14": ["E_AV_TRACE_REJECT"], "M-15": ["E_AV_TRACE_REJECT"],
            "M-16": ["E_AV_FORBIDDEN_TOKEN", "E_AV_SPEC_DRIFT"],
        })
        self.assertCountEqual(result.metrics["killed"], result.metrics["evidence"])
        for seed in self.catalog["seeded"]:
            mid = seed["id"]
            if mid in result.metrics["evidence"]:
                original = (REPO / seed["file"]).read_text("utf-8")
                sources = [call.args[1] for call in exercise.call_args_list if call.args[0] == mid]
                self.assertEqual(sources, [original, c.apply_mutant_patch(original, seed["patch"])])

    def test_verus_model_bodies_and_timeout_semantics_are_bound(self):
        for target, name in (("PV-06", "conserved"), ("PV-01", "ring_inv"), ("PV-06", "step")):
            with self.subTest(name=name):
                row = self.bindings[target]
                source = (REPO / row["proof_file"]).read_text("ascii")
                self.assertEqual(b.check_spec(row, source), [])
                start = source.index("{", source.index("spec fn " + name + "(")) + 1
                end = source.index("\n}", start)
                if name == "step":
                    timeout = source.index("Ev::ForfeitTimeout(n)", start, end)
                    refund = source.index("forfeited: g.forfeited + n", timeout, source.index("Ev::ForfeitSigkill", timeout))
                    changed = source[:refund] + source[refund:].replace("forfeited: g.forfeited", "avail: g.avail", 1)
                else:
                    changed = source[:start] + " true" + source[end:]
                self.assertCodes(b.check_spec(row, changed), "E_AV_SPEC_DRIFT")

    def test_concrete_or_stubbed_kani_harness_changes_contract(self):
        row = self.bindings["PK-04"]
        source = (REPO / row["proof_file"]).read_text("ascii")
        self.assertEqual(b.check_spec(row, source), [])
        start = source.index("pub fn shm_bounds_check_no_overflow()")
        end = source.index("\n}", start)
        concrete = source[start:end].replace("kani::any()", "0")
        self.assertNotIn("kani::any", concrete)
        for changed in (source[:start] + concrete + source[end:],
                        source[:start] + "#[kani::stub(bounds_check, fake)]\n" + source[start:]):
            self.assertCodes(b.check_spec(row, changed), "E_AV_SPEC_DRIFT")

    def make_overlay(self, *extra):
        for relative in (*self.catalog["module_spec_hashes"], b.BRIDGE, *b.PYTHON, *extra):
            self.write(relative, (REPO / relative).read_text("utf-8"))

    def test_model_next_config_and_kani_manifest_drift(self):
        lock = "native/Cargo.lock"
        self.make_overlay(*self.catalog["prod_module_hashes"])
        deferred = b.bind_all(self.catalog, self.root)
        self.assertTrue(deferred.ok, deferred.violations)
        self.assertEqual(deferred.metrics["deferred_files"], [lock])
        self.assertCodes(b.bind_all(self.catalog, self.root, require_native=True).violations, "E_AV_STALE_BINDING")
        end, first = len(original := (REPO / lock).read_text("ascii")), original.index("version = 4\n") + len("version = 4\n")
        for pos, key, name in ((end, "package", '"libc"'), (end, "package", '"""li\\\nbc"""'), (first, " package ", '"libc"'), (first, '"package"', '"lz4_flex"')):
            self.write(lock, original[:pos] + f'[[{key}]]\nname = {name}\nversion = "0.0.1"\nchecksum = "changed"\n' + original[pos:])
            self.assertCodes(b.bind_all(self.catalog, self.root, require_native=True).violations, "E_AV_STALE_BINDING")
        self.write(lock, original)
        baseline = b.bind_all(self.catalog, self.root, require_native=True)
        self.assertTrue(baseline.ok, baseline.violations)
        for relative, before, after in (
            ("native/crates/csl-ring-verus/src/lib.rs", "RECORD_LEN: usize = 32", "RECORD_LEN: usize = 64"),
            ("native/crates/csl-ffi-kani/Cargo.toml", "safe-decode", "other-feature"),
            (lock, self.catalog["cargo_lock_pins"]["lz4_flex"]["checksum"], "0" * 64),
            (b.TLA, r"Spec == Init /\ [][Next]_vars /\ WF_vars(Recover)", r"Spec == Init /\ [][FALSE]_vars"),
            (b.TLA, r"    \/ Retire" + "\n", ""),
            (b.CONFIG, "MaxEpoch = 3", "MaxEpoch = 1"),
            (b.MANIFEST, 'unsafe_code = "forbid"', 'unsafe_code = "allow"'),
            ("verification/kani/src/tree_borrows_soteria.rs", "assert!(owner.allocation_len() >= len);", ""),
            ("verification/kani/src/frame_panic_free.rs", "record[16] = 1;", "record[16] = 2;"),
        ):
            with self.subTest(path=relative, before=before):
                source = (REPO / relative).read_text("ascii")
                self.assertEqual(source.count(before), 1)
                self.write(relative, source.replace(before, after))
                result = b.bind_all(self.catalog, self.root, require_native=True)
                code = "E_AV_STALE_BINDING" if relative.startswith("native/") else "E_AV_SPEC_DRIFT"
                self.assertFalse(result.ok)
                self.assertEqual({(v.path, v.code) for v in result.violations}, {(relative, code)})
                self.write(relative, source)

    def test_production_helpers_and_bridge_methods(self):
        self.make_overlay()
        rust = self.bindings["PV-01"]["prod_file"]
        source = (REPO / rust).read_text("ascii")
        self.write(rust, source.replace("records <= bytes / REC_ALIGN", "records < bytes / REC_ALIGN"))
        result = b.bind_all(self.catalog, self.root)
        self.assertCodes(result.violations, "E_AV_STALE_BINDING")
        self.assertEqual(result.violations[0].detail, "production module changed")
        bridge = self.root / b.BRIDGE
        self.assertEqual(b.check_transpec_bridge(bridge, self.root, catalog=self.catalog), [])
        self.write(rust, source.replace("Ok(res.seq)", "Ok(res.seq + 1)"))
        self.assertCodes(b.check_transpec_bridge(bridge, self.root, catalog=self.catalog), "E_AV_SPEC_DRIFT")

    def test_bridge_rejects_reassigned_or_missing_action(self):
        source = (REPO / b.BRIDGE).read_text("ascii")
        self.assertEqual(len(list(b._rows(source))), 17)
        self.assertEqual(len(self.inventory["tla_properties"]), 10)
        for path in (b.TLA, b.CONFIG, b.BRIDGE):
            self.assertIn("CommittedEventuallyDelivered", (REPO / path).read_text("ascii"))
        row = next(line for line in source.splitlines() if line.startswith("| Commit |"))
        for replacement in (row.replace("lemma_push", "lemma_pop"), ""):
            with self.subTest(replacement=replacement):
                path = self.write(b.BRIDGE, source.replace(row, replacement))
                self.assertCodes(b.check_transpec_bridge(path, REPO), "E_AV_SPEC_DRIFT")

    def test_verus_rlimit_boundary(self):
        budgets = self.catalog["budgets"]
        baseline = budgets["verus_rlimit_baseline"]
        self.assertEqual((baseline, budgets["max_rlimit_drift"]), (47877176, 0.10))
        last = baseline * 110 // 100
        summary = "total smt-run: 451 ms, {} rlimit"
        for value in (baseline, last):
            self.assertEqual(a.check_rlimit_drift(summary.format(value), baseline), [])
        for output in ("", summary.format(last + 1), (summary.format(baseline) + "\n") * 2):
            with self.subTest(output=output):
                self.assertCodes(a.check_rlimit_drift(output, baseline), "E_AV_BUDGET_INFLATED")

    def runner_overlay(self):
        self.make_overlay()
        for path in [LOCK.relative_to(REPO), *self.catalog["surface_digests"]]:
            self.write(path, (REPO / path).read_text("ascii"))
        self.write(CATALOG.relative_to(REPO), json.dumps(self.catalog))

    def test_crlf_surface_digests_preserve_binary_hashes(self):
        self.runner_overlay()
        for relative in self.catalog["surface_digests"]:
            path = self.root / relative
            path.write_bytes(path.read_bytes().replace(b"\n", b"\r\n"))
        # The overlay's trace driver needs the complete runtime from the checkout.
        with patch.dict("os.environ", PYTHONPATH=str(REPO / "core")), redirect_stdout(io.StringIO()) as output:
            code = run_all_surfaces.main(["--repo-root", str(self.root), "--skip-role-check", "--json"])
        report = json.loads(output.getvalue())
        self.assertEqual(code, 0, report["violations"])
        self.assertIs(report["ok"], True)
        self.assertEqual(report["violations"], [])
        self.assertEqual(report["digests"], self.catalog["surface_digests"])
        crlf, lf = self.root / "crlf", self.root / "lf"
        crlf.write_bytes(b"a\r\nb")
        lf.write_bytes(b"a\nb")
        digest = run_all_surfaces._digest
        self.assertNotEqual(digest(crlf, text=False), digest(lf, text=False))
        self.assertEqual(digest(crlf), digest(crlf, text=False))
        self.assertEqual(digest(crlf, text=True), digest(lf, text=True))

    def test_digest_drift_in_overlay_and_role_check_in_checkout(self):
        key = "verification/anti_vacuity/surface_a_anticheat.py"
        self.catalog["surface_digests"][key] = "0" * 64
        self.runner_overlay()
        summary = dict(ok=True, clean_traces=200, real_ring_traces=200, clean_rejected=0,
                       injected=8, rejected=8, engines={"python": {"ok": True}})
        process = subprocess.CompletedProcess([], 0, stdout=json.dumps(summary))
        output = io.StringIO()
        with (
            patch.object(run_all_surfaces, "collect_git_commits", return_value=[]) as git,
            patch.object(run_all_surfaces, "_command", return_value=process) as invoke,
            redirect_stdout(output),
        ):
            code = run_all_surfaces.main(["--repo-root", str(self.root), "--base", "base", "--json"])
        report = json.loads(output.getvalue())
        self.assertEqual(code, 1)
        self.assertFalse(report["ok"])
        # Only the checkout has a latency budget. Cold temporary files can trigger an extra scan.
        issues = [(v["code"], v["path"]) for v in report["violations"] if v["path"] != "latency"]
        self.assertEqual(issues, [("E_AV_TOOLCHAIN_DRIFT", key)])
        git.assert_called_once_with("base", "HEAD", REPO, spec_freeze_sha=None)
        command, cwd, _ = invoke.call_args.args
        self.assertEqual(cwd, self.root.resolve())
        self.assertIn(str(cwd / "verification/tla/specular_trace_driver.py"), command)

    def test_overlay_live_arguments_and_mutation_artifact(self):
        """Exercise the live orchestration with deterministic transcripts and no toolchain."""
        self.runner_overlay()
        self.write("native/Cargo.lock", "overlay\n")
        jar = self.root / "tlc.jar"
        result_path = self.root / "w31b-mutation-results.json"
        rows = self.killed_seeds()
        rows[5].update(status="compile_error", compile_error=True)
        seeded = c.evaluate_seeded_results(self.catalog, rows)
        seeded.metrics["rows"] = rows
        sweep = [dict(id="G-01", target_id="PV-01", priority="P0", status="survived", exit_code=0, evidence="")]
        generated = c.evaluate_generated_results(self.catalog, sweep)
        generated.metrics["rows"] = sweep
        solvers = []

        def command(argv, cwd, timeout=60):
            if argv[0] == sys.executable:
                summary = dict(ok=True, clean_traces=200, real_ring_traces=200, clean_rejected=0,
                               injected=8, rejected=8, engines={"python": {"ok": True}, "tlc": {"ok": True}})
                return subprocess.CompletedProcess(argv, 0, json.dumps(summary))
            if argv == c.RUSTC:
                self.assertEqual((cwd / "verification/kani/Cargo.lock").read_text("ascii"), "overlay\n")
                text = ""
            elif argv == c.VERUS:
                if any("ensures false," in p.read_text("ascii") for p in (cwd / "verification/verus/src").glob("*.rs")):
                    return subprocess.CompletedProcess(argv, 1, "postcondition of lemma not satisfied")
                text = "verification results:: 78 verified, 0 errors\ntotal smt-run: 400 ms, 47877176 rlimit"
            elif argv[0] == "cargo":
                solvers.append(argv[-1])
                text = "Complete - 11 successfully verified harnesses, 0 failures, 11 total\n29 of 29 cover properties satisfied"
            elif argv[0] == "java":
                self.assertNotIn("-depth", argv)
                text = "Model checking completed. No error has been found."
            else:
                self.assertEqual(argv, [str(cwd / "refinements")])
                text = "test result: ok. 8 passed; 0 failed"
            return subprocess.CompletedProcess(argv, 0, text)

        output = io.StringIO()
        bound = b.SurfaceBResult(True, [], dict(p95_ms=1, total_ms=10))
        with (
            patch.object(b, "bind_all", return_value=bound) as bind,
            patch.object(run_all_surfaces, "_preflight", return_value=[]) as preflight,
            patch.object(run_all_surfaces, "_command", side_effect=command),
            patch.object(c, "run_live_seeded_mutations", return_value=seeded) as mutate,
            patch.object(c, "run_live_generated_mutations", return_value=generated) as generate,
            redirect_stdout(output),
        ):
            code = run_all_surfaces.main(["--mode", "live", "--run-mutations", "--skip-role-check", "--json",
                                          "--repo-root", str(self.root), "--tla-jar", str(jar),
                                          "--write-mutations", str(result_path)])
        report = json.loads(output.getvalue())
        self.assertEqual(code, 1, report)
        self.assertEqual({v["code"] for v in report["violations"]}, {"E_AV_MUTANT_COMPILE_ERROR", "E_AV_KILL_FLOOR"})
        bind.assert_called_once_with(self.catalog, self.root.resolve(), require_native=True)
        preflight.assert_called_once_with(jar.resolve(), self.root.resolve())
        self.assertEqual(mutate.call_args.args, (self.catalog, self.root.resolve()))
        self.assertEqual(generate.call_args.args, mutate.call_args.args)
        self.assertFalse(report["live"]["generated"]["ok"])
        self.assertIn("PV-01", {v["path"] for v in report["violations"]})
        self.assertEqual(solvers, ["cadical", "kissat"])
        self.assertEqual(report["live"]["probes"], 8)
        self.assertEqual(result_path.read_bytes(), (json.dumps({"seeded": rows, "generated": sweep}, indent=2) + "\n").encode())

    def test_refinement_filters_and_cover_inventory(self):
        verus = "\n".join(a.strip_rust_comments_and_strings(p.read_text("ascii")) for p in VERUS.glob("*.rs"))
        refinements = re.findall(r"#\[test\]\s+fn refine_pv(\d\d)_", verus)
        targets = [row["target_id"][-2:] for row in self.catalog["seeded"] if row["target_id"].startswith("PV-")]
        self.assertCountEqual(refinements, targets)
        self.assertEqual(len(refinements), 8)
        self.assertEqual(len(self.inventory["verus_proofs"]), 44)
        self.assertEqual([r["expect"] for r in self.catalog["seeded"]], ["refinement_fail"] * 8 + ["verify_fail"] * 8)
        self.catalog["seeded"][0]["expect"] = "verify_fail"
        self.assertCodes(c._validate_seeds(self.catalog), "E_AV_KILL_FLOOR")
        kani = "\n".join(a.strip_rust_comments_and_strings(p.read_text("ascii")) for p in KANI.glob("*.rs"))
        self.assertEqual(len(re.findall(r"\bkani::cover!\s*\(", kani)), 29)

    def test_ci_routes_and_live_evidence_requirements(self):
        workflow = (REPO / ".github/workflows/wave3a-w31b-formal.yml").read_text("ascii")
        changes, jobs = workflow.split("\n  ownership-and-static:\n")
        self.assertIn("should_run=false", changes)
        self.assertEqual(jobs.count("if: needs.changes.outputs.should_run == 'true'"), 5)
        for key in ("has_native", "soteria_rust_version", "soteria_rust_git_rev", "aliasing_model", "W31A_OVERLAY_REF"):
            self.assertNotIn(key, workflow)
        for path in (*b.PYTHON, "native/Cargo.toml", "native/Cargo.lock", "native/crates/csl-ring-verus/",
                     "native/crates/csl-ffi-kani/", *run_all_surfaces.SPEC):
            self.assertIn("      - " + path, changes)
            self.assertRegex(changes.split("case ", 1)[1], r"(?:^|\s|\|)" + re.escape(path) + r"(?:\*|\||\))")
        self.assertEqual(jobs.count("grep -F 'test result: ok. 17 passed; 0 failed'"), 4)
        self.assertEqual(workflow.count('git diff --name-only "$MERGE_GROUP_BASE" HEAD'), 2)
        for prefix in run_all_surfaces.SPEC:
            self.assertIn(prefix, jobs.split("\n  anti-vacuity:\n")[1])
        self.assertIn('ROLE_ARGS=(--base "$PR_BASE_SHA")', jobs)
        self.assertIn('if [[ "$spec" == true && "$impl" == true ]]', jobs)
        self.assertIn('--no-renames --diff-merges=first-parent --name-only -z "$sha"', jobs)
        self.assertLess(jobs.index('if [[ "$spec" == false && "$impl" == false ]]'), jobs.index("trailers=$(git show"))
        self.assertEqual(jobs.count('catalog["cargo_lock_pins"]'), 2)
        self.assertEqual(jobs.count("cargo +1.100.1 install kani-verifier"), 2)
        self.assertNotRegex(workflow, r"(?m)^\s*-\s+[&*]\w+")

        # Inline setup must enforce the same checks on each fresh runner.
        def setup_step(job, marker):
            block = re.search(rf"(?ms)^  {job}:\n(.*?)(?=^  \S|\Z)", jobs)[1]
            matches = [step.strip() for step in block.split("\n      - ")[1:] if marker in step]
            self.assertEqual(len(matches), 1, (job, marker))
            return matches[0]

        for job, marker in (("tlc-and-specular", ".tla.tla2tools_sha256"), ("verus", ".verus.archive_sha256"),
                            ("kani-soteria-miri", ".kani.archive_sha256"), ("kani-soteria-miri", "--component miri,rust-src"),
                            ("verus", "Require the checked-out native"),
                            ("kani-soteria-miri", "cargo +1.100.1 fetch --manifest-path native/Cargo.toml --locked")):
            with self.subTest(job=job, marker=marker):
                self.assertEqual(setup_step(job, marker), setup_step("anti-vacuity", marker))
        self.assertNotIn("-depth 40", jobs)
        for token in ("check_rlimit_drift(", "for solver in cadical kissat", "check_a4_kani_reachability(",
                      'MIRIFLAGS="-Zmiri-tree-borrows"', "miri test --offline", "cargo +nightly-2026-12-22 miri --version",
                      'git rev-list --no-merges "$MERGE_GROUP_BASE..HEAD"', 'ROLE_ARGS=(--base "$MERGE_GROUP_BASE")',
                      '--spec-freeze-sha "$W31B_SPEC_FREEZE_SHA"', "--require-signed", "cargo +1.100.1 test --offline",
                      '--repo-root "$GITHUB_WORKSPACE"', "--run-mutations", "--write-mutations", "actions/upload-artifact@"):
            self.assertIn(token, jobs)

    def test_live_repo_verification_suite_and_isolation(self):
        """Run all portable surfaces against this checkout without external tools."""
        output = io.StringIO()
        with redirect_stdout(output):
            code = run_all_surfaces.main(["--mode", "static", "--skip-role-check", "--json"])
        report = json.loads(output.getvalue())
        self.assertEqual(code, 0, report["violations"])
        self.assertIs(report["ok"], True)
        self.assertEqual(report["mode"], "static")
        self.assertEqual(report["violations"], [])
        for name in ("surface_a", "surface_b", "surface_c", "traces"):
            self.assertIs(report[name]["ok"], True, name)
        metrics = report["surface_b"]["metrics"]
        self.assertEqual(set(metrics["per_binding_ms"]), set(self.bindings))
        self.assertFalse(metrics["deferred_native"])
        self.assertEqual(len(self.catalog["module_spec_hashes"]), 11)
        self.assertEqual(len(self.catalog["prod_module_hashes"]), 14)
        self.assertLess(metrics["p95_ms"], 10.0)
        self.assertLess(metrics["total_ms"], 150.0)
        for key, expected in dict(clean_traces=200, real_ring_traces=200, clean_rejected=0, injected=8, rejected=8).items():
            self.assertEqual(report["traces"][key], expected)
        self.assertEqual(b.check_transpec_bridge(REPO / b.BRIDGE, REPO), [])
        for tree, forbidden in ((VERIFY / "verus", ("kani", "pyo3")),
                                (VERIFY / "kani", ("verus!", "vstd", "#[verifier", "pyo3"))):
            self.assertTrue((tree / "Cargo.toml").is_file())
            self.assertTrue(list(tree.rglob("*.rs")))
            for path in tree.rglob("*"):
                if path.is_file():
                    with self.subTest(path=path.relative_to(REPO)):
                        text = path.read_text("utf-8").casefold()
                        for token in forbidden:
                            self.assertNotIn(token, text, str(path))
        for pattern in ("test_*.py", "*_test.py"):
            self.assertEqual(list(VERIFY.rglob(pattern)), [])

if __name__ == "__main__":
    unittest.main()
