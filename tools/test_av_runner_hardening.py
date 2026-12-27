"""Regression tests for anti-vacuity runner replay, freeze, role, and path checks."""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from verification.anti_vacuity import run_all_surfaces as av

CATALOG = Path("verification/anti_vacuity/mutants_catalog.json")


class CatalogTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())) / "repo"
        (self.root / CATALOG.parent).mkdir(parents=True)
        self.catalog = json.loads((ROOT / CATALOG).read_text("ascii"))
        for path in self.catalog["surface_digests"]:
            (self.root / path).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / path, self.root / path)
        clean = av.b.SurfaceBResult(True, [], dict(p95_ms=1, total_ms=10))
        for module, name in ((av.a, "run_surface_a"), (av.b, "bind_all"), (av.c, "run_static_mutation_checks")):
            self.enterContext(patch.object(module, name, return_value=clean))
        self.enterContext(patch.object(av, "_traces", return_value={}))

    def run_report(self, freeze=None):
        (self.root / CATALOG).write_text(json.dumps(self.catalog), encoding="ascii")
        args = SimpleNamespace(
            repo_root=self.root,
            mode="static",
            tla_jar=None,
            skip_role_check=True,
            spec_freeze_sha=freeze,
        )
        report = {}
        av._report(args, report)
        return report["violations"]

    def report_codes(self, freeze=None):
        return [v["code"] for v in self.run_report(freeze)]

    def test_conflicting_mixed_case_role_trailers(self):
        commit = dict(
            sha="abc",
            author="spec",
            files=["verification/proof.rs"],
            message="change\n\nCSL-Role: specifier\ncsl-role: implementer",
        )
        errors = av.check_commit_role_separation([commit])
        self.assertEqual([v.code for v in errors], ["E_AV_ROLE"])

    def test_required_production_and_lock_maps(self):
        for key in ("prod_module_hashes", "cargo_lock_pins"):
            original = self.catalog.pop(key)
            self.assertIn("E_AV_STALE_BINDING", self.report_codes(), key)
            for value in ({}, ["invalid"]):
                self.catalog[key] = value
                self.assertIn("E_AV_STALE_BINDING", self.report_codes(), key)
            self.catalog[key] = original

    def test_hash_keys_are_canonical_relative_posix_paths(self):
        for key in ("surface_digests", "module_spec_hashes", "prod_module_hashes"):
            for path in ("/a", "a\\b", "a/./b", "a/../b", "a//b", "C:/a"):
                self.catalog[key][path] = "0" * 64
                self.assertIn("E_AV_STALE_BINDING", self.report_codes(), (key, path))
                del self.catalog[key][path]

    def test_binding_and_seed_paths_are_checked(self):
        for section, field in (("bindings", "proof_file"), ("bindings", "prod_file"), ("seeded", "file")):
            row = self.catalog[section][-1]
            with patch.dict(row, {field: "../outside"}):
                self.assertIn("E_AV_STALE_BINDING", self.report_codes(), field)

    def test_link_to_outside_repository_is_rejected(self):
        outside, link = self.root.parent / "outside", self.root / "link"
        outside.mkdir()
        (outside / "file").touch()
        if os.name == "nt":
            import _winapi

            _winapi.CreateJunction(str(outside), str(link))
        else:
            link.symlink_to(outside, target_is_directory=True)
        self.catalog["prod_module_hashes"]["link/file"] = "0" * 64
        self.assertIn("E_AV_STALE_BINDING", self.report_codes())

    def test_explicit_freeze_checked_in_checkout_even_when_skipping_roles(self):
        freeze = "f" * 40
        with patch.object(subprocess, "run", side_effect=subprocess.CalledProcessError(1, "git")) as git:
            self.assertEqual(self.report_codes(freeze), ["E_AV_ROLE"])
        self.assertEqual(git.call_args.args[0][-4:], ["rev-parse", "--verify", "--end-of-options", f"{freeze}^{{commit}}"])
        self.assertEqual(git.call_args.kwargs["cwd"], ROOT)

    def test_skip_role_check_enforces_post_freeze_spec_immutability(self):
        repo = Path(self.enterContext(tempfile.TemporaryDirectory())) / "git-repo"
        repo.mkdir()

        def git(*args):
            return subprocess.run(
                ["git", "-c", "commit.gpgsign=false", *args],
                cwd=repo,
                check=True,
                capture_output=True,
                encoding="utf-8",
            ).stdout.strip()

        git("init")
        git("config", "user.name", "Verifier")
        git("config", "user.email", "verifier@example.invalid")
        (repo / "verification").mkdir()
        (repo / "tools").mkdir()
        (repo / "verification/proof.rs").write_text("proof v1\n", encoding="ascii", newline="\n")
        (repo / "tools/note.txt").write_text("note v1\n", encoding="ascii", newline="\n")
        git("add", ".")
        git("commit", "-m", "freeze")
        freeze = git("rev-parse", "HEAD")
        tree_sha = git("rev-parse", "HEAD^{tree}")
        git("tag", "-a", "v-freeze", "-m", "annotated freeze tag")
        tag_sha = git("rev-parse", "v-freeze")

        # Create a non-ancestor commit on a side branch.
        git("checkout", "-b", "side")
        (repo / "tools/side.txt").write_text("side\n", encoding="ascii", newline="\n")
        git("add", ".")
        git("commit", "-m", "side")
        side_sha = git("rev-parse", "HEAD")
        git("checkout", "-")

        # Non-spec commit after freeze passes.
        (repo / "tools/note.txt").write_text("note v2\n", encoding="ascii", newline="\n")
        git("add", ".")
        git("commit", "-m", "non-spec update")

        with patch.object(av, "ROOT", repo):
            self.assertEqual(self.run_report(freeze), [])
            for bad in ("", freeze[:7], "HEAD", "-x", tree_sha, tag_sha, side_sha):
                self.assertEqual(self.report_codes(bad), ["E_AV_ROLE"], bad)

            # Post-freeze specification edit must fail closed even with --skip-role-check.
            (repo / "verification/proof.rs").write_text("proof v2\n", encoding="ascii", newline="\n")
            git("add", ".")
            git("commit", "-m", "post-freeze spec edit")
            violations = self.run_report(freeze)
            self.assertEqual(
                [(v["code"], v["detail"]) for v in violations],
                [("E_AV_ROLE", "specification changed after freeze")],
            )

            # Reverting the post-freeze specification edit still fails closed.
            (repo / "verification/proof.rs").write_text("proof v1\n", encoding="ascii", newline="\n")
            git("add", ".")
            git("commit", "-m", "revert post-freeze spec edit")
            reverted = self.run_report(freeze)
            self.assertEqual(
                [(v["code"], v["detail"]) for v in reverted],
                [("E_AV_ROLE", "specification changed after freeze")],
            )


class LiveEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.catalog = json.loads((ROOT / CATALOG).read_text("ascii"))
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        for folder in ("native", "verification/kani", "verification/tla", "verification/verus/src"):
            (self.root / folder).mkdir(parents=True)
        for entry in self.catalog["bindings"]:
            if entry["target_id"].startswith("PV-"):
                path = entry["proof_file"]
                shutil.copyfile(ROOT / path, self.root / path)

        def kill(mid, target):
            return dict(id=mid, target_id=target, status="killed", exit_code=1, evidence="assertion failed")

        self.rows = {
            "seeded": [kill(s["id"], s["target_id"]) for s in self.catalog["seeded"]],
            "generated": [kill(mid, target) for mid, (target, _) in av.c._GENERATED.items()],
        }

    def replay(self, *, probe_exit=1, extra="", covers="29 of 29 cover properties satisfied"):
        baseline = True

        def command(argv, cwd, timeout=60):
            nonlocal baseline
            if argv == av.c.RUSTC:
                text = ""
            elif argv == av.c.VERUS:
                if not baseline:
                    return subprocess.CompletedProcess(
                        argv, probe_exit, "postcondition of lemma not satisfied\n" + extra
                    )
                baseline = False
                text = "verification results:: 78 verified, 0 errors\ntotal smt-run: 400 ms, 47877176 rlimit"
            elif argv[0] == "cargo":
                text = "Complete - 11 successfully verified harnesses, 0 failures, 11 total\n" + covers
            elif argv[0] == "java":
                text = "Model checking completed. No error has been found."
            else:
                self.assertEqual(argv, [str(cwd / "refinements")])
                text = "test result: ok. 8 passed; 0 failed"
            return subprocess.CompletedProcess(argv, 0, text)

        path = self.root / "results.json"
        path.write_text(json.dumps(self.rows), encoding="ascii")
        with (
            tempfile.TemporaryDirectory() as scratch,
            patch.object(av, "_command", command),
            patch.dict(os.environ, W31B_MUTATION_RESULTS=str(path)),
        ):
            issues = av._live(self.catalog, self.root / "tlc.jar", Path(scratch), {}, self.root)
        return {v.code for v in issues}

    def test_complete_replay_with_split_cover_summaries(self):
        self.assertEqual(
            self.replay(covers="11 of 11 cover properties satisfied\n18 of 18 cover properties satisfied"), set()
        )

    def test_seeded_result_must_match_catalog_target(self):
        self.rows["seeded"][0]["target_id"] = "PV-02"
        self.assertEqual(self.replay(), {"E_AV_KILL_FLOOR"})

    def test_signal_and_timeout_exits_are_not_kills(self):
        for kind, rows in self.rows.items():
            for code in (-9, 124, 129, 130, 134, 137, 139, 143):
                with patch.dict(rows[-1], exit_code=code):
                    self.assertEqual(self.replay(), {"E_AV_KILL_FLOOR"}, (kind, code))

    def test_incomplete_evidence_is_not_a_kill(self):
        reasons = (
            "TIMEOUT",
            "timed out",
            "inconclusive",
            "Unknown",
            "interrupted",
            "VERIFICATION:- UNDETERMINED",
            "Status: SKIPPED",
            "rlimit exceeded",
        )
        for kind, rows in self.rows.items():
            for reason in reasons:
                with patch.dict(rows[-1], evidence="assertion failed\n" + reason):
                    self.assertEqual(self.replay(), {"E_AV_KILL_FLOOR"}, (kind, reason))

    def test_rust_identifiers_do_not_trigger_incomplete_evidence_false_positives(self):
        identifiers = "ForfeitTimeout ForfeitInterrupted lemma_forfeit_absorbs_timeout"
        for kind, rows in self.rows.items():
            with patch.dict(rows[-1], evidence="assertion failed in " + identifiers):
                self.assertEqual(self.replay(), set(), kind)
        self.assertEqual(self.replay(extra="note: in " + identifiers), set())

    def test_probe_rejects_signal_exit(self):
        for code in (-9, 124, 130, 137, 139, 143):
            self.assertEqual(self.replay(probe_exit=code), {"E_AV_VACUOUS_POST"}, code)

    def test_probe_rejects_lowercase_incomplete_output(self):
        for reason in ("unknown", "timeout"):
            self.assertEqual(self.replay(extra=reason), {"E_AV_VACUOUS_POST"}, reason)

    def test_cover_numerators_must_match_denominators(self):
        covers = "10 of 10 cover properties satisfied\n19 of 18 cover properties satisfied"
        self.assertEqual(self.replay(covers=covers), {"E_AV_UNREACHABLE"})

    def test_individual_statuses_do_not_replace_cover_summaries(self):
        self.assertEqual(self.replay(covers="Status: SATISFIED\n" * 29), {"E_AV_UNREACHABLE"})


if __name__ == "__main__":
    unittest.main()
