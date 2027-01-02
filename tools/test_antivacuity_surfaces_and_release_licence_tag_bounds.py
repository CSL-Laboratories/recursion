#!/usr/bin/env python3
"""Fail-closed bounds of the anti-vacuity runner and of the release licence and tag gates.

Every defect test here fails on the code before the fix it guards; the controls beside it pass on both.
Standard library and git only, no network, no skips.
"""
from __future__ import annotations

import contextlib
import hashlib
import importlib.util
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parents[1]
RELEASE = REPO / "tools" / "release"
sys.path[:0] = [str(REPO), str(REPO / "core")]

from verification.anti_vacuity import run_all_surfaces as runner  # noqa: E402
from verification.anti_vacuity import surface_a_anticheat as surface_a  # noqa: E402
from verification.anti_vacuity import surface_b_ast_binder as surface_b  # noqa: E402
from verification.anti_vacuity import surface_c_mutation_gate as surface_c  # noqa: E402

CATALOG = "verification/anti_vacuity/mutants_catalog.json"
LOCK = "verification/toolchains.lock.json"


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


lc = _load("licence_checks_bounds_sut", RELEASE / "licence_checks.py")
check_tag = _load("check_tag_bounds_sut", RELEASE / "check_tag.py")


def _clean_env(**extra: str) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith("GIT_") and k != "PYTHONPATH"}
    env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull, PYTHONDONTWRITEBYTECODE="1", **extra)
    return env


def _git(root: Path, *args: str) -> str:
    settings = ("user.name=t", "user.email=t@example.invalid", "commit.gpgsign=false", "core.autocrlf=false")
    flags = [part for setting in settings for part in ("-c", setting)]
    done = subprocess.run(["git", *flags, *args], cwd=root, env=_clean_env(), check=True, capture_output=True, timeout=60)
    return done.stdout.decode("utf-8", errors="replace").strip()


def _link_dir(target: Path, link: Path) -> None:
    """Link a directory without a privilege: a junction on Windows, a symbolic link elsewhere."""
    if os.name == "nt":
        import _winapi

        _winapi.CreateJunction(str(target), str(link))
    else:
        os.symlink(target, link, target_is_directory=True)


class ScratchCase(unittest.TestCase):
    def setUp(self) -> None:
        scratch = tempfile.TemporaryDirectory(prefix="avrel-", ignore_cleanup_errors=True)
        self.addCleanup(scratch.cleanup)
        self.scratch = Path(scratch.name).resolve()
        self.root = self.scratch / "tree"
        self.root.mkdir()

    def ends(self, action, unblock: Path):
        """Run `action`, which must not block on the FIFO at `unblock`."""
        result: list[object] = []
        thread = threading.Thread(target=lambda: result.append(action()), daemon=True)
        thread.start()
        thread.join(20)
        blocked = thread.is_alive()
        deadline = time.monotonic() + 20
        while thread.is_alive() and time.monotonic() < deadline:
            with contextlib.suppress(OSError):  # no reader at this moment
                os.close(os.open(unblock, os.O_WRONLY | os.O_NONBLOCK))
            thread.join(0.01)
        self.assertFalse(blocked, "the gate blocked on a FIFO")
        return result[0]


class CheckTagTests(ScratchCase):
    def run_tag(self, pyproject: str, tag: str) -> tuple[int, str, str]:
        """Run a copy of check_tag.py against its own pyproject.toml."""
        script = self.root / "tools/release/check_tag.py"
        script.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(RELEASE / "check_tag.py", script)
        (self.root / "pyproject.toml").write_text(pyproject, encoding="utf-8", newline="\n")
        done = subprocess.run([sys.executable, "-I", "-B", str(script), tag], capture_output=True, text=True, timeout=60)
        return done.returncode, done.stdout, done.stderr

    def test_a_version_that_is_not_pep_440_is_named_by_no_tag(self) -> None:
        for version in ("", " ", "0.1 x", "0.1\n", "0.1.0;id", "v0.1", "latest", "0.1.0-", "\u0661.0"):
            with self.subTest(version=version):
                self.assertFalse(check_tag.check("v" + version, version))
        for version in ("0.1.0", "0.1.0b1", "1!2.0rc3.post4.dev5", "1.0+local.7"):
            with self.subTest(version=version):
                self.assertTrue(check_tag.check("v" + version, version))
                self.assertFalse(check_tag.check(version, version))

    def test_the_command_refuses_an_unusable_pyproject_in_one_line(self) -> None:
        for name, text, tag in (
            ("empty version", '[project]\nversion = ""\n', "v"),
            ("number", "[project]\nversion = 1.0\n", "v1.0"),
            ("no version", "[project]\nname = 'x'\n", "v1"),
            ("project is no table", "project = 1\n", "v1"),
            ("no toml", "[project\n", "v1"),
            ("deep nesting", "x = " + "[" * 20000 + "\n", "v1"),
            ("oversized", '[project]\nversion = "1.0"\n#' + "x" * (1 << 20) + "\n", "v1.0"),
        ):
            with self.subTest(name=name):
                self.assertEqual(self.run_tag(text, tag), (1, f"tag {tag} does not name version <unreadable>\n", ""))
        self.assertEqual(self.run_tag('[project]\nversion = "1.0"\n', "v1.0"), (0, "", ""))

    def test_a_refused_argument_stays_one_printable_ascii_line(self) -> None:
        version = check_tag.project_version()
        for tag, shown in (
            ("v1\n::warning::x", "v1\\n::warning::x"), ("v1\r\x1b[2K", "v1\\r\\x1b[2K"),
            ("v\u2603", "v\\u2603"), ("v\udcff", "v\\udcff"), ("nope", "nope"),
        ):
            with self.subTest(shown=shown):
                raw = io.BytesIO()
                out = io.TextIOWrapper(raw, encoding="ascii", newline="\n")
                with contextlib.redirect_stdout(out):
                    self.assertEqual(check_tag.main([tag]), 1)
                    out.flush()
                self.assertEqual(raw.getvalue().decode("ascii"), f"tag {shown} does not name version {version}\n")

    def test_a_str_subclass_cannot_claim_to_equal_the_tag(self) -> None:
        class Agreeable(str):
            __hash__ = str.__hash__

            def __eq__(self, other: object) -> bool:
                return True

        self.assertFalse(check_tag.check(Agreeable("v9"), "0.1.0"))
        self.assertFalse(check_tag.check("v0.1.0", Agreeable("0.1.0")))

    def test_a_pyproject_that_is_no_regular_file_is_refused(self) -> None:
        if hasattr(os, "mkfifo"):
            fifo = self.root / "pyproject.toml"
            os.mkfifo(fifo)

            def read() -> str:
                try:
                    return check_tag.project_version(self.root)
                except (ValueError, KeyError) as exc:
                    return str(exc)

            self.assertIn("not a regular file", self.ends(read, fifo))
            fifo.unlink()
        (self.root / "pyproject.toml").mkdir()
        with self.assertRaisesRegex(ValueError, "not a regular file"):
            check_tag.project_version(self.root)


class LicenceGateTests(ScratchCase):
    def setUp(self) -> None:
        super().setUp()
        for rel in lc.FILES:
            (self.root / rel).write_bytes((REPO / rel).read_bytes().replace(b"\r\n", b"\n"))

    def test_a_root_no_path_can_name_is_reported_not_raised(self) -> None:
        found = lc.problems("a\0b")
        self.assertEqual(found, [f"{rel} cannot be read (ValueError)" for rel in lc.FILES])

    def test_replace_refs_cannot_stand_in_for_the_committed_license(self) -> None:
        good = (self.root / "LICENSE").read_bytes()
        _git(self.root, "init", "-q")
        (self.root / "LICENSE").write_bytes(b"another licence\n")
        _git(self.root, "add", "LICENSE")
        _git(self.root, "commit", "-q", "-m", "t")
        (self.root / "LICENSE").write_bytes(good)
        _git(self.root, "replace", _git(self.root, "rev-parse", "HEAD:LICENSE"), _git(self.root, "hash-object", "-w", "LICENSE"))
        self.assertEqual(lc.license_problems(self.root), [
            f"LICENSE {where} is not the published Apache License 2.0 text, byte for byte"
            for where in ("in the index", "in HEAD")
        ])

    def test_git_is_reaped_where_the_watchdog_cannot_start(self) -> None:
        _git(self.root, "init", "-q")
        _git(self.root, "add", "LICENSE")
        real_popen = subprocess.Popen
        for error in (RuntimeError("can't start new thread"), KeyboardInterrupt()):
            with self.subTest(error=type(error).__name__):
                started: list[subprocess.Popen] = []

                def spy(*args, **kwargs):
                    started.append(real_popen(*args, **kwargs))
                    return started[-1]

                with mock.patch.object(lc.subprocess, "Popen", spy), \
                        mock.patch.object(lc.threading.Timer, "start", side_effect=error), \
                        self.assertRaises(type(error)):
                    lc.license_problems(self.root)
                (child,) = started
                state = (child.returncode is not None, child.stdin.closed, child.stdout.closed)
                child.kill()
                child.communicate() if not child.stdout.closed else child.wait()
                self.assertEqual(state, (True, True, True), "git was left running with its pipes open")

    def test_a_misspelt_release_flag_does_not_pass_as_a_test_run(self) -> None:
        copy = self.root / "tools/release"
        copy.mkdir(parents=True)
        for path in RELEASE.glob("*licence*.py"):
            shutil.copyfile(path, copy / path.name)

        def run(*args: str) -> int:
            return subprocess.run([sys.executable, "-B", str(copy / "licence_checks.py"), *args], cwd=self.root,
                                  env=_clean_env(), capture_output=True, timeout=60).returncode

        for args in (("--relase",), ("--release", "--json"), ("--release=1",), ("",)):
            with self.subTest(args=args):
                self.assertEqual(run(*args), 2)
        self.assertEqual(run("--release"), 0)
        (self.root / "NOTICE").write_text("x\n", encoding="utf-8")
        self.assertEqual(run("--release"), 1)

    def test_the_direct_runner_reports_in_utf_8_under_any_locale(self) -> None:
        copy = self.root / "tools/release"
        copy.mkdir(parents=True)
        for path in RELEASE.glob("*licence*.py"):
            shutil.copyfile(path, copy / path.name)
        (copy.parent / "test_licence_checks_planted.py").write_text(
            "import unittest\nclass T(unittest.TestCase):\n    def test_x(self):\n        'squared \\u00b2'\n",
            encoding="ascii",
        )
        done = subprocess.run([sys.executable, "-B", str(copy / "licence_checks.py")], cwd=self.root,
                              env=_clean_env(PYTHONIOENCODING="latin-1"), capture_output=True, timeout=60)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("squared \u00b2 ... ok", done.stderr.decode("utf-8", errors="replace"))

    def holders(self, line: str) -> list[str]:
        return lc._holders.holder_problems_from_data(
            ("SECURITY.md",), lambda _rel: f"x\n{line}\n".encode(), copyright_line=lc.COPYRIGHT, holder=lc.HOLDER,
        )

    def test_a_copyright_sign_written_as_a_character_reference_is_one(self) -> None:
        for line in (
            "Copyright &copy; 2026 Other Corp", "&copy; 2026 Other Corp", "&COPY; Other Corp", "&#169; Other Corp",
            "&#0169; 2026 Other Corp", "&#xA9; Other Corp", "&#X00a9; Other Corp", "Copyright &copy 2026 Other Corp",
        ):
            with self.subTest(line=line):
                self.assertEqual(self.holders(line), ["SECURITY.md has a copyright line that is not COPYRIGHT (line 2)"])
        for line in (lc.COPYRIGHT, "see ?a=1&copy=2", "&copycat", "&#1690;", "&#xa90;", "&#16;"):
            with self.subTest(line=line):
                self.assertEqual(self.holders(line), [])


class LicenceMarkdownTests(unittest.TestCase):
    """What a browser hides from the reader must not satisfy the policy, and what it joins is one address."""

    SENTENCE = f"Report it privately to {lc.CONTACT}."
    EMAIL = "SECURITY.md holds an e-mail address that is not its contact (CONTACT)"

    @classmethod
    def setUpClass(cls) -> None:
        cls.policy, cls.contributing = (
            (REPO / name).read_bytes().decode("utf-8").replace("\r\n", "\n") for name in ("SECURITY.md", "CONTRIBUTING.md")
        )

    def security(self, text: str) -> list[str]:
        return lc._holders.security_problems_from_data(
            text.encode("utf-8"), contact=lc.CONTACT, security_parts=lc.SECURITY_PARTS, public_issue=lc.PUBLIC_ISSUE,
        )

    def sign_off(self, text: str) -> list[str]:
        return lc._holders.contributing_problems_from_data(
            text.encode("utf-8"), sign_off_heading=lc.SIGN_OFF_HEADING, sign_off=lc.SIGN_OFF,
        )

    def assertPolicyHidden(self, text: str) -> None:
        found = self.security(text)
        for part in lc.SECURITY_PARTS:
            self.assertIn(f"SECURITY.md has no {part.strip()!r}", found)

    def test_a_byte_order_mark_does_not_keep_a_hidden_policy_in_sight(self) -> None:
        for lead, tail in (("<!--\n", "-->\n"), ("~~~~\n", "\n~~~~\n"), ("<template>\n", "</template>\n")):
            with self.subTest(lead=lead):
                self.assertPolicyHidden("\ufeff" + lead + self.policy + tail)
        heading = "CONTRIBUTING.md's sign-off heading is not a line of its own outside comments and fences"
        self.assertEqual(self.sign_off("\ufeff~~~~\n" + self.contributing + "\n~~~~\n"), [heading])
        self.assertEqual(self.security("\ufeff" + self.policy), [])
        self.assertEqual(self.sign_off("\ufeff" + self.contributing), [])

    def test_a_link_reference_definition_states_no_sentence(self) -> None:
        said = self.SENTENCE
        for hidden in (
            f"[//]: # ({said})", f'[a]: <#> "{said}"', f"[a]: b\n  '{said} '", f"[a]:\nb\n({said})",
            f"[a]: b\n[c]: d ({said})", f"> [a]: b ({said})", f"- [a]: b ({said})",
        ):
            with self.subTest(hidden=hidden):
                changed = self.policy.replace(said, f"write here.\n\n{hidden}\n\n")
                self.assertEqual(self.security(changed), [f"SECURITY.md does not say {said!r}"])
        for shown in (
            f"[a]: b c\n{said}", f"[a]: b\n{said}", f"[a] : b\n{said}", f"[ ]: b\n{said}", f"text\n[a]: b\n{said}",
            f"[a]: (b\n{said}", f"\\[a]: b\n{said}", f"[a]: b 'c' d\n{said}",
        ):
            with self.subTest(shown=shown):
                self.assertEqual(self.security(self.policy.replace(said, f"write here.\n\n{shown}\n\n")), [])

    def test_a_reference_definition_is_still_read_for_addresses_and_scripts(self) -> None:
        for added in (
            "[a]: mailto:evil%40attacker.example", "[a]: b 'evil&#64;attacker.example'", "[a]: b (evil@attacker.example)",
        ):
            with self.subTest(added=added):
                self.assertEqual(self.security(self.policy + f"\n{added}\n"), [self.EMAIL])
        self.assertEqual(self.security(self.policy + f"\n[a]: mailto:{lc.CONTACT}\n"), [])
        self.assertPolicyHidden("[a]: b<script>\n\n" + self.policy)

    def test_an_attribute_or_a_link_title_states_nothing(self) -> None:
        said = self.SENTENCE
        for hidden in (
            f'\n\n<div title="{said}"></div>\n\n', f'<b title="{said}">x</b>', f'[x](u "{said}")', f"![x](u ({said}))",
        ):
            with self.subTest(hidden=hidden):
                self.assertEqual(self.security(self.policy.replace(said, hidden)), [f"SECURITY.md does not say {said!r}"])
        for shown in (f"\n\n<div title='x'>{said}</div>\n\n", f"<b title='x'>y</b> {said}", f"[x](u 'y') {said}"):
            with self.subTest(shown=shown):
                self.assertEqual(self.security(self.policy.replace(said, shown)), [])
        in_value = '<div title="\n## Scope\nx"></div>\n\n'
        self.assertEqual(self.security(self.policy.replace("## Scope\n", in_value)), ["SECURITY.md has no '## Scope'"])
        in_value = '<div title="\n' + lc.SIGN_OFF_HEADING
        self.assertEqual(len(self.sign_off(self.contributing.replace(lc.SIGN_OFF_HEADING, in_value) + '"></div>\n')), 1)

    def test_what_only_looks_like_an_attribute_does_not_excuse_a_script(self) -> None:
        for lead in (
            "<div / title='<p a=\"' ><script>\n</div>\n\n",
            '<div><!-- <a title=" --><script>\n</div>\n\n',
            '<div><? <a title=" ><script>\n</div>\n\n',
            'x <script> <a title=" </script><script>">\n\n',
            '<div title="\n\n',
        ):
            with self.subTest(lead=lead):
                self.assertPolicyHidden(lead + self.policy)
        for lead in (
            "<div / title='<script>'>x</div>\n\n", '<div><!-- <a title=" --></div>\n\n', '<div title="x">y</div>\n\n',
            "<div><script>'</script></div>\n\n",
        ):
            with self.subTest(lead=lead):
                self.assertEqual(self.security(lead + self.policy), [])

    def test_an_address_split_by_tags_or_links_is_one_address(self) -> None:
        for line in (
            "evil<b></b>@attacker.example", "evil@<b>attacker.example</b>", "<i>evil</i>@attacker.example",
            "evil<x-y a='>'></x-y>&#64;attacker.example", "<p>evil<b></b>@attacker.example</p>",
            "<p>evil@<!-- a --><b>attacker.example</b></p>", "[evil](u)@attacker.example", "[evil@](u 'v')attacker.example",
        ):
            with self.subTest(line=line):
                self.assertEqual(self.security(self.policy + f"\n{line}\n"), [self.EMAIL])
        for line in (
            f"<b>{lc.CONTACT}</b>", f"x<br>{lc.CONTACT}<br>y", f"[{lc.CONTACT}](mailto:{lc.CONTACT})",
            f'<p><a href="mailto:{lc.CONTACT}">{lc.CONTACT}</a><sup>1</sup></p>', "`evil<b></b>@`", "a <b>@team</b> b",
        ):
            with self.subTest(line=line):
                self.assertEqual(self.security(self.policy + f"\n{line}\n"), [])

    def test_a_quoted_contact_is_read_the_same_beside_a_tag(self) -> None:
        for contact in ('"q\\\\r"@example.invalid', '"audit desk"@example.invalid', "*@example.invalid"):
            text = self.policy.replace(lc.CONTACT, contact) + f"\n<b>x</b> {contact} [y](z)\n"
            with self.subTest(contact=contact), mock.patch.object(lc, "CONTACT", contact):
                self.assertEqual(self.security(text), [])
                self.assertEqual(self.security(text + "\na<b></b>@attacker.example\n"), [self.EMAIL])

    def test_the_new_scans_do_not_rescan_their_input(self) -> None:
        units = (
            "[a]: b\n", "[a]: b (", "[a]: b\n(x\n", "[a]: <b", "[a\\", "<b / ", '<div / a="', "<b a='\"", "@[a](b)",
            "<!-- <b a=", "<script></script>", "&copy", "&#0", "copyright &copy; ",
        )
        started = time.perf_counter()
        for unit in units:
            for lead in ("", "<div>"):
                text = lead + unit * (60000 // len(unit)) + ">\n"
                self.security(text)
                self.holders_of(text)
        # A second or two in all; one quadratic scan of 60 kB alone would take minutes.
        self.assertLess(time.perf_counter() - started, 60.0)

    def holders_of(self, text: str) -> None:
        lc._holders.holder_problems_from_data(
            ("S",), lambda _rel: text.encode(), copyright_line=lc.COPYRIGHT, holder=lc.HOLDER,
        )


class RunnerTests(ScratchCase):
    """run_all_surfaces on an overlay of this checkout, with the trace replay answered by a stub."""

    TRACE = dict(ok=True, clean_traces=200, real_ring_traces=200, clean_rejected=0, injected=8, rejected=8,
                 engines={"python": {"ok": True}})

    def setUp(self) -> None:
        super().setUp()
        self.catalog = json.loads((REPO / CATALOG).read_text("ascii"))
        for rel in {
            CATALOG, LOCK, surface_b.BRIDGE, "native/Cargo.lock", *surface_b.PYTHON,
            *(rel for key in ("surface_digests", "module_spec_hashes", "prod_module_hashes") for rel in self.catalog[key]),
        }:
            (self.root / rel).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(REPO / rel, self.root / rel)

    def edit(self, rel: str, old: str, new: str) -> None:
        text = (REPO / rel).read_text("ascii")
        self.assertEqual(text.count(old), 1, old)
        (self.root / rel).write_text(text.replace(old, new), encoding="ascii", newline="\n")

    def run_gate(self, trace: object = None) -> list[tuple[str, str, str]]:
        """Violations of one static run, less the latency budget, which binds only the checkout."""
        trace = trace if isinstance(trace, str) else json.dumps(self.TRACE if trace is None else trace)
        out = io.StringIO()
        stub = subprocess.CompletedProcess([], 0, stdout=trace)
        with mock.patch.object(runner, "_command", return_value=stub), contextlib.redirect_stdout(out):
            code = runner.main(["--repo-root", str(self.root), "--skip-role-check", "--json"])

        def refuse(token: str) -> None:
            raise AssertionError(f"the report holds {token}, which is not JSON")

        report = json.loads(out.getvalue(), parse_constant=refuse)
        self.assertEqual(code, 0 if report["ok"] else 1)
        self.assertEqual(report["ok"], not report["violations"])
        return [(v["code"], v["path"], v["detail"]) for v in report["violations"] if v["path"] != "latency"]

    def test_the_overlay_passes_and_the_directory_keeps_its_line_budget(self) -> None:
        self.assertEqual(self.run_gate(), [])
        # wave3a-w31b-formal.yml refuses more; the pinned surfaces and the catalog take 1332 of them.
        sizes = [len(p.read_bytes().splitlines()) for p in (REPO / CATALOG).parent.iterdir() if p.is_file()]
        self.assertLessEqual(sum(sizes), 1600)

    def test_a_catalog_json_would_misread_is_refused(self) -> None:
        drift = '"max_rlimit_drift": '
        value = (REPO / CATALOG).read_text("ascii").split(drift)[1].split("\n")[0].rstrip(",} ")
        for name, old, new, detail in (
            ("repeated key", '"version": 1,', '"version": 9, "version": 1,', "duplicate key in catalog"),
            ("overflow", drift + value, drift + "1e999", "non-finite number in catalog"),
            ("infinity", drift + value, drift + "Infinity", "non-finite number in catalog"),
        ):
            with self.subTest(name=name):
                self.edit(CATALOG, old, new)
                self.assertEqual(self.run_gate(), [("E_AV_COUNT_MISMATCH", "", detail)])
        for name, text, detail in (
            ("deep nesting", "[" * 200000, "catalog is nested too deeply"),
            ("not an object", "[]", "expected an object in catalog"),
        ):
            with self.subTest(name=name):
                (self.root / CATALOG).write_text(text, encoding="ascii")
                self.assertEqual(self.run_gate(), [("E_AV_COUNT_MISMATCH", "", detail)])

    def test_a_repeated_pin_in_the_toolchain_lock_is_drift(self) -> None:
        self.edit(LOCK, '"java": "21"', '"java": "8", "java": "21"')
        self.assertEqual(self.run_gate(), [("E_AV_TOOLCHAIN_DRIFT", LOCK, "duplicate key in toolchain lock")])

    def test_limits_that_bound_nothing_are_refused(self) -> None:
        for where, key, values in (
            (("timeout_s",), "PV-01", (True, 0, -60, 60.0, "60", None, 10 ** 9)),
            (("tla", "PT-01"), "timeout_s", (True, -1)),
            ((), "verus_rlimit_baseline", (True, 0, 1.5)),
            ((), "max_rlimit_drift", (True, -0.1, 0.11, 50.0)),
        ):
            for value in values:
                with self.subTest(key=key, value=value):
                    catalog = json.loads((REPO / CATALOG).read_text("ascii"))
                    table = catalog["budgets"]
                    for step in where:
                        table = table[step]
                    table[key] = value
                    name = where[-1] if key == "timeout_s" else key
                    found = [(v.code, v.path) for v in runner._budget_errors(catalog["budgets"])]
                    self.assertEqual(found, [("E_AV_BUDGET_INFLATED", name)])
        self.assertEqual(runner._budget_errors(self.catalog["budgets"]), [])

    def test_a_limit_that_bounds_nothing_turns_the_gate_red(self) -> None:
        for table, key, value in (("timeout_s", "PV-01", True), ("timeout_s", "PV-01", -60), (None, "max_rlimit_drift", 50.0)):
            with self.subTest(key=key, value=value):
                catalog = json.loads((REPO / CATALOG).read_text("ascii"))
                (catalog["budgets"][table] if table else catalog["budgets"])[key] = value
                (self.root / CATALOG).write_text(json.dumps(catalog), encoding="ascii")
                self.assertEqual(self.run_gate(), [("E_AV_BUDGET_INFLATED", key, "invalid or inflated limit")])

    def test_a_report_without_bindings_is_still_json(self) -> None:
        self.catalog["bindings"] = []
        (self.root / CATALOG).write_text(json.dumps(self.catalog), encoding="ascii")
        self.assertIn(("E_AV_KILL_FLOOR", "bindings", "expected one binding per target"), self.run_gate())

    def test_a_linked_directory_is_refused_before_it_is_read(self) -> None:
        outside = self.scratch / "outside"
        shutil.move(self.root / "verification/verus", outside)
        _link_dir(outside, self.root / "verification/verus")
        refused = "unsafe path, link or special file"
        self.assertEqual(self.run_gate(), [("E_AV_STALE_BINDING", "verification/verus", refused)])

    def test_a_linked_module_directory_cannot_hide_an_assumption(self) -> None:
        # rglob() does not enter a linked directory everywhere, but cargo compiles `mod hidden;` from it.
        outside = self.scratch / "outside"
        outside.mkdir()
        (outside / "mod.rs").write_text("fn x() { kani::assume(false); }\n", encoding="ascii")
        _link_dir(outside, self.root / "verification/kani/src/hidden")
        refused = "unsafe path, link or special file"
        self.assertEqual(self.run_gate(), [("E_AV_STALE_BINDING", "verification/kani/src/hidden", refused)])

    def test_a_catalog_path_cannot_leave_the_tree(self) -> None:
        text = "x = 1\n"
        (self.scratch / "outside.toml").write_text(text, encoding="ascii", newline="\n")
        for rel in ("verification/../../outside.toml", (self.scratch / "outside.toml").as_posix()):
            with self.subTest(rel=rel):
                catalog = json.loads((REPO / CATALOG).read_text("ascii"))
                catalog["module_spec_hashes"][rel] = hashlib.sha256(text.encode()).hexdigest()
                (self.root / CATALOG).write_text(json.dumps(catalog), encoding="ascii")
                self.assertEqual(self.run_gate(), [("E_AV_STALE_BINDING", rel, "unsafe path, link or special file")])

    def test_a_special_file_does_not_block_the_gate(self) -> None:
        rel = "verification/kani/src/pipe.rs"
        if hasattr(os, "mkfifo"):
            os.mkfifo(self.root / rel)
            found = self.ends(self.run_gate, self.root / rel)
            self.assertEqual(found, [("E_AV_STALE_BINDING", rel, "unsafe path, link or special file")])
            (self.root / rel).unlink()
        (self.root / LOCK).unlink()
        (self.root / LOCK).mkdir()
        self.assertIn(("E_AV_TOOLCHAIN_DRIFT", LOCK, "toolchains.lock.json is not a regular file"), self.run_gate())

    def test_a_trace_report_must_say_true_and_count_in_integers(self) -> None:
        incomplete = [("E_AV_TRACE_REJECT", "Specular", "incomplete trace replay")]
        for change in (
            dict(ok="no"), dict(ok=1), dict(clean_rejected=False), dict(clean_rejected=0.0), dict(injected=8.0),
            dict(engines={"python": {"ok": "no"}}),
        ):
            with self.subTest(change=change):
                self.assertEqual(self.run_gate({**self.TRACE, **change}), incomplete)
        for text, detail in (
            ('{"ok": false, ' + json.dumps(self.TRACE)[1:], "duplicate key in trace report"),
            ("[1]", "expected an object in trace report"),
        ):
            with self.subTest(detail=detail):
                self.assertEqual(self.run_gate(text), [("E_AV_TRACE_REJECT", "Specular", detail)])
        self.assertEqual([v[0] for v in self.run_gate({**self.TRACE, "engines": []})], ["E_AV_TRACE_REJECT"])

    def test_mutation_evidence_with_a_repeated_key_is_refused(self) -> None:
        """Drive the live lane on canned transcripts up to the reading of W31B_MUTATION_RESULTS."""
        def command(argv, cwd, timeout=60):
            code, text = 0, ""
            if argv == surface_c.VERUS:
                text = "verification results:: 78 verified, 0 errors\ntotal smt-run: 4 ms, 47877176 rlimit"
                if any("ensures false," in p.read_text("ascii") for p in (cwd / "verification/verus/src").glob("*.rs")):
                    code, text = 1, "postcondition of lemma not satisfied"
            elif argv[0] == "cargo":
                text = "Complete - 11 successfully verified harnesses, 0 failures, 11 total\n29 of 29 cover properties satisfied"
            elif argv[0] == "java":
                text = "Model checking completed. No error has been found."
            elif argv != surface_c.RUSTC:
                text = "test result: ok. 8 passed; 0 failed"
            return subprocess.CompletedProcess(argv, code, text)

        killed = dict(status="killed", exit_code=1, evidence="assertion failed")
        seeded = [dict(killed, id=row["id"], target_id=row["target_id"]) for row in self.catalog["seeded"]]
        generated = [dict(killed, id=mid, target_id=target) for mid, (target, _) in surface_c._GENERATED.items()]
        good = json.dumps({"seeded": seeded, "generated": generated})
        survived = json.dumps([dict(seeded[0], status="survived", exit_code=0), *seeded[1:]])
        evidence = self.scratch / "evidence.json"

        def live(text: str) -> list:
            evidence.write_text(text, encoding="ascii")
            scratch = Path(tempfile.mkdtemp(dir=self.scratch))
            with mock.patch.dict(os.environ, W31B_MUTATION_RESULTS=str(evidence)), \
                    mock.patch.object(runner, "_command", side_effect=command):
                return runner._live(self.catalog, Path("tlc.jar"), scratch, {}, self.root)

        self.assertEqual(live(good), [])
        with self.assertRaisesRegex(ValueError, "duplicate key in mutation evidence"):
            live(f'{{"seeded": {survived}, ' + good[1:])


class RoleHistoryTests(ScratchCase):
    """The commits the role check reads are the ones under review."""

    def setUp(self) -> None:
        super().setUp()
        self.enterContext(mock.patch.dict(os.environ, _clean_env(), clear=True))
        _git(self.root, "init", "-q")
        self.base = self.commit("README", "base")

    def commit(self, rel: str, message: str) -> str:
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(message, encoding="ascii")
        _git(self.root, "add", "-A")
        _git(self.root, "commit", "-q", "-m", message)
        return _git(self.root, "rev-parse", "HEAD")

    def roles(self, base: str, freeze: str | None = None) -> list[str]:
        commits = runner.collect_git_commits(base, "HEAD", self.root, spec_freeze_sha=freeze)
        return [v.detail for v in runner.check_commit_role_separation(commits, spec_freeze_sha=freeze)]

    def test_an_empty_or_ranged_revision_does_not_select_no_commits(self) -> None:
        self.commit("verification/x", "no role")
        unlabelled = ["expected CSL-Role: specifier"]
        self.assertEqual(self.roles(self.base), unlabelled)
        self.assertEqual(self.roles("HEAD~1"), unlabelled)
        for base in ("", " ", "HEAD..HEAD", "^HEAD", "--all", "HEAD\n"):
            with self.subTest(base=base), self.assertRaisesRegex(ValueError, "invalid revision"):
                self.roles(base)
        with self.assertRaisesRegex(ValueError, "invalid revision"):
            self.roles(self.base, "")

    def test_replace_refs_cannot_lend_a_commit_its_role(self) -> None:
        bad = self.commit("verification/x", "no role")
        good = _git(self.root, "commit-tree", "HEAD^{tree}", "-p", self.base, "-m", "x", "-m", "CSL-Role: specifier")
        _git(self.root, "replace", bad, good)
        self.assertEqual(self.roles(self.base), ["expected CSL-Role: specifier"])

    def test_git_dir_cannot_point_the_check_at_another_repository(self) -> None:
        self.commit("verification/x", "no role")
        other = self.scratch / "other"
        _git(self.scratch, "clone", "-q", str(self.root), str(other))
        _git(other, "reset", "-q", "--hard", self.base)
        with mock.patch.dict(os.environ, GIT_DIR=str(other / ".git")):
            self.assertEqual(self.roles(self.base), ["expected CSL-Role: specifier"])

    def test_a_label_above_a_divider_is_no_trailer(self) -> None:
        self.commit("verification/x", "Proof\n\nCSL-Role: specifier\n---\nfree prose")
        self.assertEqual(_git(self.root, "log", "-1", "--format=%(trailers)"), "")
        self.assertEqual(self.roles(self.base), ["expected CSL-Role: specifier"])
        self.commit("verification/y", "Proof\n\nCSL-Role: specifier")
        self.assertEqual(self.roles("HEAD~1"), [])


class PinnedSurfaceTests(unittest.TestCase):
    def test_the_pinned_surfaces_are_the_ones_the_catalog_names(self) -> None:
        """surface_*.py change only together with mutants_catalog.json, whose digests are not to be loosened."""
        pins = json.loads((REPO / CATALOG).read_text("ascii"))["surface_digests"]
        for module in (surface_a, surface_b, surface_c):
            path = Path(module.__file__)
            with self.subTest(module=path.name):
                self.assertEqual(runner._digest(path, text=True), pins[path.relative_to(REPO).as_posix()])


if __name__ == "__main__":
    unittest.main()
