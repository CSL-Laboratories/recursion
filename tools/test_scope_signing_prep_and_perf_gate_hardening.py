#!/usr/bin/env python3
"""Contracts of three release gates: what check_public_scope.py --rev may leave unread, which install
options signing_prep.py refuses, and an empty baseline of perf_two_tier_gate.py.

Every foreign word is built from the scope gate's own FORBIDDEN, never spelled here. Offline: each git
repository is made up and lives in a temporary folder.
"""
import contextlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from tools import check_public_scope as scope
from tools import perf_two_tier_gate as perf
from tools.release import signing_prep as prep

GIT = shutil.which("git")
PIN = "csl-recursion==0.1.0b1"
METADATA = b"Name: csl-recursion\nVersion: 0.1.0b1\n"


def words(entry):
    return entry.replace("[- ]", "-").removeprefix(r"\b").removesuffix(r"\b").split("-")


WORD = "-".join(words(scope.FORBIDDEN[0]))


def spellings():
    """Every entry of FORBIDDEN, each way the gate promises to find it."""
    for entry in scope.FORBIDDEN:
        parts = words(entry)
        for sep in ("-", "_", " ", "") if len(parts) > 1 else ("",):
            joined = sep.join(parts)
            yield from (joined.lower(), joined.upper(), sep.join(p.capitalize() for p in parts))


def reference_scan(rel, text):
    """scan_text without its prefilter."""
    found = []
    for number, line in enumerate(text.splitlines(), 1):
        match = scope.PATTERN.search(line)
        if match:
            found.append(f"{rel}:{number}: '{match.group(0)}': {line.strip()[:100]}")
    return found


def scan(rel, text):
    found = []
    scope.scan_text(rel, text, found)
    return found


def run_scope(root, argv):
    out = io.StringIO()
    with mock.patch.multiple(scope, ROOT=root, SELF=root / "tools" / "check_public_scope.py"), \
            contextlib.redirect_stdout(out):
        code = scope.main(argv)
    return code, out.getvalue()


@unittest.skipUnless(GIT, "needs git on PATH to make a disposable repository")
class CommitScopeTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name).resolve()
        env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull,
                   GIT_AUTHOR_NAME="Made Up", GIT_AUTHOR_EMAIL="made-up@example.invalid",
                   GIT_COMMITTER_NAME="Made Up", GIT_COMMITTER_EMAIL="made-up@example.invalid")
        patcher = mock.patch.dict(os.environ, env, clear=True)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.git("init", "-q")

    def git(self, *args):
        subprocess.run([GIT, *args], cwd=self.root, check=True, capture_output=True, timeout=120)

    def commit(self, files, submodules=()):
        for rel, text in files.items():
            path = self.root / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8", newline="\n")
        self.git("add", "-A", "-f")
        for rel in submodules:
            self.git("update-index", "--add", "--cacheinfo", f"160000,{'1' * 40},{rel}")
        self.git("commit", "-q", "-m", "made-up commit")

    def test_a_foreign_name_fails_whatever_the_suffix_or_folder(self):
        paths = [f"art/{WORD}{suffix}" for suffix in sorted(scope.SKIP_SUFFIX)]
        paths += [f"art/{WORD}.PNG2", f"{WORD}/logo.png"]
        paths += [f"{folder}/{WORD}.js" for folder in sorted(scope.SKIP_DIRS - {".git"})]
        self.commit({"README.md": "made-up\n", **dict.fromkeys(paths, "clean\n")}, [f"vendor/{WORD}"])
        code, said = run_scope(self.root, ["--rev", "HEAD"])
        self.assertEqual(code, 1, said)
        for rel in (*paths, f"vendor/{WORD}"):
            with self.subTest(rel=rel):
                self.assertIn(f" - {rel}: '{WORD}': in the path\n", said)
        self.assertIn(f"\n{len(paths) + 1} violation(s)\n", said)

    def test_a_committed_file_is_read_in_every_folder_the_walk_leaves_out(self):
        paths = ("node_modules/a.js", "web/node_modules/pkg/a.js", ".codex-tmp/notes.md", ".ruff_cache/x.txt")
        self.commit(dict.fromkeys(paths, f"line\nnames {WORD}\n"))
        code, said = run_scope(self.root, ["--rev", "HEAD"])
        self.assertEqual(code, 1, said)
        for rel in paths:
            with self.subTest(rel=rel):
                self.assertIn(f" - {rel}:2: '{WORD}': names {WORD}\n", said)

    def test_only_the_content_of_a_binary_suffix_or_pycache_is_left_out(self):
        self.commit({"art/logo.png": WORD, "pkg/__pycache__/mod.txt": WORD, "a.txt": "clean\n", "b.txt": ""})
        code, said = run_scope(self.root, ["--rev", "HEAD"])
        self.assertEqual(code, 0, said)
        self.assertIn("in the 2 files read from commit", said)

    def test_a_commit_with_no_content_to_read(self):
        self.commit({"logo.png": "x"})
        self.assertEqual(run_scope(self.root, ["--rev", "HEAD"])[0], 0)
        self.commit({f"{WORD}.png": "x"})
        self.assertEqual(run_scope(self.root, ["--rev", "HEAD"])[0], 1)

    def test_bytes_stay_with_their_path_when_a_path_between_is_not_read(self):
        self.commit({"a.txt": "clean\n", "b.png": "x\n", "c.txt": f"{WORD}\n", "d.pdf": "y\n", "e.txt": "clean\n"})
        code, said = run_scope(self.root, ["--rev", "HEAD"])
        self.assertEqual(code, 1, said)
        self.assertIn(f" - c.txt:1: '{WORD}'", said)
        self.assertIn("\n1 violation(s)\n", said)

    def test_the_working_tree_walk_scans_the_name_of_a_binary_file(self):
        (self.root / "logo.png").write_text(WORD, encoding="utf-8")
        self.assertEqual(run_scope(self.root, [])[0], 0)
        (self.root / f"{WORD}.png").write_bytes(b"\x89PNG")
        code, said = run_scope(self.root, [])
        self.assertEqual(code, 1, said)
        self.assertIn(f" - {WORD}.png: '{WORD}': in the path\n", said)


class ScanTextPrefilterTests(unittest.TestCase):
    def test_no_planted_hit_is_lost(self):
        planted = 0
        for word in spellings():
            for text in (word, f"a\nb x_{word}_y c\r\nd", f"# caf\xe9 {word}\n", f"{'pad ' * 500}\n({word})"):
                planted += 1
                with self.subTest(planted=planted):
                    want = reference_scan("f", text)
                    self.assertEqual(len(want), 1)
                    self.assertEqual(scan("f", text), want)
        self.assertGreaterEqual(planted, 120)

    def test_a_letter_that_only_case_folding_reaches_is_still_found(self):
        for word in spellings():
            for plain, folded in (("s", "\u017f"), ("k", "\u212a")):
                if plain in word:
                    text = f"x {word.replace(plain, folded)} y"
                    self.assertEqual(scan("f", text), reference_scan("f", text))
                    self.assertTrue(scan("f", text))

    def test_words_that_only_look_like_a_hit_stay_clean(self):
        for entry in scope.FORBIDDEN:
            parts = words(entry)
            for text in ("\n".join(parts) if len(parts) > 1 else f"x{parts[0]}y", " .. ".join(["z", *parts[:-1]])):
                self.assertEqual(scan("f", text), reference_scan("f", text))

    def test_every_entry_has_literals_and_an_entry_that_is_a_regex_disables_the_prefilter(self):
        self.assertTrue(all(scope.LITERALS))
        self.assertEqual({w for ws in scope.LITERALS for w in ws},
                         {w.lower() for entry in scope.FORBIDDEN for w in words(entry)})
        for entry in ("made[- ]?up", "colou?r", "a|b", r"foo\d", ""):
            self.assertEqual(scope._literals(entry), ())
        with mock.patch.multiple(scope, PATTERN=re.compile("colou?r"), LITERALS=(scope._literals("colou?r"),)):
            self.assertEqual(len(scan("f", "a color")), 1)

    def test_clean_ascii_text_never_reaches_the_regex(self):
        with mock.patch.object(scope, "PATTERN") as pattern:
            self.assertEqual(scan("f", "plain made-up line\n" * 50), [])
            pattern.search.assert_not_called()


class InstallFlagTests(unittest.TestCase):
    def verdict(self, text):
        """True if both public entry points refuse TEXT for a banned option, False if both accept it."""
        codes = []
        for call in (lambda: prep.validate_wheels_and_install_text((METADATA, METADATA), text),
                     lambda: prep.build_prep_manifest(install_text=text)):
            try:
                call()
                codes.append(None)
            except prep.SigningPrepError as error:
                codes.append(error.code)
        self.assertEqual(codes[0], codes[1], text)
        self.assertIn(codes[0], (None, prep.E_RELEASE_PRE_FLAG_BANNED), text)
        return codes[0] is not None

    def assert_refused(self, *commands):
        for text in commands:
            with self.subTest(refused=text):
                self.assertTrue(self.verdict(text))

    def assert_accepted(self, *commands):
        for text in commands:
            with self.subTest(accepted=text):
                self.assertFalse(self.verdict(text))

    def test_every_prefix_of_a_banned_long_option_is_refused(self):
        banned = ("--pre", "--prerelease", "--extra-index-url", "--index-url", "--pypi-url", "--default-index",
                  "--find-links", "--requirement", "--requirements", "--config-file")
        prefixes = sorted({option[:end] for option in banned for end in range(3, len(option) + 1)})
        self.assertTrue({"--extra", "--ind", "--find", "--pre", "--p", "--req"} <= set(prefixes))
        for prefix in prefixes:
            self.assert_refused(f"pip install {prefix} x {PIN}", f"uv pip install {prefix}=x {PIN}")
        self.assert_refused(f"pip install --IND x {PIN}", f"pip install {PIN} --extra x",
                            f"pip --ind x install {PIN}", f"uv --ind x pip install {PIN}",
                            f"uv run --ind x python -c 1 && pip install {PIN}",
                            f"python -m pip install --find ./w {PIN}", f"env -u A sudo pip install --ind x {PIN}")

    def test_a_short_cluster_with_i_f_or_r_is_refused(self):
        self.assert_refused(*(f"{tool} {flag} {PIN}" for tool in ("pip install", "python -m pip install", "uv pip install")
                              for flag in ("-r evil.txt", "-revil.txt", "-qi x", "-qix", "-Uf ./w", "-qqr evil.txt",
                                           "-vUi x", "-i x", "-f ./w")))
        self.assert_refused(f"uv -qi x pip install {PIN}", f"uv run -qr evil.txt python -c 1; pip install {PIN}")

    def test_pip_run_as_a_module_is_seen_behind_clustered_python_flags(self):
        for flags in ("-m pip", "-mpip", "-Im pip", "-Impip", "-I -m pip", "-X utf8 -IBm pip", "-W error -m pip"):
            self.assert_refused(f"python {flags} install -i x {PIN}", f"py {flags} install --ind x {PIN}")
            self.assert_accepted(f"python {flags} install -U {PIN}")
        self.assert_accepted(f"python -Im unittest -f; pip install {PIN}", f"python -m; pip install {PIN}")

    def test_quote_and_escape_splits_are_joined_before_the_check(self):
        self.assert_refused(
            *(f"pip install {flag} {PIN}" for flag in (
                '--p""re', "--p''re", '"--p"re', "--'pre'", '--pr"e"', "-''-pre", '--p""rerelease=allow',
                '--ind""ex-url x', "--extra''-index-url=x", "--fin''d x", '-""i x', "-q''i x", "-'r' evil.txt",
                "--p\\re", "-\\-pre", "\\-r evil.txt", "--p^re", "--p$''re", '-$""i x', "--p\\\nre")),
            f"xargs pip install --p\"\"re {PIN}", f'PIP_""PRE=1 pip install {PIN}',
            f'UV_INDEX""_URL=x uv pip install {PIN}')

    def test_a_command_inside_a_quoted_argument_is_checked(self):
        self.assert_refused(f"bash -c 'pip install --ind x {PIN}' && pip install {PIN}",
                            f'sh -c "pip install -qi x {PIN}" ; pip install {PIN}',
                            f"bash -c \"sh -c 'pip install --p\\\"\\\"re {PIN}'\" ; pip install {PIN}")
        self.assert_accepted(f"bash -c 'pip install -U other' && pip install {PIN}")

    def test_exact_installs_and_options_of_other_programs_pass(self):
        self.assert_accepted(
            f"pip install {PIN}", f'pip install "{PIN}"', f"pip install -U {PIN}", f"pip install -qq -I {PIN}",
            f"pip install --upgrade --no-deps --prefix ./local {PIN}", f"pip install --require-hashes {PIN}",
            f"pip install --no-index {PIN}", f"pip install --no-cache-dir --progress-bar off {PIN}",
            f"uv pip install --python 3.14 {PIN}", f"uv run -p3.12 test -f a.txt && uv pip install {PIN}",
            f"uv run --color=never pytest -rf --find x && uv pip install {PIN}", f"rm -rf ./old && pip install {PIN}",
            f"grep -ri --ind x . ; pip install {PIN}", f'pip install --prefix "./build -final/" {PIN}',
            f"pip install -- {PIN}", f"PIP_PRE='0' pip install {PIN}", f"py -3.14 -m pip install {PIN}")

    def test_uvx_index_find_links_and_constraint_options_are_refused(self):
        self.assert_refused(*(f"{tool} {flag} {PIN}" for tool in ("uvx", "UVX.exe", "/opt/uv/uvx", "uv tool run")
                              for flag in ("-i x", "-ix", "-f ./w", "-c pins.txt", "-cpins.txt", "-qi x", "-qc pins.txt",
                                           "--index-url x", "--constraints pins.txt")))
        self.assert_refused(f"uvx --from {PIN} -i x tool", f"uvx -q --python 3.14 -c pins.txt {PIN}",
                            f"sudo -u ci uvx -i x {PIN}", f"env -S 'uvx -c pins.txt' {PIN}", f"uv run uvx -f ./w {PIN}",
                            f"echo ready && uvx -i x {PIN}")

    def test_an_installer_started_by_uvx_or_by_uv_as_a_module_is_checked(self):
        for start in ("uvx", "uvx --", "uvx -qp 3.14", "uvx --lfs", "uvx --no-index", "uvx --from pip", "uv run --only-dev",
                      "python -m uv run", "python -m uv run --", "python -Im uv tool run --", "py -muv run -- uvx"):
            for pip in ("pip", "pip@25.0", "'pip==25.0'", "python -m pip", "uv pip"):
                self.assert_refused(*(f"{start} {pip} install {flag} {PIN}" for flag in ("-i x", "-f ./w", "-c pins.txt")))
                self.assert_accepted(f"{start} {pip} install -U {PIN}")

    def test_constraint_files_are_refused_in_every_spelling(self):
        for tool in ("pip install", "python -m pip install", "uv pip install", "uv tool install", "uv add"):
            self.assert_refused(*(f"{tool} {flag} {PIN}" for flag in (
                "-c pins.txt", "-cpins.txt", "-qc pins.txt", "-qqcpins.txt", "-Uc pins.txt", '-""c pins.txt', "-\\c pins.txt")))
        for end in range(len("--c"), len("--constraints") + 1):
            option = "--constraints"[:end]
            self.assert_refused(f"pip install {option} pins.txt {PIN}", f"pip install {option.upper()}=pins.txt {PIN}")
        self.assert_refused(f"xargs pip install --constr pins.txt {PIN}")
        for name in ("PIP_CONSTRAINT", "UV_CONSTRAINT"):
            self.assert_refused(f"{name}=pins.txt pip install {PIN}", f"export {name}='pins.txt'; uv pip install {PIN}",
                                f"env {name}=pins.txt uvx {PIN}", f"$env:{name} = 'pins.txt'; pip install {PIN}")

    def test_c_options_that_name_no_constraint_file_pass(self):
        self.assert_accepted(
            f"uvx {PIN}", f"uvx --from {PIN} tool -i", f"uvx --python 3.14 {PIN} -c settings.toml", f"uvx -- {PIN} -f -i -c",
            f"pip install {PIN} && python -c 'print(1)'", f"pip install {PIN} && uv run python -c 'print(1)'",
            f"pip install {PIN} && python -m uv run python -c 1", f"pip install {PIN} && python -m uv run -- pytest -f -c a",
            f"pip install -C a=b --config-settings a=b --compile --cache-dir ./c {PIN}", f"uv pip install -pcpython3.12 {PIN}",
            f"pip install --prefix ./my--constraint-dir {PIN}", f"bash -c 'pip install {PIN}' ; pip install {PIN}")

    def test_the_value_attached_to_a_short_option_is_not_read_as_a_cluster(self):
        for pip in ("pip", "python -m pip", "uv pip", "uvx pip", "python -m uv run pip"):
            self.assert_accepted(*(f"{pip} install {flag} {PIN}" for flag in (
                "-t./dist", "-Cbuilddir=dist", "-qt./dist", "-UCbuilddir=dist", "-e./src/circuit", "-t ./dist")))
            self.assert_refused(*(f"{pip} install {flag} {PIN}" for flag in (
                "-t./dist -i x", "-Cbuilddir=dist -rfile", "-qi x", "-qc file", "-ix", "-fx", "-rfile", "-cfile",
                "-vr file", "-it./dist", "-qft./dist", "-UcCa=b", "-ki x")))
        self.assert_accepted(f"uvx -wrich -p3.14 {PIN}", f"uv run -wrich python -c 1 && pip install {PIN}",
                             f"uv tool run -bfile {PIN}", f"uv build -o./dist && pip install {PIN}",
                             f"pip wheel -w./wheels/first {PIN}", f"pip download -d./first {PIN}",
                             f"uv add -mplatform_machine=='arm' {PIN}")

    def test_a_letter_that_is_a_plain_flag_in_this_subcommand_does_not_hide_the_next_one(self):
        self.assert_refused(f"uv tool install -ei x {PIN}", f"uv tool install -ec file {PIN}", f"pip list -ei x; pip install {PIN}",
                            f"uv pip list -ef x; pip install {PIN}", f"uv run -mi x pip install {PIN}",
                            f"uv sync -oi x; pip install {PIN}")

    def test_options_of_a_child_program_pass_when_uv_runs_as_a_module(self):
        for uv in ("uv", "python -m uv", "python -Im uv", "py -muv"):
            for run in ("run", "run --", "run --no-dev -p 3.14", "tool run", "tool run --"):
                self.assert_accepted(*(f"pip install {PIN} && {uv} {run} {child}" for child in (
                    "ruff check --config pyproject.toml", "pytest -rf -i -c setup.cfg", "tool --ind x --find y")))
                self.assert_refused(*(f"{uv} {run} {pip} install {flag} {PIN}" for pip in ("pip", "python -m pip", "uv pip")
                                      for flag in ("-i x", "-f x", "-r file", "-c file", "--config x")))
            self.assert_refused(*(f"{uv} {run} {flag} ruff check; pip install {PIN}" for run in ("run", "tool run")
                                  for flag in ("-i x", "-fx", "-qi x", "--config x", "--index x", "-p 3.14 -f x")))

    def test_other_manifest_fields_are_checked_as_well(self):
        for fields in ({"publisher": 'Example --p""re'}, {"actuator_entitlements": {"k": ["pip install --ind x"]}}):
            with self.assertRaises(prep.SigningPrepError) as caught:
                prep.build_prep_manifest(**fields)
            self.assertEqual(caught.exception.code, prep.E_RELEASE_PRE_FLAG_BANNED)
        self.assertTrue(prep.build_prep_manifest(publisher="CN=O'Example, Inc.")["dry_run"])

    def test_long_input_stays_fast(self):
        for text in (f"pip install --prefix {'./a' * 20000} {PIN}", f"pip install {'-q ' * 20000}{PIN}",
                     "echo " + '\\"a b\\" ' * 5000 + "; pip install " + PIN,
                     *(chain * 5000 + PIN for chain in ("uvx ", "python -m uv run ", "python -m uv run -- "))):
            started = time.monotonic()
            prep._check_pre_flag(text)
            self.assertLess(time.monotonic() - started, 5)


class EmptyBaselineTests(unittest.TestCase):
    def cli(self, gate, base, head):
        out, err = io.StringIO(), io.StringIO()
        reports = {"base": json.dumps(base), "head": json.dumps(head)}
        with mock.patch.object(perf, "_read", side_effect=reports.__getitem__), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            return perf.main([gate, "base", "head"]), out.getvalue(), err.getvalue()

    def test_an_empty_baseline_is_refused(self):
        for gate in ("gungraun", "codspeed"):
            with self.subTest(gate=gate):
                code, out, err = self.cli(gate, {}, {"jcs": 10, "lz4": 20})
                self.assertEqual((code, out), (2, ""))
                self.assertIn("empty baseline", err)
                self.assertNotIn("Traceback", err)

    def test_a_new_benchmark_beside_a_baseline_is_still_exempt(self):
        for gate in ("gungraun", "codspeed"):
            with self.subTest(gate=gate):
                code, out, _ = self.cli(gate, {"jcs": 10}, {"jcs": 10, "lz4": 20})
                self.assertEqual((code, json.loads(out)["exempt_new"]), (0, ["lz4"]))
                self.assertEqual(self.cli(gate, {"jcs": 10}, {"jcs": 20})[0], 1)
                self.assertEqual(self.cli(gate, [], {"jcs": 20})[0], 2)


if __name__ == "__main__":
    unittest.main()
