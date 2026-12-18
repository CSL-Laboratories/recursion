"""Review follow-ups of the install by registry at a commit.

Each class names the review point it covers. Every registry here is made up by the test inside its own
temporary folder, and no test passes a network address to git.
"""
from __future__ import annotations

import contextlib
import errno
import hashlib
import io
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
import types
import unittest
from unittest import mock
import urllib.parse

from recursion_core.plugin_security.tests.support import Key, needs_crypto
from recursion_core.plugin_security.tests.test_plugin_cli_install import LINUX, LINUX_ONLY
from recursion_core.plugin_security.tests.test_plugin_install_from_registry import RegistryCase
from recursion_core.plugin_security.tests.test_plugin_install_quarantine import NEXT_SOURCE, _asking, _QuarantineCase

_PLUGIN = "fixture.unsigned"
_COMMIT = "a" * 40


@unittest.skipUnless(LINUX, LINUX_ONLY)
class BuildMetadataVersionTests(RegistryCase):
    """7BmlCk and 672pQ3: a release folder holding "+" is read from a registry at a commit."""

    def test_a_version_with_build_metadata_installs_from_a_commit(self):
        self.write_registry(_PLUGIN, version="1.0.0+build.7")
        self.assertEqual([], self.codes_of(self.registry))
        bare, commit = self.commit_registry()
        status, _out, err = self.run_cli(_PLUGIN, "--registry", f"{bare}@{commit}", "--version", "1.0.0+build.7")
        self.assertEqual(status, 0, err)
        self.assertNotIn("registry_path_refused", err)
        self.assertTrue((self.config / "plugins" / _PLUGIN / "plugin.py").is_file())
        self.assertEqual([], self.scratch_left())


class RegistryTreePathTests(unittest.TestCase):
    """7BmlCk and 672pQ3: allowing "+" keeps every other refusal of a tree path."""

    def setUp(self):
        holder = tempfile.TemporaryDirectory(prefix="rc-registry-tree-")
        self.addCleanup(holder.cleanup)
        self.scratch = Path(holder.name)

    def test_a_build_metadata_segment_is_a_file_name_of_a_registry_tree(self):
        from recursion_core.plugin_security import git_source

        git_source._require_path("registry/fixture.one/1.0.0+build.7/manifest.json", git_source._REGISTRY_SEGMENT)

    def test_a_plugin_source_path_still_refuses_a_plus(self):
        from recursion_core.plugin_security import git_source

        with self.assertRaises(git_source.SourceRefused) as caught:
            git_source._require_path("plugins/1.0.0+build.7/plugin.py")
        self.assertEqual("source_path_escapes", caught.exception.code)

    def test_a_traversal_path_in_the_tree_is_still_refused_before_any_byte_is_read(self):
        from recursion_core.plugin_security import git_source

        names = ("registry/fixture.one/1.0.0+build.7/../../../outside",
                 "registry/fixture.one/1.0.0+build.7/../plugin.py",
                 "registry/../outside", "registry/./manifest.json", "registry//manifest.json",
                 "registry/fixture.one/", "registry/a\\b", "registry/a b/manifest.json",
                 "registry/" + "a" * 520)
        for number, name in enumerate(names):
            with self.subTest(name=name):
                tree = self.scratch / f"tree-{number}"
                with mock.patch.object(git_source, "_git", side_effect=AssertionError("git read a refused path")):
                    with self.assertRaises(git_source.SourceRefused) as caught:
                        git_source._write_registry_tree(self.scratch, tree, {name: ("100644", "0" * 40)})
                self.assertEqual("source_path_escapes", caught.exception.code)
                self.assertEqual(name, caught.exception.path)
                self.assertEqual([], [path.name for path in tree.iterdir()])


@unittest.skipUnless(LINUX, LINUX_ONLY)
class SpacedMirrorTests(RegistryCase):
    """672pV0: a mirror under a path with a space, by its path and by its percent-encoded file:// address."""

    def _spaced_mirror(self):
        self.write_registry(_PLUGIN)
        bare, commit = self.commit_registry()
        spaced = self.tmp / "Plugin Registries" / "tools.git"
        spaced.parent.mkdir(mode=0o700)
        os.rename(bare, spaced)
        return spaced, commit

    def test_a_mirror_under_a_spaced_path_installs(self):
        spaced, commit = self._spaced_mirror()
        status, _out, err = self.run_cli(_PLUGIN, "--registry", f"{spaced}@{commit}")
        self.assertEqual(status, 0, err)
        self.assertTrue((self.config / "plugins" / _PLUGIN / "plugin.py").is_file())
        self.assertEqual([], self.scratch_left())

    def test_a_percent_encoded_file_address_of_a_spaced_mirror_installs(self):
        spaced, commit = self._spaced_mirror()
        address = f"file://{urllib.parse.quote(str(spaced))}"
        self.assertIn("%20", address)
        status, _out, err = self.run_cli(_PLUGIN, "--registry", f"{address}@{commit}")
        self.assertEqual(status, 0, err)
        self.assertTrue((self.config / "plugins" / _PLUGIN / "plugin.py").is_file())
        self.assertEqual([], self.scratch_left())

    def test_a_decoded_traversal_or_control_character_is_still_refused(self):
        spaced, commit = self._spaced_mirror()
        quoted = urllib.parse.quote(str(spaced))
        for address in (f"file://{quoted}/%2E%2E/tools.git", f"file://{quoted}%2F..%2Ftools.git",
                        f"file://{quoted}%00", f"file://{quoted}%0A"):
            with self.subTest(address=address):
                self.assert_refused("registry_unreachable", _PLUGIN, "--registry", f"{address}@{commit}")

    def test_a_plugin_source_path_with_a_space_is_still_refused(self):
        from recursion_core.plugin_security import git_source

        spaced, _commit = self._spaced_mirror()
        with self.assertRaises(git_source.SourceRefused) as caught:
            git_source._require_local(str(spaced))
        self.assertEqual("source_not_local", caught.exception.code)


@unittest.skipUnless(LINUX, LINUX_ONLY)
class FolderHoldingAnAtSignTests(RegistryCase):
    """672pTU: a registry folder whose path holds "@" is that folder, not an address at a commit."""

    def _folder_with_at(self):
        self.write_registry(_PLUGIN)
        folder = self.tmp / "plugins@work"
        shutil.copytree(self.registry, folder)
        return folder

    def test_a_relative_folder_holding_an_at_sign_installs_as_a_folder(self):
        self._folder_with_at()
        here = os.getcwd()
        os.chdir(self.tmp)
        self.addCleanup(os.chdir, here)
        status, _out, err = self.run_cli(_PLUGIN, "--registry", "./plugins@work")
        self.assertEqual(status, 0, err)
        self.assertTrue((self.config / "plugins" / _PLUGIN / "plugin.py").is_file())

    def test_an_absolute_folder_holding_an_at_sign_installs_as_a_folder(self):
        folder = self._folder_with_at()
        status, _out, err = self.run_cli(_PLUGIN, "--registry", str(folder))
        self.assertEqual(status, 0, err)
        self.assertTrue((self.config / "plugins" / _PLUGIN / "plugin.py").is_file())

    def test_the_split_reads_a_folder_on_disk_and_nothing_else_as_a_folder(self):
        from recursion_core.plugin_security.registry_source import split_registry

        folder = self._folder_with_at()
        self.assertEqual(("folder", str(folder), None), split_registry(str(folder)))
        self.assertEqual(("pinned", str(self.tmp / "absent"), "work"), split_registry(f"{self.tmp / 'absent'}@work"))
        # A folder named <path>@<full commit> is still read as pinned: a full commit wins.
        pinned = self.tmp / f"tools@{_COMMIT}"
        pinned.mkdir(mode=0o700)
        self.assertEqual(("pinned", str(self.tmp / "tools"), _COMMIT), split_registry(str(pinned)))
        # An address with a scheme is never read as a folder, even when the folder is on disk.
        self.assertEqual(("pinned", f"file://{self.tmp / 'plugins'}", "work"), split_registry(f"file://{folder}"))


class PinnedPlatformRefusalTests(unittest.TestCase):
    """672pXc: a pinned install on a platform it does not support refuses before any checkout."""

    def test_a_pinned_install_refuses_platform_unsupported_before_any_checkout(self):
        from recursion_core.plugin_security import git_source, install, registry_source
        from recursion_core.plugin_security.install import InstallRefused

        calls = []

        def checkout(*args, **kwargs):
            calls.append(("registry_checkout", args))
            raise AssertionError("registry_checkout was reached on an unsupported platform")

        def scratch(*args, **kwargs):
            calls.append(("_make_scratch", args))
            raise AssertionError("a scratch folder was made on an unsupported platform")

        with tempfile.TemporaryDirectory() as folder, \
                mock.patch.object(install, "fcntl", None), \
                mock.patch.object(registry_source, "registry_checkout", checkout), \
                mock.patch.object(git_source, "_make_scratch", scratch):
            with self.assertRaises(InstallRefused) as caught:
                registry_source.install_from_registry(Path(folder) / "c", _PLUGIN,
                                                      registry=f"/nowhere/registry.git@{_COMMIT}",
                                                      state=Path(folder) / "s")
            self.assertEqual([], os.listdir(folder))
        self.assertEqual("platform_unsupported", caught.exception.code)
        self.assertEqual([], calls)


@unittest.skipUnless(LINUX, LINUX_ONLY)
class PinnedScratchErrorTests(unittest.TestCase):
    """672pZN: a scratch write or removal the system refuses is a clean refusal, never a traceback."""

    def setUp(self):
        holder = tempfile.TemporaryDirectory(prefix="rc-pinned-scratch-")
        self.addCleanup(holder.cleanup)
        self.tmp = Path(holder.name)
        self.scratch = self.tmp / "tmp"
        self.scratch.mkdir(mode=0o700)
        self.bare = self.tmp / "registry.git"
        self.bare.mkdir(mode=0o700)
        env = mock.patch.dict(os.environ, {"TMPDIR": str(self.scratch)})
        env.start()
        self.addCleanup(env.stop)

    @contextlib.contextmanager
    def _patched(self, write_tree, **patches):
        from recursion_core.plugin_security import git_source

        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.object(git_source, "_pin", return_value={}))
            stack.enter_context(mock.patch.object(git_source, "_require_published", return_value=None))
            stack.enter_context(mock.patch.object(git_source, "_write_registry_tree", side_effect=write_tree))
            for name, value in patches.items():
                stack.enter_context(mock.patch.object(git_source, name, value))
            yield

    def install(self, write_tree, **patches):
        from recursion_core.plugin_security import registry_source

        with self._patched(write_tree, **patches):
            return registry_source.install_from_registry(self.tmp / "c", _PLUGIN, registry=f"{self.bare}@{_COMMIT}",
                                                         state=self.tmp / "s")

    def test_a_full_disk_while_the_tree_is_written_is_the_typed_filesystem_refusal(self):
        from recursion_core.plugin_security.install import InstallRefused

        with self.assertRaises(InstallRefused) as caught:
            self.install(OSError(errno.ENOSPC, os.strerror(errno.ENOSPC)))
        self.assertEqual("filesystem_refused", caught.exception.code)
        self.assertEqual(errno.ENOSPC, caught.exception.errno)
        self.assertEqual([], [path.name for path in self.scratch.iterdir()])

    def test_a_full_disk_on_the_command_line_is_a_refusal_line_and_no_traceback(self):
        from recursion_core.plugin_security._entrypoints import main

        out, err = io.StringIO(), io.StringIO()
        with self._patched(OSError(errno.ENOSPC, os.strerror(errno.ENOSPC))):
            status = main(["plugin", "install", _PLUGIN, "--registry", f"{self.bare}@{_COMMIT}",
                           "--config", str(self.tmp / "c"), "--state", str(self.tmp / "s"), "--no-grant"],
                          out=out, err=err, inp=io.StringIO(""))
        self.assertEqual(1, status)
        self.assertTrue(err.getvalue().startswith("refused: filesystem_refused\n"), err.getvalue())
        self.assertNotIn("Traceback", err.getvalue())
        self.assertEqual("", out.getvalue())

    def test_a_scratch_removal_that_fails_never_replaces_the_refusal(self):
        from recursion_core.plugin_security.git_source import SourceRefused
        from recursion_core.plugin_security.install import InstallRefused

        with self.assertRaises(InstallRefused) as caught:
            self.install(SourceRefused("registry_link_refused", "registry/sub"),
                         _remove_tree=mock.Mock(side_effect=OSError(errno.EBUSY, os.strerror(errno.EBUSY))))
        self.assertEqual("registry_link_refused", caught.exception.code)
        self.assertIn("registry/sub", caught.exception.detail)


def _release(version, status, *, commit=None):
    from recursion_core.plugin_security.registry import CheckedRelease

    return CheckedRelease(plugin_id="fixture.one", version=version, status=status, label="non_verified",
                          manifest=b"{}", artifact=b"X = 1\n", signature=None, signature_text=None,
                          declared_signature=False, status_reason=None if status == "active" else "A made-up reason.",
                          source_commit=commit, source_path=None if commit is None else "plugin.py")


def _words(releases, chosen, *, git=None):
    from recursion_core.plugin_security.install import _Road, _withdrawn_words

    road = _Road(chosen.version, None, "pinned", f"/r/registry.git@{_COMMIT}", Path("/nowhere/config"), None, git)
    return _withdrawn_words(chosen, types.SimpleNamespace(checked=list(releases)), road, installed=False)


class WithdrawnAdviceTests(unittest.TestCase):
    """68OztM and 68Ozt7: the replacement a refused withdrawn release names, and its command."""

    def test_a_bundled_replacement_command_carries_no_git_flag(self):
        withdrawn = _release("1.0.0", "withdrawn", commit="b" * 40)
        text = _words([withdrawn, _release("1.1.0", "active")], withdrawn, git="/repos/plugin.git")
        replacement, anyway = text.splitlines()
        self.assertIn("--version 1.1.0", replacement)
        self.assertNotIn("--git", replacement)
        self.assertIn("--git /repos/plugin.git", anyway)

    def test_a_replacement_with_a_source_commit_keeps_the_git_flag(self):
        withdrawn = _release("1.0.0", "withdrawn")
        text = _words([withdrawn, _release("1.1.0", "active", commit="c" * 40)], withdrawn, git="/repos/plugin.git")
        replacement, anyway = text.splitlines()
        self.assertIn("--git /repos/plugin.git --version 1.1.0", replacement)
        self.assertNotIn("--git", anyway)

    def test_a_deprecated_only_alternative_is_named(self):
        withdrawn = _release("1.0.0", "withdrawn")
        text = _words([withdrawn, _release("1.1.0", "deprecated")], withdrawn)
        self.assertIn("that is not withdrawn is 1.1.0; to install it run:", text)
        self.assertIn("--version 1.1.0", text.splitlines()[0])
        self.assertNotIn("none can be taken", text)

    def test_a_deprecated_release_after_an_active_one_is_named(self):
        withdrawn = _release("1.2.0", "withdrawn")
        text = _words([_release("1.0.0", "active"), _release("1.1.0", "deprecated"), withdrawn], withdrawn)
        self.assertIn("that is not withdrawn is 1.1.0; to install it run:", text)

    def test_only_withdrawn_releases_still_name_none(self):
        withdrawn = _release("1.1.0", "withdrawn")
        text = _words([_release("1.0.0", "withdrawn"), withdrawn], withdrawn)
        self.assertIn("none can be taken in its place", text)


# A git step that writes far past any figure, then stays alive: read to its end, it would be held whole.
_FLOOD = ("import os, sys, time\n"
          "fd = 1 if sys.argv[1] == 'out' else 2\n"
          "chunk = b'x' * 65536\n"
          "for _ in range(512):\n"
          "    os.write(fd, chunk)\n"
          "time.sleep(60)\n")
# Seconds a bounded read may take to end such a step; the patched step limit is well past it.
_PROMPT = 4
_STEP_LIMIT = 9


@unittest.skipUnless(LINUX, LINUX_ONLY)
class BoundedGitOutputTests(unittest.TestCase):
    """A git step's output and error text are read as they come and the step is ended at its figure."""

    def setUp(self):
        from recursion_core.plugin_security import git_source

        self.git_source = git_source
        self.scratch = git_source._make_scratch()
        self.addCleanup(git_source._remove_tree, self.scratch)
        self.started = []
        real = subprocess.Popen

        def spawn(*args, **kwargs):
            self.started.append(real(*args, **kwargs))
            return self.started[-1]

        for patch in (mock.patch.object(git_source.subprocess, "Popen", side_effect=spawn),
                      mock.patch.object(git_source, "_STEP_SECONDS", _STEP_LIMIT)):
            patch.start()
            self.addCleanup(patch.stop)

    def run_step(self, code, *args, limit=4096, over="registry_too_large"):
        began = time.monotonic()
        with self.assertRaises(self.git_source.SourceRefused) as caught:
            self.git_source._run([sys.executable, "-c", code, *args], self.scratch, limit=limit, over=over)
        return caught.exception.code, time.monotonic() - began

    def assert_ended(self):
        (proc,) = self.started
        self.assertIsNotNone(proc.returncode, "the step was left running")
        self.assertTrue(proc.stdout.closed and proc.stderr.closed)

    def test_an_output_past_its_figure_ends_the_step_at_the_figure_and_names_the_figure(self):
        code, took = self.run_step(_FLOOD, "out")
        self.assertEqual("registry_too_large", code)
        self.assertLess(took, _PROMPT, "the output was read past its figure, to the step's end")
        self.assert_ended()

    def test_an_error_text_past_its_figure_ends_the_step_at_once(self):
        code, took = self.run_step(_FLOOD, "err")
        self.assertEqual("source_unavailable", code)
        self.assertLess(took, _PROMPT, "the error text was read past its figure, to the step's end")
        self.assert_ended()

    def test_no_more_than_one_byte_past_the_figure_is_held(self):
        taken = []
        real_read = os.read

        def read(fd, size):
            data = real_read(fd, size)
            taken.append(len(data))
            return data

        with mock.patch.object(self.git_source.os, "read", side_effect=read):
            code, _took = self.run_step(_FLOOD, "out", limit=100000)
        self.assertEqual("registry_too_large", code)
        self.assertLessEqual(sum(taken), 100001)

    def test_a_step_within_its_figures_gives_its_whole_output(self):
        out = self.git_source._run([sys.executable, "-c", "import sys; sys.stdout.write('y' * 5000)"],
                                   self.scratch, limit=5000)
        self.assertEqual(b"y" * 5000, out)

    def test_a_step_that_fails_within_its_figures_is_source_unavailable(self):
        code, _took = self.run_step("import sys; sys.stderr.write('no'); sys.exit(3)")
        self.assertEqual("source_unavailable", code)
        self.assert_ended()


def _bare_repository(root: Path, commits) -> tuple[Path, list]:
    """A local bare repository whose default branch holds ``commits`` (each a dict of name to bytes), in turn."""
    work, bare = root / "work", root / "registry.git"
    env = {"PATH": "/usr/bin:/bin", "HOME": str(root), "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null",
           "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.invalid", "GIT_COMMITTER_NAME": "t",
           "GIT_COMMITTER_EMAIL": "t@example.invalid", "LC_ALL": "C"}

    def git(*args, cwd=work):
        return subprocess.run(["/usr/bin/git", *args], cwd=cwd, env=env, check=True, capture_output=True).stdout

    work.mkdir()
    git("init", "-q", "-b", "main")
    ids = []
    for number, files in enumerate(commits):
        for name, data in files.items():
            target = work / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
        git("add", "-A")
        git("commit", "-q", "-m", f"commit {number}")
        ids.append(git("rev-parse", "HEAD").decode("ascii").strip())
    git("clone", "-q", "--bare", str(work), str(bare), cwd=root)
    return bare, ids


@unittest.skipUnless(LINUX, LINUX_ONLY)
class FetchSizeTests(unittest.TestCase):
    """A fetch is measured in the source before it starts, and one over its figure brings nothing."""

    def setUp(self):
        from recursion_core.plugin_security import git_source

        self.git_source = git_source
        holder = tempfile.TemporaryDirectory(prefix="rc-fetch-size-")
        self.addCleanup(holder.cleanup)
        self.root = Path(holder.name)
        self.big = os.urandom(3 * 1024 * 1024)  # random, so the source stores all of it

    def fetches(self):
        """Patch ``_git`` to note each git step; return the list of their argument lists."""
        seen = []
        real = self.git_source._git

        def noting(scratch, *args, **kwargs):
            seen.append(args)
            return real(scratch, *args, **kwargs)

        patch = mock.patch.object(self.git_source, "_git", side_effect=noting)
        patch.start()
        self.addCleanup(patch.stop)
        return seen

    def test_a_registry_commit_over_the_fetch_figure_is_refused_before_any_fetch(self):
        bare, (commit,) = _bare_repository(self.root, [{"registry/big.bin": self.big}])
        seen = self.fetches()
        with mock.patch.object(self.git_source, "_MAX_FETCH_BYTES", 1024 * 1024):
            with self.assertRaises(self.git_source.SourceRefused) as caught:
                with self.git_source.registry_checkout(str(bare), commit):
                    self.fail("a tree was written")
        self.assertEqual("registry_too_large", caught.exception.code)
        self.assertEqual([], [args for args in seen if "fetch" in args])

    def test_a_published_ref_that_brings_more_than_the_figure_is_refused_before_its_fetch(self):
        bare, (small, _later) = _bare_repository(self.root, [{"registry/a.txt": b"a\n"},
                                                             {"registry/big.bin": self.big}])
        seen = self.fetches()
        with mock.patch.object(self.git_source, "_MAX_FETCH_BYTES", 1024 * 1024):
            with self.assertRaises(self.git_source.SourceRefused) as caught:
                with self.git_source.registry_checkout(str(bare), small):
                    self.fail("a tree was written")
        self.assertEqual("registry_too_large", caught.exception.code)
        self.assertEqual(1, len([args for args in seen if "fetch" in args]), "only the commit itself was fetched")

    def test_a_plugin_source_over_the_fetch_figure_is_refused_before_any_fetch(self):
        bare, (commit,) = _bare_repository(self.root, [{"plugin.py": b"X = 1\n", "big.bin": self.big}])
        seen = self.fetches()
        with mock.patch.object(self.git_source, "_MAX_FETCH_BYTES", 1024 * 1024):
            with self.assertRaises(self.git_source.SourceRefused) as caught:
                self.git_source.fetch_plugin_source(str(bare), commit, "plugin.py",
                                                    expected_sha256=hashlib.sha256(b"X = 1\n").hexdigest())
        self.assertEqual("source_unavailable", caught.exception.code)
        self.assertEqual([], [args for args in seen if "fetch" in args])

    def test_a_registry_within_the_figure_is_still_written(self):
        bare, (_small, later) = _bare_repository(self.root, [{"registry/a.txt": b"a\n"},
                                                             {"registry/big.bin": self.big}])
        with self.git_source.registry_checkout(str(bare), later) as tree:
            self.assertEqual(self.big, (tree / "registry" / "big.bin").read_bytes())


@unittest.skipUnless(LINUX, LINUX_ONLY)
class HeldWithdrawnWordsTests(_QuarantineCase):
    """A withdrawn update that asks for more is held: its words never say it was installed."""

    @needs_crypto
    def test_a_held_withdrawn_update_is_said_not_installed_and_the_running_release_live(self):
        signer = Key()
        self.signed_install(signer)
        self.release("more", key=signer, signature="real", source=NEXT_SOURCE,
                     manifest=_asking(signer.public), version="1.1.0",
                     release_over={"status": "withdrawn", "status_reason": "A made-up reason to withdraw."})
        seen = []
        result = self.install(version="1.1.0", report_kept=seen.append)
        self.assertEqual("quarantined", result.get("result"), result)
        words = result["withdrawn"]
        self.assertNotIn("It is installed", words)
        self.assertIn("it was not installed", words)
        self.assertIn("held in quarantine and the running release stays live", words)
        self.assertIn("was not installed", result["next"])
        self.assertIn("running release stays live", result["next"])
        self.assertEqual(words, seen[-1], "the person is not told the release was held")
        self.assertEqual("1.0.0", self.listed()["plugins"][0]["version"])

    def test_the_held_words_keep_the_reason_and_the_replacement(self):
        withdrawn = _release("1.1.0", "withdrawn")
        from recursion_core.plugin_security.install import _Road, _withdrawn_words

        road = _Road("1.1.0", None, "plain", "/r/folder", Path("/nowhere/config"), None, None)
        text = _withdrawn_words(withdrawn, types.SimpleNamespace(checked=[_release("1.0.0", "active"), withdrawn]),
                                road, installed=False, held=True)
        self.assertTrue(text.startswith("WITHDRAWN: the release 1.1.0 of fixture.one"), text)
        self.assertIn("who give this reason: A made-up reason. It went on because you named it by its version, "
                      "but it was not installed", text)
        self.assertIn("that is not withdrawn is 1.0.0; to install it run:", text)
        self.assertNotIn("It is installed", text)
        self.assertNotIn("Nothing was installed", text)


from recursion_core.events.tests.sqlite_wal_stub import setUpModule  # noqa: F401


if __name__ == "__main__":
    unittest.main()
