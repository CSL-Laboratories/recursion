"""Release order, profile revalidation, and bounded staging reads."""

import io
import tempfile
import tracemalloc
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from recursion_core.plugin_security import install
from recursion_core.plugin_security.registry import CheckedRelease, Report


class InstallTests(unittest.TestCase):
    @staticmethod
    def release(version, status="active", *, example=False, plugin_id="demo.plugin"):
        return CheckedRelease(plugin_id, version, status, "verified", b"", b"", None, None, False,
                              status_reason="replaced", in_examples=example)

    def test_selection_uses_registry_order_and_exact_version(self):
        first = self.release("10")
        last = self.release("2")
        deprecated = self.release("3", "deprecated")
        withdrawn = self.release("4", "withdrawn")
        report = Report("root", checked=[
            self.release("10", example=True), first, last, deprecated, withdrawn,
            self.release("20", plugin_id="other"), self.release("30", example=True),
        ])
        self.assertEqual([first, last, deprecated, withdrawn], install._releases(report, "demo.plugin"))
        for version, expected in [(None, last), ("10", first), ("3", deprecated), ("4", withdrawn)]:
            self.assertIs(install._select(report, "demo.plugin", version), expected)
        for plugin, version, code in [
                ("absent", None, "plugin_not_in_registry"), ("demo.plugin", "30", "release_not_in_registry")]:
            with self.assertRaises(install.InstallRefused) as caught:
                install._select(report, plugin, version)
            self.assertEqual(caught.exception.code, code)
        report.checked = [deprecated, withdrawn]
        with self.assertRaises(install.InstallRefused) as caught:
            install._select(report, "demo.plugin", None)
        self.assertEqual(caught.exception.code, "release_not_active")

    def test_withdrawn_release_refuses_before_source_or_lock(self):
        report = Report("root", checked=[self.release("1", "withdrawn")])
        with (patch.object(install, "_require_platform"), patch.object(install, "check_registry", return_value=report),
              patch.object(install, "_fetch_named") as fetch, patch.object(install, "_lock") as lock,
              self.assertRaises(install.InstallRefused) as caught):
            install.install_plugin("cfg", "root", "demo.plugin", version="1", git_repository="repo",
                                   registry_kind="pinned")
        self.assertEqual(caught.exception.codes, ["release_withdrawn"])
        fetch.assert_not_called()
        lock.assert_not_called()

    def test_profile_access_checks_fresh_bytes_and_directory_name(self):
        from recursion_core.plugin_security.tests.support import manifest_bytes

        good = manifest_bytes("11" * 32)
        other = manifest_bytes("11" * 32, plugin_id="another.plugin")
        directory = Path("demo.plugin")
        reads = [good, b"one", good, b"two", good, b"three", other, b"four", good + b" ", b"five"]

        @install._typed_refusals
        def read_copies():
            self.assertEqual(install._read_plugin(directory).artifact, b"one")
            self.assertEqual(install._read_plugin(directory).artifact, b"two")
            for path in (Path("another.plugin"), directory):
                with self.assertRaises(install.InstallRefused) as wrong_name:
                    install._read_plugin(path)
                self.assertEqual(wrong_name.exception.code, "generation_unreadable")
            with self.assertRaises(install.InstallRefused) as malformed:
                install._read_plugin(directory)
            self.assertEqual(malformed.exception.code, "generation_unreadable")
            self.assertTrue(malformed.exception.detail)

        with (patch.object(install, "_require_owned_dir"), patch.object(install, "_lexists", return_value=False),
              patch.object(install, "_read_file", side_effect=reads * 2) as read,
              patch.object(install, "parse_manifest", wraps=install.parse_manifest) as parse):
            read_copies()
            read_copies()
        self.assertEqual(read.call_count, 20)
        self.assertEqual([call.args[0] for call in parse.call_args_list], [good, other, good + b" "] * 2)

    def test_replacing_parser_in_a_command_takes_effect_on_identical_bytes(self):
        from recursion_core.plugin_security.tests.support import manifest_bytes

        raw = manifest_bytes("11" * 32)
        snapshot = install.Snapshot(plugins={"demo.plugin": install.StoredPlugin(raw, b"")})

        @install._typed_refusals
        def inspect_profile():
            self.assertEqual(install._rows(snapshot), [
                {"plugin_id": "demo.plugin", "version": "1.0.0", "registry_label": "unlisted"}])
            with patch.object(install, "parse_manifest", side_effect=install.Refused("manifest_schema")):
                install._rows(snapshot)

        with patch.object(install, "parse_manifest", wraps=install.parse_manifest) as parse:
            with self.assertRaises(install.Refused) as caught:
                inspect_profile()
            self.assertEqual(caught.exception.code, "manifest_schema")
            parse.reset_mock()
            install._rows(snapshot)
            parse.assert_called_once_with(raw)

    def test_profile_checks_reject_unknown_keys_and_duplicate_grants(self):
        grant = b'{"plugin_id":"demo.plugin","artifact_sha256":"abc","permissions":["read"]}'
        for raw in [b'{"extra":null}', b'{"reserved":{"extra":[]}}',
                    b'{"grants":[' + grant + b',' + grant + b']}',
                    b'{"grants":[' + grant[:-1] + b',"extra":false}]}']:
            with self.subTest(raw=raw), self.assertRaises(install.InstallRefused) as caught:
                install._parse_install(raw)
            self.assertEqual(caught.exception.code, "install_unreadable")

    def test_stage_preserves_short_reads_and_detects_growth_at_the_bound(self):
        limit = 65536
        for size in (0, 1, limit - 1, limit, limit + 1):
            data = b"x" * size
            source = io.BytesIO(data)
            with self.subTest(size=size), patch.object(install.os, "read",
                                                       lambda fd, count: source.read(min(count, 317))):
                if size <= limit:
                    self.assertEqual(install._read_all(0, limit), data)
                else:
                    with self.assertRaises(install.InstallRefused) as caught:
                        install._read_all(0, limit)
                    self.assertEqual(caught.exception.code, "plugin_file_too_large")

    def test_short_writes_finish_before_sync_and_close(self):
        target = bytearray()

        def write(fd, remaining):
            self.assertEqual(fd, 23)
            part = remaining[:3]
            target.extend(part)
            return len(part)

        ops = Mock(O_WRONLY=1, O_CREAT=2, O_EXCL=4, O_NOFOLLOW=8, O_CLOEXEC=16, write=write)
        ops.open.return_value = 23
        ops.fsync.side_effect = lambda fd: self.assertEqual(target, b"manifest")
        with patch.object(install, "os", ops):
            install._write_file(Path("stage"), b"manifest")
        ops.open.assert_called_once_with(Path("stage"), 31, 0o600)
        ops.fchmod.assert_called_once_with(23, 0o600)
        ops.fsync.assert_called_once_with(23)
        ops.close.assert_called_once_with(23)

    @staticmethod
    def peak(function, *args):
        tracing = tracemalloc.is_tracing()
        if not tracing:
            tracemalloc.start()
        try:
            tracemalloc.reset_peak()
            before = tracemalloc.get_traced_memory()[0]
            result = function(*args)
            return result, tracemalloc.get_traced_memory()[1] - before
        finally:
            if not tracing:
                tracemalloc.stop()

    def test_newest_active_does_not_allocate_an_active_list(self):
        active = self.release("1")
        releases = [active] * 32768 + [self.release("2", "withdrawn")]
        chosen, peak = self.peak(install._newest_active, releases)
        self.assertIs(chosen, active)
        self.assertLess(peak, 16 * 1024)

    def test_small_artifact_does_not_allocate_a_megabyte(self):
        data = b"x" * 4096
        with tempfile.TemporaryFile() as stream:
            stream.write(data)
            stream.seek(0)
            raw, peak = self.peak(install._read_all, stream.fileno(), install._MAX_ARTIFACT)
        self.assertEqual(raw, data)
        self.assertLess(peak, 128 * 1024)


if __name__ == "__main__":
    unittest.main()
