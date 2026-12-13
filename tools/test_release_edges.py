"""Check release bookkeeping, cost rounding and redirected diagnostics."""

import io
import subprocess
import sys
import unittest
from contextlib import redirect_stdout
from decimal import localcontext
from functools import wraps
from pathlib import Path
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).absolute().parents[1]))
from tools import check_product_pin, ci_runner_cost


def isolated(test):
    """The release tool requires isolated Python even when imported."""
    @wraps(test)
    def run(self):
        if sys.flags.isolated:
            from tools import public_release
            return test(self, public_release)
        flags = ["-X", "gil=0"] if not getattr(sys, "_is_gil_enabled", lambda: True)() else []
        name = f"{type(self).__name__}.{test.__name__}"
        subprocess.run([sys.executable, "-I", "-B", *flags, __file__, name], check=True)
    return run


class ToolTests(unittest.TestCase):
    @isolated
    def test_width(self, release):
        for size in (40, 64):
            args = release.parser().parse_args(
                ["prepare", "a" * size, "--confirm-length", str(size + 1)]
            )
            task = release.Release(args)
            task.id_length = size
            task.check_no_object_is_missing = Mock()
            task.text = Mock(side_effect=[f"{task.source} commit 10", "parent abc", "tree"])
            task.ref_id = Mock(side_effect=[None, task.source])
            task.is_ancestor = Mock(return_value=True)
            with self.assertRaisesRegex(release.Refusal, "confirm-length"):
                task.check_source()
            args.confirm_length = size
            self.assertEqual(task.check_source(), "tree")

    @isolated
    def test_cleanup(self, release):
        task = release.Release(release.parser().parse_args(["prepare", "a" * 40]))
        task.check_place = Mock()
        task.check_source = Mock(return_value="b" * 40)
        task.ref_id = Mock(return_value=None)
        task.check_tools_are_the_sources = Mock()
        task.text = Mock(return_value="c" * 40)
        task.git = Mock(return_value=Mock(returncode=0))
        task.check_release = Mock(return_value=(1, [], ""))
        task.source_blob = Mock(return_value=("d" * 40, b""))
        error = FileNotFoundError("missing temp parent")
        with patch.object(release.tempfile, "TemporaryDirectory", side_effect=error):
            with self.assertRaisesRegex(release.Refusal, "missing temp parent") as caught:
                with redirect_stdout(io.StringIO()):
                    task.prepare()
        self.assertEqual(caught.exception.state, "kept")
        self.assertEqual(task.git.call_count, 2)
        self.assertEqual(task.git.call_args.args, ("update-ref", "-d", task.ref, "c" * 40))

    def test_cost(self):
        job = dict(
            repository=next(iter(ci_runner_cost.REPOSITORIES)), run_id=1, run_attempt=1,
            job_id=1, event="push", workflow="checks", name="tests", head_sha="a" * 40,
            labels=["blacksmith-2vcpu-ubuntu-2404"], conclusion="success", runner_id=1,
            steps=[], started_at="2026-01-01T00:00:00Z", completed_at="2026-01-01T00:01:00.000001Z",
        )
        with localcontext() as context:
            context.prec = 6
            report = ci_runner_cost.estimate([job])
            self.assertEqual(context.prec, 6)
        self.assertEqual(report["jobs"][0]["rounded_minutes"], 2)
        self.assertEqual(report["known_subtotal_usd"], "0.008")

    def test_output(self):
        with io.TextIOWrapper(io.BytesIO(), encoding="cp1252") as stream:
            with redirect_stdout(stream), patch.object(Path, "read_text", return_value='{"\u96ea":1}'):
                self.assertEqual(check_product_pin.main([]), 1)
            stream.flush()
            self.assertIn(b"unknown keys: \\u96ea", stream.buffer.getvalue())


if __name__ == "__main__":
    unittest.main()
