"""Cross-platform regressions for Check-C physical cuts and report classifiers."""

import inspect
import io
import sys
import tempfile
import unittest
from contextlib import redirect_stderr
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
try:
    from tools import check_c_w1_2_120hz as hz
    from tools import check_c_w1_4_ring_swar as ring
    from tools import check_c_w2_1a_dst as dst
    from tools import check_c_w2_2_turnlog as log
    from tools import check_c_w3_1_vfs as vfs
    from tools import check_c_w4_1_eval as evaluation
finally:
    sys.path.pop(0)


def failure(target):
    name = target.rsplit('.', 1)[-1]
    return '\n'.join([
        f'{name} ({target}) ... FAIL', '', '=' * 70, f'FAIL: {name} ({target})', '-' * 70,
        'Traceback (most recent call last):', f'  File "test.py", line 1, in {name}',
        '    self.fail("bad")', 'AssertionError: bad', '', '-' * 70,
        'Ran 1 test in 0.001s', '', 'FAILED (failures=1)', '',
    ])


class HardeningTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(self.enterContext(tempfile.TemporaryDirectory()))

    def test_ring_generation_cut_and_report(self):
        _, rel, old, new, target = next(c for c in ring.CUTS if c[0] == 'CW14-M9')
        path = self.tmp / rel
        path.parent.mkdir(parents=True)
        for eol in ('\n', '\r\n'):
            source = (ring.CORE / rel).read_text(encoding='ascii').replace('\n', eol).encode('ascii')
            self.assertEqual(source.count(old.encode()), 1)
            path.write_bytes(source)
            self.assertEqual(ring._cut(self.tmp, rel, old, new), source)
            self.assertEqual(path.read_bytes(), source.replace(old.encode(), new.encode(), 1))
            compile(path.read_bytes(), rel, 'exec')
        report = failure(target)
        self.assertEqual(ring.classify_kill(1, '', report, target), 'KILLED')
        for code in (0, 2, -9):
            self.assertNotEqual(ring.classify_kill(code, '', report, target), 'KILLED')
        for bad in ('  invented', '  File "x", line 0', '  File "x", line nope'):
            broken = report.replace('  File "test.py", line 1', bad)
            self.assertNotEqual(ring.classify_kill(1, '', broken, target), 'KILLED')

    def test_turnlog_copy_and_all_cuts(self):
        core = log.copy_tree(self.tmp)
        tool = Path(log.__file__)
        self.assertEqual((self.tmp / 'tools' / tool.name).read_bytes(), tool.read_bytes())
        self.assertEqual(len(log.MUTANTS), 13)
        for ident, _, rel, old, new, _ in log.MUTANTS:
            path = core / log.PACKAGE / rel
            source = (log.CORE / log.PACKAGE / rel).read_text(encoding='ascii')
            for eol in ('\n', '\r\n'):
                with self.subTest(ident=ident, eol=eol):
                    self.assertEqual(source.count(old), 1)
                    path.write_bytes(source.replace('\n', eol).encode('ascii'))
                    log.apply_cut(core, rel, old, new)
                    expected = source.replace(old, new, 1).replace('\n', eol)
                    self.assertEqual(path.read_bytes(), expected.encode('ascii'))
                    compile(path.read_bytes(), rel, 'exec')

    def test_turnlog_requires_one_complete_report(self):
        target = 'example.Case.test_a'
        report = failure(target).replace(f'test_a ({target}) ... FAIL\n\n', 'F\n')
        self.assertEqual(log.classify_kill(1, b'', report.encode(), target), ('KILLED', 1))
        for bad in (report[:-1], report + '\n', report.replace('bad\n\n', 'bad\n  ValueError: stray\n\n')):
            self.assertEqual(log.classify_kill(1, b'', bad.encode(), target)[0], 'NOT_KILLED')
        skipped = f's\n{log.RULE}\nRan 1 test in 0.001s\n\nOK (skipped=1)\n'
        self.assertEqual(log.classify_ok(0, b'', skipped.encode())[0], 'NOT_OK')

    def test_vfs_selection_and_summary(self):
        self.assertEqual(vfs._self_check(), 20)
        for args in (['--only', 'nonexistent'], ['--only', 'CW31-M0', '--only', 'unknown']):
            with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as caught:
                vfs.main(args)
            self.assertNotEqual(caught.exception.code, 0)
        with mock.patch.object(vfs, 'MUTANTS', ()), redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            vfs.main([])
        target = 'example.Case.test_a'
        report = failure(target).split('\n\n', 1)[1]
        self.assertEqual(vfs.classify_report('', report, 1, [target]), ('KILLED', 1))
        duplicate = report.replace('failures=1', 'failures=2, failures=1')
        with self.assertRaisesRegex(vfs.Unclassifiable, 'duplicate'):
            vfs.classify_report('', duplicate, 1, [target])

    def test_dst_shared_copy_restores_after_success_and_failure(self):
        _, name, old, new, test = dst.MUTANTS[1]
        target = dst.CASE + test
        source = self.tmp / 'live' / 'core'
        path = source / 'tests' / 'dst' / name
        path.parent.mkdir(parents=True)
        saved = (old + '\r\n').encode('ascii')
        path.write_bytes(saved)

        def inspect_child(requested, core):
            self.assertEqual(requested, target)
            self.assertEqual(Path(core, 'tests', 'dst', name).read_bytes(), (new + '\r\n').encode('ascii'))
            return 1, '', failure(target)

        parameters = tuple(inspect.signature(dst.run_mutant).parameters)
        self.assertEqual(parameters, ('name', 'original', 'replacement', 'target'))
        with mock.patch.multiple(dst, ROOT=str(source.parent), CORE=str(source), run_child=inspect_child):
            core = dst.stage_core(self.tmp)
            staged = Path(core, 'tests', 'dst', name)
            result = dst.run_staged(core, name, old, new, target)
            self.assertEqual(staged.read_bytes(), saved)
            with mock.patch.object(dst, 'run_child', side_effect=TimeoutError), self.assertRaises(TimeoutError):
                dst.run_staged(core, name, old, new, target)
            self.assertEqual(staged.read_bytes(), saved)
            self.assertEqual(dst.run_mutant(name, old, new, target), result)
        self.assertEqual(path.read_bytes(), saved)
        self.assertIsNone(dst.classify_killed(*result))
        self.assertIsNone(dst.classify_killed(*result, expected=target))
        self.assertIsNotNone(dst.classify_killed(*result, expected='other.Case.' + test))

    def test_120hz_preserves_crlf_on_changed_line(self):
        mutant = hz.MUTANTS[0]
        source = 'before\r\n  ' + mutant.old + '\r\nafter\r\n'
        self.assertEqual(hz.mutate(source, mutant), source.replace(mutant.old, mutant.new))

    def test_eval_requires_the_exact_requested_tests(self):
        self.assertEqual(evaluation.self_test(), [])
        a, b = 'example.Case.test_a', 'example.Case.test_b'
        report = evaluation._report([('test_a', a, 'ok'), ('test_b', b, 'ok')], [], 'OK')
        self.assertEqual(evaluation.classify(0, '', report, (a, b))[0], 'SURVIVED')
        self.assertEqual(evaluation.classify(0, '', report, (a,))[0], 'INVALID')


if __name__ == '__main__':
    unittest.main()
