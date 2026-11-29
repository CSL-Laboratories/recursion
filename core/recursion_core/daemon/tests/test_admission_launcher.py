"""The production launcher refuses a run with no admission on record, whatever the run's breaker.

Stand-ins only: a stub unit manager and a stub daemon whose ``start`` raises at once, so no unit, engine or
systemd call is made; the state folder is a temporary folder of the test's own.
"""

import os
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from recursion_core.routes import contract as c

LINUX = sys.platform.startswith('linux')


class Reached(Exception):
    """The launch got as far as starting the unit."""


@unittest.skipUnless(LINUX, 'the engine launcher is Linux only')
class LauncherAdmissionTest(unittest.TestCase):
    def setUp(self):
        from recursion_core.daemon import launcher
        self.launcher_mod = launcher
        tmp = tempfile.TemporaryDirectory(prefix='admission-launch-')
        self.addCleanup(tmp.cleanup)
        self.state = Path(tmp.name) / 'state'
        self.state.mkdir(mode=0o700)
        self.daemon = SimpleNamespace(start=mock.Mock(side_effect=Reached('start')), stop=mock.Mock(),
                                      registry=mock.Mock())
        self.manager = SimpleNamespace(prepare=mock.Mock(), discard=mock.Mock(), unit_identity=mock.Mock(),
                                       open_main_pidfd=mock.Mock())
        self.launch = launcher.ProductionLauncher('claude_code', self.daemon, self.manager, self.state)

    def go(self, ctx, scope=None):
        with self.launcher_mod.bound_run(ctx):
            if scope is None:
                return self.launch(['/bin/true'], env={'PATH': '/usr/bin:/bin'})
            with scope:
                return self.launch(['/bin/true'], env={'PATH': '/usr/bin:/bin'})

    def assert_refused_before_anything(self, ctx):
        with self.assertRaises(c.RouteError) as caught:
            self.go(ctx)
        self.assertEqual((caught.exception.code, caught.exception.detail), (c.LAUNCH_REFUSED, 'admission_missing'))
        self.daemon.start.assert_not_called()
        self.manager.prepare.assert_not_called()
        self.assertFalse((self.state / 'runs' / ctx.run_id).exists())

    def test_a_run_with_no_breaker_and_no_admission_is_refused(self):
        self.assert_refused_before_anything(self.launcher_mod.RunContext('run-1'))

    def test_a_run_the_breaker_admitted_but_admission_did_not_is_refused(self):
        breaker = SimpleNamespace(bind_run=mock.Mock(return_value=None))
        ctx = self.launcher_mod.RunContext('run-1', breaker=breaker)
        ctx.admitted = ('subscription:login-A', 'm')  # what the breaker records when it admits
        self.assert_refused_before_anything(ctx)

    def admitted(self, run_id):
        from recursion_core import admission as adm
        answer = adm.Admission({adm.ROW_WITHOUT_QUOTA: adm.ADMIT_METERED}).admit(adm.Ask(
            run_id=run_id, road='route_service', engine='claude_code', model='m', connection='c', tenant='t',
            metered=True))
        return adm.scope(answer)

    def test_a_run_with_its_admission_reaches_the_unit_start(self):
        with self.assertRaises(Reached):
            self.go(self.launcher_mod.RunContext('run-1'), self.admitted('run-1'))
        self.daemon.start.assert_called_once()

    def test_an_admission_for_another_run_is_refused(self):
        with self.assertRaises(c.RouteError) as caught:
            self.go(self.launcher_mod.RunContext('run-1'), self.admitted('run-2'))
        self.assertEqual(caught.exception.detail, 'admission_missing')
        self.daemon.start.assert_not_called()


if __name__ == '__main__':
    unittest.main()
