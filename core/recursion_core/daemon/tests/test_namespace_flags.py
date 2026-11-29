"""The run's four namespaces are asked of the kernel by the same numbers on every CPython (run isolation).

A CPython built against headers that lack a flag (a 3.12 without ``os.CLONE_NEWCGROUP`` is one) names fewer
flags in its os module. engine_exec then takes the kernel's own value from its table, so a launch under
run.isolation = namespaces has exactly two ends: the namespaces entered, or the typed refusal that names what
was refused, with exit 127. Every unshare here is a stand-in: no case enters a namespace.
"""
import errno
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from recursion_core.daemon import engine_exec, launcher
from recursion_core.routes import contract

# The kernel's values, written here by hand from the kernel's ABI header (include/uapi/linux/sched.h), so that a
# number changed in engine_exec's table is red on a Python that names none of them too.
KERNEL = {'CLONE_NEWUSER': 0x10000000, 'CLONE_NEWNS': 0x00020000, 'CLONE_NEWCGROUP': 0x02000000,
          'CLONE_NEWPID': 0x20000000}
NAMES = ('CLONE_NEWUSER', 'CLONE_NEWNS', 'CLONE_NEWCGROUP', 'CLONE_NEWPID')
HEADER = Path('/usr/include/linux/sched.h')
# How long one stand-in launch may take (a test value, named under 'Figures').
LAUNCH_TIMEOUT_S = 30


class StandInOs:
    """The real os module with some of its attributes taken away (and, where asked, the kernel's flags put in)."""

    def __init__(self, hidden=(), complete=False):
        self._hidden = set(hidden)
        self._complete = complete

    def __getattr__(self, name):
        if name in self._hidden:
            raise AttributeError(name)
        if self._complete and name in KERNEL and not hasattr(os, name):
            return KERNEL[name]
        return getattr(os, name)


def asked(stand_in):
    """The bits enter_namespaces asks of unshare under ``stand_in`` as its os module, and what it answers.

    The stand-in unshare refuses, so nothing is entered; the stand-in probe lets every namespace pass."""
    seen = []

    def unshare(bits):
        seen.append(bits)
        raise OSError(errno.EPERM, 'refused')

    with mock.patch.object(engine_exec, 'os', stand_in):
        answer = engine_exec.enter_namespaces(unshare, lambda bits: 0)
    return seen, answer


@unittest.skipUnless(sys.platform.startswith('linux'), 'namespaces are Linux')
class NamespaceFlagsTest(unittest.TestCase):
    def test_each_flag_this_python_lacks_is_asked_by_the_kernels_own_number(self):
        whole, answer = asked(StandInOs(complete=True))
        self.assertEqual(whole, [KERNEL['CLONE_NEWUSER'] | KERNEL['CLONE_NEWNS'] | KERNEL['CLONE_NEWCGROUP']
                                 | KERNEL['CLONE_NEWPID']])
        self.assertEqual(answer, ('namespaces', 'EPERM'))
        for name in NAMES:
            with self.subTest(hidden=name):
                seen, answer = asked(StandInOs(hidden=(name,), complete=True))
                self.assertEqual(seen, whole)
                self.assertEqual(answer, ('namespaces', 'EPERM'))
        seen, _ = asked(StandInOs(hidden=NAMES))
        self.assertEqual(seen, whole)

    def test_the_flags_are_the_os_modules_own_where_it_names_them(self):
        for name, (namespace, flag) in zip(NAMES, engine_exec.namespace_flags()):
            with self.subTest(flag=name):
                self.assertEqual(flag, getattr(os, name, KERNEL[name]))
        self.assertEqual([n for n, _ in engine_exec.namespace_flags()], ['user', 'mnt', 'cgroup', 'pid'])

    def test_the_table_holds_the_kernels_values_of_the_four_flags(self):
        table = getattr(engine_exec, 'KERNEL_FLAGS', None)
        self.assertIsNotNone(table, 'engine_exec has no table of the kernel values')
        self.assertEqual(sorted(table), sorted(NAMES))
        self.assertEqual(table, KERNEL)

    @unittest.skipUnless(all(hasattr(os, name) for name in NAMES), 'this Python does not name all four flags')
    def test_the_table_equals_the_os_module_where_it_names_all_four(self):
        table = getattr(engine_exec, 'KERNEL_FLAGS', None)
        self.assertIsNotNone(table, 'engine_exec has no table of the kernel values')
        self.assertEqual(table, {name: getattr(os, name) for name in NAMES})

    @unittest.skipUnless(HEADER.is_file(), 'no kernel header on this host')
    def test_the_table_equals_the_kernel_header_of_this_host(self):
        table = getattr(engine_exec, 'KERNEL_FLAGS', None)
        self.assertIsNotNone(table, 'engine_exec has no table of the kernel values')
        found = dict((m.group(1), int(m.group(2), 16)) for m in re.finditer(
            r'^#define\s+(CLONE_NEW(?:NS|CGROUP|USER|PID))\s+(0x[0-9a-fA-F]+)', HEADER.read_text(), re.M))
        self.assertEqual(table, found)

    def test_no_unshare_in_this_python_is_the_typed_refusal(self):
        with mock.patch.object(engine_exec, 'os', StandInOs(hidden=('unshare',))):
            self.assertEqual(engine_exec.enter_namespaces(), ('unshare', 'ENOSYS'))
            self.assertEqual(engine_exec.enter_namespaces(probe=lambda bits: 0), ('unshare', 'ENOSYS'))

    def test_a_flag_the_kernel_refuses_is_named_whichever_flags_this_python_names(self):
        for hidden in ((), ('CLONE_NEWCGROUP',), NAMES):
            for namespace, name in zip(('user', 'mnt', 'cgroup', 'pid'), NAMES):
                with self.subTest(hidden=hidden, refused=namespace):
                    def unshare(bits):
                        raise OSError(errno.EPERM, 'refused')
                    probe = (lambda bits, flag=KERNEL[name]: errno.EPERM if bits & flag else 0)
                    with mock.patch.object(engine_exec, 'os', StandInOs(hidden=hidden, complete=True)):
                        self.assertEqual(engine_exec.enter_namespaces(unshare, probe), (namespace, 'EPERM'))


LAUNCH = '''import errno, os, sys
sys.path.insert(0, sys.argv[1]); import engine_exec as e
for name in sys.argv[5].split(','):
    if name:
        os.__dict__.pop(name, None)
refused = int(sys.argv[4], 16)
if refused:
    def unshare(bits):
        raise OSError(errno.EPERM, "refused")
    probe = (lambda bits: errno.EPERM if bits & refused else 0)
    e.run_isolated({}, ["/usr/bin/touch", sys.argv[3]], sys.argv[2], unshare=unshare, probe=probe)
else:
    e.run_isolated({}, ["/usr/bin/touch", sys.argv[3]], sys.argv[2])
'''


@unittest.skipUnless(sys.platform.startswith('linux'), 'namespaces are Linux')
class TypedRefusalLaunchTest(unittest.TestCase):
    """The launch itself, in a child Python of its own: two ends only, and never the engine on a refusal."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.report = self.tmp / engine_exec.REPORT_FIFO
        os.mkfifo(self.report, 0o600)
        self.fd = os.open(self.report, os.O_RDWR | os.O_NONBLOCK)
        self.addCleanup(os.close, self.fd)

    def launch(self, refused_flag, hidden):
        ran = self.tmp / 'ran'
        done = subprocess.run([sys.executable, '-I', '-S', '-c', LAUNCH, str(Path(engine_exec.__file__).parent),
                               str(self.report), str(ran), '%x' % refused_flag, ','.join(hidden)],
                              capture_output=True, text=True, timeout=LAUNCH_TIMEOUT_S, check=False)
        try:
            line = os.read(self.fd, 128)
        except BlockingIOError:
            line = b''
        return done, line, ran.exists()

    def test_a_python_with_no_unshare_gets_the_typed_refusal_and_no_engine(self):
        done, line, ran = self.launch(0, ('unshare', 'CLONE_NEWCGROUP'))
        self.assertEqual(done.returncode, 127, done.stderr)
        self.assertEqual(line, b'refused unshare ENOSYS\n')
        self.assertIn('this Python offers no os.unshare, so it cannot ask for the four namespaces (ENOSYS)',
                      done.stderr)
        self.assertNotIn('Traceback', done.stderr)
        self.assertFalse(ran)
        process = launcher.ProductionLauncher('claude_code', None, None, self.tmp / 'state', start_timeout_s=1.0)
        os.write(self.fd, line)
        with self.assertRaises(contract.RouteError) as caught:
            process._wait_report(self.fd, 'run-x')
        self.assertEqual((caught.exception.code, caught.exception.detail),
                         (contract.LAUNCH_REFUSED, 'run_isolation_unavailable:unshare:ENOSYS'))

    def test_each_flag_the_kernel_refuses_is_named_with_exit_127_also_where_this_python_lacks_one(self):
        for hidden in ((), ('CLONE_NEWCGROUP',)):
            for namespace, name in zip(('user', 'mnt', 'cgroup', 'pid'), NAMES):
                with self.subTest(hidden=hidden, refused=namespace):
                    done, line, ran = self.launch(KERNEL[name], hidden)
                    self.assertEqual(done.returncode, 127, done.stderr)
                    self.assertEqual(line, b'refused %s EPERM\n' % namespace.encode())
                    self.assertIn('this host refused the %s namespace (EPERM)' % namespace, done.stderr)
                    self.assertNotIn('Traceback', done.stderr)
                    self.assertFalse(ran)


if __name__ == '__main__':
    unittest.main()
