"""Proposed S2b regressions; all fixtures are synthetic and live below TMPDIR.

Run from the repository root with PYTHONPATH=core, under capped.sh.
The assertions describe the intended behavior and intentionally fail on 7cde3ec3.
No real settings, credentials, provider, logind or systemd manager are used.
"""
import builtins
import errno
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from recursion_core.control.api import ControlAPI
from recursion_core.control.client import SocketAPI
from recursion_core.control.registry import EMPTY, InMemoryRunRegistry
from recursion_core.control_transport import UnixControlServer
from recursion_core.control_transport.framing import MAX_FRAME_BYTES
from recursion_core.daemon import control_adapter as adapter, engine_user, launcher
from recursion_core.routes import contract


@unittest.skipUnless(sys.platform.startswith('linux'), 'Linux launcher witnesses')
class S2bRegressions(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='s2b-')
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    @staticmethod
    def probe(argv, **kwargs):
        return subprocess.CompletedProcess(argv, 0 if argv[0] == 'loginctl' else 3,
                                           'no' if argv[0] == 'loginctl' else 'inactive', '')

    def inaccessible_runtime(self, leaf):
        uid = os.getuid() + 1
        directory = self.root / str(uid)
        path = directory / leaf
        path.parent.mkdir(parents=True)
        path.touch()
        os.chmod(directory, 0)
        self.addCleanup(os.chmod, directory, 0o700)
        # Establish the premise with lstat; lexists suppresses this same error.
        try:
            os.lstat(path)
        except PermissionError:
            return uid
        # The runner's credentials bypass directory modes (root keeps DAC override),
        # so the kernel cannot deny this search. A stand-in lstat denies it for this
        # one directory instead, and the probe under test still meets EACCES.
        outer_lstat = os.lstat

        def denying_lstat(target, *args, **kwargs):
            where = Path(target)
            if where == directory or directory in where.parents:
                raise PermissionError(errno.EACCES, os.strerror(errno.EACCES), str(target))
            return outer_lstat(target, *args, **kwargs)

        denial = patch('os.lstat', denying_lstat)
        denial.start()
        self.addCleanup(denial.stop)
        with self.assertRaises(PermissionError):
            os.lstat(path)
        return uid

    def test_f01_manager_socket_eacces_is_not_absence(self):
        uid = self.inaccessible_runtime('systemd/private')
        with self.assertRaises(engine_user.EngineManagerPresent):
            engine_user.check_engine_no_user_manager(
                'csl-engine', uid, operator_uid=os.getuid(), call=self.probe,
                runtime_root=self.root)

    def test_f01_bus_eacces_is_not_absence(self):
        uid = self.inaccessible_runtime('bus')
        with self.assertRaises(engine_user.EngineManagerPresent):
            engine_user.signin_without_session_bus({}, uid, runtime_root=self.root)

    def test_f08_session_refusal_does_not_echo_arbitrary_option_values(self):
        # This is only a synthetic marker, never an actual key or credential.
        marker = 'S2B_PRIVATE_MARKER'
        refused = (
            f'--property=PAMName=login\n{marker}',
            f'-qpPAMName=login\n{marker}',
            f'--prop=PAMName={marker}',
            f'--prope=PAMName=login\n{marker}',
            f'X=1\nPAMName={marker}',
            '-p',
            f'PAMName={marker}',
        )
        # '-p' and the following element are two argv elements, not one string.
        argvs = [
            ['systemd-run', element, '--', '/bin/true']
            for element in refused
            if element not in ('-p', f'PAMName={marker}')
        ]
        argvs.append(['systemd-run', '-p', f'PAMName={marker}', '--', '/bin/true'])
        argvs.append(['systemd-run', '--prop', f'PAMName={marker}', '--', '/bin/true'])
        for argv in argvs:
            with self.subTest(argv=argv):
                with self.assertRaises(engine_user.SessionLaunchRefused) as raised:
                    engine_user.refuse_session_launch(argv)
                text = str(raised.exception)
                self.assertNotIn(marker, text)
                self.assertNotIn('\n', text)
                self.assertNotIn('PAMName=', text)
        # A value that merely contains the letters is not the PAMName property.
        # ``-p=`` keeps the '=' in the attached argument, so the key is empty.
        # ``--p`` is an ambiguous prefix (property, path-property, pty, pipe).
        allowed = (
            '--property=Environment=S2B_EXAMPLE=PAMName=login',
            f'--property=Environment=S2B_EXAMPLE=PAMName=login\n{marker}',
            f'--property=Environment=A\nPAMName={marker}',
            f'-pEnvironment=A\nPAMName={marker}',
            '-p=PAMName=login',
            '--p=PAMName=login',
        )
        for element in allowed:
            with self.subTest(element=element):
                engine_user.refuse_session_launch(['systemd-run', element, '--', '/bin/true'])
        # A second caller: the same spelling still refuses, and a plain command does not.
        with self.assertRaises(engine_user.SessionLaunchRefused):
            engine_user.refuse_session_launch(['systemd-run', '-qpPAMName=login', '--', '/bin/true'])
        engine_user.refuse_session_launch(['/opt/engine/bin/claude', '--print'])

    def assert_line_break_refused(self, argv, named):
        with self.assertRaises(engine_user.SessionLaunchRefused) as raised:
            engine_user.refuse_session_launch(argv)
        text = str(raised.exception)
        self.assertIn(named, text)
        self.assertIn('line break', text)
        for leaked in ('\n', '\r', '[Service]', 'PAMName=', 'S2B_VALUE'):
            self.assertNotIn(leaked, text)

    def test_f08_a_line_break_in_an_option_value_is_refused_and_the_option_named(self):
        # systemd v255 writes a Description value raw into the transient unit file, so a
        # later line is read back as a directive of its own (here a PAM session).
        injection = 'x\n[Service]\nPAMName=login'
        cases = (
            (['systemd-run', f'-pDescription={injection}'], '--property Description='),
            (['systemd-run', f'--property=Description={injection}'], '--property Description='),
            (['systemd-run', '-p', f'Description={injection}'], '--property Description='),
            (['systemd-run', f'--description={injection}'], '--description'),
            (['systemd-run', '--description', injection], '--description'),
            (['systemd-run', '-pDescription=x\r[Service]\rPAMName=login'], '--property Description='),
            (['systemd-run', '--description=x\r[Service]\rPAMName=login'], '--description'),
            (['systemd-run', '--property=Description=x\r\n[Service]\r\nPAMName=login'], '--property Description='),
            (['systemd-run', '--description', 'x\r\n[Service]\r\nPAMName=login'], '--description'),
            (['systemd-run', '-qp', f'Description={injection}'], '--property Description='),
            (['systemd-run', f'--descr={injection}'], '--description'),
        )
        for argv, named in cases:
            with self.subTest(argv=argv):
                self.assert_line_break_refused(argv + ['--', '/bin/true'], named)

    def test_f08_every_option_value_with_a_line_break_is_refused(self):
        # Every systemd-run option that takes a value, attached and as the next element.
        options = (
            'host', 'machine', 'unit', 'description', 'slice', 'expand-environment',
            'service-type', 'uid', 'gid', 'nice', 'working-directory', 'setenv',
            'path-property', 'socket-property', 'on-active', 'on-boot', 'on-startup',
            'on-unit-active', 'on-unit-inactive', 'on-calendar', 'timer-property',
        )
        for option in options:
            for breaks in ('\n', '\r', '\r\n'):
                value = f'Environment=S2B_VALUE{breaks}B=1'
                for argv in (['systemd-run', f'--{option}={value}'],
                             ['systemd-run', f'--{option}', value]):
                    with self.subTest(argv=argv):
                        self.assert_line_break_refused(argv + ['--', '/bin/true'], f'--{option}')
        shorts = (('H', 'host'), ('M', 'machine'), ('u', 'unit'), ('E', 'setenv'))
        for letter, option in shorts:
            for argv in (['systemd-run', f'-{letter}S2B_VALUE\nB=1'],
                         ['systemd-run', f'-q{letter}', 'S2B_VALUE\rB=1']):
                with self.subTest(argv=argv):
                    self.assert_line_break_refused(argv + ['--', '/bin/true'], f'--{option}')
        # Every property but Environment, the unknown and the miscased key too.
        for key in ('Description', 'Documentation', 'UnsetEnvironment', 'PassEnvironment',
                    'WorkingDirectory', 'User', 'SetCredential', 'environment'):
            for argv in (['systemd-run', f'-p{key}=S2B_VALUE\nB=1'],
                         ['systemd-run', '--property', f'{key}=S2B_VALUE\rB=1']):
                with self.subTest(argv=argv):
                    self.assert_line_break_refused(argv + ['--', '/bin/true'], f'--property {key}=')
        # An element that is no option's value names no option.
        for element in ('X=1\nB=2', '--no-such-option=S2B_VALUE\nB=1', '-q\npDescription=x',
                        '--property\n=Environment=A'):
            with self.subTest(element=element):
                self.assert_line_break_refused(['systemd-run', element, '--', '/bin/true'],
                                               'before "--"')

    def test_f08_a_line_break_inside_an_environment_value_is_allowed(self):
        allowed = (
            ['systemd-run', '--property=Environment=FIRST=1\nPAMName=login'],
            ['systemd-run', '-pEnvironment=FIRST=1\nPAMName=login'],
            ['systemd-run', '-p', 'Environment=FIRST=1\nPAMName=login'],
            ['systemd-run', '--prop=Environment=FIRST=1\rPAMName=login'],
            ['systemd-run', '--property', 'Environment=FIRST=1\r\nSECOND=2'],
            ['systemd-run', '-qpEnvironment=FIRST=1\nSECOND=2', '--unit=one'],
            ['systemd-run', '-pEnvironment=A=1\n[Service]\nPAMName=login'],
            ['systemd-run', '-pEnvironment="A=1\n[Service]\nPAMName=login"'],
        )
        for argv in allowed:
            with self.subTest(argv=argv):
                engine_user.refuse_session_launch(argv + ['--', '/bin/true'])
        # The key itself is still compared, whatever follows it on later lines.
        for argv in (['systemd-run', '--property=PAMName=login\nEnvironment=FIRST=1'],
                     ['systemd-run', '-qpPAMName=login\nX=1'],
                     ['systemd-run', '-p', 'PAMName=login\nX=1']):
            with self.subTest(argv=argv):
                with self.assertRaises(engine_user.SessionLaunchRefused) as raised:
                    engine_user.refuse_session_launch(argv + ['--', '/bin/true'])
                self.assertIn('PAMName property', str(raised.exception))

    def test_f08_an_environment_value_is_written_escaped(self):
        # What systemd v255 does with each allowed element: systemd-run splits the value into
        # words (extract_first_word with EXTRACT_UNQUOTE|EXTRACT_CUNESCAPE, bus-unit-util.c),
        # the manager checks them (strv_env_is_valid, env-util.c) and writes them quoted and
        # C-escaped (unit_concat_strv with UNIT_ESCAPE_C, dbus-execute.c), on one line.
        def written(words):
            def escaped(word):
                for raw, esc in (('\\', '\\\\'), ('"', '\\"'), ('\n', '\\n'), ('\r', '\\r')):
                    word = word.replace(raw, esc)
                return word
            return 'Environment=' + ' '.join(f'"{escaped(word)}"' for word in words)

        rows = (
            ('-pEnvironment=A=1\nPAMName=login', ('A=1', 'PAMName=login'),
             'Environment="A=1" "PAMName=login"'),
            ('-pEnvironment="A=1\n[Service]\nPAMName=login"', ('A=1\n[Service]\nPAMName=login',),
             'Environment="A=1\\n[Service]\\nPAMName=login"'),
            ('-pEnvironment=A=1\r\nB=2', ('A=1', 'B=2'), 'Environment="A=1" "B=2"'),
            # '[Service]' is no assignment: the manager answers 'Invalid environment block.'
            # and writes nothing.
            ('-pEnvironment=A=1\n[Service]\nPAMName=login', ('A=1', '[Service]', 'PAMName=login'), None),
        )
        for element, words, line in rows:
            with self.subTest(element=element):
                engine_user.refuse_session_launch(['systemd-run', element, '--', '/bin/true'])
                if line is None:
                    self.assertFalse(all('=' in word for word in words))
                    continue
                self.assertEqual(written(words), line)
                self.assertFalse(set('\n\r') & set(line))

    @staticmethod
    def joins_next_line(line):
        # systemd v255's unit-file reader (config_parse, src/shared/conf-parser.c lines 382
        # to 402): the escape state is carried along the line, and a line whose last
        # backslash is not itself escaped takes the next line of the file into it.
        escaped = False
        for character in line:
            if escaped:
                escaped = False
            elif character == '\\':
                escaped = True
        return escaped

    def assert_backslash_refused(self, argv, named):
        with self.assertRaises(engine_user.SessionLaunchRefused) as raised:
            engine_user.refuse_session_launch(argv)
        text = str(raised.exception)
        self.assertIn(named, text)
        self.assertIn('holds a backslash', text)
        for leaked in ('\\', 'S2B_VALUE'):
            self.assertNotIn(leaked, text)

    def test_f08_a_value_that_ends_in_an_odd_run_of_backslashes_is_refused(self):
        # Written raw, ``Description=x\`` takes the next line of the unit file into the
        # value; in an argv that also sets ``-p User=`` that line could be the account.
        cases = (
            (['systemd-run', '--description=x\\'], '--description'),
            (['systemd-run', '-pSyslogIdentifier=x\\'], '--property SyslogIdentifier='),
            (['systemd-run', '--description', 'x\\'], '--description'),
            (['systemd-run', '-pDescription=x\\\\\\'], '--property Description='),
            (['systemd-run', '-p', 'Description=x\\'], '--property Description='),
            (['systemd-run', '--property=UnsetEnvironment=S2B_VALUE\\'],
             '--property UnsetEnvironment='),
            (['systemd-run', '-qpUser=S2B_VALUE\\'], '--property User='),
        )
        for argv, named in cases:
            with self.subTest(argv=argv):
                self.assert_backslash_refused(argv + ['--', '/bin/true'], named)
        options = (
            'host', 'machine', 'unit', 'description', 'slice', 'expand-environment',
            'service-type', 'uid', 'gid', 'nice', 'working-directory', 'setenv',
            'path-property', 'socket-property', 'on-active', 'on-boot', 'on-startup',
            'on-unit-active', 'on-unit-inactive', 'on-calendar', 'timer-property',
        )
        for option in options:
            for argv in (['systemd-run', f'--{option}=Environment=S2B_VALUE\\'],
                         ['systemd-run', f'--{option}', 'Environment=S2B_VALUE\\']):
                with self.subTest(argv=argv):
                    self.assert_backslash_refused(argv + ['--', '/bin/true'], f'--{option}')
        for letter, option in (('H', 'host'), ('M', 'machine'), ('u', 'unit'), ('E', 'setenv')):
            for argv in (['systemd-run', f'-{letter}S2B_VALUE\\'],
                         ['systemd-run', f'-q{letter}', 'S2B_VALUE\\']):
                with self.subTest(argv=argv):
                    self.assert_backslash_refused(argv + ['--', '/bin/true'], f'--{option}')
        with self.subTest(element='X=S2B_VALUE\\'):
            self.assert_backslash_refused(['systemd-run', 'X=S2B_VALUE\\', '--', '/bin/true'],
                                          'before "--"')
        # An even run and a backslash inside the value are refused too: for the keys
        # systemd-run unquotes, two backslashes reach the unit file as one.
        for argv, named in ((['systemd-run', '--description=x\\\\'], '--description'),
                            (['systemd-run', '-pSyslogIdentifier=x\\\\'],
                             '--property SyslogIdentifier='),
                            (['systemd-run', '-pDescription=x\\\\\\\\'],
                             '--property Description='),
                            (['systemd-run', '--description', 'a\\b'], '--description')):
            with self.subTest(argv=argv):
                self.assert_backslash_refused(argv + ['--', '/bin/true'], named)
        # After the options' ``--`` the command's own arguments are not options.
        engine_user.refuse_session_launch(['systemd-run', '--', '/bin/echo', 'y\\'])

    def test_f08_an_environment_value_that_ends_in_a_backslash_is_written_safe(self):
        # systemd v255 writes an Environment word quoted and C-escaped (unit_concat_strv
        # with UNIT_ESCAPE_C, dbus-execute.c; cescape doubles the backslash), so the
        # written line ends in a quote. A raw Description line ends in the backslash.
        def written(words):
            def escaped(word):
                for raw, esc in (('\\', '\\\\'), ('"', '\\"'), ('\n', '\\n'), ('\r', '\\r')):
                    word = word.replace(raw, esc)
                return word
            return 'Environment=' + ' '.join(f'"{escaped(word)}"' for word in words)

        # systemd-run unescapes ``"A=1\\"`` and ``A=1\\`` to the one word ``A=1\``.
        for element in ('-pEnvironment="A=1\\\\"', '-pEnvironment=A=1\\\\',
                        '--property=Environment=A=1\\'):
            with self.subTest(element=element):
                engine_user.refuse_session_launch(['systemd-run', element, '--', '/bin/true'])
        line = written(['A=1\\'])
        self.assertEqual(line, 'Environment="A=1\\\\"')
        self.assertFalse(self.joins_next_line(line))
        self.assertFalse(self.joins_next_line(written(['A=1\\\\\\', 'B=\\'])))
        self.assertTrue(self.joins_next_line('Description=x\\'))
        self.assertTrue(self.joins_next_line('SyslogIdentifier=a\\b\\\\\\'))
        self.assertFalse(self.joins_next_line('Description=x\\\\'))
        self.assertFalse(self.joins_next_line('Description=a\\b'))
        # On raw lines of each parity the check is stricter than the reader: every line
        # the reader joins is refused, and so is every other line that holds a backslash.
        for value in ('x', 'x\\', 'x\\\\', 'x\\\\\\', 'a\\b', '\\', ''):
            with self.subTest(value=value):
                argv = ['systemd-run', f'--description={value}', '--', '/bin/true']
                if self.joins_next_line(f'Description={value}') or '\\' in value:
                    with self.assertRaises(engine_user.SessionLaunchRefused):
                        engine_user.refuse_session_launch(argv)
                else:
                    engine_user.refuse_session_launch(argv)

    def test_f08_a_nul_in_any_argv_element_is_refused_by_the_check(self):
        # systemd's unit-file reader takes NUL as a line end (read_line, fileio.c); the
        # check refuses it itself and does not rest on the exec layer refusing it.
        for argv in (['systemd-run', '-pDescription=x\0[Service]\0PAMName=login', '--', '/bin/true'],
                     ['systemd-run', '-pEnvironment=A=1\0B=2', '--', '/bin/true'],
                     ['systemd-run', '--', '/bin/echo', 'S2B_VALUE\0'],
                     ['/opt/engine/bin/claude', '--print', 'S2B_VALUE\0x'],
                     ['/fake\0']):
            with self.subTest(argv=argv):
                with self.assertRaises(engine_user.SessionLaunchRefused) as raised:
                    engine_user.refuse_session_launch(argv)
                text = str(raised.exception)
                self.assertIn('NUL', text)
                for leaked in ('\0', 'S2B_VALUE', '[Service]', 'PAMName='):
                    self.assertNotIn(leaked, text)

    def test_f08_the_options_are_read_as_systemd_run_reads_them(self):
        # getopt_long gives an option that takes an argument the next element even when it
        # is ``--`` (src/run/run.c lines 199 to 243 and 254, v255), so the options go on.
        with self.subTest(example='--description --'):
            self.assertRaisesRegex(
                engine_user.SessionLaunchRefused, 'PAMName property',
                engine_user.refuse_session_launch,
                ['systemd-run', '--description', '--', '-pPAMName=login', '--', '/bin/true'])
        with self.subTest(example='-p --'):
            self.assert_line_break_refused(
                ['systemd-run', '-p', '--', '-pDescription=x\n[Service]\nPAMName=login', '--',
                 '/bin/true'], '--property Description=')
        bare = ['--host', '--machine', '--unit', '--property', '--description', '--slice',
                '--expand-environment', '--service-type', '--uid', '--gid', '--nice',
                '--working-directory', '--setenv', '--path-property', '--socket-property',
                '--on-active', '--on-boot', '--on-startup', '--on-unit-active',
                '--on-unit-inactive', '--on-calendar', '--timer-property', '--descr', '--prop',
                '-H', '-M', '-u', '-p', '-E', '-qp', '-qGE']
        for option in bare:
            with self.subTest(option=option):
                with self.assertRaises(engine_user.SessionLaunchRefused) as raised:
                    engine_user.refuse_session_launch(
                        ['systemd-run', option, '--', '-pPAMName=login', '--', '/bin/true'])
                self.assertIn('PAMName property', str(raised.exception))
        # A flag takes no argument: its ``--`` ends the options, and what follows is the command.
        for flag in ('--quiet', '-q', '--system', '--user', '--tty', '--pty', '-qG'):
            with self.subTest(flag=flag):
                engine_user.refuse_session_launch(
                    ['systemd-run', flag, '--', '/bin/echo', '-pPAMName=login'])

    def test_f08_the_environment_key_is_matched_whole(self):
        # Only the key Environment keeps a line break; a key that begins or ends with it is
        # another property and is refused (a prefix match of the key would let these by).
        for key in ('EnvironmentFile', 'Environments', 'PassEnvironment', 'UnsetEnvironment'):
            for argv in (['systemd-run', f'-p{key}=x\n[Service]\nPAMName=login'],
                         ['systemd-run', f'--property={key}=S2B_VALUE\rB=1'],
                         ['systemd-run', '-p', f'{key}=S2B_VALUE\r\nB=1']):
                with self.subTest(argv=argv):
                    self.assert_line_break_refused(argv + ['--', '/bin/true'], f'--property {key}=')
            with self.subTest(key=key, backslash=True):
                self.assert_backslash_refused(
                    ['systemd-run', f'-p{key}=S2B_VALUE\\', '--', '/bin/true'], f'--property {key}=')

    @staticmethod
    def words_sent(value, cunescape=False):
        # systemd-run v255 splits these values with extract_first_word (src/basic/
        # extract-word.c, line 116; src/shared/bus-unit-util.c): EXTRACT_UNQUOTE keeps the
        # character after a backslash, and with EXTRACT_CUNESCAPE two backslashes are one.
        # A backslash at the very end is refused by systemd-run itself (None).
        words, word, index, quote, started = [], '', 0, None, False
        while index < len(value):
            character = value[index]
            if character == '\\':
                if index + 1 == len(value):
                    return None
                word, started, index = word + value[index + 1], True, index + 2
                continue
            if quote:
                if character == quote:
                    quote = None
                else:
                    word += character
            elif character in '"\'':
                quote, started = character, True
            elif character in ' \t\n\r':
                if started:
                    words.append(word)
                word, started = '', False
            else:
                word, started = word + character, True
            index += 1
        if quote:
            return None
        return words + [word] if started else words

    @staticmethod
    def environment_line(words):
        # How systemd v255 writes Environment words: quoted and C-escaped (unit_concat_strv
        # with UNIT_ESCAPE_C, src/core/dbus-execute.c).
        def escaped(word):
            for raw, esc in (('\\', '\\\\'), ('"', '\\"'), ('\n', '\\n'), ('\r', '\\r')):
                word = word.replace(raw, esc)
            return word
        return 'Environment=' + ' '.join(f'"{escaped(word)}"' for word in words)

    def test_f08_a_run_of_backslashes_that_systemd_run_unquotes_is_refused(self):
        # These keys are split with EXTRACT_UNQUOTE and written raw: a run of 2 (or 6) in
        # argv is written as 1 (or 3), and the next line of the unit file (``User=`` in an
        # argv that sets the account) is taken into the value.
        keys = (('SupplementaryGroups', 'x'), ('ExecSearchPath', '/x'),
                ('RequiresMountsFor', '/x'), ('Documentation', 'https://e.invalid/x'))
        for key, start in keys:
            for run in (2, 6):
                given = start + '\\' * run
                with self.subTest(key=key, run=run):
                    self.assertFalse(self.joins_next_line(f'{key}={given}'))
                    sent = self.words_sent(given)
                    self.assertEqual(sent, [start + '\\' * (run // 2)])
                    self.assertTrue(self.joins_next_line(f'{key}={sent[0]}'))
                for argv in (['systemd-run', f'-p{key}={given}'],
                             ['systemd-run', '-p', f'{key}={given}'],
                             ['systemd-run', f'--property={key}={given}'],
                             ['systemd-run', '--property', f'{key}={given}']):
                    with self.subTest(argv=argv):
                        self.assert_backslash_refused(argv + ['--', '/bin/true'],
                                                      f'--property {key}=')

    def test_f08_a_backslash_in_the_middle_of_a_value_is_refused(self):
        cases = (
            (['systemd-run', '--description=a\\b'], '--description'),
            (['systemd-run', '--description', 'S2B_VALUE\\\\x'], '--description'),
            (['systemd-run', '-pDescription=a\\b'], '--property Description='),
            (['systemd-run', '-pSupplementaryGroups=a\\\\ b'], '--property SupplementaryGroups='),
            (['systemd-run', '-pExecSearchPath=/a\\\\\\\\b'], '--property ExecSearchPath='),
            (['systemd-run', '-qpUser=\\S2B_VALUE'], '--property User='),
            (['systemd-run', '--working-directory=/a\\b'], '--working-directory'),
        )
        for argv, named in cases:
            with self.subTest(argv=argv):
                self.assert_backslash_refused(argv + ['--', '/bin/true'], named)
        with self.subTest(element='X=a\\b'):
            self.assert_backslash_refused(['systemd-run', 'X=a\\b', '--', '/bin/true'],
                                          'before "--"')

    def test_f08_every_option_value_with_one_backslash_is_refused(self):
        options = (
            'host', 'machine', 'unit', 'description', 'slice', 'expand-environment',
            'service-type', 'uid', 'gid', 'nice', 'working-directory', 'setenv',
            'path-property', 'socket-property', 'on-active', 'on-boot', 'on-startup',
            'on-unit-active', 'on-unit-inactive', 'on-calendar', 'timer-property',
        )
        # The table is the check's own: an option added to it is added here.
        self.assertEqual(set(options) | {'property'}, set(engine_user._LONG_WITH_ARG))
        for option in options:
            for value in ('S2B_VALUE\\x', '\\S2B_VALUE', 'S2B_VALUE\\'):
                for argv in (['systemd-run', f'--{option}={value}'],
                             ['systemd-run', f'--{option}', value]):
                    with self.subTest(argv=argv):
                        self.assert_backslash_refused(argv + ['--', '/bin/true'], f'--{option}')
        for letter, option in (('H', 'host'), ('M', 'machine'), ('u', 'unit'), ('E', 'setenv')):
            for argv in (['systemd-run', f'-{letter}S2B_VALUE\\x'],
                         ['systemd-run', f'-q{letter}', 'S2B_VALUE\\x']):
                with self.subTest(argv=argv):
                    self.assert_backslash_refused(argv + ['--', '/bin/true'], f'--{option}')
        for key in ('Description', 'Documentation', 'SyslogIdentifier', 'User', 'Group',
                    'WorkingDirectory', 'SupplementaryGroups', 'ExecSearchPath',
                    'RequiresMountsFor', 'UnsetEnvironment', 'PassEnvironment',
                    'EnvironmentFile', 'SetCredential', 'Environments', 'environment'):
            for argv in (['systemd-run', f'-p{key}=S2B_VALUE\\x'],
                         ['systemd-run', '--property', f'{key}=S2B_VALUE\\x']):
                with self.subTest(argv=argv):
                    self.assert_backslash_refused(argv + ['--', '/bin/true'],
                                                  f'--property {key}=')

    def test_f08_a_backslash_is_kept_only_in_an_environment_value_of_property(self):
        # The Environment value is written quoted and C-escaped: whatever run of backslashes
        # its word ends in, the written line ends in a quote and never joins the next line.
        for run in (1, 2, 3, 4):
            word = 'A=x' + '\\' * run
            with self.subTest(word=word):
                line = self.environment_line([word])
                self.assertEqual(line, 'Environment="A=x' + '\\' * (2 * run) + '"')
                self.assertFalse(self.joins_next_line(line))
            given = 'A=x' + '\\' * run
            with self.subTest(given=given):
                sent = self.words_sent(given, cunescape=True)
                if run % 2:
                    self.assertIsNone(sent)
                else:
                    self.assertEqual(sent, ['A=x' + '\\' * (run // 2)])
                    self.assertFalse(self.joins_next_line(self.environment_line(sent)))
                for argv in (['systemd-run', f'-pEnvironment={given}'],
                             ['systemd-run', '-p', f'Environment={given}'],
                             ['systemd-run', f'--property=Environment={given}'],
                             ['systemd-run', '--property', f'Environment="{given}"'],
                             ['systemd-run', f'-qpEnvironment=B=1 a\\b {given}']):
                    with self.subTest(argv=argv):
                        engine_user.refuse_session_launch(argv + ['--', '/bin/true'])
        # The same text under any other option or key is refused.
        for argv, named in ((['systemd-run', '--setenv=A=a\\b'], '--setenv'),
                            (['systemd-run', '-E', 'A=x\\\\'], '--setenv'),
                            (['systemd-run', '--description=Environment=A=a\\b'], '--description'),
                            (['systemd-run', '-pUnsetEnvironment=A\\\\'],
                             '--property UnsetEnvironment='),
                            (['systemd-run', '-pPassEnvironment=A\\b'], '--property PassEnvironment='),
                            (['systemd-run', '-pEnvironmentFile=/a\\b'],
                             '--property EnvironmentFile='),
                            (['systemd-run', '-penvironment=A=a\\b'], '--property environment=')):
            with self.subTest(argv=argv):
                self.assert_backslash_refused(argv + ['--', '/bin/true'], named)


@unittest.skipUnless(sys.platform.startswith('linux'), 'Linux launcher witnesses')
class S2bRunnerWithoutModeDenial(unittest.TestCase):
    """The f01 probes must still run where directory modes deny nothing (root keeps DAC override)."""

    def test_f01_probes_run_when_the_runner_bypasses_directory_modes(self):
        real_lstat = os.lstat
        spare = tempfile.gettempdir()

        def bypassing_lstat(path, *args, **kwargs):
            # A stand-in for a privileged runner: a mode of 0 does not deny the search.
            try:
                return real_lstat(path, *args, **kwargs)
            except PermissionError:
                return real_lstat(spare)

        names = ('test_f01_manager_socket_eacces_is_not_absence',
                 'test_f01_bus_eacces_is_not_absence')
        suite = unittest.TestSuite(S2bRegressions(name) for name in names)
        result = unittest.TestResult()
        with patch('os.lstat', bypassing_lstat):
            suite.run(result)
        self.assertEqual(result.testsRun, 2)
        self.assertEqual([str(test) for test, _ in result.failures + result.errors], [])
        self.assertEqual(result.skipped, [])


class SessionAndSigninAnswers(unittest.TestCase):
    """A string argv and a bad uid are refusals. These do not need a Linux runtime."""

    def test_a_string_argv_is_refused(self):
        for argv in ('sudo -i', 'su -', 'sudo'):
            with self.subTest(argv=argv):
                with self.assertRaises(engine_user.SessionLaunchRefused):
                    engine_user.refuse_session_launch(argv)

    def test_a_list_of_strings_is_unchanged(self):
        with self.assertRaises(engine_user.SessionLaunchRefused):
            engine_user.refuse_session_launch(['sudo', '-i'])
        engine_user.refuse_session_launch(['/opt/engine/bin/claude', '--print'])
        with self.assertRaises(engine_user.SessionLaunchRefused):
            engine_user.refuse_session_launch(('sudo', '-i'))

    def test_a_trailing_slash_does_not_hide_a_launcher(self):
        for argv in (['su/', '-'], ['sudo/', '-i'], ['su//', '-'], ['/usr/bin/su/', '-']):
            with self.subTest(argv=argv):
                with self.assertRaises(engine_user.SessionLaunchRefused):
                    engine_user.refuse_session_launch(argv)

    def test_signin_uid_must_be_a_positive_int(self):
        tmp = tempfile.TemporaryDirectory(prefix='s2b-uid-')
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        bad = ('', 0, True, False, -1, '../run/12345', '12345', '1\x00', float('nan'), float('inf'))
        for uid in bad:
            with self.subTest(uid=repr(uid)):
                with self.assertRaises(ValueError) as caught:
                    engine_user.signin_without_session_bus({}, uid, runtime_root=root)
                self.assertIn('positive int', str(caught.exception))
        evidence = engine_user.signin_without_session_bus({}, 12345, runtime_root=root)
        self.assertEqual('pending', evidence['verdict'])
        self.assertEqual('absent from engine env', evidence['session_bus'])

    def test_inactive_exit_must_be_an_int(self):
        def call(argv, **kwargs):
            if argv[0] == 'loginctl':
                return subprocess.CompletedProcess(argv, 0, 'no', '')
            return subprocess.CompletedProcess(argv, 3.0, 'inactive', '')

        tmp = tempfile.TemporaryDirectory(prefix='s2b-rc-')
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        with self.assertRaises(engine_user.EngineManagerPresent):
            engine_user.check_engine_no_user_manager(
                'csl-engine', 12345, operator_uid=1, call=call, runtime_root=root)

        def call_int(argv, **kwargs):
            if argv[0] == 'loginctl':
                return subprocess.CompletedProcess(argv, 0, 'no', '')
            return subprocess.CompletedProcess(argv, 3, 'inactive', '')

        evidence = engine_user.check_engine_no_user_manager(
            'csl-engine', 12345, operator_uid=1, call=call_int, runtime_root=root)
        self.assertEqual('inactive', evidence['user_manager'])


if __name__ == '__main__':
    print(f'Python={sys.version.split()[0]} GIL={getattr(sys, "_is_gil_enabled", lambda: "n/a")()}', flush=True)
    unittest.main(verbosity=2)
