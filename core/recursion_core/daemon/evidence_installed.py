"""Installed-build evidence for one supervised session (CSL-881). Linux only, on a disposable host.

Drives the INSTALLED build, never the source tree: ``recursiond install``, ``up`` and ``doctor`` from
the virtual environment the wheel was installed into, the per-user unit ``recursion-daemon.service``
under the real ``systemd --user`` manager, and the ``recursion-control`` console script over the
daemon's socket. No ``PYTHON*`` variable and no chosen ``XDG_CONFIG_HOME`` or ``XDG_STATE_HOME``
reaches a child. The recording, unit, cgroup and Stop helpers are those of ``evidence_e2e.Harness``;
the steps are the CSL-881 list (``STEPS``), written down before the run.

It writes to this account's real ``~/.config/recursion`` and state folder, so it refuses without
``--disposable-host``. The engine is the stand-in (``evidence_standin_engine.py``) unless
``--engine-binary`` names a real agent CLI that is already signed in; the evidence says which.
Nothing here ships: ``pyproject.toml`` leaves ``daemon/evidence_*`` out of the wheel and the sdist.
"""
from __future__ import annotations

import argparse
from contextlib import ExitStack, contextmanager, redirect_stdout
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import posixpath
import secrets
import shutil
import stat
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
PIN = HERE.parents[2] / 'contract' / 'PRODUCT.pin.json'
UNIT = 'recursion-daemon.service'  # daemon_install/unit.py UNIT_NAME; the test holds the two equal
# Every step main() records after 'preconditions', in order (test-held). CSL-881 rows 3 and 4 are both in
# 'start', 'doctor' is an extra read after row 2, and row 13 (keep the artifact) is finish().
STEPS = ('cli_daemon_down', 'install_up', 'doctor', 'start', 'stream', 'reads', 'stop',
         'stop_repeat', 'ends_by_itself', 'daemon_sigkill', 'listed_after_restart', 'stop_survivor')
TENANT = 'ship6'  # the tenant CSL-881 row 3 names
# What evidence_e2e.Harness.finish writes that this harness rewrites in its own artifact (test-held).
E2E_SPEC = 'PRODUCT.md d84cdd26 (CSLR-D-012)'
E2E_TITLE = 'composed daemon, end to end (S12 steps 1 and 2, S34 steps 3 and 4)'
ENGINE_LINE, PLUGINS_LINE = '- engine: ', '- plugins: '
STANDIN_PROMPTS = ('stream until stopped', 'ticks=3')


def new_run_tag():
    """One id per invocation. Start keys are durable per tenant: a rerun that reused them would get the old run back."""
    return secrets.token_hex(6)


def _load_e2e():
    spec = importlib.util.spec_from_file_location('recursion_evidence_e2e', HERE / 'evidence_e2e.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


e2e = _load_e2e()
e2e.TENANT = TENANT  # this copy of the module is loaded here and used by nothing else


def tool(bin_dir, name, *argv):
    """The argv of an installed console script in ``bin_dir``."""
    return [posixpath.join(str(bin_dir), name), *argv]


def kill_argv(signal_name='SIGKILL'):
    return ['systemctl', '--user', 'kill', f'--signal={signal_name}', '--', UNIT]


def unit_state_argv():
    return ['systemctl', '--user', 'show', '--property=ActiveState,MainPID,NRestarts,ControlGroup', '--', UNIT]


def child_env(environ):
    """No PYTHON* variable, and no XDG_CONFIG_HOME or XDG_STATE_HOME of the run's own (test_packaging's rule)."""
    return {key: value for key, value in environ.items()
            if not key.startswith('PYTHON') and key not in ('XDG_CONFIG_HOME', 'XDG_STATE_HOME')}


def spec_label(pin_path=PIN):
    pin = json.loads(Path(pin_path).read_text(encoding='utf-8'))
    return f"{pin['path']} {pin['commit'][:8]} (contract/PRODUCT.pin.json)"


def routes_for(binary, model):
    return {'routes': {'claude_code': {
        'model': model, 'connection': {'kind': 'subscription', 'id': 'evidence-login'},
        'api_key_helper': 'absent', 'deadline_s': 900, 'binary': str(binary)}}}


def make_private(*folders):
    """Each folder, owner-only, parent first. ``mkdir(parents=True)`` would give a missing ``~/.config`` the
    umask's mode, and ``recursiond install`` refuses a folder that group or others can write."""
    for folder in folders:
        Path(folder).mkdir(mode=0o700, exist_ok=True)


@contextmanager
def _staged_text(path, text, *, mode=None):
    """Yield a closed, synced sibling for either replace or create-only publication."""
    temp = tempfile.NamedTemporaryFile(dir=path.parent, prefix=f'.{path.name}.', delete=False,
                                       mode='w', encoding='utf-8', newline='\n')
    staged = Path(temp.name)
    try:
        with temp:
            temp.write(text)
            temp.flush()
            if mode is not None and hasattr(os, 'fchmod'):
                os.fchmod(temp.fileno(), mode)
            os.fsync(temp.fileno())
        if mode is not None and not hasattr(os, 'fchmod'):
            os.chmod(staged, mode)
        yield staged
    finally:
        staged.unlink(missing_ok=True)


def _atomic_write_texts(*artifacts):
    """Finish all writes before replacing any file. Each replacement preserves its destination's mode."""
    with ExitStack() as stack:
        pending = []
        for path, text in artifacts:
            try:
                mode = stat.S_IMODE(path.stat().st_mode)
            except FileNotFoundError:
                mode = None
            staged = stack.enter_context(_staged_text(path, text, mode=mode))
            pending.append((staged, path))
        for staged, path in pending:
            os.replace(staged, path)


def _ensure_routes(path, routes):
    def check_existing():
        if json.loads(path.read_text(encoding='utf-8')) != routes:
            raise RuntimeError(f'routes_present: {path} holds other routes; this harness does not overwrite it')

    try:
        check_existing()
        return
    except FileNotFoundError:
        pass
    with _staged_text(path, json.dumps(routes, indent=2), mode=0o600) as staged:
        try:
            os.link(staged, path)  # Create only. A concurrent writer owns the name if it got here first.
        except FileExistsError:
            check_existing()


def answer_of(stdout):
    try:
        value = json.loads(stdout)
    except (ValueError, RecursionError):
        return {'unparsed_stdout': stdout[-2000:]}
    return value if isinstance(value, dict) else {'unparsed_stdout': stdout[-2000:]}


def relabel(text, spec, engine):
    """evidence_e2e's markdown, with this run's spec, title, engine and no plugin claim."""
    lines = []
    for line in text.replace(E2E_SPEC, spec).replace(E2E_TITLE, 'installed build, one supervised session').splitlines():
        if line.startswith(ENGINE_LINE):
            line = ENGINE_LINE + engine
        elif line.startswith(PLUGINS_LINE):
            line = '- plugins and breaker: not run in installed mode'
        lines.append(line)
    return '\n'.join(lines) + '\n'


class InstalledHarness(e2e.Harness):
    def __init__(self, out, venv, wheel, engine_binary=None, model='stand-in-model',
                 long_prompt=STANDIN_PROMPTS[0], short_prompt=STANDIN_PROMPTS[1], end_bound_s=60.0, run_tag=None):
        self.bin_dir = posixpath.join(str(venv), 'bin')
        super().__init__(Path(out).resolve(), posixpath.join(self.bin_dir, 'python'), linger_stubbed=False)
        self.venv, self.wheel, self.engine_binary, self.model = str(venv), wheel, engine_binary, model
        self.long_prompt, self.short_prompt, self.end_bound_s = long_prompt, short_prompt, end_bound_s
        self.run_tag = run_tag or new_run_tag()
        self.config = Path.home() / '.config' / 'recursion'
        self.installed = {}

    def start_key(self, n):
        """``ship6-<run tag>-<n>``: the client key of this invocation's n-th start."""
        return f'{TENANT}-{self.run_tag}-{n}'

    def cli(self, *argv):
        """One ``recursion-control`` process, the console script. Returns (exit code, answer, seconds)."""
        began = time.monotonic()
        done = self.run(tool(self.bin_dir, 'recursion-control', *argv))
        return done.returncode, answer_of(done.stdout), round(time.monotonic() - began, 3)

    def recursiond(self, *argv):
        done = self.run(tool(self.bin_dir, 'recursiond', *argv))
        return done.returncode, answer_of(done.stdout), done.stderr[-1000:]

    def daemon_unit(self):
        text = self.run(unit_state_argv()).stdout
        return dict(line.split('=', 1) for line in text.splitlines() if '=' in line)

    def prepare(self):
        self.env = child_env(os.environ)
        os.chmod(self.work, 0o700)
        if self.engine_binary:
            engine = Path(self.engine_binary)
        else:
            (self.work / 'bin').mkdir(mode=0o700)
            engine = (self.work / 'bin' / 'claude').resolve()
            shutil.copyfile(e2e.STANDIN, engine)
            os.chmod(engine, 0o700)
        make_private(self.config.parent, self.config)
        _ensure_routes(self.config / 'routes.json', routes_for(engine, self.model))
        said = self.run([self.python, '-I', '-c', 'import importlib.metadata as m, recursion_core, sys; '
                         'print(recursion_core.__file__); print(m.version("csl-recursion")); '
                         'print(sys._is_gil_enabled())']).stdout.split()
        self.installed = {'venv': self.venv, 'package_file': said[0] if said else None,
                          'version': said[1] if len(said) > 1 else None, 'gil_enabled': said[2] if len(said) > 2 else None,
                          'wheel': str(self.wheel), 'wheel_sha256': hashlib.sha256(Path(self.wheel).read_bytes()).hexdigest(),
                          'engine': str(engine), 'engine_kind': 'real agent CLI' if self.engine_binary else 'stand-in'}
        self.step('preconditions', **self.installed, systemd_user=self.systemctl('is-system-running'),
                  linger=self.run(['loginctl', 'show-user', os.environ.get('USER', ''), '--property=Linger']).stdout.strip())
        self.check('preconditions: recursion_core is imported from the virtual environment, not the checkout',
                   bool(said) and said[0].startswith(self.venv) and not said[0].startswith(str(HERE.parents[1])),
                   said[0] if said else 'no answer')

    def main(self):
        self.prepare()
        if not all(c['ok'] for c in self.checks):
            return
        code, answer, _ = self.cli('list')
        self.step('cli_daemon_down', exit=code, answer=answer)
        self.check('1 daemon down: recursion-control answers control_api_unavailable, exit 1',
                   code == 1 and answer.get('code') == 'control_api_unavailable', json.dumps(answer))
        i_code, i_answer, i_err = self.recursiond('install')
        u_code, u_answer, u_err = self.recursiond('up')
        self.step('install_up', install_exit=i_code, install=i_answer, install_stderr=i_err,
                  up_exit=u_code, up=u_answer, up_stderr=u_err, daemon_unit=self.daemon_unit())
        if not self.check('2 recursiond install, then up: both exit 0 and answer ok',
                          (i_code, i_answer.get('code'), u_code, u_answer.get('code')) == (0, 'ok', 0, 'ok'),
                          json.dumps(u_answer)):
            return
        d_code, report, _ = self.recursiond('doctor', '--json')
        fails = [c.get('id') for c in report.get('checks', []) if isinstance(c, dict) and c.get('state') == 'fail']
        self.step('doctor', exit=d_code, fails=fails, checks=report.get('checks'))
        self.check('2 recursiond doctor after up: exit 0, no check is fail', d_code == 0 and not fails, str(fails))

        code, answer, took, run1, group1 = self.start_run(self.long_prompt, self.start_key(1))
        unit1 = f'recursion-run-{run1}.service'
        props = self.unit_props(unit1) if run1 else {}
        daemon_group = self.daemon_unit().get('ControlGroup', '')
        self.step('start', exit=code, seconds=took, answer=answer, unit=unit1, unit_properties=props, daemon_group=daemon_group)
        self.check('3 start: exit 0, code started, state running', code == 0 and answer.get('code') == 'started'
                   and (answer.get('run') or {}).get('state') == 'running', json.dumps(answer))
        self.check('4 the session is its own transient user unit, outside the daemon unit cgroup',
                   props.get('ActiveState') == 'active' and bool(group1) and props.get('ControlGroup') == group1
                   and group1.endswith(unit1) and bool(daemon_group) and not group1.startswith(daemon_group + '/'),
                   f'{group1} vs {daemon_group}')
        if not run1:
            return
        seen = []
        for _ in range(4):
            seen.append((self.status(run1).get('output') or {}).get('bytes') or 0)
            time.sleep(1.0)
        self.step('stream', output_bytes=seen)
        self.check('5 status four times, 1 s apart: output bytes never fall and rise overall',
                   seen == sorted(seen) and seen[-1] > seen[0], str(seen))
        c_list, c_cond = self.cli('list')[0], self.cli('conditions')[0]
        c_unknown, unknown, _ = self.cli('status', 'run-does-not-exist')
        self.step('reads', list_exit=c_list, conditions_exit=c_cond, unknown_exit=c_unknown, unknown=unknown)
        self.check('6 list, conditions, status of an unknown run: exits 0, 0, 4', (c_list, c_cond, c_unknown) == (0, 0, 4))

        pids1 = self.cgroup_pids(group1) or []
        code, receipt, took = self.cli('stop', run1)
        after = self.status(run1)
        attestation = after.get('stop_attestation') or {}
        self.step('stop', exit=code, seconds=took, receipt=receipt, pids_before=pids1,
                  status_after={k: after.get(k) for k in ('state', 'stop_attestation', 'observed')})
        self.check('7 stop: exit 0, stopped, attestation empty or removed for this cgroup, observed terminated',
                   code == 0 and receipt.get('code') == 'stopped' and after.get('state') == 'stopped'
                   and attestation.get('proof') in ('empty', 'removed') and attestation.get('cgroup') == group1
                   and (after.get('observed') or {}).get('state') == 'terminated', json.dumps(receipt))
        code, again, _ = self.cli('stop', run1)
        view = self.wait_for(lambda: (lambda v: v if self.is_clean(v) else None)(
            self.cleanup_view(run1, group1, pids1)), 10) or self.cleanup_view(run1, group1, pids1)
        self.step('stop_repeat', exit=code, answer=again, cleanup=view)
        self.check('8 stop again: still stopped, marked repeat, the unit holds no process',
                   code == 0 and again.get('repeat') is True and self.is_clean(view), json.dumps(again))

        _, _, _, run2, _ = self.start_run(self.short_prompt, self.start_key(2))
        ended = self.wait_for(lambda: (lambda s: s if s.get('state') == 'ended' else None)(self.status(run2)),
                              self.end_bound_s) or self.status(run2)
        self.step('ends_by_itself', run_id=run2, status={k: ended.get(k) for k in ('state', 'recorded_state', 'observed', 'result')})
        self.check('9 a session that ends by itself while the daemon is up reads ended, observed terminated',
                   bool(run2) and ended.get('state') == 'ended' and (ended.get('observed') or {}).get('state') == 'terminated',
                   json.dumps({k: ended.get(k) for k in ('state', 'observed', 'result')}))

        _, _, _, run3, group3 = self.start_run(self.long_prompt, self.start_key(3))
        time.sleep(1.0)
        pids3 = self.cgroup_pids(group3) or []
        before = self.daemon_unit()
        killed = self.run(kill_argv())
        alive = {str(p): self.pid_exists(p) for p in pids3}
        restarted = self.wait_for(lambda: (lambda u: u if u.get('ActiveState') == 'active'
                                           and u.get('MainPID') not in (None, '0', before.get('MainPID')) else None)(
            self.daemon_unit()), 30) or self.daemon_unit()
        answers = self.wait_for(lambda: self.cli('list')[0] == 0, 30)
        self.step('daemon_sigkill', kill_exit=killed.returncode, unit_before=before, unit_after=restarted,
                  run3_pids_alive=alive, socket_answers=answers)
        self.check('10 SIGKILL of the daemon unit: the running session survives', bool(pids3) and all(alive.values()),
                   json.dumps(alive))
        self.check('10 systemd restarts the daemon unit (Restart=on-failure): new MainPID, NRestarts rose, socket answers',
                   killed.returncode == 0 and restarted.get('MainPID') not in (None, '0', before.get('MainPID'))
                   and int(restarted.get('NRestarts') or 0) > int(before.get('NRestarts') or 0) and bool(answers),
                   json.dumps(restarted))

        # The unit runs the daemon's default sweep (5 s): give the restarted daemon one reconcile, as evidence_e2e does.
        settled = self.wait_for(lambda: self.status(run3).get('state') == 'running', 15)
        code_l, listing, _ = self.cli('list')
        ids = {r.get('run_id') for r in listing.get('runs', [])}
        first = self.status(run1)
        self.step('listed_after_restart', list_exit=code_l, run_ids=sorted(i for i in ids if i), run3_reads_running=bool(settled),
                  run1={k: first.get(k) for k in ('state', 'stop_attestation')})
        self.check('11 after the restart every earlier run is listed, the survivor reads running, and the first Stop receipt is unchanged',
                   bool(settled) and code_l == 0 and {run1, run2, run3} <= ids and first.get('state') == 'stopped'
                   and (first.get('stop_attestation') or {}).get('proof') == attestation.get('proof'),
                   json.dumps({'run3_reads_running': bool(settled), 'run_ids': sorted(i for i in ids if i)}))
        code, receipt3, took3 = self.cli('stop', run3)
        view3 = self.wait_for(lambda: (lambda v: v if self.is_clean(v) else None)(
            self.cleanup_view(run3, group3, pids3)), 10) or self.cleanup_view(run3, group3, pids3)
        self.step('stop_survivor', exit=code, seconds=took3, receipt=receipt3, cleanup=view3)
        self.check('12 stop of the surviving session: stopped and its tree is gone',
                   code == 0 and receipt3.get('code') == 'stopped' and self.is_clean(view3), json.dumps(receipt3))

    def finish(self):
        engine = (f'**{self.engine_binary}** (a real agent CLI, signed in by the operator)' if self.engine_binary
                  else '**stand-in engine** (evidence_standin_engine.py: no subscription, API key, model or network)')
        # The base harness writes directly to self.out. Keep its drafts and success message private.
        out = self.out
        with tempfile.TemporaryDirectory(dir=out, prefix='.evidence-') as staging:
            drafts = Path(staging)
            self.out = drafts
            try:
                with redirect_stdout(io.StringIO()) as summary:
                    code = super().finish()
            finally:
                self.out = out
            spec = spec_label()
            report = json.loads((drafts / 'evidence.json').read_text(encoding='utf-8'))
            report.update(harness='recursion_core/daemon/evidence_installed.py', spec=spec,
                          installed=self.installed, steps_written=list(STEPS))
            markdown = relabel((drafts / 'evidence.md').read_text(encoding='utf-8'), spec, engine)
            # JSON is the last file published, after the human-readable report is in place.
            _atomic_write_texts((out / 'evidence.md', markdown),
                                (out / 'evidence.json', json.dumps(report, indent=2, sort_keys=True, default=str)))
        print(summary.getvalue().replace(staging, str(out)), end='')
        return code


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out', required=True)
    parser.add_argument('--venv', required=True, help='absolute path of the virtual environment the wheel went into')
    parser.add_argument('--wheel', required=True, help='absolute path of that wheel; its SHA-256 is recorded')
    parser.add_argument('--engine-binary', help='absolute path of a real agent CLI, already signed in; default: the stand-in')
    parser.add_argument('--model', default='stand-in-model')
    parser.add_argument('--long-prompt', default=STANDIN_PROMPTS[0], help='a session that runs until stopped')
    parser.add_argument('--short-prompt', default=STANDIN_PROMPTS[1], help='a session that ends by itself')
    parser.add_argument('--end-bound-s', type=float, default=60.0, help='how long step 9 waits for the end')
    parser.add_argument('--disposable-host', action='store_true',
                        help='required: the run writes to the real ~/.config/recursion and state folder')
    args = parser.parse_args(argv)
    if not sys.platform.startswith('linux'):
        print(json.dumps({'code': 'platform_unsupported', 'detail': f'evidence_installed runs on Linux; this is {sys.platform}'}))
        return 1
    if not args.disposable_host:
        print(json.dumps({'code': 'disposable_host_required',
                          'detail': 'the run writes to the real ~/.config/recursion and state folder; '
                                    'pass --disposable-host on a throwaway host only'}))
        return 2
    for name in ('venv', 'wheel', 'engine_binary'):
        value = getattr(args, name)
        if value is not None and not os.path.isabs(value):
            parser.error(f"--{name.replace('_', '-')} must be an absolute path")
    if args.engine_binary and (args.long_prompt, args.short_prompt) == STANDIN_PROMPTS:
        parser.error('a real engine needs its own --long-prompt and --short-prompt')
    Path(args.out).mkdir(parents=True, exist_ok=True)
    harness = InstalledHarness(args.out, args.venv, args.wheel, args.engine_binary, args.model,
                               args.long_prompt, args.short_prompt, args.end_bound_s)
    harness.work.mkdir(parents=True)
    try:
        harness.main()
    except Exception as exc:  # noqa: BLE001 - a harness crash is a failed check, with what was seen so far
        import traceback
        traceback.print_exc()
        harness.check('harness completed without an exception', False, f'{type(exc).__name__}: {exc}')
    return harness.finish()


if __name__ == '__main__':
    sys.exit(main())
