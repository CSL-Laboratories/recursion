"""Acyclic fleet launcher helpers extracted from ``daemon.launcher`` to keep module sizes bounded."""

from __future__ import annotations

from collections.abc import Mapping
import errno
import json
import logging
import os
from pathlib import Path
import re
import stat
import threading

from recursion_core.child_env import ChildRoute, EnvRefused, build_child_env, policy as _env_policy, profile_for

from . import END_RECORD, RUN_ID, UNIT
from ._in_process_launcher import (
    IN_PROCESS_CGROUP_PREFIX,
    IN_PROCESS_ENGINES,
    InProcessHandle,
    InProcessLoopLauncher,
    in_process_confirm,
    in_process_reconcile,
    in_process_request_stop,
    in_process_run_id,
    is_in_process_engine,
    owns_in_process_run,
)

log = logging.getLogger('recursion_core.daemon.launcher')

OUTPUT_LIMIT_FILE = 'output.limit.json'
_GUARDED_ENGINE_NAME = re.compile(r'[a-z][a-z0-9_]*')
_GUARDED_ROUTE_CREDS = ('ANTHROPIC_API_KEY', 'OPENAI_API_KEY')
_END_RECORD_MAX_BYTES = 65536
_EXIT_DIGITS = re.compile(r'[0-9]{1,10}')


def freeze_cgroup(cgroup_root, group):
    """Write 1 to ``group``'s cgroup.freeze (cgroup v2), so every task of the run stops writing at once."""
    if cgroup_root is None or not isinstance(group, str) or '\x00' in group or not group.startswith('/') \
            or '..' in Path(group).parts or not UNIT.fullmatch(Path(group).name):
        return False
    try:
        fd = os.open(Path(cgroup_root) / group.lstrip('/') / 'cgroup.freeze', os.O_WRONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except (OSError, ValueError):
        return False
    try:
        os.write(fd, b'1')
        return True
    except OSError:
        return False
    finally:
        os.close(fd)


def record_output_limit(run_dir, record):
    """Write ``run_dir``/output.limit.json once per run (O_EXCL temp, fsync, atomic rename).

    Only a regular file is a record already made: a link or a FIFO at that name is the run's, and is replaced.
    """
    path = Path(run_dir) / OUTPUT_LIMIT_FILE
    try:
        if stat.S_ISREG(os.lstat(path).st_mode):
            return True
    except OSError:
        pass  # absent, or the write below fails too
    # Random: a temp file left by a daemon that died with these ids would make the O_EXCL open fail.
    tmp = Path(run_dir) / f'.{OUTPUT_LIMIT_FILE}.tmp-{os.getpid()}-{threading.get_ident()}-{os.urandom(4).hex()}'
    data = json.dumps(record, sort_keys=True).encode('utf-8')
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_CLOEXEC', 0)
    try:
        fd = os.open(tmp, flags, 0o600)
        try:
            view = memoryview(data)
            while view:
                written = os.write(fd, view)
                if written <= 0:  # no progress is an error, never an endless loop
                    raise OSError(errno.EIO, 'short write')
                view = view[written:]
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp, path)
        if hasattr(os, 'O_DIRECTORY'):
            folder = os.open(run_dir, os.O_RDONLY | os.O_DIRECTORY | getattr(os, 'O_CLOEXEC', 0))
            try:
                os.fsync(folder)
            finally:
                os.close(folder)
        return True
    except BaseException as exc:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        if not isinstance(exc, OSError):
            raise
        log.exception('output.limit.json of %s could not be written', run_dir)
        return False


def exit_code_from_end_record(end):
    """Parse numeric exit status from a systemd ``end`` record (negative for signal); None when unknown."""
    if not isinstance(end, dict):
        return None
    raw_exit = end.get('exit')
    code = None
    if type(raw_exit) is int:
        code = raw_exit if raw_exit.bit_length() <= 32 else None
    elif isinstance(raw_exit, str):  # [0-9] alone: str.isdigit takes digits int() refuses, and any number of them
        if _EXIT_DIGITS.fullmatch(raw_exit):
            code = int(raw_exit)
        elif raw_exit.startswith('signal '):
            sig = raw_exit[len('signal '):].split(',', 1)[0].strip()
            if _EXIT_DIGITS.fullmatch(sig) and int(sig) > 0:
                code = -int(sig)
    if code is None:
        return None
    kills = end.get('memory_kills')
    oom = type(kills) is int and kills > 0
    if code == 0 and (oom or end.get('unit_result') not in (None, 'success')):
        return None
    return code


def _read_end_json(run_dir):
    if run_dir is None:
        return None
    path = Path(run_dir) / END_RECORD
    # O_NONBLOCK: the open of a FIFO at that name waits for a writer that never comes.
    flags = (os.O_RDONLY | getattr(os, 'O_NONBLOCK', 0) | getattr(os, 'O_NOFOLLOW', 0)
             | getattr(os, 'O_CLOEXEC', 0))
    try:
        fd = os.open(path, flags)
    except OSError:
        return None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size > _END_RECORD_MAX_BYTES:
            return None
        raw = os.read(fd, _END_RECORD_MAX_BYTES + 1)
    except OSError:
        return None
    finally:
        os.close(fd)
    if len(raw) > _END_RECORD_MAX_BYTES:
        return None
    from recursion_core.control._integrity import loads as strict_loads  # of two "exit" the last would win
    try:
        data = strict_loads(raw.decode('utf-8'))
    except (ValueError, RecursionError):
        return None
    return data if isinstance(data, dict) else None


def read_unit_exit_code(daemon, run_id, run_dir):
    """Read the unit's recorded numeric exit code once ended; never guesses 0 when unavailable."""
    end = _read_end_json(run_dir)
    if end is not None:
        return exit_code_from_end_record(end)
    manager = getattr(daemon, 'manager', None)
    read_end = getattr(manager, 'read_end', None)
    if not callable(read_end) or type(run_id) is not str or not RUN_ID.fullmatch(run_id):
        return None
    try:
        end = read_end(f'recursion-run-{run_id}.service')
    except Exception:  # noqa: BLE001 - unreadable unit exit status stays unknown (None)
        return None
    return exit_code_from_end_record(end)


def validate_guarded_engine(engine):
    """Validate a guarded fleet engine name or raise ValueError."""
    if type(engine) is not str or not _GUARDED_ENGINE_NAME.fullmatch(engine):
        raise ValueError(engine)
    return engine


class ProductionChildEnv(Mapping[str, str]):
    """Read-only view layering strictly validated MCP launch variables onto a ``ValidatedEnv``."""

    __slots__ = ("_validated", "_extra", "_merged")

    def __init__(self, validated, extra: Mapping[str, str]) -> None:
        base = validated.to_dict()
        extra_dict = dict(extra)
        if set(base) & set(extra_dict):
            raise ValueError("mcp_env_collision")
        base.update(extra_dict)
        self._validated = validated
        self._extra = extra_dict
        self._merged = base

    @property
    def engine(self) -> str:
        return self._validated.engine

    @property
    def auth_mode(self) -> str | None:
        return self._validated.auth_mode

    @property
    def dropped(self) -> tuple[str, ...]:
        return self._validated.dropped

    @property
    def validated(self):
        return self._validated

    def __getitem__(self, name: str) -> str:
        return self._merged[name]

    def __iter__(self):
        return iter(self._merged)

    def __len__(self) -> int:
        return len(self._merged)

    def __repr__(self) -> str:
        return (
            f"ProductionChildEnv(engine={self.engine!r}, auth_mode={self.auth_mode!r}, "
            f"names={sorted(self._merged)!r})"
        )

    def to_dict(self) -> dict[str, str]:
        return dict(self._merged)


def _extract_mcp_env(engine, parent, *, refused_fn):
    from recursion_core.routes._mcp_inject import (
        ENV_CONTROL_SOCKET,
        ENV_GEMINI_SETTINGS,
        ENV_GROK_HOME,
        ENV_MCP_COMMAND,
        ENV_MCP_CONFIG,
        ENV_MCP_EXTENSIONS,
        ENV_OPENCODE_CONFIG,
        MCP_ENV_KEYS,
        McpInjectionError,
        validate_ephemeral_gemini_settings,
        validate_ephemeral_grok_home,
        validate_ephemeral_mcp_config_path,
        validate_ephemeral_opencode_config,
        validate_guarded_mcp_env,
    )

    if os.name == 'nt':
        folded_mcp = {k.lower(): k for k in MCP_ENV_KEYS}
        if engine == 'opencode':
            folded_mcp[ENV_OPENCODE_CONFIG.lower()] = ENV_OPENCODE_CONFIG
        elif engine == 'gemini_cli':
            folded_mcp[ENV_GEMINI_SETTINGS.lower()] = ENV_GEMINI_SETTINGS
        elif engine in ('grok', 'grok_build'):
            folded_mcp[ENV_GROK_HOME.lower()] = ENV_GROK_HOME
        seen_folded = {}
        for k in list(parent):
            # Fold ASCII only, as Windows does here: str.lower also turns U+212A (the Kelvin sign) into "k".
            low = k.lower() if k.isascii() else k
            if low in folded_mcp:
                if low in seen_folded or k != folded_mcp[low]:
                    raise refused_fn(f'child_env:{folded_mcp[low]}:env_name_ambiguous')
                seen_folded[low] = k

    preserved = {}
    for name in MCP_ENV_KEYS:
        if name not in parent:
            continue
        raw = parent.pop(name)
        try:
            preserved[name] = validate_guarded_mcp_env(name, raw)
        except McpInjectionError as exc:
            raise refused_fn(f'child_env:{name}:{exc.detail}') from None
    if ENV_MCP_CONFIG in preserved:
        try:
            validate_ephemeral_mcp_config_path(preserved[ENV_MCP_CONFIG], engine=engine)
        except McpInjectionError as exc:
            raise refused_fn(f'child_env:{ENV_MCP_CONFIG}:{exc.detail}') from None

    def check_lineage(folder):
        """The grant file the command names is this run's own: it lies in the folder of the run's MCP config."""
        from ._mcp_grants import validate_ephemeral_lineage_path

        try:
            validate_ephemeral_lineage_path(lineage, expected_dir=folder)
        except McpInjectionError:
            raise refused_fn(f'child_env:{ENV_MCP_COMMAND}:mcp_command_lineage_mismatch') from None

    lineage = None
    expected_sock = preserved.get(ENV_CONTROL_SOCKET)
    if ENV_MCP_COMMAND in preserved:
        cmd_args = json.loads(preserved[ENV_MCP_COMMAND])['args']
        cmd_sock = cmd_args[3]
        if expected_sock is not None and cmd_sock != expected_sock:
            raise refused_fn(f'child_env:{ENV_MCP_COMMAND}:mcp_command_socket_mismatch')
        expected_sock = cmd_sock
        lineage = cmd_args[5] if len(cmd_args) == 6 else None
        if lineage is not None and ENV_MCP_CONFIG in preserved:
            check_lineage(os.path.dirname(preserved[ENV_MCP_CONFIG]))
    expected_ext = preserved.get(ENV_MCP_EXTENSIONS)
    if engine == 'opencode' and ENV_OPENCODE_CONFIG in parent:
        raw_oc = parent.pop(ENV_OPENCODE_CONFIG)
        try:
            preserved[ENV_OPENCODE_CONFIG] = validate_ephemeral_opencode_config(
                raw_oc, expected_socket=expected_sock, expected_extensions=expected_ext,
            )
        except McpInjectionError as exc:
            raise refused_fn(f'child_env:{ENV_OPENCODE_CONFIG}:{exc.detail}') from None
        if ENV_MCP_CONFIG in preserved and preserved[ENV_MCP_CONFIG] != preserved[ENV_OPENCODE_CONFIG]:
            raise refused_fn(f'child_env:{ENV_OPENCODE_CONFIG}:mcp_opencode_config_path_mismatch')
    if engine == 'gemini_cli' and ENV_GEMINI_SETTINGS in parent:
        raw_gem = parent.pop(ENV_GEMINI_SETTINGS)
        try:
            preserved[ENV_GEMINI_SETTINGS] = validate_ephemeral_gemini_settings(
                raw_gem, expected_socket=expected_sock, expected_extensions=expected_ext,
            )
        except McpInjectionError as exc:
            raise refused_fn(f'child_env:{ENV_GEMINI_SETTINGS}:{exc.detail}') from None
        if ENV_MCP_CONFIG in preserved and preserved[ENV_MCP_CONFIG] != preserved[ENV_GEMINI_SETTINGS]:
            raise refused_fn(f'child_env:{ENV_GEMINI_SETTINGS}:mcp_gemini_settings_path_mismatch')
    if engine in ('grok', 'grok_build') and ENV_GROK_HOME in parent:
        raw_grok = parent.pop(ENV_GROK_HOME)
        try:
            preserved[ENV_GROK_HOME] = validate_ephemeral_grok_home(
                raw_grok, expected_socket=expected_sock, expected_extensions=expected_ext,
            )
        except McpInjectionError as exc:
            raise refused_fn(f'child_env:{ENV_GROK_HOME}:{exc.detail}') from None
        if ENV_MCP_CONFIG in preserved and (
            os.path.dirname(preserved[ENV_MCP_CONFIG]) != preserved[ENV_GROK_HOME]
            or os.path.basename(preserved[ENV_MCP_CONFIG]) != 'config.toml'
        ):
            raise refused_fn(f'child_env:{ENV_GROK_HOME}:mcp_grok_home_path_mismatch')
    if lineage is not None and ENV_MCP_CONFIG not in preserved:  # then the engine's own carrier names the folder
        for name in (ENV_OPENCODE_CONFIG, ENV_GEMINI_SETTINGS, ENV_GROK_HOME):
            if name in preserved:
                check_lineage(preserved[name] if name == ENV_GROK_HOME else os.path.dirname(preserved[name]))
    return preserved


def production_child_environment(
    engine, state_dir, env, *, private_dir_fn=None, make_home=None, refused_fn
):
    """Validate and assemble child environment for B1 ``ProductionLauncher`` engines with MCP preservation."""
    profile = profile_for(engine)
    if profile is None:
        raise ValueError(engine)
    parent = {str(k): v for k, v in dict(env).items()}
    mcp_env = _extract_mcp_env(engine, parent, refused_fn=refused_fn)
    key = parent.pop(profile.key_name, None) if profile.key_name else None
    switches = tuple(name for name in profile.provider_switches if name in parent)
    for name in switches:
        parent.pop(name)
    if key is not None and switches:
        raise refused_fn('child_env:route:key_and_cloud_provider')
    mode = 'api_key' if key is not None else 'cloud_provider' if switches else 'subscription'
    if make_home is not None:
        home = make_home()
    elif private_dir_fn is not None:
        home = private_dir_fn(Path(state_dir) / 'homes' / engine)
    else:
        raise TypeError('production_child_environment requires make_home or private_dir_fn')
    if engine == 'grok' and mode == 'subscription' and 'GROK_HOME' in mcp_env:
        try:
            os.lstat(Path(home) / '.grok')
        except (FileNotFoundError, NotADirectoryError):
            pass
        except OSError:
            raise refused_fn('child_env:GROK_HOME:mcp_grok_subscription_home_present') from None
        else:
            raise refused_fn('child_env:GROK_HOME:mcp_grok_subscription_home_present')
    try:
        validated = build_child_env(
            engine,
            home=str(home),
            auth_mode=mode,
            route=ChildRoute(api_key=key, provider_switches=switches),
            parent=parent,
        )
    except EnvRefused as exc:
        raise refused_fn(f'child_env:{exc.name or "-"}:{exc.cause}') from None
    lost = sorted(
        name for name in parent
        if name not in validated and name != 'HOME' and _env_policy._DENIED.search(name)
    )
    if lost:
        raise refused_fn(f'child_env:{lost[0]}:not_carried_by_policy')
    if not mcp_env:
        return validated
    return ProductionChildEnv(validated, mcp_env)


def guarded_environment(engine, state_dir, env, *, private_dir_fn, refused_fn):
    """Validate and assemble child environment for guarded fleet engines (opencode/pi/hermes/cursor/agy/devin)."""
    parent = {str(k): v for k, v in dict(env).items()}
    mcp_env = _extract_mcp_env(engine, parent, refused_fn=refused_fn)
    if engine == 'devin':
        devin_key = parent.pop('DEVIN_API_KEY', None)
        if devin_key is not None and (not isinstance(devin_key, str) or not devin_key or '\0' in devin_key):
            raise refused_fn('child_env:DEVIN_API_KEY:route_key_malformed')
        home = private_dir_fn(Path(state_dir) / 'homes' / engine)
        try:
            validated = build_child_env('codex', home=str(home), auth_mode='subscription', parent=parent)
        except EnvRefused as exc:
            raise refused_fn(f'child_env:{exc.name or "-"}:{exc.cause}') from None
        lost = sorted(name for name in parent
                      if name not in validated and name != 'HOME' and _env_policy._DENIED.search(name))
        if lost:
            raise refused_fn(f'child_env:{lost[0]}:not_carried_by_policy')
        launched = validated.to_dict()
        if devin_key is not None:
            launched['DEVIN_API_KEY'] = devin_key
        launched.update(mcp_env)
        return validated, launched, home
    from recursion_core.subscription_routes.validated_launch import launch_env

    route_home = parent.get('HOME')
    if not isinstance(route_home, str) or not route_home or '\0' in route_home:
        raise refused_fn('child_env:HOME:home_unsafe')
    opencode_no_update = None
    if engine == 'opencode' and parent.get('OPENCODE_DISABLE_AUTOUPDATE') == '1':
        opencode_no_update = parent.pop('OPENCODE_DISABLE_AUTOUPDATE')
    creds = [name for name in _GUARDED_ROUTE_CREDS if name in parent]
    if len(creds) > 1:
        raise refused_fn('child_env:route:extra_credential_env')
    cred_name = creds[0] if creds else ''
    try:
        validated, launched = launch_env(parent, route_home=route_home, credential_env=cred_name)
    except EnvRefused as exc:
        raise refused_fn(f'child_env:{exc.name or "-"}:{exc.cause}') from None
    if opencode_no_update is not None:
        launched['OPENCODE_DISABLE_AUTOUPDATE'] = opencode_no_update
    launched.update(mcp_env)
    return validated, launched, Path(route_home)


__all__ = [
    'IN_PROCESS_CGROUP_PREFIX', 'IN_PROCESS_ENGINES', 'InProcessHandle', 'InProcessLoopLauncher',
    'OUTPUT_LIMIT_FILE', 'ProductionChildEnv', 'exit_code_from_end_record', 'freeze_cgroup',
    'guarded_environment', 'in_process_confirm', 'in_process_reconcile', 'in_process_request_stop',
    'in_process_run_id', 'is_in_process_engine', 'owns_in_process_run', 'production_child_environment',
    'read_unit_exit_code', 'record_output_limit', 'validate_guarded_engine',
]
