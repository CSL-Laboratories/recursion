"""Start a subscription-route child from an environment ``child_env`` built.

The route policy decides which names a Pi, Hermes, OpenCode, Cursor or Antigravity child may
carry. This module is the only place those decisions become a process environment: it rebuilds
the checked snapshot with ``build_child_env`` and passes that result to ``Popen``. The parent
environment and ``os.environ`` are not the mapping ``Popen`` receives.

``child_env`` knows Claude Code and Codex, not these harnesses. An Anthropic API key is the
Claude profile's route key, so it is inside the ``ValidatedEnv``. Any other credential the route
policy already accepted (OpenAI's ``OPENAI_API_KEY``) is copied onto that dict under the name the
harness reads. Copilot and Nous own-loop children have no such credential; they go through
``spawn`` with the Codex profile, which does not pass a Claude sign-in token through.
"""

from __future__ import annotations

import os
import subprocess
from collections.abc import Mapping, Sequence
from contextlib import suppress
from pathlib import Path

from recursion_core.child_env import ChildRoute, EnvRefused, ValidatedEnv, build_child_env, spawn
from recursion_core.child_env import launch as child_launch
from recursion_core.child_env.policy import _plain_text, _unsafe_dir

from ._argv_binding import _argv_snapshot

__all__ = ["launch_env", "spawn_route_process"]

_PATH_TYPE = type(Path())

# Names a poisoned parent must not be able to place on a route child, even if a later edit adds
# them to the route allowlist. The route credential is handled separately and is not in this set.
_TOKEN_NAMES = frozenset({
    "GITHUB_TOKEN",
    "GH_TOKEN",
    "GH_PAT",
    "GITHUB_COPILOT_API_TOKEN",
    "COPILOT_GITHUB_TOKEN",
    "COPILOT_API_URL",
    "ANTHROPIC_OAUTH_TOKEN",
    "ANTHROPIC_AUTH_TOKEN",
    "ANTHROPIC_TOKEN",
    "CLAUDE_CODE_OAUTH_TOKEN",
})


def _blocked_secret(name: str) -> bool:
    upper = name.upper()
    if upper.startswith(("AWS_", "GIT_CONFIG")) or upper.endswith("_PAT"):
        return True
    return upper in _TOKEN_NAMES


def _mapping_snapshot(value: object) -> dict | None:
    """Read a mapping once. Validate each key before hashing or comparing it."""
    try:
        if type(value) is not dict and (isinstance(value, dict) or not isinstance(value, Mapping)):
            return None
        result = {}
        for key, item in value.items():
            if not _plain_text(key) or key in result:
                return None
            result[key] = item
        return result
    except Exception:
        return None  # a lookup failure may itself contain a credential


def _snapshot(child_env: object) -> dict | None:
    if type(child_env) is not tuple and type(child_env) is not list:
        return _mapping_snapshot(child_env)
    checked = {}
    for pair in tuple(child_env):
        if type(pair) is not tuple and type(pair) is not list:
            return None
        pair = tuple(pair)
        if len(pair) != 2 or not _plain_text(pair[0]) or type(pair[1]) is not str or pair[0] in checked:
            return None
        checked[pair[0]] = pair[1]
    return checked or None


def launch_env(
    child_env: Mapping[str, str] | Sequence[tuple[str, str]],
    *,
    route_home: str,
    credential_env: str = "",
) -> tuple[ValidatedEnv, dict[str, str]]:
    """Rebuild ``child_env`` through ``build_child_env``. The second value is what a process receives.

    ``credential_env`` is the one variable ``check_route`` already accepted. It is injected by the
    Claude profile when it is ``ANTHROPIC_API_KEY``. Any other checked credential is set on the
    copy ``ValidatedEnv.to_dict`` returns, under the harness's own name. A secret that arrived only
    in the parent process is not in ``child_env`` and is not read from ``os.environ``.
    """

    checked = _snapshot(child_env)
    if checked is None:
        raise EnvRefused(None, "value_malformed")
    if type(credential_env) is not str or credential_env not in ("", "ANTHROPIC_API_KEY", "OPENAI_API_KEY"):
        raise EnvRefused(None, "route_key_malformed")
    credential = credential_env
    if credential:
        value = checked.get(credential)
        if not _plain_text(value) or not value or not value.isprintable():
            raise EnvRefused(credential, "route_key_malformed")
    if any(not key or "=" in key or not _plain_text(value) for key, value in checked.items()):
        raise EnvRefused(None, "value_malformed")
    parent = {
        name: value for name, value in checked.items()
        if name not in ("HOME", credential) and not _blocked_secret(name)
    }
    if credential == "ANTHROPIC_API_KEY":
        validated = build_child_env(
            "claude_code", home=route_home, auth_mode="api_key",
            route=ChildRoute(api_key=checked[credential]), parent=parent,
        )
        return validated, validated.to_dict()
    validated = build_child_env("codex", home=route_home, auth_mode="subscription", parent=parent)
    launched = validated.to_dict()
    if credential:
        launched[credential] = checked[credential]
    return validated, launched


def spawn_route_process(
    argv: Sequence[str],
    child_env: Mapping[str, str],
    *,
    route_home: str,
    credential_env: str = "",
    cwd: str | Path | None = None,
) -> subprocess.Popen:
    """Start ``argv`` with ``launch_env``. ``Popen`` is looked up at the call, so a test can patch it.

    When the launched mapping is exactly the ``ValidatedEnv``, ``child_env.spawn`` is the caller.
    A harness credential that profile does not name is passed as an explicit ``env`` on that same
    ``Popen``, still not ``os.environ`` and still not the parent mapping.
    """

    args = _launch_args(argv, cwd)
    validated, launched = launch_env(child_env, route_home=route_home, credential_env=credential_env)
    return _spawn_validated(args, validated, launched)


def _launch_args(argv, cwd):
    args = _argv_snapshot(argv)
    if not args:
        raise EnvRefused(None, "argv_malformed")
    if cwd is None:
        return args, None
    if not child_launch._posix_supported():
        raise EnvRefused(None, "platform_unsupported")
    # Only the native concrete Path can supply text through __fspath__.
    if type(cwd) is _PATH_TYPE:
        cwd = os.fspath(cwd)
    if not _plain_text(cwd) or not os.path.isdir(cwd) or _unsafe_dir(cwd) is not None:
        raise EnvRefused(None, "launch_option_denied:cwd")
    return args, cwd


def _spawn_validated(args, validated, launched=None):
    """Own the child until spawn returns, including a failure after Popen succeeded."""
    argv, cwd = args
    child = None

    def launch(resolved_argv, **kwargs):
        nonlocal child
        if launched is not None:
            kwargs["env"] = launched
        child = subprocess.Popen(resolved_argv, **kwargs)
        return child

    try:
        return spawn(argv, validated, cwd=cwd, popen=launch)
    except BaseException:
        if child is not None:
            with suppress(BaseException):
                child.kill()
            for name in ("stdin", "stdout", "stderr"):
                with suppress(BaseException):
                    pipe = getattr(child, name, None)
                    if pipe is not None:
                        pipe.close()
            with suppress(BaseException):
                child.wait(timeout=5)
        raise
