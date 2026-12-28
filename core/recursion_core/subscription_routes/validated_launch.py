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

from recursion_core.child_env import ChildRoute, EnvRefused, ValidatedEnv, build_child_env, spawn

__all__ = ["launch_env", "spawn_route_process"]

_ChildEnv = Mapping[str, str] | tuple[tuple[str, str], ...]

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


def _has_bad_credential_char(value: str) -> bool:
    return any(
        ch < " " or "\x7f" <= ch <= "\x9f" or ch in "\u2028\u2029" or "\ud800" <= ch <= "\udfff"
        for ch in value
    )


def _snapshot_child_env(child_env: object, *, credential_env: str = "") -> dict[str, str]:
    if isinstance(child_env, Mapping):
        pairs = dict(child_env).items()
    elif isinstance(child_env, tuple):
        pairs = child_env
    else:
        raise EnvRefused(None, "value_malformed")
    checked: dict[str, str] = {}
    seen_folds: set[str] = set()
    for pair in pairs:
        if type(pair) is not tuple or len(pair) != 2:
            raise EnvRefused(None, "value_malformed")
        name, value = pair
        if type(name) is not str or type(value) is not str or not name or "=" in name or "\0" in name:
            raise EnvRefused(None, "value_malformed")
        if "\0" in value and (not credential_env or name != credential_env):
            raise EnvRefused(None, "value_malformed")
        if name in checked:
            raise EnvRefused(name, "value_malformed")
        if os.name == "nt":
            fold = name.casefold()
            if fold in seen_folds:
                raise EnvRefused(fold.upper(), "env_name_ambiguous")
            seen_folds.add(fold)
        checked[name] = value
    return checked


def launch_env(
    child_env: _ChildEnv,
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

    credential = credential_env if (
        type(credential_env) is str and credential_env in ("", "ANTHROPIC_API_KEY", "OPENAI_API_KEY")
    ) else None
    checked = _snapshot_child_env(child_env, credential_env=credential or "")
    if credential is None:
        raise EnvRefused(None, "route_key_malformed")
    if credential:
        value = checked.get(credential)
        if type(value) is not str or not value or _has_bad_credential_char(value):
            raise EnvRefused(credential, "route_key_malformed")
    if os.name == "nt":
        drop_folds = {"home"} | ({credential.casefold()} if credential else set())
        parent = {
            name: value for name, value in checked.items()
            if name.casefold() not in drop_folds and not _blocked_secret(name)
        }
    else:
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
    child_env: _ChildEnv,
    *,
    route_home: str,
    credential_env: str = "",
    cwd: str | None = None,
) -> subprocess.Popen:
    """Start ``argv`` with ``launch_env``. ``Popen`` is looked up at the call, so a test can patch it.

    When the launched mapping is exactly the ``ValidatedEnv``, ``child_env.spawn`` is the caller.
    A harness credential that profile does not name is passed as an explicit ``env`` on that same
    ``Popen``, still not ``os.environ`` and still not the parent mapping.
    """

    validated, launched = launch_env(child_env, route_home=route_home, credential_env=credential_env)
    def launch(resolved_argv, **kwargs):
        # Only launch_env's checked credential overlay differs from the validated
        # mapping. Executable resolution and process options always go through spawn.
        kwargs["env"] = dict(launched)
        return subprocess.Popen(resolved_argv, **kwargs)

    return spawn(argv, validated, cwd=cwd, popen=launch)
