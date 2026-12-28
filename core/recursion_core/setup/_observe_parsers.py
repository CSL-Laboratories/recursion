"""Pure source/config parsers, login-status runner, and report helpers for ``setup.observe``.

Leaf module in the acyclic ``setup.observe`` dependency graph:
``_observe_parsers`` -> ``observe`` (no dependency on ``_observe_io`` or ``observe``).

Helpers look up sibling names on ``sys.modules.get("recursion_core.setup.observe")``
via ``_obs_attr`` with local fallback so monkeypatch targets on ``observe``
propagate cleanly without introducing any import cycle.
"""

from __future__ import annotations

import datetime as dt
import errno
import json
import os
import shutil
import subprocess
import sys
import tomllib

from recursion_core.setup import value_rule

_NAME_CAP = 200
_COMMAND_CAP = 1024
_LOGIN_TIMEOUT_S = 5
_LOGIN = {
    "claude": ["claude", "auth", "status"],
    "codex": ["codex", "login", "status"],
}


def _obs_attr(name: str, default):
    mod = sys.modules.get("recursion_core.setup.observe")
    return getattr(mod, name, default) if mod is not None else default


def _specs(home: str, project: str):
    os_mod = _obs_attr("os", os)
    return (
        ("claude", (
            (os_mod.path.join(home, ".claude", "settings.json"), "json", home),
            (os_mod.path.join(home, ".claude.json"), "sealed", home),
            (os_mod.path.join(project, ".claude", "settings.json"), "json", project),
        )),
        ("codex", (
            (os_mod.path.join(home, ".codex", "config.toml"), "toml", home),
        )),
        ("cursor", (
            (os_mod.path.join(home, ".cursor", "mcp.json"), "json", home),
            (os_mod.path.join(project, ".cursor", "mcp.json"), "json", project),
        )),
        ("git", (
            (os_mod.path.join(home, ".gitconfig"), "git", home),
            (os_mod.path.join(home, ".config", "git", "config"), "git", home),
            (os_mod.path.join(project, ".git", "config"), "git", project),
        )),
        ("project", (
            (os_mod.path.join(project, "AGENTS.md"), "hash", project),
            (os_mod.path.join(project, "CLAUDE.md"), "hash", project),
        )),
    )


def _source(source_id: str, files: list, runner) -> dict:
    login = _obs_attr("_LOGIN", _LOGIN)
    exit_code = _obs_attr("_exit_code", _exit_code)
    body = {"files": files, "id": source_id}
    argv = login.get(source_id)
    if argv is not None:
        body["login_exit_code"] = exit_code(runner, argv)
    return body


def _exit_code(runner, argv: list):
    try:
        code = runner(list(argv))
    except (KeyboardInterrupt, SystemExit, AssertionError):
        raise
    except Exception:
        return None
    if type(code) is not int:
        return None
    return code


def _allow_json(data: bytes):
    json_mod = _obs_attr("json", json)
    allow_mapping = _obs_attr("_allow_mapping", _allow_mapping)
    try:
        parsed = json_mod.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None
    if type(parsed) is not dict:
        return None
    return allow_mapping(parsed)


def _allow_toml(data: bytes):
    tomllib_mod = _obs_attr("tomllib", tomllib)
    allow_mapping = _obs_attr("_allow_mapping", _allow_mapping)
    try:
        parsed = tomllib_mod.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError):
        return None
    if type(parsed) is not dict:
        return None
    return allow_mapping(parsed)


def _allow_mapping(parsed: dict) -> dict:
    vr = _obs_attr("value_rule", value_rule)
    first_str = _obs_attr("_first_str", _first_str)
    servers_fn = _obs_attr("_servers", _servers)
    allow = {}
    model = parsed.get("model")
    if type(model) is str and model:
        others = vr.model_others(parsed, model)
        allow["model"] = vr.model_value(model, others)
    approval = first_str(parsed, ("approval_policy", "approval_mode", "approval"))
    if approval is not None:
        allow["approval"] = vr.mode_value(approval, vr.APPROVAL_WORDS)
    sandbox = first_str(parsed, ("sandbox_mode", "sandbox"))
    if sandbox is not None:
        allow["sandbox"] = vr.mode_value(sandbox, vr.SANDBOX_WORDS)
    servers = servers_fn(parsed.get("mcpServers"))
    if not servers:
        servers = servers_fn(parsed.get("mcp_servers"))
    allow["mcp_servers"] = servers
    return allow


def _servers(raw) -> list:
    vr = _obs_attr("value_rule", value_rule)
    name_cap = _obs_attr("_NAME_CAP", _NAME_CAP)
    program_name = _obs_attr("_program_name", _program_name)
    if type(raw) is not dict:
        return []
    rows = []
    for name in sorted(raw, key=str):
        if type(name) is not str or not name or len(name) > name_cap:
            continue
        command = None
        cfg = raw[name]
        if type(cfg) is dict:
            command = program_name(cfg.get("command"))
        if command is not None:
            command = vr.name_value(command)
        rows.append({"command": command, "name": vr.name_value(name)})
    return rows


def _program_name(raw) -> str | None:
    """Base name of the command's first word. The rest of the string is not kept."""

    command_cap = _obs_attr("_COMMAND_CAP", _COMMAND_CAP)
    name_cap = _obs_attr("_NAME_CAP", _NAME_CAP)
    if type(raw) is not str or not raw or len(raw) > command_cap:
        return None
    parts = raw.split(None, 1)
    if not parts:
        return None
    name = parts[0].replace("\\", "/").rsplit("/", 1)[-1]
    if not name or name in {".", ".."} or len(name) > name_cap:
        return None
    return name


def _first_str(mapping: dict, keys: tuple) -> str | None:
    name_cap = _obs_attr("_NAME_CAP", _NAME_CAP)
    for key in keys:
        value = mapping.get(key)
        if type(value) is str and value and len(value) <= name_cap:
            return value
    return None


def _allow_git(data: bytes):
    git_section = _obs_attr("_git_section", _git_section)
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return None
    section = ""
    name_present = email_present = False
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or stripped.startswith(";"):
            continue
        header = git_section(stripped)
        if header is not None:
            section = header
            continue
        if section != "user" or "=" not in stripped:
            continue
        key = stripped.split("=", 1)[0].strip().lower()
        if key == "name":
            name_present = True
        elif key == "email":
            email_present = True
    return {"user_email_present": email_present, "user_name_present": name_present}


def _git_section(stripped: str) -> str | None:
    """Section name, or None. A header may end with a ``#`` or ``;`` comment."""

    if not stripped.startswith("["):
        return None
    quoted = escaped = False
    end = None
    for index, char in enumerate(stripped):
        if quoted:
            if escaped:
                escaped = False
                continue
            if char == "\\":
                escaped = True
                continue
            if char == '"':
                quoted = False
            continue
        if char == '"':
            quoted = True
            continue
        if char == "]":
            end = index
            break
    if end is None:
        return None
    rest = stripped[end + 1:].strip()
    if rest and not rest.startswith("#") and not rest.startswith(";"):
        return None
    header = stripped[1:end].strip().lower()
    if not header:
        return None
    section = header.split(None, 1)[0].split(".", 1)[0]
    return header if section == "user" else section


_PARSERS = {"json": _allow_json, "toml": _allow_toml, "git": _allow_git}


def _default_runner(argv: list) -> int:
    os_mod = _obs_attr("os", os)
    shutil_mod = _obs_attr("shutil", shutil)
    subproc = _obs_attr("subprocess", subprocess)
    abs_path = _obs_attr("_absolute_path", _absolute_path)
    timeout_s = _obs_attr("_LOGIN_TIMEOUT_S", _LOGIN_TIMEOUT_S)
    login_env = _obs_attr("_login_env", _login_env)
    wanted = tuple(argv)
    if wanted not in {("claude", "auth", "status"), ("codex", "login", "status")}:
        raise OSError(errno.EINVAL, "not a login status command")
    search = abs_path(os_mod.environ.get("PATH", os_mod.defpath))
    binary = shutil_mod.which(wanted[0], path=search) if search else None
    if not binary or not os_mod.path.isabs(binary):
        raise FileNotFoundError(wanted[0])
    timeout_err = getattr(subproc, "TimeoutExpired", subprocess.TimeoutExpired)
    try:
        done = subproc.run(
            [binary, *wanted[1:]],
            stdin=subproc.DEVNULL,
            stdout=subproc.DEVNULL,
            stderr=subproc.DEVNULL,
            timeout=timeout_s,
            check=False,
            shell=False,
            env=login_env(),
        )
    except timeout_err as exc:
        raise TimeoutError(wanted[0]) from exc
    return int(done.returncode)


def _login_env() -> dict:
    os_mod = _obs_attr("os", os)
    abs_path = _obs_attr("_absolute_path", _absolute_path)
    kept = {}
    for name in ("PATH", "HOME", "LANG", "LC_ALL", "LC_CTYPE", "USER", "LOGNAME", "TZ"):
        value = os_mod.environ.get(name)
        if type(value) is str:
            kept[name] = abs_path(value) if name == "PATH" else value
    return kept


def _absolute_path(value: str) -> str:
    """PATH without its empty and relative entries: for shutil.which and execvp those name the current folder."""
    os_mod = _obs_attr("os", os)
    return os_mod.pathsep.join(entry for entry in value.split(os_mod.pathsep) if entry and os_mod.path.isabs(entry))


def _now() -> str:
    dt_mod = _obs_attr("dt", dt)
    moment = dt_mod.datetime.now(dt_mod.timezone.utc)
    millis = moment.microsecond // 1000
    return moment.strftime("%Y-%m-%dT%H:%M:%S.") + f"{millis:03d}Z"


def _emit(out, payload: dict) -> None:
    json_mod = _obs_attr("json", json)
    print(json_mod.dumps(payload, sort_keys=True), file=out)
