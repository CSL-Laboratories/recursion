"""Offline signing plan for founder review. All evidence is caller-supplied."""

from __future__ import annotations

import ast
import copy
import hashlib
import math
import re
from collections import UserString
from collections.abc import Collection, Mapping, Sequence
from pathlib import Path, PureWindowsPath

E_RELEASE_UNSIGNED_SHIM = "E_RELEASE_UNSIGNED_SHIM"
E_SIGN_ROUTE_INELIGIBLE = "E_SIGN_ROUTE_INELIGIBLE"
E_SIGN_CERT_VALIDITY = "E_SIGN_CERT_VALIDITY"
E_SIGN_EV_REJECTED = "E_SIGN_EV_REJECTED"
E_NOTARY_UNSTAPLEABLE = "E_NOTARY_UNSTAPLEABLE"
E_ENTITLEMENT_MERGE = "E_ENTITLEMENT_MERGE"
E_RELEASE_METADATA_DRIFT = "E_RELEASE_METADATA_DRIFT"
E_RELEASE_PRE_FLAG_BANNED = "E_RELEASE_PRE_FLAG_BANNED"
E_RELEASE_HUMAN_GATED = "E_RELEASE_HUMAN_GATED"


class SigningPrepError(RuntimeError):
    """Stable refusal code and a human-readable explanation."""

    def __init__(self, code: str, detail: str) -> None:
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.detail = detail


_LAUNCH = re.compile(
    r"python +-m +recursion_core(?:\.[a-zA-Z_]\w*)*(?: +[a-zA-Z0-9_./:=+-]+)*",
    re.ASCII,
)
_SIGNED_SUFFIXES = (".exe", ".dll", ".pyd", ".ps1", ".bat", ".cmd", ".com", ".msi",
                    ".msix", ".scr", ".vbs", ".js", ".wsf", ".hta", ".psm1", ".appx", ".msixbundle",
                    ".sys", ".cpl", ".ocx", ".lnk", ".jar", ".vbe")
_INTERPRETER = re.compile(
    r"(?:pyw?|python(?:\d+(?:\.\d+)*)?(?:t?w?|wt)(?:-(?:32|64|arm64))?(?:_d)?)\.exe",
    re.ASCII | re.IGNORECASE,
)
_SHIM_REFUSAL = "SAC OS error 4551: unsigned .exe shim refused"


_PARENT = re.compile(rb"""(?:^|[\s/\\:'"=])\.\.(?=$|[\s/\\'"])""")


def _unsafe_text(text):
    if type(text) is not str or not text.strip() or "\0" in text:
        return True
    try:
        raw = text.encode("utf-8")
    except UnicodeEncodeError:
        return True
    return _PARENT.search(raw) is not None


def _artifact_names(artifact):
    for field in ("path", "name", "filename", "file"):
        if field not in artifact:
            continue
        name = artifact[field]
        if _unsafe_text(name) or any(ord(c) < 32 for c in name) or ".." in PureWindowsPath(name).parts:
            raise SigningPrepError(E_RELEASE_UNSIGNED_SHIM, _SHIM_REFUSAL)
        path = PureWindowsPath(name)
        leaf = path.name.rstrip(" .").lower()
        if not leaf or ":" in name[len(path.drive):]:
            raise SigningPrepError(E_RELEASE_UNSIGNED_SHIM, _SHIM_REFUSAL)
        yield leaf


def _non_str_seq(value: object) -> bool:
    return isinstance(value, Sequence) and not isinstance(value, (str, bytes, bytearray))


def validate_windows_sac(
    launch_command: str, bundle_artifacts: Sequence[Mapping[str, object]]
) -> dict:
    """Check the documented module launch and signing state of bundled programs."""
    _check_pre_flag(launch_command)
    if (_unsafe_text(launch_command) or not _LAUNCH.fullmatch(launch_command.strip(" "))
            or re.search(r"\.exe(?:[ .]|$)", launch_command, re.IGNORECASE)
            or not _non_str_seq(bundle_artifacts)):
        raise SigningPrepError(E_RELEASE_UNSIGNED_SHIM, _SHIM_REFUSAL)
    for artifact in bundle_artifacts:
        if not isinstance(artifact, Mapping):
            raise SigningPrepError(E_RELEASE_UNSIGNED_SHIM, _SHIM_REFUSAL)
        names = tuple(_artifact_names(artifact))
        kind = str(artifact.get("kind", "")).strip().lower().replace("-", "_")
        shim = kind in {"shim", "console_script", "console_script_shim", "exe"}
        if (not names or shim or any(n.endswith(_SIGNED_SUFFIXES) for n in names)) and artifact.get("signed") is not True:
            raise SigningPrepError(E_RELEASE_UNSIGNED_SHIM, _SHIM_REFUSAL)
        if any(_INTERPRETER.fullmatch(n) for n in names) and artifact.get("source") != "python.org":
            raise SigningPrepError(E_RELEASE_UNSIGNED_SHIM, "Require the signed python.org interpreter")
    return {"launch_command": launch_command, "interpreter": "signed python.org Python",
            "unsigned_shims": False, "artifacts_checked": len(bundle_artifacts)}


def select_authenticode_route(
    org_history_years: float,
    *,
    requested_route: str | None = None,
    cert_validity_days: int | None = None,
    hardware_ev_token: bool = False,
    kms_provider: str = "DigiCert",
) -> dict:
    """Choose a signing plan without obtaining a certificate or credentials."""
    if type(hardware_ev_token) is not bool:
        raise SigningPrepError(E_SIGN_ROUTE_INELIGIBLE, "Invalid hardware EV token flag")
    if hardware_ev_token:
        raise SigningPrepError(E_SIGN_EV_REJECTED, "Hardware EV tokens are excluded")
    if type(org_history_years) not in (int, float) or not 0 <= org_history_years < math.inf:
        raise SigningPrepError(E_SIGN_ROUTE_INELIGIBLE, "Invalid organization history")
    if requested_route is not None and type(requested_route) is not str:
        raise SigningPrepError(E_SIGN_ROUTE_INELIGIBLE, "Unknown signing route or Cloud KMS provider")
    if type(kms_provider) is not str:
        raise SigningPrepError(E_SIGN_ROUTE_INELIGIBLE, "Unknown signing route or Cloud KMS provider")
    eligible = org_history_years >= 3.0
    route = requested_route if requested_route is not None else ("route_a" if eligible else "route_b")
    azure = route in ("route_a", "azure_artifact_signing")
    if azure and not eligible:
        raise SigningPrepError(E_SIGN_ROUTE_INELIGIBLE, "Route A requires at least 3 years of history")
    days = 460 if cert_validity_days is None else cert_validity_days
    if type(days) is not int or not 1 <= days <= 460:
        raise SigningPrepError(E_SIGN_CERT_VALIDITY, "CA/B Ballot CSC-31 requires 1 to 460 days")
    if azure:
        return {"route": "route_a", "provider": "Azure Artifact Signing", "auth": "Entra OIDC",
                "smartscreen_probe": {
                    "name": "SmartScreen regression across CA rotation",
                    "before": "Record signer chain and warning state on a clean Windows image",
                    "after": "Repeat on the same image with the rotated CA and compare warnings"}}
    if route not in ("route_b", "cloud_kms_ov") or kms_provider not in ("DigiCert", "SSL.com"):
        raise SigningPrepError(E_SIGN_ROUTE_INELIGIBLE, "Unknown signing route or Cloud KMS provider")
    return {"route": "route_b", "provider": kms_provider, "certificate": "Cloud KMS OV", "cert_validity_days": days}


def prepare_msix_manifest(
    version: str, publisher: str, authenticode_route: Mapping[str, object]
) -> dict:
    """Pair package identity with the planned Authenticode signing route."""
    if _unsafe_text(version) or _unsafe_text(publisher):
        raise SigningPrepError(E_SIGN_ROUTE_INELIGIBLE, "Invalid MSIX identity")
    if not isinstance(authenticode_route, Mapping) or authenticode_route.get("route") not in ("route_a", "route_b"):
        raise SigningPrepError(E_SIGN_ROUTE_INELIGIBLE, "MSIX requires a selected Authenticode route")
    return {"version": version, "publisher": publisher, "authenticode_route": dict(authenticode_route),
            "dry_run": True, "submitted": False, "store_up" "load": False}


_SANDBOX = "com.apple.security.app-sandbox"
_STAPLEABLE = {".app", ".pkg", ".dmg"}
_SANDBOX_SHARED = {
    "com.apple.security.application-groups",
    "com.apple.security.network.client",
    "com.apple.security.network.server",
    "keychain-access-groups",
}
_PERCEPTION_ALLOWED = _SANDBOX_SHARED | {_SANDBOX, "com.apple.security.files.user-selected.read-only"}


def validate_macos_notarization(
    artifacts: Sequence[str],
    *,
    staple_targets: Sequence[str],
    perception_entitlements: Mapping[str, object],
    actuator_entitlements: Mapping[str, object],
    merged_binary: bool = False,
) -> dict:
    """Plan stapling and keep the two processes' entitlement profiles independent."""
    if any(not _non_str_seq(paths) for paths in (artifacts, staple_targets)):
        raise SigningPrepError(E_NOTARY_UNSTAPLEABLE, "Expected artifact collections")
    artifacts, staple_targets = tuple(artifacts), tuple(staple_targets)
    if any(_unsafe_text(item) or PureWindowsPath(item).anchor or ".." in PureWindowsPath(item).parts
           for item in (*artifacts, *staple_targets)):
        raise SigningPrepError(E_NOTARY_UNSTAPLEABLE, "Invalid artifact path")
    for target in staple_targets:
        if Path(target).suffix.lower() not in _STAPLEABLE or target not in artifacts:
            raise SigningPrepError(E_NOTARY_UNSTAPLEABLE, "Invalid or missing staple target")
    if not staple_targets:
        raise SigningPrepError(E_NOTARY_UNSTAPLEABLE, "Missing staple target")
    if (type(merged_binary) is not bool or merged_binary or perception_entitlements is actuator_entitlements
            or not all(isinstance(profile, Mapping) for profile in (perception_entitlements, actuator_entitlements))):
        raise SigningPrepError(E_ENTITLEMENT_MERGE, "Require separate entitlement profiles")
    try:
        perception = copy.deepcopy(dict(perception_entitlements))
        actuator = copy.deepcopy(dict(actuator_entitlements))
    except (TypeError, ValueError, copy.Error) as exc:
        raise SigningPrepError(E_ENTITLEMENT_MERGE, "Entitlement profiles must be snapshotable") from exc
    if (perception.get(_SANDBOX) is not True or actuator.get(_SANDBOX) is True
            or not all(isinstance(k, str) for k in (*perception, *actuator))
            or perception.keys() - _PERCEPTION_ALLOWED
            or (perception.keys() & actuator.keys()) - _SANDBOX_SHARED):
        raise SigningPrepError(E_ENTITLEMENT_MERGE, "Incompatible XPC entitlement")
    return {
        "artifacts": list(artifacts), "staple_targets": list(staple_targets),
        "signing": "Developer ID", "notarization": "Notarize and staple the Developer ID targets before distribution",
        "perception": {"binary": "App-Sandboxed XPC service", "entitlements": perception},
        "actuator": {"binary": "separate Developer ID binary", "entitlements": actuator},
        "warm_up": {"tool": "xcrun notarytool", "schedule": "2-3 weeks", "weeks": [2, 3]}, "submitted": False,
    }


_PIN = "csl-recursion==0.1.0b1"
_HEADER_NAME = re.compile(r"[\x21-\x39\x3b-\x7e]+", re.ASCII)
_DIST_NAME = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?", re.ASCII)
_PEP440 = re.compile(
    r"v?(?:[0-9]+!)?[0-9]+(?:\.[0-9]+)*"
    r"(?:[-_.]?(?:a|b|c|rc|alpha|beta|pre|preview)[-_.]?[0-9]*)?"
    r"(?:-[0-9]+|[-_.]?(?:post|rev|r)[-_.]?[0-9]*)?"
    r"(?:[-_.]?dev[-_.]?[0-9]*)?"
    r"(?:\+[a-z0-9]+(?:[-_.][a-z0-9]+)*)?",
    re.ASCII | re.IGNORECASE,
)
_PRE_FLAG = re.compile(
    r"(?<![\w-])(?:--(?:pre(?:release)?|extra-index(?:-u(?:rl?)?)?|index(?:-u(?:rl?)?)?"
    r"|default-index|find-links?|config-file|cons(?:t(?:r(?:a(?:i(?:n(?:ts?)?)?)?)?)?)?)(?![\w-])"
    r"|PIP_PRE\s*=\s*(?!['\"]?(?:0|false|no|off)['\"]?(?:\s|$))\S+"
    r"|UV_PRERELEASE\s*=\s*(?!['\"]?disallow['\"]?(?:\s|$))\S+"
    r"|(?:PIP_(?:(?:EXTRA_)?INDEX_URL|FIND_LINKS|CONFIG_FILE|CONSTRAINT)"
    r"|UV_(?:DEFAULT_INDEX|(?:EXTRA_)?INDEX(?:_URL)?|FIND_LINKS|CONFIG_FILE|CONSTRAINT))\s*=)",
    re.I,
)
_PIP_CMD = re.compile(r"(?:pip(?:\d+(?:\.\d+)*)?|uv)(?:\.exe)?", re.ASCII | re.IGNORECASE)
_PY_CMD = re.compile(r"(?:pyw?|python(?:\d+(?:\.\d+)*)?(?:t?w?|wt)?(?:-(?:32|64|arm64))?(?:_d)?)(?:\.exe)?", re.ASCII | re.IGNORECASE)
_PY_MODULE = re.compile(r"-[bBdEhiIOPqRsSuvVx]*m(.*)", re.DOTALL)  # -m, or a cluster such as -Im
_ENV_ASSIGN = re.compile(r"(?!(?:pip\d*|uv)==)[a-z_][a-z0-9_]*=", re.ASCII | re.IGNORECASE)  # not uvx pip==25.0
_SHELL_PREFIX = frozenset({"if", "then", "elif", "else", "do", "while", "until", "coproc", "!", "{"})
# pip accepts any unambiguous prefix of a long option, and an ambiguous one is refused with it.
_BANNED_LONG = ("--prerelease", "--extra-index-url", "--index-url", "--pypi-url", "--default-index",
                "--find-links", "--requirements", "--config-file", "--constraints")
_SHORT_VALUE = "CPbdptw"  # short options that take a value in every pip and uv command that installs
_SHORT_VALUE_IN = {"pip": "eo", "add": "m", "build": "o", "export": "o"}  # -e, -m and -o are plain flags elsewhere
_VALUE_CLUSTER = re.compile(r"-[Umnqsv]+[CPbpw]")  # such as -qp, whose value is the next token
_ESCAPED_OPT = re.compile(r"[\\^$]*-")
_WRAP_OPTS = {
    "env": frozenset({"-u", "--unset", "-C", "--chdir", "-S", "--split-string", "-P"}),
    "sudo": frozenset({"-u", "--user", "-g", "--group", "-h", "--host", "-p", "--prompt",
                       "-r", "--role", "-t", "--type", "-C", "--close-from", "-D", "--chdir",
                       "-R", "--chroot", "-T", "--command-timeout", "-U", "--other-user"}),
    "command": frozenset(),
    "builtin": frozenset(),
    "exec": frozenset({"-a"}),
    "nohup": frozenset(),
    "time": frozenset({"-o", "--output", "-f", "--format"}),
}


def _shell_commands(text: str):
    """Split text into simple shell commands in O(n) time without failing on stray quotes."""
    cmd: list[str] = []
    buf: list[str] = []
    i, n, no_close = 0, len(text), set()
    while i < n:
        ch = text[i]
        if ch in ";|&\r\n()`":
            if buf: cmd.append("".join(buf)); buf.clear()
            if cmd: yield cmd; cmd = []
            i += 1
        elif ch in " \t":
            if buf: cmd.append("".join(buf)); buf.clear()
            i += 1
        elif ch == "\\" and i + 1 < n:
            if text[i + 1] in "\r\n": i += 3 if text[i + 1] == "\r" and i + 2 < n and text[i + 2] == "\n" else 2
            elif text[i + 1] in " \t'\"": buf.append(text[i + 1]); i += 2
            else: buf.append(ch); i += 1
        elif ch in ("'", '"') and ch not in no_close:
            j = i + 1
            if ch == "'":
                end = text.find("'", j)
                if end == -1: no_close.add("'"); buf.append(ch); i += 1
                else: buf.append(text[j:end]); i = end + 1
            else:
                parts, closed = [], False
                while j < n:
                    if text[j] == "\\" and j + 1 < n and text[j + 1] in ('"', "\\", "$", "`"): parts.append(text[j + 1]); j += 2
                    elif text[j] == '"': closed = True; j += 1; break
                    else: parts.append(text[j]); j += 1
                if closed: buf.extend(parts); i = j
                else: no_close.add('"'); buf.append(ch); i += 1
        elif ch == "#" and not buf:
            nl = text.find("\n", i); i = n if nl == -1 else nl
        else:
            buf.append(ch); i += 1
    if buf: cmd.append("".join(buf))
    if cmd: yield cmd


_UV_BOOL_OPTS = frozenset(
    "--no-dev --all-groups --all-extras --all-packages --isolated --frozen --locked "
    "--offline --no-cache --no-config --no-project --no-sync --no-build-isolation "
    "--refresh --reinstall --upgrade -U --quiet -q --verbose -v --native-tls "
    "--managed-python --no-managed-python --no-python-downloads --exact --active "
    "--no-editable --no-default-groups --no-workspace --gui-script --no-env-file "
    "--no-progress --preview --no-preview --no-installer-metadata --compile-bytecode "
    "--no-compile-bytecode --no-sources --no-build -n -s --script -m --module -h -V "
    "--lfs --no-index --no-binary --only-dev --system-certs --help --version".split()
)


def _uv_opt_step(cmd: Sequence[str], pos: int) -> int:
    tok = cmd[pos]
    if "=" in tok or tok in _UV_BOOL_OPTS or (
            not tok.startswith("--") and len(tok) > 2 and not _VALUE_CLUSTER.fullmatch(tok)):
        return pos + 1
    return pos + 2 if pos + 1 < len(cmd) and not cmd[pos + 1].startswith("-") else pos + 1


def _banned_opt(tok: str, takes_value: str = _SHORT_VALUE) -> bool:
    """Match a prefix of a banned long option, or a short cluster that reaches -i, -f, -r or -c before a value."""
    if tok.startswith("--"):
        name = tok.split("=", 1)[0].lower()
        return len(name) > 2 and any(opt.startswith(name) for opt in _BANNED_LONG)
    return tok.startswith("-") and next((ch in "ifrc" for ch in tok[1:] if ch in "ifrc" or ch in takes_value), False)


def _banned_args(args: Sequence[str], sub: str = "pip") -> bool:
    """Check the arguments of one pip or uv subcommand up to a bare --."""
    args = args[:[*args, "--"].index("--")]
    takes_value = _SHORT_VALUE + ("" if sub == "pip" and "list" in args else _SHORT_VALUE_IN.get(sub, ""))
    return any(_banned_opt(tok, takes_value) for tok in args)


def _env_split_has_short_flag(val: str, tail: Sequence[str], depth: int) -> bool:
    if depth >= 4: return True
    subs = list(_shell_commands(val))
    if not subs: return bool(tail) and _cmd_has_installer_short_flag(["env", *tail], depth + 1)
    return any(_cmd_has_installer_short_flag(["env", *sub, *(tail if k + 1 == len(subs) else ())], depth + 1) for k, sub in enumerate(subs))


def _skip_wrapper(cmd: Sequence[str], idx: int, depth: int) -> tuple[int, bool]:
    while idx < len(cmd):
        if cmd[idx] in _SHELL_PREFIX or _ENV_ASSIGN.match(cmd[idx]): idx += 1; continue
        wrap = cmd[idx].rsplit("/", 1)[-1].rsplit("\\", 1)[-1].lower().removesuffix(".exe")
        val_opts = _WRAP_OPTS.get(wrap)
        if val_opts is None: return idx, False
        idx += 1
        while idx < len(cmd):
            tok = cmd[idx]
            if tok == "--": idx += 1; break
            if tok == "-":
                if wrap != "env": break
                idx += 1; continue
            if not tok.startswith("-"): break
            if tok.startswith("--") and "=" in tok:
                opt, val = tok.split("=", 1)
                if wrap == "env" and opt == "--split-string" and _env_split_has_short_flag(val, cmd[idx + 1:], depth): return idx, True
                idx += 1; continue
            if tok in val_opts:
                if wrap == "env" and tok in ("-S", "--split-string") and idx + 1 < len(cmd) and _env_split_has_short_flag(cmd[idx + 1], cmd[idx + 2:], depth): return idx, True
                idx += 2 if idx + 1 < len(cmd) else 1; continue
            if not tok.startswith("--") and len(tok) > 2:
                step = 1
                for pos, ch in enumerate(tok[1:], 1):
                    if f"-{ch}" in val_opts:
                        rest = tok[pos + 1:]
                        if wrap == "env" and ch == "S" and _env_split_has_short_flag(rest or (cmd[idx + 1] if idx + 1 < len(cmd) else ""), cmd[idx + (1 if rest else 2):], depth): return idx, True
                        step = 1 if rest else (2 if idx + 1 < len(cmd) else 1); break
                idx += step; continue
            idx += 1
    return idx, False


def _cmd_has_installer_short_flag(cmd: Sequence[str], depth: int = 0) -> bool:
    cmd = [re.sub(r"[\\^$]", "", tok) if _ESCAPED_OPT.match(tok) else tok for tok in cmd]
    idx = 0
    while idx < len(cmd):
        idx, flagged = _skip_wrapper(cmd, idx, depth)
        if flagged: return True
        if idx >= len(cmd): return False
        # Drop the version that uvx accepts on a tool name, as in pip@25.0 or pip==25.0.
        leaf = re.split(r"[\s@=<>~!\[]", cmd[idx].rsplit("/", 1)[-1].rsplit("\\", 1)[-1])[0]
        base = leaf.lower().removesuffix(".exe")
        if base in ("uv", "uvx"):
            sub, k = "run", idx + 1  # uvx is "uv tool run"
            if base == "uv":
                while k < len(cmd) and cmd[k].startswith("-"):
                    if cmd[k] == "--": return False
                    if _banned_opt(cmd[k]): return True
                    k = _uv_opt_step(cmd, k)
                if k >= len(cmd): return False
                sub, k = cmd[k].lower(), k + 1
                if sub == "tool" and k < len(cmd) and cmd[k].lower() == "run": sub, k = "run", k + 1
            if sub != "run": return _banned_args(cmd[k:], sub)
            while k < len(cmd) and cmd[k].startswith("-") and cmd[k] != "--":
                if _banned_opt(cmd[k]): return True
                k = _uv_opt_step(cmd, k)
            idx = k + (cmd[k:k + 1] == ["--"])
        elif _PIP_CMD.fullmatch(leaf):
            return _banned_args(cmd[idx + 1:])
        elif _PY_CMD.fullmatch(leaf):
            j, module = idx + 1, None
            while j < len(cmd) and not (module := _PY_MODULE.fullmatch(cmd[j])) and cmd[j].startswith("-"):
                j += 2 if cmd[j] in ("-X", "-W", "-c") else 1
            if not module: return False
            if module[1]: cmd[j] = module[1]
            idx = j if module[1] else j + 1
            # Read the module as its own command next, so that options of a uv run child pass as they do without python -m.
            if not _PIP_CMD.fullmatch("".join(cmd[idx:idx + 1])): return False
        else:
            return False
    return False


def _has_banned_install_flag(text: str, depth: int = 0) -> bool:
    """Check commands as the shell joins them, including commands nested in one quoted argument."""
    if depth >= 4: return True
    return any(
        _PRE_FLAG.search(" ".join(cmd)) or _cmd_has_installer_short_flag(cmd)
        or any(_has_banned_install_flag(tok, depth + 1) for tok in cmd if " " in tok or "\t" in tok)
        for cmd in _shell_commands(text))


def _check_pre_flag(value: object, _seen: set[int] | None = None) -> None:
    """Inspect nested handoff fields before formatting can obscure token boundaries."""
    if isinstance(value, (str, UserString)):
        text = value if type(value) is str else str(value)
        if _PRE_FLAG.search(text) or _has_banned_install_flag(text):
            raise SigningPrepError(E_RELEASE_PRE_FLAG_BANNED, "Use an exact version pin")
        return
    is_map = isinstance(value, Mapping)
    if not (is_map or (isinstance(value, Collection) and not isinstance(value, (bytes, bytearray, memoryview)))): return
    seen = set() if _seen is None else _seen
    if id(value) in seen: return
    seen.add(id(value))
    if is_map:
        for key, item in value.items(): _check_pre_flag(key, seen); _check_pre_flag(item, seen)
    else:
        for item in value: _check_pre_flag(item, seen)


def _norm_dist(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _verify_metadata_identity(blob: bytes, expected_pin: str) -> None:
    parts = expected_pin.split("==")
    if len(parts) != 2 or _DIST_NAME.fullmatch(parts[0]) is None or _PEP440.fullmatch(parts[1]) is None:
        raise SigningPrepError(E_RELEASE_METADATA_DRIFT, "Expected exact PEP-440 name==version pin")
    exp_name, exp_ver = _norm_dist(parts[0]), parts[1]
    try:
        text = blob.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise SigningPrepError(E_RELEASE_METADATA_DRIFT, "Wheel METADATA must be valid UTF-8") from exc
    names: list[str] = []
    versions: list[str] = []
    last_key = ""
    for raw_line in re.split(r"\r\n|\n|\r", text):
        if not raw_line:
            break
        if raw_line[0] in (" ", "\t"):
            if not last_key or last_key in ("name", "version"):
                raise SigningPrepError(E_RELEASE_METADATA_DRIFT, "Malformed METADATA header continuation")
            continue
        key, sep, val = raw_line.partition(":")
        if not sep or _HEADER_NAME.fullmatch(key) is None:
            raise SigningPrepError(E_RELEASE_METADATA_DRIFT, "Malformed METADATA header")
        last_key = key.lower()
        if last_key == "name":
            names.append(val.strip(" \t"))
        elif last_key == "version":
            versions.append(val.strip(" \t"))
    if len(names) != 1 or len(versions) != 1:
        raise SigningPrepError(E_RELEASE_METADATA_DRIFT, "METADATA must contain exactly one Name and Version")
    if _norm_dist(names[0]) != exp_name or versions[0] != exp_ver:
        raise SigningPrepError(E_RELEASE_METADATA_DRIFT, "METADATA Name/Version does not match release pin")


def validate_wheels_and_install_text(
    wheel_metadata_blobs: Sequence[bytes], install_text: str, *, expected_pin: str = _PIN
) -> dict:
    """Compare the two raw METADATA members before recording a single digest."""
    _check_pre_flag(install_text)
    if (_unsafe_text(install_text) or _unsafe_text(expected_pin) or not _non_str_seq(wheel_metadata_blobs)
            or len(wheel_metadata_blobs) != 2
            or not all(type(b) is bytes and b and b"\0" not in b and not _PARENT.search(b)
                       for b in wheel_metadata_blobs)
            or wheel_metadata_blobs[0] != wheel_metadata_blobs[1]):
        raise SigningPrepError(E_RELEASE_METADATA_DRIFT, "Require two byte-identical METADATA members")
    _verify_metadata_identity(wheel_metadata_blobs[0], expected_pin)
    delimiter = r"""[\s'"\x60]"""
    if not expected_pin or expected_pin not in re.split(delimiter, install_text):
        raise SigningPrepError(E_RELEASE_METADATA_DRIFT, "Missing exact installation pin")
    return {"pin": expected_pin, "install_text": install_text,
            "metadata_sha256": hashlib.sha256(wheel_metadata_blobs[0]).hexdigest(), "wheel_count": 2}


def refuse_automated_release(operation: str) -> None:
    raise SigningPrepError(E_RELEASE_HUMAN_GATED, f"Founder action required for {operation!r}")


# Keep this scanner in sync with G-OWN step 7. Inspect candidates as data.
_FORBIDDEN = (re.compile(r"(?im)(?:^|[{,])\s*(?:-[ \t]*)?['\"]?uses['\"]?\s*:\s*['\"]?(?:pypa/" r"gh-action-pypi-publish|softprops/" r"action-gh-release|actions/" r"create-release)\b"), re.compile(r"(?im)(?:^|[{,])\s*(?:-[ \t]*)?['\"]?[\w-]+['\"]?\s*:\s*['\"]?wri" r"te\b"), re.compile(r"(?i)\b(?:(?:uv|hatch|poetry|flit|pdm|maturin)(?:\.exe)?" + (_OPT := r"(?:" + (_W := r"(?>[ \t]++|\\\r?\n)++") + r"-[^\s=;'\"|&]+(?:=(?:'[^'\n]*'|\"[^\"\\\n]*(?:\\.[^\"\\\n]*)*\"|[^\s;'\"|&]+)|" + _W + r"(?:'[^'\n]*'|\"[^\"\\\n]*(?:\\.[^\"\\\n]*)*\"|[^\s;'\"|&-])(?:'[^'\n]*'|\"[^\"\\\n]*(?:\\.[^\"\\\n]*)*\"|[^\s;'\"|&])*)?)*" + _W) + r"pub" r"lish\b|tw" r"ine(?:\.exe)?['\"]?" + _OPT + r"['\"]?up" r"load\b['\"]?|git(?:\.exe)?[ \t]++tag\b|gh(?:\.exe)?" + _OPT + r"re" r"lease" + _OPT + r"(?:create|up" r"load)\b|(?:up" r"load|test)\.py" r"pi\.org)"))
_CMD_TRIG, _FH, _has_kw, _WS, _YAML_SCALAR, _YAML_ESC, _SH_DQ_ESC, _Q_TOK, _SUB_TOK, _ENV_SPLIT, _API_REF = re.compile(r"(?i)\b(git|gh)(?:\.exe)?(?:" + _OPT + r")(tag|push|api)\b"), (("uses",), ("wri" "te",), ("pub" "lish", "up" "load", "tag", "create", "py" "pi")), (lambda s: not s.isascii() or ((sl := s.lower()) is not None and any(k in sl for k in ("git", "gh", "tw" "ine", "pub" "lish", "up" "load", "py" "pi", "uses", "wri" "te", "tag")))), re.compile(r"[ \t]+"), re.compile(r"""(?m)(?P<p>(?:^|[{\[,][ \t]*)(?:-[ \t]+)?(?:['\"][\w-]+['\"][ \t]*:[ \t]*|[\w-]+[ \t]*:[ \t]+)?)[ \t]*(?:"(?P<dq>[^"\\]*(?:\\.[^"\\]*)*)"|'(?P<sq>[^']*(?:''[^']*)*)')(?=[ \t]*(?:[,}\]]|#|\r?$))"""), re.compile(r"\\(?:x([0-9a-fA-F]{2})|u([0-9a-fA-F]{4})|(.))"), re.compile(r'\\(\r?\n|["\\$`])'), re.compile(r"""\\+|\$\(|[<>]\(|[;&|]+|['"`(),#]"""), re.compile(r"""\\.|'[^']*'|"[^"\\]*(?:\\[\s\S][^"\\]*)*"|[()`]"""), re.compile(r"(?:-[a-zA-Z]*S|--split-string=?)[ \t]*$"), re.compile(r"(?:^|/)refs/tags(?=$|[/?#])", re.I)
_ARG_TOK, _FTOK, _FKEY_SEP, _PLAIN_SPAN, _SQ_RUN, _INERT_CMD, _SH_KW, _PUSH_OPTS, _API_VAL, _API_REF_KEYS = re.compile(r"""[ \t]+|"[^"\\]*(?:\\[\s\S][^"\\]*)*(?:"|\Z)|'[^']*(?:'|\Z)|[^ \t\r\n;&|()`<>'"\\,}\]#0-9$][^ \t\r\n;&|()`<>'"\\,}\]#$]*|[<>]\(|\$\(|(?:\d+)?(?:&>>?|[<>]+&?)|\\\r?\n[ \t]*|\\.|[\r\n;&|()`]|[,}\]]|[^ \t\r\n;&|()`<>'"\\,}\]#]+|['"\\#]"""), re.compile(r"""(?:[ \t]*(?:\{[ \t]*[\w-]+[ \t]*:[ \t]*(?:"[^"\\]*(?:\\.[^"\\]*)*"|'[^']*(?:''[^']*)*')[ \t]*\}|[\w-]+[ \t]*:[ \t]*(?:"[^"\\]*(?:\\.[^"\\]*)*"|'[^']*(?:''[^']*)*'))[ \t]*,)+|[ \t]+|(?:"(?:[^"\\]|\\.)*"|'(?:[^']|'')*')[ \t]*:|"(?:[^"\\]|\\.)*"|'(?:[^']|'')*'|[{}\[\],]|:(?=[ \t,}\]]|$)|(?:^|(?<=[ \t]))#.*|["']|[^ \t{}\[\],#:'"]+|[:'"#]"""), re.compile(r"(?:^|[{,\[])[ \t]*(?:['\"][\w-]+['\"]|[\w-]+)[ \t]*:[ \t]+"), re.compile(r"[ \t!%*+\-./0-9:=?@A-Z^_a-z~]*"), re.compile(r"(?:'[^'\r\n]*'[ \t]*)+"), {"echo", "printf", "grep", "egrep", "fgrep", "rg", "logger", ":", "true"}, {"if", "then", "elif", "else", "do", "while", "until", "coproc", "!", "{"}, {"-o", "--push-option", "--repo", "--receive-pack", "--exec"}, {"--method", "--header", "--input", "--jq", "--template", "--cache", "--preview", "--hostname"}, {"ref", "refs", "tag", "tag_name", "target", "object"}
_decode_yaml, _is_inert = (lambda text: (text, False) if (('"' not in text and "'" not in text) or ("\\x" not in text and "\\u" not in text and "\\\n" not in text and not _has_kw(text))) else ((r := _YAML_SCALAR.subn(lambda m: m.group("p") + "\n" + ((_YAML_ESC.sub(lambda x: chr(int(x.group(1) or x.group(2), 16)) if (x.group(1) or x.group(2)) else {"n": "\n", "r": "\r", "t": "\t", '"': '"', "\\": "\\", "/": "/", " ": " "}.get(x.group(3), x.group(3)), s) if "\\" in (s := m.group("dq")) else s) if m.group("dq") is not None else m.group("sq").replace("''", "'")) + "\n", text))[0], bool(r[1]))), (lambda src, cs, qp, wf: (s1 := (re.sub(r"^[ \t]*(?:-[ \t]+)?(?:['\"][\w-]+['\"][ \t]*:[ \t]*|[\w-]+[ \t]*:[ \t]+)", "", src[cs:qp], count=1) if wf else src[cs:qp]).strip()) is not None and next((wl for w in (_FKEY_SEP.split(s1)[-1] if wf and s1.startswith(("{", "[")) else s1).split() if not ((wl := w.rsplit("/", 1)[-1].rsplit("\\", 1)[-1].lower()) in _SH_KW or ("=" in w and not w.startswith("-") and (w[0].isalpha() or w[0] == "_")))), "") in _INERT_CMD)
def _scan_cmd_args(src, start, end_q, skip_q, flow, base_ind, in_bt, end_out=None):
    if not skip_q and (pm := _PLAIN_SPAN.match(src, start)) and ((pe := pm.end()) == len(src) or (end_q and src[pe] == end_q) or src[pe] in "\r\n;|()" or (src[pe] == "&" and src[pe:pe + 2] != "&>") or (src[pe] == "`" and in_bt) or (flow and src[pe] in ",}]") or (src[pe] == "#" and (pe == start or src[pe - 1] in " \t"))): return ((end_out.__setitem__(0, pe) if end_out is not None else None), pm.group(0).split())[1]
    args, cur, tok, redir, p, n, ce, match = [], "", False, False, start, len(src), -1, _ARG_TOK.match; add = args.append
    while p < n and not (end_q and src[p] == end_q):
        if skip_q and (c := src[p]) == skip_q: (add(cur) if tok and not redir else None); cur, tok, redir, skip_q, p = "", False, False, "", p + 1; continue
        if ((c := src[p]) == "#" and not tok) or c in "\r\n;|()" or (c == "&" and src[p:p + 2] != "&>") or (c == "`" and in_bt) or (flow and c in ",}]") or not (m := match(src, p)) or ((t := m.group(0)) == "\\`" and in_bt): break
        p = m.end()
        if c in " \t" or (c == "\\" and "\n" in t): (add(cur) if tok and not redir and (c in " \t" or len(t) - t.rfind("\n") - 1 > base_ind) else None); cur, tok, redir = ("", False, False) if tok and (c in " \t" or len(t) - t.rfind("\n") - 1 > base_ind) else (cur, tok, redir); continue
        if t in ("$(", "<(", ">(") or c == "`":
            end, d, cl = n, 1, ("`" if c == "`" else ")")
            for sm in _SUB_TOK.finditer(src, p):
                if (sc := sm.group(0)) == cl and (cl == "`" or (d := d - 1) == 0): end = sm.end(); break
                d += cl == ")" and sc == "("
            cur += "$()"; tok, p = True, end; continue
        if c in "&<>0123456789" and (c in "<>" or t.startswith("&>") or (c.isdigit() and (">" in t or "<" in t))): (add(cur) if tok and not redir else None); cur, tok, redir = "", False, True; continue
        ce = m.start() if ce < 0 and c in ("'", '"') and (len(t) < 2 or t[-1] != c or any(x in t for x in ";|&\n`$") or (end_q and end_q in t)) else ce; cur += ("" if (end_q == '"' or skip_q == '"' or in_bt) and t == '\\"' else (t[1] if len(t) == 2 and t[1] in " \t;&|()<>'\"\\#" else t)) if c == "\\" else ((_SH_DQ_ESC.sub(lambda x: "" if x.group(1).endswith("\n") else x.group(1), t[1:-1]) if c == '"' and "\\" in t[1:-1] and ("\n" in t or len(t) < 258) else t[1:-1]) if c in ("'", '"') and len(t) >= 2 and t[-1] == c else t); tok = True
    return ((end_out.__setitem__(0, p if ce < 0 else ce) if end_out is not None else None), args + ([cur] if tok and not redir else []))[1]
def _bad_push(args):
    i, end_o, has_r, pos = 0, False, False, 0
    while i < len(args) and not (i == 0 and (j := " ".join(args)).isascii() and "tag" not in j.lower()):
        t, tl = args[i], args[i].lower()
        if not end_o and tl in ("--tags", "--follow-tags"): return f"git push {t}"
        if not end_o and (t == "--" or t.startswith("-")): end_o, has_r, i = end_o or t == "--", has_r or tl == "--repo" or tl.startswith("--repo="), i + (2 if tl in _PUSH_OPTS else 1); continue
        if (pos or has_r) and ((tl == "tag" and i + 1 < len(args) and args[i + 1]) or ("refs/tags" in tl and (lambda s, sep, d: d == "refs/tags" or d.startswith("refs/tags/") or ((s == "refs/tags" or s.startswith("refs/tags/")) and (not sep or not d.startswith("refs/"))))(*(tl[1:] if tl.startswith("+") else tl).partition(":")))): return f"git push {t}"
        pos, i = pos + 1, i + 1
def _bad_api(args):
    i, end_o, ep = 0, False, False
    while i < len(args) and not (i == 0 and (j := " ".join(args)).isascii() and "refs/tags" not in j.lower()):
        t, tl = args[i], args[i].lower()
        if not end_o and t.startswith("-"):
            sf = t in ("-f", "-F") or tl in ("--field", "--raw-field"); kv = "" if t == "--" else ((args[i + 1] if i + 1 < len(args) else "") if sf else (t.split("=", 1)[1] if tl.startswith(("--field=", "--raw-field=")) else (t[2:] if t.startswith(("-f", "-F")) and len(t) > 2 else "")))
            if (p := kv.partition("="))[1] and p[0].strip().lower().split("[")[0] in _API_REF_KEYS and _API_REF.search(p[2]): return f"gh api {kv}"
            end_o, i = end_o or t == "--", i + (1 if t == "--" else (2 if sf or ("=" not in t and (t in ("-X", "-H", "-q", "-t", "-p") or tl in _API_VAL)) else 1)); continue
        if not ep and (ep := True) and _API_REF.search(t): return f"gh api {t}"
        i += 1
def _scan_cmd_tails(src, workflow):
    ls, cs, prev, br, col, ind, cmt, qs, qo, esc, cov, eo, ic_cs, ic_v, sq_end = 0, 0, 0, False, False, 0, False, [], -1, -1, {}, [0], -1, False, 0
    for m in (() if src.isascii() and (sl := src.lower()) is not None and (("git" not in sl and "gh" not in sl) or ("tag" not in sl and "push" not in sl and "api" not in sl)) else _CMD_TRIG.finditer(src)):
        if (pos := m.start()) < sq_end or ((cmd := m.group(1).lower()) == "git") == ((sub := m.group(2).lower()) == "api"): continue
        nl, seg, prev = src.rfind("\n", prev, pos), prev, pos
        if nl >= 0 or seg == 0: ls = nl + 1 if nl >= 0 else 0; br, col, qs, qo, esc, cov, ic_cs, ic_v, sq_end = False, False, [], -1, -1, {}, -1, False, 0; ind = (mi.end() - ls) if (mi := _WS.match(src, ls, pos)) else 0; cs = seg = ls + ind; cmt = seg < pos and src[seg] == "#"
        if seg < pos and not cmt:
            ch = src[seg:pos]; br, col = br or (workflow and ("{" in ch or "[" in ch)), col or (workflow and ":" in ch)
            for qm in _Q_TOK.finditer(src, seg, pos):
                if qs and qs[-1] == "'": (qs.pop() if qm.group(0) == "'" else None)
                elif (qt := qm.group(0)) == "'" and "S" in qs: del qs[qs.index("S"):]
                elif (qp := qm.start()) == esc or qt[0] == "\\": (qs.pop() if qt == "`" and qs and qs[-1] == "`" else (qs.append("`") if qt == "`" and qs and qs[-1] == '"' and not (ic_v if cs == ic_cs else ((ic_cs := cs), (ic_v := _is_inert(src, cs, qo if qo >= cs else qp, workflow)))[1]) else None)); esc = qm.end() if qt[0] == "\\" and qp != esc and len(qt) % 2 else -1
                elif qs and qs[-1] == '"': (qs.pop() if qt == '"' else (qs.append("(") if qt == "$(" else (qs.append("`") if qt == "`" else None))); cs = qm.end() if qt in ("$(", "`") and "S" not in qs else cs
                elif qt == "#" and (qp == ls or src[qp - 1] in " \t;&|()"): cmt = True; break
                elif qt == "'" and (ic_v if cs == ic_cs else ((ic_cs := cs), (ic_v := _is_inert(src, cs, qp, workflow)))[1]) and (sm := _SQ_RUN.match(src, qp)) and sm.end() > pos: sq_end = prev = sm.end(); break
                elif qt in ("'", '"'): (qs.append("'" if (ic_v if cs == ic_cs else ((ic_cs := cs), (ic_v := _is_inert(src, cs, qp, workflow)))[1]) else "S") if qt == "'" else qs.append('"')); qo = qp
                else: (qs.pop() if qs and qs[-1] == "`" else (qs.append("`"), (cs := qm.end() if "S" not in qs else cs))) if qt == "`" else (((qs.append("("), (cs := qm.end() if "S" not in qs else cs)) if qt != ")" else (qs.pop() if qs and qs[-1] == "(" else None)) if qt in ("$(", "<(", ">(", ")") else ((cs := qm.end() if "S" not in qs else cs) if qt[0] in ";&|" or (qt == "," and workflow and br and not qs) else None))
        if pos < sq_end or cmt or (qs and qs[-1] == "'" and "'" not in src[pos:m.end()]) or (sub != "tag" and pos < cov.get(ctx := (len(qs), qs[-1] if qs else "", "`" in qs), 0)): continue
        if hit := ("git" + " tag" if sub == "tag" else (_bad_push if cmd == "git" else _bad_api)(_scan_cmd_args(src, m.end(), "" if (es := bool((oq := src[pos - 1] if pos > ls and src[pos - 1] in ("'", '"') else (("'" if qs[-1] == "S" else qs[-1]) if qs and qs[-1] in ("'", "S", '"') else "")) and _ENV_SPLIT.search(src[max(ls, (qx := qo if qs and (("'" if qs[-1] == "S" else qs[-1]) == oq) and qo >= ls else pos - 1) - 25):qx]))) else oq, oq if es else "", bool(workflow and br and col), ind, "`" in qs, eo))): return hit
        cov[ctx] = max(cov.get(ctx, 0), eo[0])
_BANNED_MODULES, _RESTRICTED, _BANNED_ATTRS, _DYNAMIC, _CREATE = {"sub" "process", "p" "ty", "asyncio.sub" "process", "import" "lib", "pos" "ix", "n" "t", "sock" "et", "url" "lib", "ht" "tp", "requ" "ests", "htt" "px", "aio" "http", "ftp" "lib", "tw" "ine", "key" "ring", "cty" "pes", "_win" "api", "_sock" "et", "run" "py", "pkg" "util", "xml" "rpc", "multi" "processing", "web" "browser", "s" "sl", "sh" "util", "p" "ip", "ensure" "pip", "co" "de", "code" "op", "concurrent.fut" "ures"}, {"os": (_OS_OPS := {"sys" "tem", "po" "pen", "posix_sp" "awn", "posix_sp" "awnp", "start" "file"} | {p + s for p in ("ex" "ec", "spa" "wn") for s in ("l", "le", "lp", "lpe", "v", "ve", "vp", "vpe")}), "pos" "ix": _OS_OPS, "n" "t": _OS_OPS, "builtins": (_BUILTIN_OPS := {"__im" "port__", "ev" "al", "ex" "ec", "va" "rs", "comp" "ile", "break" "point", "glo" "bals", "loc" "als"}), "asyncio": {"sub" "process"}, "sys": {"mod" "ules", "meta_path", "path_hooks", "path_importer_cache", "breakpointhook"}, "oper" "ator": {"attr" "getter"}}, {"__sub" "classes__", "__built" "ins__", "__glo" "bals__", "__loa" "der__", "__sp" "ec__", "__co" "de__", "__di" "ct__", "__clo" "sure__", "__im" "port__", "__get" "attribute__", "sub" "process_exec", "sub" "process_shell", "import" "_module", "f_glo" "bals", "f_built" "ins"}, {"get" "attr", "builtins.get" "attr"}, "create_sub" "process_"
def _scan_python(path, source):
    mods, reject, resolve = set(), lambda n: refuse_automated_release(f"{path}:{n.lineno}: forbidden import or operation"), lambda n, sc: sc.get(n.id, n.id) if isinstance(n, ast.Name) else (resolve(n.value, sc) + "." + n.attr if isinstance(n, ast.Attribute) else "")
    def check(node, scope, allow_module=False):
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            for item in node.names:
                module = (node.module or "") if isinstance(node, ast.ImportFrom) else ""; name = module + "." + item.name if module else item.name
                (reject(node) if any(name == m or name.startswith(m + ".") for m in _BANNED_MODULES) or item.name == "*" or (module and (item.name in _RESTRICTED or (item.name in _BANNED_MODULES and item.name != "co" "de"))) or (module in _RESTRICTED and item.name in _RESTRICTED[module]) or item.name.startswith(_CREATE) or item.name in _BANNED_ATTRS else None); root = item.name.split(".")[0]; bound = name if module or item.asname else root; scope[item.asname or root] = bound; mods.update((bound, name)) if isinstance(node, ast.Import) else None
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)): local = scope | {a.arg: "" for a in ast.iter_child_nodes(node.args) if isinstance(a, ast.arg)}; return [check(ch, local if isinstance(ch, ast.stmt) or ch is node.body else scope) for ch in ast.iter_child_nodes(node)]
        elif isinstance(node, ast.ClassDef): scope = scope.copy()
        elif isinstance(node, (ast.Assign, ast.AnnAssign, ast.NamedExpr)): targets = node.targets if isinstance(node, ast.Assign) else [node.target]; simple = all(isinstance(t, ast.Name) for t in targets) and not isinstance(node, ast.NamedExpr); [check(ch, scope, simple and ch is node.value) for ch in ast.iter_child_nodes(node)]; return scope.update({t.id: resolve(node.value, scope) for t in targets if isinstance(t, ast.Name)}) if node.value is not None else None
        elif isinstance(node, ast.Constant) and type(node.value) is str and _has_kw(node.value) and (_FORBIDDEN[2].search(node.value) or _scan_cmd_tails(node.value, False)): reject(node)
        elif isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load) and ((name := resolve(node, scope)) in _BUILTIN_OPS or node.id.startswith(_CREATE) or node.id in _BANNED_ATTRS or (name in _RESTRICTED and not allow_module)): reject(node)
        elif isinstance(node, ast.Attribute): owner = resolve(node.value, scope); full = owner + "." + node.attr if owner else ""; (reject(node) if node.attr.startswith(_CREATE) or node.attr in _BANNED_ATTRS or ((owner in mods or owner in _BANNED_MODULES or owner in _RESTRICTED) and (node.attr in _RESTRICTED or (node.attr in _BANNED_MODULES and node.attr != "co" "de") or full in _BANNED_MODULES)) or (owner in _RESTRICTED and node.attr in _RESTRICTED[owner]) else None); return check(node.value, scope, True)
        elif isinstance(node, ast.Call) and resolve(node.func, scope) in _DYNAMIC and node.args and (len(node.args) < 2 or not (isinstance(node.args[1], ast.Constant) and type(node.args[1].value) is str) or resolve(node.args[0], scope) in _BANNED_MODULES or (key := node.args[1].value).startswith(_CREATE) or key in _BANNED_ATTRS or (key in _BANNED_MODULES and key != "co" "de") or key in _RESTRICTED or any(key in ops for ops in _RESTRICTED.values())): reject(node)
        for child in ast.iter_child_nodes(node): check(child, scope)
    try: check(ast.parse(source, filename=str(path)), {"__builtins__": "builtins"})
    except (SyntaxError, RecursionError, ValueError): refuse_automated_release(f"{path}: cannot parse")
_read_only = lambda text: (lines := [s for ln in text.splitlines() if (s := ln.partition("#")[0].rstrip())]) is not None and (ms := [(i, *m.groups()) for i, ln in enumerate(lines) if (m := re.fullmatch(r"( *)['\"]?per" r"missions['\"]?\s*:\s*(.*)", ln))]) is not None and sum(not ind for _, ind, _ in ms) == 1 and all(val == "{}" or (ind and val == "read-all") or (not val and (k := next((j for j in range(i + 1, len(lines)) if not lines[j].startswith(ind + " ")), len(lines))) > i + 1 and all(re.fullmatch(r" +[\w-]+:\s*['\"]?(?:read|none)['\"]?", r) for r in lines[i + 1:k])) for i, ind, val in ms)
def _fold_yaml(text):
    groups, buf, base, mode, odd, qs, fd, fq, fbuf, fkey, fknl, fqend = [], [], -1, "", lambda p: (len(p) - len(p.rstrip("\\"))) % 2, {'"': r'[^"\\]*(?:\\.[^"\\]*)*"(?:\s*[,}\]]+)?(?:\s*#.*)?', "'": r"[^']*(?:''[^']*)*'(?:\s*[,}\]]+)?(?:\s*#.*)?"}, 0, "", [], "", False, {'"': re.compile(r'[ \t]*[^"\\]*(?:\\.[^"\\]*)*"'), "'": re.compile(r"[ \t]*[^']*(?:''[^']*)*'")}
    emit = lambda: (groups.append((fq == '"', ([fkey + " " + fbuf[0]] + fbuf[1:]) if fkey and fq else (([fkey] if fkey else []) + fbuf))) if fbuf and (len(fbuf) > 1 or fknl) else None)
    def fscan(ln, pos):
        nonlocal fd, fq, fbuf, fkey, fknl; cur = ""
        if not ln[pos:].strip(): (groups.append((fq == '"', fbuf)) if fq and len(fbuf) > 1 else emit()); fbuf, fkey, fknl = [], (fkey if fq else ""), (fknl if fq else False); return
        if fq and not (cm := fqend[fq].match(ln, pos)): fbuf.append(ln[pos:].strip()); return
        if fq: fbuf.append(cm.group(0).strip()); emit(); fbuf, fkey, fknl, fq, pos = [], "", False, "", cm.end()
        for tm in _FTOK.finditer(ln, pos):
            if (c := (t := tm.group(0))[0]) == "#": break
            if c in qs and len(t) == 1 and not fbuf and not cur: fq, fbuf = c, [ln[tm.start():].strip()]; return
            if c in "{[}],": (fbuf.append(cur.strip()) if cur.strip() else None); emit(); cur, fbuf, fkey, fknl, fd = "", [], "", False, (fd + 1 if c in "{[" else max(0, fd - (c != ",")))
            else: fkey, fknl, cur = ("", False, cur) if t[-1] == "," and len(t) > 1 and not fbuf and not cur else ((((cur.strip() + ":") if c == ":" else t.strip()), False, "") if (not fkey and not fbuf and ((c == ":" and len(t) == 1 and (tm.end() == len(ln) or ln[tm.end()] in " \t,}]")) or (t[-1] == ":" and c in qs and not cur))) else (fkey, fknl, cur + ((" " if cur else "") if c in " \t" else t)))
        fbuf.append(cur.strip()) if cur.strip() else (fknl := True if fkey and not fbuf else fknl)
    for ln in text.splitlines():
        s, ind = ln.strip(), len(ln) - len(ln.lstrip(" \t"))
        if fd > 0 or (mode == "p" and not buf and s and s[0] in "{[" and ind > base): mode, base = ("", -1) if fd == 0 else (mode, base); fscan(ln, 0 if fd > 0 else ind); continue
        if mode == "|" and (not s or ind > base): continue
        if mode in (">", "p", '"', "'") and (mode in qs or not s or ind > base and (mode == ">" or not (s.startswith(("- ", "#")) or re.match(r"['\"]?[\w-]+['\"]?\s*:(?:\s|$)", s)))):
            op = bool(s and mode == "p" and not buf and s[0] in qs and not re.fullmatch(s[0] + qs[s[0]], s)); mode, _ = (s[0] if op else mode), (buf.append(s) if s else None); ((groups.append((mode == '"', buf)) if len(buf) > 1 else None), (buf := []), (mode := "" if s else mode)) if (not s and buf) or (s and mode in qs and not op and re.fullmatch(qs[mode], s)) else None; continue
        (groups.append((mode == '"', buf)) if len(buf) > 1 else None); buf = []; m = re.match(r"([ \t]*(?:-[ \t]+)?)['\"]?[\w-]+['\"]?\s*:[ \t]*(.*)", ln) or re.match(r"([ \t]*)-[ \t]+(.*)", ln); v = m.group(2).strip() if m else ""
        if (m and v and v[0] in "{[") or (not m and s and s[0] in "{["): mode, base = "", -1; fscan(ln, m.start(2) if m else ind)
        else: q = m and v and v[0] in qs and not re.fullmatch(v[0] + qs[v[0]], v); bl = bool(re.fullmatch(r"[|>][+-]?\d*[+-]?(?:\s*#.*)?", v)); mode, base, buf = (v[0] if bl else (v[0] if q else ("p" if m and not (v and v[0] in qs) else ""))), (len(m.group(1)) if m and (bl or q or not (v and v[0] in qs)) else -1), ([] if bl else ([v] if m and (q or (v and v[0] not in qs)) else []))
    return (emit(), "\n".join(x for q, b in groups + ([(mode == '"', buf)] if len(buf) > 1 else []) for x in (" ".join(b), *([re.sub(r"(?<!\\)((?:\\\\)*)\\\n((?:\\[ \tt]|[ \t])*)", lambda m: m.group(1) + (" " if m.group(2) else ""), "\n".join(b)).replace("\n", " "), " ".join(p[:-1] if odd(p) else p for p in b)] if q and any(odd(p) for p in b[:-1]) else ()))))[1]
def _scan_path(path, workflow):
    if not isinstance(path := (Path(path) if type(path) is str and path and "\0" not in path else path), Path): refuse_automated_release(f"{path!r}: invalid path")
    try: text = refuse_automated_release(f"{path}: symbolic link") if path.is_symlink() else path.read_text(encoding="utf-8")
    except (OSError, UnicodeError, ValueError): refuse_automated_release(f"{path}: cannot read")
    folded = _fold_yaml(text) if workflow else ""; unq, chg = _decode_yaml(text) if workflow else (text, False); fu, fchg = _decode_yaml(folded) if folded else ("", False)
    if hit := next((m.group(0) for s in (text, unq if chg else "", folded, fu if fchg else "") if s for sl, asc in ((s.lower(), s.isascii()),) for p, ks in zip(_FORBIDDEN, _FH) if (not asc or any(k in sl for k in ks)) and (m := p.search(s))), "") or _scan_cmd_tails(unq, workflow) or (fu and _scan_cmd_tails(fu, True)): refuse_automated_release(f"{path}: matched {hit!r}")
    (_read_only(text) or refuse_automated_release(f"{path}: missing explicit read-only permissions")) if workflow else _scan_python(path, text)

def scan_human_gate_fence(
    *, workflow_paths: Sequence[Path] = (), release_py_paths: Sequence[Path] = ()
) -> dict:
    """Scan the supplied paths as data. Never load the candidate modules."""
    for workflow, paths in ((True, workflow_paths), (False, release_py_paths)):
        if not _non_str_seq(paths):
            refuse_automated_release("expected path sequence")
        for path in paths:
            _scan_path(path, workflow)
    return {"ok": True, "workflows": len(workflow_paths), "release_files": len(release_py_paths)}


def build_prep_manifest(
    *,
    version: str = "0.1.0b1",
    publisher: str = "CN=CSL Laboratories",
    launch_command: str = "python -m recursion_core._entrypoints local-doctor",
    bundle_artifacts: Sequence[Mapping[str, object]] = (),
    org_history_years: float = 0.0,
    requested_route: str | None = None,
    cert_validity_days: int | None = None,
    hardware_ev_token: bool = False,
    kms_provider: str = "DigiCert",
    artifacts: Sequence[str] = ("recursion.pkg", "recursion.dmg", "recursion.tar.gz"),
    staple_targets: Sequence[str] = ("recursion.pkg", "recursion.dmg"),
    perception_entitlements: Mapping[str, object] | None = None,
    actuator_entitlements: Mapping[str, object] | None = None,
    merged_binary: bool = False,
    wheel_metadata_blobs: Sequence[bytes] | None = None,
    install_text: str = "pip install " + _PIN,
) -> dict:
    """Build a dry-run handoff. Missing wheel inputs use explicitly marked example data."""
    windows = validate_windows_sac(launch_command, bundle_artifacts)

    route = select_authenticode_route(
        org_history_years, requested_route=requested_route, cert_validity_days=cert_validity_days,
        hardware_ev_token=hardware_ev_token, kms_provider=kms_provider,
    )
    msix = prepare_msix_manifest(version, publisher, route)
    if perception_entitlements is None:
        perception_entitlements = {_SANDBOX: True}
    if actuator_entitlements is None:
        actuator_entitlements = {"com.apple.security.automation.apple-events": True}
    macos = validate_macos_notarization(
        artifacts, staple_targets=staple_targets, perception_entitlements=perception_entitlements,
        actuator_entitlements=actuator_entitlements, merged_binary=merged_binary,
    )
    if not any(item.lower().endswith((".pkg", ".dmg")) for item in macos["staple_targets"]):
        raise SigningPrepError(E_NOTARY_UNSTAPLEABLE, "A stapled installer is required")
    if not any(item.lower().endswith((".tar.gz", ".tar.xz", ".tar.bz2", ".tar", ".tgz")) for item in macos["artifacts"]):
        raise SigningPrepError(E_NOTARY_UNSTAPLEABLE, "Missing companion tarball")
    example = wheel_metadata_blobs is None
    if example:
        metadata = f"Name: csl-recursion\nVersion: {version}\n".encode()
        wheel_metadata_blobs = (metadata, metadata)
    wheels = validate_wheels_and_install_text(
        wheel_metadata_blobs, install_text, expected_pin=f"csl-recursion=={version}",
    )
    manifest = {
        "dry_run": True, "example_metadata": example, "auto_tag": False, "auto_pub" "lish": False,
        "release_gate": E_RELEASE_HUMAN_GATED, "windows_sac": windows, "authenticode": route,
        "msix": msix, "macos": macos, "wheels": wheels,
    }
    _check_pre_flag(manifest)
    return manifest
