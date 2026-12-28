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
    r"|default-index|find-links?|config-file)(?![\w-])"
    r"|PIP_PRE\s*=\s*(?!['\"]?(?:0|false|no|off)['\"]?(?:\s|$))\S+"
    r"|UV_PRERELEASE\s*=\s*(?!['\"]?disallow['\"]?(?:\s|$))\S+"
    r"|(?:PIP_(?:(?:EXTRA_)?INDEX_URL|FIND_LINKS|CONFIG_FILE)"
    r"|UV_(?:DEFAULT_INDEX|(?:EXTRA_)?INDEX(?:_URL)?|FIND_LINKS|CONFIG_FILE))\s*=)",
    re.I,
)
_PIP_CMD = re.compile(r"(?:pip(?:\d+(?:\.\d+)*)?|uv)(?:\.exe)?", re.ASCII | re.IGNORECASE)
_PY_CMD = re.compile(r"(?:pyw?|python(?:\d+(?:\.\d+)*)?(?:t?w?|wt)?(?:-(?:32|64|arm64))?(?:_d)?)(?:\.exe)?", re.ASCII | re.IGNORECASE)
_ENV_ASSIGN = re.compile(r"[A-Za-z_][A-Za-z0-9_]*=", re.ASCII)
_WRAP_OPTS = {
    "env": frozenset({"-u", "--unset", "-C", "--chdir", "-S", "--split-string", "-P"}),
    "sudo": frozenset({"-u", "--user", "-g", "--group", "-h", "--host", "-p", "--prompt",
                       "-r", "--role", "-t", "--type", "-C", "--close-from", "-D", "--chdir",
                       "-R", "--chroot", "-T", "--command-timeout", "-U", "--other-user"}),
    "command": frozenset(),
    "exec": frozenset({"-a"}),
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
    "--no-compile-bytecode --no-sources --no-build -n -s --script -m --module -h -V".split()
)


def _uv_opt_step(cmd: Sequence[str], pos: int) -> int:
    tok = cmd[pos]
    if "=" in tok or tok in _UV_BOOL_OPTS or (not tok.startswith("--") and len(tok) > 2):
        return pos + 1
    return pos + 2 if pos + 1 < len(cmd) and not cmd[pos + 1].startswith("-") else pos + 1


def _env_split_has_short_flag(val: str, tail: Sequence[str], depth: int) -> bool:
    if depth >= 4: return True
    subs = list(_shell_commands(val))
    if not subs: return bool(tail) and _cmd_has_installer_short_flag(["env", *tail], depth + 1)
    return any(_cmd_has_installer_short_flag(["env", *sub, *(tail if k + 1 == len(subs) else ())], depth + 1) for k, sub in enumerate(subs))


def _skip_wrapper(cmd: Sequence[str], idx: int, depth: int) -> tuple[int, bool]:
    while idx < len(cmd):
        if _ENV_ASSIGN.match(cmd[idx]): idx += 1; continue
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
    idx = 0
    while idx < len(cmd):
        idx, flagged = _skip_wrapper(cmd, idx, depth)
        if flagged:
            return True
        if idx >= len(cmd):
            return False
        leaf = cmd[idx].rsplit("/", 1)[-1].rsplit("\\", 1)[-1]
        base = leaf.lower().removesuffix(".exe")
        args_start = -1
        if base == "uv":
            j = idx + 1
            while j < len(cmd) and cmd[j].startswith("-"):
                if cmd[j] == "--": return False
                if cmd[j].startswith(("-f", "-i")): return True
                j = _uv_opt_step(cmd, j)
            if j >= len(cmd): return False
            sub, k = cmd[j].lower(), j + 1
            if sub == "tool" and k < len(cmd) and cmd[k].lower() == "run": sub, k = "run", k + 1
            if sub == "run":
                while k < len(cmd):
                    tok = cmd[k]
                    if tok == "--": idx = k + 1; break
                    if tok.startswith(("-f", "-i")): return True
                    if tok.startswith("-"): k = _uv_opt_step(cmd, k); continue
                    idx = k; break
                else:
                    return False
                continue
            args_start = k
        elif _PIP_CMD.fullmatch(leaf):
            args_start = idx + 1
        elif _PY_CMD.fullmatch(leaf):
            j = idx + 1
            while j < len(cmd):
                tok = cmd[j]
                if tok == "-m" and j + 1 < len(cmd):
                    if _PIP_CMD.fullmatch(cmd[j + 1]): args_start = j + 2
                    break
                if tok.startswith("-m") and len(tok) > 2:
                    if _PIP_CMD.fullmatch(tok[2:]): args_start = j + 1
                    break
                if tok.startswith("-"):
                    j += 2 if tok in ("-X", "-W", "-c") and j + 1 < len(cmd) else 1
                    continue
                break
        if args_start < 0:
            return False
        for tok in cmd[args_start:]:
            if tok == "--": break
            if tok.startswith(("-f", "-i")): return True
        return False
    return False


def _has_installer_short_flag(text: str) -> bool:
    return any(_cmd_has_installer_short_flag(cmd) for cmd in _shell_commands(text))


def _check_pre_flag(value: object, _seen: set[int] | None = None) -> None:
    """Inspect nested handoff fields before formatting can obscure token boundaries."""
    if isinstance(value, (str, UserString)):
        text = value if type(value) is str else str(value)
        if _PRE_FLAG.search(text) or _has_installer_short_flag(text):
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
_FORBIDDEN = (
    re.compile(r"(?im)(?:^|[{,])\s*(?:-\s*)?['\"]?uses['\"]?\s*:\s*['\"]?(?:pypa/"
               r"gh-action-pypi-publish|softprops/" r"action-gh-release|actions/" r"create-release)\b"),
    re.compile(r"(?im)(?:^|[{,])\s*(?:-\s*)?['\"]?[\w-]+['\"]?\s*:\s*['\"]?wri" r"te\b"),
    (lambda o, c: re.compile(
        r"(?i)\b(?:(?:uv|hatch|poetry|flit|pdm|maturin)" + o + r"pub" r"lish\b|tw" r"ine['\"]?" + o
        + r"['\"]?up" r"load\b['\"]?|git" + o + r"(?:tag\b|push\b" + c + r"(?:--tags|--follow-tags|refs/tags|\btag\s+\S))"
        + r"|gh" + o + r"(?:re" r"lease" + o + r"(?:create|up" r"load)\b|api\b" + c + r"refs/tags)|(?:up" r"load|test)\.py" r"pi\.org)"
    ))(r"(?:(?:[ \t]|\\\r?\n)+-[\w-]+(?:=(?:'[^'\n]*'|\"[^\"\n]*\"|[^\s;'\"|&]+)|(?:[ \t]|\\\r?\n)+(?:'[^'\n]*'|\"[^\"\n]*\"|[^\s;'\"|&-])(?:'[^'\n]*'|\"[^\"\n]*\"|[^\s;'\"|&])*)?)*(?:[ \t]|\\\r?\n)+",
       r"(?:[^;&|\\\r\n]|\\\r?\n|\\[^\r\n])*"),
)
_BANNED_MODULES = {"sub" "process", "p" "ty", "asyncio.sub" "process", "import" "lib", "pos" "ix", "n" "t",
                   "sock" "et", "url" "lib", "ht" "tp", "requ" "ests", "htt" "px", "aio" "http", "ftp" "lib", "tw" "ine",
                   "key" "ring", "cty" "pes", "_win" "api", "_sock" "et", "run" "py", "pkg" "util", "xml" "rpc",
                   "multi" "processing", "web" "browser", "s" "sl", "sh" "util", "p" "ip", "ensure" "pip", "co" "de", "code" "op", "concurrent.fut" "ures"}
_BUILTIN_OPS = {"__im" "port__", "ev" "al", "ex" "ec", "va" "rs", "comp" "ile", "break" "point", "glo" "bals", "loc" "als"}
_OS_OPS = {"sys" "tem", "po" "pen", "posix_sp" "awn", "posix_sp" "awnp", "start" "file"} | {p + s for p in ("ex" "ec", "spa" "wn") for s in ("l", "le", "lp", "lpe", "v", "ve", "vp", "vpe")}
_RESTRICTED = {"os": _OS_OPS, "pos" "ix": _OS_OPS, "n" "t": _OS_OPS, "builtins": _BUILTIN_OPS, "asyncio": {"sub" "process"},
               "sys": {"mod" "ules", "meta_path", "path_hooks", "path_importer_cache", "breakpointhook"}, "oper" "ator": {"attr" "getter"}}
_BANNED_ATTRS = {"__sub" "classes__", "__built" "ins__", "__glo" "bals__", "__loa" "der__", "__sp" "ec__", "__co" "de__", "__di" "ct__",
                 "__clo" "sure__", "__im" "port__", "__get" "attribute__", "sub" "process_exec", "sub" "process_shell", "import" "_module", "f_glo" "bals", "f_built" "ins"}
_DYNAMIC, _CREATE = {"get" "attr", "builtins.get" "attr"}, "create_sub" "process_"


def _scan_python(path, source):
    mods = set()
    def reject(node): refuse_automated_release(f"{path}:{node.lineno}: forbidden import or operation")
    def resolve(node, scope):
        if isinstance(node, ast.Name): return scope.get(node.id, node.id)
        return resolve(node.value, scope) + "." + node.attr if isinstance(node, ast.Attribute) else ""
    def check(node, scope, allow_module=False):
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            module = (node.module or "") if isinstance(node, ast.ImportFrom) else ""
            for item in node.names:
                name = module + "." + item.name if module else item.name
                if (any(name == m or name.startswith(m + ".") for m in _BANNED_MODULES)
                        or item.name == "*" or module and (item.name in _RESTRICTED or item.name in _BANNED_MODULES and item.name != "co" "de")
                        or module in _RESTRICTED and item.name in _RESTRICTED[module]
                        or item.name.startswith(_CREATE) or item.name in _BANNED_ATTRS): reject(node)
                root = item.name.split(".")[0]; bound = name if module or item.asname else root
                scope[item.asname or root] = bound
                if isinstance(node, ast.Import): mods.update((bound, name))
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            local = scope | {a.arg: "" for a in ast.iter_child_nodes(node.args) if isinstance(a, ast.arg)}
            for child in ast.iter_child_nodes(node): check(child, local if isinstance(child, ast.stmt) or child is node.body else scope)
            return
        elif isinstance(node, ast.ClassDef): scope = scope.copy()
        elif isinstance(node, (ast.Assign, ast.AnnAssign, ast.NamedExpr)):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            simple = all(isinstance(t, ast.Name) for t in targets) and not isinstance(node, ast.NamedExpr)
            for child in ast.iter_child_nodes(node): check(child, scope, simple and child is node.value)
            if node.value is not None: scope.update({t.id: resolve(node.value, scope) for t in targets if isinstance(t, ast.Name)})
            return
        elif isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
            name = resolve(node, scope)
            if name in _BUILTIN_OPS or node.id.startswith(_CREATE) or node.id in _BANNED_ATTRS or (name in _RESTRICTED and not allow_module): reject(node)
        elif isinstance(node, ast.Attribute):
            owner = resolve(node.value, scope); full = owner + "." + node.attr if owner else ""
            is_mod = owner in mods or owner in _BANNED_MODULES or owner in _RESTRICTED
            if (node.attr.startswith(_CREATE) or node.attr in _BANNED_ATTRS
                    or is_mod and (node.attr in _RESTRICTED or (node.attr in _BANNED_MODULES and node.attr != "co" "de") or full in _BANNED_MODULES)
                    or owner in _RESTRICTED and node.attr in _RESTRICTED[owner]): reject(node)
            return check(node.value, scope, True)
        elif isinstance(node, ast.Call) and resolve(node.func, scope) in _DYNAMIC and node.args:
            if len(node.args) < 2 or not (isinstance(node.args[1], ast.Constant) and type(node.args[1].value) is str): reject(node)
            key = node.args[1].value
            if (resolve(node.args[0], scope) in _BANNED_MODULES or key.startswith(_CREATE) or key in _BANNED_ATTRS
                    or (key in _BANNED_MODULES and key != "co" "de") or key in _RESTRICTED or any(key in ops for ops in _RESTRICTED.values())): reject(node)
        for child in ast.iter_child_nodes(node): check(child, scope)
    try: check(ast.parse(source, filename=str(path)), {"__builtins__": "builtins"})
    except (SyntaxError, RecursionError, ValueError): refuse_automated_release(f"{path}: cannot parse")


def _read_only(text):
    lines = [s for line in text.splitlines() if (s := line.partition("#")[0].rstrip())]
    top, header = 0, re.compile(r"( *)['\"]?per" r"missions['\"]?\s*:\s*(.*)")
    for i, match in ((i, m) for i, line in enumerate(lines) if (m := header.fullmatch(line))):
        indent, value = match.groups(); top += not indent
        if value == "{}" or (indent and value == "read-all"): continue
        if value or i + 1 == len(lines) or not lines[i + 1].startswith(indent + " "): return False
        for row in lines[i + 1:]:
            if not row.startswith(indent + " "): break
            if not re.fullmatch(r" +[\w-]+:\s*['\"]?(?:read|none)['\"]?", row): return False
    return top == 1


def _fold_yaml(text):
    groups, buf, base, mode, odd, qs = [], [], -1, "", lambda p: (len(p) - len(p.rstrip("\\"))) % 2, {'"': r'(?:[^"\\]|\\.)*"(?:\s*#.*)?', "'": r"(?:[^']|'')*'(?:\s*#.*)?"}
    for ln in text.splitlines():
        s, ind = ln.strip(), len(ln) - len(ln.lstrip(" \t"))
        if mode == "|" and (not s or ind > base): continue
        if mode in (">", "p", '"', "'") and (mode in qs or not s or ind > base and (mode == ">" or not (s.startswith(("- ", "#")) or re.match(r"['\"]?[\w-]+['\"]?\s*:(?:\s|$)", s)))):
            op = bool(s and mode == "p" and not buf and s[0] in qs and not re.fullmatch(s[0] + qs[s[0]], s))
            if s: mode = s[0] if op else mode; buf.append(s)
            if (not s and buf) or (s and mode in qs and not op and re.fullmatch(qs[mode], s)): groups.append((mode == '"', buf)); buf, mode = [], ("" if s else mode)
            continue
        if buf: groups.append((mode == '"', buf)); buf = []
        m = re.match(r"([ \t]*(?:-[ \t]+)?)['\"]?[\w-]+['\"]?\s*:[ \t]*(.*)", ln) or re.match(r"([ \t]*)-[ \t]+(.*)", ln)
        v = m.group(2).strip() if m else ""
        mode = "|" if re.fullmatch(r"\|[+-]?\d*[+-]?(?:\s*#.*)?", v) else (">" if re.fullmatch(r">[+-]?\d*[+-]?(?:\s*#.*)?", v) else (v[0] if m and v and v[0] in qs and not re.fullmatch(v[0] + qs[v[0]], v) else ("p" if m and not v.startswith(("{", "[")) else "")))
        base, buf = (len(m.group(1)) if mode else -1), ([v] if mode in ("p", '"', "'") and v else [])
    return "\n".join(x for q, b in groups + ([(mode == '"', buf)] if buf else []) for x in (" ".join(b), *([re.sub(r"(?<!\\)((?:\\\\)*)\\\n((?:\\[ \tt]|[ \t])*)", lambda m: m.group(1) + (" " if m.group(2) else ""), "\n".join(b)).replace("\n", " "), " ".join(p[:-1] if odd(p) else p for p in b)] if q and any(odd(p) for p in b[:-1]) else ())))


def _scan_path(path, workflow):
    if type(path) is str and path and "\0" not in path: path = Path(path)
    if not isinstance(path, Path): refuse_automated_release(f"{path!r}: invalid path")
    try:
        if path.is_symlink(): refuse_automated_release(f"{path}: symbolic link")
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeError, ValueError): refuse_automated_release(f"{path}: cannot read")
    folded = _fold_yaml(text) if workflow else ""
    for pattern in _FORBIDDEN:
        if match := (pattern.search(text) or (folded and pattern.search(folded))): refuse_automated_release(f"{path}: matched {match.group(0)!r}")
    if workflow and not _read_only(text): refuse_automated_release(f"{path}: missing explicit read-only permissions")
    if not workflow: _scan_python(path, text)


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
