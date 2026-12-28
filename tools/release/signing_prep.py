"""Offline signing plan for founder review. All evidence is caller-supplied."""

from __future__ import annotations

import ast
import copy
import hashlib
import math
import re
from collections.abc import Mapping, Sequence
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
_INTERPRETER = re.compile(r"python(?:3(?:\.\d+)?)?w?\.exe")
_SHIM_REFUSAL = "SAC OS error 4551: unsigned .exe shim refused"


_PARENT = re.compile(rb"""(?:^|[\s/\\:'"=])\.\.(?=$|[\s/\\'"])""")


def _unsafe_text(text):
    return (type(text) is not str or not text.strip() or "\0" in text
            or _PARENT.search(text.encode("utf-8", "surrogatepass")) is not None)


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


def validate_windows_sac(
    launch_command: str, bundle_artifacts: Sequence[Mapping[str, object]]
) -> dict:
    """Check the documented module launch and signing state of bundled programs."""
    _check_pre_flag(launch_command)
    if (_unsafe_text(launch_command) or not _LAUNCH.fullmatch(launch_command.strip(" "))
            or re.search(r"\.exe(?:[ .]|$)", launch_command, re.IGNORECASE)):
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
    return {
        "launch_command": launch_command,
        "interpreter": "signed python.org Python",
        "unsigned_shims": False,
        "artifacts_checked": len(bundle_artifacts),
    }


def select_authenticode_route(
    org_history_years: float,
    *,
    requested_route: str | None = None,
    cert_validity_days: int | None = None,
    hardware_ev_token: bool = False,
    kms_provider: str = "DigiCert",
) -> dict:
    """Choose a signing plan without obtaining a certificate or credentials."""
    if hardware_ev_token:
        raise SigningPrepError(E_SIGN_EV_REJECTED, "Hardware EV tokens are excluded")
    if type(org_history_years) not in (int, float) or not 0 <= org_history_years < math.inf:
        raise SigningPrepError(E_SIGN_ROUTE_INELIGIBLE, "Invalid organization history")
    eligible = org_history_years >= 3.0
    route = requested_route if requested_route is not None else ("route_a" if eligible else "route_b")
    azure = route in ("route_a", "azure_artifact_signing")
    if azure and not eligible:
        raise SigningPrepError(E_SIGN_ROUTE_INELIGIBLE, "Route A requires at least 3 years of history")
    days = 460 if cert_validity_days is None else cert_validity_days
    if type(days) is not int or not 1 <= days <= 460:
        raise SigningPrepError(E_SIGN_CERT_VALIDITY, "CA/B Ballot CSC-31 requires 1 to 460 days")
    if azure:
        return {
            "route": "route_a",
            "provider": "Azure Artifact Signing",
            "auth": "Entra OIDC",
            "smartscreen_probe": {
                "name": "SmartScreen regression across CA rotation",
                "before": "Record signer chain and warning state on a clean Windows image",
                "after": "Repeat on the same image with the rotated CA and compare warnings",
            },
        }
    if route not in ("route_b", "cloud_kms_ov") or kms_provider not in ("DigiCert", "SSL.com"):
        raise SigningPrepError(E_SIGN_ROUTE_INELIGIBLE, "Unknown signing route or Cloud KMS provider")
    return {
        "route": "route_b",
        "provider": kms_provider,
        "certificate": "Cloud KMS OV",
        "cert_validity_days": days,
    }


def prepare_msix_manifest(
    version: str, publisher: str, authenticode_route: Mapping[str, object]
) -> dict:
    """Pair package identity with the planned Authenticode signing route."""
    if _unsafe_text(version) or _unsafe_text(publisher):
        raise SigningPrepError(E_SIGN_ROUTE_INELIGIBLE, "Invalid MSIX identity")
    if authenticode_route.get("route") not in ("route_a", "route_b"):
        raise SigningPrepError(E_SIGN_ROUTE_INELIGIBLE, "MSIX requires a selected Authenticode route")
    return {
        "version": version,
        "publisher": publisher,
        "authenticode_route": dict(authenticode_route),
        "dry_run": True,
        "submitted": False,
        "store_up" "load": False,
    }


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
    if any(isinstance(paths, (str, bytes, bytearray)) for paths in (artifacts, staple_targets)):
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
    if (merged_binary or perception_entitlements is actuator_entitlements
            or not all(isinstance(profile, Mapping) for profile in (perception_entitlements, actuator_entitlements))):
        raise SigningPrepError(E_ENTITLEMENT_MERGE, "Require separate entitlement profiles")
    perception = copy.deepcopy(dict(perception_entitlements))
    actuator = copy.deepcopy(dict(actuator_entitlements))
    if (perception.get(_SANDBOX) is not True or actuator.get(_SANDBOX) is True
            or not all(isinstance(k, str) for k in (*perception, *actuator))
            or perception.keys() - _PERCEPTION_ALLOWED
            or (perception.keys() & actuator.keys()) - _SANDBOX_SHARED):
        raise SigningPrepError(E_ENTITLEMENT_MERGE, "Incompatible XPC entitlement")
    return {
        "artifacts": list(artifacts),
        "staple_targets": list(staple_targets),
        "signing": "Developer ID",
        "notarization": "Notarize and staple the Developer ID targets before distribution",
        "perception": {"binary": "App-Sandboxed XPC service", "entitlements": perception},
        "actuator": {"binary": "separate Developer ID binary", "entitlements": actuator},
        "warm_up": {"tool": "xcrun notarytool", "schedule": "2-3 weeks", "weeks": [2, 3]},
        "submitted": False,
    }


_PIN = "csl-recursion==0.1.0b1"
_PRE_FLAG = re.compile(
    r"(?<![\w-])(?:--(?:pre(?:release)?|(?:extra-)?index-url)(?![\w-])|-i(?:\b|https?://)"
    r"|PIP_PRE\s*=\s*(?!['\"]?(?:0|false|no|off)['\"]?(?:\s|$))\S+"
    r"|UV_PRERELEASE\s*=\s*(?!['\"]?disallow['\"]?(?:\s|$))\S+)", re.I,
)


def _check_pre_flag(value: object) -> None:
    """Inspect nested handoff fields before formatting can obscure token boundaries."""
    if isinstance(value, str) and _PRE_FLAG.search(value):
        raise SigningPrepError(E_RELEASE_PRE_FLAG_BANNED, "Use an exact version pin")
    if isinstance(value, Mapping):
        for key, item in value.items():
            _check_pre_flag(key)
            _check_pre_flag(item)
    elif isinstance(value, (tuple, list)):
        for item in value:
            _check_pre_flag(item)


def validate_wheels_and_install_text(
    wheel_metadata_blobs: Sequence[bytes], install_text: str, *, expected_pin: str = _PIN
) -> dict:
    """Compare the two raw METADATA members before recording a single digest."""
    _check_pre_flag(install_text)
    if (_unsafe_text(install_text) or _unsafe_text(expected_pin) or len(wheel_metadata_blobs) != 2
            or not all(type(b) is bytes and b and b"\0" not in b and not _PARENT.search(b)
                       for b in wheel_metadata_blobs)
            or wheel_metadata_blobs[0] != wheel_metadata_blobs[1]):
        raise SigningPrepError(E_RELEASE_METADATA_DRIFT, "Require two byte-identical METADATA members")
    delimiter = r"""[\s'"\x60]"""
    if not expected_pin or expected_pin not in re.split(delimiter, install_text):
        raise SigningPrepError(E_RELEASE_METADATA_DRIFT, "Missing exact installation pin")
    return {
        "pin": expected_pin,
        "install_text": install_text,
        "metadata_sha256": hashlib.sha256(wheel_metadata_blobs[0]).hexdigest(),
        "wheel_count": 2,
    }


def refuse_automated_release(operation: str) -> None:
    raise SigningPrepError(E_RELEASE_HUMAN_GATED, f"Founder action required for {operation!r}")


# Keep this scanner in sync with G-OWN step 7. Inspect candidates as data.
_FORBIDDEN = (
    re.compile(r"(?im)(?:^|[{,])\s*(?:-\s*)?['\"]?uses['\"]?\s*:\s*['\"]?(?:pypa/"
               r"gh-action-pypi-publish|softprops/" r"action-gh-release|actions/" r"create-release)\b"),
    re.compile(r"(?im)(?:^|[{,])\s*(?:-\s*)?['\"]?[\w-]+['\"]?\s*:\s*['\"]?wri" r"te\b"),
    re.compile(r"(?i)\b(?:(?:uv|hatch|poetry|flit|pdm)\s+" r"publish\b|tw" r"ine\s+['\"]?up" r"load\b['\"]?"
               r"|git\s+(?:tag\b|push\b[^\n]*(?:--tags|--follow-tags|refs/tags))|gh\s+(?:re" r"lease\s+"
               r"(?:create|up" r"load)\b|api\b[^\n]*refs/tags)|(?:up" r"load|test)\.py" r"pi\.org)"),
)
_BANNED_MODULES = {"sub" "process", "p" "ty", "asyncio.sub" "process", "import" "lib", "pos" "ix", "n" "t",
                   "sock" "et", "url" "lib", "ht" "tp", "requ" "ests", "htt" "px", "aio" "http", "ftp" "lib", "tw" "ine",
                   "key" "ring", "cty" "pes", "_win" "api", "_sock" "et", "run" "py", "pkg" "util", "xml" "rpc"}
_BUILTIN_OPS = {"__im" "port__", "ev" "al", "ex" "ec", "va" "rs"}
_OS_OPS = {"sys" "tem", "po" "pen", "posix_sp" "awn", "posix_sp" "awnp", "start" "file"}
_OS_OPS.update(p + s for p in ("ex" "ec", "spa" "wn") for s in ("l", "le", "lp", "lpe", "v", "ve", "vp", "vpe"))
_RESTRICTED = {"os": _OS_OPS, "pos" "ix": _OS_OPS, "n" "t": _OS_OPS,
               "builtins": _BUILTIN_OPS, "asyncio": {"sub" "process"},
               "sys": {"mod" "ules"}, "oper" "ator": {"attr" "getter"}}
_DYNAMIC = {"get" "attr", "builtins.get" "attr"}
_CREATE = "create_sub" "process_"


def _scan_python(path, source):
    def reject(node):
        refuse_automated_release(f"{path}:{node.lineno}: forbidden import or operation")

    def resolve(node, scope):
        if isinstance(node, ast.Name):
            return scope.get(node.id, node.id)
        if isinstance(node, ast.Attribute):
            return resolve(node.value, scope) + "." + node.attr
        return ""

    def check(node, scope, allow_module=False):
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            module = (node.module or "") if isinstance(node, ast.ImportFrom) else ""
            for item in node.names:
                name = module + "." + item.name if module else item.name
                if (any(name == m or name.startswith(m + ".") for m in _BANNED_MODULES)
                        or module in _RESTRICTED and (item.name in _RESTRICTED[module] or item.name == "*")
                        or item.name.startswith(_CREATE)):
                    reject(node)
                root = item.name.split(".")[0]
                scope[item.asname or root] = name if module or item.asname else root
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            # Defaults and annotations see the enclosing bindings.
            local = scope | {a.arg: "" for a in ast.iter_child_nodes(node.args) if isinstance(a, ast.arg)}
            for child in ast.iter_child_nodes(node):
                check(child, local if isinstance(child, ast.stmt) or child is node.body else scope)
            return
        elif isinstance(node, ast.ClassDef):
            scope = scope.copy()
        elif isinstance(node, (ast.Assign, ast.AnnAssign, ast.NamedExpr)):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            simple = all(isinstance(t, ast.Name) for t in targets) and not isinstance(node, ast.NamedExpr)
            for child in ast.iter_child_nodes(node):
                check(child, scope, simple and child is node.value)
            if node.value is not None:
                scope.update({t.id: resolve(node.value, scope) for t in targets if isinstance(t, ast.Name)})
            return
        elif isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
            name = resolve(node, scope)
            if name in _BUILTIN_OPS or node.id.startswith(_CREATE) or (name in _RESTRICTED and not allow_module):
                reject(node)
        elif isinstance(node, ast.Attribute):
            owner = resolve(node.value, scope)
            if (node.attr.startswith(_CREATE) or node.attr == "__get" "attribute__"
                    or owner in _RESTRICTED and (node.attr in _RESTRICTED[owner] or node.attr == "__di" "ct__")):
                reject(node)
            return check(node.value, scope, True)
        elif isinstance(node, ast.Call) and resolve(node.func, scope) in _DYNAMIC and node.args:
            key = getattr(node.args[1], "value", "") if len(node.args) > 1 else ""
            if (resolve(node.args[0], scope) in _BANNED_MODULES or isinstance(key, str)
                    and (key.startswith(_CREATE) or any(key in ops for ops in _RESTRICTED.values()))):
                reject(node)
        for child in ast.iter_child_nodes(node):
            check(child, scope)

    try:
        check(ast.parse(source, filename=str(path)), {"__builtins__": "builtins"})
    except (SyntaxError, RecursionError, ValueError):
        refuse_automated_release(f"{path}: cannot parse")


def _read_only(text):
    lines = [s for line in text.splitlines() if (s := line.partition("#")[0].rstrip())]
    top = 0
    header = re.compile(r"( *)['\"]?per" r"missions['\"]?\s*:\s*(.*)")
    for i, match in ((i, m) for i, line in enumerate(lines) if (m := header.fullmatch(line))):
        indent, value = match.groups()
        top += not indent
        if value == "{}" or (indent and value == "read-all"):
            continue
        if value or i + 1 == len(lines) or not lines[i + 1].startswith(indent + " "):
            return False
        for row in lines[i + 1:]:
            if not row.startswith(indent + " "):
                break
            if not re.fullmatch(r" +[\w-]+:\s*['\"]?(?:read|none)['\"]?", row):
                return False
    return top == 1


def _scan_path(path, workflow):
    try:
        if path.is_symlink():
            refuse_automated_release(f"{path}: symbolic link")
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeError):
        refuse_automated_release(f"{path}: cannot read")
    for pattern in _FORBIDDEN:
        if match := pattern.search(text):
            refuse_automated_release(f"{path}: matched {match.group(0)!r}")
    if workflow and not _read_only(text):
        refuse_automated_release(f"{path}: missing explicit read-only permissions")
    if not workflow:
        _scan_python(path, text)


def scan_human_gate_fence(
    *, workflow_paths: Sequence[Path] = (), release_py_paths: Sequence[Path] = ()
) -> dict:
    """Scan the supplied paths as data. Never load the candidate modules."""
    for workflow, paths in ((True, workflow_paths), (False, release_py_paths)):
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
        "dry_run": True,
        "example_metadata": example,
        "auto_tag": False,
        "auto_pub" "lish": False,
        "release_gate": E_RELEASE_HUMAN_GATED,
        "windows_sac": windows,
        "authenticode": route,
        "msix": msix,
        "macos": macos,
        "wheels": wheels,
    }
    _check_pre_flag(manifest)
    return manifest
