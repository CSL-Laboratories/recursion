#!/usr/bin/env python3
"""Build and check the pure-Python beta offline, or inspect one prebuilt archive pair.

Run python -X utf8 -B tools/check_beta_packaging.py --help for options.
Exit 0 on success, 1 for a failed check, 2 for usage or acquisition errors.
"""
from __future__ import annotations

import argparse
import base64
import configparser
import csv
import gzip
import hashlib
import importlib.util
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import tomllib
import zipfile
from email import policy
from email.parser import BytesParser
from pathlib import Path
from typing import NamedTuple

REPO = Path(__file__).resolve().parent.parent
URL = "https://github.com/CSL-Laboratories/recursion"
SCRIPTS = {
    "recursion": "recursion_core._entrypoints:main",
    "recursiond": "recursion_core._entrypoints:main",
    "recursion-control": "recursion_core.control.__main__:main",
}
LEGAL = ("LICENSE", "NOTICE")
PRIVATE = re.compile(
    r"[a-z]:[\\/]Users[\\/]|/(?:Users|home)/[a-z0-9._-]+/|"
    r"@(?:(?:gmail|yahoo|hotmail|outlook|icloud|protonmail)\.com|proton\.me)\b", re.I,
)
SECRET = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----|ghp_|github_pat_|sk-ant-|AKIA[0-9A-Z]{16}")
IMPORT = "import sys, recursion_core; assert 'ctypes' not in sys.modules; print(recursion_core.__version__)"


def _load_tool(name):
    path = Path(__file__).with_name(name + ".py")
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


REACH = _load_tool("check_wheel_reachability")
SCOPE = _load_tool("check_public_scope") if Path(__file__).with_name("check_public_scope.py").is_file() else None


class Archives(NamedTuple):
    builder: str
    wheel: Path
    sdist: Path


def _require(condition, message):
    if not condition:
        raise ValueError(message)


def _patterns(backend, key):
    return tuple(REACH._compile_glob(glob) for glob in backend[key])


def _stem(project):
    return project["name"].replace("-", "_") + "-" + project["version"]


def _metadata(repo, project):
    lines = [
        "Metadata-Version: 2.4",
        "Name: " + project["name"],
        "Version: " + project["version"],
        "Summary: " + project["description"],
        "Author: " + ", ".join(a["name"] for a in project["authors"]),
        "License-Expression: " + project["license"],
    ]
    lines.extend("License-File: " + name for name in project["license-files"])
    lines.extend("Classifier: " + item for item in project["classifiers"])
    lines.append("Requires-Python: " + project["requires-python"])
    lines.extend(f"Project-URL: {label}, {url}" for label, url in project["urls"].items())
    lines.extend("Requires-Dist: " + dep for dep in project["dependencies"])
    for extra, deps in project["optional-dependencies"].items():
        lines.append("Provides-Extra: " + extra)
        lines.extend(f"Requires-Dist: {dep} ; extra == '{extra}'" for dep in deps)
    lines.append("Description-Content-Type: text/markdown")
    body = (repo / project["readme"]).read_text(encoding="utf-8")
    return ("\n".join(lines) + "\n\n" + body).encode("utf-8")


def _write_sdist(path, stem, files):
    # Suppress both the host timestamp and the optional filename in the gzip header.
    with path.open("wb") as raw, gzip.GzipFile(filename="", fileobj=raw, mode="wb", mtime=0) as gz:
        with tarfile.open(fileobj=gz, mode="w") as archive:
            for name, data in sorted(files.items()):
                member = tarfile.TarInfo(f"{stem}/{name}")
                member.size = len(data)
                member.mtime = member.uid = member.gid = 0
                archive.addfile(member, io.BytesIO(data))


def _write_wheel(path, info, files):
    record = io.StringIO(newline="")
    writer = csv.writer(record, lineterminator="\n")
    for name, data in sorted(files.items()):
        digest = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode("ascii")
        writer.writerow((name, "sha256=" + digest, len(data)))
    writer.writerow((info + "/RECORD", "", ""))
    files[info + "/RECORD"] = record.getvalue().encode("utf-8")
    with zipfile.ZipFile(path, "w") as wheel:
        for name, data in sorted(files.items()):
            entry = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
            entry.create_system = 3
            entry.external_attr = 0o100644 << 16
            wheel.writestr(entry, data, compress_type=zipfile.ZIP_DEFLATED)


def build_stdlib(repo: Path, dist: Path, config: dict) -> None:
    """Reproduce this project's pure-Python layout without importing the package or backend."""
    project = config["project"]
    backend = config["tool"]["uv"]["build-backend"]
    root = repo / backend["module-root"]
    stem = _stem(project)
    info = stem + ".dist-info"
    metadata = _metadata(repo, project)
    scripts = sorted(project["scripts"].items())
    entries = "[console_scripts]\n" + "".join(f"{name} = {target}\n" for name, target in scripts)
    wheel = {
        info + "/METADATA": metadata,
        info + "/entry_points.txt": entries.encode("utf-8"),
        info + "/WHEEL": (b"Wheel-Version: 1.0\nGenerator: stdlib-fallback\n"
                          b"Root-Is-Purelib: true\nTag: py3-none-any\n"),
    }
    for name in project["license-files"]:
        wheel[info + "/licenses/" + name] = (repo / name).read_bytes()
    source = {"PKG-INFO": metadata}
    for name in ("pyproject.toml", project["readme"], *backend["source-include"]):
        source[name] = (repo / name).read_bytes()
    source_exclude = _patterns(backend, "source-exclude")
    wheel_exclude = _patterns(backend, "wheel-exclude")
    package = root / backend["module-name"]
    _require(package.is_dir(), "missing module directory")
    for folder, dirs, names in os.walk(package):
        dirs[:] = [d for d in dirs if d != "__pycache__"]
        for name in names:
            if name.endswith((".pyc", ".pyo")):
                continue
            path = Path(folder) / name
            src = path.relative_to(repo).as_posix()
            rel = path.relative_to(root).as_posix()
            if not REACH.is_excluded(src, source_exclude):
                source[src] = path.read_bytes()
            if not name.endswith(".sh") and not REACH.is_excluded(rel, wheel_exclude):
                wheel[rel] = source[src] if src in source else path.read_bytes()
    dist.mkdir(parents=True, exist_ok=True)
    _write_sdist(dist / (stem + ".tar.gz"), stem, source)
    _write_wheel(dist / (stem + "-py3-none-any.whl"), info, wheel)


def _locate(dist, builder):
    def one(suffix):
        glob = "csl_recursion-*" + suffix
        paths = [p for p in dist.glob(glob) if p.is_file()]
        _require(len(paths) == 1, f"expected exactly one {glob}, found {len(paths)}")
        return paths[0]

    return Archives(builder, one(".whl"), one(".tar.gz"))


def _version(value):
    return tuple(map(int, value.split(".")))


def _compatible_uv(uv, config):
    constraint, = config["build-system"]["requires"]
    bounds = re.fullmatch(r"uv_build>=([0-9.]+),<([0-9.]+)", constraint)
    _require(bounds, "expected a bounded uv_build requirement")
    if not uv:
        return False
    try:
        result = subprocess.run([uv, "--version"], capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.TimeoutExpired):
        return False
    match = re.match(r"uv (\d+\.\d+\.\d+)(?:\s|$)", result.stdout)
    return bool(result.returncode == 0 and match and
                _version(bounds[1]) <= _version(match[1]) < _version(bounds[2]))


def _acquire(repo, config, tmp, dist_dir, uv, require_uv):
    if dist_dir is not None:
        return _locate(Path(dist_dir).resolve(), "prebuilt")
    dist = tmp / "dist"
    uv = uv or os.environ.get("RECURSION_PACKAGING_UV") or shutil.which("uv")
    if uv:
        uv = shutil.which(uv) or str(Path(uv).resolve())
    if _compatible_uv(uv, config):
        result = subprocess.run(
            [uv, "build", "--offline", "--no-config", "--out-dir", dist], cwd=repo,
            env=dict(os.environ, UV_CACHE_DIR=str(tmp / "uv-cache"), UV_NO_CONFIG="1"),
            capture_output=True, text=True, errors="replace", timeout=120,
        )
        _require(result.returncode == 0, "offline uv build failed: " + result.stderr[-1000:])
        return _locate(dist, "uv")
    _require(not require_uv, "no compatible uv executable for " + config["build-system"]["requires"][0])
    build_stdlib(repo, dist, config)
    return _locate(dist, "stdlib-fallback")


def _tar_bytes(archive, name):
    member = archive.getmember(name)
    _require(member.isfile(), f"expected regular file {name}")
    with archive.extractfile(member) as data:
        return data.read()


def metadata_parity(archives, project):
    stem = _stem(project)
    _require(archives.wheel.name == stem + "-py3-none-any.whl" and archives.sdist.name == stem + ".tar.gz",
             "archive names disagree with the pure-Python distribution name or version")
    with zipfile.ZipFile(archives.wheel) as wheel, tarfile.open(archives.sdist, "r:gz") as source:
        raw = wheel.read(stem + ".dist-info/METADATA")
        _require(raw == _tar_bytes(source, stem + "/PKG-INFO"), "METADATA and PKG-INFO differ")
    text = raw.decode("utf-8")
    headers = BytesParser(policy=policy.default).parsebytes(raw, headersonly=True)
    _require(not headers.defects, "invalid metadata headers")
    _require(project["name"] == "csl-recursion" and project["requires-python"] == ">=3.12",
             "unexpected project name or Python requirement")
    for key, value in (("Name", project["name"]), ("Version", project["version"]),
                       ("Requires-Python", project["requires-python"]), ("License-Expression", "Apache-2.0")):
        _require(headers.get_all(key) == [value], f"invalid {key}")
    _require(set(LEGAL) <= set(headers.get_all("License-File", [])), "missing License-File")
    _require(headers.get("Summary", "").strip(), "missing Summary")
    _require("Development Status :: 4 - Beta" in headers.get_all("Classifier", []), "missing beta classifier")
    urls = [s.partition(",")[2].strip() for s in headers.get_all("Project-URL", [])]
    _require(URL in urls, "missing repository Project-URL")
    _require(project["dependencies"] == [], "project has runtime dependencies")
    for dep in headers.get_all("Requires-Dist", []):
        _require(re.fullmatch(r"""[^;]+;\s*extra\s*==\s*(['"])[\w.-]+\1\s*""", dep),
                 "Requires-Dist must be gated by an extra")
    _require("Author-email" not in headers and "Maintainer-email" not in headers, "email header in metadata")
    # Check both raw bytes decoded as UTF-8 and any encoded/folded header values.
    text += "\n" + "\n".join(str(v) for v in headers.values())
    _require(not PRIVATE.search(text), "private path or email in metadata")
    _require(not SECRET.search(text), "credential marker in metadata")
    _require(SCOPE is None or not SCOPE.PATTERN.search(text), "public scope violation in metadata")


# These runtime detectors contain literal prefix strings. Match only their exact declarations
# once in the corresponding module, leaving any additional occurrence visible to the scan.
_PREFIX_DECLARATIONS = {
    "recursion_core/child_env/egress_broker.py": '_SUBSCRIPTION_MARKS = ("sk-ant-oat",)',
    "recursion_core/routes/prompt_cache_plan.py": 'SUBSCRIPTION_MARKS = ("sk-ant-oat", "oauth")',
    "recursion_core/subscription_routes/policy.py": '_OAUTH_PREFIXES = ("sk-ant-oat",)',
    "recursion_core/setup/value_rule.py":
        '    "sk-", "sk_", "pk_", "rk_", "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_",',
}


def _has_secret(name, data):
    text = SCOPE.decode(data) if SCOPE else data.decode("utf-8", "replace")
    if name in _PREFIX_DECLARATIONS:
        declaration = "\n" + _PREFIX_DECLARATIONS[name] + "\n"
        text = text.replace("\r\n", "\n").replace(declaration, "\n", 1)
    return SECRET.search(text)


def _excluded(name, patterns):
    parts = name.lower().split("/")
    base = parts[-1]
    return (any(p in {"tests", "fixtures", "__pycache__", ".env", "id_rsa", "id_ed25519"}
                or p.startswith(("evidence_", ".env.")) for p in parts)
            or base in {"b6_evidence.py", "requirements.txt"}
            or base.startswith("test_") and base.endswith(".py")
            or base.endswith(("_test.py", "_tests.py", ".test.py", ".pyc", ".pyo", ".md", ".env", ".pem", ".key"))
            or REACH.is_excluded(name, patterns))


def _check_wheel(wheel, repo, config, info):
    names = wheel.namelist()
    _require(len(names) == len(set(names)), "duplicate wheel member")
    _require({n.split("/")[0] for n in names} == {"recursion_core", info}, "unexpected wheel top level")
    patterns = _patterns(config["tool"]["uv"]["build-backend"], "wheel-exclude")
    for name in names:
        rel = name.removesuffix("/")
        _require("\\" not in name and not {"", ".", ".."}.intersection(rel.split("/")), "invalid wheel path")
        _require(not _excluded(rel, patterns), f"excluded wheel member: {name}")
        _require(not _has_secret(name, wheel.read(name)), f"credential marker in wheel member: {name}")

    parser = configparser.ConfigParser(interpolation=None)
    parser.optionxform = str
    parser.read_string(wheel.read(info + "/entry_points.txt").decode("utf-8"))
    scripts = dict(parser["console_scripts"])
    _require(scripts == config["project"]["scripts"] == SCRIPTS, "incorrect console_scripts")
    for name in LEGAL:
        expected = (repo / name).read_bytes()
        for prefix in ("recursion_core/", info + "/licenses/"):
            _require(wheel.read(prefix + name) == expected, f"wheel {prefix}{name} differs from repo")


def _check_sdist(source, repo, config, stem):
    patterns = _patterns(config["tool"]["uv"]["build-backend"], "source-exclude")
    files = set()
    for member in source:
        top, _, rel = member.name.partition("/")
        _require(top == stem and "\\" not in rel and ".." not in rel.split("/"), "invalid sdist path")
        if rel.startswith("core/"):
            _require(not _excluded(rel, patterns), f"excluded sdist member: {rel}")
        if member.isfile():
            _require(rel not in files, f"duplicate sdist member: {rel}")
            files.add(rel)
    missing = {"pyproject.toml", "README.md", "PKG-INFO", *LEGAL} - files
    _require(not missing, f"missing sdist files: {sorted(missing)}")
    for name in LEGAL:
        _require(_tar_bytes(source, stem + "/" + name) == (repo / name).read_bytes(),
                 f"sdist {name} differs from repo")


def wheel_contents_and_reachability(archives, repo, config):
    stem = _stem(config["project"])
    with zipfile.ZipFile(archives.wheel) as wheel, tarfile.open(archives.sdist, "r:gz") as source:
        _check_wheel(wheel, repo, config, stem + ".dist-info")
        _check_sdist(source, repo, config, stem)
        modules = {name for name in wheel.namelist() if name.endswith(".py")}
    report = REACH.scan_repo(str(repo))
    _require(report.ok, f"wheel reachability failed: {report.as_dict()}")
    _require(modules == set(report.reachable), "wheel modules differ from reachable repo modules")
    return {"reachable_count": len(modules)}


_GUARD = r'''
import socket

_connect = socket.socket.connect
_connect_ex = socket.socket.connect_ex
_create_connection = socket.create_connection
_sendto = socket.socket.sendto


def _check(method, address, sock=None):
    if isinstance(address, tuple) and address and address[0] in ("127.0.0.1", "::1", "localhost"):
        return
    if (sock is not None and sock.family == getattr(socket, "AF_UNIX", None)
            and isinstance(address, (str, bytes))):
        return
    with open(LOG, "a", encoding="ascii") as handle:
        handle.write(method + " " + ascii(address) + "\n")
    raise RuntimeError("blocked outbound " + method)


def connect(self, address):
    _check("connect", address, self)
    return _connect(self, address)


def connect_ex(self, address):
    _check("connect_ex", address, self)
    return _connect_ex(self, address)


def create_connection(address, *args, **kwargs):
    _check("create_connection", address)
    return _create_connection(address, *args, **kwargs)


def sendto(self, data, *args):
    _check("sendto", args[-1], self)
    return _sendto(self, data, *args)


socket.socket.connect = connect
socket.socket.connect_ex = connect_ex
socket.create_connection = create_connection
socket.socket.sendto = sendto
with open(LOADED, "w", encoding="ascii") as handle:
    handle.write("ready\n")
'''


def write_network_guard(guard_dir, log_path):
    """Write a PYTHONPATH startup hook. A separate marker proves the hook ran."""
    guard = Path(guard_dir).resolve()
    guard.mkdir(parents=True, exist_ok=True)
    log = Path(log_path).resolve()
    log.touch()
    loaded = guard / "loaded"
    paths = f"LOG = {ascii(str(log))}\nLOADED = {ascii(str(loaded))}\n"
    (guard / "sitecustomize.py").write_text(paths + _GUARD, encoding="ascii", newline="\n")
    return loaded


def _clean_env():
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith(("PYTHON", "PIP_"))}
    env["PIP_CONFIG_FILE"] = os.devnull
    return env


def _run(argv, cwd, env, *, check=True):
    result = subprocess.run(argv, cwd=cwd, env=env, capture_output=True, text=True, errors="replace", timeout=90)
    if check and result.returncode:
        raise ValueError(f"{Path(argv[0]).name} {argv[1]} exited {result.returncode}: {result.stderr[-800:]}")
    return result


def _executable(tmp, name):
    if os.name == "nt":
        return tmp / "venv" / "Scripts" / (name + ".exe")
    return tmp / "venv" / "bin" / name


def _install(wheel, tmp, cwd, env):
    venv = [sys.executable, "-m", "venv"]
    install = ["--no-deps", "--no-index", "--no-cache-dir", "-q", wheel]
    python = _executable(tmp, "python")
    created = _run([*venv, "--without-pip", tmp / "venv"], cwd, env, check=False)
    if created.returncode == 0:
        fast = _run([sys.executable, "-m", "pip", "install", "--python", python, *install],
                    cwd, env, check=False)
        if fast.returncode == 0:
            return
    _run([*venv, tmp / "venv"], cwd, env)
    _run([python, "-m", "pip", "install", *install], cwd, env)


def isolated_venv_smoke(wheel, tmp, cwd, version):
    env = _clean_env()
    _install(wheel, tmp, cwd, env)
    for name in SCRIPTS:
        script = _executable(tmp, name)
        _require(script.is_file() and os.access(script, os.X_OK), f"missing executable: {name}")
        help_text = _run([script, "--help"], cwd, env).stdout
        if name == "recursion-control":
            _require("usage: recursion-control" in help_text, "unexpected control help")
        else:
            _require("install" in help_text and "serve" in help_text, f"unexpected {name} help")
            answer = _run([script, "--version"], cwd, env)
            _require((answer.stdout, answer.stderr) == (version + "\n", ""), f"unexpected {name} version")
    python = _executable(tmp, "python")
    answer = _run([python, "-I", "-c", IMPORT], cwd, env)
    _require(answer.stdout == version + "\n", "unexpected installed package version")
    absent = _run([python, "-I", "-c", "import recursion_core.setup.tests"], cwd, env, check=False)
    _require(absent.returncode != 0 and "ModuleNotFoundError" in absent.stderr, "tests import did not fail as expected")


def zero_outbound_network(tmp, cwd, version):
    guard, log = tmp / "guard", tmp / "blocked.log"
    loaded = write_network_guard(guard, log)
    env = dict(_clean_env(), PYTHONPATH=str(guard))
    python = _executable(tmp, "python")
    alias = _executable(tmp, "recursion")
    probes = [
        ([python, "-B", "-c", IMPORT], version + "\n"),
        ([python, "-B", "-c", "import sys, recursion_core._entrypoints; assert 'ctypes' not in sys.modules"], ""),
        ([alias, "--help"], None),
        ([_executable(tmp, "recursiond"), "--help"], None),
        ([alias, "--version"], version + "\n"),
        ([python, "-B", "-m", "recursion_core._entrypoints", "--help"], None),
    ]
    for number, (argv, expected) in enumerate(probes, 1):
        loaded.unlink(missing_ok=True)
        answer = _run(argv, cwd, env, check=False)
        _require(loaded.is_file(), f"network guard did not start for probe {number}")
        _require(log.stat().st_size == 0, f"outbound attempt in probe {number}")
        _require(answer.returncode == 0, f"network probe {number} failed: {answer.stderr[-800:]}")
        _require(expected is None or answer.stdout == expected, f"unexpected output from network probe {number}")
    return {"probes": len(probes), "blocked_attempts": 0}


def _check(function, *args):
    try:
        return {"ok": True, **(function(*args) or {})}
    except (OSError, KeyError, ValueError, RuntimeError, EOFError, configparser.Error,
            tarfile.TarError, zipfile.BadZipFile, subprocess.SubprocessError) as exc:
        return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}


def run_checks(repo_dir=REPO, dist_dir=None, uv=None, require_uv=False):
    """Return a JSON-ready report. Acquisition errors propagate separately from check failures."""
    repo = Path(repo_dir).resolve()
    with (repo / "pyproject.toml").open("rb") as handle:
        config = tomllib.load(handle)
    project = config["project"]
    with tempfile.TemporaryDirectory(prefix="beta-") as directory:
        tmp = Path(directory).resolve()
        archives = _acquire(repo, config, tmp, dist_dir, uv, require_uv)
        checks = {
            "metadata_parity": _check(metadata_parity, archives, project),
            "wheel_contents_and_reachability": _check(wheel_contents_and_reachability, archives, repo, config),
        }
        # Never install an artifact that failed static checks.
        cwd = tmp / "empty"
        cwd.mkdir()
        if all(item["ok"] for item in checks.values()):
            smoke = _check(isolated_venv_smoke, archives.wheel, tmp, cwd, project["version"])
        else:
            smoke = {"ok": False, "skipped": "archive validation failed"}
        checks["isolated_venv_smoke"] = smoke
        if smoke["ok"]:
            network = _check(zero_outbound_network, tmp, cwd, project["version"])
        else:
            network = {"ok": False, "skipped": "isolated environment unavailable"}
        checks["zero_outbound_network"] = network
        return {"ok": all(item["ok"] for item in checks.values()), "builder": archives.builder,
                "version": project["version"], "checks": checks}


def main(argv=None):
    parser = argparse.ArgumentParser(description="Check the pure-Python beta distribution offline.")
    parser.add_argument("--repo", default=REPO, type=Path, metavar="DIR")
    parser.add_argument("--dist-dir", type=Path, metavar="DIR", help="use prebuilt archives")
    parser.add_argument("--uv", metavar="PATH")
    parser.add_argument("--require-uv", action="store_true", help="disable the stdlib fallback")
    parser.add_argument("--json", action="store_true", dest="as_json")
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return 0 if exc.code == 0 else 2
    try:
        report = run_checks(args.repo, args.dist_dir, args.uv, args.require_uv)
    except (OSError, KeyError, ValueError, TypeError, subprocess.SubprocessError) as exc:
        message = f"{type(exc).__name__}: {exc}"
        if args.as_json:
            print(json.dumps({"ok": False, "error": message}))
        else:
            print(f"error: {message}", file=sys.stderr)
        return 2
    if args.as_json:
        print(json.dumps(report, sort_keys=True, separators=(",", ":")))
    else:
        print(f"Beta packaging {'PASS' if report['ok'] else 'FAIL'} ({report['builder']})")
        for name, result in report["checks"].items():
            detail = result.get("error") or result.get("skipped", "")
            print(f"  {name}: {'PASS' if result['ok'] else 'FAIL'} {detail}".rstrip())
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
