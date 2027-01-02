#!/usr/bin/env python3
"""Build and check the pure-Python beta offline, or inspect one prebuilt archive pair.

Run python -X utf8 -B tools/check_beta_packaging.py --help for options.
Exit 0 on success, 1 for a failed check, 2 for usage or acquisition errors.

The guard observes CPython socket audit events. Localhost depends on the host
resolver, and non-Python child binaries are outside Python audit hooks.
"""
from __future__ import annotations

import argparse, base64, configparser, copy, csv, gzip, hashlib, importlib.util, io, json, os, re
import shutil, stat, subprocess, sys, tarfile, tempfile, threading, tomllib, zipfile, zlib
from collections import OrderedDict
from concurrent.futures import ThreadPoolExecutor
from email import policy
from email.parser import BytesParser
from functools import lru_cache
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
MAX_MEMBER, MAX_ARCHIVE = 16 << 20, 128 << 20  # Unpacked bytes. The real archives hold under 8 MiB.
PRIVATE = re.compile(
    r"[a-z]:[\\/]+Users[\\/]|/(?:Users|home)/[a-z0-9._-]+/|"
    r"@(?:(?:gmail|yahoo|hotmail|outlook|icloud|protonmail)\.com|proton\.me)\b", re.I,
)
SECRET = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----|gh[pousr]_|github_pat_|sk-ant-|sk-proj-|"
    r"glpat-|xox[abeoprs]-|AIza|AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}"
)
BINARY = (".so", ".pyd", ".dll", ".dylib", ".exe", ".bin", ".o", ".a", ".lib", ".class", ".jar", ".wasm")
COLD = "assert 'socket' not in sys.modules and 'ctypes' not in sys.modules"
IMPORT = f"import sys, recursion_core; {COLD}; print(recursion_core.__version__)"
_SCAN_CACHE, _SCAN_LOCK = OrderedDict(), threading.Lock()


def _load_tool(name):
    path = Path(__file__).with_name(name + ".py")
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


REACH = _load_tool("check_wheel_reachability")
SCOPE = _load_tool("check_public_scope")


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
    with path.open("wb") as raw, gzip.GzipFile(filename="", fileobj=raw, mode="wb", mtime=0, compresslevel=3) as gz:
        with tarfile.open(fileobj=gz, mode="w") as archive:
            for name, data in sorted(files.items()):
                member = tarfile.TarInfo(f"{stem}/{name}")
                member.size = len(data)
                member.mtime = member.uid = member.gid = 0
                archive.addfile(member, io.BytesIO(data))


def _digest(data):
    return "sha256=" + base64.urlsafe_b64encode(hashlib.sha256(data).digest()).decode("ascii").rstrip("=")


def _record(info, files):
    record = io.StringIO(newline="")
    writer = csv.writer(record, lineterminator="\n")
    for name, data in sorted(files.items()):
        writer.writerow((name, _digest(data), len(data)))
    writer.writerow((info + "/RECORD", "", ""))
    return record.getvalue().encode("utf-8")


def _write_wheel(path, info, files):
    files[info + "/RECORD"] = _record(info, files)
    with zipfile.ZipFile(path, "w") as wheel:
        for name, data in sorted(files.items()):
            entry = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
            entry.create_system = 3
            entry.external_attr = 0o100644 << 16
            wheel.writestr(entry, data, compress_type=zipfile.ZIP_DEFLATED, compresslevel=3)


# Cache only the pure glob decision. Each walk still sees added and removed files.
_matches_exclusion = lru_cache(maxsize=4096)(REACH.is_excluded)


def _expected_source_files(repo, backend, *, wheel=False):
    def onerror(error):
        raise error

    root = repo / backend["module-root"]
    package = root / backend["module-name"]
    _require(package.is_dir(), "missing module directory")
    patterns = _patterns(backend, "wheel-exclude" if wheel else "source-exclude")
    skip = (".pyc", ".pyo", ".sh") if wheel else (".pyc", ".pyo")
    files = set()
    for folder, dirs, names in os.walk(package, onerror=onerror):
        dirs[:] = [d for d in dirs if d != "__pycache__"]
        prefix = Path(folder).relative_to(root if wheel else repo).as_posix() + "/"
        for name in names:
            if not name.endswith(skip) and not _matches_exclusion(prefix + name, patterns):
                files.add(prefix + name)
    return files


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
    for name in _expected_source_files(repo, backend):
        source[name] = (repo / name).read_bytes()
    for name in _expected_source_files(repo, backend, wheel=True):
        src = backend["module-root"] + "/" + name
        wheel[name] = source[src] if src in source else (root / name).read_bytes()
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


def _scan_sources(repo, config):
    # Overlap checkout checks with uv.
    report = REACH.scan_repo(str(repo))
    for name in _expected_source_files(repo, config["tool"]["uv"]["build-backend"]):
        _scan(name.removeprefix("core/"), (repo / name).read_bytes())
    return report


def _acquire(repo, config, tmp, dist_dir, uv, require_uv):
    incompatible = "no compatible uv executable for " + config["build-system"]["requires"][0]
    if dist_dir is not None:
        _require(not require_uv, "--dist-dir cannot be combined with --require-uv")
        _require(uv is None or _compatible_uv(uv, config), incompatible)
        return _locate(Path(dist_dir).resolve(), "prebuilt"), None
    dist = tmp / "dist"
    explicit = uv is not None
    if not explicit:
        uv = os.environ.get("RECURSION_PACKAGING_UV") or shutil.which("uv")
    if uv:
        uv = shutil.which(uv) or str(Path(uv).resolve())
    if _compatible_uv(uv, config):
        with ThreadPoolExecutor(max_workers=1) as pool:
            reach = pool.submit(_scan_sources, repo, config)
            result = subprocess.run(
                [uv, "build", "--offline", "--no-config", "--out-dir", dist], cwd=repo,
                env=dict(os.environ, UV_CACHE_DIR=str(tmp / "uv-cache"), UV_NO_CONFIG="1"),
                capture_output=True, text=True, errors="replace", timeout=120,
            )
        _require(result.returncode == 0, "offline uv build failed: " + result.stderr[-1000:])
        return _locate(dist, "uv"), reach
    _require(not (require_uv or explicit), incompatible)
    build_stdlib(repo, dist, config)
    return _locate(dist, "stdlib-fallback"), None


def _bounded(entry):
    """Refuse a wheel member before it is unpacked if it is too large or needs an optional codec."""
    _require(entry.compress_type in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED),
             f"unsupported wheel compression: {entry.filename}")
    _require(entry.file_size <= MAX_MEMBER, f"oversized wheel member: {entry.filename}")
    return entry


def _open_sdist(path):
    with gzip.open(path) as stream:
        data = stream.read(MAX_ARCHIVE + 1)
    _require(len(data) <= MAX_ARCHIVE, "oversized sdist")
    return tarfile.open(fileobj=io.BytesIO(data), mode="r:")


def _tar_bytes(archive, name):
    member = archive.getmember(name)
    _require(member.isfile() and member.size <= MAX_MEMBER, f"expected bounded regular file {name}")
    with archive.extractfile(member) as data:
        return data.read()


def _requirement(value):
    value = re.sub(r"\s*;\s*", "; ", value)
    return re.sub(r"""extra\s*==\s*(['"])([\w.-]+)\1$""", r"extra == '\2'", value)


def metadata_parity(archives, project, repo):
    stem = _stem(project)
    _require(archives.wheel.name == stem + "-py3-none-any.whl" and archives.sdist.name == stem + ".tar.gz",
             "archive names disagree with the pure-Python distribution name or version")
    with zipfile.ZipFile(archives.wheel) as wheel, _open_sdist(archives.sdist) as source:
        raw = wheel.read(_bounded(wheel.getinfo(stem + ".dist-info/METADATA")))
        _require(raw == _tar_bytes(source, stem + "/PKG-INFO"), "METADATA and PKG-INFO differ")
    head, separator, body = raw.replace(b"\r\n", b"\n").partition(b"\n\n")
    _require(separator and all(line.strip() for line in head.split(b"\n")), "invalid metadata headers")
    headers = BytesParser(policy=policy.default).parsebytes(head, headersonly=True)
    _require(not headers.defects and headers.get_unixfrom() is None and not headers.get_payload(),
             "invalid metadata headers")
    _require("Author-email" not in headers and "Maintainer-email" not in headers, "email header in metadata")
    # Scan the original text and decoded values, including encoded or folded headers.
    _scan("metadata", raw + b"\n" + "\n".join(headers.values()).encode("utf-8"))
    readme = project["readme"]
    _require(body == (repo / readme).read_bytes().replace(b"\r\n", b"\n"), "README body differs")
    _require(project["name"] == "csl-recursion" and project["requires-python"] == ">=3.12",
             "unexpected project name or Python requirement")
    _require(project["description"].strip(), "missing Summary")
    _require(project["license"] == "Apache-2.0" and set(LEGAL) <= set(project["license-files"]),
             "invalid license or missing License-File")
    classifiers = project["classifiers"]
    _require("Development Status :: 4 - Beta" in classifiers and
             not any(c.startswith("License ::") for c in classifiers), "invalid classifiers")
    _require(project["dependencies"] == [], "project has runtime dependencies")
    extras = project["optional-dependencies"]
    expected = {
        "Metadata-Version": ["2.4"], "Name": [project["name"]], "Version": [project["version"]],
        "Summary": [project["description"]], "Author": [", ".join(a["name"] for a in project["authors"])],
        "License-Expression": [project["license"]], "License-File": project["license-files"],
        "Classifier": classifiers, "Requires-Python": [project["requires-python"]],
        "Provides-Extra": list(extras),
    }
    if readme.endswith(".md"):
        expected["Description-Content-Type"] = ["text/markdown"]
    allowed = {key.lower() for key in expected} | {"project-url", "requires-dist"}
    _require({key.lower() for key in headers} <= allowed, "unexpected metadata header")
    for key, values in expected.items():
        _require(sorted(headers.get_all(key, [])) == sorted(values), f"invalid {key}")
    pairs = [tuple(map(str.strip, value.partition(",")[::2])) for value in headers.get_all("Project-URL", [])]
    _require(sorted(pairs) == sorted(project["urls"].items()) and URL in dict(pairs).values(), "invalid Project-URL")
    deps = project["dependencies"] + [f"{dep}; extra == '{k}'" for k, items in extras.items() for dep in items]
    _require(sorted(map(_requirement, headers.get_all("Requires-Dist", []))) == sorted(map(_requirement, deps)),
             "invalid Requires-Dist")


def native_companion_metadata(repo, project):
    """Compare the optional Rust companion's sources with the root project. Cargo spells 0.1.0b1 as 0.1.0-beta.1."""
    native, cargo = (tomllib.loads((repo / "native" / name).read_text(encoding="utf-8"))
                     for name in ("pyproject.toml", "Cargo.toml"))
    companion, version, found = native["project"], project["version"], native["project"]["classifiers"]
    semver = re.sub(r"(a|b|rc)(\d+)$", lambda m: f"-{dict(a='alpha', b='beta', rc='rc')[m[1]]}.{m[2]}", version)
    shared = {c for c in project["classifiers"] if c.startswith("Operating System ::") or "Free Threading ::" in c}
    for field, ok in (
        ("companion name", companion["name"] == project["name"] + "-native"),
        ("companion version", companion["version"] == version and cargo["workspace"]["package"]["version"] == semver),
        ("companion license", companion["license"] == project["license"] == "Apache-2.0"),
        ("companion dependencies", companion["dependencies"] == []),
        ("companion classifiers", len(shared) == 4 and shared <= set(found) and "License ::" not in str(found)),
        ("console scripts", project["scripts"] == SCRIPTS),
    ):
        _require(ok, f"{field} mismatch between native/, the root project and the beta policy")
    return {"version": version}


# These runtime detectors contain literal prefix strings. Match only their exact declarations
# once in the corresponding module, leaving any additional occurrence visible to the scan.
_PREFIX_DECLARATIONS = {
    "recursion_core/child_env/egress_broker.py": '_SUBSCRIPTION_MARKS = ("sk-ant-oat",)',
    "recursion_core/routes/prompt_cache_plan.py": 'SUBSCRIPTION_MARKS = ("sk-ant-oat", "oauth")',
    "recursion_core/subscription_routes/policy.py": '_OAUTH_PREFIXES = ("sk-ant-oat",)',
    "recursion_core/setup/value_rule.py":
        '    "sk-", "sk_", "pk_", "rk_", "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_",\n'
        '    "glpat-", "xoxa-", "xoxb-", "xoxp-", "xoxs-", "aiza", "hf_", "npm_",',
}


def _has_secret(name, data):
    text = SCOPE.decode(data) if isinstance(data, bytes) else data
    name = name.removeprefix("core/")
    if name in _PREFIX_DECLARATIONS:
        declaration = "\n" + _PREFIX_DECLARATIONS[name] + "\n"
        text = text.replace("\r\n", "\n").replace(declaration, "\n", 1)
    return SECRET.search(text)


def _scan(name, data):
    key = (name, hashlib.sha256(data).digest())
    with _SCAN_LOCK:
        if key in _SCAN_CACHE:
            return _SCAN_CACHE.move_to_end(key)
    text = SCOPE.decode(data)
    _require(not _has_secret(name, text), f"credential marker in {name}")
    _require(not PRIVATE.search(text), f"private path or email in {name}")
    _require(not SCOPE.PATTERN.search(text), f"public scope violation in {name}")
    with _SCAN_LOCK:
        _SCAN_CACHE[key] = None
        if len(_SCAN_CACHE) > 512: _SCAN_CACHE.popitem(last=False)


@lru_cache(maxsize=1024)
def _excluded(name, patterns):
    parts = name.lower().split("/")
    base = parts[-1]
    return (any(p in {"tests", "fixtures", "__pycache__", ".env", "id_rsa", "id_ed25519"}
                or p.startswith(("evidence_", ".env.")) for p in parts)
            or base in {"b6_evidence.py", "requirements.txt"}
            or base.startswith("test_") and base.endswith(".py")
            or base.endswith(("_test.py", "_tests.py", ".test.py", ".pyc", ".pyo", ".md", ".env", ".pem", ".key"))
            or REACH.is_excluded(name, patterns))


def _valid_path(name):
    return "\\" not in name and not {"", ".", ".."}.intersection(name.split("/"))


def _check_record(files, record):
    seen = set()
    for row in csv.reader(io.StringIO(files[record].decode("utf-8"), newline=""), strict=True):
        _require(len(row) == 3, "invalid RECORD row")
        name, digest, size = row
        _require(name not in seen and name in files, f"duplicate or unknown RECORD path: {name}")
        seen.add(name)
        expected = ("", "") if name == record else (_digest(files[name]), str(len(files[name])))
        _require((digest, size) == expected, f"invalid RECORD digest or size: {name}")
    _require(seen == set(files), "incomplete RECORD")


def _check_wheel(wheel, repo, config, info):
    backend = config["tool"]["uv"]["build-backend"]
    patterns = _patterns(backend, "wheel-exclude")
    prefix = info + "/"
    files, seen = {}, set()
    _require(sum(entry.file_size for entry in wheel.infolist()) <= MAX_ARCHIVE, "oversized wheel")
    for entry in map(_bounded, wheel.infolist()):
        # On Windows zipfile converts backslashes to slashes in filename.
        name = entry.orig_filename
        rel = name.removesuffix("/")
        _require(name == entry.filename and _valid_path(rel), "invalid wheel path")
        kind = stat.S_IFMT(entry.external_attr >> 16)
        _require(not kind or kind == (stat.S_IFDIR if entry.is_dir() else stat.S_IFREG),
                 f"unsafe wheel member type: {name}")
        _require(rel.lower() not in seen, f"duplicate wheel member: {name}")
        seen.add(rel.lower())
        _require(not _excluded(rel, patterns), f"excluded wheel member: {name}")
        _require(not rel.lower().endswith(BINARY), f"binary wheel member: {name}")
        top_dir = entry.is_dir() and rel in ("recursion_core", info)
        _require(top_dir or rel.startswith(("recursion_core/", prefix)), "unexpected wheel top level")
        if entry.is_dir():
            _require(entry.file_size == 0, f"nonempty wheel directory: {name}")
            probe = copy.copy(entry)
            probe.file_size = 1  # ZipExtFile truncates output to the declared size.
            with wheel.open(probe) as stream:
                _require(stream.read(1) == b"", f"non-empty wheel directory: {name}")
            if rel.startswith(prefix):
                _require(rel == prefix + "licenses", f"unexpected dist-info directory: {name}")
            continue
        files[name] = wheel.read(entry)
        _scan(name, files[name])

    required = {"METADATA", "WHEEL", "RECORD", "entry_points.txt"}
    required.update("licenses/" + name for name in config["project"]["license-files"])
    _require({n[len(prefix):] for n in files if n.startswith(prefix)} == required, "incorrect dist-info files")
    _check_record(files, prefix + "RECORD")
    headers = BytesParser(policy=policy.default).parsebytes(files[prefix + "WHEEL"], headersonly=True)
    _require(not headers.defects, "invalid WHEEL headers")
    for key, value in (("Wheel-Version", "1.0"), ("Root-Is-Purelib", "true"), ("Tag", "py3-none-any")):
        _require(headers.get_all(key) == [value], f"invalid WHEEL {key}")
    parser = configparser.ConfigParser(interpolation=None)
    parser.optionxform = str
    parser.read_string(files[prefix + "entry_points.txt"].decode("utf-8"))
    _require(set(parser.sections()) == {"console_scripts"} and not parser.defaults(), "invalid entry point groups")
    _require(dict(parser["console_scripts"]) == config["project"]["scripts"] == SCRIPTS, "incorrect console_scripts")

    package = {name for name in files if name.startswith("recursion_core/")}
    _require(package == _expected_source_files(repo, backend, wheel=True), "wheel package files differ from repo")
    for name in LEGAL:
        expected = (repo / name).read_bytes()
        for path in ("recursion_core/" + name, prefix + "licenses/" + name):
            _require(files[path] == expected, f"wheel {path} differs from repo")
    for name in package:
        _require(files[name] == (repo / backend["module-root"] / name).read_bytes(), f"wheel {name} differs from repo")


def _check_sdist(source, repo, config, stem):
    backend = config["tool"]["uv"]["build-backend"]
    patterns = _patterns(backend, "source-exclude")
    readme = config["project"]["readme"]
    required = {"PKG-INFO", "pyproject.toml", readme, *backend["source-include"]}
    expected_core = _expected_source_files(repo, backend)
    allowed_dirs = {"core"}
    for path in expected_core:
        allowed_dirs.update(path[:i] for i, char in enumerate(path) if char == "/")
    core_files, root_files, seen = {}, {}, set()
    for member in source:
        _require((member.isfile() or member.isdir()) and not member.linkname and not member.issparse(),
                 "unsafe sdist member type")
        _require(member.size <= MAX_MEMBER, f"oversized sdist member: {member.name}")
        if member.isdir() and member.name == stem:
            _require(stem not in seen, f"duplicate sdist member: {stem}")
            seen.add(stem)
            continue
        _require(not (member.isfile() and member.name.endswith("/")), "invalid sdist path")
        rel = member.name[len(stem) + 1:].removesuffix("/")
        _require(member.name.startswith(stem + "/") and _valid_path(rel), "invalid sdist path")
        _require(rel.lower() not in seen, f"duplicate sdist member: {rel}")
        seen.add(rel.lower())
        if member.isdir():
            _require(rel in allowed_dirs, f"unexpected sdist directory: {rel}")
            continue
        with source.extractfile(member) as handle:
            data = handle.read()
        _scan(rel.removeprefix("core/"), data)
        if rel.startswith("core/"):
            _require(not _excluded(rel, patterns), f"excluded sdist member: {rel}")
            core_files[rel] = data
        else:
            _require(rel in required or rel == "pyproject.toml.orig", f"unexpected sdist member: {rel}")
            root_files[rel] = data
    missing = required - root_files.keys()
    _require(not missing, f"missing sdist files: {sorted(missing)}")
    for name in LEGAL:
        _require(root_files[name] == (repo / name).read_bytes(), f"sdist {name} differs from repo")
    _require(root_files[readme].replace(b"\r\n", b"\n") == (repo / readme).read_bytes().replace(b"\r\n", b"\n"),
             f"sdist {readme} differs from repo")
    # uv_build can reformat the project file while preserving the original alongside it.
    repo_toml = (repo / "pyproject.toml").read_bytes().replace(b"\r\n", b"\n")
    sdist_toml = root_files["pyproject.toml"].replace(b"\r\n", b"\n")
    orig_toml = root_files.get("pyproject.toml.orig")
    if orig_toml is not None:
        _require(orig_toml.replace(b"\r\n", b"\n") == repo_toml, "sdist pyproject.toml.orig differs from repo")
    if sdist_toml != repo_toml:
        _require(orig_toml is not None, "sdist pyproject.toml differs from repo without pyproject.toml.orig")
        _require(tomllib.loads(sdist_toml.decode("utf-8")) == tomllib.loads(repo_toml.decode("utf-8")),
                 "sdist pyproject.toml differs semantically from repo")
    _require(set(core_files) == expected_core, "sdist core files differ from repo")
    for name, data in core_files.items():
        _require(data == (repo / name).read_bytes(), f"sdist {name} differs from repo")


def wheel_contents_and_reachability(archives, repo, config, reach_report=None):
    stem = _stem(config["project"])
    with zipfile.ZipFile(archives.wheel) as wheel, _open_sdist(archives.sdist) as source:
        _check_wheel(wheel, repo, config, stem + ".dist-info")
        _check_sdist(source, repo, config, stem)
        modules = {name for name in wheel.namelist() if name.endswith(".py")}
    report = REACH.scan_repo(str(repo)) if reach_report is None else reach_report
    _require(report.ok, f"wheel reachability failed: {report.as_dict()}")
    _require(modules == set(report.reachable), "wheel modules differ from reachable repo modules")
    return {"reachable_count": len(modules)}


_GUARD = r'''
import sys


def _is_loopback_host(host):
    if type(host) is bytes:
        try:
            host = host.decode("ascii")
        except UnicodeDecodeError:
            return False
    return type(host) is str and host.lower() in ("127.0.0.1", "::1", "localhost")


def _is_loopback_addr(sock, addr):
    if type(addr) is tuple and addr:  # A subclass can show the guard another host.
        return _is_loopback_host(addr[0])
    if sock is not None and isinstance(addr, (str, bytes)):
        af_unix = getattr(sys.modules.get("_socket"), "AF_UNIX", None)
        return af_unix is not None and getattr(sock, "family", None) == af_unix
    return False


def _audit(event, args):
    if event in ("socket.connect", "socket.bind", "socket.sendto", "socket.sendmsg"):
        sock = args[0] if args else None
        addr = args[1] if len(args) > 1 else None
        if event == "socket.sendmsg" and addr is None:
            af_unix = getattr(sys.modules.get("_socket"), "AF_UNIX", None)
            if sock is not None and af_unix is not None and getattr(sock, "family", None) == af_unix:
                return
            try:
                peer = sock.getpeername() if sock is not None else None
            except OSError:
                peer = None
            allowed = _is_loopback_addr(sock, peer)
        else:
            allowed = _is_loopback_addr(sock, addr)
    elif event in ("socket.getaddrinfo", "socket.gethostbyname", "socket.gethostbyaddr"):
        # gethostbyname_ex shares gethostbyname. getfqdn uses gethostbyaddr.
        addr = args[0] if args else None
        allowed = _is_loopback_host(addr)
    elif event == "socket.getnameinfo":
        addr = args[0] if args else None
        allowed = type(addr) is tuple and addr and _is_loopback_host(addr[0])
    else:
        return
    if not allowed:
        with open(LOG, "a", encoding="ascii") as handle:
            handle.write(f"{event} {ascii(addr)}\n")
        raise RuntimeError("blocked outbound " + event)


sys.addaudithook(_audit)

# CPython may resolve a hostname in its sockaddr converter before issuing the
# socket audit event. Submit those addresses to the same hook before conversion.
# Numeric addresses still exercise CPython's own events. Keep socket.py cold.
import _socket


class _GuardedSocket(_socket.socket):
    __slots__ = ()

    def _before_resolution(self, event, addr):
        if isinstance(addr, tuple) and tuple.__len__(addr):
            try:
                _socket.inet_pton(self.family, tuple.__getitem__(addr, 0))
            except (OSError, ValueError, TypeError):
                sys.audit(event, self, addr)

    def connect(self, addr, /):
        self._before_resolution("socket.connect", addr)
        return super().connect(addr)

    def connect_ex(self, addr, /):
        self._before_resolution("socket.connect", addr)
        return super().connect_ex(addr)

    def bind(self, addr, /):
        self._before_resolution("socket.bind", addr)
        return super().bind(addr)

    def sendto(self, data, *args):
        if args:
            self._before_resolution("socket.sendto", args[-1])
        return super().sendto(data, *args)

    if hasattr(_socket.socket, "sendmsg"):
        def sendmsg(self, buffers, ancdata=(), flags=0, address=None, /):
            self._before_resolution("socket.sendmsg", address)
            return super().sendmsg(buffers, ancdata, flags, address)


_socket.socket = _socket.SocketType = _GuardedSocket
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
    folder, suffix = ("Scripts", ".exe") if os.name == "nt" else ("bin", "")
    return tmp / "venv" / folder / (name + suffix)


def _install(wheel, tmp, cwd, env):
    venv = [sys.executable, "-m", "venv"]
    install = ["--no-deps", "--no-index", "--no-cache-dir", "--no-compile", "-q", wheel]
    python = _executable(tmp, "python")
    created = _run([*venv, "--without-pip", tmp / "venv"], cwd, env, check=False)
    if created.returncode == 0:
        fast = _run([sys.executable, "-m", "pip", "--python", python, "install", *install],
                    cwd, env, check=False)
        if fast.returncode == 0:
            return
    _run([*venv, tmp / "venv"], cwd, env)
    _run([python, "-m", "pip", "install", *install], cwd, env)


def isolated_venv_smoke(wheel, tmp, cwd, version):
    env = _clean_env()
    _install(wheel, tmp, cwd, env)

    def check_script(name):
        script = _executable(tmp, name)
        _require(script.is_file() and os.access(script, os.X_OK), f"missing executable: {name}")
        help_text = _run([script, "--help"], cwd, env).stdout
        words = ("usage: recursion-control",) if name == "recursion-control" else ("install", "serve")
        _require(all(word in help_text for word in words), f"unexpected {name} help")
        answer = _run([script, "--version"], cwd, env)
        _require((answer.stdout, answer.stderr) == (version + "\n", ""), f"unexpected {name} version")

    python = _executable(tmp, "python")
    with ThreadPoolExecutor(max_workers=3) as pool:
        scripts = [pool.submit(check_script, name) for name in SCRIPTS]
        answer = _run([python, "-I", "-c", IMPORT], cwd, env)
        absent = _run([python, "-I", "-c", "import recursion_core.setup.tests"], cwd, env, check=False)
        for script in scripts:
            script.result()
    _require(answer.stdout == version + "\n", "unexpected installed package version")
    _require(absent.returncode != 0 and "ModuleNotFoundError" in absent.stderr, "tests import did not fail as expected")


def zero_outbound_network(tmp, cwd, version, probes=None):
    python = _executable(tmp, "python")
    alias = _executable(tmp, "recursion")
    if probes is None:
        probes = [
            ([python, "-B", "-c", IMPORT], version + "\n"),
            ([python, "-B", "-c", f"import sys, recursion_core._entrypoints; {COLD}"], ""),
            ([alias, "--help"], None),
            ([_executable(tmp, "recursiond"), "--help"], None),
            ([alias, "--version"], version + "\n"),
            ([python, "-B", "-m", "recursion_core._entrypoints", "--help"], None),
        ]

    def run_probe(item):
        number, (argv, expected) = item
        # Separate markers and logs prevent one probe from masking another.
        guard = tmp / f"guard-{number}"
        log = guard / "blocked.log"
        loaded = write_network_guard(guard, log)
        loaded.unlink(missing_ok=True)
        env = dict(_clean_env(), PYTHONPATH=str(guard))
        answer = _run(argv, cwd, env, check=False)
        _require(loaded.is_file(), f"network guard did not start for probe {number}")
        _require(log.stat().st_size == 0, f"outbound attempt in probe {number}")
        _require(answer.returncode == 0, f"network probe {number} failed: {answer.stderr[-800:]}")
        _require(expected is None or answer.stdout == expected, f"unexpected output from network probe {number}")

    with ThreadPoolExecutor(max_workers=3) as pool:
        list(pool.map(run_probe, enumerate(probes, 1)))
    return {"probes": len(probes), "blocked_attempts": 0}


def _check(function, *args):
    try:
        return {"ok": True, **(function(*args) or {})}
    except (OSError, KeyError, ValueError, RuntimeError, EOFError, configparser.Error,
            tarfile.TarError, zipfile.BadZipFile, zlib.error, NotImplementedError, csv.Error,
            subprocess.SubprocessError) as exc:
        return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}


def run_checks(repo_dir=REPO, dist_dir=None, uv=None, require_uv=False):
    """Return a JSON-ready report. Acquisition errors propagate separately from check failures."""
    repo = Path(repo_dir).resolve()
    with (repo / "pyproject.toml").open("rb") as handle:
        config = tomllib.load(handle)
    project = config["project"]
    with tempfile.TemporaryDirectory(prefix="beta-") as directory:
        tmp = Path(directory).resolve()
        archives, reach = _acquire(repo, config, tmp, dist_dir, uv, require_uv)

        checks = {
            "metadata_parity": _check(metadata_parity, archives, project, repo),
            "wheel_contents_and_reachability": _check(
                lambda: wheel_contents_and_reachability(archives, repo, config, reach and reach.result())),
        }
        # Never install an artifact that failed static checks.
        cwd = tmp / "empty"
        cwd.mkdir()
        checks["isolated_venv_smoke"] = smoke = (
            {"ok": False, "skipped": "archive validation failed"} if not all(item["ok"] for item in checks.values())
            else _check(isolated_venv_smoke, archives.wheel, tmp, cwd, project["version"]))
        checks["zero_outbound_network"] = (
            _check(zero_outbound_network, tmp, cwd, project["version"]) if smoke["ok"]
            else {"ok": False, "skipped": "isolated environment unavailable"})
        # Beside the archive checks, as no archive holds the companion.
        companion = _check(native_companion_metadata, repo, project)
        return {"ok": companion["ok"] and all(item["ok"] for item in checks.values()), "builder": archives.builder,
                "version": project["version"], "checks": checks, "native_companion_metadata": companion}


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
    except (OSError, KeyError, ValueError, TypeError, RecursionError, subprocess.SubprocessError) as exc:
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
        for name, result in (report["checks"] | {k: v for k, v in report.items() if k.startswith("native_")}).items():
            detail = result.get("error") or result.get("skipped", "")
            detail = detail.encode("ascii", "backslashreplace").decode("ascii")
            print(f"  {name}: {'PASS' if result['ok'] else 'FAIL'} {detail}".rstrip())
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
