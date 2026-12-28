"""A task: a start tree, a prompt, hidden tests, and the reference solution that validated it.

Two storage forms, one model:

* dev tasks: one ``.txtar`` file in the repository (eval/devset/tasks/), sections ``task.json``,
  ``prompt.md``, ``start/...``, ``hidden/...``, ``solution/...`` and, for the stand-in engine only,
  ``standin.json`` and ``wrong/...``;
* harvested (held-out) tasks: a folder OUTSIDE the repository with ``task.json``, ``prompt.md``,
  ``start.tar``, ``hidden/...`` and ``solution/...``.

The engine never sees anything but the start tree and the prompt. Hidden tests are written into the
work tree only after the engine has finished, over whatever the engine left at those paths.
"""
from __future__ import annotations

import hashlib
import io
import json
import os
import posixpath
import re
import sys
import tarfile
import threading
from dataclasses import dataclass, field
from pathlib import Path

from eval import txtar
from eval.scratch import _is_link_or_reparse, _rmtree

TASK_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$")
DEFAULT_TIMEOUT_S = 1800.0
DEFAULT_GRADING_TIMEOUT_S = 600.0
MAX_START_TAR_MEMBERS = 10_000
MAX_START_TAR_BYTES = 128 * 1024 * 1024


def _posix_ancestors(path: str) -> set[str]:
    parts = path.split("/")
    return {"/".join(parts[:i]) for i in range(1, len(parts)) if parts[i - 1]}


def _refuse_link_ancestors(root: Path, path: Path, task_id: str) -> None:
    here = root
    for part in path.relative_to(root).parts:
        here = here / part
        if _is_link_or_reparse(here):
            raise TaskError(f"task {task_id}: start tree path crosses link at {part!r}")


class TaskError(ValueError):
    pass


def safe_relpath(name: str) -> str:
    try:
        return txtar.check_name(name)
    except txtar.TxtarError as exc:
        raise TaskError(str(exc)) from None


@dataclass
class Task:
    id: str
    prompt: str
    test_command: list
    hidden: dict                      # path -> bytes, written after the engine finishes
    solution: dict                    # path -> bytes, or None for a deletion (reference solution)
    sha256: str                       # over the task's stored form
    cluster: str | None = None
    created_at: str | None = None
    timeout_s: float = DEFAULT_TIMEOUT_S
    grading_timeout_s: float = DEFAULT_GRADING_TIMEOUT_S
    start_files: dict | None = None   # path -> bytes (dev form)
    start_tar: Path | None = None     # harvested form
    standin: dict = field(default_factory=dict)
    wrong: dict = field(default_factory=dict)
    parent_tree: str | None = None    # pinned by the suite manifest
    parent_commit: str | None = None
    commit: str | None = None
    commit_tree: str | None = None    # the tree of start + solution + hidden; validation checks it
    modes: dict = field(default_factory=dict)   # path -> mode for solution and hidden files (default 0o644)

    def materialize_start(self, dest: Path) -> None:
        """Write the start tree into the empty folder ``dest``."""
        if self.start_files is not None:
            for name, data in self.start_files.items():
                path = dest / safe_relpath(name)
                _clear_the_way(dest, path)
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(data)
            return
        if self.start_tar is None:
            raise TaskError(f"task {self.id}: no start tree")
        if _is_link_or_reparse(self.start_tar):
            raise TaskError(f"task {self.id}: start tree archive cannot be a link")
        try:
            with tarfile.open(self.start_tar, mode="r:") as archive:
                members: list[tuple[tarfile.TarInfo, str]] = []
                seen_paths: set[str] = set()
                seen_folded: set[str] = set()
                seen_dirs_cf: set[str] = set()
                seen_files_cf: set[str] = set()
                total_bytes = 0
                for member in archive:
                    if len(members) >= MAX_START_TAR_MEMBERS:
                        raise TaskError(f"task {self.id}: start tree exceeds {MAX_START_TAR_MEMBERS} members")
                    rel = safe_relpath(member.name)
                    if not (member.isfile() or member.isdir()):
                        raise TaskError(f"task {self.id}: {member.name} is not a regular file or folder")
                    if member.size < 0:
                        raise TaskError(f"task {self.id}: {member.name} has negative size")
                    total_bytes += member.size
                    if total_bytes > MAX_START_TAR_BYTES:
                        raise TaskError(f"task {self.id}: start tree exceeds {MAX_START_TAR_BYTES} bytes")
                    folded = rel.casefold()
                    if rel in seen_paths or folded in seen_folded:
                        raise TaskError(f"task {self.id}: duplicate start tree entry {rel!r}")
                    ancestors_cf = {a.casefold() for a in _posix_ancestors(rel)}
                    if ancestors_cf & seen_files_cf:
                        raise TaskError(f"task {self.id}: start tree path collision at {rel!r}")
                    if member.isfile():
                        if folded in seen_dirs_cf:
                            raise TaskError(f"task {self.id}: start tree path collision at {rel!r}")
                        seen_files_cf.add(folded)
                    else:
                        if folded in seen_files_cf:
                            raise TaskError(f"task {self.id}: start tree path collision at {rel!r}")
                        seen_dirs_cf.add(folded)
                    seen_dirs_cf.update(ancestors_cf)
                    seen_paths.add(rel)
                    seen_folded.add(folded)
                    members.append((member, rel))
                written = 0
                for member, rel in members:
                    target = dest / rel
                    if member.isdir():
                        _refuse_link_ancestors(dest, target, self.id)
                        if target.exists() and not target.is_dir():
                            raise TaskError(f"task {self.id}: start tree path collision at {rel!r}")
                        target.mkdir(parents=True, exist_ok=True)
                        continue
                    _clear_the_way(dest, target)
                    target.parent.mkdir(parents=True, exist_ok=True)
                    stream = archive.extractfile(member)
                    if stream is None:
                        raise TaskError(f"task {self.id}: {member.name} cannot be extracted")
                    remaining = MAX_START_TAR_BYTES - written
                    data = stream.read(remaining + 1)
                    if len(data) > remaining or len(data) != member.size:
                        raise TaskError(f"task {self.id}: start tree exceeds {MAX_START_TAR_BYTES} bytes")
                    written += len(data)
                    target.write_bytes(data)
                    target.chmod(0o755 if (member.mode & 0o111) else 0o644)
        except (OSError, tarfile.TarError) as exc:
            raise TaskError(f"task {self.id}: start tree cannot be read: {exc}") from None

    def start_file(self, name: str) -> bytes | None:
        """The bytes of the start tree's file ``name`` (a relative path), None when the start tree has no entry
        there; TaskError when the entry is not a regular file or the start tree cannot be read."""
        target = posixpath.normpath(name)
        if self.start_files is not None:
            return self.start_files.get(target)
        if self.start_tar is None:
            raise TaskError(f"task {self.id}: no start tree")
        if _is_link_or_reparse(self.start_tar):
            raise TaskError(f"task {self.id}: start tree archive cannot be a link")
        ancestors = _posix_ancestors(target)
        try:
            with tarfile.open(self.start_tar, mode="r:") as archive:
                matched = None
                count = 0
                total_bytes = 0
                for member in archive:
                    count += 1
                    if count > MAX_START_TAR_MEMBERS:
                        raise TaskError(f"task {self.id}: start tree exceeds {MAX_START_TAR_MEMBERS} members")
                    if member.size < 0:
                        raise TaskError(f"task {self.id}: {member.name} has negative size")
                    total_bytes += member.size
                    if total_bytes > MAX_START_TAR_BYTES:
                        raise TaskError(f"task {self.id}: start tree exceeds {MAX_START_TAR_BYTES} bytes")
                    norm = posixpath.normpath(member.name)
                    if norm in ancestors and not member.isdir():
                        raise TaskError(f"task {self.id}: {name} in the start tree traverses non-directory {norm}")
                    if norm != target:
                        continue
                    if not member.isfile():
                        raise TaskError(f"task {self.id}: {name} in the start tree is not a regular file")
                    matched = member
                if matched is not None:
                    stream = archive.extractfile(matched)
                    if stream is None:
                        raise TaskError(f"task {self.id}: {name} in the start tree is not a regular file")
                    data = stream.read(matched.size + 1)
                    if len(data) > MAX_START_TAR_BYTES or len(data) != matched.size:
                        raise TaskError(f"task {self.id}: start tree exceeds {MAX_START_TAR_BYTES} bytes")
                    return data
        except (OSError, tarfile.TarError) as exc:
            raise TaskError(f"task {self.id}: start tree cannot be read: {exc}") from None
        return None

    def write_hidden(self, work: Path) -> None:
        for name, data in self.hidden.items():
            path = work / safe_relpath(name)
            _clear_the_way(work, path)
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
            path.chmod(self.modes.get(name, 0o644))

    def apply_solution(self, work: Path) -> None:
        """The reference solution, for validation and for the stand-in engine only."""
        apply_files(work, self.solution, self.modes)

    def command(self) -> list:
        """The hidden-test command with its placeholders filled."""
        modules = [n[:-3].replace("/", ".") for n in sorted(self.hidden) if n.endswith(".py")]
        argv: list = []
        for part in self.test_command:
            if part == "{python}":
                argv.append(sys.executable)
            elif part == "{hidden}":
                argv.extend(sorted(self.hidden))
            elif part == "{hidden_modules}":
                argv.extend(modules)
            else:
                argv.append(part)
        return argv

    def grader_sha256(self) -> str:
        body = json.dumps({"test_command": self.test_command,
                           "hidden": {n: hashlib.sha256(d).hexdigest() for n, d in sorted(self.hidden.items())}},
                          sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(body.encode("utf-8")).hexdigest()

    def standin_plan(self) -> dict:
        """What the stand-in engine is told for this task (it is an oracle, and labelled one)."""
        return {
            "task": self.id,
            "outcomes": list(self.standin.get("outcomes") or ["solve"]),
            "usage": self.standin.get("usage"),
            "solution": {n: (None if d is None else d.decode("utf-8")) for n, d in self.solution.items()},
            "wrong": {n: d.decode("utf-8") for n, d in self.wrong.items()},
        }


def _remove(path: Path) -> None:
    _rmtree(path)


def _plain_folders_above(work: Path, path: Path) -> bool:
    """True when every folder between ``work`` and ``path`` is a real folder (no file, no link)."""
    here = work
    for part in path.relative_to(work).parts[:-1]:
        here = here / part
        if _is_link_or_reparse(here) or not here.is_dir():
            return False
    return True


def _clear_the_way(work: Path, path: Path) -> None:
    """Remove what stands where ``path`` is to be written: a file or link where one of its folders must be
    (a file replaced by a folder), and a folder or link at the path itself (a folder replaced by a file).
    A link or reparse point is removed, never followed, so nothing is written outside ``work``."""
    here = work
    for part in path.relative_to(work).parts[:-1]:
        here = here / part
        if _is_link_or_reparse(here) or (here.exists() and not here.is_dir()):
            _remove(here)
    if _is_link_or_reparse(path) or path.is_dir():
        _remove(path)


def apply_files(work: Path, files: dict, modes: dict | None = None) -> None:
    """Deletions first, then the files written: a commit that replaces a file with a folder (or a folder
    with a file) is laid out whatever the order of ``files``."""
    for name, data in files.items():
        if data is not None:
            continue
        path = work / safe_relpath(name)
        if _plain_folders_above(work, path) and (path.exists() or _is_link_or_reparse(path)):
            _remove(path)
    for name, data in files.items():
        if data is None:
            continue
        path = work / safe_relpath(name)
        _clear_the_way(work, path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data if isinstance(data, bytes) else data.encode("utf-8"))
        path.chmod((modes or {}).get(name, 0o644))


def _modes(task_id: str, meta: dict) -> dict:
    raw = meta.get("modes") or {}
    if not isinstance(raw, dict):
        raise TaskError(f"{task_id}: modes must be an object of path -> \"100644\" or \"100755\"")
    out = {}
    for name, mode in raw.items():
        if mode not in ("100644", "100755"):
            raise TaskError(f"{task_id}: mode {mode!r} for {name!r} is not 100644 or 100755")
        out[safe_relpath(name)] = int(mode[-3:], 8)
    return out


def _meta(task_id_hint: str, meta: dict) -> dict:
    if not isinstance(meta, dict):
        raise TaskError(f"{task_id_hint}: task.json must be an object")
    task_id = meta.get("id")
    if not isinstance(task_id, str) or not TASK_ID.match(task_id):
        raise TaskError(f"{task_id_hint}: bad task id {task_id!r}")
    command = meta.get("test_command")
    if not isinstance(command, list) or not command or not all(isinstance(p, str) and p for p in command):
        raise TaskError(f"{task_id}: test_command must be a non-empty list of strings")
    deletes = meta.get("solution_deletes")
    if deletes is not None and (not isinstance(deletes, list) or not all(isinstance(n, str) for n in deletes)):
        raise TaskError(f"{task_id}: solution_deletes must be a list of file names")
    for key in ("timeout_s", "grading_timeout_s"):
        value = meta.get(key)
        if value is None:
            continue
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise TaskError(f"{task_id}: {key} must be a positive number")
        if not 0 < value <= threading.TIMEOUT_MAX:
            raise TaskError(f"{task_id}: {key} must be a finite positive number at most {threading.TIMEOUT_MAX}")
    return meta


def load_txtar(path: Path) -> Task:
    # The repository stores eval txtar files with LF (.gitattributes). Read every CRLF pair as LF before the
    # parse and the digest, so a working copy that holds CRLF gives the committed file's contents and pin.
    # A lone CR is kept.
    data = path.read_bytes().replace(b"\r\n", b"\n")
    _, files = txtar.parse(data.decode("utf-8"))
    if "task.json" not in files or "prompt.md" not in files:
        raise TaskError(f"{path.name}: needs task.json and prompt.md sections")
    meta = _meta(path.name, json.loads(files["task.json"]))
    start, hidden, solution, wrong = {}, {}, {}, {}
    deletions = meta.get("solution_deletes") or []
    for name, content in files.items():
        for prefix, target in (("start/", start), ("hidden/", hidden), ("solution/", solution), ("wrong/", wrong)):
            if name.startswith(prefix):
                target[safe_relpath(name[len(prefix):])] = content.encode("utf-8")
    for name in deletions:
        solution[safe_relpath(name)] = None
    if not hidden:
        raise TaskError(f"{meta['id']}: no hidden tests")
    standin = json.loads(files["standin.json"]) if "standin.json" in files else {}
    return Task(
        id=meta["id"], prompt=files["prompt.md"], test_command=meta["test_command"], hidden=hidden,
        solution=solution, sha256=hashlib.sha256(data).hexdigest(), cluster=meta.get("cluster"),
        created_at=meta.get("created_at"), timeout_s=float(meta.get("timeout_s") or DEFAULT_TIMEOUT_S),
        grading_timeout_s=float(meta.get("grading_timeout_s") or DEFAULT_GRADING_TIMEOUT_S),
        start_files=start, standin=standin, wrong=wrong, modes=_modes(meta["id"], meta),
        commit_tree=meta.get("commit_tree"),
    )


def _refuse_links(root: Path) -> None:
    """A task folder holds plain files and folders only: a link or reparse point could make the loader
    read something the folder does not hold (eval/heldout.py refuses the same)."""
    if _is_link_or_reparse(root):
        raise TaskError(f"{root} is a link; a task folder holds plain files and folders only")
    for dirpath, dirs, names in os.walk(root):
        base = Path(dirpath)
        for name in dirs + names:
            item = base / name
            if _is_link_or_reparse(item):
                raise TaskError(f"{item} is a link; a task folder holds plain files and folders only")


def _read_tree(root: Path) -> dict:
    out = {}
    if _is_link_or_reparse(root) or not root.is_dir():
        return out
    for dirpath, _, names in os.walk(root):
        for name in names:
            path = Path(dirpath) / name
            out[safe_relpath(path.relative_to(root).as_posix())] = path.read_bytes()
    return out


def dir_digest(root: Path) -> str:
    _refuse_links(root)
    lines = []
    for dirpath, dirs, names in os.walk(root):
        dirs.sort()
        for name in sorted(names):
            path = Path(dirpath) / name
            rel = path.relative_to(root).as_posix()
            lines.append(f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {rel}\n")
    return hashlib.sha256("".join(sorted(lines)).encode("utf-8")).hexdigest()


def load_dir(path: Path) -> Task:
    _refuse_links(path)
    meta = _meta(path.name, json.loads((path / "task.json").read_text(encoding="utf-8")))
    hidden = _read_tree(path / "hidden")
    if not hidden:
        raise TaskError(f"{meta['id']}: no hidden tests")
    solution = _read_tree(path / "solution")
    for name in meta.get("solution_deletes") or []:
        solution[safe_relpath(name)] = None
    return Task(
        id=meta["id"], prompt=(path / "prompt.md").read_text(encoding="utf-8"), test_command=meta["test_command"],
        hidden=hidden, solution=solution, sha256=dir_digest(path), cluster=meta.get("cluster"),
        created_at=meta.get("created_at"), timeout_s=float(meta.get("timeout_s") or DEFAULT_TIMEOUT_S),
        grading_timeout_s=float(meta.get("grading_timeout_s") or DEFAULT_GRADING_TIMEOUT_S),
        start_tar=path / "start.tar", modes=_modes(meta["id"], meta), commit_tree=meta.get("commit_tree"),
    )


def tar_of_files(files: dict) -> bytes:
    """A deterministic tar of path -> (bytes, mode) or path -> bytes (mode 0o644)."""
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.PAX_FORMAT) as archive:
        for name in sorted(files):
            value = files[name]
            data, mode = value if isinstance(value, tuple) else (value, 0o644)
            info = tarfile.TarInfo(safe_relpath(name))
            info.size = len(data)
            info.mode = mode
            info.mtime = 0
            archive.addfile(info, io.BytesIO(data))
    return buffer.getvalue()
