"""A pinned suite: the manifest that fixes every task, its start tree, the engines and the runner.

``recursion-eval-suite/1`` (a file named suite.json):

    {"schema": "recursion-eval-suite/1", "id": "dev", "version": "1", "split": "dev" | "held_out",
     "frozen": false,
     "runner": null | {"version": "...", "sha256": "..."},
     "evaluated_commit": null | "<the Recursion commit a frozen suite is run against>",
     "engines": {"standin": "eval-standin/1", "claude_code": null},
     "arms": {"claude_code": {"model": ..., "effort": ..., "permission_mode": ..., "extra_args": [...]}},
     "tasks": [{"id": ..., "file": "tasks/x.txtar" | "dir": "x", "sha256": ..., "parent_tree": ...,
                "parent_commit": ..., "commit": ...}]}

A null pin means unpinned, and the record says so (``runner.pinned``). A FROZEN suite has no null
pin: the runner refuses it otherwise. A held-out suite loads only through eval/heldout.py.
"""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from pathlib import Path, PureWindowsPath

from eval import record
from eval import tasks as task_mod

SCHEMA_ID = "recursion-eval-suite/1"
SHA1_OR_256 = ("[0-9a-f]{40}", "[0-9a-f]{64}")


class SuiteError(ValueError):
    pass


class HeldOutRefused(SuiteError):
    """A held-out manifest reached a loader that is not the held-out guard."""


@dataclass
class Suite:
    id: str
    version: str
    split: str
    frozen: bool
    manifest_sha256: str
    path: Path
    runner: dict | None
    evaluated_commit: str | None
    engines: dict
    arms: dict
    tasks: list

    def task(self, task_id: str):
        for task in self.tasks:
            if task.id == task_id:
                return task
        raise KeyError(task_id)


def _is_object_id(value) -> bool:
    return isinstance(value, str) and any(re.fullmatch(p, value) for p in SHA1_OR_256)


def _task_source(entry: dict) -> tuple[str, str]:
    if ("file" in entry) == ("dir" in entry):
        raise SuiteError("a task entry names exactly one file or dir")
    kind = "file" if "file" in entry else "dir"
    name = entry[kind]
    if not isinstance(name, str) or "\x00" in name or PureWindowsPath(name).drive:
        raise SuiteError("a task source must be a relative path")
    try:
        return kind, task_mod.safe_relpath(name)
    except task_mod.TaskError as exc:
        raise SuiteError(str(exc)) from None


def _read_manifest(manifest_path: Path) -> tuple[bytes, dict]:
    raw = manifest_path.read_bytes()
    try:
        manifest = record.loads(raw)
    except ValueError as exc:
        raise SuiteError(f"{manifest_path}: not JSON: {exc}") from None
    if not isinstance(manifest, dict) or manifest.get("schema") != SCHEMA_ID:
        raise SuiteError(f"{manifest_path}: not a {SCHEMA_ID} manifest")
    return raw, manifest


def _parse(manifest_path: Path, *, allow_held_out: bool, checked=None) -> Suite:
    raw, manifest = _read_manifest(manifest_path) if checked is None else checked
    suite_id = manifest.get("id")
    if not isinstance(suite_id, str) or not task_mod.TASK_ID.fullmatch(suite_id):
        raise SuiteError(f"{manifest_path}: bad suite id {suite_id!r} (it names the results folder)")
    version = manifest.get("version")
    if not isinstance(version, str) or not version.strip():
        raise SuiteError(f"{manifest_path}: version must be a non-empty string")
    split = manifest.get("split")
    if split not in ("dev", "held_out"):
        raise SuiteError(f"{manifest_path}: split must be dev or held_out")
    if split == "held_out" and not allow_held_out:
        raise HeldOutRefused(f"{manifest_path}: a held-out suite opens only through the held-out guard "
                             "(eval/heldout.py), for scoring")
    frozen = manifest.get("frozen")
    if not isinstance(frozen, bool):
        raise SuiteError(f"{manifest_path}: frozen must be true or false")
    runner = manifest.get("runner")
    if runner is not None and not (isinstance(runner, dict) and set(runner) == {"version", "sha256"}):
        raise SuiteError(f"{manifest_path}: runner must be null or {{version, sha256}}")
    engines = manifest.get("engines", {})
    arms = manifest.get("arms", {})
    if not isinstance(engines, dict) or not isinstance(arms, dict):
        raise SuiteError(f"{manifest_path}: engines and arms must be objects")
    if any(pinned is not None and not isinstance(pinned, dict) for pinned in arms.values()):
        raise SuiteError(f"{manifest_path}: the settings of each engine in arms must be an object")
    evaluated = manifest.get("evaluated_commit")
    if frozen:
        if (runner is None or not isinstance(runner["version"], str) or not runner["version"].strip()
                or not isinstance(runner["sha256"], str) or not record.SHA256.fullmatch(runner["sha256"])):
            raise SuiteError(f"{manifest_path}: a frozen suite pins its runner")
        if not _is_object_id(evaluated):
            raise SuiteError(f"{manifest_path}: a frozen suite pins the evaluated commit")
        if not engines or any(not isinstance(v, str) or not v for v in engines.values()):
            raise SuiteError(f"{manifest_path}: a frozen suite pins every engine version, as a non-empty string")
    entries = manifest.get("tasks")
    if not isinstance(entries, list) or not entries:
        raise SuiteError(f"{manifest_path}: tasks must be a non-empty list")
    base = manifest_path.parent
    loaded = []
    seen = set()
    for entry in entries:
        if not isinstance(entry, dict):
            raise SuiteError(f"{manifest_path}: each task entry must be an object")
        kind, name = _task_source(entry)
        try:
            task = task_mod.load_txtar(base / name) if kind == "file" else task_mod.load_dir(base / name)
        except (OSError, ValueError) as exc:
            raise SuiteError(f"{manifest_path}: task {name} cannot be loaded: {exc}") from exc
        if entry.get("id") != task.id:
            raise SuiteError(f"{manifest_path}: entry {entry.get('id')!r} holds task {task.id!r}")
        if task.id in seen:
            raise SuiteError(f"{manifest_path}: duplicate task {task.id!r}")
        seen.add(task.id)
        if entry.get("sha256") != task.sha256:
            raise SuiteError(f"{manifest_path}: task {task.id!r} does not match its pinned sha256 "
                             f"(pinned {entry.get('sha256')}, found {task.sha256})")
        for key in ("parent_tree", "parent_commit", "commit"):
            if not _is_object_id(entry.get(key)):
                raise SuiteError(f"{manifest_path}: task {task.id!r} needs a pinned {key}")
        task.parent_tree = entry["parent_tree"]
        task.parent_commit = entry["parent_commit"]
        task.commit = entry["commit"]
        if "commit_tree" in entry:
            if not _is_object_id(entry["commit_tree"]):
                raise SuiteError(f"{manifest_path}: task {task.id!r} has a bad commit_tree")
            if task.commit_tree is not None and task.commit_tree != entry["commit_tree"]:
                raise SuiteError(f"{manifest_path}: task {task.id!r}: the manifest's commit_tree differs from the task's")
            task.commit_tree = entry["commit_tree"]
        if "cluster" in entry:
            task.cluster = entry["cluster"]
        loaded.append(task)
    return Suite(
        id=suite_id, version=version, split=split, frozen=frozen,
        manifest_sha256=hashlib.sha256(raw).hexdigest(), path=manifest_path, runner=runner,
        evaluated_commit=evaluated, engines=engines, arms=arms, tasks=loaded,
    )


def load_dev(manifest_path: Path) -> Suite:
    """A dev suite (in the repository). Refuses a held-out manifest."""
    return _parse(Path(manifest_path), allow_held_out=False)


def _load_held_out(manifest_path: Path, *, checked=None) -> Suite:
    """Only eval/heldout.py calls this, after its checks. A test holds that to be so."""
    suite = _parse(Path(manifest_path), allow_held_out=True, checked=checked)
    if suite.split != "held_out":
        raise SuiteError(f"{manifest_path}: the held-out guard opens held-out suites only")
    return suite
