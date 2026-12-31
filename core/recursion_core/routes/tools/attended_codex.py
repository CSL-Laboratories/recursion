"""Operator-attended Codex tool (lane DRIVER-CX). Run by the owner, or by a lane for the ``schema`` mode only.

Mode ``schema`` records what the installed Codex says its own app-server protocol is, so that no method or
field name in ``routes/codex.py`` rests on memory or on a source map. It runs two commands of the installed
binary and nothing else: ``codex --version`` and the binary's own generator,
``codex -c check_for_update_on_startup=false app-server generate-json-schema --out <scratch>``. Neither
signs in, reads a credential or starts a worker. It then writes one extract,
``app-server-<version>.json``, into the fixtures folder: every method name the protocol defines, in its
four tables, and a summary (required keys, property names and types, enum values) of each definition the
Codex driver touches. With ``--native <path>`` it also records whether the native binary contains the
exact literal texts the driver matches on (today one: the ChatGPT-auth error of the rate-limit read).

    python core/recursion_core/routes/tools/attended_codex.py schema \\
        --out core/recursion_core/routes/engines/fixtures/codex [--codex codex] [--native <codex binary>]

The operator-attended run of the driver (two turns, a resume, an approval denied then approved, the
process tree, stdout captured as fixtures) is a later mode of this tool and is not built yet.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import mmap
import os
import re
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

NO_UPDATE = ("-c", "check_for_update_on_startup=false")  # the same override routes/codex.py launches with
TABLES = {
    "client_requests": "ClientRequest.json",
    "client_notifications": "ClientNotification.json",
    "server_notifications": "ServerNotification.json",
    "server_requests": "ServerRequest.json",
}
# Definitions the Codex driver sends, reads or must answer. A name the installed protocol lacks is recorded
# under "missing", so a later version that drops one shows up as a fixture change, not as a silent gap.
DEFINITIONS = (
    "InitializeParams", "ClientInfo", "InitializeResponse", "JSONRPCErrorError",
    "GetAccountRateLimitsParams", "GetAccountRateLimitsResponse", "RateLimitSnapshot", "RateLimitWindow",
    "RateLimitReachedType",
    "AccountRateLimitsUpdatedNotification",
    "ThreadStartParams", "ThreadStartResponse", "ThreadResumeParams", "ThreadResumeResponse", "Thread",
    "ThreadStatus", "TurnStartParams", "TurnStartResponse", "UserInput", "TurnSteerParams",
    "TurnSteerResponse", "TurnInterruptParams", "TurnInterruptResponse",
    "TurnStartedNotification", "TurnCompletedNotification", "Turn", "TurnStatus", "TurnError",
    "CodexErrorInfo", "ErrorNotification", "ItemStartedNotification", "ItemCompletedNotification",
    "ThreadItem", "AgentMessageDeltaNotification", "ThreadTokenUsageUpdatedNotification", "ThreadTokenUsage",
    "TokenUsageBreakdown", "ModelReroutedNotification", "ServerRequestResolvedNotification",
    "AskForApproval", "SandboxMode", "SandboxPolicy",
    "CommandExecutionRequestApprovalParams", "CommandExecutionRequestApprovalResponse",
    "CommandExecutionApprovalDecision", "FileChangeRequestApprovalParams", "FileChangeRequestApprovalResponse",
    "FileChangeApprovalDecision", "PermissionsRequestApprovalParams", "PermissionsRequestApprovalResponse",
    "ToolRequestUserInputParams", "McpServerElicitationRequestParams", "DynamicToolCallParams",
    "ChatgptAuthTokensRefreshParams", "ApplyPatchApprovalParams", "ExecCommandApprovalParams",
)
# Literal texts routes/codex.py compares a vendor value with, checked against the native binary.
LITERALS = ("chatgpt authentication required to read rate limits",)
MAX_SCHEMA_BYTES = 64 * 1024 * 1024
_TAG = re.compile(r"[0-9A-Za-z][0-9A-Za-z.+_-]{0,63}")  # the version as a part of a file name


def _read_schema(path: Path) -> bytes:
    """A generated file's bytes. Only a regular file of a sane size: a FIFO blocks for ever, a link reads elsewhere."""

    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_SCHEMA_BYTES:
        raise ValueError(f"{path.name} is not a regular schema file")
    return path.read_bytes()


def _load_schema(path: Path) -> dict:
    try:
        doc = json.loads(_read_schema(path).decode("utf-8"))
    except RecursionError:
        raise ValueError(f"{path.name} nests too deeply") from None
    if not isinstance(doc, dict):
        raise ValueError(f"{path.name} is not a schema object")
    return doc


def _brief(node: object) -> object:
    """A compact, deterministic description of one schema node (no descriptions, no examples)."""

    if node is True:
        return "any"
    if not isinstance(node, dict):
        return node
    if "$ref" in node:
        return "ref:" + node["$ref"].rsplit("/", 1)[-1]
    if "allOf" in node and len(node["allOf"]) == 1:
        return _brief(node["allOf"][0])
    for key in ("anyOf", "oneOf"):
        if key in node:
            return {key: [_brief(item) for item in node[key]]}
    if "enum" in node:
        return {"enum": list(node["enum"])}
    if "const" in node:
        return {"enum": [node["const"]]}
    out: dict = {}
    if "type" in node:
        out["type"] = node["type"]
    if "properties" in node:
        out["properties"] = {name: _brief(sub) for name, sub in sorted(node["properties"].items())}
        out["required"] = sorted(node.get("required", []))
    if "items" in node:
        out["items"] = _brief(node["items"])
    return out or "any"


def _method_table(doc: dict) -> dict:
    table = {}
    for variant in doc.get("oneOf", []):
        props = variant.get("properties", {})
        method = props.get("method", {})
        names = method.get("enum") or [method.get("const")]
        if not isinstance(names, list) or not all(isinstance(name, str) for name in names):
            raise ValueError("a protocol variant has no method name")
        params = props.get("params")
        for name in names:  # a variant may stand for more than one method
            table[name] = _brief(params) if params is not None else None
    return dict(sorted(table.items()))


def _all_definitions(schema_dir: Path) -> dict:
    """Every named definition in the bundle, plus each top-level file's own schema under its title."""

    found: dict = {}
    for path in sorted(schema_dir.rglob("*.json")):
        doc = _load_schema(path)
        for name, sub in (doc.get("definitions") or {}).items():
            found.setdefault(name, sub)
        title = doc.get("title")
        if isinstance(title, str) and "oneOf" not in doc and title not in found:
            found[title] = doc
    return found


def extract(schema_dir: Path, version: str, *, experimental: bool = False, literals: dict | None = None,
            bundle_files: tuple[str, ...] = ("codex_app_server_protocol.schemas.json",
                                             "codex_app_server_protocol.v2.schemas.json")) -> dict:
    """The fixture: method tables and definition summaries read from a generated schema folder."""

    definitions = _all_definitions(schema_dir)
    digests = {}
    for name in (*bundle_files, *TABLES.values()):
        path = schema_dir / name
        if os.path.lexists(path):
            digests[name] = hashlib.sha256(_read_schema(path)).hexdigest()
    return {
        "codex_version": version,
        "generator": ["codex", *NO_UPDATE, "app-server", "generate-json-schema",
                      *(["--experimental"] if experimental else []), "--out", "<scratch>"],
        "experimental": experimental,
        "sha256": digests,
        **{key: _method_table(_load_schema(schema_dir / name))
           for key, name in TABLES.items()},
        "definitions": {name: _brief(definitions[name]) for name in DEFINITIONS if name in definitions},
        "missing": [name for name in DEFINITIONS if name not in definitions],
        "binary_literals": literals or {},
    }


def scan_literals(native: Path, texts: tuple[str, ...] = LITERALS) -> dict:
    """Whether each text occurs byte for byte in the native binary, with the binary's identity."""

    if isinstance(texts, str) or not all(isinstance(text, str) and text for text in texts):
        raise ValueError("texts is a list of non-empty texts")  # one text, iterated, is a list of its characters
    if not stat.S_ISREG(native.stat().st_mode):
        raise ValueError(f"{native.name} is not a regular file")
    digest, size = hashlib.sha256(), 0
    with native.open("rb") as fh:
        for block in iter(lambda: fh.read(1 << 20), b""):
            digest.update(block)
            size += len(block)
        if not size:  # an empty file cannot be mapped, and holds no text
            found = dict.fromkeys(texts, False)
        else:
            with mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ) as mm:
                found = {text: mm.find(text.encode("utf-8")) >= 0 for text in texts}
    return {"binary": native.name, "size": size, "sha256": digest.hexdigest(), "found": found}


def _run(argv: list[str]) -> str:
    # UTF-8 whatever the locale is, and no stdin: the command must not wait for, or read, the operator's terminal.
    done = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True, encoding="utf-8", errors="replace",
                          check=True, timeout=300)
    return done.stdout.strip()


def _write_whole(out: Path, text: str) -> None:
    """Put ``text`` at ``out`` in one step: a link there is replaced, never written through, and a stop part way
    leaves the old fixture whole."""

    fd, tmp = tempfile.mkstemp(prefix=".app-server-", suffix=".tmp", dir=out.parent)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(text.encode("utf-8"))
        os.chmod(tmp, 0o644)  # mkstemp gives 0600; the fixture is a repository file
        os.replace(tmp, out)
    except BaseException:
        os.unlink(tmp)
        raise


def schema_mode(args: argparse.Namespace) -> int:
    version = _run([args.codex, "--version"])
    tag = version.split()[-1] if version.split() else ""
    if len(version) > 200 or not version.isprintable() or not _TAG.fullmatch(tag):  # the tag names the output file
        raise ValueError(f"unexpected codex version: {version[:80]!r}")
    with tempfile.TemporaryDirectory(prefix="codex-schema-") as scratch:
        _run([args.codex, *NO_UPDATE, "app-server", "generate-json-schema", "--out", scratch])
        literals = scan_literals(Path(args.native)) if args.native else None
        doc = extract(Path(scratch), version, literals=literals)
    out = Path(args.out) / f"app-server-{tag}.json"
    _write_whole(out, json.dumps(doc, indent=1, sort_keys=True) + "\n")
    print(f"wrote {out} ({len(doc['client_requests'])} client requests, {len(doc['definitions'])} definitions, "
          f"missing {doc['missing']})")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="mode", required=True)
    schema = sub.add_parser("schema", help="record the installed app-server protocol as a fixture")
    schema.add_argument("--out", required=True, help="the fixtures folder (routes/engines/fixtures/codex)")
    schema.add_argument("--codex", default="codex", help="the codex command (default: codex)")
    schema.add_argument("--native", help="the native codex binary, to check the driver's literal texts")
    args = parser.parse_args(argv)
    return schema_mode(args)


if __name__ == "__main__":
    sys.exit(main())
