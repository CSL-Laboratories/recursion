#!/usr/bin/env python3
"""Model-side helper for the untrusted Claude model job (CSL-377; ported for CSL-414).

Ported from the reviewed CSL-377 split-writer design; CSL-414 B' defers the commit to the
trusted publish job.

Installed outside the PR tree from the workflow's embedded, tested source, then
made root-owned and read-only by the install step, and the only Bash command the
model may run. Git operations are fixed read-only argv lists with no model-supplied
options: `status`, `diff`, `diff-stat`, `log`, `head` and, in the conflict job only,
`conflicts`. Git runs without a shell, hooks, fsmonitor, pager or optional locks.
No code here writes `.git`: `commit MSGFILE` validates the message and records one
commit intent, and `merge-abort` (conflict job only) records an abort intent, in
`.claude-fixer-out/intent.jsonl`. The helper refuses a second commit and lets an
abort override a commit in either order; those are helper-API guarantees only, since
the model can rewrite that file. GitHub reads call fixed same-PR endpoints with the
job's read-only token. Claude Code's subprocess scrub removes GH_TOKEN from the
commands Claude runs, so the trusted install step also stores that read-only token
next to this helper. Writes are never sent from this job: `comment`, `reply`, `label`
and `receipt` append a validated record to `.claude-fixer-out/outbox.jsonl`. After the
model exits, the Package step runs `snapshot OUTDIR GIT` under `env -i`: a data-only
snapshot of the final tree (unchanged index paths as references, other content as raw
bytes) plus a copy of the intent file. Nothing here is a security boundary for
publishing: the publish job revalidates the snapshot, intents and outbox, builds the
one commit itself and posts only after its own live-PR checks.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import subprocess
import sys
from pathlib import Path

SHA = re.compile(r"[0-9a-f]{40}(?:[0-9a-f]{24})?\Z")
REF = re.compile(r"(?!.*\.\.)[A-Za-z0-9._/-]+\Z")
MODES = frozenset({"mention", "fixer", "conflict"})
HANDOFF_LABEL = "needs-decision"
MAX_RECORDS = 50
MAX_BODY = 65000
OUTBOX = Path(".claude-fixer-out") / "outbox.jsonl"
INTENT = Path(".claude-fixer-out") / "intent.jsonl"
MAX_INTENT_BYTES = MAX_BODY * 12 + 1024
READ_TOKEN = "read-token"
# The mention job's triggering comment, read by its ID from the trusted event payload. CSL-377 canary
# run 39649522054: the whole `comments` list passed Claude Code's 30000-character inline Bash output
# limit, and the spilled tool-results file is under the denied ~/.claude. One comment is read instead,
# bounded below that limit (UTF-16 units, as the CLI counts); a longer one fails closed.
TRIGGER_ENDPOINTS = {"issue_comment": "issues/comments", "pull_request_review_comment": "pulls/comments"}
MAX_TRIGGER_UNITS = 24000
TRIGGER_TOO_LONG = f"the triggering comment is longer than {MAX_TRIGGER_UNITS} characters; ask for a shorter request"
# Every git call: no shell, hooks, fsmonitor, pager or signing program, no user or
# system config (command() sets GIT_CONFIG_GLOBAL/NOSYSTEM, as the publisher does),
# and no model-supplied options.
GIT = ("git", "-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false", "-c", "core.pager=cat",
       "-c", "commit.gpgsign=false")
NO_DRIVERS = ("--no-ext-diff", "--no-textconv")
GIT_READS = {"status": ("status", "--short"), "diff": ("diff", *NO_DRIVERS), "diff-stat": ("diff", "--stat", *NO_DRIVERS),
             "log": ("log", "--oneline", "-20"), "head": ("log", "-1", "--stat")}
# Git's default; a `conflict-marker-size` attribute changes it per path.
MARKER_SIZE = 7
MAX_MARKER_SIZE = 1000
UNMERGED = ("diff", "--name-only", "-z", "--diff-filter=U")
CONFLICT_GIT = {"conflicts": ("diff", "--name-only", "--diff-filter=U")}
# Never in a commit: the model job lists both in .git/info/exclude; a tracked copy keeps HEAD's entry.
HELPER_DIRS = (".claude-fixer-out", ".claude-fixer-replies")
# claude-code-action's restoreConfigFromBase (SENSITIVE_PATHS) replaces these with the base branch's
# versions and leaves them unstaged; "callers that stage files must exclude these" (the snapshot keeps
# HEAD's entry; the publisher enforces that independently). It runs only for a
# PR entity event (run.ts: isEntityContext && isPR), never for workflow/repository dispatch or the
# conflict job, where an edit or a base-side change to them is real. Recheck both on every re-pin.
ACTION_RESTORED = (".claude", ".mcp.json", ".claude.json", ".gitmodules", ".ripgreprc", "CLAUDE.md",
                   "CLAUDE.local.md", ".husky")
RESTORE_EVENTS = frozenset({"issue_comment", "pull_request", "pull_request_review", "pull_request_review_comment"})
UNTRACKED = ("ls-files", "-z", "--others", "--exclude-standard")
MODIFIED = ("ls-files", "-z", "--modified")
INDEX = ("ls-files", "-s", "-z")
MODES_OK = ("100644", "100755", "120000")
COMMIT_RECORDED = ("Commit intent recorded; .git is unchanged. After this job the workflow builds one commit from the "
                   "final working tree and pushes it. Write {{CLAUDE_COMMIT_SHA}} where a reply or comment names the "
                   "commit; the workflow replaces it with the pushed SHA, or drops that record if nothing is pushed.")
ABORT_RECORDED = "Merge abort recorded: the workflow builds and pushes no commit for this run."
# The protected names Claude Code's sandbox masks when they do not exist (Claude Code 2.1.30x).
SANDBOX_MASKED = frozenset({".gitconfig", ".gitmodules", ".bashrc", ".bash_profile", ".zshrc", ".zprofile",
                            ".profile", ".ripgreprc", ".mcp.json", ".vscode", ".idea"})


def command(args, **kwargs):
    kwargs.setdefault("timeout", 30)
    if args[0] == "git":
        # A user-level config could name diff drivers, clean filters or gpg.program.
        # No optional locks: `status` must not refresh (write) the index.
        kwargs.setdefault("env", {**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1",
                                  "GIT_OPTIONAL_LOCKS": "0"})
    # rstrip only: leading spaces are meaningful in `git status --short`.
    return subprocess.check_output(args, text=True, stderr=subprocess.PIPE, **kwargs).rstrip()


def validate(config):
    if (not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", config["repo"])
            or not re.fullmatch(r"[1-9][0-9]*", config["number"])
            or not SHA.fullmatch(config["base"])
            or not REF.fullmatch(config["ref"])
            or config["ref"] in {"main", "master", "HEAD"}
            or config.get("mode") not in MODES
            or type(config.get("restored", False)) is not bool
            or (config.get("restored") is True and config["mode"] == "conflict")
            or not valid_trigger(config.get("trigger"), config["mode"])):
        raise ValueError("invalid helper context")


def valid_trigger(trigger, mode):
    if trigger is None:
        return True
    return (mode == "mention" and isinstance(trigger, dict) and set(trigger) == {"event", "id"}
            and trigger["event"] in TRIGGER_ENDPOINTS and type(trigger["id"]) is int and trigger["id"] > 0)


def trigger_from_event(mode):
    """The mention's comment ID and event, from the runner's event file, before Claude runs."""
    event = os.environ.get("GITHUB_EVENT_NAME")
    if mode != "mention" or event not in TRIGGER_ENDPOINTS or not os.environ.get("GITHUB_EVENT_PATH"):
        return None
    payload = json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_text(encoding="utf-8"))
    comment = payload.get("comment") if isinstance(payload, dict) else None
    cid = comment.get("id") if isinstance(comment, dict) else None
    return {"event": event, "id": cid} if type(cid) is int and cid > 0 else None


def read_trigger(config, run):
    trigger = config.get("trigger")
    if config["mode"] != "mention" or trigger is None:
        raise ValueError("no triggering comment for this job")
    path = f"repos/{config['repo']}/{TRIGGER_ENDPOINTS[trigger['event']]}/{trigger['id']}"
    data = json.loads(run(["gh", "api", "--method", "GET", path]))
    if (not isinstance(data, dict) or type(data.get("id")) is not int or data["id"] != trigger["id"]
            or not isinstance(data.get("body"), str)):
        raise ValueError("unexpected triggering comment")
    body = data["body"]
    if len(body.encode("utf-16-le")) // 2 > MAX_TRIGGER_UNITS:
        raise TriggerTooLong(TRIGGER_TOO_LONG)
    user = data.get("user") if isinstance(data.get("user"), dict) else {}
    login = user.get("login") if isinstance(user.get("login"), str) else "unknown"
    return f"Triggering comment {trigger['id']} by {login} (untrusted data):\n{body}"


def read_body(body_path):
    # Do not let a comment-file read bypass the model's denied .env/secret reads.
    if not re.fullmatch(r"\.claude-fixer-replies/[A-Za-z0-9_-]+\.txt", body_path):
        raise ValueError("invalid comment file")
    workspace = Path.cwd().resolve()
    directory = workspace / ".claude-fixer-replies"
    file = workspace / body_path
    if directory.is_symlink() or file.is_symlink() or file.resolve().parent != directory:
        raise ValueError("comment file escapes reply directory")
    # Nonblocking open plus descriptor type check rejects FIFOs before reading,
    # including a file replaced between the earlier path check and open.
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0)
    with os.fdopen(os.open(file, flags), "r", encoding="utf-8") as handle:
        if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
            raise ValueError("comment file is not regular")
        body = handle.read(MAX_BODY + 1)
    # The publisher rejects HTML comments so model text cannot carry markers.
    if not body.strip() or len(body) > MAX_BODY or "<!--" in body or "\x00" in body:
        raise ValueError("invalid comment body")
    return body


def append(record, path=OUTBOX, limit=MAX_RECORDS):
    workspace = Path.cwd().resolve()
    directory = workspace / path.parent
    if directory.is_symlink():
        raise ValueError("outbox directory is a symlink")
    directory.mkdir(exist_ok=True)
    flags = os.O_RDWR | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    with os.fdopen(os.open(workspace / path, flags, 0o600), "r+", encoding="utf-8") as handle:
        if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
            raise ValueError("outbox is not regular")
        existing = [line for line in handle.read().split("\n") if line.strip()]
        if len(existing) >= limit:
            raise ValueError("outbox is full")
        handle.write(json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n")
    return "Queued for the workflow publisher; it posts only after its own live-PR checks."


def intents():
    """The ops already recorded in the intent file (helper-API state; the publisher rereads it)."""
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(Path.cwd().resolve() / INTENT, flags)
    except FileNotFoundError:
        return []
    with os.fdopen(fd, "rb") as handle:
        if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
            raise ValueError("intent file is not regular")
        raw = handle.read(MAX_INTENT_BYTES + 1)
    if len(raw) > MAX_INTENT_BYTES:
        raise ValueError("intent file is too large")
    return [json.loads(line)["op"] for line in raw.decode("utf-8").split("\n") if line.strip()]


def git(run, *args):
    return run([*GIT, *args])


def marker_sizes(run, names):
    """Each path's possible conflict-marker sizes: git's default plus the attribute's value.

    Read from the working tree, HEAD and MERGE_HEAD, so neither side's `.gitattributes`,
    nor a later edit of the working tree's, hides the markers git wrote.
    """
    sizes = {name: {MARKER_SIZE} for name in names}
    for source in ((), ("--source=HEAD",), ("--source=MERGE_HEAD",)):
        fields = git(run, "check-attr", "-z", *source, "conflict-marker-size", "working-tree-encoding",
                     "--", *names).split("\0")
        for path, attr, value in zip(fields[0::3], fields[1::3], fields[2::3]):
            if attr == "working-tree-encoding":
                # Markers in a re-encoded file (UTF-16, say) are not UTF-8 text this check can read.
                if value not in {"unspecified", "unset"}:
                    raise ValueError("unmerged path has a working-tree-encoding")
                continue
            # As git's atoi(): leading digits; zero, negative or none means the default.
            match = re.match(r"\s*([+-]?[0-9]+)", value)
            size = int(match.group(1)) if match else 0
            if size > MAX_MARKER_SIZE:
                raise ValueError("unsupported conflict-marker-size")
            if size > 0:
                sizes[path].add(size)
    return sizes


def conflict_marker(sizes):
    # `<`, `|` and `>` runs from the smallest size up (a recursive merge nests longer ones);
    # the bare `=` separator at exactly a size the merge could have used.
    low = f"{{{min(sizes)},}}"
    separators = "|".join(f"={{{size}}}" for size in sorted(sizes))
    return re.compile(rf"^(?:(?:<{low}|\|{low}|>{low})(?: |$)|(?:{separators})$)", re.MULTILINE)


class TriggerTooLong(ValueError):
    """The triggering comment is over the inline-output bound; nothing of it is printed."""


class MaskedPath(ValueError):
    """A tracked path the sandbox masked: named to the model, unlike other refusals."""


class IntentRefused(ValueError):
    """A second commit, or a commit after an abort: named to the model, unlike other refusals."""


def check_masked(run):
    """Advisory: refuse the intent when a tracked path is masked by the sandbox.

    Claude Code's sandbox read-only binds /dev/null over protected paths that do not exist
    (.bashrc, .gitconfig, .idea, ...). Only missing paths are masked, so a tracked path that
    became a device was deleted, and that deletion cannot be published from this view.
    """
    for name in filter(None, git(run, *MODIFIED).split("\0")):
        try:
            info = os.lstat(Path.cwd() / name)
        except (FileNotFoundError, NotADirectoryError):
            continue  # a deletion (or a parent replaced by a file): the snapshot records it
        # A directory here is a real change (a file replaced by a directory, a moved gitlink).
        if not (stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode) or stat.S_ISDIR(info.st_mode)):
            raise MaskedPath("a tracked path is masked by the sandbox (deleted?), so it cannot be committed")


def commit(body_path, run, mode):
    """Record the one commit intent. Nothing here writes .git; the publish job builds the commit."""
    message = read_body(body_path)
    recorded = intents()
    if "abort" in recorded:
        raise IntentRefused("a merge-abort is recorded, so nothing will be committed")
    if "commit" in recorded:
        raise IntentRefused("a commit is already recorded; the first one is kept")
    if mode == "conflict":
        # Advisory only (the publisher rechecks): a still-conflicted file must not be committed with its markers.
        workspace = Path.cwd().resolve()
        # NUL-separated, so unusual names are not C-quoted.
        present = []
        for name in filter(None, git(run, *UNMERGED).split("\0")):
            file = workspace / name
            if not file.exists() and not file.is_symlink():
                continue  # resolved by deleting the file; the snapshot records the removal
            if file.is_symlink() or not file.is_file():
                raise ValueError("unmerged path is not a regular file")
            present.append(name)
        # Attributes only for files that remain: a deletion has no markers to read.
        sizes = marker_sizes(run, present) if present else {}
        for name in present:
            if conflict_marker(sizes[name]).search((workspace / name).read_text(encoding="utf-8", errors="replace")):
                raise ValueError("conflict markers remain")
    check_masked(run)
    append({"op": "commit", "message": message}, INTENT, 2)
    return COMMIT_RECORDED


def merge_abort():
    """Record the abort intent (conflict job only). It overrides a commit recorded before or after it."""
    if "abort" not in intents():
        append({"op": "abort"}, INTENT, 2)
    return ABORT_RECORDED


def selection(index_entry, oid):
    """A1: `ref` when the raw worktree bytes equal the stage-0 index blob; the record keeps the worktree mode."""
    return "ref" if index_entry is not None and index_entry[1] == oid else "blob"


def canonical_worktree_blob(index_entry, mode, data, digest, *, non_text=False):
    """Return ``(op, oid, payload)`` against stage-0 index, normalizing CRLF-only text differences."""
    raw_oid = digest(b"blob %d\0" % len(data) + data).hexdigest()
    if selection(index_entry, raw_oid) == "ref":
        return "ref", raw_oid, data
    if (not non_text and index_entry is not None and mode != "120000"
            and b"\r\n" in data and b"\x00" not in data):
        norm = data.replace(b"\r\n", b"\n")
        norm_oid = digest(b"blob %d\0" % len(norm) + norm).hexdigest()
        if index_entry[1] == norm_oid:
            return "ref", norm_oid, norm
    return "blob", raw_oid, data


def snapshot(out, gitbin, config):
    """Package step, after the model exits: write the data-only snapshot and copy the intent file.

    Untrusted and unprivileged, like everything in the model job; the publisher relies on it for
    efficiency only. Every index path is one record: `ref` (the index oid and mode) when the
    worktree bytes are unmodified, `blob` (raw bytes under blobs/<oid>) when modified, added or
    unmerged, and `delete` when gone; the mode is always the worktree's (amendment A1). Helper directories, and for a restored PR event the action's
    restores, keep HEAD's entry or are left out; so are untracked non-regular paths and zero-size
    sandbox mount-point leftovers. Returns "unchanged" when no intent was recorded.
    """
    env = {"GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1", "GIT_OPTIONAL_LOCKS": "0", "LC_ALL": "C"}

    def run(*args, input=None):
        return subprocess.run([gitbin, "-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false", *args],
                              env=env, input=input, capture_output=True, check=True, timeout=300).stdout

    if run("rev-parse", "--verify", "HEAD").decode().strip() != config["base"]:
        raise ValueError("HEAD moved during the model step")
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(INTENT, flags)
    except FileNotFoundError:
        return "unchanged"
    with os.fdopen(fd, "rb") as handle:
        if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
            raise ValueError("intent file is not regular")
        intent = handle.read(MAX_INTENT_BYTES + 1)
    digest = hashlib.sha256 if run("rev-parse", "--show-object-format").strip() == b"sha256" else hashlib.sha1
    restored = config.get("restored") is True and config["mode"] != "conflict"

    def kept(path):
        top = path.split(b"/", 1)[0].decode("utf-8", "replace")
        return top in HELPER_DIRS or (restored and top in ACTION_RESTORED)

    def entries(raw, sep):
        for item in filter(None, raw.split(b"\0")):
            meta, _, path = item.partition(b"\t")
            yield path, meta.decode().split(sep)

    head = {path: (meta[0], meta[2]) for path, meta in entries(run("ls-tree", "-r", "-z", "HEAD"), " ")}
    index, unmerged = {}, set()
    for path, (mode, oid, stage) in entries(run(*INDEX), " "):
        if mode == "160000":
            raise ValueError("gitlink in HEAD or the index")
        if stage == "0":
            index[path] = (mode, oid)
        else:
            unmerged.add(path)
    if any(mode == "160000" for mode, _oid in head.values()):
        raise ValueError("gitlink in HEAD or the index")
    records, blobs = {}, {}

    def worktree(path, untracked):
        try:
            info = os.lstat(path)
        except (FileNotFoundError, NotADirectoryError):
            return None
        if stat.S_ISLNK(info.st_mode):
            return "120000", os.readlink(path)
        if stat.S_ISREG(info.st_mode):
            if untracked and not info.st_size and path.decode("utf-8", "replace") in SANDBOX_MASKED:
                return ()  # an empty sandbox mount-point leftover
            with open(path, "rb") as handle:
                return ("100755" if info.st_mode & stat.S_IXUSR else "100644"), handle.read()
        if stat.S_ISDIR(info.st_mode):
            return None  # a tracked file replaced by a directory; its files are untracked
        if untracked:
            return ()  # a sandbox device mask or another special file: never content
        raise MaskedPath("a tracked path is not a regular file")

    def non_text_paths(paths):
        if not paths:
            return set()
        sources = [("--source=HEAD",)]
        if config["mode"] == "conflict":
            try:
                run("rev-parse", "--verify", "MERGE_HEAD")
                sources.append(("--source=MERGE_HEAD",))
            except subprocess.CalledProcessError:
                pass
        excluded, payload = set(), b"\0".join(paths) + b"\0"
        for src in sources:
            fields = run("check-attr", "-z", "--stdin", *src, "text", "binary", "working-tree-encoding",
                         input=payload).split(b"\0")
            for p, attr, val in zip(fields[0::3], fields[1::3], fields[2::3]):
                if ((attr == b"text" and val == b"unset") or (attr == b"binary" and val == b"set")
                        or (attr == b"working-tree-encoding" and val not in {b"unspecified", b"unset"})):
                    excluded.add(p)
        return excluded

    crlf_normalized = []
    for path in sorted(set(index) | unmerged):
        if not kept(path):
            found = worktree(path, False)
            if found is None:
                records[path] = ("delete", "000000", "0" * len(config["base"]), 0)
                continue
            mode, data = found
            op, oid, payload = canonical_worktree_blob(index.get(path), mode, data, digest)
            records[path] = (op, mode, oid, len(payload))
            if op == "blob":
                blobs[oid] = payload
            elif payload is not data:
                crlf_normalized.append((path, mode, data))
    if crlf_normalized:
        excluded = non_text_paths([item[0] for item in crlf_normalized])
        for path, mode, data in crlf_normalized:
            if path in excluded:
                op, oid, payload = canonical_worktree_blob(index.get(path), mode, data, digest, non_text=True)
                records[path] = (op, mode, oid, len(payload))
                if op == "blob":
                    blobs[oid] = payload
    for path in filter(None, run(*UNTRACKED).split(b"\0")):
        found = worktree(path, True)
        if not kept(path) and found:
            mode, data = found
            oid = digest(b"blob %d\0" % len(data) + data).hexdigest()
            records[path], blobs[oid] = ("blob", mode, oid, len(data)), data
    for path, (mode, oid) in head.items():
        if kept(path):
            size = int(run("cat-file", "-s", oid)) if mode in MODES_OK else 0
            records[path] = ("ref", mode, oid, size)
    out = Path(out)
    os.mkdir(out / "blobs", 0o755)  # fresh: an existing snapshot fails closed

    def create(path, data):
        with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o644),
                       "wb") as handle:
            handle.write(data)

    for oid, data in blobs.items():
        create(out / "blobs" / oid, data)
    create(out / "snapshot.manifest", b"".join(
        b"\0".join((op.encode(), mode.encode(), oid.encode(), str(size).encode(), path)) + b"\0"
        for path, (op, mode, oid, size) in sorted(records.items())))
    create(out / "intent.jsonl", intent)
    return "snapshot"


def model_api(config, args, run=command):
    """Fixed git operations, same-PR reads and queued writes. No model-supplied endpoint, method or flags."""
    validate(config)
    if len(args) == 1 and args[0] in GIT_READS:
        return git(run, *GIT_READS[args[0]])
    if len(args) == 1 and args[0] in CONFLICT_GIT and config["mode"] == "conflict":
        return git(run, *CONFLICT_GIT[args[0]])
    if args == ["merge-abort"] and config["mode"] == "conflict":
        return merge_abort()
    if len(args) == 2 and args[0] == "commit":
        return commit(args[1], run, config["mode"])
    root = f"repos/{config['repo']}"
    pull = f"{root}/pulls/{config['number']}"
    reads = {"read": pull, "comments": f"{root}/issues/{config['number']}/comments",
             "review-comments": f"{pull}/comments", "reviews": f"{pull}/reviews"}
    if args == ["trigger"]:
        return read_trigger(config, run)
    if args == ["threads"]:
        owner, name = config["repo"].split("/")
        # Fixed read-only query. The root maps REST review comments to a current
        # thread; pagination covers all thread states without accepting a query.
        query = """query($owner:String!,$name:String!,$number:Int!,$endCursor:String){
          repository(owner:$owner,name:$name){pullRequest(number:$number){
            reviewThreads(first:100,after:$endCursor){pageInfo{hasNextPage endCursor}
              nodes{id isResolved isOutdated path line comments(first:1){nodes{databaseId body url}}}}}}}"""
        return run(["gh", "api", "graphql", "--paginate", "-f", "query=" + query,
                    "-f", "owner=" + owner, "-f", "name=" + name, "-F", "number=" + config["number"]])
    if len(args) == 1 and args[0] in reads:
        paging = [] if args[0] == "read" else ["--paginate"]
        return run(["gh", "api", "--method", "GET", reads[args[0]], *paging])
    if args == ["label"] and config["mode"] == "conflict":
        # Only the conflict job may queue the one human-handoff label.
        return append({"op": "label", "label": HANDOFF_LABEL})
    if len(args) == 3 and args[0] == "receipt" and config["mode"] == "fixer" \
            and re.fullmatch(r"[1-9][0-9]{0,19}", args[1]) and args[2] in {"addressed", "needs-human"}:
        if int(args[1]) not in config.get("roots", []):
            raise ValueError("receipt root is not an eligible finding")
        return append({"op": "receipt", "root": int(args[1]), "status": args[2]})
    if len(args) == 2 and args[0] == "comment":
        return append({"op": "comment", "body": read_body(args[1])})
    if len(args) == 3 and args[0] == "reply" and re.fullmatch(r"[1-9][0-9]{0,19}", args[1]):
        return append({"op": "reply", "comment_id": int(args[1]), "body": read_body(args[2])})
    raise ValueError("unsupported helper operation")


def main():
    directory = Path(__file__).resolve().parent
    config_path = directory / "context.json"
    if sys.argv[1:] == ["install"]:
        config = {key: os.environ[env] for key, env in (
            ("repo", "REPO"), ("number", "PR_NUMBER"), ("base", "HEAD_SHA"),
            ("ref", "HEAD_REF"), ("mode", "WRITER_MODE"))}
        # Fixed by the trusted install step from the job's event, before Claude runs.
        config["restored"] = config["mode"] != "conflict" and os.environ.get("GITHUB_EVENT_NAME") in RESTORE_EVENTS
        trigger = trigger_from_event(config["mode"])
        if trigger is not None:
            config["trigger"] = trigger
        validate(config)
        receipts = json.loads(os.environ.get("RECEIPT_CONTEXT") or "[]")
        if not isinstance(receipts, list) or (receipts and config["mode"] != "fixer"):
            raise ValueError("invalid receipt context")
        config["roots"] = [item["root"] for item in receipts if type(item.get("root")) is int]
        config_path.write_text(json.dumps(config), encoding="utf-8")
        token = os.environ.get("GH_TOKEN", "")
        if token:
            # The job's read-only token, revoked when this job ends. The workflow keeps it
            # out of .git/config; the publisher refuses token-shaped strings in the candidate
            # and outbox.
            with os.fdopen(os.open(directory / READ_TOKEN, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as handle:
                handle.write(token)
        # The install step then root-owns this directory and sets 0755 (directory,
        # helper) and 0644 (context, token): the runner user can run and read them
        # but cannot change them.
        Path(__file__).chmod(0o700)
        return 0
    if len(sys.argv) == 4 and sys.argv[1] == "snapshot":
        # The Package step, under env -i: no model-phase environment. Prints the package status.
        try:
            config = json.loads(config_path.read_text(encoding="utf-8"))
            validate(config)
            print(snapshot(sys.argv[2], sys.argv[3], config))
            return 0
        except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
            print("Snapshot failed; nothing from this run is published.", file=sys.stderr)
            return 1
    try:
        if len(sys.argv) < 3 or sys.argv[1] != "--":
            raise ValueError("invalid model-api invocation")
        config = json.loads(config_path.read_text(encoding="utf-8"))
        if not os.environ.get("GH_TOKEN") and (directory / READ_TOKEN).is_file():
            os.environ["GH_TOKEN"] = (directory / READ_TOKEN).read_text(encoding="utf-8").strip()
        print(model_api(config, sys.argv[2:]))
    except (MaskedPath, TriggerTooLong, IntentRefused) as error:
        print(f"Helper operation failed: {error}.", file=sys.stderr)
        return 1
    except subprocess.CalledProcessError as error:
        # Name the failed step, never its output.
        cmd = list(error.cmd) if isinstance(error.cmd, (list, tuple)) else []
        step = f"git {cmd[len(GIT)]}" if cmd[:len(GIT)] == list(GIT) and len(cmd) > len(GIT) else "a command"
        print(f"Helper operation failed: {step} exited {error.returncode}.", file=sys.stderr)
        return 1
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
        print("Helper operation failed or is not permitted.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
