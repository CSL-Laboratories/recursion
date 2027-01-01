"""check_release_commit.py: refuse a release build of a commit that is off master or lacks green CI.

The shared release builder runs this before it builds or attests anything, so a refused commit never
reaches PyPI, TestPyPI or a public attestation. No event, ref or input skips it: a ``dry-run`` writes
its attestations to the public transparency log too, so it is held to the same rules. A build needs:

* the checked-out commit to be the commit the run was started for;
* a full-history checkout whose ``origin/master`` contains that commit;
* GitHub Actions check runs named ``linux``, ``windows``, ``package`` and ``linux-314t`` on that commit,
  every one of them completed with success.

A tag pushed before CI on master has finished is refused; re-run the release once CI is green. The
check runs of a public repository are read without a token. Only HTTP 200 answers count, and every
check run needs its own id, so overlapping pages cannot hide one. Standard library only. Exit 0 when
the guard passes, 1 otherwise, with one line on stderr.
"""

from __future__ import annotations

import http.client
import json
import math
import os
import re
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Mapping

REQUIRED_CHECKS = ("linux", "windows", "package", "linux-314t")
MASTER = "refs/remotes/origin/master"
CHECKS_APP = "github-actions"
PAGE_SIZE = 100
MAX_PAGES = 10
MAX_BODY = 32 << 20
COMMIT = re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}")
REPOSITORY = re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+")


class Refused(Exception):
    """The commit may not be released; the message says why."""


def _one_line(text: object) -> str:
    """One line of printable ASCII, whatever an API answer or git put into the message."""
    return "".join(char if " " <= char <= "~" else ascii(char)[1:-1] for char in str(text))


def _git(run: Callable, *args: str) -> tuple[int, str]:
    # A local refs/replace entry could graft an unreviewed commit onto master's history.
    done = run(["git", "--no-replace-objects", *args], capture_output=True, text=True, timeout=60, check=False)
    return done.returncode, (done.stdout or "").strip()


def commit_of(run: Callable, rev: str) -> str:
    if not rev or rev.startswith("-"):
        raise Refused(f"{rev!a} is not the name of a commit")
    code, out = _git(run, "rev-parse", "--verify", "--quiet", rev + "^{commit}")
    if code != 0 or not COMMIT.fullmatch(out):
        raise Refused(f"cannot read the commit of {rev}")
    return out


def check_ancestry(run: Callable, sha: str) -> str:
    """Return the checked-out commit once it is the run's commit and is on origin/master."""
    head = commit_of(run, "HEAD")
    if head != commit_of(run, sha):
        raise Refused(f"the checked-out commit {head} is not the commit {sha} of this run")
    code, out = _git(run, "rev-parse", "--is-shallow-repository")
    if code != 0 or out != "false":
        raise Refused("the guard needs a full-history checkout (fetch-depth: 0)")
    commit_of(run, MASTER)
    code, _ = _git(run, "merge-base", "--is-ancestor", head, MASTER)
    if code == 1:
        raise Refused(f"commit {head} is not on master")
    if code != 0:
        raise Refused(f"git merge-base failed with exit status {code}")
    return head


def _unique(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise Refused("the check-runs response repeats a key")
    return result


def _finite(token: str) -> float:
    value = float(token)
    if not math.isfinite(value):
        raise Refused(f"the check-runs response holds {token}, which is not a finite number")
    return value


def _origin(url: object) -> tuple[str, str]:
    parts = urllib.parse.urlsplit(url if isinstance(url, str) else "")
    return parts.scheme, parts.netloc


def fetch_json(url: str) -> object:
    request = urllib.request.Request(url, headers={
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "recursion-release-guard",
    })
    with urllib.request.urlopen(request, timeout=30) as response:
        # urlopen lets every 2xx through; a 202 or 206 body may be incomplete.
        status = getattr(response, "status", None)
        if status != 200:
            raise Refused(f"the check-runs request answered HTTP {status}, not 200")
        # urlopen follows a redirect to any host, and from https to http.
        if _origin(getattr(response, "url", None)) != _origin(url):
            raise Refused("the check-runs request was answered by another server")
        body = response.read(MAX_BODY + 1)
        if len(body) > MAX_BODY:
            raise Refused(f"the check-runs response is larger than {MAX_BODY} bytes")
        body += response.read()  # a sized read hides a short body; this one raises IncompleteRead
    try:
        return json.loads(body.decode("utf-8"), object_pairs_hook=_unique,
                          parse_constant=_finite, parse_float=_finite)
    except RecursionError:
        raise Refused("the check-runs response is nested too deeply") from None


def check_runs(fetch: Callable[[str], object], api: str, repo: str, sha: str) -> list:
    """Return every check run of the commit, each with its own id, or raise Refused."""
    runs: list = []
    seen_ids: set[int] = set()
    total = None
    for page in range(1, MAX_PAGES + 1):
        data = fetch(f"{api}/repos/{repo}/commits/{sha}/check-runs?filter=latest&per_page={PAGE_SIZE}&page={page}")
        if not isinstance(data, dict) or not isinstance(data.get("check_runs"), list) \
                or type(data.get("total_count")) is not int:
            raise Refused("the check-runs response is malformed")
        if total is not None and data["total_count"] != total:
            raise Refused("the check runs changed while they were read; re-run the release")
        total = data["total_count"]
        for item in data["check_runs"]:
            rid = item.get("id") if isinstance(item, dict) else None
            if not isinstance(rid, int) or isinstance(rid, bool) or rid <= 0:
                raise Refused("a check run has no valid id")
            if rid in seen_ids:
                raise Refused(f"check run {rid} was returned twice; re-run the release")
            seen_ids.add(rid)
            runs.append(item)
        if len(seen_ids) >= total or not data["check_runs"]:
            break
    if len(seen_ids) != total:
        raise Refused(f"read {len(seen_ids)} of {total} check runs")
    return runs


def verify_checks(runs: list, sha: str) -> None:
    results: dict[str, list[tuple[object, object]]] = {name: [] for name in REQUIRED_CHECKS}
    for item in runs:
        if not isinstance(item, dict):
            raise Refused("a check run is malformed")
        name = item.get("name")
        if not isinstance(name, str):
            raise Refused("a check run has no name")
        if name not in results:
            continue
        app = item.get("app")
        if not isinstance(app, dict) or app.get("slug") != CHECKS_APP:
            raise Refused(f"check {name} was not reported by GitHub Actions")
        if item.get("head_sha") != sha:
            raise Refused(f"check {name} is for another commit")
        results[name].append((item.get("status"), item.get("conclusion")))
    for name, found in results.items():
        if not found:
            raise Refused(f"required check {name} has not run on {sha}")
        for status, conclusion in found:
            if (status, conclusion) != ("completed", "success"):
                raise Refused(f"required check {name} is {status}/{conclusion}, not completed/success")


def _need(environ: Mapping[str, str], key: str) -> str:
    value = environ.get(key, "")
    if not value:
        raise Refused(f"{key} is not set")
    return value


def guard(environ: Mapping[str, str], run: Callable, fetch: Callable[[str], object]) -> str:
    """Return a one-line verdict when the build may go on; raise Refused otherwise."""
    sha = _need(environ, "GITHUB_SHA")
    if not COMMIT.fullmatch(sha):
        raise Refused("GITHUB_SHA is not a commit id")
    repo = _need(environ, "GITHUB_REPOSITORY")
    if not REPOSITORY.fullmatch(repo) or {".", ".."} & set(repo.split("/")):
        raise Refused("GITHUB_REPOSITORY is not owner/name")
    api = _need(environ, "GITHUB_API_URL").rstrip("/")
    if not api.startswith("https://"):
        raise Refused("GITHUB_API_URL is not https")
    head = check_ancestry(run, sha)
    verify_checks(check_runs(fetch, api, repo, head), head)
    return f"commit {head} is on master and its required checks are green"


def main(argv: list[str] | None = None, *, environ: Mapping[str, str] | None = None,
         run: Callable = subprocess.run, fetch: Callable[[str], object] = fetch_json) -> int:
    args = sys.argv[1:] if argv is None else argv
    if args:
        print("usage: check_release_commit.py", file=sys.stderr)
        return 1
    try:
        verdict = guard(os.environ if environ is None else environ, run, fetch)
    except (Refused, OSError, ValueError, subprocess.SubprocessError, urllib.error.URLError,
            http.client.HTTPException) as error:
        print(f"release guard: {_one_line(error)}", file=sys.stderr)
        return 1
    print(f"release guard: {verdict}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
