"""Helpers of the release tests: a disposable repository, a stand-in git that records every
subcommand it is asked to run, and runners for the release program and the runbook's lines.

Every repository, file and identity here is made up and lives in a temporary folder the test made.
Nothing here pushes, fetches or reads a remote: the stand-in git records each subcommand, and the
tests refuse any run in which git was asked to push, fetch or list a remote.
"""
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
GIT = shutil.which("git")
SH = shutil.which("sh")
BASH = shutil.which("bash")
NO_TOOLS = ("needs git and a POSIX sh on PATH to make a disposable repository and a stand-in git: "
            "install them, or run this test where they are")
HAVE_TOOLS = bool(GIT and SH and os.name != "nt")

PROGRAM = "tools/public_release.py"
SCOPE_GATE = "tools/check_public_scope.py"
RUNBOOK = "PUBLIC-RELEASE.md"
RELEASE_BRANCH = "public/recursion-v3"

# A word the scope gate refuses, as the gate's own list has it. It is put together here so that
# this file itself holds no such word and the gate over this repository still passes.
FOREIGN_WORD = "santa" + "-clara"

# How long one run of git, the program or a shell line may take in a test, in seconds. A test
# figure, not a figure of the product.
RUN_TIMEOUT_SECONDS = 120

# The subcommands of git that reach another repository. No run of a test may ask git for one.
REMOTE_SUBCOMMANDS = {"push", "fetch", "ls-remote", "pull", "clone", "send-pack", "fetch-pack",
                      "remote", "http-push", "archive"}

IDENTITY = {"GIT_AUTHOR_NAME": "Made Up", "GIT_AUTHOR_EMAIL": "made-up@example.invalid",
            "GIT_COMMITTER_NAME": "Made Up", "GIT_COMMITTER_EMAIL": "made-up@example.invalid"}

STAND_IN = """#!/bin/sh
# A stand-in git of the release tests: records the words it was asked to run, then runs git.
for word in "$@"; do printf '%s\\037' "$word"; done >> "$RELEASE_TEST_GIT_LOG"
printf '\\n' >> "$RELEASE_TEST_GIT_LOG"
exec "$RELEASE_TEST_REAL_GIT" "$@"
"""


def subcommand(words: list[str]) -> str:
    """The subcommand of one recorded git command line: its first word that is not an option."""
    skip = False
    for word in words:
        if skip:
            skip = False
            continue
        if word in ("-c", "-C", "--git-dir", "--work-tree", "--namespace", "--exec-path"):
            skip = True
            continue
        if word.startswith("-"):
            continue
        return word
    return ""


class Scratch:
    """A made-up repository in a temporary folder, with its own HOME, a stand-in git first on
    PATH and a `python` that is the interpreter running the test."""

    def __init__(self, test, name: str = "repo"):
        self.base = Path(tempfile.mkdtemp(prefix="release-test-"))
        test.addCleanup(shutil.rmtree, self.base, True)
        self.repo = self.base / name
        self.home = self.base / "home"
        self.bin = self.base / "bin"
        self.log = self.base / "git-commands.log"
        for folder in (self.home, self.bin):
            folder.mkdir()
        (self.home / ".gitconfig").write_text("")
        self.log.write_text("")
        stand_in = self.bin / "git"
        stand_in.write_text(STAND_IN)
        stand_in.chmod(stand_in.stat().st_mode | stat.S_IXUSR)
        (self.bin / "python").symlink_to(sys.executable)
        keep = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        self.env = dict(keep, HOME=str(self.home), XDG_CONFIG_HOME=str(self.home / ".config"),
                        PATH=f"{self.bin}{os.pathsep}{os.environ.get('PATH', '')}",
                        GIT_CONFIG_NOSYSTEM="1", LANG="C.UTF-8", LC_ALL="C.UTF-8",
                        RELEASE_TEST_GIT_LOG=str(self.log), RELEASE_TEST_REAL_GIT=GIT, **IDENTITY)

    # -- git ---------------------------------------------------------------------------------

    def run(self, command: list[str], cwd: Path | None = None, stdin: str | None = None,
            env: dict | None = None) -> subprocess.CompletedProcess:
        return subprocess.run(command, cwd=cwd or self.repo, env=env or self.env, input=stdin,
                              capture_output=True, text=True, encoding="utf-8", errors="replace",
                              timeout=RUN_TIMEOUT_SECONDS, check=False)

    def git(self, *args: str, cwd: Path | None = None, ok: bool = True) -> str:
        result = self.run([GIT, *args], cwd=cwd)
        if ok and result.returncode != 0:
            raise AssertionError(f"git {' '.join(args)} failed: {result.stdout}{result.stderr}")
        return result.stdout.strip()

    def write(self, rel: str, text: str) -> Path:
        path = self.repo / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        return path

    def init(self, with_tools: bool = True) -> None:
        self.git("init", "-q", "-b", "master", str(self.repo), cwd=self.base)
        if with_tools:
            for rel in (PROGRAM, SCOPE_GATE, RUNBOOK):
                source = REPO_ROOT / rel
                if source.is_file():
                    target = self.repo / rel
                    target.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copyfile(source, target)

    def commit_all(self, message: str) -> str:
        self.git("add", "-A")
        self.git("commit", "-q", "-m", message)
        return self.git("rev-parse", "HEAD")

    def gate(self, *args: str) -> tuple[int, str]:
        result = self.run([sys.executable, "-X", "utf8", "-B", SCOPE_GATE, *args])
        return result.returncode, result.stdout + result.stderr

    # -- the stand-in git's record ------------------------------------------------------------

    def recorded(self) -> list[list[str]]:
        lines = self.log.read_text(encoding="utf-8", errors="replace").splitlines()
        return [line.split("\x1f")[:-1] for line in lines if line]

    def remote_commands(self) -> list[str]:
        """Every recorded git command line that reaches another repository."""
        return [" ".join(words) for words in self.recorded()
                if subcommand(words) in REMOTE_SUBCOMMANDS]

    # -- the release program and the runbook ---------------------------------------------------

    def program(self, *args: str, isolated: bool = True) -> tuple[int, str]:
        flags = ["-I"] if isolated else []
        result = self.run(["python", *flags, PROGRAM, *args])
        return result.returncode, result.stdout + result.stderr

    def release(self) -> str | None:
        result = self.run([GIT, "rev-parse", "--verify", "-q", f"refs/heads/{RELEASE_BRANCH}"])
        return result.stdout.strip() or None

    def release_files(self, release: str) -> list[str]:
        return self.git("ls-tree", "-r", "--name-only", "--full-tree", release).splitlines()

    def markers_in(self, release: str, marker: str = "PRIVATE-") -> str:
        """The files of RELEASE whose committed bytes hold MARKER."""
        result = self.run([GIT, "grep", "-l", "--no-textconv", marker, release, "--"])
        return result.stdout.strip()


def runbook_sections(text: str) -> dict[str, list[str]]:
    """The bash blocks of the runbook under each numbered heading ('1', '2', '3')."""
    sections: dict[str, list[str]] = {}
    for part in re.split(r"(?m)^## ", text)[1:]:
        number = re.match(r"(\d+)\.", part)
        if number:
            sections[number.group(1)] = re.findall(r"```bash\n(.*?)```", part, re.S)
    return sections


def runbook_text() -> str:
    return (REPO_ROOT / RUNBOOK).read_text(encoding="utf-8")


def fill(block: str, source: str, confirm: str | None) -> str:
    """The block with its placeholders filled as a person fills them: SOURCE with the source id,
    ID with the confirmation step one printed."""
    block = re.sub(r"\bSOURCE\b", source, block)
    if confirm:
        block = re.sub(r"\bID\b", confirm, block)
    return block


def confirmation_in(output: str) -> str | None:
    found = re.search(r"--confirm ([0-9a-f]+)", output)
    return found.group(1) if found else None
