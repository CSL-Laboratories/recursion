#!/usr/bin/env python3
"""Makes Recursion's public release commit from a reviewed commit's tree, and checks it.

Run it from the repository's top folder, in two steps:

    python -I tools/public_release.py prepare SOURCE
    python -I tools/public_release.py check SOURCE --confirm ID

SOURCE is the full id of the reviewed source commit (`git rev-parse HEAD` prints it on its branch).

Step one (prepare) makes ONE commit without a parent with `git commit-tree` from the source
commit's own tree object, on the release branch. It makes the commit without reading the index or
the working tree, so no file of the working tree can enter the release: an untracked, ignored,
staged or changed file, a file's clean filter and a submodule's own commits stay out; the release
holds the files of the source commit as committed. For its checks it does read the working tree:
it compares the scope gate and this program with the source commit's own files, and with the index
it lists, as a warning, the paths that differ from the source commit. It runs the scope gate and
the secret scan over that commit, then prints what the commit is: its id, its tree id and that it
is the source commit's tree, its count of files, its author, committer, date and message, and the
command of step two.

Step two (check) makes every check again in its own process and says in one line whether the
release branch holds exactly one commit without a parent, whose id begins with ID, whose tree id is
the source commit's tree id, whose header and message are the ones step one writes, and over which
the scope gate passed. ID is the start of the release commit's id, as step one printed it.

This program pushes nothing: it runs no git push, fetch or ls-remote itself. In a clone that
lacks objects (a clone made with --filter), git fetches a missing object from the repository the
clone was made from the moment it is read; so, before it reads any object of the source commit,
the program asks git which of them are missing, by a question that fetches nothing, and refuses
when any is. The scope gate looks for other projects' names and the secret scan for the shapes of
keys; neither looks for anything else.

It refuses to run unless Python was started with -I, so that no file of the working tree is
imported in place of a module of the standard library. Standard library only.
"""
import sys

if not sys.flags.isolated:  # guard: started with -I, before any import but sys
    print("REFUSED: nothing was made: this program runs only in Python's isolated mode, so that no "
          "file of this folder can be imported in place of a module of the standard library. Run "
          "it again with -I after python, as in: python -I tools/public_release.py prepare SOURCE",
          flush=True)
    sys.exit(2)

import argparse  # noqa: E402
import datetime  # noqa: E402
import hashlib  # noqa: E402
import os  # noqa: E402
import re  # noqa: E402
import shlex  # noqa: E402
import shutil  # noqa: E402
import subprocess  # noqa: E402
import tempfile  # noqa: E402
from pathlib import Path  # noqa: E402

# The branch of this repository that holds the one release commit. The runbook used this name
# before, so a branch left by an earlier try is found and refused. Option --release-branch.
RELEASE_BRANCH = "public/recursion-v3"

# The private line: the source must be reachable from it, so that only a commit of the reviewed
# history is released, never a stray or earlier release commit. Option --private-line.
PRIVATE_LINE = "master"

# The message of the release commit, as the runbook gave it before. Option --message (give the same
# one to both steps: step two compares the commit's message with it).
RELEASE_MESSAGE = "Recursion v3 — initial public release"

# How many leading characters of the release commit's id step two takes as its confirmation. Twelve
# hex characters cannot be guessed or left over from another run, and git shows ids of about this
# length. Option --confirm-length (give the same one to both steps).
CONFIRM_LENGTH = 12

# The folder in which the program makes its own temporary folder, to run the scope gate from the
# source commit's own copy. None is the system's temporary folder. Option --temp-parent.
TEMP_PARENT = None

# The scope gate, relative to the repository's top folder; it is run over the release commit.
SCOPE_GATE = "tools/check_public_scope.py"

# This program, relative to the repository's top folder.
SELF_PATH = "tools/public_release.py"

# The files of the working tree that this program compares with the source commit's own by the
# git id of their raw bytes; check_tools_are_the_sources compares these and no other. Each has a
# rule in .gitattributes that makes git write it with LF when git checks it out, and a test asks
# git for the rule of every file of this list.
RAW_BYTE_FILES = (SCOPE_GATE, SELF_PATH)

# The scope gate's own first line when it finds another project's name in a commit; any other end
# of a gate that does not pass is a gate that could not read the commit.
GATE_FINDING = "FAIL: other-project identifiers present in commit "

# The secret scan, the runbook's git grep for key shapes, read without regard to case. A hit is printed; nothing
# stops on it. A key may hold '-' and '_' after its prefix (sk-ant-..., sk-proj-...), so the prefix stands alone
# (no letter, digit, '-' or '_' before it): 'task-...' is no key.
SECRET_PATTERN = (
    r"(^|[^A-Za-z0-9_-])(sk-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|"
    r"AKIA[0-9A-Z]{16}|xox[abposr]-[A-Za-z0-9-]{10,})|-----BEGIN [A-Z ]*PRIVATE KEY-----|"
    r"(password|passwd|api[_-]?key|client[_-]?secret|auth[_-]?token|access[_-]?token)[[:space:]]*[:=][[:space:]]*"
    r"[\"']?[A-Za-z0-9/_+.-]{12,}"
)

# The id formats git knows: the length of a full id and the hash that makes it (git's own formats,
# not figures of ours).
ID_FORMATS = {"sha1": (40, hashlib.sha1), "sha256": (64, hashlib.sha256)}

# The settings every git command of this program runs with: no replacement object is read, and the
# commit step one makes carries no encoding header and no signature. They change nothing a person
# keeps; they make the commit's header the one this program writes.
GIT_FIXED = ["--no-replace-objects", "-c", "i18n.commitEncoding=UTF-8"]

# Variables that would make git read another repository, index or history than the one of this folder.
GIT_REPO_ENV = frozenset({
    "GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_OBJECT_DIRECTORY", "GIT_COMMON_DIR", "GIT_NAMESPACE",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES", "GIT_GRAFT_FILE", "GIT_SHALLOW_FILE", "GIT_REPLACE_REF_BASE",
})

# The header lines of a release commit, in order: step one writes these and nothing else.
HEADER_KINDS = ["tree", "author", "committer"]


class Refusal(Exception):
    """A check did not hold or could not be made; the message is the true reason and what to do.
    STATE says what is left: 'made' (nothing was made), 'kept' (what was made was removed again) or
    'left' (something made could not be removed; the message says what)."""

    def __init__(self, message: str, state: str = "made") -> None:
        super().__init__(message)
        self.state = state


def blob_id(data: bytes, hasher) -> str:
    """git's id of a file with exactly these bytes, made here without git and without any filter."""
    return hasher(b"blob %d\0" % len(data) + data).hexdigest()


def shown_line(text: str) -> str:
    """TEXT with its control characters in words, so that a file's own bytes cannot hide a printed line."""
    return "".join(char if char.isprintable() or char == "\t" else ascii(char)[1:-1] for char in text)


def readable_date(value: str) -> str:
    """The date at the end of an author or committer line, in words a person reads."""
    found = re.search(r" (\d+) ([+-])(\d\d)(\d\d)$", value)
    if not found:
        return ""
    sign = 1 if found.group(2) == "+" else -1
    zone = datetime.timezone(sign * datetime.timedelta(hours=int(found.group(3)),
                                                       minutes=int(found.group(4))))
    try:
        when = datetime.datetime.fromtimestamp(int(found.group(1)), zone)
    except (OverflowError, OSError, ValueError):
        return " (a date this program cannot show in words)"
    return f" (date {when.strftime('%Y-%m-%d %H:%M:%S %z')})"


class Release:
    """What one run works out from the source id alone."""

    def __init__(self, args: argparse.Namespace) -> None:
        self.args = args
        self.git_exe = shutil.which("git")
        self.top = Path.cwd()
        self.source = args.source
        self.branch = args.release_branch
        self.ref = f"refs/heads/{args.release_branch}"
        self.id_length, self.hasher = ID_FORMATS["sha1"]
        self.message = args.message + "\n"
        self.env = {key: value for key, value in os.environ.items() if key.upper() not in GIT_REPO_ENV}

    # -- git ---------------------------------------------------------------------------------

    def git(self, *args: str, ok: tuple = (0,), stdin: bytes | None = None) -> subprocess.CompletedProcess:
        """git ARGS; a status not in OK means the check could not be made, which is a refusal."""
        try:
            result = subprocess.run([self.git_exe, *GIT_FIXED, *args], cwd=self.top, input=stdin, env=self.env,
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
        except OSError as error:
            raise Refusal(f"git could not be started ({error}), so the checks could not be made")
        if result.returncode not in ok:  # guard: a failed git command is a refusal
            said = result.stderr.decode("utf-8", "replace").strip().replace("\n", " / ")
            raise Refusal(f"the check could not be made: 'git {' '.join(args)}' failed with status "
                          f"{result.returncode}: {said or 'git said nothing'}")
        return result

    def text(self, *args: str, ok: tuple = (0,), stdin: bytes | None = None) -> str:
        return self.git(*args, ok=ok, stdin=stdin).stdout.decode("utf-8", "replace").strip()

    def ref_id(self, ref: str) -> str | None:
        result = self.git("rev-parse", "--verify", "--quiet", ref, ok=(0, 1))
        value = result.stdout.decode().strip()
        return value if result.returncode == 0 and value else None

    def is_ancestor(self, older: str, newer: str) -> bool:
        return self.git("merge-base", "--is-ancestor", older, newer, ok=(0, 1)).returncode == 0

    # -- the checks of both steps --------------------------------------------------------------

    def check_place(self) -> None:
        """The working directory is the top of a git working tree, and this program is its own."""
        if self.git_exe is None:  # guard: git is on PATH
            raise Refusal("git was not found on PATH, so the checks could not be made: "
                          "install git or put it on PATH and run the command again")
        here = Path.cwd()
        result = subprocess.run([self.git_exe, "rev-parse", "--show-toplevel"], cwd=here, env=self.env,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
        if result.returncode != 0:  # guard: the working directory is inside a working tree
            said = result.stderr.decode("utf-8", "replace").strip().replace("\n", " / ")
            raise Refusal(f"this folder ({here}) is not inside a git working tree that git can "
                          f"read (git said: {said or 'nothing'}), so there is no source commit to "
                          "read: change to the repository's top folder and run the command again")
        top = Path(os.fsdecode(result.stdout.strip()))
        if top.resolve() != here.resolve():  # guard: the working directory is the repository's top
            raise Refusal(f"this folder ({here}) is not the repository's top folder ({top}): "
                          f"change to {top} and run the command again")
        self.top = top
        own = (top / SELF_PATH).resolve()
        if Path(__file__).resolve() != own:  # guard: this program is the repository's own
            raise Refusal(f"this program ({Path(__file__).resolve()}) is not the one of the "
                          f"repository in this folder ({own}): run python -I {SELF_PATH} here")
        fmt = self.text("rev-parse", "--show-object-format")
        if fmt not in ID_FORMATS:  # guard: the repository's id format is known
            raise Refusal(f"this repository's object format '{fmt}' is not one this program knows, "
                          "so it cannot check ids here")
        self.id_length, self.hasher = ID_FORMATS[fmt]

    def check_source(self) -> str:
        """The source is the full id of a commit of the private line, not the release; its tree."""
        source, n = self.source, self.id_length
        if not re.fullmatch(f"[0-9a-f]{{{n}}}", source or ""):  # guard: the source is a full id
            raise Refusal(f"'{source}' is not the full id of a commit: a full id is {n} characters "
                          "of 0-9 and a-f. On the branch you review, git rev-parse HEAD prints it")
        self.check_no_object_is_missing()
        found = self.text("cat-file", "--batch-check", stdin=f"{source}\n".encode()).split()
        if found[1:2] == ["missing"]:  # guard: the source id names an object of this repository
            raise Refusal(f"no object of this repository has the id {source}: name the commit you "
                          "reviewed, as git rev-parse HEAD prints it on its branch")
        if found[1:2] != ["commit"]:  # guard: the source id names a commit
            kind = found[1] if len(found) > 1 else "something else"
            raise Refusal(f"{source} names a {kind}, not a commit: name the commit you reviewed, "
                          "as git rev-parse HEAD prints it on its branch")
        line = self.args.private_line
        release = self.ref_id(self.ref)
        if release is not None:
            if release == source:  # guard: the source is not the release branch's own commit
                raise Refusal(f"the source {source} is the release branch's own commit "
                              f"({self.branch}), not a reviewed commit: an earlier try left this "
                              f"shell on {self.branch}. Check out the branch you review "
                              f"(git checkout {line}) and name its commit")
            if self.is_ancestor(source, release):  # guard: the source is no commit of the release branch
                raise Refusal(f"the source {source} is a commit of the release branch "
                              f"{self.branch}, not a reviewed commit: check out the branch you "
                              f"review (git checkout {line}) and name its commit")
        commit = self.text("cat-file", "commit", source)
        if not re.search(r"(?m)^parent ", commit.split("\n\n", 1)[0]):  # guard: the source has a parent
            raise Refusal(f"the source {source} is a commit without a parent: a release made "
                          "earlier has none, and nor has the first commit of a history; neither is "
                          f"a reviewed source. Check out the branch you review (git checkout {line}) "
                          "and name its commit")
        line_id = self.ref_id(f"{line}^{{commit}}") if not line.startswith("-") else None
        if line_id is None:  # guard: the private line names a commit
            raise Refusal(f"the private line '{line}' names no commit of this repository: give the "
                          "line the reviewed work is on with --private-line")
        if not self.is_ancestor(source, line_id):  # guard: the source is reachable from the private line
            raise Refusal(f"the source {source} is not reachable from the private line '{line}' "
                          f"({line_id}): only a commit of that line is released. Name a commit of "
                          f"{line}, or give the line you reviewed with --private-line")
        return self.text("rev-parse", "--verify", f"{source}^{{tree}}")

    def check_no_object_is_missing(self) -> None:
        """Every object of the source commit (the commit, its trees and its files) is in this
        clone. In a clone made with --filter, git fetches a missing object from the repository the
        clone was made from the moment it is read. `git rev-list --missing=print` lists the missing
        objects and fetches none, so it is asked before any object of the source is read."""
        source = self.source
        result = self.git("rev-list", "--objects", "--no-walk", "--missing=print", source,
                          ok=(0, 128))
        if result.returncode != 0:  # guard: the source id names an object git can read here
            said = result.stderr.decode("utf-8", "replace").strip().replace("\n", " / ")
            raise Refusal(f"no object of this repository with the id {source} can be read (git "
                          f"said: {said or 'nothing'}): name the commit you reviewed, as git "
                          "rev-parse HEAD prints it on its branch")
        listed = result.stdout.decode("utf-8", "replace").splitlines()
        missing = [line[1:].strip() for line in listed if line.startswith("?")]
        if missing:  # guard: no object of the source is missing, so that no read makes git fetch
            raise Refusal(f"this clone lacks {len(missing)} objects of the source commit {source} "
                          f"(the first is {missing[0]}): it was made with --filter, and git would "
                          "fetch each of them from the repository it was cloned from the moment the "
                          "checks read it. Make a complete clone (git clone without --filter) and "
                          "run the command there")

    def source_blob(self, rel: str) -> tuple[str, bytes]:
        """The id and the bytes of the file REL in the source commit."""
        entry = self.text("ls-tree", "--full-tree", self.source, "--", rel).split()
        if len(entry) < 3 or entry[1] != "blob":
            raise Refusal(f"the source commit {self.source} holds no file {rel}, so the release "
                          f"cannot be checked with the reviewed {rel}: name a source that holds it")
        return entry[2], self.git("cat-file", "blob", entry[2]).stdout

    def check_tools_are_the_sources(self) -> None:
        """The scope gate and this program in the working tree are the source commit's own files,
        compared by the git id of their raw bytes, made here without git and without any filter."""
        for rel in RAW_BYTE_FILES:
            path = self.top / rel
            if path.is_symlink() or not path.is_file():  # guard: the reviewed file is in the working tree
                raise Refusal(f"{rel} is missing from this working tree, so the release cannot be "
                              f"checked: restore it with git checkout {self.source} -- {rel}")
            committed, data = self.source_blob(rel)
            raw = path.read_bytes()
            here = blob_id(raw, self.hasher)
            if committed != here and raw.replace(b"\r\n", b"\n") == data:  # guard: only the line ends differ
                raise Refusal(f"{rel} in this working tree differs from the file of the source "
                              f"commit {self.source} only by its line ends: CR LF here, where the "
                              "source commit holds LF (a checkout made with core.autocrlf=true "
                              "writes CR LF). The release is checked only with the reviewed files, "
                              f"by their raw bytes, and git checkout {self.source} -- {rel} leaves "
                              f"the same bytes. The rule '{rel} text eol=lf' in .gitattributes makes "
                              "git write the file with LF: where .gitattributes holds that rule, "
                              f"delete {rel} from the working tree and run git checkout "
                              f"{self.source} -- {rel}; where it does not, make a clone without "
                              "core.autocrlf=true. Then run the command again")
            if committed != here:  # guard: the scope gate and this program are the source's own
                raise Refusal(f"{rel} in this working tree is not the file of the source commit "
                              f"{self.source} (its bytes differ): the release is checked only with "
                              f"the reviewed files. Commit the change or restore it with git "
                              f"checkout {self.source} -- {rel}")

    def check_no_tag(self) -> None:
        if self.ref_id(f"refs/tags/{self.branch}") is not None:  # guard: no tag has the release's name
            raise Refusal(f"a tag named {self.branch} exists, so the name means two things: remove "
                          f"it with git tag -d {self.branch} and run step one again")

    def identity(self, kind: str) -> str:
        """The name and address git gives now for KIND (author or committer), without the date."""
        ident = self.text("var", f"GIT_{kind.upper()}_IDENT")
        return re.sub(r" \d+ [+-]\d{4}$", "", ident)

    def check_release(self, release: str, tree: str) -> tuple[int, list[str], str]:
        """RELEASE is one commit without a parent, holds the source tree, and carries exactly the
        header and message step one writes; its count of files, header lines and message."""
        count = self.text("rev-list", "--count", release)
        if count != "1":  # guard: the release branch holds exactly one commit
            raise Refusal(f"{self.branch} holds {count} commits, not one: remove it with git branch "
                          f"-D {self.branch} and run step one again")
        raw = self.git("cat-file", "commit", release).stdout.decode("utf-8", "replace")
        header, _, message = raw.partition("\n\n")
        lines = header.split("\n")
        if re.search(r"(?m)^parent ", header):  # guard: the release commit has no parent
            raise Refusal(f"the release commit {release} has a parent: remove {self.branch} with "
                          f"git branch -D {self.branch} and run step one again")
        release_tree = self.text("rev-parse", "--verify", f"{release}^{{tree}}")
        if release_tree != tree:  # guard: the release holds the source commit's tree
            moved = self.text("diff-tree", "-r", "--no-renames", "--name-status", tree, release_tree)
            names = "; ".join(entry.replace("\t", " ") for entry in moved.splitlines()) or "none listed"
            raise Refusal(f"{self.branch} does not hold exactly the files of the source "
                          f"{self.source}: its tree is {release_tree}, the source commit's tree is "
                          f"{tree}, and they differ in: {names} (A: a file the source does not "
                          f"hold, D: a file of the source missing, M: a file changed). Remove it "
                          f"with git branch -D {self.branch} and run step one again")
        kinds = [line.split(" ", 1)[0] for line in lines]
        wanted = {"author": self.identity("author"), "committer": self.identity("committer")}
        shown = {kind: re.sub(r" \d+ [+-]\d{4}$", "", line.split(" ", 1)[1])
                 for kind, line in zip(kinds, lines) if kind in wanted}
        if kinds != HEADER_KINDS or shown != wanted or message != self.message:  # guard: the header and message are step one's
            raise Refusal(f"the release commit {release} is not one step one makes: step one writes "
                          f"exactly a tree, an author and a committer line, the identity git gives "
                          f"now ({wanted['author']}), and the message '{self.message.strip()}'; this "
                          f"commit carries the header lines {', '.join(kinds)}, the identity "
                          f"{shown.get('author', 'none')} and the message "
                          f"'{message.strip()[:200]}'. Remove it with git branch -D {self.branch} "
                          "and run step one again")
        names = self.git("ls-tree", "-r", "-z", "--name-only", "--full-tree", release).stdout
        return len([name for name in names.split(b"\0") if name]), lines[1:], message

    def run_scope_gate(self, release: str) -> None:
        """The source commit's own scope gate, written into a temporary folder this program makes,
        reads the release commit. A finding is only the gate's own FAIL line; any other end of a
        gate that does not pass is a gate that could not read the commit."""
        print(f"scope gate {SCOPE_GATE} of the source commit, over the release commit {release}:",
              flush=True)
        _, data = self.source_blob(SCOPE_GATE)
        git_dir = self.text("rev-parse", "--absolute-git-dir")
        with tempfile.TemporaryDirectory(prefix="public-release-", dir=self.args.temp_parent) as tmp:
            gate = Path(tmp) / SCOPE_GATE
            gate.parent.mkdir(parents=True)
            gate.write_bytes(data)
            env = dict(self.env, GIT_DIR=git_dir, GIT_NO_REPLACE_OBJECTS="1")
            try:
                result = subprocess.run([sys.executable, "-I", "-X", "utf8", "-B", str(gate),
                                         "--rev", release], cwd=tmp, env=env,
                                        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, check=False)
            except OSError as error:
                raise Refusal(f"the scope gate could not be started ({error})")
        said = result.stdout.decode("utf-8", "replace")
        sys.stdout.write(said)
        sys.stdout.flush()
        if result.returncode == 0:
            return
        finding = result.returncode == 1 and any(  # guard: a finding is only the gate's own FAIL line
            line == GATE_FINDING + release for line in said.splitlines())
        if finding:
            raise Refusal(f"the scope gate found another project's name in the release commit "
                          f"{release}, in the files its words above name: remove it from the "
                          "source, commit, and run step one again with the new commit")
        raise Refusal(f"the scope gate could not read the release commit {release} (it ended with "
                      f"status {result.returncode}; its words are above): this is no finding in "
                      "your files. Run git fsck to see whether this repository is whole, and run "
                      "step one again when the gate can run")

    def secret_scan(self, release: str) -> None:
        # --text: git would pass over a file with a NUL byte or a binary attribute without a word.
        result = self.git("grep", "-inE", "--text", SECRET_PATTERN, release, "--", ok=(0, 1))
        hits = result.stdout.decode("utf-8", "replace").removesuffix("\n").split("\n") if result.stdout else []
        print(f"secret scan of the release commit: {len(hits)} lines have the shape of a key; read "
              "each one (nothing stops on them):", flush=True)
        for hit in hits:
            print(f"  {shown_line(hit)}")

    def warning(self) -> list[str]:
        """The paths of the working tree that differ from the source commit, as a warning."""
        listed = self.text("diff", "--name-status", "--no-renames", self.source, "--").splitlines()
        others = self.git("ls-files", "--others", "--exclude-standard", "-z").stdout
        listed += [f"?\t{os.fsdecode(name)}" for name in others.split(b"\0") if name]
        if not listed:
            return []
        return [
            f"WARNING: your working tree differs from the source commit in {len(listed)} paths:",
            *(f"  {line}" for line in listed),
            "WARNING: the release is the source commit AS COMMITTED. A file marked D above is "
            "deleted in your working tree but IS published as it was committed; a path marked M "
            "is published as committed, without your change; a file marked A or ? is not "
            "published. Commit every edit and every deletion you mean to publish, remove the "
            f"release branch with git branch -D {self.branch} and run step one again with the new "
            "commit.",
        ]

    def options_of(self) -> list[str]:
        """The options given to this run that are not the named defaults, to repeat them."""
        words = []
        for name, default in (("release-branch", RELEASE_BRANCH), ("private-line", PRIVATE_LINE),
                              ("message", RELEASE_MESSAGE), ("confirm-length", CONFIRM_LENGTH),
                              ("temp-parent", TEMP_PARENT)):
            value = getattr(self.args, name.replace("-", "_"))
            if value != default and value is not None:
                words += [f"--{name}", str(value)]
        return words

    def describe(self, release: str, tree: str, files: int, header: list[str]) -> None:
        print(f"source commit: {self.source}")
        print(f"release commit: {release} on {self.branch}, one commit without a parent")
        print(f"tree: {tree}, the source commit's own tree (the same id)")
        print(f"files in the release: {files} (list them with git ls-tree -r --name-only "
              f"{self.branch})")
        for line in header:
            kind, _, value = line.partition(" ")
            print(f"{kind}: {value}{readable_date(value)}")
        print(f"message: {self.message.strip()}")

    # -- step one ------------------------------------------------------------------------------

    def prepare(self) -> int:
        self.check_place()
        tree = self.check_source()
        if self.ref_id(self.ref) is not None:  # guard: no release branch exists yet
            head = self.git("symbolic-ref", "-q", "HEAD", ok=(0, 1)).stdout.decode().strip()
            if head == self.ref:
                raise Refusal(f"the release branch {self.branch} already exists and this shell is "
                              f"on it (an earlier try): check out the branch you review with git "
                              f"checkout {self.args.private_line}, then remove the release branch "
                              f"with git branch -D {self.branch} and run step one again")
            raise Refusal(f"the release branch {self.branch} already exists (an earlier build): "
                          f"remove it with git branch -D {self.branch} and run step one again")
        self.check_no_tag()
        self.check_tools_are_the_sources()
        # guard: the release is made from the source commit's tree object, never the index
        release = self.text("commit-tree", "--no-gpg-sign", tree, stdin=self.message.encode("utf-8"))
        if not re.fullmatch(f"[0-9a-f]{{{self.id_length}}}", release):  # guard: git made a commit
            raise Refusal(f"git commit-tree did not give a commit id (it said '{release}')")
        # guard: the release branch is made only where none exists (git checks the old value)
        self.git("update-ref", "-m", "public_release prepare", self.ref, release, "0" * self.id_length)
        try:
            files, header, _ = self.check_release(release, tree)
            self.run_scope_gate(release)
            self.secret_scan(release)
            warning = self.warning()
        except BaseException as error:  # also Ctrl-C and a full disk: no unchecked release stays
            gone = self.git("update-ref", "-d", self.ref, release, ok=(0, 1, 128)).returncode == 0  # guard: a failed release is removed
            if not isinstance(error, (Refusal, OSError, ValueError)):
                raise
            if gone:
                raise Refusal(f"{error}. The release branch this run made was removed again", "kept")
            raise Refusal(f"{error}. The release branch {self.branch} this run made could not "
                          f"be removed: remove it with git branch -D {self.branch}", "left")
        self.describe(release, tree, files, header)
        command = ["python", "-I", SELF_PATH, "check", self.source, "--confirm",
                   release[:self.args.confirm_length], *self.options_of()]
        print("step two, which checks all of this again and pushes nothing:")
        print(f"  {shlex.join(command)}")
        for line in warning:
            print(line)
        return 0

    # -- step two ------------------------------------------------------------------------------

    def check(self) -> int:
        self.check_place()
        tree = self.check_source()
        release = self.ref_id(self.ref)
        if release is None:  # guard: the release branch exists
            raise Refusal(f"the release branch {self.branch} does not exist: run step one")
        self.check_no_tag()
        confirm, length = self.args.confirm, self.args.confirm_length
        if confirm is None:  # guard: a confirmation is given
            raise Refusal(f"step two needs --confirm with the first {length} characters of the "
                          "release commit's id, as step one printed them: run the command step one "
                          "printed")
        if not re.fullmatch(f"[0-9a-f]{{{length}}}", confirm):  # guard: the confirmation has its form
            raise Refusal(f"the confirmation '{confirm}' is not {length} characters of 0-9 and a-f: "
                          "copy it from the command step one printed")
        if release[:length] != confirm:  # guard: the confirmation is the release commit's
            raise Refusal(f"the confirmation '{confirm}' is not the start of the release commit on "
                          f"{self.branch} ({release}): the release was made again or changed after "
                          "that command was printed. Run the command step one printed last, or "
                          "run step one again")
        self.check_tools_are_the_sources()
        files, header, _ = self.check_release(release, tree)
        self.run_scope_gate(release)
        self.secret_scan(release)
        warning = self.warning()
        self.describe(release, tree, files, header)
        print(f"CHECK HOLDS: {self.branch} holds exactly one commit without a parent, {release}, "
              f"whose id begins with {confirm}, whose tree {tree} is the tree of the source commit "
              f"{self.source}, whose header and message are the ones step one writes, and over "
              "which the scope gate passed. Nothing was pushed: this program has no push step.")
        for line in warning:
            print(line)
        return 0


class Parser(argparse.ArgumentParser):
    def error(self, message: str):  # a wrong command line is a refusal with words, status 2
        self.print_usage(sys.stdout)
        print(f"REFUSED: nothing was made: {message}", flush=True)
        raise SystemExit(2)


def length(value: str) -> int:
    longest = max(size for size, _ in ID_FORMATS.values())
    if not re.fullmatch(r"[0-9]{1,3}", value) or not 1 <= int(value) <= longest:
        raise argparse.ArgumentTypeError(f"'{value}' is not a count of characters (1 to {longest})")
    return int(value)


def parser() -> Parser:
    top = Parser(prog=f"python -I {SELF_PATH}", allow_abbrev=False,
                 description="Make Recursion's public release commit from the reviewed commit's "
                             "tree (prepare), then check it again (check). Nothing is pushed.")
    steps = top.add_subparsers(dest="step", required=True, metavar="{prepare,check}")
    for step, words in (("prepare", "step one: make the release commit from the source commit's "
                                     "tree and check it"),
                        ("check", "step two: check the release commit again; nothing is pushed")):
        sub = steps.add_parser(step, help=words, description=words, allow_abbrev=False)
        sub.add_argument("source", help="the full id of the reviewed source commit")
        sub.add_argument("--release-branch", default=RELEASE_BRANCH, metavar="NAME",
                         help=f"the branch that holds the release commit (default {RELEASE_BRANCH})")
        sub.add_argument("--private-line", default=PRIVATE_LINE, metavar="NAME",
                         help=f"the line the source must be reachable from (default {PRIVATE_LINE})")
        sub.add_argument("--message", default=RELEASE_MESSAGE, metavar="TEXT",
                         help="the message of the release commit (default: RELEASE_MESSAGE)")
        sub.add_argument("--confirm-length", default=CONFIRM_LENGTH, type=length, metavar="N",
                         help=f"characters of the release id that confirm it (default {CONFIRM_LENGTH})")
        sub.add_argument("--temp-parent", default=TEMP_PARENT, metavar="FOLDER",
                         help="where the temporary folder for the scope gate is made (default: the "
                              "system's temporary folder)")
        if step == "check":
            sub.add_argument("--confirm", metavar="ID",
                             help="the start of the release commit's id, as step one printed it")
    return top


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        stream.reconfigure(encoding="utf-8", errors="replace")
    args = parser().parse_args(argv)
    release = Release(args)
    try:
        try:
            return release.prepare() if args.step == "prepare" else release.check()
        except (OSError, ValueError) as error:  # a file or an option the system cannot take
            raise Refusal(f"the checks could not be made ({type(error).__name__}: {error})") from error
    except Refusal as refusal:
        made = {"made": "nothing was made", "kept": "nothing was kept",
                "left": "the release branch was left made"}[refusal.state]
        if args.step == "check":
            made = "the check does not hold"
        print(f"REFUSED: {made}: {refusal}", flush=True)
        return 1


if __name__ == "__main__":
    sys.exit(main())
