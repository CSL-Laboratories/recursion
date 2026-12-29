"""Offline contracts for the beta distribution, its console scripts and public guides."""

import os
import posixpath
import re
import runpy
import subprocess
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path
from urllib.parse import unquote, urlsplit


ROOT = Path(os.path.realpath(__file__)).parents[1]
ARCH = "docs/ARCHITECTURE.md"
INSTALL = "docs/BETA-INSTALL.md"
DEMO = "docs/BETA-DEMO-WALKTHROUGH.md"
INDEX = "docs/README.md"
MAIN_DOCS = ("README.md", "SECURITY.md", ARCH)
GUIDES = (*MAIN_DOCS, INDEX, INSTALL, DEMO)
MAINTAINER = {"docs/AGENT-GOVERNANCE.md", "docs/ci-event-contract.md"}
INVENTORY = "docs/v3/x1/RECURSION-X1-INVENTORY.md"
SCRIPTS = {
    "recursion": "recursion_core._entrypoints:main",
    "recursiond": "recursion_core._entrypoints:main",
    "recursion-control": "recursion_core.control.__main__:main",
}
DAEMON = set("install upgrade uninstall serve tui doctor config-view observe import "
             "provision up explain local-doctor local-serve".split())
CONTROL = set("list status stop start conditions approval".split())
REPO_BLOB = "https://github.com/CSL-Laboratories/recursion/blob/master/"

# Use the repository's CommonMark tokenizer, independently check paths against Git.
MARKDOWN = runpy.run_path(str(ROOT / "tools" / "_public_hygiene_md.py"))
MARKERS = re.compile(
    r"\b(?:TODO|TBD|TBA|XXX|F[I]XME|WIP|lorem ipsum|work in progress|"
    r"internal[-_ ](?:only|draft|use only)|do not (?:publish|distribute|share)|"
    r"not for (?:publication|distribution)|draft[-_ ]only|insert here)\b"
    r"|\[(?:draft|internal|placeholder)\]|<placeholder>"
    r"|<!--\s*(?:internal|draft|placeholder)(?:\s*-->|:)"
    r"|^ *#{1,6} +(?:draft|internal|placeholder)(?:[ \t]*$|:)"
    r"|(?-i:\bDO NOT SHIP\b)|(?:^|<!--)\s*do not ship\b",
    re.I | re.M,
)
PRIVATE = re.compile(
    r"\b(?:CSL-\d+|PRRT_kw\w+|csl-research|Entry \d{3}|M\d{2,3})\b", re.I,
)
MAINTAINER_SCOPE = re.compile(
    r"^> \*\*Scope \(maintainer-internal\):\*\*", re.M,
)

# Match pins, wheel names and present release claims. A bare tag can refer to
# another project or to an earlier beta in the security policy.
VERSION = r"(\d+\.\d+\.\d+[a-z0-9]*)\b"
RELEASE_CLAIMS = (
    re.compile(r"(?<![\w-])(?:csl-)?recursion(?:\[plugins\])? *== *" + VERSION, re.I),
    re.compile(r"(?<![\w-])csl_recursion-" + VERSION, re.I),
    re.compile(r"(?:install and verify Recursion|the installed version is|`py3-none-any` wheel for|"
               r"current (?:csl-)?Recursion (?:beta|release|version)(?: is|:)?) `?v?" + VERSION, re.I),
    re.compile(r"For the `v" + VERSION + r"` beta local runtime", re.I),
    re.compile(r"architecture of the `v" + VERSION + r"` pure-Python beta", re.I),
    re.compile(r"\(BETA-INSTALL\.md\) -- Exact `" + VERSION + r"` installation commands", re.I),
    re.compile(r"`csl-recursion` `v?" + VERSION + r"` is the pure-Python beta", re.I),
    re.compile(r"\| `" + VERSION + r"` \| yes \| Pure-Python beta", re.I),
    re.compile(r"\bv?" + VERSION + r"`? is the current (?:Recursion )?(?:beta|release)\b", re.I),
)
PYTHON_FLOORS = (
    re.compile(r'\brequires-python *= *">= *(\d+\.\d+)', re.I),
    re.compile(r"\brequires? Python(?: *>= *| )(\d+\.\d+)\b", re.I),
    re.compile(r"\bPython (\d+\.\d+) or (?:later|newer) is required", re.I),
    re.compile(r"(?<!recommend )(?<!recommended: )\bPython (\d+\.\d+)\+(?! (?:is )?recommended)", re.I),
)


def tracked_files():
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith("GIT_")}
    data = subprocess.check_output(
        ["git", "--no-optional-locks", "-c", "core.longpaths=true", "ls-files", "-z"],
        cwd=ROOT, env=env, timeout=5,
    )
    return set(data.decode("utf-8", "surrogateescape").split("\0")) - {""}


def document_paths(tracked):
    # Include both deleted tracked guides and newly written nested guides.
    paths = {p for p in tracked if p.startswith("docs/") and p.endswith(".md")}
    paths.update(p.relative_to(ROOT).as_posix() for p in (ROOT / "docs").rglob("*.md"))
    if "ARCHITECTURE.md" in tracked or (ROOT / "ARCHITECTURE.md").is_file():
        paths.add("ARCHITECTURE.md")
    return sorted(paths.union(MAIN_DOCS))


def check_links(source, text, tracked):
    targets = []
    for line, raw in MARKDOWN["_iter_markdown_links"](text):
        link = MARKDOWN["_decode_md_dest"](raw)
        if "\\" in unquote(link):
            raise AssertionError(f"{source}:{line}: backslash in link target {raw}")
        base = posixpath.dirname(source)
        if link.startswith(REPO_BLOB):
            base, link = "", link[len(REPO_BLOB):]
        url = urlsplit(link)
        if url.netloc or url.scheme:
            if url.scheme == "file" or len(url.scheme) == 1:
                raise AssertionError(f"{source}:{line}: local machine path {raw}")
            continue
        if not url.path:  # Fragment or query on the current document.
            continue
        path = unquote(url.path)
        target = posixpath.normpath(posixpath.join(base, path))
        where = f"{source}:{line}: {raw} -> {target}"
        if target not in tracked:
            raise AssertionError(f"not tracked: {where}")
        file = ROOT / target
        if path.endswith("/") or not file.is_file() or Path(os.path.realpath(file)) != file:
            raise AssertionError(f"not a regular repository file: {where}")
        targets.append(target)
    return targets


def check_markers(source, text):
    hit = MARKERS.search(text)
    # Maintainer guides and the inventory cite issues. Markers still apply to both.
    if not hit and source != INVENTORY and not MAINTAINER_SCOPE.search(text):
        hit = PRIVATE.search(text)
    if hit:
        line = text.count("\n", 0, hit.start()) + 1
        raise AssertionError(f"{source}:{line}: publication marker {hit.group()!r}")


# A console wrapper calls the imported object with no arguments. Use a clean
# interpreter so neither an installed wheel nor the test runner can supply it.
LAUNCH = """
import importlib
import os
import sys
from pathlib import Path

_, core, target, *args = sys.argv
sys.argv = args
sys.path[:0] = [os.getcwd(), core]
module, attr = target.split(":")
loaded = importlib.import_module(module)
expected = Path(core, module.replace(".", "/") + ".py")
if Path(os.path.realpath(loaded.__file__)) != expected:
    raise AssertionError(loaded.__file__)
entry = getattr(loaded, attr)
if not callable(entry) or entry.__module__ != module:
    raise AssertionError(target)
sys.exit(entry())
"""


class BetaParity(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tracked = tracked_files()
        cls.docs = {p: (ROOT / p).read_text(encoding="utf-8") for p in document_paths(cls.tracked)}
        config = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        cls.project = config["project"]
        cls.backend = config["tool"]["uv"]["build-backend"]

    def check_scripts(self, scripts):
        self.assertEqual(scripts, SCRIPTS, "console entrypoints")

    def run_cli(self, directory, name, flag, launcher=None):
        env = dict(os.environ, LC_ALL="C", LANGUAGE="C", COLUMNS="100", NO_COLOR="1")
        env.pop("FORCE_COLOR", None)
        result = subprocess.run(
            [sys.executable, "-I", "-S", "-B", "-X", f"utf8={sys.flags.utf8_mode}",
             "-c", LAUNCH, str(ROOT / "core"), self.project["scripts"][name], launcher or name, flag],
            cwd=directory, env=env, stdin=subprocess.DEVNULL, capture_output=True,
            encoding="utf-8", timeout=5,
        )
        self.assertEqual(result.returncode, 0, f"{name} {flag}: {result.stderr}")
        self.assertEqual(result.stderr, "", f"{name} {flag}")
        return result.stdout

    def test_every_console_script_reads_distribution_metadata(self):
        self.assertEqual(self.backend["module-root"], "core")
        self.assertEqual(self.backend["module-name"], "recursion_core")
        scripts = self.project["scripts"]
        self.check_scripts(scripts)
        dist = self.project["name"]
        for version in (None, self.project["version"], "9.8.7b6"):
            with tempfile.TemporaryDirectory() as directory:
                if version:
                    info = Path(directory, f"{dist.replace('-', '_')}-{version}.dist-info")
                    info.mkdir()
                    (info / "METADATA").write_text(
                        f"Metadata-Version: 2.4\nName: {dist}\nVersion: {version}\n", encoding="ascii",
                    )
                for name in scripts:
                    with self.subTest(name=name, version=version):
                        output = self.run_cli(directory, name, "--version")
                        self.assertEqual(output, (version or "0+unknown") + "\n")

    def test_help_names_options_and_advertised_commands(self):
        scripts = self.project["scripts"]
        self.check_scripts(scripts)
        with tempfile.TemporaryDirectory() as directory:
            for name in scripts:
                with self.subTest(name=name):
                    help_text = self.run_cli(directory, name, "--help")
                    self.assertRegex(help_text, rf"^usage: {re.escape(name)}\s")
                    self.assertRegex(help_text, r"(?m)^  -h, --help\s+")
                    self.assertRegex(help_text, r"(?m)^  --version\s+")
                    self.assertIn("installed csl-recursion version", " ".join(help_text.split()))
                    listed = re.findall(r"(?m)^    ([a-z][a-z-]*)(?= |$)", help_text)
                    self.assertCountEqual(listed, CONTROL if name == "recursion-control" else DAEMON)
                    if name == "recursion-control":
                        self.assertIn("recursion-control ping", help_text)
                    for launcher in (name + ".exe", name + "-script.py"):
                        self.assertEqual(self.run_cli(directory, name, "--help", launcher), help_text)

    def test_documented_console_examples(self):
        self.check_scripts(self.project["scripts"])
        commands = {"recursion": DAEMON, "recursiond": DAEMON, "recursion-control": CONTROL | {"ping"}}
        examples = set()
        for path in ("README.md", INSTALL, DEMO):
            for name, arg in re.findall(r"(?m)^((?:csl-)?recursion[\w-]*)[ \t]+(\S+)", self.docs[path]):
                self.assertIn(name, self.project["scripts"], path)
                self.assertIn(arg, commands[name] | {"--help", "--version"}, path)
                examples.add((name, arg))
        self.assertLessEqual({
            ("recursiond", "--version"), ("recursiond", "--help"), ("recursion-control", "--help"),
            ("recursiond", "local-doctor"), ("recursiond", "local-serve"), ("recursion-control", "start"),
        }, examples)

    def check_metadata(self, project, docs):
        self.check_scripts(project["scripts"])
        self.assertEqual(project["name"], "csl-recursion")
        self.assertEqual(project["readme"], "README.md")
        self.assertEqual(project["license"], "Apache-2.0")
        self.assertEqual(project["license-files"], ["LICENSE", "NOTICE"])
        self.assertEqual(project["dependencies"], [])
        self.assertEqual(project["optional-dependencies"], {"plugins": ["cryptography>=43"]})
        self.assertEqual(project["requires-python"], ">=3.12")
        classifiers = project["classifiers"]
        self.assertIn("Development Status :: 4 - Beta", classifiers)
        language = "Programming Language :: "
        self.assertCountEqual(
            [c for c in classifiers if c.startswith(language)],
            [language + "Python :: " + value for value in (
                "3", "3 :: Only", "3.12", "3.13", "3.14",
                "Free Threading :: 2 - Beta", "Implementation :: CPython",
            )],
        )
        for system in ("MacOS", "Microsoft :: Windows", "POSIX :: Linux"):
            self.assertIn("Operating System :: " + system, classifiers)

        self.check_guides(project, docs)

    def check_guides(self, project, docs):
        version = project["version"]
        floor = project["requires-python"][2:]
        plugin, = project["optional-dependencies"]["plugins"]
        self.assertRegex(version, r"^\d+\.\d+\.\d+b\d+$")
        flat = {p: " ".join(docs[p].split()) for p in GUIDES}
        for path, body in flat.items():
            releases = {v for pattern in RELEASE_CLAIMS for v in pattern.findall(body)}
            self.assertEqual(releases, {version}, f"{path} version")
            for pattern in PYTHON_FLOORS:
                for claim in pattern.findall(body):
                    self.assertEqual(claim, floor, f"{path} Python floor")
            for claim in re.findall(r"(?:use|select|install|starts|requires|[|-]) "
                                    r"free-threaded CPython (\d+\.\d+)", body, re.I):
                self.assertEqual(claim, "3.14", f"{path} daemon build")
            for claim in re.findall(r"dependencies\s*=\s*(\[[^\]]*\])", body):
                self.assertEqual(claim, "[]", f"{path} dependencies")
            for claim in re.findall(r"`(cryptography[<>=!][^`]*)`", body):
                self.assertEqual(claim, plugin, f"{path} plugin extra")
            if path in MAIN_DOCS:
                self.assertIn(f"`{project['name']}`", body, path)
                self.assertRegex(body, r"(?i)\bpure[- ]python\b", path)
                for name in project["scripts"]:
                    self.assertRegex(body, rf"(?<![\w-]){re.escape(name)}(?![\w-])", path)
            if path in ("README.md", ARCH, INSTALL):
                self.assertIn("zero mandatory runtime dependencies", body, path)
                self.assertIn("`dependencies = []`", body, path)
                self.assertIn("`[plugins]`", body, path)
                self.assertIn("cryptography", body, path)
        dist = project["name"]
        self.assertIn(f"`{dist}` (pure Python, `dependencies = []`)", flat["README.md"])
        self.assertIn("Pure-Python reference runtime", flat["README.md"])
        self.assertIn(f"`v{version}` beta", flat["README.md"])
        self.assertIn(f"`{dist}` `{version}` is the pure-Python beta", flat["SECURITY.md"])
        self.assertIn(f"| `{version}` | yes | Pure-Python beta", flat["SECURITY.md"])
        self.assertIn("no native wheels", flat["SECURITY.md"])
        self.assertIn("zero-dependency pure-Python core", flat[ARCH])
        self.assertIn("Pure-Python Core (core/recursion_core/, dependencies = [])", flat[ARCH])
        self.assertIn(f"`v{version}` pure-Python beta", flat[ARCH])
        self.assertIn("`py3-none-any` wheel", flat[ARCH])
        self.assertIn("Apache License 2.0", flat["README.md"])
        self.assertIn(f"License ({project['license']})", flat[INDEX])
        for path in ("README.md", INSTALL, DEMO):
            self.assertIn(f"{dist}=={version}", flat[path], path)
        self.assertIn("pure-Python beta", flat[INSTALL])
        self.assertIn(f"{dist}[plugins]=={version}", flat[INSTALL])
        self.assertIn(f"csl_recursion-{version}-py3-none-any.whl", flat[INSTALL])
        self.assertIn(f'`requires-python = "{project["requires-python"]}"`', flat[INSTALL])
        self.assertIn(f"Python {floor} or later", flat[INSTALL])
        self.assertIn(f"`{plugin}`", flat[INSTALL])
        for path in ("README.md", "SECURITY.md", INSTALL):
            self.assertIn("free-threaded cpython 3.14", flat[path].lower(), path)

    def test_package_and_public_metadata(self):
        self.check_metadata(self.project, self.docs)

    def test_document_inventory_and_links(self):
        required = {*GUIDES, *MAINTAINER, INVENTORY, "docs/scheduled-runs.md", "docs/several-machines.md"}
        self.assertFalse(required - self.docs.keys())
        self.assertFalse(required - self.tracked)
        expected = {
            "README.md": {INSTALL, DEMO},
            INDEX: {*MAIN_DOCS, INSTALL, DEMO, "LICENSE", "NOTICE"},
            ARCH: {"SECURITY.md", "verification/README.md", "native/README.md"},
            INSTALL: {DEMO}, DEMO: {INSTALL},
        }
        for source, body in self.docs.items():
            with self.subTest(source=source):
                self.assertTrue(body.strip())
                links = check_links(source, body, self.tracked)
                self.assertFalse(expected.get(source, set()).difference(links))

    def test_no_publication_markers(self):
        for path, body in self.docs.items():
            with self.subTest(path=path):
                check_markers(path, body)

    def test_link_controls(self):
        sample = (
            '[guide](<../README%2Emd?raw=1#install> "title") [here](#top) '
            '[external](https://example.org/no.md) `[example](gone)`\n'
            '~~~\n[example](gone)\n~~~\n[policy](../SECURITY.md)\n'
        )
        self.assertEqual(check_links(INDEX, sample, self.tracked), ["README.md", "SECURITY.md"])
        for dest in ("gone.md", "../readme.md", "../../README.md", "%2e%2e/%2e%2e/README.md",
                     "../core/", "absent(1).md#topic", "../LICENSE-missing?raw=1"):
            with self.subTest(dest=dest), self.assertRaisesRegex(AssertionError, "not tracked"):
                check_links(INDEX, sample + f"[broken]({dest})", self.tracked)
        with self.assertRaisesRegex(AssertionError, "not tracked"):
            check_links(INDEX, sample, self.tracked - {"SECURITY.md"})
        with self.assertRaisesRegex(AssertionError, "not a regular"):
            check_links(INDEX, "[bad](missing.md)", self.tracked | {"docs/missing.md"})

    def test_backslash_in_link_target_is_rejected(self):
        for sample in (r"[x](docs\BETA-INSTALL.md)", "[x](docs%5CBETA-INSTALL.md)"):
            with self.subTest(sample=sample), self.assertRaisesRegex(AssertionError, "backslash"):
                check_links("README.md", sample, self.tracked)

    def test_missing_unknown_and_misdirected_scripts_are_rejected(self):
        scripts = self.project["scripts"]
        for bad in ({}, dict(scripts, unknown=scripts["recursion"]),
                    dict(scripts, recursion="recursion_core._entrypoints:absent"),
                    dict(scripts, recursion=scripts["recursion-control"])):
            with self.subTest(scripts=bad), self.assertRaisesRegex(AssertionError, "console entrypoints"):
                self.check_metadata(self.project | {"scripts": bad}, self.docs)

    def test_bad_metadata_is_rejected(self):
        for changes in (
            {"version": "8.7.6b5"}, {"requires-python": ">=3.11"}, {"dependencies": ["other"]},
            {"license": "MIT"}, {"classifiers": []}, {"optional-dependencies": {}},
        ):
            with self.subTest(changes=changes), self.assertRaises(AssertionError):
                self.check_metadata(self.project | changes, self.docs)

    def test_other_versions_and_recommendations_are_allowed(self):
        notes = ("\nUse SQLite `3.53.1` or `v3.53.1`. Pin another-tool==1.2.3b4. "
                 "Python 3.13 or later is recommended on Windows. We recommend Python 3.13+.\n")
        docs = {path: self.docs[path] + notes for path in GUIDES}
        docs["SECURITY.md"] += "Recursion `v0.1.0b0` was an earlier beta.\n| `0.1.0b0` | no | Historical |"
        self.check_guides(self.project, docs)

    def test_one_stale_version_among_current_mentions_is_rejected(self):
        version = self.project["version"]
        for path in GUIDES:
            # The first security policy example is a sample report, not a release claim.
            old = f"`{version}` is the pure-Python beta" if path == "SECURITY.md" else version
            bad = self.docs[path].replace(old, old.replace(version, "9.9.9b9"), 1)
            self.assertNotEqual(bad, self.docs[path])
            with self.subTest(path=path), self.assertRaisesRegex(AssertionError, "version"):
                self.check_metadata(self.project, self.docs | {path: bad})

    def test_additional_stale_claims_are_rejected(self):
        for claim, error in (
            ("csl-recursion==9.9.9b9", "version"),
            ("csl-recursion[plugins]==9.9.9b9", "version"),
            ("csl_recursion-9.9.9b9-py3-none-any.whl", "version"),
            ("Current Recursion release is `9.9.9b9`.", "version"),
            ("`9.9.9b9` is the current beta.", "version"),
            ("Requires Python >= 3.11", "Python floor"),
            ("Requires Python 3.13 or later", "Python floor"),
            ("Python 3.10+", "Python floor"),
        ):
            with self.subTest(claim=claim), self.assertRaisesRegex(AssertionError, error):
                self.check_guides(self.project, self.docs | {INSTALL: self.docs[INSTALL] + "\n" + claim})

    def test_contradictory_guide_claims_are_rejected(self):
        for path, old, new in (
            ("README.md", "Apache License 2.0", "MIT"),
            ("README.md", "pure Python", "compiled Rust"),
            ("SECURITY.md", "no native wheels", "includes native wheels"),
            (ARCH, "dependencies = []", 'dependencies = ["extra"]'),
            (INSTALL, "Python 3.12+", "Python 3.10+"),
            (INSTALL, "cryptography>=43", "cryptography>=42"),
            (INSTALL, "free-threaded CPython 3.14", "free-threaded CPython 3.13"),
        ):
            with self.subTest(path=path, claim=old):
                bad = self.docs[path].replace(old, new, 1)
                self.assertNotEqual(bad, self.docs[path])
                with self.assertRaises(AssertionError):
                    self.check_metadata(self.project, self.docs | {path: bad})

    def test_publication_marker_controls(self):
        check_markers(ARCH, "Native wheels do not ship in the beta.")
        check_markers(INDEX, "## Internal errors\nSee the internal error table. JSON Schema draft-07.")
        check_markers(INDEX, "Replace the placeholder host name.")
        banner = "> **Scope (maintainer-internal):** Maintainer notes for CSL-123.\n"
        check_markers("docs/maintenance.md", banner)
        with self.assertRaisesRegex(AssertionError, "publication marker"):
            check_markers("docs/maintenance.md", banner + "TODO")
        for marker in ("TODO", "TBD", "<placeholder>", "[placeholder]", "<!-- DRAFT -->", "WIP",
                       "internal only", "internal-only", "do not share", "draft only", "[internal]",
                       "DO NOT SHIP", "internal draft", "CSL-123", "F" + "IXME"):
            with self.subTest(marker=marker), self.assertRaisesRegex(AssertionError, "publication marker"):
                check_markers(INDEX, self.docs[INDEX] + marker)


if __name__ == "__main__":
    unittest.main()
