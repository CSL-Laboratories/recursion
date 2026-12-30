"""Isolation contracts of cgroup_leaf and child_env that hold on every host, with no skip.

Each suite swaps the module-level ``os`` of the code under test for a stand-in, so the Linux rules run on Windows
and the Windows rules on Linux. No process or socket is opened; real files live in a temp dir each test removes.
"""

from __future__ import annotations

import itertools
import ntpath
import os
import posixpath
import stat
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path, PurePosixPath
from types import SimpleNamespace
from unittest import mock

import recursion_core.cgroup_leaf as cg
from recursion_core.child_env import launch, policy
from recursion_core.child_env.policy import ChildRoute, EnvRefused, ValidatedEnv

ME, OTHER, WORKERS = 1000, 2000, 6
DIR, REG, LNK = stat.S_IFDIR, stat.S_IFREG, stat.S_IFLNK
SECRET = "fake-canary-value"
CLAUDE, CODEX = policy.ENGINE_PROFILES["claude_code"], policy.ENGINE_PROFILES["codex"]


class Shim:
    """A module with some names replaced; every other name is the real module's."""
    def __init__(self, base, **names):
        self.__dict__.update(names, _base=base)

    def __getattr__(self, name):
        return getattr(self._base, name)


class Tree:
    """An in-memory POSIX tree: path -> (type | mode, owner, link target)."""
    def __init__(self):
        self.nodes = dict.fromkeys(("/", "/etc", "/usr", "/usr/bin", "/home"), (DIR | 0o755, 0, None))
        self.nodes |= {"/home/me": (DIR | 0o700, ME, None), "/tmp": (DIR | 0o1777, 0, None),
                       "/open": (DIR | 0o777, 0, None), "/etc/ca.pem": (REG | 0o644, 0, None),
                       "/usr/bin/claude": (REG | 0o755, 0, None)}

    def add(self, path, mode, uid=0, target=None):
        self.nodes[path] = (mode, uid, target)

    def lstat(self, path):
        if path not in self.nodes:
            raise FileNotFoundError(path)
        return SimpleNamespace(st_mode=self.nodes[path][0], st_uid=self.nodes[path][1])

    def os(self):
        path = Shim(posixpath, lexists=lambda value: value in self.nodes, realpath=lambda value: value)
        return Shim(os, name="posix", path=path, sep="/", pathsep=":", defpath="/usr/bin", environ={}, X_OK=1,
                    geteuid=lambda: ME, lstat=self.lstat, readlink=lambda value: self.nodes[value][2],
                    access=lambda value, mode: bool(self.nodes[value][0] & 0o100))


class Case(unittest.TestCase):
    def patch(self, target, **names):
        patcher = mock.patch.multiple(target, **names)
        self.addCleanup(patcher.stop)
        patcher.start()

    def table(self, call, rows):
        """Rows of (arguments, expected); one argument that is not a tuple stands for itself."""
        for args, expected in rows:
            with self.subTest(args=ascii(args)):
                self.assertEqual(expected, call(*args) if isinstance(args, tuple) else call(args))


class PolicyCase(Case):
    def setUp(self):
        self.tree = Tree()
        shim = self.tree.os()
        self.patch(policy, os=shim, Path=PurePosixPath, PATH_TOOLS=())
        self.patch(launch, os=shim)

    def refused(self, call, *args, **kwargs):
        try:
            call(*args, **kwargs)
        except EnvRefused as exc:
            self.assertNotIn(SECRET, f"{exc} {exc.detail}")
            return exc.name, exc.cause
        return None


class PosixBuildTests(PolicyCase):
    def build(self, engine="claude_code", parent=None, **kwargs):
        kwargs.setdefault("auth_mode", "subscription")
        with mock.patch.object(policy, "_route_tmp", lambda: "/private"):
            return policy.build_child_env(engine, home="/home/me", parent=parent or {}, **kwargs)

    def test_child_gets_exactly_the_allowlist_and_every_other_name_is_recorded(self):
        carried = {"PATH": "/usr/bin", "LANG": "C", "HTTPS_PROXY": "http://proxy.example:3128"}
        secrets = dict.fromkeys(("ANTHROPIC_API_KEY", "ANTHROPIC_BASE_URL", "GITHUB_TOKEN", "LD_PRELOAD", "path"), SECRET)
        parent = {**carried, **secrets, "HOME": "/home/parent", "TMPDIR": "/open", "CLAUDE_CODE_OAUTH_TOKEN": "tok"}
        env = self.build(parent=parent)
        self.assertEqual({**carried, "HOME": "/home/me", "TMPDIR": "/private", "CLAUDE_CODE_OAUTH_TOKEN": "tok"},
                         env.to_dict())
        self.assertEqual(tuple(sorted(secrets)), env.dropped)
        self.assertIsNone(self.refused(self.build, "codex", parent))
        codex = self.build("codex", parent)
        self.assertEqual((False, True), tuple("CLAUDE_CODE_OAUTH_TOKEN" in names for names in (codex, codex.dropped)))

    def test_overrides_set_only_plain_allowlisted_names(self):
        def override(name, value):
            return (self.refused(self.build, overrides={name: value}) or (name, None))[1]
        denied = ("HOME", "PATH", "CLAUDE_CONFIG_DIR", "CLAUDE_CODE_CLIENT_KEY", "CLAUDE_CODE_CLIENT_CERT", "MY_API_KEY")
        self.table(override, [((name, SECRET), "override_denied") for name in denied] + [
            (("LANG", "C"), None), (("LD_PRELOAD", SECRET), "override_not_allowed"), (("SSL_CERT_FILE", "x.pem"), "value_relative")])
        for bad in ({"LANG": "a\0b"}, {"LANG": 1}, {"A=B": "x"}):
            self.assertEqual((None, "override_malformed"), self.refused(self.build, overrides=bad))

    def test_mode_nul_and_home_refuse(self):
        self.assertEqual((None, "auth_mode_missing"), self.refused(self.build, auth_mode=None))
        self.assertEqual((None, "auth_mode_unknown"), self.refused(self.build, auth_mode="Subscription"))
        self.table(lambda name: self.refused(self.build, parent={name: SECRET + "\0"}), [
            (name, (name, "value_malformed")) for name in ("CLAUDE_CODE_OAUTH_TOKEN", "LANG")])
        self.assertEqual(("no_proxy", "no_proxy_unparseable"), self.refused(self.build, parent={"no_proxy": "a,b\0c"}))
        self.tree.add("/home/me", DIR | 0o750, ME)
        self.assertEqual(("HOME", "home_unsafe"), self.refused(self.build))

    def test_no_proxy_may_not_name_the_route_gateway_unless_it_is_loopback(self):
        def build(base, bypass, proxy="ALL_PROXY"):
            return self.refused(self.build, auth_mode="api_key", route=ChildRoute(api_key=SECRET, base_url=base),
                                parent={proxy: "http://proxy.example:1", "no_proxy": bypass})
        self.assertEqual(("no_proxy", "no_proxy_route_host"), build("https://gw.example/v1", "x.test,.example"))
        self.assertIsNone(build("https://gw.example/v1", ".example", proxy="UNRELATED"))
        self.assertIsNone(build("http://127.0.0.1:8080", "127.0.0.1"))
        self.assertEqual(("no_proxy", "no_proxy_wildcard"), build("http://127.0.0.1:8080", "*"))


class PathOwnershipTests(PolicyCase):
    def test_a_file_value_needs_a_safe_owner_mode_and_chain(self):
        for path, mode, uid, target in (
                ("/etc/group.pem", REG | 0o664, 0, None), ("/etc/theirs.pem", REG | 0o644, OTHER, None),
                ("/open/mine.pem", REG | 0o600, ME, None), ("/tmp/mine", DIR | 0o700, ME, None),
                ("/tmp/mine/ca.pem", REG | 0o600, ME, None), ("/etc/good", LNK, 0, "ca.pem"),
                ("/etc/planted", LNK, OTHER, "ca.pem"), ("/open/inner", LNK, 0, "/etc/ca.pem"),
                ("/etc/outer", LNK, 0, "/open/inner"), ("/etc/loop", LNK, 0, "loop"), ("/etc/fd", LNK, 0, "/proc/self/fd/3")):
            self.tree.add(path, mode, uid, target)
        self.table(policy._unsafe_file, [
            ("/etc/ca.pem", None), ("/etc/good", None), ("/tmp/mine/ca.pem", None), ("/etc/later.pem", None),
            ("/etc/group.pem", "value_file_unsafe"), ("/etc/theirs.pem", "value_file_unsafe"),
            ("/etc", "value_file_unsafe"), ("/etc/ca.pem/", "value_file_unsafe"), ("/etc/outer", "value_chain_unsafe"),
            ("/open/mine.pem", "value_chain_unsafe"), ("/etc/planted", "value_chain_unsafe"),
            ("/open/../etc/ca.pem", "value_chain_unsafe"), ("/etc/later/../ca.pem", "value_chain_unsafe"),
            ("/open/later.pem", "value_missing"), ("/etc/loop", "value_link_loop"), ("/etc/fd", "value_perspective"),
            ("/etc/../proc/self/environ", "value_perspective"), ("etc/ca.pem", "value_relative"),
            ("/etc/ca.pem/x", "value_unreadable"), ("/etc/ca.pem\0", "value_malformed")])

    def test_directories_homes_and_temp_parents_differ_on_the_sticky_rule(self):
        self.tree.add("/home/root", DIR | 0o700)
        self.tree.add("/home/link", LNK, ME, "me")
        self.table(policy._unsafe_path, [("/usr/bin:/etc", None), ("/usr/bin:", "path_empty_entry"), ("/etc:bin", "value_relative")])
        self.table(policy._unsafe_dir, [("/etc", None), ("/tmp", "value_chain_unsafe"), ("/etc/ca.pem", "value_dir_unsafe")])
        self.table(policy._private_parent, [("/tmp", True), ("/open", False), ("/home/me", True)])
        self.table(policy._private_dir, [("/home/me/", True), ("/home/root", False), ("/home/link", False),
                                         ("/home/link/.", False), ("/home/me/..", False), (None, False)])

    def test_each_named_value_meets_its_own_rule(self):
        self.table(policy._unsafe_value, [
            (("TZ", "Europe/Paris"), None), (("TZ", ":/etc/ca.pem"), None), (("TZ", "../x"), "tz_relative_path"),
            (("TZ", ":/proc/self/x"), "value_perspective"), (("SSL_CERT_DIR", "/etc:"), None),
            (("SSL_CERT_DIR", "/etc:/open"), "value_chain_unsafe"), (("XDG_RUNTIME_DIR", "/open"), "value_chain_unsafe"),
            (("CLAUDE_CODE_CERT_STORE", "bundled, system"), None), (("ALL_PROXY", "socks5h://h:1"), None),
            (("CLAUDE_CODE_CERT_STORE", "bundled,x"), "cert_store_malformed"), (("HTTP_PROXY", "socks5h://h"), "proxy_malformed"),
            (("HTTPS_PROXY", "http://u:p@h"), "proxy_userinfo"), (("http_proxy", "http://h:65536"), "proxy_malformed")])


class NtBuildTests(PolicyCase):
    HOME = "C:\\Users\\route"

    def build(self, parent=None, home=HOME, **kwargs):
        with mock.patch.object(policy, "os", Shim(os, name="nt", path=ntpath, environ={})):
            return policy.build_child_env("claude_code", home=home, auth_mode="subscription", parent=parent or {}, **kwargs)

    def test_windows_allowlist_is_exact_canonical_and_case_blind(self):
        parent = {"SYSTEMROOT": "C:\\Windows", "Path": SECRET, "UserProfile": SECRET, "anthropic_api_key": SECRET,
                  "CLAUDE_CODE_OAUTH_TOKEN": SECRET, "PSModulePath": SECRET}
        env = self.build(parent, overrides={"temp": "D:\\t"})
        self.assertEqual({"SystemRoot": "C:\\Windows", "TEMP": "D:\\t", "USERPROFILE": self.HOME, "APPDATA":
                          self.HOME + "\\AppData\\Roaming", "LOCALAPPDATA": self.HOME + "\\AppData\\Local"}, env.to_dict())
        self.assertEqual(("CLAUDE_CODE_OAUTH_TOKEN", "PSModulePath", "Path", "anthropic_api_key"), env.dropped)

    def test_windows_refusals(self):
        self.assertEqual(("TEMP", "env_name_ambiguous"), self.refused(self.build, {"Temp": "a", "TEMP": "b"}))
        self.assertEqual(("TEMP", "value_malformed"), self.refused(self.build, {"TEMP": SECRET + "\0"}))
        self.table(lambda name: self.refused(self.build, overrides={name: SECRET})[1], [("LANG", "override_not_allowed")] + [
            (name, "override_denied") for name in ("LocalAppData", "path", "claude_config_dir", "My_Secret")])
        self.table(lambda home: self.refused(self.build, home=home), [(home, ("HOME", "home_unsafe")) for home in (
            "", "C:rel", "C:\\", "C:\\a\\..\\b", "C:/a/../b", "C:\\a\0", None)])


class RouteTests(PolicyCase):
    def route(self, mode, profile=CLAUDE, **kwargs):
        try:
            return policy._route_env(profile, mode, ChildRoute(**kwargs))
        except EnvRefused as exc:
            self.assertNotIn(SECRET, str(exc))
            return exc.cause

    def test_keys_and_switches_belong_to_one_mode(self):
        vertex = "CLAUDE_CODE_USE_VERTEX"
        self.table(lambda mode, profile, field, value: self.route(mode, profile, **{field: value}), [
            (("api_key", CLAUDE, "api_key", SECRET), {"ANTHROPIC_API_KEY": SECRET}),
            (("api_key", CLAUDE, "api_key", None), "route_key_missing"), (("api_key", CLAUDE, "api_key", ""), "route_key_malformed"),
            (("subscription", CLAUDE, "api_key", SECRET), "route_key_not_allowed"),
            (("cloud_provider", CLAUDE, "provider_switches", (vertex,)), {vertex: "1"}),
            (("cloud_provider", CLAUDE, "provider_switches", ("LD_PRELOAD",)), "route_provider_unknown"),
            (("cloud_provider", CODEX, "provider_switches", (vertex,)), "auth_mode_unsupported"),
            (("subscription", CLAUDE, "provider_switches", (vertex,)), "route_provider_not_allowed"),
            (("subscription", CODEX, "base_url", "https://gw.example"), "route_base_url_unsupported")])
        self.assertNotIn(SECRET, repr(ChildRoute(api_key=SECRET, base_url=SECRET, trusted_base_urls=(SECRET,))))

    def test_a_sign_in_is_sent_only_to_the_official_or_a_trusted_origin(self):
        untrusted, gateway = "route_base_url_untrusted", "https://gw.example/v1"
        def signed_in(url, name=None, value=None):
            found = self.route("subscription", base_url=url, **({name: value} if name else {}))
            return None if found == {"ANTHROPIC_BASE_URL": url} else found
        self.table(signed_in, [
            ("HTTPS://API.anthropic.com:443/v1", None), ("http://api.anthropic.com", untrusted),
            ("https://api.anthropic.com:8443", untrusted), ("https://api.anthropic.com.evil.test", untrusted),
            ("https://api.anthropic.com.", untrusted), ((gateway, "full_access_acknowledged", True), None),
            ((gateway, "full_access_acknowledged", 1), "route_full_access_malformed"),
            ((gateway, "trusted_base_urls", ("https://GW.example:443/",)), None),
            ((gateway, "trusted_base_urls", ("https://gw.example:444",)), untrusted),
            ((gateway, "trusted_base_urls", (gateway,)), "route_trusted_base_urls_malformed")])
        self.table(policy._unsafe_base_url, [("https://h:65535", None), ("https://u:p@h", "base_url_userinfo")] + [
            (url, "base_url_malformed") for url in ("ftp://h", "https://h:0", "https://h:65536", "https://h/a/../b",
                                                    "https://h?q=1", "https://[1:2:3]", "https://h/\n", None)])


class NoProxyTests(PolicyCase):
    def bypass(self, *values):
        refusal = policy._no_proxy_bypass(list(zip(policy.NO_PROXY_NAMES, values)), ("api.anthropic.com",))
        return refusal and (refusal.name, refusal.position, refusal.cause.removeprefix("no_proxy_"))

    def test_engine_host_is_found_in_every_client_spelling(self):
        self.table(self.bypass, [(entry, ("NO_PROXY", 1, "engine_host")) for entry in (
            ".anthropic.com", "https://API.anthropic.com:8443", "api.anthropic.com.", "*.api.anthropic.com", "api.*.com",
            "\uff41pi.anthropic\u3002com", "api.anth\xadropic.com", "a\ufeffapi.anthropic.com", "api.anthro pic.com")])
        self.table(self.bypass, [(entry, None) for entry in (
            "", "ropic.com", "notanthropic.com", "x.api.anthropic.com", "api.anthropic.co", "*.test", "10.0.0.0/8", "b\xfccher.test")])
        self.assertEqual(("NO_PROXY", 2, "engine_host"), self.bypass("x.test,api.anthro pic.com"))

    def test_a_cover_of_all_ipv4_is_a_wildcard_at_the_entry_that_completes_it(self):
        self.table(self.bypass, [(value, ("NO_PROXY", position, "wildcard")) for value, position in (
            ("*", 1), ("x.test,*.", 2), ("0.0.0.0/1,10.0.0.0/8 128.0.0.0/1", 3), ("::/0", 1), ("::ffff:0:0/96", 1),
            ("0.0.0.0-127.255.255.255,128.0.0.0-255.255.255.255", 2), ("64:ff9b::/97,64:ff9b::8000:0/97", 2))])
        self.assertEqual(("no_proxy", 1, "wildcard"), self.bypass("x.test,0.0.0.0/1", "128.0.0.0/1"))
        self.table(self.bypass, [(value, None) for value in (
            "0.0.0.0/1,128.0.0.1-255.255.255.255", "0.0.0.0/1,192.0.0.0/2", "2000::/3", "::ffff:0:0/97")])

    def test_an_entry_a_client_could_read_another_way_is_unparseable_and_never_shown(self):
        self.table(self.bypass, [("x.test," + entry, ("NO_PROXY", 2, "unparseable")) for entry in (
            "a%2eb", "10.0.0.0/33", "10.0.0.0/08", "10.0.0.0/255.0.0.0", "1.2.3.4:0/8", "[::1]:65536/64", "1.2.3.4:80/p/8")])
        self.assertIsNone(self.bypass("1.2.3.4:80/8,[fe80::1]:65535/64"))
        refusal = policy._no_proxy_bypass([("NO_PROXY", f"http://u:p,{SECRET}%40h")], ())
        self.assertEqual((False, True), (SECRET in str(refusal), "entry 2 of NO_PROXY" in str(refusal)))

    def test_route_host_is_matched_as_an_address_or_a_name_never_both(self):
        def found(value, host):
            return (policy._no_proxy_route_bypass(value, host) or (None, "-"))[:2]
        hit, clear = "no_proxy_route_host", (None, "-")
        self.table(found, [
            (("x.test,10.0.0.0/8", "10.1.2.3"), (2, hit)), (("10.1.2.3", "0x0a.1.2.3"), (1, hit)),
            (("::ffff:10.1.2.3", "10.1.2.3"), (1, hit)), (("10.0.0.1-10.0.0.9", "10.0.0.9"), (1, hit)),
            (("10.0.0.1-10.0.0.9", "10.0.0.10"), clear), (("::1:0", "[::1]"), clear), (("11.0.0.0/8", "10.1.2.3"), clear),
            (("b\xfccher.test", "xn--bcher-kva.test"), (1, "no_proxy_unparseable")), (("b\xfccher.test", "gw.test"), clear)])
        self.table(policy._loopback_host, [(host, True) for host in (
            "LOCALHOST.", "127.1", "2130706433", "0x7f.0.0.1", "[::1]", "[::ffff:127.0.0.1]")] + [(host, False) for host in (
                "localhost.example.com", "127.0.0.1.example.com", "128.0.0.1", "[::2]", "[::ffff:10.0.0.1]")])


class LaunchTests(PolicyCase):
    def spawn(self, argv, env=None, **kwargs):
        calls = []
        env = env or ValidatedEnv({"PATH": "/usr/bin"}, "codex", (), _seal=ValidatedEnv._seal)
        with mock.patch("shutil.which", lambda name, path: f"{path}/{name}" if name == "claude" else None):
            refusal = self.refused(launch.spawn, argv, env, popen=lambda *a, **k: calls.append((a, k)), **kwargs)
        self.assertEqual(refusal is None, len(calls) == 1)
        return refusal[1] if refusal else calls[0]

    def test_spawn_passes_only_a_sealed_env_in_a_new_session(self):
        (argv,), kwargs = self.spawn(["claude", "-p"], cwd="/w", stdin=3)
        self.assertEqual((["/usr/bin/claude", "-p"], {"env": {"PATH": "/usr/bin"}, "cwd": "/w", "stdin": 3, "close_fds": True,
                                                      "shell": False, "start_new_session": True}), (argv, kwargs))
        duck = type("Duck", (dict,), {"to_dict": dict.copy})(PATH="/usr/bin")
        for unsealed in (lambda: self.spawn(["claude"], env=duck), lambda: ValidatedEnv({}, "codex", ())):
            self.assertRaises(TypeError, unsealed)
        source = {"PATH": SECRET}
        env = ValidatedEnv(source, "codex", (), _seal=ValidatedEnv._seal)
        source["LD_PRELOAD"] = env.to_dict()["EXTRA"] = "x"
        self.assertEqual({"PATH": SECRET}, dict(env))
        self.assertNotIn(SECRET, repr(env))

    def test_spawn_refuses_bad_argv_options_and_executables(self):
        self.tree.add("/usr/bin/noexec", REG | 0o644)
        self.tree.add("/open/claude", REG | 0o755, ME)
        self.table(lambda *argv: self.spawn(list(argv)), [
            ((), "argv_malformed"), (("claude", "a\0"), "argv_malformed"), (("bin/claude",), "argv0_relative"),
            (("other",), "argv0_not_found"), (("/usr/bin/noexec",), "argv0_not_executable"),
            (("/open/claude",), "argv0_value_chain_unsafe")])
        self.assertEqual("argv_malformed", self.spawn("claude"))
        for name in ("executable", "preexec_fn", "shell", "pass_fds", "user"):
            self.assertEqual("launch_option_denied:" + name, self.spawn(["claude"], **{name: 1}))
        self.assertEqual("launch_option_denied:start_new_session", self.spawn(["claude"], start_new_session=False))


class LeafOs(Shim):
    """The host's ``os`` with a table of fake descriptors and the Linux names cgroup_leaf needs."""
    O_CLOEXEC, O_NOFOLLOW, O_DIRECTORY, O_WRONLY, O_RDONLY = 1 << 20, 1 << 21, 1 << 22, 1, 0

    def __init__(self, uid):
        super().__init__(os, name="posix", uid=uid, fds={}, opened={}, closed=[], chunks=[], numbers=itertools.count(100))
        self.getuid, self.fstat, self.read = lambda: self.uid, self.fds.get, lambda fd, size: self.chunks.pop(0)
        self.pipe2, self.pidfd_open = lambda flags: (self._new(), self._new()), lambda pid: self._new()

    def _new(self, info=None):
        fd = next(self.numbers)
        self.fds[fd] = info
        return fd

    def open(self, path, flags):
        self.opened[Path(path).name] = flags
        return self._new(os.lstat(path))

    def close(self, fd):
        self.closed.append(fd)
        self.fds.pop(fd, None)


class Proc:
    def __init__(self, ends=1):
        self.pid, self.returncode, self.signals, self.ends = 4242, None, 0, ends
        self.poll = lambda: self.returncode

    def kill(self):
        self.signals += 1
        self.returncode = -9 if self.signals >= self.ends else None


class LeafCase(Case):
    def setUp(self):
        folder = tempfile.TemporaryDirectory(prefix="w4v-cenv-test-")
        self.addCleanup(folder.cleanup)
        self.base = Path(os.path.realpath(folder.name))
        self.top = self.base / "delegated"
        self.top.mkdir()
        for name in ("cgroup.procs", "cgroup.kill", "delegated/cgroup.procs", "delegated/cgroup.kill"):
            (self.base / name).touch()
        self.os, self.kills, self.proc = LeafOs(os.lstat(self.top).st_uid), [], None
        kernel = Shim(cg.signal, SIGKILL=9, pidfd_send_signal=lambda fd, number: self.proc.kill())
        self.patch(cg, os=self.os, signal=kernel, log=mock.Mock())
        self.fs = cg.Cgroup2(self.base)
        self.fs.kill = lambda leaf: self.kills.append(leaf.name)
        self.populated(False)
        self.root = cg.DelegatedRoot(self.top, self.fs)

    def populated(self, *answers):  # the last answer repeats
        script = itertools.chain(answers, itertools.repeat(answers[-1]))
        self.fs.populated = lambda leaf: next(script)

    def leaf_run(self, name="run-a", proc=None, timeout=5.0):
        (self.top / name).mkdir()
        run = cg.LeafRun(self.fs, self.top / name, timeout)
        run._pin_leaf()
        run.proc = self.proc = proc
        return run


class LeafContainmentTests(LeafCase):
    def test_leaf_names_never_leave_the_root(self):
        self.assertEqual(self.top, self.root.leaf("run-" + "Z_9-" * 16).parent)
        for name in ("run-", "run-" + "a" * 65, "run-a/b", "run-..", "../run-a", "run-a\n", "RUN-a", "run-\xe9", None):
            self.assertRaises(ValueError, self.root.leaf, name)

    def test_the_root_must_be_ours_below_the_mount_and_have_a_kill_file(self):
        def refuses(path, text):
            with self.assertRaisesRegex(PermissionError, text):
                cg.DelegatedRoot(path, self.fs)
        refuses(self.base, "below the cgroup v2 mount")
        refuses(self.top / ".." / "delegated", "without symlinks")
        (self.top / "cgroup.kill").unlink()
        refuses(self.top, "cgroup.kill missing")
        self.os.uid += 1
        refuses(self.top, "not owned by this uid")
        self.os.name = "nt"
        self.assertRaises(cg.PlatformUnsupported, cg.Cgroup2, self.base)

    def test_a_failed_launch_drops_only_the_leaf_it_created(self):
        for ours in (True, False):
            def make_leaf(leaf):
                (cg.Cgroup2.make_leaf(self.fs, leaf) if ours else os.mkdir(leaf))
                raise KeyboardInterrupt
            with mock.patch.object(self.fs, "make_leaf", make_leaf), self.assertRaises(KeyboardInterrupt):
                self.root.launch("run-a", ["x"])
            self.assertEqual(not ours, (self.top / "run-a").exists())
        self.assertRaises(FileExistsError, self.root.launch, "run-a", ["x"])
        self.assertTrue((self.top / "run-a").exists())
        for bad in (True, "5", float("nan"), float("inf"), -1):
            self.assertRaises(cg.LaunchError, cg._kill_timeout, bad)

    def test_sweep_spares_kept_and_foreign_entries_and_holds_no_descriptor(self):
        for name in ("run-keep", "run-old", "user.slice"):
            (self.top / name).mkdir()
        for keep, error in (("run-keep", TypeError), (["../x"], ValueError)):
            self.assertRaises(error, self.root.sweep, keep)
        outcomes = self.root.sweep(iter(["run-keep"]))
        self.assertEqual({"run-old": "empty"}, {name: outcome.state for name, outcome in outcomes.items()})
        self.assertEqual((["run-old"], {}), (self.kills, self.os.fds))
        self.assertEqual([True, False, True], [(self.top / n).exists() for n in ("run-keep", "run-old", "user.slice")])

    def test_spawn_confirms_membership_and_closes_each_descriptor_once(self):
        run, popen = self.leaf_run(), mock.Mock(return_value=Proc())
        (run.leaf / "cgroup.procs").touch()
        for where, chunks, error in ((run.leaf, [b""], ""), (self.top, [b""], "process is not in the leaf"),
                                     (run.leaf, [b"bo", b"om", b""], "trampoline failed before exec: boom")):
            self.os.chunks, self.os.closed, held, seen = chunks, [], set(self.os.fds), ""
            self.fs.member = lambda pid: where
            with mock.patch.object(cg, "_readable", lambda fd, left: True), mock.patch.object(cg.subprocess, "Popen", popen):
                try:
                    run._spawn(["prog", "arg"], {"A": "1"}, "/w", None, None, None, 5.0)
                except cg.LaunchError as exc:
                    seen = str(exc)
            self.assertEqual(error, seen.partition(" (")[0])
            self.assertEqual(({run.pidfd}, 3, 3), (set(self.os.fds) - held, len(self.os.closed), len(set(self.os.closed))))
        (argv,), kwargs = popen.call_args
        self.assertEqual(["-I", "-S", "-c", cg.TRAMPOLINE, "prog", "arg"], argv[1:5] + argv[7:])
        self.assertEqual((tuple(map(int, argv[5:7])), True, True, {"A": "1"}),
                         tuple(kwargs[name] for name in ("pass_fds", "close_fds", "start_new_session", "env")))
        self.assertTrue(self.os.opened["cgroup.procs"] & LeafOs.O_NOFOLLOW)

    def test_the_trampoline_joins_before_exec_and_never_execs_after_a_failure(self):
        for broken in (False, True):
            log = []
            def write(fd, data):
                log.append(("write", fd))
                if broken and fd == 7:
                    raise OSError("refused")
            fake = SimpleNamespace(write=write, getpid=lambda: 1, close=lambda fd: log.append(("close", fd)),
                                   set_inheritable=lambda fd, on: log.append(("inherit", fd, on)),
                                   execvp=lambda name, argv: log.append((name, argv)), _exit=lambda code: log.append(code))
            with mock.patch.dict("sys.modules", {"os": fake, "sys": SimpleNamespace(argv=["-c", "7", "8", "prog", "a"])}):
                exec(cg.TRAMPOLINE, {})
            self.assertEqual([("write", 7), ("write", 8), 127] if broken else
                             [("write", 7), ("close", 7), ("inherit", 8, False), ("prog", ["prog", "a"])], log)

    def test_kernel_files_are_parsed_strictly(self):
        for text, expected in (("populated 1\nfrozen 0\n", True), ("frozen 1\npopulated 0\n", False), ("frozen 0\n", None),
                               ("populated 2\n", None), ("populated\n", None), ("populated 0 1\n", None)):
            (self.top / "cgroup.events").write_text(text)
            self.assertIs(expected, cg.Cgroup2.populated(self.fs, self.top), text)
        for text, expected in (("1:cpu:/x\n0::/run-a/b\n", self.base / "run-a" / "b"), ("1:name=0::/x:/y\n", None), ("", None)):
            with self.subTest(text=text), mock.patch.object(cg, "Path", lambda path: SimpleNamespace(read_text=lambda: text)):
                self.assertEqual(expected, self.fs.member(1))


class LeafTerminateTests(LeafCase):
    def test_the_booked_state_needs_both_an_empty_leaf_and_a_seen_exit(self):
        for index, (answers, proc, state) in enumerate((
                ((True, True, False), Proc(), "leaf_empty"), ((False,), Proc(ends=2), "leaf_empty"), ((False,), None, "empty"),
                ((True,), Proc(), "running"), ((None,), Proc(), "unknown"), ((False,), Proc(ends=9), "unknown"))):
            with self.subTest(state=state, answers=answers):
                self.populated(*answers)
                run = self.leaf_run(f"run-{index}", proc, timeout=5.0 if state.endswith("empty") else 0)
                outcome, final = run.close(), state.endswith("empty")
                self.assertEqual((state, not final, False), (outcome.state, run.leaf.exists(), outcome.escape_observable))
                self.assertEqual((final, final), (run.close() is outcome, run._pin is None))
                self.assertEqual(proc is not None and proc.ends == 9, run.pidfd is not None)

    def test_a_reused_leaf_name_is_never_killed_or_removed(self):
        for name, proc, state in (("run-adopted", None, "empty"), ("run-launched", Proc(), "leaf_empty")):
            with self.subTest(name=name):
                run = self.leaf_run(name, proc)
                run.leaf.rename(self.top / (name + "-old"))
                run.leaf.mkdir()
                self.assertEqual((state, [], True), (run.close().state, self.kills, run.leaf.exists()))
                self.assertEqual(proc and 1, proc and proc.signals)

    def test_cleanup_errors_are_reported_and_interrupts_are_retried(self):
        run = self.leaf_run(proc=Proc())
        (run.leaf / "busy").touch()
        with self.assertRaises(cg.CleanupIncomplete) as caught, run:
            pass
        self.assertTrue(caught.exception.outcome.errors[0].startswith("rmdir: "))
        with mock.patch.object(run, "close", side_effect=KeyboardInterrupt) as close:
            with self.assertRaises(ZeroDivisionError) as original, run:
                raise ZeroDivisionError
        self.assertEqual(cg.CLEANUP_ATTEMPTS, close.call_count)
        self.assertIn("abandoned", original.exception.__notes__[-1])


class ContentionTests(LeafCase):
    pair, crowded = threading.Barrier(2), False

    def gate(self):
        """Stay a moment inside a critical section: a second worker let in by a missing lock meets this one."""
        try:
            self.pair.wait(0.2)
            self.crowded = True
        except threading.BrokenBarrierError:
            self.pair.reset()

    def contend(self, call):
        """Every worker's result of one call, started together, and whether two met in the gate."""
        start = threading.Barrier(WORKERS, timeout=30)
        with ThreadPoolExecutor(WORKERS) as pool:
            return list(pool.map(lambda _: (start.wait(), call())[1], range(WORKERS))), self.crowded

    def test_racing_closes_end_the_leaf_once_and_share_one_outcome(self):
        run = self.leaf_run(proc=Proc())
        self.fs.kill = lambda leaf: (self.kills.append(leaf.name), self.gate())
        outcomes, crowded = self.contend(run.close)
        self.assertEqual((False, 1, ["run-a"]), (crowded, len(set(map(id, outcomes))), self.kills))
        self.assertEqual(("leaf_empty", {}), (outcomes[0].state, self.os.fds))

    def test_racing_launches_share_one_private_temp_root(self):
        tree, made = Tree(), []
        def make():
            self.gate()
            made.append(f"/home/me/t{len(made)}")
            tree.add(made[-1], DIR | 0o700, ME)
            return made[-1]
        with mock.patch.multiple(policy, os=tree.os(), Path=PurePosixPath, _TMP={}, _make_route_tmp=make):
            paths, crowded = self.contend(policy._route_tmp)
            self.assertEqual((False, ["/home/me/t0"] * WORKERS), (crowded, paths))
            tree.add("/home/me/t0", DIR | 0o755, ME)
            self.assertEqual("/home/me/t1", policy._route_tmp())


if __name__ == "__main__":
    unittest.main()
