"""Contracts of subscription_routes that hold, and run, on every host: no test here is skipped.

The POSIX-only rules run over ``PosixFake``, an in-memory tree put where the modules read ``os``, so Windows checks the
same decisions as Linux. Every value is fake: no engine, process, socket or real login is used."""

from __future__ import annotations

import errno
import hashlib
import importlib.util
import io
import os
import posixpath
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from types import MappingProxyType, SimpleNamespace
from unittest import mock

import recursion_core.subscription_routes as routes
from recursion_core.child_env import policy as env_policy
from recursion_core.subscription_routes import _argv_binding, own_loop, policy, validated_launch, wrapper_pin

UID, D, F, L = 1000, stat.S_IFDIR, stat.S_IFREG, stat.S_IFLNK
KEY, ADOPT, SWITCH = "fake-key", "auth.adopt_external_logins", b"auth:\n  adopt_external_logins: false\n"
HOME, OPERATOR, HERMES = "/srv/route/home", "/home/op", "/srv/route/home/.hermes"
API = {"provider": "anthropic", "auth": "api_key", "credential_env": "ANTHROPIC_API_KEY", "model": "anthropic/m"}
CHATGPT = {"provider": "ChatGPT", "auth": "Subscription", "method": "Sign in with ChatGPT", "model": "chatgpt/m"}
GROK = {"provider": "grok", "auth": "subscription", "method": "grok_sign_in", "model": "grok/m"}
COPILOT = {"engine": "copilot", "auth": "subscription", "method": "copilot_cli_sign_in"}
NOUS = {"engine": "nous", "auth": "subscription", "method": "hermes_local_proxy", "base_url": "http://127.0.0.1:8/v1"}
INSTALL, NEED, PIN = wrapper_pin.WrapperInstall, routes.RouteRequirements, wrapper_pin.PackagePin


def node(mode, data=b"", uid=UID, attributes=0):
    return SimpleNamespace(st_mode=mode, data=data, st_uid=uid, st_size=len(data), st_file_attributes=attributes)


def fail(code):
    raise OSError(code, "fake")  # OSError picks FileExistsError and the like from the code


class PosixFake:
    """The ``os`` names the modules read, over an in-memory tree. ``opened`` lists every open, ``fds`` what is open."""

    name, sep = "posix", "/"
    O_RDONLY, O_WRONLY, O_CREAT, O_EXCL, O_NOFOLLOW = 0, 1, 0o100, 0o200, 0o400000
    fsencode, geteuid = staticmethod(os.fsencode), staticmethod(lambda: UID)
    link_to = lambda self, path, target: self.put(path, target, L | 0o777)
    kind = lambda self, path: stat.S_IFMT(self.nodes[path].st_mode) if path in self.nodes else 0
    lstat = lambda self, path: self.nodes.get(self.at(path)) or fail(errno.ENOENT)
    stat = lambda self, path: fail(errno.ELOOP) if self.kind(self.real(path)) == L else self.lstat(self.real(path))
    readlink = lambda self, path: self.lstat(path).data if self.path.islink(path) else fail(errno.EINVAL)
    mkdir = lambda self, path, mode: self.nodes.update({self.at(path): node(D | mode)})
    unlink = lambda self, path, dir_fd=None: self.nodes.pop(self.at(path, dir_fd), None) or fail(errno.ENOENT)
    rmdir = lambda self, path: fail(errno.ENOTEMPTY) if self.listdir(path) else self.unlink(path)
    fstat = lambda self, fd: self.fds[fd][1]
    read = lambda self, fd, size: self.fds[fd][1].data[:size]
    fsync = lambda self, fd: None if fd in self.fds else fail(errno.EBADF)
    close = lambda self, fd: None if self.fds.pop(fd, None) else fail(errno.EBADF)
    listdir = lambda self, path: [posixpath.basename(p) for p in list(self.nodes)
                                  if p != "/" and posixpath.dirname(p) == self.real(path)]
    link = lambda self, old, name, dst_dir_fd: None if self.nodes.setdefault(
        self.at(name, dst_dir_fd), self.nodes[old]) is self.nodes[old] else fail(errno.EEXIST)
    write = lambda self, fd, data: vars(self.fds[fd][1]).update(data=data, st_size=len(data)) or len(data)

    def __init__(self):
        self.nodes, self.fds, self.opened, self.lock = {"/": node(D | 0o755, uid=0)}, {}, [], threading.Lock()
        self.path = SimpleNamespace(
            **{name: getattr(posixpath, name) for name in ("isabs", "join", "relpath", "dirname", "normpath")},
            realpath=self.real, lexists=lambda p: self.at(p) in self.nodes, islink=lambda p: self.kind(self.at(p)) == L,
            isdir=lambda p: self.kind(self.real(p)) == D, isfile=lambda p: self.kind(self.real(p)) == F)

    def put(self, path, data=b"", mode=F | 0o600):
        self.nodes.get(posixpath.dirname(path)) or self.put(posixpath.dirname(path), mode=D | 0o700)
        self.nodes[path] = node(mode, data)
        return self

    def real(self, path):
        done, todo, step = "/", path.split("/")[::-1], "/"
        while todo and len(todo) < 99:  # a link loop ends with the link itself
            step = posixpath.normpath(posixpath.join(done, todo.pop()))
            link = self.nodes[step].data if self.kind(step) == L else ""
            todo += ["", *link.split("/")[::-1]] if link else []
            done = "/" if link.startswith("/") else done if link else step
        return step if todo else done

    def at(self, path, dir_fd=None):
        path = path if dir_fd is None else posixpath.join(self.fds[dir_fd][0], path)
        return posixpath.join(self.real(posixpath.dirname(path)), posixpath.basename(path))

    def walk(self, top, followlinks):
        dirs = [name for name in self.listdir(top) if self.path.isdir(posixpath.join(top, name))]
        yield top, dirs, [name for name in self.listdir(top) if name not in dirs]
        for path in [posixpath.join(top, name) for name in dirs]:
            yield from self.walk(path, followlinks) if followlinks or not self.path.islink(path) else ()

    def open(self, path, flags, mode=0o777, dir_fd=None):
        at, fd = self.at(path, dir_fd), object()
        self.opened.append(at)
        if flags & self.O_EXCL and at in self.nodes or flags & self.O_NOFOLLOW and self.kind(at) == L:
            fail(errno.EEXIST)
        self.fds[fd] = (at, self.nodes.setdefault(at, node(F | mode)) if flags & self.O_CREAT else self.stat(at))
        return fd

    def file(self, path, mode, opener):
        fd = opener(path, 0)
        handle = io.BytesIO(self.fds[fd][1].data)
        handle.fileno, handle.close = lambda: fd, lambda: self.close(fd) if fd in self.fds else None
        return handle

    def rename(self, source, target):
        with self.lock:
            self.listdir(target) and fail(errno.ENOTEMPTY)
            for old in [p for p in list(self.nodes) if (p + "/").startswith(source + "/")]:
                self.nodes[target + old[len(source):]] = self.nodes.pop(old)


def out(call, *args, **kwargs):
    """What a call gave: its value, or ``cause:detail`` of its refusal. Any other error is such a text too."""
    try:
        return call(*args, **kwargs)
    except Exception as exc:  # noqa: BLE001
        detail = exc.name if isinstance(exc, env_policy.EnvRefused) else getattr(exc, "detail", exc)
        kind = "pin " if type(exc) is wrapper_pin.WrapperPinRefused else ""  # must not leave a route check as it is
        return f"{kind}{getattr(exc, 'cause', type(exc).__name__)}:{detail}"


class Case(unittest.TestCase):
    def patch(self, *args, **more):
        return self.enterContext(mock.patch.object(*args, **more))

    def table(self, call, rows):
        for expected, *args in rows:
            with self.subTest(args=args):
                self.assertEqual(expected, out(call, *args))

    def race(self, count, work):  # what work(index) gave on each of count threads that all start together
        gate, gil = threading.Barrier(count), getattr(sys, "_is_gil_enabled", bool)
        before = gil()
        with ThreadPoolExecutor(count) as pool:
            results = list(pool.map(lambda index: out(lambda: (gate.wait(30), work(index))[1]), range(count)))
        self.assertEqual(before, gil())  # a free-threaded run stayed free-threaded
        return results

    def seat(self):
        fs, self.unsafe = PosixFake(), {}
        for module in (policy, wrapper_pin, _argv_binding):
            self.patch(module, "os", fs)
        self.patch(policy, "pwd", SimpleNamespace(getpwuid=lambda uid: SimpleNamespace(pw_dir=OPERATOR)))
        self.patch(wrapper_pin, "_RAW_OPEN", fs.open)
        self.patch(wrapper_pin, "open", fs.file, create=True)
        for name in ("_unsafe_file", "_unsafe_dir"):
            self.patch(env_policy, name, lambda path: self.unsafe.get(path))
        return fs


class ProfileContracts(Case):  # every refusal here comes before the route home is looked at
    def setUp(self):
        self.home_rule, self.pin_rule = self.patch(policy, "_check_home"), self.patch(policy, "verify_package_pin")
        self.patch(policy, "_check_hermes_home")

    def check(self, change, engine="opencode", env=(), base=API, **more):
        profile = {k: v for k, v in {**base, **change}.items() if v is not ...}
        child = {"HOME": HOME, **({"ANTHROPIC_API_KEY": KEY} if base is API else {}), **dict(env)}
        return out(policy.check_route, engine, profile, child, route_home=HOME, **more)

    def test_a_profile_refusal_names_its_cause(self):
        login, adopt = "claude_subscription_provider:", "hermes_adopt_external_logins_not_off:"
        self.table(self.check, [
            ("unknown_engine:", {}, "gemini"), (adopt + "missing", {}, "hermes"), (adopt + "0", {ADOPT: 0}, "hermes"),
            ("profile_unknown_field:a,z", {"z": 1, "a": 1}), ("profile_unknown_field:" + ADOPT, {ADOPT: False}, "pi"),
            (login + "claude-agent", {"provider": " Claude-Agent "}), (login + "claude-x", {"provider": "claude-x"}),
            (login + "anthropic_oauth", {"provider": "anthropic_oauth"}), ("provider_missing:", {"provider": " "}),
            (login + "claude-code", {"model": "claude-code/m"}), ("model_name_empty:", {"model": "anthropic/ "}),
            ("provider_not_allowed:openai-oauth", {"provider": "openai-oauth"}), ("model_malformed:", {"model": "m"}),
            ("claude_subscription_auth: OAuth", {"auth": " OAuth"}), ("auth_not_api_key:API_KEY", {"auth": "API_KEY"}),
            ("subscription_auth:stored", {"auth": "stored", "provider": "openai"}),
            ("method_without_subscription:", {"method": 1}), ("model_provider_mismatch:openai", {"model": "openai/m"}),
            ("credential_env_missing:", {"credential_env": ...}),
            ("credential_env_not_allowed:OPENAI_API_KEY", {"credential_env": "OPENAI_API_KEY"})])
        options, targets = "requirements_malformed:extra_launch_options", "requirements_malformed:allowed_link_targets"
        self.table(lambda needs, full=False: self.check({}, requirements=needs, full_access_acknowledged=full), [
            ("route_full_access_malformed:", None, 1), ("requirements_malformed:requirements", {}),
            (options, NEED(extra_launch_options=["x"])), (options, NEED(extra_launch_options=("a b",))),
            ("requirements_forbidden_launch_option:env,model", NEED(extra_launch_options=("model", "ok", "env")), True),
            ("requirements_malformed:owned_hermes_home", NEED(owned_hermes_home="home")),
            (targets, NEED(allowed_link_targets=("a",))), (targets, NEED(allowed_link_targets=[]))])
        self.table(lambda change, engine="opencode": self.check(change, engine, base=CHATGPT), [
            ("claude_subscription_auth:anthropic", {"provider": "Anthropic"}), ("method_missing:", {"method": ...}),
            (login + "anthropic pro", {"provider": "Anthropic Pro"}), ("model_missing:", {"model": ...}),
            (login + "claude_agent", {"model": "claude-agent/m"}), ("model_provider_mismatch:grok", {"model": "grok/m"}),
            ("google_subscription_refused:google-one", {"provider": "Google-One"}),
            ("subscription_unconfirmed:openai", {"provider": "openai"}), ("subscription_unconfirmed:grok", GROK, "pi"),
            ("subscription_method_not_registered:api_token", {"method": "API token"}),
            ("credential_env_on_subscription:", {"credential_env": "OPENAI_API_KEY"})])
        self.home_rule.assert_not_called()

    def test_a_child_env_refusal_names_the_variable_and_never_its_value(self):
        rows = [(f"{cause}:{name}", {name: KEY}) for cause, names in (
            ("claude_subscription_env", "ANTHROPIC_OAUTH_TOKEN ANTHROPIC_AUTH_TOKEN ANTHROPIC_TOKEN CLAUDE_CODE_OAUTH_TOKEN"),
            ("engine_selector_env", "HERMES_HOME PI_CODING_AGENT_DIR OPENCODE_CONFIG OPENCODE_CONFIG_DIR XDG_CONFIG_HOME"
             " OPENCODE_CONFIG_CONTENT XDG_DATA_HOME XDG_STATE_HOME XDG_CACHE_HOME"),
            ("claude_store_env", "CLAUDE_CONFIG_DIR"), ("child_env_not_allowed", "path LD_PRELOAD")) for name in names.split()]
        self.table(lambda env: self.check({}, env=env), rows + [
            ("claude_oauth_token_in_api_key_env:ANTHROPIC_API_KEY", {"ANTHROPIC_API_KEY": " SK-ANT-OAT01-fake"}),
            ("credential_missing:ANTHROPIC_API_KEY", {"ANTHROPIC_API_KEY": ""}),
            ("extra_credential_env:OPENAI_API_KEY", {"OPENAI_API_KEY": KEY})])
        self.table(lambda env: self.check({}, env=env, base=CHATGPT), rows + [
            ("credential_env_on_subscription:OPENAI_API_KEY", {"OPENAI_API_KEY": KEY})])
        self.table(lambda env: policy.check_cursor_route({"HOME": HOME, **env}, route_home=HOME, wrapper=0),
                   [(cause.replace("engine_selector_env", "child_env_not_allowed"), env) for cause, env in rows])
        self.home_rule.assert_not_called()

    def test_an_accepted_route_is_the_whole_checked_record(self):
        install, parent = INSTALL("/l", "/r", None), {"ANTHROPIC_TOKEN": KEY, "PATH": "/bin"}
        got = self.check({ADOPT: False}, "hermes", {"LANG": "C"}, wrapper=install, parent_env=parent,
                         operator_home=OPERATOR, full_access_acknowledged=True)
        flags = ("parent_env_has:ANTHROPIC_TOKEN", "full_access_profile_acknowledged")
        env = {"ANTHROPIC_API_KEY": KEY, "HOME": HOME, "LANG": "C"}
        self.assertEqual(policy.RouteDecision("hermes", "anthropic", "ANTHROPIC_API_KEY", flags, model="anthropic/m",
                         engine_config=((ADOPT, False),), beta=True, child_env=tuple(env.items())), got)
        self.assertNotIn(KEY, repr(got))
        self.home_rule.assert_called_once_with("hermes", env, HOME, parent, OPERATOR)
        self.pin_rule.assert_called_once_with("hermes", install, allowed_link_targets=(), full_access_acknowledged=True)
        self.pin_rule.side_effect = wrapper_pin.WrapperPinRefused("wrapper_pin_mismatch", "lib.js")
        self.table(lambda engine, wrapper: self.check({}, engine, wrapper=wrapper), [
            ("wrapper_pin_mismatch:lib.js", "pi", install), ("wrapper_pin_missing:", "pi", None),
            ("wrapper_pin_not_applicable:", "opencode", install)])


class RouteHomeContracts(Case):
    def setUp(self):
        self.fs = self.seat().put(HOME, mode=D | 0o700).put(OPERATOR, mode=D | 0o700)
        self.patch(policy, "verify_package_pin")

    def check(self, base=API, engine="opencode", home=HOME, child=None, **more):
        env = {"HOME": child or home, **({"ANTHROPIC_API_KEY": KEY} if base is API else {})}
        got = out(policy.check_route, engine, {**base, **({ADOPT: False} if engine == "hermes" else {})}, env,
                  route_home=home, wrapper=None if engine == "opencode" else INSTALL("", "", None), **more)
        self.assertEqual({}, self.fs.fds)
        return got if isinstance(got, str) else got.flags

    def test_the_home_is_ours_private_and_not_the_operators(self):
        self.fs.link_to("/alias", "/srv/route")
        theirs = "route_home_is_operator_home:"
        self.table(lambda more: self.check(**more), [
            ((), {}), ((), {"operator_home": "/srv/rout"}), ((), {"operator_home": "/", "parent_env": {"HOME": "/"}}),
            (theirs, {"operator_home": HOME + "/"}), (theirs, {"parent_env": {"HOME": "/srv"}}), (theirs, {"home": OPERATOR}),
            (theirs, {"operator_home": "/alias"}), ("child_home_not_route_home:", {"child": "/srv/route"}),
            ("route_home_missing:", {"home": "srv"}), ("route_home_missing:", {"home": "/srv/none"})])
        for other in (node(D | 0o710), node(D | 0o701), node(F | 0o600), node(L | 0o700, "/x"), node(D | 0o700, uid=0)):
            with self.subTest(other), mock.patch.dict(self.fs.nodes, {HOME: other}):
                self.assertEqual("route_home_not_private:", self.check())
        with mock.patch.object(self.fs, "name", "nt"):
            self.assertEqual("platform_unsupported:", self.check())

    def test_no_store_may_stand_in_the_home_and_none_is_opened(self):
        for cause, entries in (
                ("claude_store_in_route_home:", ".claude .claude.json .config/claude"),
                ("engine_store_in_route_home:", ".pi .hermes .local/share/opencode .config/opencode .codex/auth.json"),
                ("own_store_is_link:", ".config .local .local/share .codex")):
            for entry in entries.split():
                with self.subTest(entry), mock.patch.dict(self.fs.nodes):
                    self.fs.link_to(f"{HOME}/{entry}", "/nowhere")  # a dangling link counts as present
                    self.assertEqual(cause + entry, self.check())
        self.assertEqual([], self.fs.opened)

    def test_an_own_store_may_not_reach_out_of_the_home(self):
        fs, entry, store = self.fs, ".config/opencode", f"{HOME}/.config/opencode"
        fs.put(f"{HOME}/.cache/x").put(f"{store}/sub/a").link_to(f"{store}/sub/up", "..").link_to(f"{store}/n", "../../.cache")
        self.assertEqual("engine_store_in_route_home:" + entry, self.check())
        for link, target in ((f"{store}/sub/o", "/home/op/x"), (f"{store}/d", OPERATOR), (f"{HOME}/.cache/y", OPERATOR)):
            with self.subTest(link), mock.patch.dict(fs.nodes):
                fs.link_to(link, target)
                self.assertEqual("own_store_links_outside_route_home:" + entry, self.check(CHATGPT))
        for cap, expected in ((5, ("own_login_store_not_inspected:" + entry,)), (4, "own_store_too_large:" + entry)):
            with self.subTest(cap=cap), mock.patch.object(policy, "_STORE_WALK_CAP", cap):
                self.assertEqual(expected, self.check(CHATGPT))
        fs.rename(store, f"{HOME}/moved")
        fs.link_to(store, "../moved")
        self.assertEqual(("own_store_is_link:" + entry, []), (self.check(CHATGPT), fs.opened))

    def adopt(self, config=((ADOPT, False),)):
        return out(policy._apply_hermes_adopt_override, policy.RouteDecision("hermes", "", "", engine_config=config), HOME)

    def tree(self):
        self.assertEqual({}, self.fs.fds)
        return {p[len(HOME):]: (oct(n.st_mode), n.data) for p, n in self.fs.nodes.items() if p.startswith(HOME + "/")}

    def test_the_hermes_switch_is_written_once_whole_and_private(self):
        made = {"/.hermes": (oct(D | 0o700), b""), "/.hermes/config.yaml": (oct(F | 0o600), SWITCH)}
        store = "engine_store_in_route_home:.hermes"
        self.assertEqual(("hermes_adopt_external_logins_not_off:", {}), (self.adopt(()), self.tree()))
        for start in ({}, {HERMES: node(D | 0o700)}):
            with self.subTest(start), mock.patch.dict(self.fs.nodes, start):
                self.assertEqual(((), None, made), (self.check(engine="hermes"), self.adopt(), self.tree()))
                with mock.patch.object(self.fs, "write", side_effect=OSError("written twice")):
                    self.assertEqual((None, made), (self.adopt(), self.tree()))
                self.assertEqual(((), (), store), (self.check(API, "hermes"), self.check(GROK, "hermes"), self.check()))
        self.fs.put(f"{HERMES}/state.db", b"db")
        self.assertEqual(("own_login_store_not_inspected:.hermes",), self.check(GROK, "hermes"))
        self.assertEqual((None, {**made, "/.hermes/state.db": (oct(F | 0o600), b"db")}), (self.adopt(), self.tree()))
        self.assertEqual(store, self.check(engine="hermes"))  # the switch does not vouch for what stands beside it
        self.assertEqual("hermes_home_not_owned:", self.check(GROK, "hermes", requirements=NEED((), (), OPERATOR)))

    def test_a_hermes_config_that_is_not_the_switch_refuses_unread_unless_its_size_matches(self):
        config, blocks = f"{HERMES}/config.yaml", "hermes_config_blocks_adopt_override:"
        for other, opened in ((node(F, SWITCH.replace(b"false", b"true ")), [HERMES, config]), (node(F, SWITCH[1:]), []),
                              (node(L, "x" * 37), []), (node(F, SWITCH, 0), []), (node(stat.S_IFIFO, SWITCH), [])):
            self.fs.opened = []
            with self.subTest(other), mock.patch.dict(self.fs.nodes, {HERMES: node(D | 0o700), config: other}):
                self.assertEqual((blocks + "config.yaml", opened), (self.adopt(), self.fs.opened))
        self.fs.link_to(HERMES, OPERATOR)
        self.assertEqual(blocks + ".hermes", self.adopt())

    def test_a_short_write_or_a_lost_race_leaves_nothing_behind(self):
        blocks, held = "hermes_config_blocks_adopt_override:", {HERMES: node(D | 0o700), f"{HERMES}/state.db": node(F)}
        for step, start, short, lost in (("rename", {}, "OSError:", ".hermes"), ("link", held, blocks, "config.yaml")):
            meet, real = threading.Barrier(6), getattr(self.fs, step)

            def together(*args, _meet=meet, _real=real, **more):
                _meet.wait(30)  # every launch holds its own staged switch before any is put in place
                return _real(*args, **more)
            with self.subTest(step), mock.patch.dict(self.fs.nodes, start):
                before = self.tree()
                with mock.patch.object(self.fs, "write", return_value=5):
                    self.assertEqual((short, before), (str(self.adopt())[:len(short)], self.tree()))
                with mock.patch.object(self.fs, step, together):
                    self.assertEqual(["None"] + [blocks + lost] * 5, sorted(map(str, self.race(6, lambda n: self.adopt()))))
                self.assertEqual({"/.hermes", "/.hermes/config.yaml", *before}, set(self.tree()))


class PinContracts(Case):
    ROOT, MAIN, LIB = "/opt/pkg", "/opt/pkg/bin/main.js", "/opt/pkg/lib/a.js"
    sha = staticmethod(lambda *parts: hashlib.sha256(b"\0".join(parts)).hexdigest())

    def setUp(self):
        self.fs = self.seat().put(self.MAIN, b"main").put(self.LIB, b"a")

    def measure(self, launcher=MAIN, root=ROOT, **more):
        got = out(wrapper_pin.measure_package_pin, launcher, root, **more)
        self.assertEqual({}, self.fs.fds)
        return got

    def test_a_link_has_its_own_exact_row_and_leaves_the_root_only_where_the_caller_said_so(self):
        sha, a, target, outside = self.sha, self.sha(b"a"), "/opt/store/x/b.js", "pin package_link_outside_root:out"
        up, away, bad = sha(b"link-cycle", b"..", b"in:."), target.encode(), "pin requirements_malformed:allowed_link_targets"
        pin = PIN(sha(b"main"), (("bin/main.js", sha(b"main")), ("file", sha(b"link-file", b"lib/a.js", b"in:lib/a.js", a.encode())),
                ("lib/a.js", a), ("lib/up", up), ("out", sha(b"link-file", away, b"out:" + away, sha(b"b").encode())),
                ("tree", sha(b"link-dir", b"lib", b"in:lib")), ("tree/a.js", a), ("tree/up", up)))
        self.fs.link_to("/opt/pkg/file", "lib/a.js").link_to("/opt/pkg/tree", "lib").link_to("/opt/pkg/lib/up", "..")
        self.fs.put(target, b"b").link_to("/opt/pkg/out", target)
        self.table(lambda *targets: self.measure(allowed_link_targets=targets), [
            (outside,), (pin, "/opt/store"), (outside, "/opt/sto", "/opt/store/x/b"), (pin, target),
            *((bad, wrong) for wrong in ("/", "opt", "/opt/", "/opt/../x", "/a\0", 5))])
        self.table(lambda full: self.measure(full_access_acknowledged=full), [
            (pin, True), ("pin route_full_access_malformed:", 1)])

    def test_what_is_not_a_plain_tree_refuses(self):
        for cause, other in (("pin package_link_dangling:z", node(L, "gone")), ("pin package_link_dangling:z", node(L, "z")),
                             ("pin wrapper_package_not_a_file:z", node(stat.S_IFIFO)),
                             ("pin wrapper_package_not_a_file:z", node(D, attributes=0x400))):  # 0x400: an NTFS junction
            with self.subTest(other), mock.patch.dict(self.fs.nodes, {"/opt/pkg/z": other}):
                self.assertEqual(cause, self.measure())
        self.fs.put("/opt/empty", mode=D).link_to("/opt/link", "pkg").put("/opt/out.js")
        self.table(self.measure, [
            *(("pin wrapper_install_missing:", self.MAIN, root) for root in ("/opt/link", "/none")),
            *(("pin wrapper_launcher_missing:launcher", launcher) for launcher in ("/none", "/opt/pkg/lib")),
            ("pin install_root_not_absolute:", self.MAIN, "opt/pkg"), ("pin package_manifest_empty:", self.MAIN, "/opt/empty"),
            ("pin launcher_outside_root:", "/opt/out.js")])
        for name, value, expected in (("_MAX_FILES", 4, "PackagePin("), ("_MAX_FILES", 3, "pin wrapper_tree_too_large:4"),
                                      ("_MAX_FILE_BYTES", 4, "PackagePin("), ("_MAX_FILE_BYTES", 3, "pin wrapper_file_too")):
            with self.subTest(name, value=value), mock.patch.object(wrapper_pin, name, value):
                self.assertEqual(expected, str(self.measure())[:len(expected)])

    def test_a_pin_refuses_any_change_and_names_the_first_path(self):
        pin, ones, off, bad = self.measure(), "1" * 64, "pin wrapper_pin_mismatch:", "pin wrapper_pin_malformed:"
        main, files = pin.launcher_sha256, pin.package_files
        verify = lambda pin, engine="pi": out(wrapper_pin.verify_package_pin, engine, INSTALL(self.MAIN, self.ROOT, pin))
        for path, data, name in ((self.LIB, b"b", "lib/a.js"), ("/opt/pkg/a", b"", "a"), (self.MAIN, b"x", "launcher")):
            with self.subTest(path), mock.patch.dict(self.fs.nodes, {path: node(F, data)}):
                self.assertEqual(off + name, verify(pin))
        self.table(verify, [
            (pin, pin), (off + "z", PIN(main, (*files, ("z", ones)))), (off + "package", PIN(main, (files[0], *files))),
            (bad + "launcher", PIN("g" * 64, files)), (bad + "launcher", PIN("1" * 63, files)),
            (bad + "a", PIN(ones, (("a", "1"),))), (bad + "path", PIN(ones, (("/a", ones),))),
            (bad + "path", PIN(ones, (("a/../b", ones),))), (bad + "package_files", PIN(ones, [])),
            ("pin package_manifest_empty:", PIN(ones, ())), ("pin wrapper_pin_missing:pi", None),
            ("pin wrapper_pin_not_applicable:opencode", pin, "opencode")])
        for path, name in ((self.ROOT, "."), ("/opt/pkg/lib", "lib"), (self.LIB, "lib/a.js"), (self.MAIN, "bin/main.js")):
            self.unsafe = {path: "loose"}
            with self.subTest(path):
                self.assertEqual((f"pin wrapper_path_unsafe:{name}: loose", pin), (verify(pin), self.measure()))

    def test_the_antigravity_pin_is_the_version_and_two_files(self):
        pin, off = wrapper_pin.AntigravityPin("1.2", self.sha(b"main"), self.sha(b"a")), "pin wrapper_pin_mismatch:"
        self.unsafe = {self.ROOT: "loose"}
        self.table(lambda version, binary=self.MAIN, launcher=self.LIB, pin=pin: wrapper_pin.verify_antigravity_pin(
            version, binary, launcher, pin), [
            (pin, " 1.2 "), (off + "version", "1.3"), (off + "binary", "1.2", self.LIB),
            (off + "launcher", "1.2", self.MAIN, self.MAIN), ("pin wrapper_version_malformed:", "1.2\n"),
            ("pin wrapper_file_missing:binary", "1.2", "/none"), ("pin wrapper_pin_missing:antigravity", "1.2", "", "", None),
            ("pin wrapper_path_unsafe:launcher: loose", "1.2", self.MAIN, self.ROOT)])


class LaunchContracts(Case):  # the env rebuild is the real one, on this host's own disk
    def setUp(self):
        self.home = os.path.join(os.path.realpath(self.enterContext(tempfile.TemporaryDirectory(prefix="csl-r-"))), "home")
        os.mkdir(self.home, 0o700)
        self.home_name, self.launcher = "USERPROFILE" if os.name == "nt" else "HOME", mock.Mock(return_value="child")

    def guard(self, profile=API, argv=("opencode", "chatgpt/m"), child=None, launcher=None, **more):
        child = child or {"HOME": self.home, **({"ANTHROPIC_API_KEY": KEY} if profile is API else {})}
        return out(policy.guard_then_spawn, launcher or self.launcher, list(argv) if isinstance(argv, tuple) else argv,
                   "opencode", profile, child, route_home=self.home, **more)

    def test_this_hosts_own_home_rule_decides(self):
        got, posix = self.guard(), os.name == "posix"
        self.assertEqual("child" if posix else "platform_unsupported:", got[1] if posix else got)
        self.assertEqual((int(posix), []), (self.launcher.call_count, os.listdir(self.home)))

    def test_a_bad_launch_shape_refuses_before_the_route_is_checked(self):
        check = self.patch(policy, "check_route")
        self.table(lambda name: self.guard(**{name: None}, cwd="/", full_access_acknowledged=True), [
            *((f"launch_option_denied:{name}", name) for name in ("env shell executable preexec_fn close_fds pass_fds user"
              " group extra_groups cwd_fd engine_config model").split()), ("launch_option_unknown:stdin", "stdin")])
        self.table(lambda argv: self.guard(argv=argv), [("argv_malformed:", bad) for bad in ([], "x", ["a", 1], None)])
        self.assertEqual((0, 0), (check.call_count, self.launcher.call_count))

    def test_the_launcher_gets_the_checked_env_and_only_the_listed_options(self):
        self.patch(policy, "_check_home")
        argv, needs = ["opencode", "chatgpt/m"], NEED(extra_launch_options=("stdin",))
        self.assertEqual("child", self.guard(CHATGPT, argv, cwd="/w", stdin=3, requirements=needs)[1])
        (sent,), options = self.launcher.call_args
        self.assertEqual((self.home, argv, False), (options.pop("env").get(self.home_name), sent, sent is argv))
        self.assertEqual({"shell": False, "engine_config": (), "model": "chatgpt/m", "cwd": "/w", "stdin": 3}, options)
        self.assertEqual("model_not_bound:chatgpt/m", self.guard(CHATGPT, ("opencode", "run")))
        self.patch(validated_launch, "launch_env", side_effect=env_policy.EnvRefused("LANG", "value_malformed"))
        self.assertEqual("child_env_refused:LANG:value_malformed", self.guard())
        self.assertEqual(1, self.launcher.call_count)

    def test_parallel_launches_never_share_a_key_or_a_mapping(self):
        self.patch(policy, "_check_home")
        meet = threading.Barrier(8)

        def work(index):
            child, seen = {"HOME": self.home, "ANTHROPIC_API_KEY": f"{KEY}-{index}"}, []

            def launcher(argv, env, **more):
                child.update(ANTHROPIC_API_KEY="late change")
                meet.wait(30)  # all eight launches hold their env at once
                seen.append(env.pop("ANTHROPIC_API_KEY", "taken by another launch"))
            decision = self.guard(argv=("opencode",), child=child, launcher=launcher)[0]
            return dict(decision.child_env)["ANTHROPIC_API_KEY"], *seen
        self.assertEqual([(f"{KEY}-{n}", f"{KEY}-{n}") for n in range(8)], self.race(8, work))

    def test_a_wrapper_launches_only_through_its_pinned_path(self):
        agent, agy, root = "/opt/pkg/agent", "/opt/pkg/agy", "/opt/pkg"
        self.seat().put(HOME, mode=D | 0o700).put(agent, b"a").put(agy, b"b").link_to("/bin/agent", agent).link_to(
            "/bin/loose", agent)
        self.unsafe = {"/bin/loose": "loose"}
        rebuilt = self.patch(validated_launch, "launch_env", return_value=(None, {"REBUILT": "1"}))
        cursor = {"wrapper": INSTALL(agent, root, wrapper_pin.measure_package_pin(agent, root))}
        google = {"version": "1", "binary_path": agy, "launcher_path": agent,
                  "pin": wrapper_pin.measure_antigravity_pin("1", agy, agent)}
        for guard, more, version, taken in ((policy.guard_cursor_then_spawn, cursor, "", (agent, "/bin/agent")),
                                            (policy.guard_antigravity_then_spawn, google, "1", (agent, "/bin/agent", agy))):
            for argv0 in (agent, "/bin/agent", agy, agent[1:], "/opt/pkg", "/bin/loose", agent + "\0"):
                with self.subTest(version=version, argv0=argv0):
                    got = out(guard, self.launcher, [argv0], {"HOME": HOME}, route_home=HOME, **more)
                    self.assertEqual(argv0 in taken, got != "argv0_not_pinned:")
                    if argv0 in taken:
                        self.assertEqual((True, "wrapper", version), (got[0].beta, got[0].auth, got[0].pin_version))
        self.assertEqual((5, {"REBUILT": "1"}), (self.launcher.call_count, self.launcher.call_args[1]["env"]))
        rebuilt.assert_called_with((("HOME", HOME),), route_home=HOME, credential_env="")

    def test_launch_env_carries_one_checked_credential_and_no_other_secret(self):
        poison = dict.fromkeys("CLAUDE_CODE_OAUTH_TOKEN GITHUB_TOKEN aws_x GIT_CONFIG_COUNT my_pat ANTHROPIC_AUTH_TOKEN"
                               " COPILOT_API_URL GH_TOKEN".split(), "poison")
        env = {**poison, "HOME": "/elsewhere", "ANTHROPIC_API_KEY": KEY, "OPENAI_API_KEY": KEY + "-2"}
        build = self.patch(validated_launch, "build_child_env", wraps=validated_launch.build_child_env)
        launch = lambda child, name: validated_launch.launch_env(child, route_home=self.home, credential_env=name)
        for name, *profile in (("ANTHROPIC_API_KEY", "claude_code", "api_key", True),
                               ("OPENAI_API_KEY", "codex", "subscription", False), ("", "codex", "subscription", False)):
            with self.subTest(name), mock.patch.dict(os.environ, poison):
                sealed, sent = launch(env, name)
                self.assertEqual({name: env[name]} if name else {}, {k: v for k, v in sent.items() if v in env.values()})
                self.assertEqual([*profile, self.home],
                                 [sealed.engine, sealed.auth_mode, name in sealed, sent.get(self.home_name)])
                self.assertEqual({"ANTHROPIC_API_KEY", "OPENAI_API_KEY"} - {name}, set(build.call_args[1]["parent"]))
        self.table(lambda name, value=KEY: launch({name: value}, name), [
            *(("route_key_malformed:None", name) for name in ("GITHUB_TOKEN", "anthropic_api_key", None)),
            *((f"route_key_malformed:{name}", name, value) for name in ("ANTHROPIC_API_KEY", "OPENAI_API_KEY")
              for value in ("", "a\nb", "a\x7f", 5))])

    def test_every_process_starts_through_the_child_env_boundary(self):
        def spawn(argv, env, *, cwd=None, popen):
            return popen(argv, env=env.to_dict(), cwd=cwd, sealed=type(env) is env_policy.ValidatedEnv)
        parent, more = {"HOME": "/x", "OPENAI_API_KEY": KEY, "GH_TOKEN": KEY, "PATHEXT": ".E"}, {"cwd": "/w"}
        self.patch(validated_launch, "spawn", spawn), self.patch(own_loop, "spawn", spawn)
        popen = self.patch(subprocess, "Popen")
        validated_launch.spawn_route_process(["/e"], parent, route_home=self.home, credential_env="OPENAI_API_KEY", **more)
        refused = [out(own_loop.spawn_copilot_own_loop, COPILOT, parent, ("/c",), home=self.home,
                       has_copilot_login=lambda answer=answer: answer, **more) for answer in (True, 1)][1]
        own_loop.spawn_nous_own_loop(NOUS, parent, ["/n"], home=self.home, interactive_users=(), **more)
        self.assertEqual("no_stored_copilot_login", str(refused)[:23])
        for (args, options), argv, keys in zip(popen.call_args_list, (["/e"], ["/c"], ["/n"]), (1, 0, 0), strict=True):
            env = options.pop("env")
            self.assertEqual((argv, {"cwd": "/w", "sealed": True}, self.home, ".E", keys), (
                args[0], options, env.get(self.home_name), env.get("PATHEXT"), list(env.values()).count(KEY)))


class PublicContracts(Case):
    def test_each_own_loop_strip_holds_even_if_the_allowlist_grows(self):
        tokens = ("GITHUB_COPILOT_API_TOKEN COPILOT_GITHUB_TOKEN GH_TOKEN GITHUB_TOKEN COPILOT_API_URL MY_PAT OPENAI_BASE_URL"
                  " X_API_KEY x_auth_token NOUS_A XAI_A GROK_A HERMES_A aws_x GIT_CONFIG_X").split()
        proxies = "HTTP_PROXY https_proxy ALL_PROXY FTP_PROXY SOCKS_PROXY socks5_proxy".split()
        parent = dict.fromkeys(["LANG", *tokens, "GH_HOST", "GH_CONFIG_DIR", *proxies], "http://127.0.0.1:9")
        self.patch(own_loop, "_CHILD_ALLOW", frozenset(parent))
        copilot = own_loop.check_copilot_own_loop(COPILOT, parent, has_copilot_login=lambda: True)
        nous = own_loop.check_nous_own_loop(NOUS, parent)
        for got, kept in ((copilot, ["LANG", *proxies]), (nous, ["LANG", "GH_HOST", "GH_CONFIG_DIR"])):
            self.assertEqual((MappingProxyType, dict.fromkeys(kept, "http://127.0.0.1:9"), set(parent) - set(kept)),
                             (type(got.child_env), dict(got.child_env), set(got.removed_env)))

    def test_public_names_load_on_first_use_and_every_thread_gets_the_one_object(self):
        spec = importlib.util.spec_from_file_location("csl_fresh_routes", routes.__file__)
        fresh = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(fresh)
        names, homes = sorted(fresh.__all__), (own_loop, validated_launch, policy, wrapper_pin)
        self.assertEqual((set(), set()), (set(names) & set(vars(fresh)), set(names) - set(dir(fresh))))
        want = {name: next(id(vars(home)[name]) for home in homes if name in home.__all__) for name in names}
        results = self.race(8, lambda n: {name: id(getattr(fresh, name)) for name in names[n * 4:] + names[:n * 4]})
        self.assertEqual([want] * 9, [*results, {name: id(vars(fresh).get(name)) for name in names}])
        self.assertEqual("AttributeError:module 'csl_fresh_routes' has no attribute 'nope'", out(getattr, fresh, "nope"))
