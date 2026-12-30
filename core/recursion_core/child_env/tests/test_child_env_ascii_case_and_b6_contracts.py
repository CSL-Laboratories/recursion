"""Windows env names fold in ASCII only; plus B6 evidence, egress broker, pool and URL contracts.

``str.casefold`` maps U+017F to ``s``, U+212A to ``k`` and U+00DF to ``ss``, so a parent variable that Windows
holds under another name was read as an allow-listed one. The Windows builder is called directly, so these run on
every host. Every value is made up, and the guard in ``_NoLiveIo`` fails a test that opens a socket, looks up a
name, spawns a process or starts a thread. ``NtLiveEnvironTests`` alone starts processes: a planted name has to be
in the environment a process is started with, because CPython reads ``os.environ`` from it once.
"""

from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import threading
import types
import unittest
from pathlib import Path
from unittest import mock

from recursion_core.cgroup_leaf import b6_evidence as b6
from recursion_core.cgroup_leaf.tests import test_b6_evidence as b6_fixture
from recursion_core.child_env import _egress_pool as ep
from recursion_core.child_env import _egress_url as eu
from recursion_core.child_env import egress_broker as eb
from recursion_core.child_env import policy

LONG_S, KELVIN, SHARP_S, ST_LIGATURE = "\u017f", "\u212a", "\u00df", "\ufb06"
HOME = os.path.join(os.path.abspath(os.sep), "Users", "someone", "route-home")
PUBLIC_IP = "93.184.216.34"
CHAT_URL = "https://api.openai.com/v1/chat/completions"


def nt_env(parent: dict | None, overrides: dict | None = None, engine: str = "claude_code") -> policy.ValidatedEnv:
    return policy._build_nt_child_env(engine, home=HOME, auth_mode="subscription", route=None, parent=parent,
                                      overrides=overrides)


class _NoLiveIo(unittest.TestCase):
    def setUp(self) -> None:
        for owner, name in ((socket.socket, "__init__"), (socket, "getaddrinfo"), (subprocess, "Popen"),
                            (threading.Thread, "start")):
            guard = mock.patch.object(owner, name, side_effect=AssertionError(f"live I/O: {name}"))
            guard.start()
            self.addCleanup(guard.stop)

    def refused(self, cause: str, call, *args, **kwargs) -> Exception:
        """The refusal ``call`` raises, checked against ``cause``; no refusal is a plain failure."""
        try:
            result = call(*args, **kwargs)
        except (policy.EnvRefused, eb.EgressRefused) as exc:
            result = exc
        self.assertEqual(cause, getattr(result, "cause", None), ascii(result))
        return result

    def built(self, *args) -> policy.ValidatedEnv:
        """``nt_env``, with an unexpected refusal reported as a plain failure."""
        try:
            return nt_env(*args)
        except policy.EnvRefused as exc:
            raise AssertionError(f"unexpected refusal: {ascii(str(exc))}") from None


class NtAsciiCaseTests(_NoLiveIo):
    def test_non_ascii_look_alikes_never_become_inherited_names(self) -> None:
        cases = (
            (f"Com{LONG_S}pec", "ComSpec"),
            (f"{LONG_S}ystemRoot", "SystemRoot"),
            (f"PROCE{SHARP_S}OR_ARCHITECTURE", "PROCESSOR_ARCHITECTURE"),
            (f"NUMBER_OF_PROCE{SHARP_S}ORS", "NUMBER_OF_PROCESSORS"),
            (f"Sy{ST_LIGATURE}emRoot", "SystemRoot"),
        )
        for alias, canonical in cases:
            with self.subTest(alias=ascii(alias)):
                self.assertEqual(canonical.casefold(), alias.casefold())  # what the old comparison saw
                env = self.built({alias: "planted"})
                self.assertNotIn(canonical, env)
                self.assertNotIn("planted", env.to_dict().values())
                self.assertEqual((alias,), env.dropped)

    def test_a_look_alike_beside_the_real_name_is_dropped_not_ambiguous(self) -> None:
        env = self.built({"COMSPEC": "real", f"Com{LONG_S}pec": "planted"})
        self.assertEqual("real", env.get("ComSpec"))
        self.assertEqual((f"Com{LONG_S}pec",), env.dropped)

    def test_look_alikes_of_home_names_are_reported_as_dropped(self) -> None:
        alias = f"U{LONG_S}ERPROFILE"
        env = self.built({alias: "planted", "UserProfile": "parent"})
        self.assertEqual((alias,), env.dropped)
        self.assertEqual(HOME, env["USERPROFILE"])

    def test_kelvin_and_sharp_s_names_are_distinct_from_their_ascii_folds(self) -> None:
        pairs = ((f"{KELVIN}IT", "kit"), (f"Stra{SHARP_S}e", "STRASSE"), (f"ba{LONG_S}e", "BASE"))
        for alias, plain in pairs:
            with self.subTest(alias=ascii(alias)):
                self.assertEqual(tuple(sorted((alias, plain))), self.built({alias: "1", plain: "2"}).dropped)

    def test_overrides_match_ascii_names_only(self) -> None:
        for alias in (f"Com{LONG_S}pec", f"CLAUDE_CODE_CLIENT_{KELVIN}EY", f"U{LONG_S}ERPROFILE"):
            with self.subTest(alias=ascii(alias)):
                exc = self.refused("override_not_allowed", nt_env, {}, {alias: "x"})
                self.assertEqual(alias, exc.name)
        for name in ("claude_code_client_key", "Path", "home", "appData", "Claude_Config_Dir"):
            with self.subTest(name=name):
                self.assertEqual(name, self.refused("override_denied", nt_env, {}, {name: "x"}).name)

    def test_every_ascii_case_still_names_one_variable(self) -> None:
        parent = {name.swapcase(): f"v-{name}" for name in policy.NT_INHERITED_NAMES}
        env = self.built({**parent, "secret_thing": "s"}, {"tEmP": "override"})
        for name in policy.NT_INHERITED_NAMES:
            self.assertEqual("override" if name == "TEMP" else f"v-{name}", env.get(name))
        self.assertEqual(("secret_thing",), env.dropped)
        self.assertEqual({*policy.NT_INHERITED_NAMES, *policy.NT_HOME_NAMES}, set(env))
        for letter in "abcdefghijklmnopqrstuvwxyz":
            self.refused("env_name_ambiguous", nt_env, {letter: "1", letter.upper(): "2"})

    def test_two_ascii_spellings_are_ambiguous_and_reported_without_unicode_mapping(self) -> None:
        self.assertEqual("ZIP_KEY", self.refused("env_name_ambiguous", nt_env, {"zip_key": "1", "Zip_Key": "2"}).name)
        self.assertEqual("TEMP", self.refused("env_name_ambiguous", nt_env, {}, {"temp": "1", "Temp": "2"}).name)
        exc = self.refused("env_name_ambiguous", nt_env, {f"w{SHARP_S}x": "1", f"W{SHARP_S}X": "2"})
        self.assertEqual(f"W{SHARP_S}X", exc.name)


class NtLiveEnvironTests(unittest.TestCase):
    """``parent=None``: the builder reads the environment the process was started with."""

    CORE = Path(policy.__file__).resolve().parents[2]
    CHILD = ("import json, os, sys; sys.path.insert(0, sys.argv[1]); from recursion_core.child_env import policy; "
             "exec(sys.argv[3]); env = policy._build_nt_child_env('claude_code', home=sys.argv[2], "
             "auth_mode='subscription', route=None, "
             "parent=None, overrides=None); print(json.dumps([env.to_dict(), env.dropped]))")

    def live(self, planted: dict, change: str = "") -> tuple[dict, list]:
        """The (environment, dropped names) a process started with only ``planted`` builds after running ``change``."""
        if "nt" not in sys.modules:  # bytes: a C locale could not encode the names
            planted = {name.encode(): value.encode() for name, value in planted.items()}
        proc = subprocess.run([sys.executable, "-X", "utf8", "-I", "-B", "-c", self.CHILD, str(self.CORE), HOME, change],
                              env=planted, capture_output=True, text=True, encoding="utf-8", timeout=60, check=False)
        self.assertEqual(0, proc.returncode, ascii(proc.stderr[-2000:]))
        env, dropped = json.loads(proc.stdout)
        return env, [name.translate(policy._NT_UPPER) for name in dropped]

    def test_look_alikes_in_the_process_environment_are_never_inherited(self) -> None:
        aliases = (f"Com{LONG_S}pec", f"PROCE{SHARP_S}OR_ARCHITECTURE", f"NUMBER_OF_PROCE{SHARP_S}ORS",
                   f"Sy{ST_LIGATURE}emRoot")
        for real in ({}, {"SYSTEMROOT": os.environ.get("SYSTEMROOT", "real"), "ComSpec": "real \U0001f600"}):
            with self.subTest(real=sorted(real)):
                env, dropped = self.live({**dict.fromkeys(aliases, "planted"), **real, "Temp": "t"})
                self.assertNotIn("planted", env.values())
                kept = {"SystemRoot", "ComSpec"} if real else set()
                self.assertEqual({"TEMP", *policy.NT_HOME_NAMES, *kept}, set(env))
                self.assertEqual((real.get("SYSTEMROOT"), real.get("ComSpec"), "t"),
                                 (env.get("SystemRoot"), env.get("ComSpec"), env["TEMP"]))
                for alias in aliases:
                    self.assertIn(alias.translate(policy._NT_UPPER), dropped)

    def test_started_names_replace_the_uppercased_ones(self) -> None:
        started = {f"Com{LONG_S}pec": "planted", "SystemRoot": "real", f"Sy{ST_LIGATURE}emRoot": "planted",
                   "PATH": "old", "path": "older", "Path": "new", "Temp": "t", "Removed": "x", f"{LONG_S}hell": "planted"}
        # As CPython holds them: the last spelling won. Since then TMP and SHELL were set and REMOVED was removed.
        held = {"COMSPEC": "planted", "SYSTEMROOT": "planted", "PATH": "new", "TEMP": "t", "TMP": "set", "SHELL": "set"}
        environ = os._Environ(held, str.upper, str, str, str)
        with mock.patch.dict(sys.modules, {"nt": types.SimpleNamespace(environ=started)}):
            live = policy._nt_live_environ(environ)
        self.assertEqual({f"COM{LONG_S}PEC": "planted", "SYSTEMROOT": "real", f"SY{ST_LIGATURE}EMROOT": "planted",
                          "PATH": "new", "TEMP": "t", "TMP": "set", f"{LONG_S}HELL": "planted", "SHELL": "set"}, live)

    def test_an_ascii_name_set_since_the_start_wins_over_a_look_alike(self) -> None:
        alias = f"Sy{ST_LIGATURE}emRoot"
        write, forget = "os.environ['SYSTEMROOT'] = 'alt'", "os.environ.pop('SYSTEMROOT', None); "
        real = "SystemRoot" if "nt" in sys.modules else "SYSTEMROOT"  # a POSIX name has one spelling only
        cases = (("overwrite", {alias: "alt", real: "first"}, write),
                 ("overwrite, look-alike last", {real: "first", alias: "alt"}, write),
                 ("delete and set, both", {alias: "alt", real: "first"}, forget + write),
                 ("delete and set, look-alike only", {alias: "alt"}, forget + write),
                 ("set twice", {alias: "alt", real: "first"}, "os.environ['SYSTEMROOT'] = 'x'; " + write))
        for label, planted, change in cases:
            with self.subTest(label):
                env, dropped = self.live(planted, change)
                self.assertEqual("alt", env.get("SystemRoot"))
                self.assertIn(alias.translate(policy._NT_UPPER), dropped)
        env, _ = self.live({alias: "alt", real: "first"}, forget)
        self.assertNotIn("SystemRoot", env)

    def test_a_look_alike_that_arrives_with_a_reload_is_not_inherited(self) -> None:
        alias, reloads = f"Sy{ST_LIGATURE}emRoot", hasattr(os, "reload_environ")  # os.reload_environ is new in 3.14
        change = (f"os.putenv({alias!a}, 'planted'); os.putenv('COMSPEC', 'real'); "
                  "getattr(os, 'reload_environ', lambda: None)()")
        env, dropped = self.live({"TEMP": "t"}, change)
        self.assertEqual((None, "real" if reloads else None, "t"),
                         (env.get("SystemRoot"), env.get("ComSpec"), env["TEMP"]))
        self.assertEqual(reloads, alias.translate(policy._NT_UPPER) in dropped)

    def test_names_are_read_again_where_the_runtime_can(self) -> None:
        alias = f"Sy{ST_LIGATURE}emRoot"
        shown = alias.translate(policy._NT_UPPER)
        block = {alias: "planted", "Path": "old", "PATH": "new", "Unseen": "x"}  # Unseen: os.putenv and no reload
        fake = types.SimpleNamespace(environ={"SystemRoot": "stale"}, _create_environ=lambda: dict(block))
        environ = os._Environ({"SYSTEMROOT": "planted", "PATH": "new", "GONE": "x"}, str.upper, str, str, str)
        with mock.patch.dict(sys.modules, {"nt": fake}):
            self.assertEqual({shown: "planted", "PATH": "new"}, policy._nt_live_environ(environ))
            block["SYSTEMROOT"] = "planted"  # now a real name too, with the same value
            self.assertEqual({shown: "planted", "SYSTEMROOT": "planted", "PATH": "new"}, policy._nt_live_environ(environ))
            block.update({alias: "changed", "SYSTEMROOT": "real"})  # os.environ still holds the look-alike's old value
            self.assertEqual({shown: "changed", "SYSTEMROOT": "real", "PATH": "new"}, policy._nt_live_environ(environ))

    def test_without_a_second_read_another_value_object_is_a_new_setting(self) -> None:
        alias = f"Sy{ST_LIGATURE}emRoot"
        shown = alias.translate(policy._NT_UPPER)
        planted, again = ("".join(("al", tail)) for tail in ("t", "t"))
        self.assertIsNot(planted, again)
        for started in ({alias: planted, "SystemRoot": "first"}, {"SystemRoot": "first", alias: planted}, {alias: planted}):
            # Only the last value is what os.environ started with: an earlier one's object was set since.
            kept = started.get("SystemRoot") if list(started)[-1] == alias else "alt"
            for value, want in ((again, "alt"), (planted, kept)):
                with self.subTest(names=ascii(list(started)), new=value is again), \
                        mock.patch.dict(sys.modules, {"nt": types.SimpleNamespace(environ=started)}):
                    live = policy._nt_live_environ(os._Environ({"SYSTEMROOT": value}, str.upper, str, str, str))
                    self.assertEqual((want, "alt"), (live.get("SYSTEMROOT"), live[shown]))

    def test_a_look_alikes_value_set_on_the_ascii_name_is_a_new_setting(self) -> None:
        alias, name = f"NUMBER_OF_PROCE{SHARP_S}ORS", "NUMBER_OF_PROCESSORS"
        started = {alias: "8", name: "4"}  # CPython keeps one object for each one-character string
        for label, forget in (("overwrite", False), ("delete and set", True)):
            with self.subTest(label), \
                    mock.patch.dict(sys.modules, {"nt": types.SimpleNamespace(environ=started)}):
                environ = os._Environ({name: started[name]}, str.upper, str, str, str)
                self.assertEqual({alias: "8", name: "4"}, policy._nt_live_environ(environ))
                with mock.patch.object(os, "putenv"), mock.patch.object(os, "unsetenv"):
                    if forget:
                        del environ[name]
                        self.assertEqual({}, policy._nt_live_environ(environ))
                    environ[name] = started[alias]
                self.assertEqual({alias: "8", name: "8"}, policy._nt_live_environ(environ))

    def test_changes_made_through_os_environ_are_seen(self) -> None:
        with mock.patch.dict(os.environ, {"TEMP": "patched", "UNLISTED": "a=b"}, clear=True):
            env = nt_env(None)
            self.assertEqual(("patched", ("UNLISTED",)), (env["TEMP"], env.dropped))
        with mock.patch.object(os, "environ", {f"Com{LONG_S}pec": "planted", "temp": "t"}):
            env = nt_env(None)
            self.assertEqual(("t", (f"Com{LONG_S}pec",)), (env["TEMP"], env.dropped))


class B6EvidenceTests(_NoLiveIo):
    def verdict(self, **changes) -> tuple[str, str]:
        out = b6.evaluate({**b6_fixture.host_record(), **changes})
        return out["verdict"], "; ".join(out["reasons"])

    def test_verdict_classes_and_bars(self) -> None:
        self.assertEqual(("pass", ""), self.verdict())
        self.assertEqual("structural", self.verdict(evidence_class="fixture")[0])
        cases = (
            ({"escapers": {"escaped": 1, "total": 120}}, "0/120"),
            ({"escapers": {"escaped": False, "total": 120}}, "0/120"),
            ({"procs_write_refused": {"ok": 9, "total": 10}}, "cgroup.procs writes"),
            ({"user_spawn_refused_or_contained": {"ok": 10, "total": 11}}, "leaf-contained"),
            ({"terminated_while_populated": 1}, "populated=1"),
            ({"command_log_sha256": "A" * 64}, "SHA-256"),
            ({"leaf": "/"}, "not canonical"),
            ({"operator_uid": b6_fixture.ENGINE_UID}, "engine_uid"),
            ({"spawn_order": ["fork", "pdeathsig", "uid_switch", "exec"]}, "B33"),
            ({"pdeathsig_spawner": {"tid": 4000, "long_lived": True, "spawn_tids": [4000, 4001]}}, "B33"),
        )
        for change, words in cases:
            with self.subTest(change=change):
                got, why = self.verdict(**change)
                self.assertEqual("fail", got)
                self.assertIn(words, why)

    def test_a_control_that_does_not_escape_is_invalid_not_a_pass(self) -> None:
        controls = b6_fixture.control_attempts()
        controls[0]["sleep_cgroup"] = b6_fixture.LEAF
        got, why = self.verdict(manager_present={"user_manager": "active", "attempts": controls})
        self.assertEqual("invalid", got)
        self.assertIn("control scope #1", why)

    def test_paths_and_pids_are_read_strictly(self) -> None:
        for path in ("leaf", "/a/", "//a", "/a//b", "/a/../b", "/a/./b", "/a\0", None):
            with self.subTest(path=path):
                self.assertFalse(b6._canonical(path))
        self.assertTrue(b6._inside("/a/b/c", "/a/b"))
        self.assertFalse(b6._inside("/a/bc", "/a/b"))
        self.assertEqual([7, 7], [b6._pid_key(key) for key in (7, "7")])
        for key in (True, 0, -1, "07", "\u0667", "\u00b2", "9" * 20, 1.0):
            with self.subTest(key=ascii(key)):
                self.assertIsNone(b6._pid_key(key))

    def test_an_accepted_write_is_one_failure_line(self) -> None:
        attempts = b6_fixture.absent_attempts()
        write = next(item for item in attempts if item["method"] == "direct_write")
        write.update(target="/x\n\u2028y/cgroup.procs", refused=False)
        got, why = self.verdict(manager_absent={"user_manager": "inactive", "manager_socket": "absent",
                                                "attempts": attempts})
        self.assertEqual("fail", got)
        self.assertIn("/x\\n\\u2028y/cgroup.procs was not refused", why)
        self.assertEqual(1, len(why.splitlines()))


class EgressUrlTests(_NoLiveIo):
    def test_ip_classes_and_obfuscated_hosts(self) -> None:
        cases = (
            (PUBLIC_IP, None), ("169.254.169.254", "ssrf_metadata_refused"), ("169.254.1.1", "ssrf_link_local_refused"),
            ("100.64.0.1", "ssrf_cgnat_refused"), ("10.1.2.3", "ssrf_private_ip_refused"),
            ("[::ffff:100.64.0.1]", "ssrf_cgnat_refused"), ("fd00:ec2::254", "ssrf_metadata_refused"),
            ("64:ff9b::1", "ssrf_reserved_ip_refused"), ("[127.0.0.1]", "ip_malformed"), ("fe80::1%1", "ip_malformed"),
        )
        for raw, cause in cases:
            with self.subTest(raw=raw):
                self.assertEqual(cause, eu.validate_ip_address(raw))
        for host in ("127.1", "0x7f000001", "0177.0.0.1", "2130706433"):
            with self.subTest(host=host):
                self.assertEqual("127.0.0.1", str(eu._parse_host_ip(host)))
                self.refused("host_obfuscated", eb.validate_egress, f"http://{host}/v1")
        self.assertIsNone(eu._parse_host_ip("256.1.1.1"))

    def test_url_grammar_and_dns_pinning_with_a_fake_resolver(self) -> None:
        cases = (
            ("https://user:pw@api.openai.com/v1", "base_url_userinfo"), ("https://api.openai.com:0/v1", "base_url_malformed"),
            ("https://api.openai.com/a/../b", "base_url_malformed"), ("https://[1:2:3]/v1", "base_url_malformed"),
            ("ftp://api.openai.com/v1", "base_url_malformed"), ("http://api.openai.com/v1", "plaintext_http_refused"),
            ("https://evil.example/v1", "https_host_not_allowlisted"), (CHAT_URL + "\n", "target_malformed"),
        )
        asked: list = []

        def resolver(host, port):
            asked.append((host, port))
            return (PUBLIC_IP,)

        for url, cause in cases:
            with self.subTest(url=url):
                self.assertNotIn("pw", str(self.refused(cause, eb.validate_egress, url, resolver=resolver)))
        self.assertEqual([], asked)  # refused before any lookup
        target = eb.validate_egress(CHAT_URL, resolver=resolver)
        self.assertEqual([("api.openai.com", 443)], asked)
        self.assertEqual(("https", 443, (PUBLIC_IP,)), (target.transport, target.port, target.resolved_ips))
        for answer, cause in (((PUBLIC_IP, "10.0.0.1"), "ssrf_private_ip_refused"), ((), "dns_lookup_empty"),
                              ((7,), "dns_lookup_invalid")):
            with self.subTest(answer=answer):
                self.refused(cause, eb.validate_egress, CHAT_URL, resolver=lambda host, port, ips=answer: ips)


class _FakeSock:
    """In-memory socket: ``script`` holds one byte count or exception for each ``send``."""

    def __init__(self, *script) -> None:
        self.script, self.sent, self.closed = list(script), bytearray(), 0

    def send(self, data) -> int:
        step = self.script.pop(0) if self.script else len(data)
        if isinstance(step, BaseException):
            raise step
        self.sent.extend(data[:step])
        return step

    def sendall(self, data) -> None:
        self.sent.extend(data)

    def close(self) -> None:
        self.closed += 1


class EgressPoolAndBrokerTests(_NoLiveIo):
    def setUp(self) -> None:
        super().setUp()
        healthy = mock.patch.object(ep, "is_idle_socket_healthy", side_effect=lambda sock: not sock.closed)
        healthy.start()
        self.addCleanup(healthy.stop)

    def test_pool_is_lifo_bounded_and_expires_idle_sockets(self) -> None:
        pool = ep.EgressConnectionPool(max_total=3, max_per_key=2, idle_ttl_s=10.0, clock=lambda: 0.0)
        a, b = (("https", name, (), 443, None, None, None) for name in "ab")
        first, second, third, other, last = (_FakeSock() for _ in range(5))
        for sock in (first, second, third):
            self.assertTrue(pool.checkin(a, sock))
        self.assertEqual((1, 0, 0), (first.closed, second.closed, third.closed))  # oldest of a full key goes
        self.assertTrue(pool.checkin(b, other))
        self.assertTrue(pool.checkin(b, last))
        self.assertEqual((1, 3), (second.closed, pool.idle_count()))  # oldest of a full pool goes
        self.assertIs(last, pool.checkout(b, now=9.9))
        self.assertIsNone(pool.checkout(b, now=10.0))
        self.assertEqual(1, other.closed)
        pool.close()
        self.assertEqual((1, 0), (third.closed, pool.idle_count()))
        self.assertFalse(pool.checkin(b, last))
        self.assertEqual(1, last.closed)

    def test_zero_byte_stale_writes_are_told_from_partial_ones(self) -> None:
        for script, error in (((BrokenPipeError(),), ep.StalePooledWriteError), ((0,), ep.StalePooledWriteError),
                              ((2, ConnectionResetError()), ConnectionResetError), ((2, 0), BrokenPipeError)):
            with self.subTest(script=script):
                raised = None
                try:
                    ep.send_all_track_zero(_FakeSock(*script), b"abcdef")
                except OSError as exc:
                    raised = exc
                self.assertIs(error, type(raised))
        sock = _FakeSock(1, 2)
        ep.send_all_track_zero(sock, b"abcdef")
        self.assertEqual(b"abcdef", bytes(sock.sent))

    def test_broker_reuses_only_a_released_socket_of_the_same_endpoint(self) -> None:
        dialled: list = []

        def dial(ips, port, timeout_s, **_kwargs):
            dialled.append((ips, port))
            return _FakeSock()

        with mock.patch.object(eb, "_dial_pinned_ips", side_effect=dial), eb.EgressBroker() as broker:
            sock, target = broker.open_socket("http://127.0.0.1:8080/v1")
            self.assertFalse(broker.take_pooled_flag(sock))
            self.assertTrue(broker.release_socket(sock, target, reusable=True))
            other, other_target = broker.open_socket("http://127.0.0.1:8081/v1", allow_pooled=True)
            self.assertIsNot(sock, other)
            again, _ = broker.open_socket("http://127.0.0.1:8080/v1", allow_pooled=True)
            self.assertIs(sock, again)
            self.assertTrue(broker.take_pooled_flag(again))
            self.assertFalse(broker.release_socket(again, other_target, reusable=True))  # filed under its own key only
            self.assertFalse(broker.release_socket(other, other_target, reusable=False))
        self.assertEqual((1, 1), (sock.closed, other.closed))
        self.assertEqual([(("127.0.0.1",), 8080), (("127.0.0.1",), 8081)], dialled)

    def test_credentials_enter_only_through_the_provider_and_proxies_are_refused(self) -> None:
        target = eb.validate_egress(CHAT_URL, resolver=lambda host, port: (PUBLIC_IP,))
        broker, sock = eb.EgressBroker(keep_alive=False), _FakeSock()
        write = lambda headers, **kw: broker.write_http_request(sock, target, "POST", "/v1", headers, b"{}", **kw)  # noqa: E731
        for headers, cause in (({"Authorization": "x"}, "credential_header_must_use_provider"),
                               ({"X-A": "a\r\nb: c"}, "header_value_invalid"), ({"TE": "x"}, "header_not_allowed"),
                               ([("x-a", "1"), ("X-A", "2")], "header_duplicate")):
            with self.subTest(headers=headers):
                self.refused(cause, write, headers)
        self.refused("subscription_token_refused", write, {}, auth_provider=eb.bearer_auth_provider(lambda: "sk-ant-oat-x"))
        self.assertEqual(b"", bytes(sock.sent))
        write({}, auth_provider=eb.bearer_auth_provider(lambda: "made-up"))
        head, _, body = bytes(sock.sent).partition(b"\r\n\r\n")
        self.assertIn(b"\r\nauthorization: Bearer made-up", head)
        self.assertIn(b"\r\ncontent-length: 2\r\n", head)
        self.assertEqual(b"{}", body)
        self.refused("proxy_not_supported", broker.open_socket, "http://127.0.0.1:8080/v1",
                     env={"HTTP_PROXY": "http://127.0.0.1:9"})
        stop = types.SimpleNamespace(is_set=lambda: True)
        with self.assertRaises(eb.EgressCancelled):
            broker.open_socket(CHAT_URL, cancel_event=stop)


if __name__ == "__main__":
    unittest.main()
