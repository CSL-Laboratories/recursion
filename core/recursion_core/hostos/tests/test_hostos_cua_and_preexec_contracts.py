"""Contracts for CUA escrow guards and trust, computer-use validation, and preexec isolation.

Every OS effect goes through a deterministic stand-in, so each contract runs unskipped on every
platform. The refused and accepted helpers translate only the typed domain errors: an unexpected
TypeError stays an error and never counts as a refusal.
"""
from __future__ import annotations

import base64, copy, errno, hashlib, hmac, io, json, os, posixpath
import tempfile, threading, time, unittest
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, fields, replace
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from recursion_core.hostos import computer_use as desktop
from recursion_core.hostos import cua_escrow as escrow
from recursion_core.hostos import cua_plane as plane
from recursion_core.hostos import preexec_seam as seam
from recursion_core.plugin_security import signing

S = escrow.EscrowState
NOW, SLACK_MS, WORKERS = 1_000, 10**7, 8
KEY, OTHER_KEY, HIDDEN = "a1" * 32, "b2" * 32, "[REDACTED]"
ARGS, BOX = {"x": 120, "y": 175, "path": [1, 2]}, {"x": 100, "y": 160, "w": 120, "h": 40}
TARGET = escrow.TargetBinding(
    pid=31, proc_start_time="start-01", image_sha256="ab" * 32, signer_id="publisher",
    hwnd_or_window_id="window1", chromium_frame_token="f0" * 16, dom_backend_node_id="node1",
    ax_role="button", ax_name_digest="d1" * 32, bbox_dev_px=BOX, dpi_scale_milli=1000,
    crop_digest={"alg": "sha256", "hex": "c3" * 32}, ssim_mask_ref="mask1",
)
SPEC = seam.TrampolineSpec("/bin/tool", ("tool", "--flag"), {"KEEP": "1", "ld_preload": "x"})


def live(**changes):
    return asdict(TARGET) | {"os": "win32", "topmost_window_id": "window1", "win_verify_trust_ok": True,
                             "cert_padding_check_enabled": 1} | changes


def sign(message):
    return hmac.digest(b"hermetic-test-key", message, "sha256")


def verify(_key, signature, message):
    return hmac.compare_digest(signature, sign(message).hex())


def signed(key="cap", signer=sign, **changes):
    cap = escrow.CapabilityToken(
        cap_id=key, action="click", target=TARGET, params_digest=escrow.params_digest(ARGS),
        effect_card_digest="ef" * 32, issued_epoch="e1", issued_at_ms=NOW, signer_pubkey_hex=KEY)
    return escrow.sign_token(asdict(replace(cap, **changes)), signer)


def layers(view, clock_ms=lambda: NOW, budget_ms=SLACK_MS, **changes):
    return escrow.verify_five_layers(signed(**changes), view, clock_ms=clock_ms, budget_ms=budget_ms)


def actuate(ledger, executor, *args, **options):
    actuator = plane.ActuatorProcess(ledger, executor, verifier=verify, clock_ms=lambda: NOW, check_budget_ms=SLACK_MS)
    return actuator.actuate(*args, **options)


class Contract(unittest.TestCase):
    DOMAIN = (escrow.EscrowError, seam.PreExecError, desktop.ComputerUseError)

    def refused(self, want, fn, *args, **kwargs):
        try:
            got = fn(*args, **kwargs)
        except self.DOMAIN as exc:
            reason = getattr(exc, "reason", None)
            return self.assertEqual(f"{exc.code}/{reason}" if reason else exc.code, want, (args, kwargs))
        return self.fail(f"expected {want}, got {got!r} for {args!r} {kwargs!r}")

    def accepted(self, fn, *args, **kwargs):
        try:
            return fn(*args, **kwargs)
        except self.DOMAIN as exc:
            return self.fail(f"refused a valid input: {exc!r} for {args!r} {kwargs!r}")

    def race(self, work):
        barrier = threading.Barrier(WORKERS)
        with ThreadPoolExecutor(WORKERS) as pool:
            list(pool.map(lambda index: (barrier.wait(30), work(index)), range(WORKERS)))


class EscrowGuardContracts(Contract):
    def test_corrupt_journals_are_refused_and_left_untouched(self):
        counts = {"issued": 3, "avail": 1, "reserved": 1, "transit": 0, "quarantined": 0, "committed": 1, "forfeited": 0}

        def raw(count=(), state=(), **extra):
            states = {"a": "RESERVED", "b": "COMMITTED"} | dict(state)
            return json.dumps({"counts": counts | dict(count), "states": states} | extra).encode()

        with tempfile.TemporaryDirectory(prefix="hostos-contract-") as tmp:
            path = Path(tmp) / "journal"
            path.write_bytes(raw())
            self.assertEqual(self.accepted(escrow.EscrowLedger, path).counts(), counts)
            for data in (raw({"bonus": 0}), raw(counts={k: v for k, v in counts.items() if v}), raw({"transit": False}),
                         raw({"issued": 1, "avail": -1}), raw({"issued": 4}), raw({"reserved": 0, "transit": 1}),
                         raw(state={"c": "AVAIL"}), raw(state={"a": "SPENT"}), raw(states=[]), b"[]", b"", b"\xff",
                         raw()[:-2] + b',"b":"COMMITTED"}}', raw() + b"x"):
                path.write_bytes(data)
                self.refused("E_CUA_JOURNAL_TAINTED", escrow.EscrowLedger, path)
                self.assertEqual(path.read_bytes(), data)
            self.assertEqual(os.listdir(tmp), ["journal"])

    def test_client_supplied_perceptual_hashes_are_refused_at_any_depth(self):
        for word in ("pHash", "PDQ_v1", "x-photodna", "NeuralHash"):
            for wrap in (lambda v: v, lambda v: [({"m": v},)], lambda v: SimpleNamespace(inner=v)):
                self.refused("E_CUA_CLIENT_HASH", escrow.reject_client_hash, wrap({word: 1}))
                for proof in ("crop_digest", "Identity"):
                    self.refused("E_CUA_PERCEPTUAL_ONLY", escrow.reject_client_hash, {proof: wrap({word: 1})})
        nested = json.loads("[" * 41 + "]" * 41)
        self.accepted(escrow.reject_client_hash, nested)
        self.refused("E_CUA_SCHEMA_INVALID", escrow.reject_client_hash, [nested])

    def test_bounding_box_tolerance_is_two_device_pixels_at_every_scale(self):
        match = escrow._check_box_match
        for dpi, scale in ((1000, 1000), (1500, 1000), (1000, 2000)):
            want = {k: v * dpi // scale for k, v in BOX.items()}
            for key in BOX:
                for delta in (-2, 0, 2):
                    self.accepted(match, want | {key: want[key] + delta}, dpi, BOX, scale)
                for delta in (-3, 3):
                    self.refused("E_CUA_L4_BBOX", match, want | {key: want[key] + delta}, dpi, BOX, scale)
        self.accepted(match, BOX | {"x": -900}, 1000, {"x": -900, "y": 160, "width": 120, "height": 40}, 1000)
        for change in ({"w": 0}, {"h": -4}, {"x": 2**31}, {"y": 160.0}, {"x": True}, {"z": 1}):
            self.refused("E_CUA_L4_BBOX", match, BOX | change, 1000, BOX | change, 1000)
        for scale in (0, -1000, True, 1000.0, 2**31, None):
            self.refused("E_CUA_L4_BBOX", match, BOX, scale, BOX, scale)
        for far in ({"x": 200}, {"y": 0}):
            self.refused("E_CUA_L4_BBOX", layers, live(bbox_logical_px=BOX | far))
            self.refused("E_CUA_L4_BBOX", layers, live(bbox_logical_px=BOX, bbox_dev_px=BOX | far))


class EscrowTrustContracts(Contract):
    def test_issuer_pins_are_exact_and_a_verifier_cannot_bypass_them(self):
        pins, inspect = escrow._normalize_trusted_issuers, escrow.verify_token_signature
        check, cap = mock.Mock(side_effect=verify), signed()
        self.assertEqual(self.accepted(pins, iter([KEY, KEY])), frozenset({KEY}))
        for wrong in (KEY, "", 7, [KEY.upper()], [KEY + "\n"], [KEY[:-1]], [b"a"], ["ed25519:" + "a" * 31]):
            self.refused("E_CUA_UNTRUSTED_ISSUER", pins, wrong)
        for wrong in ([], [OTHER_KEY], [signing.key_id(OTHER_KEY)]):
            self.refused("E_CUA_UNTRUSTED_ISSUER", inspect, cap, verifier=check, trusted_issuer_pubkeys=wrong)
        self.refused("E_CUA_UNTRUSTED_ISSUER", inspect, cap)
        check.assert_not_called()
        for right in ([KEY], [signing.key_id(KEY)]):
            self.assertIs(self.accepted(inspect, cap, verifier=check, trusted_issuer_pubkeys=right), True)
        for order in ((KEY, OTHER_KEY), (OTHER_KEY, KEY)):
            self.assertIs(escrow._is_trusted_issuer(KEY, order), True)
        for truthy in (1, "yes", None, [True]):
            self.refused("E_CUA_BAD_SIGNATURE", inspect, cap, verifier=lambda *_, v=truthy: v)

    def test_signature_binds_domain_and_every_signed_field(self):
        def tweak(value):
            if type(value) is dict:
                return value | {"zz": 1}
            return (not value) if type(value) is bool else value + (1 if type(value) is int else "0")

        seen = []
        cap = signed(signer=lambda message: seen.append(message) or sign(message))
        self.assertTrue(seen[0].startswith(b"csl.cua-cap.v1\x00{"), seen[0][:24])
        swaps = [{f.name: tweak(getattr(cap, f.name))} for f in fields(cap)
                 if f.name not in ("schema", "target", "signature_hex")]
        swaps += [{"target": replace(TARGET, **{f.name: tweak(getattr(TARGET, f.name))})} for f in fields(TARGET)]
        self.assertEqual(len(swaps), 22)
        for swap in swaps:
            self.refused("E_CUA_BAD_SIGNATURE", escrow.verify_token_signature, replace(cap, **swap), verifier=verify)
        self.assertIs(self.accepted(escrow.verify_token_signature, cap, verifier=verify), True)

    def test_platform_trust_evidence_is_explicit_and_not_interchangeable(self):
        base = {k: v for k, v in live().items() if k not in ("os", "win_verify_trust_ok", "cert_padding_check_enabled")}
        pad, generic, win = {"cert_padding_check_enabled": 1}, {"os_trust_verified": True}, {"win_verify_trust_ok": True}
        mac, linux = {"seccode_valid": True}, {"wp_security_context_ok": True}
        for name, evidence in (("nt", win | pad), ("Windows", generic | pad), ("macos", mac), ("linux", linux), ("linux2", generic)):
            self.accepted(layers, base | {"os": name} | evidence)
        for name, evidence in (
                ("win32", win), ("win32", pad), ("win32", win | {"cert_padding_check_enabled": 2}),
                ("win32", generic | pad | {"win_verify_trust_ok": False}), ("darwin", linux), ("darwin", {"seccode_valid": 1}),
                ("linux", mac), ("linux", generic | {"wp_security_context_ok": False}), ("plan9", generic), (None, generic)):
            self.refused("E_CUA_L1_IDENTITY", layers, base | {"os": name} | evidence)
        with mock.patch.object(escrow, "sys", SimpleNamespace(platform="linux")):
            self.accepted(layers, base | linux)
            self.refused("E_CUA_L1_IDENTITY", layers, base | mac)

    def test_check_deadline_and_token_lifetime_edges(self):
        def ticks(first, then):
            source = iter([first])
            return lambda: next(source, then)

        for wall, spent_ns, code in ((150, 0, None), (0, 150_000_000, None), (151, 0, "E_CUA_CHECK_BUDGET"),
                                     (0, 150_000_001, "E_CUA_CHECK_BUDGET"), (-1, 0, "E_CUA_CHECK_BUDGET")):
            with mock.patch.object(escrow, "time", SimpleNamespace(monotonic_ns=ticks(0, spent_ns))):
                call = (layers, live(), ticks(NOW + 1, NOW + 1 + wall), 150)
                self.refused(code, *call) if code else self.accepted(*call)
        self.accepted(layers, live(), lambda: NOW + 7, ttl_ms=7)
        for clock in (NOW + 8, NOW - 1):
            self.refused("E_CUA_TOKEN_EXPIRED", layers, live(), lambda now=clock: now, ttl_ms=7)

    def test_each_actuation_outcome_spends_the_capability_exactly_once(self):
        bare = {"params_digest": escrow.params_digest(ARGS).removeprefix("sha256:")}
        for key, changes, drift, args, healing, code, state in (
                ("ok", {}, {}, ARGS, False, None, S.COMMITTED), ("bare", bare, {}, ARGS, False, None, S.COMMITTED),
                ("late", {"issued_at_ms": 1, "ttl_ms": 1}, {}, ARGS, False, "E_CUA_TOKEN_EXPIRED", S.FORFEITED),
                ("drift", {}, {"ax_role": "link"}, ARGS, False, "E_CUA_L3_TREE", S.QUARANTINED),
                ("args", {}, {}, ARGS | {"x": 1}, False, "E_CUA_BAD_SIGNATURE", S.QUARANTINED),
                ("forged", {"signer": lambda _: "00"}, {}, ARGS, False, "E_CUA_BAD_SIGNATURE", S.RESERVED),
                ("heal", {}, {}, ARGS, True, "E_CUA_HEALING_DISABLED", S.RESERVED)):
            ledger, seen = escrow.EscrowLedger(), []
            ledger.mint(1)
            ledger.bind(key)

            def execute(action, given):
                seen.append((action, copy.deepcopy(given), ledger.state_of(key)))
                given["path"].append("mutated by executor")
                return {"done": key}

            call = (actuate, ledger, execute, signed(key, **changes), live(**drift), args)
            if code:
                self.refused(code, *call, healing_requested=healing)
            else:
                self.assertEqual(self.accepted(*call), {"done": key})
                self.refused("E_CUA_INVALID_TRANSITION", *call)
            self.assertEqual(seen, [] if code else [("click", ARGS, S.TRANSIT)], key)
            self.assertEqual((ledger.state_of(key), ARGS["path"]), (state, [1, 2]), key)


class ComputerUseContracts(Contract):
    INVALID = "request_invalid/invalid_argument"
    BASE = {"move": {"x": 1, "y": 2}, "click": {"x": 1, "y": 2}, "drag": {"x": 1, "y": 2, "to_x": 3, "to_y": 4},
            "scroll": {"dx": 0, "dy": 5, "x": 1, "y": 2}, "type_text": {"text": "a"}, "key_press": {"key": "a"},
            "screenshot": {}, "accessibility_tree": {}}

    def norm(self, action, args, width=640, height=480):
        return desktop.normalize_action_arguments(action, args, max_width=width, max_height=height)

    def test_every_coordinate_is_a_bounded_integer_on_its_own_axis(self):
        for action in ("move", "click", "drag", "scroll"):
            base = self.BASE[action]
            for name in (k for k in base if k not in ("dx", "dy")):
                bound = 640 if name.endswith("x") else 480
                for good in (0, bound - 1):
                    self.assertEqual(self.accepted(self.norm, action, base | {name: good})[name], good)
                for bad in (-1, bound + 1, True, 1.0, "1", None):
                    self.refused(self.INVALID, self.norm, action, base | {name: bad})
                self.refused(self.INVALID, self.norm, action, {k: v for k, v in base.items() if k != name})
        self.accepted(self.norm, "move", {"x": 16383, "y": 16383}, 10**9, 10**9)
        for far in ({"x": 16385, "y": 0}, {"x": 0, "y": 16385}):
            self.refused(self.INVALID, self.norm, "move", far, 10**9, 10**9)

    def test_actions_keys_buttons_and_modifiers_are_allowlisted(self):
        for action, args in self.BASE.items():
            self.accepted(self.norm, action, args)
            self.refused("request_invalid/unexpected_argument", self.norm, action, args | {"shell": "x"})
            self.refused(self.INVALID, self.norm, action, list(args.items()))
        for action in ("", "CLICK", "exec", None, ["click"]):
            self.refused("request_invalid/unknown_action", self.norm, action, {})
        for key in ("f13", "f0", "", "a ", "ctrl+c", "\n", "aa", "shift", None, 1):
            self.refused("request_invalid/disallowed_key", self.norm, "key_press", {"key": key})
        for button in ("Left", "x1", "", None, 1):
            for action in ("click", "drag"):
                self.refused("request_invalid/disallowed_button", self.norm, action, self.BASE[action] | {"button": button})
        for raw, want in (("Shift, ctrl", ["ctrl", "shift"]), (["CTRL", "ctrl"], ["ctrl"]), (("alt",), ["alt"]), (None, [])):
            self.assertEqual(self.accepted(self.norm, "key_press", {"key": "F12", "modifiers": raw}),
                             {"key": "f12", "modifiers": want})
        for raw, why in ((["hyper"], "disallowed_modifier"), ("ctrl+alt", "disallowed_modifier"),
                         ({"ctrl"}, "invalid_argument"), (["ctrl", 1], "invalid_argument"), (["ctrl"] * 6, "invalid_argument")):
            self.refused(f"request_invalid/{why}", self.norm, "key_press", {"key": "a", "modifiers": raw})

    def test_payload_sizes_counts_and_text_are_bounded(self):
        for text in ("\u00e9" * 2048, "tab\tline\n\U0001f600"):
            self.assertEqual(self.accepted(self.norm, "type_text", {"text": text}), {"text": text})
        for text in ("\u00e9" * 2048 + "a", "", "\ud800", b"a", None):
            self.refused(self.INVALID, self.norm, "type_text", {"text": text})
        for text in ("a\x00", "\x1b[A", "a\r", "\u202e", "\u2028", "\u2029", "\x7f"):
            self.refused("request_invalid/control_char_refused", self.norm, "type_text", {"text": text})
        for action, name, low, high in (
                ("click", "clicks", 1, 3), ("scroll", "dx", -5000, 5000), ("scroll", "dy", -5000, 5000),
                ("accessibility_tree", "max_depth", 1, 16), ("accessibility_tree", "max_nodes", 1, 256)):
            for good in (low, high):
                self.assertEqual(self.accepted(self.norm, action, self.BASE[action] | {name: good})[name], good)
            for bad in (low - 1, high + 1, True, None):
                self.refused(self.INVALID, self.norm, action, self.BASE[action] | {name: bad})
        cap, large = 720_000, "scope_refused/screenshot_too_large"
        for size, claimed, code in ((cap, cap, None), (cap + 1, 1, large), (cap + 1, None, large), (1, cap + 1, large)):
            reply = {"data_base64": base64.b64encode(bytes(size)).decode(), "bytes_len": claimed}
            backend = SimpleNamespace(observe=lambda *_: reply)
            call = (desktop.ComputerUseDriver(backend, allow_observe=True).observe, "screenshot", {})
            self.refused(code, *call) if code else self.assertEqual(self.accepted(*call)[0], reply)

    def test_secret_subtrees_are_redacted_without_touching_neighbours(self):
        inner = {"id": "leaf", "role": "text", "name": "hunter2", "digits": [1, 2], "focused": True}
        tree = {"id": "root", "role": "window", "children": [
            {"id": "q", "role": "textbox", "name": "Spinning", "value": "plain", "secure": False, "protected": "no"},
            {"id": "vault", "role": "group", "secure": "yes", "bounds": [1, 2], "children": [inner]}]}
        before = copy.deepcopy(tree)
        plain, vault = desktop.redact_accessibility_tree(tree)["children"]
        self.assertEqual((tree, plain), (before, before["children"][0]))
        self.assertEqual((vault["bounds"], vault.get("value"), vault.get("redacted")), ([1, 2], HIDDEN, True))
        self.assertEqual(vault["children"], [
            inner | {"name": HIDDEN, "digits": [HIDDEN] * 2, "value": HIDDEN, "redacted": True}])
        for mark in ({"role": "AXSecureTextField"}, {"aria-role": "password"}, {"label": "One-time passcode"},
                     {"name": "UserPin"}, {"is_password": True}, {"states": ["protected"]}, {"attrs": {"type": "secret"}}):
            node = desktop.redact_accessibility_tree({"id": "n", "value": "hunter2"} | mark)
            self.assertEqual((node["value"], node.get("redacted")), (HIDDEN, True), mark)


class Spool(io.BytesIO):
    def fileno(self):
        return self.fd


class FakeOS(dict):
    """A POSIX table of descriptor to inheritable flag, plus a spawn recorder; the rest is the real os."""
    name, path, POSIX_SPAWN_DUP2 = "posix", posixpath, "dup2"
    get_inheritable, set_inheritable = dict.get, dict.__setitem__

    def __init__(self, table):
        super().__init__(table)
        self.error, self.spawns, self.spools, self.lock = None, [], {}, threading.Lock()

    def __getattr__(self, name):
        return getattr(os, name)

    def temporary_file(self):
        with self.lock:
            stream, fd = Spool(), max(8, *self) + 1
            stream.fd, self[fd], self.spools[fd] = fd, False, stream
        return stream

    def fstat(self, fd):
        if fd not in self:
            raise OSError(errno.EBADF, "closed")

    def posix_spawn(self, exe, argv, env, *, file_actions):
        time.sleep(0.001)
        with self.lock:
            self.spawns.append(SimpleNamespace(
                argv=[exe, *argv], env=env, actions=file_actions, raw=self.spools[file_actions[-1][1]].read(),
                private=[fd for fd, inherited in self.items() if not inherited]))
        if self.error:
            raise self.error
        return 4242


class PreexecContracts(Contract):
    def faked(self, table):
        fake = FakeOS(table)
        for patch in (mock.patch.multiple(seam, os=fake, sys=SimpleNamespace(platform="linux", executable="/opt/py")),
                      mock.patch.object(tempfile, "TemporaryFile", fake.temporary_file)):
            patch.start()
            self.addCleanup(patch.stop)
        return fake

    def test_descriptor_packing_preserves_sources_and_releases_temporaries(self):
        for keep in ((), (0, 1, 2), (2, 0, 1), (9, 3, 9, 0), (5,)):
            table, unique = {fd: f"file-{fd}" for fd in range(10)}, list(dict.fromkeys(keep))
            high, mapping = self.accepted(seam.pack_whitelisted_fds, keep, close_fn=table.pop,
                                          dup2_fn=lambda src, dst: table.__setitem__(dst, table[src]))
            self.assertEqual((high, mapping), (len(unique) - 1, {fd: n for n, fd in enumerate(unique)}))
            self.assertEqual([table[n] for n in range(high + 1)], [f"file-{fd}" for fd in unique])
            self.assertLess(max(table), 10)
        for error in (OSError(errno.EMFILE, "limit"), OverflowError(), ValueError()):
            for survive in range(6):
                opened, closed = [], []

                def dup(_src, dst):
                    if len(opened) == survive:
                        raise error
                    opened.append(dst)

                self.refused("E_PREEXEC_FD_SCRUB", seam.pack_whitelisted_fds, (4, 5, 6), dup2_fn=dup, close_fn=closed.append)
                self.assertEqual(closed, [7, 8, 9][:survive])

    def test_descriptor_scrub_marks_exactly_the_inheritable_range(self):
        start, scrub, check = {2: 0, 3: 0, 4: 1, 6: 0x10, 9: 0}, seam.scrub_fds_cloexec, seam.verify_fds_cloexec

        def control(fd, op, *value):
            if fd not in table:
                raise OSError(errno.EBADF, "gone")
            table[fd] = value[0] if op == 2 else table[fd]
            return table[fd]

        absent = mock.Mock(side_effect=OSError(errno.ENOSYS, "absent"))
        linux = {"platform_name": "linux", "fcntl_fn": control}
        darwin = {"platform_name": "darwin", "fcntl_fn": control, "max_fd_fn": lambda: 10}
        with mock.patch.object(os, "listdir", return_value=["9", "2", "self", "3", "7", "6", "4"]), \
                mock.patch.object(os, "uname", create=True, return_value=SimpleNamespace(machine="riscv64")):
            for options, extra in ((linux, {"syscall_fn": absent}), (linux, {}), (darwin, {})):
                table = dict(start)
                self.refused("E_PREEXEC_FD_LEAK", check, 3, **options)
                self.assertEqual(table, start)
                self.assertEqual(self.accepted(scrub, 3, **options, **extra), [3, 6, 9])
                self.assertEqual(table, {2: 0, 3: 1, 4: 1, 6: 0x11, 9: 1})
                self.accepted(check, 3, **options)
            for call in (mock.Mock(side_effect=OSError(errno.EPERM, "denied")), mock.Mock(return_value=5)):
                self.refused("E_PREEXEC_FD_SCRUB", scrub, 3, **linux, syscall_fn=call)
            self.refused("E_PREEXEC_FD_SCRUB", check, 3, **linux | {"fcntl_fn": mock.Mock(side_effect=OSError(errno.EIO, "io"))})
        absent.assert_called_once_with(436, 3, 0xFFFFFFFF, 4)
        self.refused("E_PREEXEC_FD_SCRUB", scrub, 3, **darwin | {"max_fd_fn": lambda: 0})
        self.refused("E_PREEXEC_PLATFORM", scrub, 3, **linux | {"platform_name": "win32"})

    def trampoline(self, spec=SPEC, fail_at=None, platform="linux", pin=None):
        """Run the child side with every privileged stage recorded; return (trace, refusal code)."""
        trace, code, (reader, writer) = [], None, os.pipe()
        os.write(writer, json.dumps(asdict(spec)).encode())
        os.close(writer)

        def stage(name, result=None):
            trace.append(name)
            if len(trace) - 1 == fail_at:
                raise OSError(errno.EPERM, name) if "prctl" in name or "filter" in name else seam.PreExecError("E_STAGE")
            return result

        with mock.patch.multiple(seam, sys=SimpleNamespace(platform=platform), assert_single_threaded=lambda: None), \
                mock.patch.object(os, "uname", create=True, return_value=SimpleNamespace(machine="x86_64")), \
                mock.patch.object(os.path, "isabs", posixpath.isabs):
            try:
                seam.run_trampoline(
                    reader, prctl_fn=lambda *args: stage(f"prctl {args}"), pack_fn=lambda keep: stage("pack", (4, {})),
                    scrub_fn=lambda low: stage(f"scrub {low}"), check_fn=lambda low: stage(f"check {low}"),
                    seccomp_fn=lambda data: stage("filter" if len(data) > 8 else "extra filter"),
                    execve_fn=lambda *args: trace.append(args), expected_bpf_sha256=pin)
            except seam.PreExecError as exc:
                code = exc.code
        try:
            os.close(reader)
        except OSError:
            return trace, code
        return self.fail("spec descriptor survived the trampoline")

    def test_trampoline_isolates_in_order_and_never_execs_after_a_failed_stage(self):
        digest = hashlib.sha256(b"extra").hexdigest()
        spec = replace(SPEC, seccomp_bpf_b64=base64.b64encode(b"extra").decode(), seccomp_bpf_sha256=digest)
        final = ("/bin/tool", ("tool", "--flag"), {"KEEP": "1", "PYTHON_DISABLE_REMOTE_DEBUG": "1"})
        order = ["prctl (4, 0, 0, 0, 0)", "prctl (38, 1, 0, 0, 0)", "pack", "scrub 5", "check 5", "filter", "extra filter"]
        self.assertEqual(self.trampoline(spec, pin=digest), (order + [final], None))
        for index in range(len(order)):
            want = "E_STAGE" if index in (2, 3, 4) else "E_PREEXEC_SECCOMP"
            self.assertEqual(self.trampoline(spec, fail_at=index, pin=digest), (order[:index + 1], want))
        self.assertEqual(self.trampoline(platform="darwin"), (order[2:5] + [final], None))
        self.assertEqual(self.trampoline(platform="win32"), ([], "E_PREEXEC_PLATFORM"))
        for blob, pin, code in ((spec, None, "BPF_DIGEST"), (SPEC, digest, "BPF_DIGEST"), (spec, "0" * 64, "BPF_DIGEST"),
                                (replace(spec, seccomp_bpf_b64="!!"), digest, "SPEC_INVALID"),
                                (replace(spec, seccomp_bpf_b64="QQ=="), digest, "BPF_DIGEST")):
            self.assertEqual(self.trampoline(blob, pin=pin), (order[:-1], f"E_PREEXEC_{code}"))

    def test_spawn_remaps_the_spec_descriptor_and_restores_inheritance(self):
        table = {0: True, 1: True, 2: True, 3: False, 5: True, 6: False}
        fake, spawn = self.faked(table), seam.spawn_via_trampoline
        for change, code in (({"keep_fds": (0, 7)}, "FD_SCRUB"), ({"argv": ()}, "SPEC_INVALID"),
                             ({"env": {"BIG": "x" * seam.SPEC_MAX_BYTES}}, "SPEC_INVALID")):
            self.refused(f"E_PREEXEC_{code}", spawn, replace(SPEC, **change))
        self.assertEqual((fake.spawns, fake), ([], table))
        self.assertEqual(self.accepted(spawn, replace(SPEC, keep_fds=(0, 3, 6)), expected_bpf_sha256="pin",
                                       extra_env={"LD_PRELOAD": "x", "A": "1"}), 4242)
        fake.error = OSError(errno.EAGAIN, "spawn")
        with self.assertRaises(OSError):
            spawn(replace(SPEC, keep_fds=(0, 6)))
        first, second = fake.spawns
        self.assertEqual((first.actions, second.actions), ([("dup2", 3, 10), ("dup2", 9, 3)], [("dup2", 10, 3)]))
        self.assertEqual((first.private, second.private), ([], [3, 9]))
        self.assertEqual(fake, table | {9: False, 10: False})
        self.assertIn(b'"keep_fds": [0, 10, 6]', first.raw)
        self.assertEqual(first.env, {"A": "1", "PYTHON_DISABLE_REMOTE_DEBUG": "1"})
        self.assertEqual(first.argv[:5] + first.argv[6:], ["/opt/py", "/opt/py", "-I", "-S", "-B", "--trampoline", "pin"])

    def test_concurrent_spawns_never_strip_inheritance_from_a_sibling(self):
        fake = self.faked({0: True, 1: True, 2: True, 5: False})
        self.race(lambda _: [seam.spawn_via_trampoline(replace(SPEC, keep_fds=(0, 5))) for _ in range(4)])
        self.assertEqual((len(fake.spawns), sum(5 in spawn.private for spawn in fake.spawns)), (32, 0))
        self.assertEqual([fd for fd, inherited in fake.items() if inherited], [0, 1, 2])


class SlowWindow(deque):
    """Widen the check-then-append window so a missing lock always overshoots the cap."""
    def __len__(self):
        size = super().__len__()
        time.sleep(0.0005)
        return size


class ConcurrencyContracts(Contract):
    def test_replayed_capabilities_execute_once_and_input_never_overlaps(self):
        ledger, gate, done, active, overlaps = escrow.EscrowLedger(), threading.Lock(), [], [], []
        caps = [signed(f"cap-{n}", params_digest=escrow.params_digest({"n": n})) for n in range(12)]
        ledger.mint(len(caps))
        for cap in caps:
            ledger.bind(cap.cap_id)

        def execute(_action, args):
            with gate:
                active.append(args["n"])
                overlaps.extend(active[1:])
            time.sleep(0.001)
            with gate:
                active.remove(args["n"])
                done.append(args["n"])
            return args

        def work(index):
            for n in ((k * 5 + index) % len(caps) for k in range(len(caps))):
                try:
                    actuate(ledger, execute, caps[n], live(), {"n": n})
                except escrow.EscrowError as exc:
                    self.assertEqual(exc.code, "E_CUA_INVALID_TRANSITION")
                counts = ledger.counts()
                self.assertEqual(sum(counts.values()), 2 * counts["issued"], counts)

        self.race(work)
        self.assertEqual((overlaps, sorted(done)), ([], list(range(12))))
        self.assertEqual((ledger.issued, ledger.committed, ledger.transit, ledger.avail), (12, 12, 0, 0))

    def test_racing_ledger_and_budget_updates_are_never_lost(self):
        ledger = escrow.EscrowLedger()
        publish = ledger._publish_snapshot
        ledger._publish_snapshot = lambda *args: (time.sleep(0.0005), publish(*args))
        self.race(lambda index: [self.accepted(call, *args) for n in range(5) for call, *args in (
            (ledger.mint, 1), (ledger.bind, f"{index}-{n}"), (ledger.forfeit, f"{index}-{n}", "why"))])
        self.assertEqual((ledger.issued, ledger.forfeited, ledger.avail, ledger.reserved), (40, 40, 0, 0))
        for limits in ({"max_steps": 17}, {"max_actions_per_minute": 17}):
            budget, granted, denied = desktop.ActionBudget(**{"max_steps": 99} | limits, clock=lambda: 0.0), [], []
            budget._window = SlowWindow()

            def consume(_index):
                for _ in range(5):
                    try:
                        granted.append(budget.consume()["steps_used"])
                    except desktop.ComputerUseError as exc:
                        denied.append(exc.code)

            self.race(consume)
            self.assertEqual((sorted(granted), denied), (list(range(1, 18)), ["scope_refused"] * 23))


if __name__ == "__main__":
    unittest.main()
