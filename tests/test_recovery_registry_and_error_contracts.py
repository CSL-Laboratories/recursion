"""Recovery contracts for the checkout. Run directly or with unittest discovery."""

import ast
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from fnmatch import fnmatchcase
import io
import json
from pathlib import Path
import re
import subprocess
import sys
import threading
import tomllib
import unittest


ROOT = Path(__file__).absolute().parents[1]
CORE = ROOT / "core" / "recursion_core"
sys.path.insert(0, str(CORE.parent))
try:
    from recursion_core.control import recovery
finally:
    sys.path.pop(0)


def explain(code, stream=None, human=False):
    out = io.StringIO()
    status = recovery.explain_command(code, stream, out, human=human, environ={})
    return status, out.getvalue()


def wire(value):
    return json.dumps(value, sort_keys=True) + "\n"


def transcript():
    for code in sorted(recovery.CATALOGUE):
        yield recovery.render_output(wire({"code": code}))
        yield explain(code)[1]
    yield recovery.render_answer({"code": "ok", "b": ["\u00e9", "\udcff"], "a": "\x1b"})


class CatalogueTests(unittest.TestCase):
    def test_source_keys_before_dict_construction(self):
        tree = ast.parse((CORE / "control/recovery.py").read_bytes())
        for name in ("CATALOGUE", "_K", "_NOTES", "PENDING", "INDIRECT"):
            with self.subTest(name=name):
                table, = [n.value for n in tree.body if isinstance(n, ast.Assign)
                          and any(isinstance(t, ast.Name) and t.id == name for t in n.targets)]
                self.assertIsInstance(table, ast.Dict)
                keys = [ast.literal_eval(k) for k in table.keys]
                self.assertEqual([k for k, n in Counter(keys).items() if n != 1], [])
                self.assertEqual(keys, list(getattr(recovery, name)))

    def check_text(self, text):
        self.assertIs(type(text), str)
        self.assertTrue(text and text.isascii() and text.isprintable(), repr(text))
        self.assertEqual(text, text.strip())

    def test_all_rows_and_exact_public_answers(self):
        rows, commands = recovery.CATALOGUE, recovery._K
        self.assertGreaterEqual(len(rows), 50)
        self.assertTrue(commands)
        self.assertEqual(len(set(commands.values())), len(commands))
        for key, command in commands.items():
            self.assertRegex(key, r"\AK[1-9][0-9]*\Z")
            self.check_text(command)
        for code, row in rows.items():
            with self.subTest(code=code):
                self.assertRegex(code, r"\A[A-Za-z][A-Za-z0-9_]{0,63}\Z")
                self.assertIs(type(row), tuple)
                audience, summary, steps = row
                self.assertIn(audience, ("consumer", "operator"))
                self.check_text(summary)
                self.assertTrue(summary.endswith(".") and len(summary) <= 160)
                self.assertIs(type(steps), tuple)
                self.assertTrue(steps)
                shown = []
                for step in steps:
                    self.check_text(step)
                    if step.startswith("say:"):
                        text = step[4:]
                        self.check_text(text)
                        self.assertTrue(text.endswith("."))
                    else:
                        self.assertIn(step, commands)
                        text = commands[step]
                    shown.append(text)
                self.assertEqual(len(set(shown)), len(shown))
                hint = dict(summary=summary, next_steps=shown, audience_hint=audience)
                self.assertEqual(recovery.lookup(code), dict(hint, code=code))
                self.assertEqual(explain(code), (0, wire(dict(hint, code="ok", explained=code))))
                label = "Pending" if code == "pending" else "Refused"
                lines = [f"{label}: {code}", "  What happened: " + summary, "  Try:"]
                lines.extend(f"    {i}. {text}" for i, text in enumerate(shown, 1))
                if any("THE_PATH" in text for text in shown):
                    lines.append("    THE_PATH is the path named in detail.")
                expected = "\n".join(lines + ["  For: " + audience, ""])
                self.assertEqual(recovery.render_answer({"code": code}), expected)
                self.assertEqual(explain(code, human=True), (0, expected))

    def test_all_renderings_in_both_interpreter_modes(self):
        expected = "".join(transcript()).encode("ascii")
        for mode, flag in (("utf8", b"1"), ("utf8=0", b"0")):
            with self.subTest(mode=mode):
                cmd = [sys.executable, "-I", "-S", "-B", "-X", mode, str(Path(__file__).absolute()), "--sample"]
                run = subprocess.run(cmd, capture_output=True, timeout=30)
                self.assertEqual(run.returncode, 0, run.stderr)
                actual_flag, actual = run.stdout.split(b"\n", 1)
                self.assertEqual(actual_flag, flag)
                self.assertEqual(actual, expected)

    def test_success_codes_have_no_remediation(self):
        for code in ("ok", "started", "stopped"):
            self.assertIsNone(recovery.lookup(code))
            self.assertEqual(explain(code, human=True), (0, "OK: " + code + "\n"))
            expected = dict(code="ok", explained=code, next_steps=[], audience_hint="consumer",
                            summary="The answer is not a refusal; there is nothing to recover.")
            self.assertEqual(explain(code), (0, wire(expected)))


class BoundaryTests(unittest.TestCase):
    def test_character_limit_and_single_bounded_read(self):
        class Source(io.StringIO):
            def read(self, size=-1):
                reads.append(size)
                return super().read(size)

        self.assertEqual(recovery.STDIN_MAX, 65536)
        line = '{"code":"run_unknown","pad":""}'
        expected = dict(code="ok", explained="run_unknown", summary="No run has that id.",
                        audience_hint="consumer", next_steps=["recursion-control list"])
        error = dict(code="request_invalid", detail="stdin is over 65536 characters")
        for size in (65535, 65536, 65537, 100000):
            with self.subTest(size=size):
                reads = []
                stream = Source(line[:-2] + "\u00e9" * (size - len(line)) + line[-2:])
                self.assertEqual(explain("-", stream), (0, wire(expected)) if size <= 65536 else (1, wire(error)))
                self.assertEqual(reads, [65537])
                self.assertEqual(stream.tell(), min(size, 65537))
        raw = wire({"code": "ok"}).ljust(65537)
        self.assertEqual(explain("-", io.StringIO(raw), True), (1, recovery.render_answer(error)))

    def test_last_object_and_code_boundaries(self):
        raw = '{"code":"pending"}\n{"code":"run_unknown"}\n{bad}\nfalse\n'
        self.assertEqual(explain("-", io.StringIO(raw)), explain("run_unknown"))
        broken = '{"data":' + "[" * 20000 + "\x1b"
        self.assertEqual(explain("-", io.StringIO(raw + broken)), explain("run_unknown"))
        self.assertEqual(recovery.render_output(broken), broken[:-1] + "\\u001b\n")
        self.assertEqual(explain("-", io.StringIO("{bad}\n[]")),
                         (1, wire(dict(code="request_invalid", detail="stdin holds no JSON object line"))))
        for code in ("", "9bad", "_bad", "abc\n", "x" * 65, "\ud800", "\u00e9", [], {}, None):
            with self.subTest(code=code):
                self.assertIsNone(recovery.lookup(code))
                self.assertEqual(explain("-", io.StringIO(wire({"code": code}))),
                                 (1, wire(dict(code="request_invalid", detail="code"))))
        for code in ("X", "A" + "_9A" * 21):
            self.assertEqual(explain(code), (1, wire(dict(code="code_unknown", detail=code))))

    def test_exact_sanitization_across_input_and_renderers(self):
        raw = b"\xff\x80\x00\x1b[2J\x07\r\n\t\x7f".decode("utf-8", "surrogateescape") + "\ud800\u202e\U0001f600"
        clean = r"\udcff\udc80\u0000\u001b[2J\u0007\r\n\t\u007f\ud800\u202e\ud83d\ude00"
        self.assertEqual(recovery.safe(raw), clean)
        self.assertEqual(recovery.render_output("\udcff\x1b[2J\n"), "\\udcff\\u001b[2J\n")
        answer = {"code": "ok", "outer": [{raw: raw}]}
        expected = f"OK: ok\n  outer:\n    - {clean[:64]}: {clean}\n"
        self.assertEqual(recovery.render_output(wire(answer)), expected)
        refusal = {"code": "request_invalid", "errors": [{"message": raw, "recovery": raw}], "detail": raw}
        expected = (f"Refused: request_invalid\n  What happened: {clean}\n  Detail: {clean}\n"
                    f"  Try:\n    1. {clean}\n  For: operator\n")
        data = wire(refusal).encode("ascii").replace(b"\\udcff\\udc80", b"\xff\x80")
        with io.TextIOWrapper(io.BytesIO(data), encoding="utf-8", errors="surrogateescape") as stream:
            self.assertEqual(explain("-", stream, True), (0, expected))
        self.assertEqual(recovery.render_answer(refusal, color=True),
                         expected.replace("Refused", "\x1b[1;31mRefused\x1b[0m"))

    def test_scalar_and_key_limits_after_escaping(self):
        value = "a" * 398 + "\n" + "b" * 100
        short = "a" * 398 + r"\n"
        answer = {"code": "ok", "k" * 65: value, "rows": [value]}
        self.assertEqual(recovery.render_answer(answer),
                         f"OK: ok\n  {'k' * 64}: {short}\n  rows:\n    - {short}{'b' * 100}\n")
        self.assertIn("\n  Detail: " + short + "\n", recovery.render_answer(dict(answer, code="pending", detail=value)))

    def test_structures_switch_to_inline_json_at_depth_32(self):
        for kind in ("dict", "list"):
            for tail in ({"z": [1], "a": "\ud800"}, [["\x1b", 2]]):
                with self.subTest(kind=kind, tail=tail):
                    value = tail
                    for _ in range(48):
                        value = {"k": value} if isinstance(tail, dict) else [value]
                    compact = json.dumps(value, sort_keys=True)
                    for _ in range(32):
                        value = {"k": value} if kind == "dict" else [value]
                    label = "k:" if kind == "dict" else "-"
                    lines = ["OK: ok", "  data:"] + ["  " * i + label for i in range(2, 34)]
                    lines[-1] += " " + compact
                    answer = {"code": "ok", "data": value}
                    self.assertEqual(recovery.render_output(wire(answer)), "\n".join(lines) + "\n")

    def test_only_registered_nested_codes_and_safe_substitutions(self):
        answer = {"code": "start_failed", "start_error": {"code": "route_not_configured", "detail": "codex"}}
        self.assertEqual(recovery.most_specific(answer), "route_not_configured")
        status, result = explain("-", io.StringIO(wire(answer)))
        self.assertEqual((status, json.loads(result)["explained"]), (0, "route_not_configured"))
        self.assertIn("engine codex ", json.loads(result)["summary"])
        for unknown in ("never_registered", "ok", {}, [], None):
            answer["start_error"]["code"] = unknown
            self.assertEqual(recovery.most_specific(answer), "start_failed")
            self.assertEqual(explain("-", io.StringIO(wire(answer))), explain("start_failed"))
        for code, field, good in (("start_unconfirmed", "run_id", "R" * 64),
                                  ("config_home_elsewhere", "action", "upgrade"),
                                  ("route_not_configured", "engine", "codex")):
            base = recovery.lookup(code)
            self.assertIn(good, wire(recovery.lookup(code, {field: good})))
            for bad in (good + "x", good + "\n", good + ";echo", [good], {"value": good}):
                self.assertEqual(recovery.lookup(code, {field: bad}), base)

    def test_concurrent_lookups_have_independent_results(self):
        gate = threading.Barrier(8, timeout=20)
        code = "start_unconfirmed"
        before = recovery.lookup(code)
        self.assertEqual(before["next_steps"], ["recursion-control status RUN_ID", "recursion-control stop RUN_ID"])

        def worker(i):
            gate.wait()
            for j in range(40):
                run = f"worker-{i}-{j}"
                answer = {"code": code, "run": {"run_id": run}}
                steps = [f"recursion-control status {run}", f"recursion-control stop {run}"]
                hint = recovery.lookup(code, answer)
                self.assertEqual(hint, dict(before, next_steps=steps))
                hint["next_steps"].clear()
                self.assertIn(f"\n    1. {steps[0]}\n    2. {steps[1]}\n", recovery.render_answer(answer))
            return threading.get_ident()

        with ThreadPoolExecutor(max_workers=8) as pool:
            self.assertEqual(len(set(pool.map(worker, range(8)))), 8)
        self.assertEqual(recovery.lookup(code), before)


# Keep the wheel inventory separate from in-tree producers with reserved guidance.
STAGED = {
    "control/operator_reads.py", "control/operator_reads_socket.py", "daemon/evidence_cleanroom_day1.py",
    "daemon/evidence_installed.py", "plugin_security/capability_diff.py", "plugin_security/destinations.py",
    "plugin_security/handover.py", "plugin_security/hybrid_trust.py",
}
CONSTRUCTORS = set("""
    InstallRefused Refused StartRefused PluginRefused ImportRefused ObserveRefused GateRefused HookRefused
    CredentialRefused ChannelRefusal NotAccepted StoreError CommitUnknown ReceiptExists ApprovalRefused
    EffectRefused WrapperPinRefused RouteError ComputerUseError PersistenceRefused _cli_refuse refusal
""".split())
# Only these helpers take a recovery code. Other _refuse methods take prose or transport reasons.
HELPERS = {
    "daemon/control_adapter.py": ("_refuse", 1),
    "daemon/_crossos_routes.py": ("_refuse", 1),
    "daemon/_local_transport.py": ("_refuse", 0),
    "control/operator_reads.py": ("_Refused", 0),
    "control/operator_reads_socket.py": ("_refuse", 0),
    "plugin_security/capability_diff.py": ("_refuse", 0),
}
# Pin non-diagnostic differences by producer until they have a recovery row.
OUTSIDE = {
    "control_transport/unix.py": "bad_frame response_too_large",
    "daemon/_crossos_plugin_host.py": "revocation_store_exists revocation_store_untrusted",
    "daemon/_crossos_plugins.py": "plugin_dir_unreadable",
    "daemon/_crossos_registry.py": "unknown",
    "daemon/_crossos_store.py": "store_path store_sidecar",
    "gui/workspace.py": "workspace_error",
    "gui/workspace_bridge.py": "outcome_unknown refused unknown",
    "gui/workspace_widgets.py": "refused",
    "plugin_host/polyglot_abi.py": (
        "bad_buffer bad_contract bad_crc bad_cursor bad_declaration bad_header bad_length bad_name bad_payload "
        "bad_value cursor_exhausted duplicate_name failure_not_handled frame_too_large full kernel_status "
        "layout_mismatch not_canonical not_granted reserved_capability retired stale_frame undeclared_capability "
        "undeclared_failure"),
    "plugin_security/breaker.py": "run_binding_mismatch",
    "plugin_security/install.py": "source_digest_mismatch",
    "remote/relay.py": "response_not_encodable response_too_large",
    "remote/relay_store.py": "relay_state_no_file_locks",
    "sessions/_daemon_bridge.py": "ended",
    "sessions/hooks.py": "session_unknown",
    "sessions/subagents.py": "ended session_unknown subagent_unknown",
    "settings.py": "plugin_settings_tier_above_class",
    "vfs/publish.py": "bad_plan mismatch no_token replay_or_unknown rollback_incomplete rolled_back",
    "workspace/_flight_control.py": "bundle_corrupt bundle_unknown",
    "workspace/_flight_handlers.py": "budget_exceeded bundle_corrupt bundle_unknown replay_drift",
    "workspace/_flight_schema.py": "budget_exceeded",
}


def bindings(node):
    if isinstance(node, ast.AnnAssign):
        yield node.target, node.value
    elif isinstance(node, ast.Assign):
        for target in node.targets:
            if isinstance(target, ast.Tuple) and isinstance(node.value, ast.Tuple):
                yield from zip(target.elts, node.value.elts)
            else:
                yield target, node.value


def symbol(node):
    return getattr(node, "id", getattr(node, "attr", ""))


def strings(tree):
    return {a.id: b.value for n in tree.body for a, b in bindings(n)
            if isinstance(a, ast.Name) and a.id.isupper() and isinstance(b, ast.Constant)
            and isinstance(b.value, str)}


def code_sites(nodes, path, names):
    helper, index = HELPERS.get(path, (None, 0))
    for n in nodes:
        if isinstance(n, ast.Call):
            func = symbol(n.func)
            if func in names and n.args:
                yield n.args[0]
            if func == helper and len(n.args) > index:
                yield n.args[index]
                if path == "control/operator_reads_socket.py" and len(n.args) == 2:
                    yield n.args[1]  # request_detail
            for kw in n.keywords:
                if kw.arg == "code" or (kw.arg == "kind" and func == "InstallRefused"):
                    yield kw.value
        elif isinstance(n, ast.Dict):
            for key, value in zip(n.keys, n.values):
                if isinstance(key, ast.Constant) and key.value == "code":
                    yield value
        elif isinstance(n, (ast.Assign, ast.AnnAssign)):
            for target, value in bindings(n):
                if symbol(target) == "code":
                    yield value


def static_values(node, symbols, path):
    if isinstance(node, ast.IfExp):
        yield from static_values(node.body, symbols, path)
        yield from static_values(node.orelse, symbols, path)
    elif isinstance(node, ast.Constant) and isinstance(node.value, str):
        yield node.value
    elif isinstance(node, (ast.Name, ast.Attribute)):
        name = ast.unparse(node)
        if name in symbols:
            yield symbols[name]
        elif symbol(node).isupper():
            raise AssertionError(f"{path}:{node.lineno}: unknown code constant {name}")


def module_name(path):
    parts = path[:-3].split("/")
    if parts[-1] == "__init__":
        parts.pop()
    return ".".join(["recursion_core", *parts])


def imported_symbols(imports, path, sources):
    symbols = {}
    parts = ["recursion_core", *path.split("/")]
    for node in imports:
        module = None
        if isinstance(node, ast.ImportFrom):
            # One leading dot drops the filename, each further dot drops a package.
            base = parts[:-node.level] if node.level else []
            module = ".".join(base + ([node.module] if node.module else []))
        for a in node.names:
            local = a.asname or a.name
            target = a.name
            if module:
                if a.name in sources.get(module, {}):
                    symbols[local] = sources[module][a.name]
                target = f"{module}.{a.name}"
            symbols.update({f"{local}.{k}": v for k, v in sources.get(target, {}).items()})
    if path == "daemon/control_adapter.py":  # Obtains the contract lazily.
        symbols.update({"contract." + k: v for k, v in sources.get("recursion_core.routes.contract", {}).items()})
    return symbols


def wheel_sources():
    config = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    patterns = config["tool"]["uv"]["build-backend"]["wheel-exclude"]
    for path in sorted(CORE.rglob("*.py")):
        rel = path.relative_to(CORE.parent)
        if not any(fnmatchcase(part.as_posix(), pat) for part in (rel, *rel.parents) for pat in patterns):
            yield path.relative_to(CORE).as_posix()


class ProducerTests(unittest.TestCase):
    maxDiff = None

    @classmethod
    def setUpClass(cls):
        cls.wheel = set(wheel_sources())
        cls.found, cls.literals, cls.diagnostics = {}, {}, {}
        # Retain just imports and code sites until all modules' string constants are indexed.
        sources, producers = {}, {}
        for path in sorted(cls.wheel | STAGED):
            tree = ast.parse((CORE / path).read_bytes(), filename=path)
            constants = strings(tree)
            sources[module_name(path)] = constants
            nodes = list(ast.walk(tree))
            if path in recovery.INDIRECT.values():
                cls.literals[path] = {n.value for n in nodes if isinstance(n, ast.Constant) and isinstance(n.value, str)}
            if path in cls.wheel:
                cls.diagnostics.update({(path, k): v for k, v in constants.items() if k.startswith("E_")})
            imports = [n for n in nodes if isinstance(n, (ast.ImportFrom, ast.Import))]
            aliases = {a.asname for n in imports for a in n.names if a.asname and a.name in CONSTRUCTORS}
            producers[path] = imports, list(code_sites(nodes, path, CONSTRUCTORS | aliases))

        cls.symbols = {}
        for path, (imports, sites) in producers.items():
            symbols = imported_symbols(imports, path, sources)
            symbols.update(sources[module_name(path)])
            cls.symbols[path] = symbols
            cls.found[path] = {v for site in sites for v in static_values(site, symbols, path)}

    def public_codes(self):
        all_codes = set()
        for path, name in (("control/api.py", "CODES"), ("routes/contract.py", "CODES"),
                           ("plugin_security/host_channel.py", "REFUSAL_CODES"),
                           ("control/operator_reads.py", "_ERRORS")):
            with self.subTest(path=path):
                tree = ast.parse((CORE / path).read_bytes())
                table, = [b for n in tree.body for a, b in bindings(n) if symbol(a) == name]
                if isinstance(table, ast.Call):
                    self.assertEqual(symbol(table.func), "frozenset")
                    table, = table.args
                entries = table.keys if isinstance(table, ast.Dict) else table.elts
                self.assertTrue(entries)
                values = [v for entry in entries for v in static_values(entry, self.symbols[path], path)]
                self.assertEqual(len(values), len(entries))
                self.assertEqual(len(set(values)), len(entries))
                if path != "plugin_security/host_channel.py":
                    for entry in entries:
                        self.assertIsInstance(entry, ast.Name)
                if path == "control/api.py":
                    self.assertEqual(set(values), self.found[path])
                if path == "plugin_security/host_channel.py":
                    indirect = {code for code, source in recovery.INDIRECT.items() if source == path}
                    self.assertEqual(set(values), (self.found[path] - {"end_reentered"}) | indirect)
                self.assertLessEqual(set(values) - recovery.SUCCESS, recovery.CATALOGUE.keys())
                all_codes.update(values)
        return all_codes

    def test_shipped_diagnostic_symbols_are_distinct_from_recovery(self):
        self.assertGreaterEqual(len(self.diagnostics), 20)
        self.assertEqual(self.diagnostics, {(p, k): k for p, k in self.diagnostics})
        self.assertFalse({code for code in recovery.CATALOGUE if code.startswith("E_")})

    def test_named_error_constants_even_without_a_direct_call(self):
        # Public tables and declared producers identify codes independently of constant names.
        public = self.public_codes() - recovery.SUCCESS
        for code in sorted(public | recovery.INDIRECT.keys() | recovery.PENDING.keys()):
            with self.subTest(code=code):
                self.assertIn(code, recovery.CATALOGUE)
                self.assertEqual(recovery.lookup(code)["code"], code)

    def test_exclusion_reasons_match_producers(self):
        found = self.found
        approvals = set().union(*(found["approvals/" + name + ".py"] for name in ("effects", "model", "queue")))
        public = approvals & recovery.CATALOGUE.keys()
        self.assertLessEqual({"record_invalid", "prompt_not_shown", "noncanonical_value", "store_unavailable",
                              "approval_unknown", "conflict", "too_large", "request_invalid", "store_absent",
                              "scope_refused"}, public)
        groups = {
            "success": {"ok", "started", "stopped"},
            "request_detail": {"incomplete_request", "not_json", "request_shape", "trailing_data"},
            "open_guard": found["setup/open_guard.py"] - {"platform_unsupported"},
            "wrapper_pin_cause": found["subscription_routes/wrapper_pin.py"],
            "engine_stream": {"eof"},
            "approval_reason": approvals - {"not_json", "ok"} - public,
        }
        self.assertEqual(groups["success"], recovery.SUCCESS)
        self.assertLessEqual(groups["request_detail"], found["control/operator_reads_socket.py"])
        self.assertIn("eof", found["routes/codex.py"])
        self.assertEqual(recovery.EXCLUDED, {c: reason for reason, codes in groups.items() for c in codes})
        self.assertFalse(recovery.EXCLUDED.keys() & recovery.CATALOGUE.keys())

    def test_exact_catalogue_coverage(self):
        self.assertLessEqual({"control/api.py", "routes/contract.py", "plugin_security/host_channel.py",
                              "events/db.py", "daemon_install/launchd.py", "control/recovery.py"}, self.wheel)
        self.assertFalse(self.wheel & STAGED)
        self.assertLessEqual(STAGED, self.found.keys())
        for code, path in recovery.INDIRECT.items():
            self.assertIn(path, self.wheel)
            self.assertIn(code, self.literals[path], path)
        for path in ("events/db.py", "control/credentials.py", "daemon_install/launchd.py",
                     "plugin_security/manifest.py"):
            self.assertTrue(self.found[path], path)
        rows, excluded = recovery.CATALOGUE.keys(), recovery.EXCLUDED.keys()
        diagnostics = {c for codes in self.found.values() for c in codes if c.startswith("E_")}
        extra = {path: codes - diagnostics - rows - excluded for path, codes in self.found.items()}
        expected_extra = {p: set(s.split()) - rows for p, s in OUTSIDE.items()}
        expected_extra["gui/workspace_bridge.py"].add("not reported")  # Display text in a code field.
        self.assertEqual({p: v for p, v in extra.items() if v}, {p: v for p, v in expected_extra.items() if v})
        shipped = set().union(*(codes for p, codes in self.found.items() if p in self.wheel))
        staged = set().union(*(self.found[p] for p in STAGED))
        self.assertGreaterEqual(len(shipped), 50)
        for code in recovery.PENDING.keys() & shipped:
            path = recovery.PENDING[code].split()[-1]
            self.assertIn(path, self.wheel, code)
            self.assertIn(code, self.found[path], path)
        self.assertIn("code_unknown", recovery.NEW)
        self.assertLessEqual(recovery.NEW, self.found["control/recovery.py"])
        self.assertLessEqual(excluded, shipped | staged)
        outside = diagnostics.union(*expected_extra.values())
        expected = (shipped | staged | self.public_codes() | recovery.INDIRECT.keys()
                    | recovery.PENDING.keys() | recovery.NEW) - excluded - outside
        self.assertEqual(set(rows), expected)
        self.assertEqual(explain("not reported"), (1, wire(dict(code="request_invalid", detail="code"))))
        for code in sorted(outside - {"not reported"}):
            self.assertIsNone(recovery.lookup(code))
            self.assertEqual(explain(code), (1, wire(dict(code="code_unknown", detail=code))))


if __name__ == "__main__":
    if sys.argv[1:] == ["--sample"]:
        sys.stdout.buffer.write((str(sys.flags.utf8_mode) + "\n" + "".join(transcript())).encode("ascii"))
    else:
        unittest.main()
