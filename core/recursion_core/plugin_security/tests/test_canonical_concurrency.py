"""The two canonical forms while another thread changes the value, and the package walk's order.

``plugin_security.canonical.canonical`` and ``conformance.rules.canonical_v0`` hand the C JSON encoder a private,
checked copy of the value, never a container the caller still holds: on a free-threaded CPython the encoder walks
a list without holding it, so a list another thread changes while it is encoded can stop the interpreter (an
access violation in the encoder, seen on 3.14.10t). Held here three ways: the encoder receives no container of
the caller's; a change made while the bytes are encoded does not reach them; and a bounded run of encoder
threads against a mutating thread, in a child interpreter so that a native crash fails this test and not the
runner, gives only canonical bytes or a typed refusal. The last test holds the package walk's breadth-first
order, which names the first unlisted file of the shallowest folder.
"""

from __future__ import annotations

import hashlib
import importlib
import json
import os
import subprocess
import sys
import sysconfig
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[4]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from conformance import rules  # noqa: E402
from recursion_core.plugin_security import loader  # noqa: E402
from recursion_core.plugin_security.errors import Refused  # noqa: E402

# The package exports a function named ``canonical`` over the submodule attribute (as test_r4_validation notes).
canonical_module = importlib.import_module("recursion_core.plugin_security.canonical")

MAX_INT = 2**53 - 1

# Run in a child interpreter: argv[1] names the form, argv[2] the seconds to run. Prints one JSON line of counts.
STRESS = r'''
import importlib, json, sys, threading, time
from conformance import rules
module = importlib.import_module("recursion_core.plugin_security.canonical")

form, seconds = sys.argv[1], float(sys.argv[2])
encode = {"canonical": module.canonical, "canonical_v0": rules.canonical_v0}[form]
MAX_INT = 2**53 - 1


def canonical_bytes(raw):
    """An oracle of its own: ASCII, no float or constant or repeated key, exact ints and text, one spelling."""
    def pairs(items):
        out = {}
        for key, item in items:
            if key in out:
                raise AssertionError("repeated key")
            out[key] = item
        return out

    def bad(text):
        raise AssertionError("float or constant " + text)

    def walk(item, depth):
        assert depth <= 32, "too deep"
        if item is None or type(item) is bool:
            return
        if type(item) is int:
            assert -MAX_INT <= item <= MAX_INT, "integer out of range"
        elif type(item) is str:
            assert item.isascii(), "non-ASCII text"
        elif type(item) is list:
            for inner in item:
                walk(inner, depth + 1)
        elif type(item) is dict:
            for key, inner in item.items():
                assert key.isascii(), "non-ASCII key"
                walk(inner, depth + 1)
        else:
            raise AssertionError(type(item).__name__)

    assert type(raw) is bytes and raw.isascii(), "not ASCII bytes"
    value = json.loads(raw.decode("ascii"), object_pairs_hook=pairs, parse_float=bad, parse_constant=bad)
    walk(value, 0)
    again = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")
    assert again == raw, "not the one spelling"


shared_list = []
shared = {"a": shared_list, "b": [{"c": shared_list}]}
versions = [["value-%d" % i for i in range(64)], [{"n": i} for i in range(64)], [], [2**53], [1.5], ["\u0080"],
            [[1, [2, [3]]]] * 16]
stop = threading.Event()


def mutate():
    index = 0
    while not stop.is_set():
        shared_list[:] = versions[index % len(versions)]
        shared["z"] = index
        shared.pop("z", None)
        index += 1


def run(counts):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        try:
            raw = encode(shared)
        except Exception as exc:
            if getattr(exc, "code", None) != "noncanonical_value":
                raise
            counts[1] += 1
            continue
        canonical_bytes(raw)
        counts[0] += 1


mutator = threading.Thread(target=mutate)
mutator.start()
counts = [[0, 0] for _ in range(4)]
failures = []


def guarded(item):
    try:
        run(item)
    except BaseException as exc:
        failures.append("%s: %s" % (type(exc).__name__, exc))


workers = [threading.Thread(target=guarded, args=(item,)) for item in counts]
for worker in workers:
    worker.start()
for worker in workers:
    worker.join()
stop.set()
mutator.join()
print(json.dumps({"canonical": sum(c[0] for c in counts), "refused": sum(c[1] for c in counts),
                  "failures": failures[:5], "gil": getattr(sys, "_is_gil_enabled", lambda: True)()}))
sys.exit(1 if failures else 0)
'''


def containers(value) -> set:
    """The ids of every list and dict reachable from ``value``."""
    found, pending = set(), [value]
    while pending:
        item = pending.pop()
        if type(item) in (list, dict) and id(item) not in found:
            found.add(id(item))
            pending.extend(item.values() if type(item) is dict else item)
        elif type(item) is tuple:
            pending.extend(item)
    return found


def forms():
    return (("canonical", canonical_module, canonical_module.canonical, Refused),
            ("canonical_v0", rules, rules.canonical_v0, rules.Refused))


class EncoderIsolationTest(unittest.TestCase):
    def live(self):
        inner = [1, "b", None, {"d": [True, False]}]
        return {"a": inner, "c": {"e": inner}, "t": (inner, [2])}

    def test_the_encoder_receives_no_container_of_the_callers(self):
        for name, module, encode, _ in forms():
            with self.subTest(form=name):
                live = self.live()
                held = containers(live)
                seen = []
                dumps = json.dumps

                def isolated(value, *args, **kwargs):
                    seen.append(containers(value) & held)
                    return dumps(value, *args, **kwargs)

                with mock.patch.object(module.json, "dumps", side_effect=isolated):
                    raw = encode(live)
                self.assertEqual(raw, b'{"a":[1,"b",null,{"d":[true,false]}],"c":{"e":[1,"b",null,{"d":[true,false]}]},'
                                      b'"t":[[1,"b",null,{"d":[true,false]}],[2]]}')
                self.assertTrue(seen)
                self.assertEqual([ids for ids in seen if ids], [])

    def test_a_change_made_while_encoding_does_not_reach_the_bytes(self):
        for name, module, encode, _ in forms():
            for change in ("\u00e9", 1.5, 2**53, object()):
                with self.subTest(form=name, change=type(change).__name__):
                    live = self.live()
                    expected = encode(self.live())
                    dumps = json.dumps

                    def changing(value, *args, **kwargs):
                        live["a"].append(change)
                        live["c"]["e"] = [change]
                        return dumps(value, *args, **kwargs)

                    with mock.patch.object(module.json, "dumps", side_effect=changing):
                        raw = encode(live)
                    self.assertEqual(raw, expected)
                    self.assertIn(change, live["a"])  # the change did happen, to the caller's value only

    def test_values_the_form_refuses_are_still_refused(self):
        for name, _, encode, refused in forms():
            for bad in ({"a": [1.5]}, {"a": ["\u00e9"]}, {1: "x"}, {"a": [2**53]}, [[[]] * 2] * 2 + [object()]):
                with self.subTest(form=name, bad=repr(bad)[:30]):
                    with self.assertRaises(refused) as caught:
                        encode(bad)
                    self.assertEqual(caught.exception.code, "noncanonical_value")
            nested = []
            for _ in range(40):
                nested = [nested]
            with self.subTest(form=name, bad="too deep"), self.assertRaises(refused):
                encode(nested)


class ConcurrentMutationTest(unittest.TestCase):
    def test_concurrent_mutation_gives_canonical_bytes_or_a_refusal(self):
        flags = ["-B"]
        if sysconfig.get_config_var("Py_GIL_DISABLED") and not getattr(sys, "_is_gil_enabled", lambda: True)():
            flags += ["-X", "gil=0"]
        env = dict(os.environ)
        env["PYTHONPATH"] = os.pathsep.join(
            part for part in (str(ROOT / "core"), str(ROOT), env.get("PYTHONPATH", "")) if part)
        for form in ("canonical", "canonical_v0"):
            with self.subTest(form=form):
                done = subprocess.run([sys.executable, *flags, "-c", STRESS, form, "2"], cwd=str(ROOT), env=env,
                                      capture_output=True, text=True, timeout=120)
                self.assertEqual(done.returncode, 0, (done.returncode, done.stdout[-2000:], done.stderr[-4000:]))
                counts = json.loads(done.stdout.strip().splitlines()[-1])
                self.assertEqual(counts["failures"], [])
                self.assertGreater(counts["canonical"], 0, counts)
                if "gil=0" in flags:
                    self.assertIs(counts["gil"], False)  # the child really ran without the GIL


class PackageWalkOrderTest(unittest.TestCase):
    def test_the_walk_names_an_unlisted_file_of_the_shallowest_folder_first(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            content = b"# listed\n"
            digest = hashlib.sha256(content).hexdigest()
            files = (("a/f.py", digest), ("b/c/f.py", digest), ("b/f.py", digest))
            for name, _ in files:
                (root / name).parent.mkdir(parents=True, exist_ok=True)
                (root / name).write_bytes(content)
            loader._verify_package(root, files)  # exactly the listed files: no refusal
            (root / "b" / "c" / "deep.py").write_bytes(b"")
            (root / "b" / "late.py").write_bytes(b"")
            (root / "a" / "z.py").write_bytes(b"")
            with self.assertRaises(Refused) as caught:
                loader._verify_package(root, files)
            self.assertEqual(caught.exception.code, "package_file_unlisted")
            self.assertIn("a/z.py", caught.exception.detail)
            (root / "a" / "z.py").unlink()
            with self.assertRaises(Refused) as caught:
                loader._verify_package(root, files)
            self.assertIn("b/late.py", caught.exception.detail)


if __name__ == "__main__":
    unittest.main()
