"""Equivalence, mutation-isolation, self-healing, and concurrency contracts for InMemoryRunRegistry."""

from __future__ import annotations

import copy
import threading
import unittest
from unittest import mock

from recursion_core.control import registry as registry_module
from recursion_core.control.registry import (
    _PLAIN_COPY_DEPTH, InMemoryRunRegistry, StaleGeneration, _copy_record,
)


def _make_record(run_id: str, idx: int = 0, *, client_key: str | None = None) -> dict:
    return {
        "run_id": run_id,
        "tenant": f"t-{idx % 3}",
        "engine": "codex",
        "state": "running",
        "cgroup": f"/cg/{run_id}",
        "started_at": 100.0 + idx,
        "stop": None,
        "start_key": (
            {"client_key": client_key, "engine": "codex", "prompt_sha256": "a" * 64}
            if client_key is not None else None
        ),
        "generation": 1,
        "cgroup_marker": f"cg-{run_id}",
        "members": [{"member_id": f"m-{idx}", "pid": 1000 + idx}],
        "stop_attestation": None,
    }


def _reference_list_page(reg: InMemoryRunRegistry, after: str | None, limit: int):
    if after is not None and after not in reg._runs:
        return False, []
    keys = sorted(reg._runs)
    start = 0 if after is None else keys.index(after) + 1
    return True, [copy.deepcopy(reg._runs[k]) for k in keys[start:start + limit + 1]]


class RegistryIndexAndCopyContractTests(unittest.TestCase):
    def test_list_and_list_page_match_oracle_across_out_of_order_mutations(self) -> None:
        initial = [_make_record(rid, i, client_key=f"ck-{rid}")
                   for i, rid in enumerate(["run-10", "run-2", "run-z", "run-a"])]
        reg = InMemoryRunRegistry(initial)
        # Interleave monotonic and non-monotonic inserts, updates, joins, and reaps.
        for i, rid in enumerate(["run-m", "run-0", "run-zz", "run-1", "run-9", "run-3"], start=10):
            rec = _make_record(rid, i, client_key=f"ck-{rid}")
            rec.pop("generation")
            reg.put(rec)
        snap = reg.get("run-2")
        assert snap is not None
        snap["engine"] = "other"
        reg.compare_and_swap("run-2", snap["generation"], snap)
        reg.join_member("run-2", reg.get("run-2")["generation"], "m-extra", 9999)
        reg.reap_orphans(lambda pid: pid != 9999)

        expected_list = [copy.deepcopy(reg._runs[k]) for k in sorted(reg._runs)]
        self.assertEqual(reg.list(), expected_list)
        all_ids = sorted(reg._runs)
        for limit in (1, 2, 3, len(all_ids), len(all_ids) + 5):
            for after in [None, "run-missing", *all_ids]:
                with self.subTest(limit=limit, after=after):
                    self.assertEqual(
                        reg.list_page(after, limit),
                        _reference_list_page(reg, after, limit),
                    )

    def test_mutation_isolation_on_all_read_and_write_paths(self) -> None:
        base = _make_record("run-iso", 1, client_key="ck-iso")
        base["nested"] = {"level1": [{"level2": {"tags": ["a", "b"]}}]}
        reg = InMemoryRunRegistry([base])
        base["members"].append({"member_id": "mut-init", "pid": 1})
        base["nested"]["level1"][0]["level2"]["tags"].append("mut-init")

        for label, rec in (
            ("get", reg.get("run-iso")),
            ("list", reg.list()[0]),
            ("list_page", reg.list_page(None, 5)[1][0]),
            ("find_start", reg.find_start("t-1", "ck-iso")),
        ):
            assert rec is not None
            rec["state"] = "corrupted"
            rec["start_key"]["engine"] = "corrupted"
            rec["members"][0]["pid"] = -1
            rec["members"].append({"member_id": "bad", "pid": 2})
            rec["nested"]["level1"][0]["level2"]["tags"].append(label)

        joined = reg.join_member("run-iso", 1, "m-2", 2002)
        joined["members"].clear()
        joined["nested"]["level1"].clear()

        fresh = reg.get("run-iso")
        assert fresh is not None
        self.assertEqual(fresh["state"], "running")
        self.assertEqual(fresh["start_key"]["engine"], "codex")
        self.assertEqual(fresh["members"], [{"member_id": "m-1", "pid": 1001}, {"member_id": "m-2", "pid": 2002}])
        self.assertEqual(fresh["nested"]["level1"][0]["level2"]["tags"], ["a", "b"])

    def test_copy_record_fallback_preserves_dag_cycles_subclasses_and_depth(self) -> None:
        class MyInt(int):
            pass

        class MyStr(str):
            pass

        class CustomObj:
            def __init__(self, v: int) -> None:
                self.v = v

            def __eq__(self, other) -> bool:
                return isinstance(other, CustomObj) and self.v == other.v

        shared_list: list = [1, {"k": "v"}]
        shared_dict = {"x": 7}
        cyclic: dict = {"run_id": "cyc"}
        cyclic["self"] = cyclic
        deep: object = {"leaf": 1}
        for _ in range(_PLAIN_COPY_DEPTH + 4):
            deep = {"child": deep}

        samples = [
            {"a": shared_list, "b": shared_list},
            {"a": shared_dict, "b": shared_dict},
            {"members": [shared_dict, shared_dict]},
            {"k": MyInt(5), "s": MyStr("hi"), "t": (1, [2]), "obj": CustomObj(9)},
            {MyStr("k"): 1},
            deep,
        ]
        for sample in samples:
            copied = _copy_record(sample)
            self.assertEqual(copied, copy.deepcopy(sample))
            self.assertIsNot(copied, sample)
        dag_copy = _copy_record({"a": shared_dict, "b": shared_dict})
        self.assertIs(dag_copy["a"], dag_copy["b"])
        self.assertIsNot(dag_copy["a"], shared_dict)
        mem_dag = _copy_record({"members": [shared_dict, shared_dict]})
        self.assertIs(mem_dag["members"][0], mem_dag["members"][1])
        self.assertIsNot(mem_dag["members"][0], shared_dict)
        cyc_copy = _copy_record(cyclic)
        self.assertIs(cyc_copy["self"], cyc_copy)
        self.assertIsNot(cyc_copy, cyclic)

    def test_direct_runs_mutation_and_subclass_cursor_self_heal(self) -> None:
        reg = InMemoryRunRegistry([_make_record(f"run-{i}", i) for i in range(5)])
        self.assertEqual([r["run_id"] for r in reg.list_page(None, 5)[1]], [f"run-{i}" for i in range(5)])

        # Direct deletion without _store triggers length mismatch rebuild.
        del reg._runs["run-2"]
        self.assertEqual(reg.list_page("run-1", 5), _reference_list_page(reg, "run-1", 5))

        # Direct key replacement keeping length identical with stale key outside page window.
        reg_swap = InMemoryRunRegistry([_make_record(k, i) for i, k in enumerate(["a", "b", "c", "d", "e"])])
        self.assertEqual([r["run_id"] for r in reg_swap.list()], ["a", "b", "c", "d", "e"])
        del reg_swap._runs["a"]
        reg_swap._runs["c2"] = _make_record("c2", 99)
        self.assertEqual(reg_swap.list_page("b", 1), _reference_list_page(reg_swap, "b", 1))
        self.assertEqual([r["run_id"] for r in reg_swap.list_page("b", 1)[1]], ["c", "c2"])

        # Direct delete + direct add followed by put of the deleted id must not duplicate or drop ids.
        reg_dup = InMemoryRunRegistry([_make_record(k, i) for i, k in enumerate(["a", "b", "c", "d", "e"])])
        reg_dup.list()
        del reg_dup._runs["a"]
        reg_dup._runs["z"] = _make_record("z", 99)
        rec_a = _make_record("a", 0)
        rec_a["generation"] = 0
        reg_dup.put(rec_a)
        self.assertEqual([r["run_id"] for r in reg_dup.list()], ["a", "b", "c", "d", "e", "z"])

        # Direct dict mutators (pop, update, setdefault, |=, clear) and plain-dict replacement rebuild cleanly.
        reg_mut = InMemoryRunRegistry([_make_record(k, i) for i, k in enumerate(["a", "b", "c"])])
        reg_mut.list()
        reg_mut._runs.pop("a")
        reg_mut._runs.update({"a2": _make_record("a2", 10)})
        reg_mut._runs.setdefault("b2", _make_record("b2", 11))
        reg_mut._runs |= {"d": _make_record("d", 12)}
        self.assertEqual(reg_mut.list_page("a2", 2), _reference_list_page(reg_mut, "a2", 2))
        self.assertEqual([r["run_id"] for r in reg_mut.list()], ["a2", "b", "b2", "c", "d"])
        reg_mut._runs.clear()
        self.assertEqual(reg_mut.list(), [])
        reg_mut._runs = {"x": _make_record("x", 1), "y": _make_record("y", 2)}
        self.assertEqual([r["run_id"] for r in reg_mut.list()], ["x", "y"])
        self.assertEqual(reg_mut.list_page("x", 2), _reference_list_page(reg_mut, "x", 2))

        # Subclass str cursor uses exact equality fallback.
        class StrSub(str):
            pass

        self.assertEqual(reg.list_page(StrSub("run-1"), 2), _reference_list_page(reg, "run-1", 2))

    def test_patched_deepcopy_honored_consistently_and_keyerror_not_double_called(self) -> None:
        base = _make_record("run-hook", 1, client_key="ck-hook")
        with mock.patch.object(registry_module.copy, "deepcopy", wraps=copy.deepcopy) as deep:
            reg = InMemoryRunRegistry([base])
            self.assertEqual(deep.call_count, 1)
            # Plain reads on pre-existing fast paths keep bypassing copy.deepcopy.
            self.assertIsNotNone(reg.get("run-hook"))
            self.assertEqual(len(reg.list()), 1)
            self.assertIsNotNone(reg.find_start("t-1", "ck-hook"))
            self.assertEqual(deep.call_count, 1)
            # All four paths upgraded from copy.deepcopy honor a patched deepcopy hook.
            for op in (
                lambda: reg.list_page(None, 2),
                lambda: reg.join_member("run-hook", 1, "m-2", 2002),
                lambda: reg.reap_orphans(lambda pid: pid != 2002),
            ):
                before = deep.call_count
                op()
                self.assertGreater(deep.call_count, before)

        # A KeyError raised inside copy.deepcopy or __deepcopy__ must propagate once, never re-invoked.
        calls = 0

        def boom_deepcopy(_obj):
            nonlocal calls
            calls += 1
            raise KeyError("from-copier")

        with mock.patch.object(registry_module.copy, "deepcopy", side_effect=boom_deepcopy):
            calls = 0
            with self.assertRaises(KeyError) as exc_page:
                reg.list_page(None, 2)
            self.assertEqual(exc_page.exception.args, ("from-copier",))
            self.assertEqual(calls, 1)

        class _BoomObj:
            def __init__(self) -> None:
                self.calls = 0

            def __deepcopy__(self, _memo):
                self.calls += 1
                raise KeyError("from-dunder")

        boom = _BoomObj()
        reg_custom = InMemoryRunRegistry([_make_record("run-c", 1)])
        reg_custom._runs["run-c"]["custom"] = boom
        with self.assertRaises(KeyError) as exc_list:
            reg_custom.list()
        self.assertEqual(exc_list.exception.args, ("from-dunder",))
        self.assertEqual(boom.calls, 1)
        with self.assertRaises(KeyError) as exc_dunder:
            reg_custom.list_page(None, 2)
        self.assertEqual(exc_dunder.exception.args, ("from-dunder",))
        self.assertEqual(boom.calls, 2)

    def test_concurrent_freethreaded_reads_pages_and_writes(self) -> None:
        reg = InMemoryRunRegistry([_make_record(f"seed-{i:03d}", i) for i in range(40)])
        barrier = threading.Barrier(8)
        errors: list[BaseException] = []

        def writer(tid: int) -> None:
            barrier.wait(timeout=10)
            try:
                for step in range(40):
                    rid = f"w{tid}-run-{step:03d}"
                    rec = _make_record(rid, step, client_key=f"ck-{rid}")
                    rec.pop("generation")
                    stored = reg.put(rec)
                    stored["engine"] = "mutated-by-caller"
                    try:
                        reg.join_member(rid, stored["generation"], f"m-joined-{step}", 5000 + step)
                    except StaleGeneration:
                        pass
            except BaseException as exc:
                errors.append(exc)

        def reader(tid: int) -> None:
            barrier.wait(timeout=10)
            try:
                for _ in range(50):
                    known, page = reg.list_page("seed-010", 15)
                    self.assertTrue(known)
                    ids = [r["run_id"] for r in page]
                    self.assertEqual(ids, sorted(ids))
                    self.assertLessEqual(len(ids), 16)
                    for item in page:
                        self.assertEqual(item["engine"], "codex")
                        item["members"].clear()
                    snap = reg.get(f"seed-{tid:03d}")
                    self.assertIsNotNone(snap)
            except BaseException as exc:
                errors.append(exc)

        threads = [threading.Thread(target=writer, args=(i,)) for i in range(4)]
        threads += [threading.Thread(target=reader, args=(i,)) for i in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=30)
            self.assertFalse(t.is_alive())
        self.assertEqual(errors, [])
        self.assertEqual(len(reg.list()), 40 + 160)

    def test_contracts_are_non_vacuous_under_fault_injection(self) -> None:
        rec = _make_record("run-1", 1, client_key="ck-1")
        shallow = dict(rec)
        shallow["members"].append({"member_id": "leak", "pid": 9})
        self.assertEqual(len(rec["members"]), 2)
        orig = _make_record("run-1", 1, client_key="ck-1")
        isolated = _copy_record(orig)
        isolated["members"].append({"member_id": "no-leak", "pid": 9})
        self.assertEqual(len(orig["members"]), 1)


if __name__ == "__main__":
    unittest.main()
