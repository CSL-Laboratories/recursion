"""Offline bundle contracts, including AT-W32D-07 and AT-W32D-08."""

import base64, hashlib, json, os, socket, subprocess, sys
import contextvars, tempfile, threading, unittest
from contextlib import contextmanager
from concurrent.futures import ThreadPoolExecutor
from functools import cache
from pathlib import Path
from unittest import mock

from recursion_core.events import compliance_export as export, hooks
from recursion_core.plugin_security import _native_dispatch, signing
from recursion_core.plugin_security.canonical import canonical

_LINES, _SEAL, _ITE = "attestations.intoto.jsonl", "scai_seal.json", "ite5_envelope.dsse.json"
_ROOT, _ART50 = "trusted_root.json", "eu_art50_manifest.json"
_MANIFEST, _SIGSTORE = "MANIFEST.json", "provenance.sigstore.json"
_MISMATCH, _EGRESS = export.E_COMPLIANCE_SEAL_MISMATCH, export.E_COMPLIANCE_NETWORK_EGRESS


def _sha(raw):
    return hashlib.sha256(raw).hexdigest()


def _verify(folder, **kwargs):
    if "allow_unsigned" not in kwargs and "key_registry" not in kwargs:
        kwargs["allow_unsigned"] = not export._signing_available()
    return export.verify_bundle(folder, **kwargs)


@contextmanager
def _dispatch(digest=None):
    real = _native_dispatch.impl
    resolve = mock.Mock(return_value=digest, side_effect=None if digest else _native_dispatch.NativeDispatchError("E_NATIVE_REQUIRED"))
    with mock.patch.object(_native_dispatch, "impl", lambda n: resolve(n) if n == "blake3_hash" else real(n)):
        yield resolve
        resolve.assert_called_with("blake3_hash")


def _read(folder, name):
    return json.loads((folder / name).read_bytes())


def _record(data):
    return export._metadata({_LINES: data})[_LINES]


def _replace(folder, name, raw):
    # Keep the outer hashes valid to exercise the independent checks.
    (folder / name).write_bytes(raw)
    manifest = _read(folder, _MANIFEST)
    manifest["files"][name] = _record(raw)
    manifest["trusted_root_sha256"] = _sha((folder / _ROOT).read_bytes())
    (folder / _MANIFEST).write_bytes(canonical(manifest))


def _signers(*names):
    if not export._signing_available():
        return [(p, None) for p in names], None
    cls, serialization = signing.signing_backend()
    signers = [(p, cls.generate()) for p in names]
    registry = {p: key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()
                for p, key in signers}
    return signers, registry


class _ComplianceCase(unittest.TestCase):
    def refusal(self, code, function, *args, **kwargs):
        with self.assertRaises(export.ComplianceExportError) as caught:
            function(*args, **kwargs)
        self.assertEqual((caught.exception.code, bool(caught.exception.detail)), (code, True))

    def socket_sentinels(self, names):
        return {n: self.enterContext(mock.patch.object(socket, n, side_effect=AssertionError)) for n in names}


class ComplianceFramingTests(_ComplianceCase):
    def test_strict_framing_duplicate_keys_and_padding(self):
        row = {"payloadType": "application/vnd.in-toto+json", "payload": "e30=", "signatures": []}
        raw = canonical(row)
        invalid = [raw + b"\r\n", raw + b"\r" + raw + b"\n", raw + b"\0\n", raw + b"\n\n"]
        for payload in ("e31=", "e30==", "e3!=", "AA==", "a", "e3\0="):
            invalid.append(canonical(dict(row, payload=payload)) + b"\n")
        for key, size in (("agent:a", 64), ("other key", 3), ("k\0", 64)):
            sig = {"keyid": key, "sig": base64.b64encode(bytes(size)).decode("ascii")}
            invalid.append(canonical(dict(row, signatures=[sig] * (1 if "\0" in key else 2))) + b"\n")
        for line in invalid:
            with self.assertRaisesRegex(export.ComplianceExportError, _MISMATCH), export._checked_format():
                export._seal(line)

    def test_seal_cache_is_bound_to_content_and_returns_private_copies(self):
        row = export._line({"seq": 1}, "test")
        expected = export._seal(row)
        export._seal(row)["line_count"] = 999
        self.assertEqual(export._seal(row), expected)
        self.assertNotEqual(export._seal(export._line({"seq": 2}, "test")), expected)
        self.assertRaises(export.ComplianceExportError, export._seal, row[:-1] + b"\r")
        self.assertRaises(export.ComplianceExportError, export._seal, export._line({"seq": "a\0b"}, "test"))

    def test_event_errors_do_not_disclose_input(self):
        marker = "private-person@example.invalid"
        def broken():
            yield {"token": marker}
            raise RuntimeError(marker)

        for events in (broken(), [{marker: float("nan")}], [{"token": object()}]):
            with self.assertRaises(export.ComplianceExportError) as caught:
                export._event_data(events, "run")
            self.assertNotIn(marker, repr(caught.exception))
            self.assertTrue(caught.exception.__cause__ is None and caught.exception.__suppress_context__)

    def test_all_socket_apis_stay_blocked_across_overlaps(self):
        apis = "socket create_connection getaddrinfo gethostbyname gethostbyname_ex gethostbyaddr getfqdn getnameinfo socketpair".split()
        barrier = threading.Barrier(8, timeout=30)

        def worker(i):
            with export._offline_egress_guard():
                barrier.wait()
                for name in apis:
                    self.refusal(_EGRESS, getattr(socket, name))

        originals = self.socket_sentinels(apis)
        with ThreadPoolExecutor(8) as pool:
            list(pool.map(worker, range(64)))
        for name, original in originals.items():
            self.assertIs(getattr(socket, name), original)
            original.assert_not_called()


class ComplianceExportTest(_ComplianceCase):
    def setUp(self):
        self.out = Path(self.enterContext(tempfile.TemporaryDirectory()))

    def test_verify_only_requires_explicit_unpinned_opt_in(self):
        self.enterContext(mock.patch.multiple(signing, backend_available=mock.Mock(return_value=True),
                                             signing_backend=mock.Mock(side_effect=export.Refused("signing_backend_unavailable"))))
        folder = export.export_bundle("local", self.out)
        for args in ({}, {"allow_unsigned": True, "key_registry": {}}, {"allow_unsigned": 1}):
            self.assertRaisesRegex(export.ComplianceExportError, _MISMATCH + ": unsigned DSSE", export.verify_bundle, folder, **args)
        report = export.verify_bundle(folder, allow_unsigned=True)
        self.assertTrue(report["deferred"] and not report["ed25519_verified"] and report["skip_reason"])
        with self.assertRaisesRegex(export.ComplianceExportError, _MISMATCH + ": unsigned DSSE"):
            export._verify_dsse(_read(folder, _ITE), export._read_root(_read(folder, _ROOT)), None, True,
                                ci=True, allow_unsigned=True)

    def test_event_digest_matches_snapshot_during_mutation(self):
        event = {"items": [1]}
        with ThreadPoolExecutor(1) as pool:
            def mutate(raw):
                pool.submit(event["items"].append, 2).result()
                return _sha(raw)
            with mock.patch.object(export, "_sha", mutate):
                body = json.loads(base64.b64decode(json.loads(export._line(event, "test"))["payload"]))
        self.assertNotEqual(body["predicate"], event)
        self.assertEqual(body["subject"][0]["digest"]["sha256"], _sha(export._compact(body["predicate"])))

    def test_child_thread_scopes_expire_on_reuse(self):
        start, original = threading.Thread.start, socket.socket
        with ThreadPoolExecutor(1) as pool, mock.patch.object(socket, "getfqdn", return_value="local"):
            with export._offline_egress_guard():
                self.assertTrue(issubclass(socket.socket, original))
                for run in (contextvars.Context().run, contextvars.copy_context().run):
                    pool.submit(run, self.refusal, _EGRESS, socket.getfqdn).result(10)
                captured = contextvars.copy_context()
            self.assertIs(threading.Thread.start, start)
            with export._offline_egress_guard():
                self.assertEqual(pool.submit(captured.run, socket.getfqdn).result(10), "local")
                self.assertEqual(pool.submit(socket.getfqdn).result(10), "local")

    def test_intoto_line_deletion_and_truncation(self):
        # AT-W32D-07. Exercise the manifest and then the ordered SCAI seal.
        folder = export.export_bundle("multi", self.out, events=[{"seq": n} for n in range(5)])
        self.assertEqual(_verify(folder)["line_count"], 5)
        lines = (folder / _LINES).read_bytes().splitlines(keepends=True)
        digests = [_sha(line) for line in lines]
        summary = dict(first_digest=digests[0], last_digest=digests[-1], line_count=5)
        expected = dict(summary, predicateType="https://in-toto.io/attestation/scai/attribute-report/v0.3",
                        seal=_sha(canonical(dict(summary, ordered_line_digests=digests))))
        self.assertEqual(_read(folder, _SEAL), expected)
        changed = bytearray(lines[2])
        changed[20] = ord("A") if changed[20] != ord("A") else ord("B")
        variants = {"delete": lines[:2] + lines[3:], "truncate": lines[:-1] + [lines[-1][:-7]],
                    "reorder": [lines[0], lines[2], lines[1], *lines[3:]],
                    "modify": [*lines[:2], changed, *lines[3:]]}
        original = (folder / _MANIFEST).read_bytes()
        for label, parts in variants.items():
            with self.subTest(label=label):
                (folder / _MANIFEST).write_bytes(original)
                (folder / _LINES).write_bytes(b"".join(parts))
                self.refusal(_MISMATCH, _verify, folder)
                _replace(folder, _LINES, b"".join(parts))
                self.refusal(_MISMATCH, _verify, folder)

    def test_zero_outbound_packets(self):
        # AT-W32D-08. No real socket call, even on the deliberate failure paths.
        calls = {"socket": (), "create_connection": (("offline.invalid", 443),), "getaddrinfo": ("offline.invalid", 443)}
        sentinels = self.socket_sentinels(calls)
        folder = export.export_bundle("offline", self.out)
        self.assertTrue(_verify(folder)["ok"])
        for name, args in calls.items():
            def attempt():
                getattr(socket, name)(*args)
            with self.subTest(name=name):
                self.refusal(_EGRESS, export.export_bundle, "fail", self.out, export_hook=attempt)
                self.refusal(_EGRESS, _verify, folder, verify_hook=attempt)
                self.assertIs(getattr(socket, name), sentinels[name])
                sentinels[name].assert_not_called()
        self.assertEqual(list(self.out.iterdir()), [folder])

    def test_hook_guards_event_and_ledger_generators(self):
        def rows(attempt):
            self.assertIs(export._is_guarded(), True)
            attempt()
            yield {"seq": 1}

        s1, s2 = socket.socketpair()
        with s1, s2:
            for source in ("events", "ledger"):
                for operation, attempt in (("create", lambda: socket.socket().close()), ("send", lambda: s1.send(b"x"))):
                    with self.subTest(source=source, operation=operation):
                        self.refusal(_EGRESS, hooks.export_compliance_bundle, "offline", self.out, **{source: rows(attempt)})
            s2.setblocking(False)
            self.assertRaises(BlockingIOError, s2.recv, 1)
        self.assertFalse(export._is_guarded())
        self.assertEqual(list(self.out.iterdir()), [])

    def test_connected_socket_blocked_and_restored(self):
        s1, s2 = socket.socketpair()
        with s1, s2:
            s2.setblocking(False)
            with export._offline_egress_guard():
                self.refusal(_EGRESS, s1.send, b"x")
                self.refusal(_EGRESS, s1.sendall, b"x")
                self.assertRaises(BlockingIOError, s2.recv, 1)
            s2.settimeout(5)
            self.assertEqual(s1.send(b"a"), 1)
            self.assertEqual(s2.recv(1), b"a")
            s1.sendall(b"b")
            self.assertEqual(s2.recv(1), b"b")

    def test_connected_socket_stays_blocked_until_last_guard_exits(self):
        real = socket.socket
        before = vars(real).copy()
        barrier = threading.Barrier(2, timeout=10)

        def first_guard():
            with export._offline_egress_guard():
                barrier.wait()
                barrier.wait()

        s1, s2 = socket.socketpair()
        with s1, s2, ThreadPoolExecutor(1) as pool:
            first = pool.submit(first_guard)
            barrier.wait()
            with export._offline_egress_guard():
                barrier.wait()
                first.result(10)
                self.refusal(_EGRESS, s1.send, b"x")
                self.refusal(_EGRESS, s1.sendall, b"x")
                s2.setblocking(False)
                self.assertRaises(BlockingIOError, s2.recv, 1)
            self.assertIs(socket.socket, real)
            for name in export._SOCKET_METHODS:
                self.assertIs(vars(real).get(name, export._MISSING), before.get(name, export._MISSING))
            self.assertIsNone(export._saved_methods)
            s2.settimeout(5)
            s1.sendall(b"y")
            self.assertEqual(s2.recv(1), b"y")

    def test_overlapping_guards_restore_only_after_last_exit(self):
        before = {name: getattr(socket, name) for name in export._SOCKET_APIS}
        barrier = threading.Barrier(16, timeout=30)

        def guarded():
            barrier.wait()
            self.refusal(_EGRESS, socket.socket)
            self.refusal(_EGRESS, before["socket"])
            barrier.wait()

        def worker(i):
            for _ in range(2):
                with export._offline_egress_guard():
                    barrier.wait()
                self.assertIsNot(socket.socket, before["socket"])
                socket.socket().close()
                self.assertTrue(socket.getaddrinfo("127.0.0.1", 0))
                barrier.wait()

        with ThreadPoolExecutor(15) as pool:
            workers = pool.map(worker, range(15))
            folder = export.export_bundle("overlap", self.out, export_hook=guarded)
            self.assertTrue(_verify(folder, verify_hook=guarded, max_ms_per_10k=1e9)["ok"])
            list(workers)
        self.assertTrue(all(getattr(socket, name) is original for name, original in before.items()))

    def test_hooks_are_lazy(self):
        code = """import sys
from recursion_core.events import hooks
assert not {"recursion_core.events.compliance_export", "cryptography"}.intersection(sys.modules)
assert hooks.__all__ == sorted(hooks.__all__) and 'export_compliance_bundle' in hooks.__all__"""
        env = dict(os.environ, PYTHONPATH=str(Path(__file__).resolve().parents[3]))
        subprocess.run([sys.executable, "-B", "-X", "utf8", "-c", code], env=env, check=True, timeout=60)
        for kwargs in ({}, {"events": []}, {"ledger": iter(())}):
            self.refusal(_MISMATCH, hooks.export_compliance_bundle, "real-run-7", self.out, **kwargs)
        folder = hooks.export_compliance_bundle("lazy", self.out, events=[{"seq": 1}])
        self.assertEqual(_verify(folder)["line_count"], 1)
        frame = _read(folder, _LINES)
        ledger = mock.Mock(log_path=self.out / "ledger.jsonl")
        rows = [{"kind": "header", "dsse": frame}, {"kind": "entry", "dsse": None},
                {"kind": "entry", "dsse": frame}]
        ledger.log_path.write_bytes(b"".join(canonical(row) + b"\n" for row in rows))
        replay = hooks.export_compliance_bundle("from-ledger", self.out, ledger=ledger)
        self.assertEqual(_verify(replay)["line_count"], 1)
        self.assertEqual(_read(replay, _LINES), frame)

    def test_atomic_cleanup(self):
        def damage():
            stage, = self.out.iterdir()
            self.assertEqual(len(list(stage.iterdir())), 7)
            (stage / _SEAL).write_bytes(b"{}")

        self.refusal(_MISMATCH, export.export_bundle, "reject", self.out, export_hook=damage)
        self.assertEqual(list(self.out.iterdir()), [])
        with mock.patch.object(export.os, "rename", side_effect=OSError("rename failed")):
            self.assertRaises(OSError, export.export_bundle, "fail", self.out)
        self.assertEqual(list(self.out.iterdir()), [])
        self.refusal(_MISMATCH, export.export_bundle, "../escape", self.out)
        folder = export.export_bundle("same", self.out)
        self.refusal(_MISMATCH, export.export_bundle, "same", self.out)
        self.assertTrue(_verify(folder)["ok"])
        self.assertEqual(list(self.out.iterdir()), [folder])

    def test_linked_directories_files_and_dangling_targets(self):
        folder, alias = export.export_bundle("valid", self.out), self.out / "alias"
        try:
            alias.symlink_to(folder, target_is_directory=True)
        except OSError as error:
            if getattr(error, "winerror", None) == 1314:
                self.skipTest("Windows requires permission to create symbolic links")
            raise
        self.refusal(_MISMATCH, _verify, alias)
        self.refusal(_MISMATCH, export.export_bundle, "linked", alias)
        (self.out / "compliance-dangling").symlink_to(self.out / "absent", target_is_directory=True)
        self.refusal(_MISMATCH, export.export_bundle, "dangling", self.out)
        original = (folder / _LINES).rename(self.out / "copy")
        (folder / _LINES).symlink_to(original)
        self.refusal(_MISMATCH, _verify, folder)

    def test_rename_race_preserves_winner_and_cleans_stage(self):
        for i, failure in enumerate((FileExistsError(), OSError("target occupied"))):
            def race(stage, target):
                target.mkdir()
                raise failure
            with mock.patch.object(export.os, "rename", side_effect=race):
                self.refusal(_MISMATCH, export.export_bundle, str(i), self.out)
            self.assertTrue((self.out / f"compliance-{i}").is_dir())
            self.assertFalse(list(self.out.glob(".compliance-*")))

    def test_concurrent_export_and_verify(self):
        barrier = threading.Barrier(8, timeout=30)
        def work(i):
            folder = export.export_bundle(f"run-{i}", self.out, events=[i], export_hook=barrier.wait)
            barrier.wait()
            return _verify(folder, max_ms_per_10k=5000.0)["run_id"]

        with ThreadPoolExecutor(8) as pool:
            self.assertEqual(list(pool.map(work, range(16))), [f"run-{i}" for i in range(16)])
        self.assertFalse(list(self.out.glob(".compliance-*")))

    def test_principal_threshold_and_optional_human(self):
        pairs, registry = _signers("agent:alpha", "host:beta", "human:case-1")
        a, b, human = pairs
        for invalid in ([a], [a, b, human], [a, (a[0], b[1])], [a, human], [a, ("user:alpha", b[1])],
                        [a, ("host:Upper", b[1])], [a, ("agent:" + "x" * 65, b[1])]):
            self.refusal(_MISMATCH, export.export_bundle, "bad", self.out, signers=invalid)
        self.refusal(_MISMATCH, export.export_bundle, "bad", self.out, signers=[a, b], human_cosigner=b)
        same = {name: "12" * 32 for name, _ in (a, b)} if registry is None else None
        self.refusal(_MISMATCH, export.export_bundle, "repeat", self.out, signers=[a, (b[0], a[1])], key_registry=same)
        folder = export.export_bundle("cosigned", self.out, signers=[a, b], human_cosigner=human, key_registry=registry)
        self.assertEqual(_verify(folder)["principals"], [p for p, _ in pairs])
        doc = _read(folder, _ITE)
        doc["signatures"][1]["keyid"] = a[0]
        _replace(folder, _ITE, canonical(doc))
        self.refusal(_MISMATCH, _verify, folder)

    def test_layout_sigstore_and_art50(self):
        folder = export.export_bundle("art50", self.out, events=[{"seq": 1}])
        manifest = _read(folder, _MANIFEST)
        expected = {_SIGSTORE, _ROOT, _LINES, _ITE, _SEAL, _ART50}
        self.assertEqual({p.name for p in folder.iterdir()}, expected | {_MANIFEST})
        self.assertEqual(set(manifest["files"]), expected)
        self.assertEqual(canonical(manifest), (folder / _MANIFEST).read_bytes())
        self.assertEqual(manifest["trusted_root_sha256"], _sha((folder / _ROOT).read_bytes()))
        for name, record in manifest["files"].items():
            data = (folder / name).read_bytes()
            self.assertEqual((record["size_bytes"], record["sha256"]), (len(data), _sha(data)))
            self.assertRegex(record["blake3"], r"^[0-9a-f]{64}$")
        bundle = _read(folder, _SIGSTORE)
        self.assertEqual(bundle["mediaType"], "application/vnd.dev.sigstore.bundle.v0.3+json")
        material = bundle["verificationMaterial"]
        self.assertIn(manifest["trusted_root_sha256"], material["publicKey"]["hint"])
        self.assertEqual((material["tlogEntries"], material["timestampVerificationData"]["rfc3161Timestamps"]), ([], []))
        self.assertEqual(bundle["dsseEnvelope"], _read(folder, _ITE))
        art = _read(folder, _ART50)
        self.assertEqual((art["annex_iii"]["deferred_until"], art["regulation"]), ("2027-12-02", "(EU) 2026/1744"))
        for name, bad in ((_SIGSTORE, dict(bundle, mediaType="wrong")),
                          (_SIGSTORE, dict(bundle, verificationMaterial=dict(material, tlogEntries=[{}]))),
                          (_ART50, dict(art, annex_iii={"deferred_until": "changed"}))):
            prior = (folder / name).read_bytes()
            _replace(folder, name, canonical(bad))
            self.refusal(_MISMATCH, _verify, folder)
            _replace(folder, name, prior)
        (folder / "extra").write_bytes(b"")
        self.refusal(_MISMATCH, _verify, folder)


    def assert_unverified_refused(self, folder, registry):
        for kwargs in ({}, {"allow_unsigned": False}, {"key_registry": registry},
                       {"key_registry": registry, "allow_unsigned": True}, {"allow_unsigned": 1}):
            with self.subTest(options=kwargs):
                self.refusal(_MISMATCH, export.verify_bundle, folder, **kwargs)

    def test_stdlib_refuses_forged_evidence_even_with_matching_pins(self):
        self.enterContext(mock.patch.object(signing, "backend_available", return_value=False))
        registry = {"agent:local": "12" * 32, "host:local": "34" * 32}
        folder = export.export_bundle("forged", self.out, events=[{"seq": 1}], key_registry=registry)
        doc = _read(folder, _ITE)
        body = json.loads(base64.b64decode(doc["payload"]))
        # Change the event and rebuild all the public evidence without any private keys.
        lines = export._line({"seq": 2}, "forged")
        seal = export._seal(lines)
        _replace(folder, _LINES, lines)
        _replace(folder, _SEAL, canonical(seal))
        body["subject"][0]["digest"]["sha256"] = _sha(lines)
        body["predicate"]["lines_blake3"] = _record(lines)["blake3"]
        body["predicate"]["attributes"][0]["target"] = seal
        for status, size in (("deferred", 0), ("signed", 64)):
            with self.subTest(status=status):
                body["predicate"]["ed25519"] = status
                doc["payload"] = export._b64(canonical(body))
                for signature in doc["signatures"]:
                    signature["sig"] = export._b64(bytes(size))
                _replace(folder, _ITE, canonical(doc))
                _replace(folder, _SIGSTORE, canonical(dict(_read(folder, _SIGSTORE), dsseEnvelope=doc)))
                self.assert_unverified_refused(folder, registry)
                report = export.verify_bundle(folder, allow_unsigned=True)
                self.assertFalse(report["ed25519_verified"])
                self.assertEqual(report["deferred"], status == "deferred")

    def test_backend_absent_deterministic_and_structurally_checked(self):
        with mock.patch.object(signing, "backend_available", return_value=False):
            out, other = (export.export_bundle("deferred", p, events=[{"event": "test"}]) for p in (self.out, self.out / "copy"))
            for path in out.iterdir():
                self.assertEqual(path.read_bytes(), (other / path.name).read_bytes())
            self.assert_unverified_refused(out, {"agent:local": "12" * 32, "host:local": "34" * 32})
            result = _verify(out)
            self.assertFalse(result["ed25519_verified"])
            self.assertIn("cryptography", result["skip_reason"])
            doc = _read(out, _ITE)
            self.assertEqual([sig["sig"] for sig in doc["signatures"]], ["", ""])
            statement = json.loads(base64.b64decode(doc["payload"]))
            self.assertEqual(statement["predicate"]["ed25519"], "deferred")
            self.assertEqual(statement["predicate"]["attributes"][0]["target"], _read(out, _SEAL))
            statement["predicate"]["run_id"] = "different"
            doc["payload"] = base64.b64encode(canonical(statement)).decode("ascii")
            _replace(out, _ITE, canonical(doc))
            _replace(out, _SIGSTORE, canonical(dict(_read(out, _SIGSTORE), dsseEnvelope=doc)))
            self.refusal(_MISMATCH, _verify, out)
        with mock.patch.object(signing, "backend_available", return_value=True):
            self.refusal(_MISMATCH, export.verify_bundle, other)

    def test_ed25519_threshold_and_bad_signature(self):
        if not export._signing_available():
            self.skipTest("real Ed25519 signatures require the signing backend")
        pairs, registry = _signers("agent:a", "host:b")
        folder = export.export_bundle("signed", self.out, signers=pairs, key_registry=registry, trusted_root={"keys": registry})
        result = _verify(folder, key_registry=registry)
        self.assertTrue(result["ed25519_verified"] and result["skip_reason"] is None)
        self.refusal(_MISMATCH, _verify, folder, key_registry={"agent:a": registry["host:b"]})
        doc = _read(folder, _ITE)
        pt, body = b"application/vnd.in-toto+json", base64.b64decode(doc["payload"])
        pae = b" ".join((b"DSSEv1", str(len(pt)).encode(), pt, str(len(body)).encode(), body))
        self.assertEqual(len(doc["signatures"]), 2)
        for sig in doc["signatures"]:
            raw = base64.b64decode(sig["sig"])
            self.assertTrue(signing.verify(registry[sig["keyid"]], raw.hex(), pae))
        with mock.patch.object(signing, "backend_available", return_value=False):
            self.assert_unverified_refused(folder, registry)
            self.assertTrue(_verify(folder)["skip_reason"])
        doc["signatures"][1]["sig"] = base64.b64encode(bytes([raw[0] ^ 1]) + raw[1:]).decode("ascii")
        _replace(folder, _ITE, canonical(doc))
        _replace(folder, _SIGSTORE, canonical(dict(_read(folder, _SIGSTORE), dsseEnvelope=doc)))
        self.refusal(_MISMATCH, _verify, folder, key_registry=registry)

    def test_pinned_ci_provenance(self):
        pairs, registry = _signers("agent:ci", "host:build")
        if registry is None:
            self.enterContext(mock.patch.object(signing, "backend_available", return_value=False))
        registry = registry or {"agent:ci": "12" * 32, "host:build": "34" * 32}
        ci = export.export_bundle("build", self.out, signers=pairs, key_registry=registry)
        root, provenance = _read(ci, _ROOT), _read(ci, _SIGSTORE)
        if not export._signing_available():
            self.refusal(_MISMATCH, export.export_bundle, "unsigned-ci", self.out, signers=pairs,
                         key_registry=registry, trusted_root=root, provenance_bundle=provenance)
            for signature in provenance["dsseEnvelope"]["signatures"]:
                signature["sig"] = base64.b64encode(bytes(64)).decode("ascii")
        folder = export.export_bundle("run", self.out, signers=pairs, key_registry=registry,
                                      trusted_root=root, provenance_bundle=provenance)
        if signing.backend_available():
            result = _verify(folder, key_registry=registry)
            self.assertTrue(result["ci_provenance"] and result["externally_pinned"])
            self.assertTrue(result["ed25519_verified"] and result["skip_reason"] is None)
        with mock.patch.object(signing, "backend_available", return_value=False):
            self.assert_unverified_refused(folder, registry)
            self.refusal(_MISMATCH, export.verify_bundle, folder, allow_unsigned=True)
        self.assertEqual(_read(folder, _SIGSTORE), provenance)
        provenance["verificationMaterial"]["publicKey"]["hint"] = "wrong"
        self.refusal(_MISMATCH, export.export_bundle, "bad-ci", self.out, signers=pairs,
                     trusted_root=root, provenance_bundle=provenance)

    def test_prebuilt_dsse_frames_are_preserved_and_covered_by_one_seal(self):
        row = {"payload": "e30=", "payloadType": "application/vnd.in-toto+json",
               "signatures": [dict(keyid=n, sig=export._b64(bytes(64))) for n in ("agent:a", "host:b")]}
        folder = export.export_bundle("frames", self.out, events=[row] * 100)
        self.assertEqual((folder / _LINES).read_bytes(), (canonical(row) + b"\n") * 100)
        with mock.patch.object(signing, "verify", wraps=signing.verify) as check:
            self.assertEqual(_verify(folder)["line_count"], 100)
            self.assertEqual(check.call_count, 2 if export._signing_available() else 0)
        row["signatures"][1]["sig"] = "bad!"
        self.refusal(_MISMATCH, export.export_bundle, "bad-frame", self.out, events=[row])

    def test_structural_root_checks_without_signing_backend(self):
        with mock.patch.object(signing, "backend_available", return_value=False):
            folder = export.export_bundle("root", self.out)
            root = _read(folder, _ROOT)
            self.assertEqual(root["signed"]["_type"], "root")
            root["signed"]["roles"]["root"]["threshold"] = 1
            _replace(folder, _ROOT, canonical(root))
            self.refusal(_MISMATCH, _verify, folder)

    def test_blake3_fallback_and_boundary(self):
        with _dispatch():
            for count, expected in (
                (0, "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"),
                (1024, "42214739f095a406f3fc83deb889744ac00df831c10daa55189b5d121c855af7"),
                (1025, "d00278ae47eb27b34faecf67b4fe263f82d5412916c1ffd97c8cb7fb814b8444"),
                (2049, "5f4d72f40d7a5f82b15ca2b2e44b1de3c2ef86c426c95c1af0b6879522563030"),
            ):
                self.assertEqual(_record(bytes(i % 251 for i in range(count)))["blake3"], expected)
            self.assertRegex(_record(bytes(65536))["blake3"], r"^[0-9a-f]{64}$")
            self.assertIsNone(_record(bytes(65537))["blake3"])
            folder = export.export_bundle("large", self.out, events=range(400))
            entry = _read(folder, _MANIFEST)["files"][_LINES]
            self.assertEqual((entry["blake3"], entry["blake3_mode"]), (None, "deferred_native_required"))
            self.assertTrue(_verify(folder)["ok"])
        with _dispatch(lambda data: bytes(32)):
            self.refusal(_MISMATCH, _verify, folder)

    def test_blake3_cross_mode(self):
        compatible = cache(lambda data: bytes.fromhex(export._small_blake3(data)))

        native = _native_dispatch.impl("blake3_hash") if _native_dispatch.native_available() else compatible
        unavailable = _native_dispatch.NativeDispatchError("E_NATIVE_REQUIRED")
        for mode, size in ((None, 65536), ("chunked_1m", 1 << 20), ("deferred_native_required", 65536)):
            with self.subTest(mode=mode), _dispatch(native) as impl:
                deferred = mode == "deferred_native_required"
                impl.side_effect = unavailable if deferred else None
                folder = export.export_bundle(mode or "direct", self.out, events=["x" * size])
                doc = _read(folder, _MANIFEST)
                entry = doc["files"][_LINES]
                claim = json.loads(base64.b64decode(_read(folder, _ITE)["payload"]))["predicate"]
                self.assertEqual((claim["lines_blake3"], claim["lines_blake3_mode"]), (entry["blake3"], mode or "direct"))
                self.assertEqual((entry.get("blake3_mode"), _verify(folder)["blake3_verified"]), (mode, not deferred))
                impl.side_effect = None if deferred else unavailable
                report = _verify(folder)
                self.assertEqual((report["ok"], report["blake3_verified"]), (True, False))
                if deferred:
                    root = (folder / _ROOT).read_bytes()
                    with mock.patch.object(impl, "return_value", lambda data: bytes(32) if data == root else native(data)):
                        self.refusal(_MISMATCH, _verify, folder)
                else:
                    doc["files"][_LINES] = entry | dict(blake3=None, blake3_mode="deferred_native_required")
                    (folder / _MANIFEST).write_bytes(canonical(doc))
                    self.assertRaisesRegex(export.ComplianceExportError, _MISMATCH + ": closing statement", _verify, folder)
                for change in (dict(sha256="0" * 64), dict(blake3="A" * 64)):
                    doc["files"][_LINES] = entry | change
                    (folder / _MANIFEST).write_bytes(canonical(doc))
                    self.refusal(_MISMATCH, _verify, folder)

    def test_blake3_frames_and_missing_or_incorrect_hash(self):
        frame = bytes(1 << 20)
        digest = mock.Mock(side_effect=[b"a" * 32, b"b" * 32, b"c" * 32, b"d" * 32])
        with _dispatch(digest):
            self.assertEqual(_record(frame)["blake3"], (b"a" * 32).hex())
            item = _record(frame + b"x")
            self.assertEqual((item["blake3_mode"], item["blake3"]), ("chunked_1m", (b"d" * 32).hex()))
            self.assertEqual(digest.call_args_list, list(map(mock.call, [frame, frame, b"x", b"b" * 32 + b"c" * 32])))
        folder = export.export_bundle("small", self.out)
        manifest = _read(folder, _MANIFEST)
        for value in (None, "0" * 64):
            manifest["files"][_ROOT]["blake3"] = value
            (folder / _MANIFEST).write_bytes(canonical(manifest))
            self.refusal(_MISMATCH, _verify, folder)

    def test_10000_event_verification_budget(self):
        events = ({"seq": i, "kind": "test.event", "note": "a" * 30} for i in range(10000))
        def capped(value):
            self.assertLessEqual(len(export._compact(value)), 256 * 1024)
            return canonical(value)
        self.enterContext(mock.patch.object(export, "canonical", capped))
        folder = export.export_bundle("run-0001", self.out, events=events)
        samples = []
        for _ in range(5):
            with export._cache_lock:
                export._line_summaries.clear()
                export._small_hashes.clear()
            report = _verify(folder, max_ms_per_10k=1e9)
            self.assertEqual(report["line_count"], 10000)
            samples.append(report["elapsed_ms"])
        self.assertLessEqual(min(samples), 500.0, samples)
        self.assertTrue(_verify(folder)["ok"])
        self.assertLess((folder / _SEAL).stat().st_size, 1024)

    def test_verification_clock_starts_after_hook_and_snapshot(self):
        folder = export.export_bundle("clock-order", self.out, events=[1])
        order = []
        read = export._read_files

        def snapshot(path):
            files = read(path)
            order.append("snapshot")
            return files

        def clock():
            order.append("clock")
            return 0.0

        with mock.patch.object(export, "_read_files", snapshot):
            _verify(folder, clock=clock, verify_hook=lambda: order.append("hook"))
        self.assertEqual(order, ["hook", "snapshot", "clock", "clock"])

    def test_slow_clock_and_linear_scaling(self):
        for name, count, ok, late in (("clock", 1, 0.50, 0.501), ("more", 11000, 0.54, 0.56)):
            folder = export.export_bundle(name, self.out, events=range(count))
            self.assertTrue(_verify(folder, clock=iter([0.0, ok]).__next__)["ok"])
            self.refusal(export.E_COMPLIANCE_VERIFY_SLOW, _verify, folder, clock=iter([0.0, late]).__next__)


if __name__ == "__main__":
    unittest.main()
