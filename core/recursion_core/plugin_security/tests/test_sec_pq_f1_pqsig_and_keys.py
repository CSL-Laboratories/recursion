"""SEC-PQ-F1: trusted key-id collision guard, manifest.pqsig <= 16 KiB reservation, and PQ domain table."""

from __future__ import annotations

import hashlib
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from recursion_core.plugin_security import (
    CoreHealth, PluginLoader, Refused, ReservedEffects, TrustStore, parse_manifest,
)
from recursion_core.plugin_security import limits as limits_module
from recursion_core.plugin_security import loader as loader_module
from recursion_core.plugin_security import manifest as manifest_module
from recursion_core.plugin_security import pq_domains
from recursion_core.plugin_security.signing import key_id
from recursion_core.plugin_security.tests.support import FakeGilProbe, Key, manifest_bytes, needs_crypto
from recursion_core.plugin_security.tests.test_manifest_v1 import v1


def _hex_key(byte_val: int) -> str:
    return bytes([byte_val]) * 32


class SecPqF1KeyCollisionTests(unittest.TestCase):
    def test_trust_store_init_refuses_distinct_keys_with_colliding_128bit_key_id(self) -> None:
        key_a = _hex_key(0x11).hex()
        key_b = _hex_key(0x22).hex()
        kid_a = key_id(key_a)
        with mock.patch.object(manifest_module, "key_id", return_value=kid_a):
            with self.assertRaises(Refused) as caught:
                TrustStore({"dev_a": key_a, "dev_b": key_b})
        self.assertEqual(caught.exception.code, "trusted_key_id_collision")

    def test_trust_store_init_allows_same_full_key_under_two_labels(self) -> None:
        key_a = _hex_key(0x33).hex()
        store = TrustStore({"primary": key_a, "alias": key_a})
        self.assertEqual(len(store._keys), 1)

    @needs_crypto
    def test_classify_refuses_synthetic_128bit_kid_collision_attack(self) -> None:
        trusted = Key()
        attacker = Key()
        store = TrustStore({"dev": trusted.public})
        raw = manifest_bytes(attacker.public)
        manifest = parse_manifest(raw)
        sig = attacker.sign(raw)
        kid_t = key_id(trusted.public)
        real_kid = key_id
        colliding = lambda hk: kid_t if hk == attacker.public else real_kid(hk)
        with mock.patch.object(manifest_module, "key_id", colliding):
            verdict = store.classify(manifest, sig)
        self.assertEqual(verdict, ("unsigned", None, "signer_key_id_collision"))


class SecPqF1ManifestPqsigReservationTests(unittest.TestCase):
    def _make_package(self, tmp: Path) -> tuple[Path, bytes, bytes, str]:
        pkg = tmp / "pkg"
        pkg.mkdir(mode=0o700)
        entry = b"VALUE = 'pqsig-ok'\n"
        (pkg / "plugin.py").write_bytes(entry)
        dev = _hex_key(0x44).hex()
        entry_sha = hashlib.sha256(entry).hexdigest()
        raw = v1(dev, artifact_sha256=entry_sha, files={"plugin.py": entry_sha})
        (pkg / "manifest.json").write_bytes(raw)
        sig = "00" * 64
        (pkg / "manifest.sig").write_text(sig, encoding="ascii")
        return pkg, raw, entry, dev

    def _load(self, pkg: Path, raw: bytes, entry: bytes, dev: str):
        loader = PluginLoader(TrustStore({"dev": dev}), {}, ReservedEffects(), CoreHealth(), FakeGilProbe())
        with mock.patch.object(manifest_module, "verify", return_value=True):
            return loader.load(raw, "00" * 64, entry, package_dir=pkg)

    def test_package_envelope_constant_preserved_for_rule24_and_pqsig_reserved(self) -> None:
        self.assertEqual(loader_module.PACKAGE_ENVELOPE, ("manifest.json", "manifest.sig"))
        self.assertEqual(loader_module.RESERVED_PACKAGE_FILES, ("manifest.pqsig",))
        self.assertEqual(limits_module.MAX_PQSIG_BYTES, 16 * 1024)

    def test_top_level_manifest_pqsig_within_16kib_loads_signed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            pkg, raw, entry, dev = self._make_package(Path(td))
            for size in (0, 4800, limits_module.MAX_PQSIG_BYTES):
                with self.subTest(size=size):
                    (pkg / "manifest.pqsig").write_bytes(b"p" * size)
                    loaded = self._load(pkg, raw, entry, dev)
                    self.assertEqual(loaded.trust, "signed")
                    self.assertTrue(loaded.package_verified)

    def test_oversized_manifest_pqsig_is_refused(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            pkg, raw, entry, dev = self._make_package(Path(td))
            (pkg / "manifest.pqsig").write_bytes(b"p" * (limits_module.MAX_PQSIG_BYTES + 1))
            with self.assertRaises(Refused) as caught:
                self._load(pkg, raw, entry, dev)
            self.assertEqual(caught.exception.code, "package_pqsig_too_large")

    def test_nested_or_directory_manifest_pqsig_is_refused(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            pkg, raw, entry, dev = self._make_package(Path(td))
            (pkg / "manifest.pqsig").mkdir(mode=0o700)
            with self.assertRaises(Refused) as caught:
                self._load(pkg, raw, entry, dev)
            self.assertEqual(caught.exception.code, "package_file_untrusted")
        with tempfile.TemporaryDirectory() as td:
            pkg = Path(td) / "pkg2"
            pkg.mkdir(mode=0o700)
            (pkg / "lib").mkdir(mode=0o700)
            entry = b"VALUE = 1\n"
            helper = b"X = 2\n"
            (pkg / "plugin.py").write_bytes(entry)
            (pkg / "lib" / "h.py").write_bytes(helper)
            (pkg / "lib" / "manifest.pqsig").write_bytes(b"nested")
            dev = _hex_key(0x55).hex()
            entry_sha = hashlib.sha256(entry).hexdigest()
            raw = v1(dev, artifact_sha256=entry_sha, files={
                "lib/h.py": hashlib.sha256(helper).hexdigest(),
                "plugin.py": entry_sha,
            })
            (pkg / "manifest.json").write_bytes(raw)
            (pkg / "manifest.sig").write_text("00" * 64, encoding="ascii")
            with self.assertRaises(Refused) as caught:
                self._load(pkg, raw, entry, dev)
            self.assertEqual(caught.exception.code, "package_file_unlisted")


class SecPqDomainsTests(unittest.TestCase):
    def test_root_suite_refused_for_plugin_manifest_domain(self) -> None:
        with self.assertRaises(Refused) as caught:
            pq_domains.check_domain_suite(pq_domains.DOMAIN_PLUGIN_MANIFEST, pq_domains.SUITE_SLH_DSA_ROOT)
        self.assertEqual(caught.exception.code, "SUITE_NOT_ALLOWED_FOR_DOMAIN")
        pq_domains.check_domain_suite(pq_domains.DOMAIN_KEY_BINDING, pq_domains.SUITE_SLH_DSA_ROOT)

    def test_preimage_starts_with_zero_byte_disjoint_from_json(self) -> None:
        pre = pq_domains.build_preimage(
            pq_domains.DOMAIN_PLUGIN_MANIFEST,
            pq_domains.SUITE_HYBRID_MLDSA65,
            pq_domains.SUITE_HYBRID_MLDSA65,
            "ed25519:" + "a" * 32,
            "b" * 64,
        )
        self.assertTrue(pre.startswith(b"\x00\x00\x00"))
        self.assertNotEqual(pre[0], 0x7B)
        self.assertEqual(len(pre), 170)


if __name__ == "__main__":
    unittest.main()
