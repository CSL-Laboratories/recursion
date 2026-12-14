"""Negative tests for store reparse points, key-id collisions, manifest paths, and signing bounds."""

from __future__ import annotations

import hashlib
import os
import pathlib
import stat
import subprocess
import tempfile
import types
import unittest
from unittest import mock

from recursion_core.plugin_security import manifest, signing, stores
from recursion_core.plugin_security.canonical import canonical
from recursion_core.plugin_security.errors import Refused


class _FakeStat:
    def __init__(self, st_mode: int, st_file_attributes: int = 0) -> None:
        self.st_mode = st_mode
        self.st_file_attributes = st_file_attributes


class StoreReparseTests(unittest.TestCase):
    def test_check_and_open_store_refuse_ntfs_junction_folder_and_ancestor(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            real_dir = pathlib.Path(tmp) / "real"
            nested = real_dir / "nested"
            nested.mkdir(parents=True)
            db_direct = real_dir / "revoked.sqlite3"
            db_nested = nested / "revoked.sqlite3"
            manifest.create_revocation_store(str(db_direct))
            manifest.create_revocation_store(str(db_nested))
            junc_dir = pathlib.Path(tmp) / "junc"

            if os.name == "nt" and os.sep == "\\":
                subprocess.run(["cmd", "/c", "mklink", "/J", str(junc_dir), str(real_dir)],
                               check=True, capture_output=True)
                try:
                    for target in (junc_dir / "revoked.sqlite3", junc_dir / "nested" / "revoked.sqlite3"):
                        with self.subTest(target=str(target)):
                            with self.assertRaises(Refused) as ctx:
                                stores.check_store(str(target), stores.REVOCATION_MAGIC)
                            self.assertEqual(ctx.exception.code, "revocation_store_untrusted")
                            with self.assertRaises(Refused) as ctx2:
                                stores.open_store(str(target), stores.REVOCATION_MAGIC)
                            self.assertEqual(ctx2.exception.code, "revocation_store_untrusted")
                finally:
                    if junc_dir.exists():
                        os.rmdir(junc_dir)
            else:
                reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
                orig_lstat = os.lstat

                def fake_lstat(path: str):
                    if os.fspath(path) == str(real_dir):
                        return _FakeStat(stat.S_IFDIR | 0o700, reparse_flag)
                    return orig_lstat(path)

                with mock.patch.object(stores.os, "name", "nt"), \
                        mock.patch.object(stat, "FILE_ATTRIBUTE_REPARSE_POINT", reparse_flag, create=True), \
                        mock.patch.object(stores.os, "lstat", side_effect=fake_lstat):
                    for target in (db_direct, db_nested):
                        with self.subTest(target=str(target)):
                            with self.assertRaises(Refused) as ctx:
                                stores.check_store(str(target), stores.REVOCATION_MAGIC)
                            self.assertEqual(ctx.exception.code, "revocation_store_untrusted")

    def test_nt_ancestor_walk_skips_a_stat_without_windows_attributes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            real_dir = pathlib.Path(tmp) / "real"
            nested = real_dir / "nested"
            nested.mkdir(parents=True)
            db_nested = nested / "revoked.sqlite3"
            manifest.create_revocation_store(str(db_nested))
            # A POSIX host's stat of a link such as macOS's /var: no st_file_attributes.
            posix_link = types.SimpleNamespace(st_mode=stat.S_IFLNK | 0o755)
            orig_lstat = os.lstat

            def fake_lstat(path):
                if os.fspath(path) == str(real_dir):
                    return posix_link
                return orig_lstat(path)

            with mock.patch.object(stores.os, "name", "nt"):
                with mock.patch.object(stores.os, "lstat", side_effect=fake_lstat):
                    stores.check_store(str(db_nested), stores.REVOCATION_MAGIC)

    @unittest.skipUnless(os.name == "posix" and hasattr(os, "symlink"), "POSIX symlink test")
    def test_posix_symlinks_on_store_sidecar_and_folder_are_refused(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            os.chmod(tmp, 0o700)
            folder = pathlib.Path(tmp) / "store"
            folder.mkdir(mode=0o700)
            db = folder / "revoked.sqlite3"
            manifest.create_revocation_store(str(db))
            other = pathlib.Path(tmp) / "other.wal"
            other.write_bytes(b"")

            wal = folder / "revoked.sqlite3-wal"
            os.symlink(other, wal)
            with self.assertRaises(Refused) as ctx:
                stores.check_store(str(db), stores.REVOCATION_MAGIC)
            self.assertEqual(ctx.exception.code, "revocation_store_untrusted")
            wal.unlink()

            link_db = folder / "alias.sqlite3"
            os.symlink(db, link_db)
            with self.assertRaises(Refused) as ctx2:
                stores.check_store(str(link_db), stores.REVOCATION_MAGIC)
            self.assertEqual(ctx2.exception.code, "revocation_store_untrusted")

            link_dir = pathlib.Path(tmp) / "alias_dir"
            os.symlink(folder, link_dir)
            with self.assertRaises(Refused) as ctx3:
                stores.check_store(str(link_dir / "revoked.sqlite3"), stores.REVOCATION_MAGIC)
            self.assertEqual(ctx3.exception.code, "revocation_store_untrusted")


class KeyIdCollisionAndManifestPathTests(unittest.TestCase):
    def test_trust_store_classify_refuses_128bit_key_id_collision(self) -> None:
        trusted_key = "11" * 32
        impostor_key = "22" * 32
        artifact_sha = hashlib.sha256(b"print('ok')\n").hexdigest()
        raw = canonical({
            "schema": manifest.MANIFEST_SCHEMA,
            "plugin_id": "sample.plugin",
            "version": "1.0.0",
            "artifact_sha256": artifact_sha,
            "dependency_lock_sha256": None,
            "install_scripts": [],
            "developer_key": impostor_key,
            "permissions": ["read"],
            "network_destinations": [],
            "credential_refs": [],
        })
        parsed = manifest.parse_manifest(raw)
        colliding_id = "ed25519:" + "aa" * 16
        with mock.patch.object(manifest, "key_id", return_value=colliding_id):
            trust = manifest.TrustStore({"trusted": trusted_key})
            status, signer, reason = trust.classify(parsed, "00" * 64)
        self.assertEqual((status, signer, reason), ("unsigned", None, "signer_key_id_collision"))

    def test_manifest_v1_rejects_traversal_dotfiles_windows_devices_and_case_clashes(self) -> None:
        entry_sha = hashlib.sha256(b"x = 1\n").hexdigest()
        dev_key = "33" * 32
        bad_file_maps = [
            {"plugin.py": entry_sha, "../escape.py": entry_sha},
            {"plugin.py": entry_sha, "/etc/passwd": entry_sha},
            {"plugin.py": entry_sha, ".git/hooks/post-checkout": entry_sha},
            {"plugin.py": entry_sha, "sub\\escape.py": entry_sha},
            {"plugin.py": entry_sha, "CON.py": entry_sha},
            {"plugin.py": entry_sha, "lib./mod.py": entry_sha},
            {"plugin.py": entry_sha, "manifest.json": entry_sha},
            {"plugin.py": entry_sha, "Helper.py": entry_sha, "helper.py": entry_sha},
        ]
        for file_map in bad_file_maps:
            with self.subTest(keys=sorted(file_map)):
                raw = canonical({
                    "schema": manifest.MANIFEST_SCHEMA_V1,
                    "plugin_id": "sample.plugin",
                    "version": "1.0.0",
                    "runtime": "python-sandboxed/1",
                    "interface": "csl-plugin-api/1",
                    "artifact_sha256": entry_sha,
                    "dependency_lock_sha256": None,
                    "install_scripts": [],
                    "developer_key": dev_key,
                    "permissions": ["read"],
                    "network_destinations": [],
                    "credential_refs": [],
                    "files": file_map,
                })
                with self.assertRaises(Refused):
                    manifest.parse_manifest(raw)


class LargePayloadSigningTests(unittest.TestCase):
    def test_verify_covers_full_payload_across_16mib_boundary(self) -> None:
        boundary = 16 * 1024 * 1024
        lengths = (boundary - 1, boundary, boundary + 1)
        if signing.backend_available():
            priv_cls, ser = signing.signing_backend()
            priv = priv_cls.generate()
            pub_hex = priv.public_key().public_bytes(
                encoding=ser.Encoding.Raw, format=ser.PublicFormat.Raw
            ).hex()
            for size in lengths:
                with self.subTest(size=size):
                    payload = bytearray(b"A" * size)
                    sig_hex = priv.sign(bytes(payload)).hex()
                    self.assertTrue(signing.verify(pub_hex, sig_hex, bytes(payload)))
                    payload[-1] ^= 0x01
                    self.assertFalse(signing.verify(pub_hex, sig_hex, bytes(payload)))
            return

        # Without cryptography installed, assert signing.verify hands every byte across 16 MiB to the verifier.
        seen_digests: list[tuple[int, bytes]] = []

        def fake_check(raw_key: bytes, raw_sig: bytes, message: bytes) -> bool:
            digest = hashlib.sha256(message).digest()
            seen_digests.append((len(message), digest))
            return digest == raw_sig[:32]

        stub = signing._Resolved("stub", fake_check, None, "stub", None, signing.SIGNING_UNAVAILABLE,
                                 None, signing.PQC_UNAVAILABLE, None)
        valid_key_hex = signing._KAT_KEY.hex()
        with mock.patch.object(signing, "_resolve", return_value=stub), \
                mock.patch.object(signing, "_strict_ok", return_value=True):
            for size in lengths:
                with self.subTest(size=size):
                    payload = bytearray(b"A" * size)
                    expected = hashlib.sha256(payload).digest()
                    sig_hex = (expected + b"\x00" * 32).hex()
                    self.assertTrue(signing.verify(valid_key_hex, sig_hex, bytes(payload)))
                    payload[-1] ^= 0x01
                    self.assertFalse(signing.verify(valid_key_hex, sig_hex, bytes(payload)))
        self.assertEqual([length for length, _ in seen_digests],
                         [boundary - 1, boundary - 1, boundary, boundary, boundary + 1, boundary + 1])



from recursion_core.events.tests.sqlite_wal_stub import setUpModule  # noqa: F401

if __name__ == "__main__":
    unittest.main()
