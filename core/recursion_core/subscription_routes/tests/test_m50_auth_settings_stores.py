"""Regression tests for wrapper, pairing, settings and local store safeguards."""

from __future__ import annotations

import errno
import itertools
import json
import math
import ntpath
import os
import posixpath
import sqlite3
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from recursion_core import settings
from recursion_core.events.tests.sqlite_wal_stub import REPAIRED
from recursion_core.hostos.persistence import canonical_lock_key
from recursion_core.plugin_security import authority, stores
from recursion_core.remote import pairing
from recursion_core.setup import observe
from recursion_core.subscription_routes import wrapper_pin


class WrapperTests(unittest.TestCase):
    def test_filesystem_roots_are_not_link_exceptions(self):
        for paths, roots in (
            (posixpath, ("/", "//", "//server/share")),
            (ntpath, ("C:\\", "C:/", "\\\\server\\share", "\\\\server\\share\\",
                      "\\\\?\\C:\\", "\\\\?\\UNC\\server\\share\\")),
        ):
            with mock.patch.object(wrapper_pin, "os", SimpleNamespace(path=paths)):
                for root in roots:
                    with self.subTest(root=root), self.assertRaises(wrapper_pin.WrapperPinRefused) as caught:
                        wrapper_pin.check_link_requirements((root,), False)
                    self.assertEqual((caught.exception.cause, caught.exception.detail),
                                     ("requirements_malformed", "allowed_link_targets"))
                folder = paths.join(roots[0], "package")
                self.assertEqual(wrapper_pin.check_link_requirements((folder,), False), (folder,))

    def test_containment_uses_host_case_and_component_boundaries(self):
        windows = SimpleNamespace(name="nt", path=ntpath, sep=ntpath.sep)
        with mock.patch.object(wrapper_pin, "os", windows):
            self.assertTrue(wrapper_pin._within(r"c:\PKG\file", "C:/pkg"))
            self.assertTrue(wrapper_pin._within(r"c:\PKG", "C:/pkg"))
            self.assertFalse(wrapper_pin._within(r"C:\pkg2\file", "c:/pkg"))
            self.assertFalse(wrapper_pin._within(r"D:\pkg\file", "c:/pkg"))
        posix = SimpleNamespace(name="posix", path=posixpath, sep=posixpath.sep)
        with mock.patch.object(wrapper_pin, "os", posix):
            self.assertFalse(wrapper_pin._within("/PKG/file", "/pkg"))

    def test_reparse_refusals_keep_the_missing_file_codes(self):
        with tempfile.TemporaryDirectory() as folder, mock.patch.object(wrapper_pin, "_is_reparse_point",
                                                                        return_value=True):
            target = os.path.join(folder, "target")
            Path(target).write_bytes(b"")
            with mock.patch.object(wrapper_pin, "_hash_regular") as regular:
                with self.assertRaises(wrapper_pin.WrapperPinRefused) as caught:
                    wrapper_pin._hash_target(target, "binary")
                self.assertEqual(caught.exception.cause, "wrapper_file_missing")
                regular.assert_not_called()
            with self.assertRaises(wrapper_pin.WrapperPinRefused) as caught:
                wrapper_pin._hash_regular(target, "launcher")
            self.assertEqual(caught.exception.cause, "wrapper_launcher_missing")


class PairingTests(unittest.TestCase):
    def setUp(self):
        self.now = 0.0
        serial = itertools.count()
        self.options = dict(clock=lambda: self.now, random_bytes=lambda n: next(serial).to_bytes(n, "big"))

    def test_invalid_times_lapse(self):
        self.assertFalse(pairing.pairing_lapsed(0, None, 1))
        for value in (math.nan, math.inf, -math.inf, True, False):
            with self.subTest(value=value):
                self.assertTrue(pairing.pairing_lapsed(value, None, 1))
                self.assertTrue(pairing.pairing_lapsed(0, value, 1))
                self.assertTrue(pairing.pairing_lapsed(0, None, value))

    def test_invalid_offer_lifetimes(self):
        for ttl in (math.nan, math.inf, -math.inf, True, False, 0, -1):
            with self.subTest(ttl=ttl), self.assertRaises(ValueError):
                pairing.OfferBook(ttl_s=ttl)

    def refused(self, code, call, *args, **kwargs):
        with self.assertRaises(pairing.PairingRefused) as caught:
            call(*args, **kwargs)
        self.assertEqual(caught.exception.code, code)

    @mock.patch.object(pairing, "_MAX_RETAINED_OFFERS", 6)
    def test_evict_oldest_terminal_offer_and_preserve_recent_refusals(self):
        book = pairing.OfferBook(**self.options, max_wrong=1)

        def issue():
            return book.issue(scopes=("read",), label="phone")

        old, expired = issue(), issue()
        self.now = expired.deadline
        live, used, locked, cancelled = issue(), issue(), issue(), issue()
        book.redeem(used.offer_id, used.code, source="local")
        self.refused("pairing_code_invalid", book.redeem, locked.offer_id, "wrong", source="local")
        self.assertTrue(book.cancel(cancelled.offer_id))
        issue()
        self.assertEqual(len(book._offers), 6)
        self.assertIsNone(book.state(old.offer_id))
        for offer, reason in ((expired, "pairing_code_expired"), (used, "pairing_code_used"),
                              (locked, "pairing_offer_locked"), (cancelled, "pairing_offer_cancelled")):
            self.refused(reason, book.redeem, offer.offer_id, offer.code, source=reason)
        for _ in range(20):
            self.assertTrue(book.cancel(issue().offer_id))
            self.assertEqual(len(book._offers), 6)
        book.redeem(live.offer_id, live.code, source="local")

    @mock.patch.object(pairing, "_MAX_RETAINED_ASSERTIONS", 3)
    def test_assertions_evict_oldest_expired_or_used_and_keep_live_entries(self):
        book = pairing.AssertionBook(**self.options)
        old, expired = book.issue("run"), book.issue("run")
        self.now += pairing.DANGEROUS_ASSERTION_TTL_S
        used = book.issue("run")
        book.accept(used, "run")
        live = book.issue("run")
        self.assertNotIn(old, book._by_id)
        self.refused("assertion_expired", book.accept, expired, "run")
        self.refused("assertion_replayed", book.accept, used, "run")
        for _ in range(20):
            book.accept(book.issue("run"), "run")
            self.assertEqual(len(book._by_id), 3)
        book.accept(live, "run")

    @mock.patch.object(pairing, "_MAX_RETAINED_ASSERTIONS", 2)
    def test_full_book_cannot_displace_unused_assertions(self):
        book = pairing.AssertionBook(**self.options)
        first, second = book.issue("run"), book.issue("approve")
        self.refused("assertion_busy", book.issue, "run")
        book.accept(first, "run")
        book.accept(second, "approve")


class LocalFileTests(unittest.TestCase):
    def test_settings_open_requests_nofollow(self):
        flag = getattr(os, "O_NOFOLLOW", 1 << 29)
        with (mock.patch.object(os, "O_NOFOLLOW", flag, create=True),
              mock.patch.object(settings, "owner_only_file", return_value=True),
              mock.patch.object(os, "open", side_effect=OSError(errno.ELOOP, "link")) as opened):
            data, error = settings._read(Path(__file__))
        self.assertIsNone(data)
        self.assertIn("cannot be opened", error)
        self.assertEqual(opened.call_args.args[1] & flag, flag)

    def test_lock_keys_ignore_dot_segments(self):
        for folder in (r"C:\state", r"\\server\share\state", r"\\?\C:\state", r"\\?\UNC\server\share\state"):
            with self.subTest(folder=folder):
                plain = ntpath.join(folder, "service.lock")
                dotted = ntpath.join(folder, ".", "service.lock")
                self.assertEqual(canonical_lock_key(plain), canonical_lock_key(dotted))


class StoreTests(unittest.TestCase):
    def setUp(self):
        self.directory = self.enterContext(tempfile.TemporaryDirectory())
        self.enterContext(mock.patch.object(sqlite3, "sqlite_version", REPAIRED))
        self.anchor = "11" * 32

    def test_stores_publish_without_windows_directory_open(self):
        windows = mock.Mock(wraps=os)
        windows.name = "nt"
        del windows.O_DIRECTORY
        for magic, create, args in ((stores.LEDGER_MAGIC, stores.create_ledger, (self.anchor,)),
                                    (stores.BREAKER_MAGIC, stores.create_breaker_store, ()),
                                    (stores.REVOCATION_MAGIC, stores.create_revocation_store, ())):
            with self.subTest(magic=magic):
                path = os.path.join(self.directory, stores.KINDS[magic])
                with mock.patch.object(stores, "os", windows):
                    create(path, *args)
                stores.open_store(path, magic).close()
        windows.open.assert_not_called()

    def test_ledger_initialization_failure_allows_retry_and_preserves_existing_file(self):
        path = os.path.join(self.directory, "ledger")
        error = sqlite3.OperationalError("initialization failed")
        with mock.patch.object(sqlite3, "connect", side_effect=error):
            with self.assertRaises(sqlite3.OperationalError) as caught:
                authority.create_ledger(path, self.anchor)
        self.assertIs(caught.exception, error)
        self.assertFalse(os.path.lexists(path))
        authority.create_ledger(path, self.anchor)
        with self.assertRaises(FileExistsError):
            authority.create_ledger(path, self.anchor)
        stores.open_store(path, stores.LEDGER_MAGIC).close()


class ObserveTests(unittest.TestCase):
    def test_oversize_report_preserves_readable_record(self):
        with tempfile.TemporaryDirectory() as home:
            state = os.path.join(home, "state")
            report = {"generated_at": "2026-01-01T00:00:00Z", "sources": []}
            original = observe._persist(state, home, report)
            path = json.loads(original)["record"]
            # Count the encoded JSON, including escapes and the final newline.
            report["sources"] = ["\u00e9"]
            with (mock.patch.object(observe, "_RECORD_CAP", len(original) + 7),
                  mock.patch.object(observe, "_write_bytes") as write):
                with self.assertRaises(OSError) as caught:
                    observe._persist(state, home, report)
                self.assertEqual(caught.exception.errno, errno.EFBIG)
                write.assert_not_called()
            self.assertEqual(observe._read_record(path, dir_fd=None), original)

    def test_only_top_level_git_user_keys_count(self):
        for section in ("[user.work]", '[user "work"]', '[USER "work"] ; comment'):
            with self.subTest(section=section):
                data = f"[user]\n{section}\nname = work\nemail = work\n".encode("ascii")
                self.assertEqual(observe._allow_git(data), {"user_name_present": False, "user_email_present": False})
                self.assertEqual(observe._allow_git(data + b"[User] # main\nname = main\n"),
                                 {"user_name_present": True, "user_email_present": False})


if __name__ == "__main__":
    unittest.main()
