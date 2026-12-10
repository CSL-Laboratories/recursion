"""The repair, the walk by handle and the byte lock, against the recording fake.

* A repair writes the DACL only and leaves the owner as it was.
* ``user_only_dacl`` checks the rights of the one ACE: full access (``FA`` or
  ``0x1f01ff``) on the object itself. A read-only or an inherit-only ACE is
  repaired, on the state directory and on the lock file.
* The chain is opened one name at a time relative to the folder above; a folder
  moved and replaced by a link after it was opened does not redirect the walk,
  the create or the lock file.
* The lock is a byte lock: a second process gets ``already_running``, the lock
  is free again as soon as its holder ends without a release, a program that
  holds the file open does not keep it, and the file stays. A lock file with a
  second hard link or on a volume that is not local is refused.
"""
from __future__ import annotations

import unittest

USER = "S-1-5-21-111-222-333-1001"
LOCAL = "C:\\Users\\me\\AppData\\Local"
STATE = LOCAL + "\\Recursion"
LOCK = STATE + "\\recursion-daemon.lock"


def _fake(**kwargs):
    from recursion_core.win32.fake import RecordingFake

    return RecordingFake(user_sid=USER, local_appdata=LOCAL, **kwargs)


def _protected() -> str:
    from recursion_core.win32.paths import protected_sddl

    return protected_sddl(USER)


class UserOnlyDaclTests(unittest.TestCase):
    def test_only_full_access_on_the_object_itself_is_user_only(self) -> None:
        from recursion_core.win32.paths import user_only_dacl

        accepted = ("FA", "fa", "0x1f01ff", "0x1F01FF", "0X1f01ff")
        refused = ("FR", "FW", "FX", "GA", "GR", "0x120089", "0x1f01fe", "0x1f01ff0", "FAFR", "", "0x", "1f01ff")
        for rights in accepted:
            with self.subTest(rights=rights):
                self.assertTrue(user_only_dacl(f"O:{USER}D:P(A;;{rights};;;{USER})", USER))
        for rights in refused:
            with self.subTest(rights=rights):
                self.assertFalse(user_only_dacl(f"O:{USER}D:P(A;;{rights};;;{USER})", USER))

    def test_an_inherit_only_or_inherited_ace_is_not_user_only(self) -> None:
        from recursion_core.win32.paths import user_only_dacl

        for flags in ("IO", "OIIO", "CIIO", "OICIIO", "IOOICI", "ID", "OICIID", "I"):
            with self.subTest(flags=flags):
                self.assertFalse(user_only_dacl(f"D:P(A;{flags};FA;;;{USER})", USER))
        for flags in ("OI", "CI", "OICI"):
            with self.subTest(flags=flags):
                self.assertTrue(user_only_dacl(f"D:P(A;{flags};FA;;;{USER})", USER))


class RepairTests(unittest.TestCase):
    def test_a_repair_writes_the_dacl_and_keeps_the_owner_as_it_was(self) -> None:
        from recursion_core.win32.paths import ensure_state_dir

        owner = USER.lower()  # the same SID, spelled as a reader may return it: a rewrite would show
        fake = _fake()
        fake.plant(STATE, owner=owner, dacl=f"D:(A;;FA;;;WD)(A;;FA;;;{USER})", is_dir=True)
        self.assertEqual(STATE, ensure_state_dir(fake))
        self.assertEqual(owner, fake.objects[STATE].owner)
        self.assertEqual(_protected(), fake.objects[STATE].dacl)
        self.assertEqual([("apply_handle", STATE, _protected())],
                         [call for call in fake.calls if call[0] == "apply_handle"])

    def test_a_read_only_or_inherit_only_state_directory_is_repaired(self) -> None:
        from recursion_core.win32.paths import ensure_state_dir

        for dacl in (f"D:P(A;;FR;;;{USER})", f"D:P(A;;0x120089;;;{USER})", f"D:P(A;IO;FA;;;{USER})",
                     f"D:P(A;OICIIO;FA;;;{USER})"):
            with self.subTest(dacl=dacl):
                fake = _fake()
                fake.plant(STATE, owner=USER, dacl=dacl, is_dir=True)
                self.assertEqual(STATE, ensure_state_dir(fake))
                self.assertEqual(_protected(), fake.objects[STATE].dacl)
                self.assertEqual(USER, fake.objects[STATE].owner)
                self.assertEqual(1, [call[0] for call in fake.calls].count("apply_handle"))
                self.assertEqual([], fake.open_handles())

    def test_a_numeric_full_access_ace_is_kept_without_a_write(self) -> None:
        from recursion_core.win32.paths import ensure_state_dir

        fake = _fake()
        fake.plant(STATE, owner=USER, dacl=f"O:{USER}G:{USER}D:P(A;;0x1f01ff;;;{USER})", is_dir=True)
        ensure_state_dir(fake)
        self.assertNotIn("apply_handle", [call[0] for call in fake.calls])

    def test_a_read_only_or_inherit_only_lock_file_is_repaired_before_the_lock(self) -> None:
        from recursion_core.win32.lock import UserLock

        for dacl in (f"D:P(A;;FR;;;{USER})", f"D:P(A;IO;FA;;;{USER})"):
            with self.subTest(dacl=dacl):
                fake = _fake()
                fake.plant(STATE, owner=USER, dacl=_protected(), is_dir=True)
                fake.plant(LOCK, owner=USER, dacl=dacl, is_dir=False)
                held = UserLock(fake).acquire()
                self.assertEqual(_protected(), fake.objects[LOCK].dacl)
                self.assertEqual(USER, fake.objects[LOCK].owner)
                names = [call[0] for call in fake.calls]
                self.assertLess(names.index("apply_handle"), names.index("lock"))
                self.assertTrue(fake.objects[LOCK].exclusive)
                held.release()


class AnchoredWalkTests(unittest.TestCase):
    def test_the_walk_opens_the_root_by_path_and_every_later_name_by_handle(self) -> None:
        from recursion_core.win32.paths import chain, ensure_state_dir

        fake = _fake()
        ensure_state_dir(fake)
        opens = [call for call in fake.calls if call[0] in ("open_root", "open_dir", "create_dir")]
        self.assertEqual(("open_root", "C:\\"), opens[0])
        self.assertEqual([("open_dir", path) for path in chain(LOCAL)[1:]] + [("open_dir", STATE)],
                         [call[:2] for call in opens[1:-1]])
        self.assertEqual(("create_dir", STATE, _protected()), opens[-1])
        self.assertEqual(1, [call[0] for call in fake.calls].count("open_root"))
        self.assertEqual([], fake.open_handles())

    def test_a_folder_swapped_for_a_link_after_it_was_opened_does_not_redirect_the_create(self) -> None:
        from recursion_core.win32.paths import ensure_state_dir

        fake = _fake()
        fake.plant("C:\\Elsewhere", owner=USER, dacl=_protected(), is_dir=True)

        def swap(path: str) -> None:
            if path == LOCAL and LOCAL + ".moved" not in fake.objects:
                fake.move(LOCAL, LOCAL + ".moved")
                fake.plant(LOCAL, owner=USER, dacl=None, is_dir=True, is_reparse=True)

        fake.on_open = swap
        self.assertEqual(STATE, ensure_state_dir(fake))
        self.assertIn(LOCAL + ".moved\\Recursion", fake.objects)
        self.assertEqual({}, fake.objects[LOCAL].children)
        self.assertIsNone(fake.objects[LOCAL].dacl)
        self.assertEqual({}, fake.objects["C:\\Elsewhere"].children)

    def test_a_state_directory_swapped_after_it_was_opened_does_not_redirect_the_lock_file(self) -> None:
        from recursion_core.win32.lock import UserLock

        fake = _fake()
        fake.plant(STATE, owner=USER, dacl=_protected(), is_dir=True)

        def swap(path: str) -> None:
            if path == STATE and STATE + ".moved" not in fake.objects:
                fake.move(STATE, STATE + ".moved")
                fake.plant(STATE, owner=USER, dacl=None, is_dir=True, is_reparse=True)

        fake.on_open = swap
        held = UserLock(fake).acquire()
        self.assertTrue(fake.objects[STATE + ".moved\\recursion-daemon.lock"].exclusive)
        self.assertEqual({}, fake.objects[STATE].children)
        held.release()

    def test_a_file_on_the_chain_is_refused(self) -> None:
        from recursion_core.win32.paths import Win32Refused, ensure_state_dir

        fake = _fake()
        fake.plant("C:\\Users\\me\\AppData", owner=USER, dacl=_protected(), is_dir=False)
        with self.assertRaises(Win32Refused) as caught:
            ensure_state_dir(fake)
        self.assertEqual("path_refused", caught.exception.reason)
        self.assertEqual([], fake.open_handles())

    def test_a_missing_folder_above_the_state_directory_is_refused_without_a_create(self) -> None:
        from recursion_core.win32.paths import Win32Refused, ensure_state_dir

        fake = _fake()
        del fake.objects["C:\\Users\\me\\AppData"].children["Local"]
        with self.assertRaises(Win32Refused) as caught:
            ensure_state_dir(fake)
        self.assertEqual("localappdata_missing", caught.exception.reason)
        self.assertNotIn("create_dir", [call[0] for call in fake.calls])
        self.assertEqual([], fake.open_handles())


class ByteLockTests(unittest.TestCase):
    def test_a_second_process_is_refused_and_the_lock_is_free_once_the_holder_ends(self) -> None:
        from recursion_core.win32.lock import UserLock
        from recursion_core.win32.paths import Win32Refused

        first = _fake()
        second = _fake(tree=first.tree)
        UserLock(first).acquire()
        with self.assertRaises(Win32Refused) as caught:
            UserLock(second).acquire()
        self.assertEqual("already_running", caught.exception.reason)
        self.assertEqual([], second.open_handles())
        first.kill()  # no release: the process ended
        self.assertFalse(first.objects[LOCK].exclusive)
        held = UserLock(second).acquire()
        self.assertTrue(second.objects[LOCK].exclusive)
        held.release()
        self.assertIn(LOCK, second.objects)  # the file stays

    def test_a_program_that_holds_the_lock_file_open_does_not_keep_the_lock(self) -> None:
        from recursion_core.win32.lock import LOCK_NAME, UserLock
        from recursion_core.win32.paths import open_state_dir

        reader = _fake()
        state, folder = open_state_dir(reader)
        reader.open_lock(folder, LOCK_NAME, _protected())  # held open, shared, no lock
        daemon = _fake(tree=reader.tree)
        held = UserLock(daemon).acquire()
        self.assertTrue(daemon.objects[LOCK].exclusive)
        held.release()
        self.assertEqual(STATE, state)

    def test_only_the_lock_handle_stays_open_while_held(self) -> None:
        from recursion_core.win32.lock import UserLock

        fake = _fake()
        held = UserLock(fake).acquire()
        self.assertEqual([LOCK], fake.open_handles())
        self.assertEqual(LOCK, held.path)
        held.release()
        self.assertEqual([], fake.open_handles())
        self.assertIn(LOCK, fake.objects)

    def test_a_hard_linked_lock_file_is_refused_without_a_lock_or_a_write(self) -> None:
        from recursion_core.win32.lock import UserLock
        from recursion_core.win32.paths import Win32Refused

        fake = _fake()
        fake.plant(LOCK, owner=USER, dacl="D:(A;;FA;;;WD)", is_dir=False, links=2)
        with self.assertRaises(Win32Refused) as caught:
            UserLock(fake).acquire()
        self.assertEqual("lock_hard_linked", caught.exception.reason)
        names = [call[0] for call in fake.calls]
        self.assertNotIn("lock", names)
        self.assertNotIn("apply_handle", names)
        self.assertEqual("D:(A;;FA;;;WD)", fake.objects[LOCK].dacl)
        self.assertEqual([], fake.open_handles())

    def test_a_lock_file_on_a_volume_that_is_not_local_is_refused(self) -> None:
        from recursion_core.win32.lock import UserLock
        from recursion_core.win32.paths import Win32Refused

        fake = _fake()
        fake.plant(LOCK, owner=USER, dacl=_protected(), is_dir=False, local=False)
        with self.assertRaises(Win32Refused) as caught:
            UserLock(fake).acquire()
        self.assertEqual("volume_not_local", caught.exception.reason)
        self.assertNotIn("lock", [call[0] for call in fake.calls])
        self.assertEqual([], fake.open_handles())

    def test_a_folder_at_the_lock_name_is_refused(self) -> None:
        from recursion_core.win32.lock import UserLock
        from recursion_core.win32.paths import Win32Refused

        fake = _fake()
        fake.plant(LOCK, owner=USER, dacl=_protected(), is_dir=True)
        with self.assertRaises(Win32Refused) as caught:
            UserLock(fake).acquire()
        self.assertEqual("path_refused", caught.exception.reason)
        self.assertEqual([], fake.open_handles())

    def test_acquire_twice_on_one_lock_is_already_running(self) -> None:
        from recursion_core.win32.lock import UserLock
        from recursion_core.win32.paths import Win32Refused

        fake = _fake()
        held = UserLock(fake).acquire()
        with self.assertRaises(Win32Refused) as caught:
            held.acquire()
        self.assertEqual("already_running", caught.exception.reason)
        held.release()


if __name__ == "__main__":
    unittest.main()
