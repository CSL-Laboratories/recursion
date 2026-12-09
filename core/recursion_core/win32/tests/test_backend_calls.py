"""What the real Windows backend asks of Windows, checked on any host.

``_api.py`` is loaded under a fresh module name with ``ctypes.WinDLL`` replaced by
a recorder that answers each call the way Windows would for the case at hand. No
DLL is loaded and ``recursion_core.win32._api`` is never put in ``sys.modules``.
The recorder sees every argument, so these cases check the access each handle
asks for, the flags of each security write, the name and parent handle of each
open, the share mode of the lock file and the flags of its byte lock. A real
Windows host runs the same backend in ``test_native_windows.py``.

A DACL that Windows writes with an SDDL alias as its trustee (``LA`` for the
built-in Administrator) is read back with that trustee as its numeric SID.

A static check reads ``_api.py`` itself: ``WRITE_OWNER`` is named nowhere, and
``OWNER_SECURITY_INFORMATION`` only where the owner is read.
"""
from __future__ import annotations

import ast
import ctypes
import importlib.util
import unittest
from pathlib import Path
from unittest import mock

USER = "S-1-5-21-111-222-333-1001"
API_FILE = Path(__file__).resolve().parents[1] / "_api.py"
WRITE_OWNER = 0x00080000
OWNER_SECURITY_INFORMATION = 0x00000001
OBJ_INHERIT = 0x00000002
SHARE_ALL = 0x7
STATUS = {"not_found": 0xC0000034, "collision": 0xC0000035, "not_a_directory": 0xC0000103,
          "is_a_directory": 0xC00000BA}


class _Function:
    def __init__(self, world: _World, name: str) -> None:
        self.world = world
        self.name = name
        self.restype = None
        self.argtypes = None

    def __call__(self, *args: object) -> object:
        self.world.calls.append((self.name, args))
        handler = getattr(self.world, "on_" + self.name, None)
        if handler is not None:
            return handler(*args)
        return 1


class _Library:
    def __init__(self, world: _World) -> None:
        self._world = world

    def __getattr__(self, name: str) -> _Function:
        function = _Function(self._world, name)
        setattr(self, name, function)
        return function


class _World:
    """Answers the calls ``_api`` makes. Every handle it hands out is a new number from 100 up."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, tuple]] = []
        self.opens: list[dict] = []
        self.next_handle = 100
        self.status: dict[str, int] = {}
        self.attributes: dict[int, int] = {}
        self.links = 1
        self.device = (0x7, 0x0)
        self.lock_error = 0
        self.last_error = 0
        self._keep: list[object] = []

    def library(self, name: str, use_last_error: bool = False) -> _Library:
        return _Library(self)

    def get_last_error(self) -> int:
        return self.last_error

    def named(self, name: str) -> list[tuple]:
        return [args for called, args in self.calls if called == name]

    def _handle(self) -> int:
        self.next_handle += 1
        return self.next_handle

    def _text(self, value: str) -> int:
        buffer = ctypes.create_unicode_buffer(value)
        self._keep.append(buffer)
        return ctypes.addressof(buffer)

    def on_NtCreateFile(self, handle, access, attrs, status_block, size, file_attrs, share, disposition, options,
                        ea, ea_length):
        oa = attrs._obj
        text = oa.ObjectName.contents
        count = text.Length // ctypes.sizeof(ctypes.c_wchar)
        name = ctypes.wstring_at(text.Buffer, count) if count else ""
        self.opens.append({"root": oa.RootDirectory, "name": name, "access": access, "share": share,
                           "disposition": disposition, "options": options, "attributes": oa.Attributes,
                           "sd": oa.SecurityDescriptor, "file_attributes": file_attrs})
        status = self.status.get(name, 0)
        if status:
            return status
        handle._obj.value = self._handle()
        return 0

    def on_CreateFileW(self, path, access, share, security, disposition, flags, template):
        self.opens.append({"root": None, "name": path, "access": access, "share": share, "security": security,
                           "flags": flags})
        return self._handle()

    def on_ConvertStringSecurityDescriptorToSecurityDescriptorW(self, sddl, revision, sd, length):
        sd._obj.value = 0x5D00
        return 1

    def on_GetSecurityDescriptorDacl(self, sd, present, dacl, defaulted):
        present._obj.value = 1
        dacl._obj.value = 0xDAC1
        return 1

    def on_SetSecurityInfo(self, handle, kind, info, owner, group, dacl, sacl):
        return 0

    def on_GetSecurityInfo(self, handle, kind, info, owner, group, dacl, sacl, sd):
        owner._obj.value = 0x0517
        sd._obj.value = 0x5D01
        return 0

    def on_ConvertSidToStringSidW(self, sid, out):
        out._obj.value = self._text(USER)
        return 1

    def on_ConvertSecurityDescriptorToStringSecurityDescriptorW(self, sd, revision, info, out, length):
        out._obj.value = self._text(f"D:P(A;;FA;;;{USER})")
        return 1

    def on_GetFileInformationByHandleEx(self, handle, kind, info, size):
        info._obj.FileAttributes = self.attributes.get(handle, 0)
        return 1

    def on_GetFileInformationByHandle(self, handle, info):
        info._obj.nNumberOfLinks = self.links
        return 1

    def on_NtQueryVolumeInformationFile(self, handle, status_block, info, size, kind):
        info._obj.DeviceType, info._obj.Characteristics = self.device
        return 0

    def on_LockFileEx(self, handle, flags, reserved, low, high, overlapped):
        if self.lock_error:
            self.last_error = self.lock_error
            return 0
        return 1

    def on_RtlNtStatusToDosError(self, status):
        return 0


class _Backend(unittest.TestCase):
    world_class = _World

    def setUp(self) -> None:
        self.world = self.world_class()
        for name, value in (("WinDLL", self.world.library), ("get_last_error", self.world.get_last_error)):
            patcher = mock.patch.object(ctypes, name, value, create=True)
            patcher.start()
            self.addCleanup(patcher.stop)
        spec = importlib.util.spec_from_file_location("win32_api_under_a_recorder", API_FILE)
        self.module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.module)
        self.api = self.module.Api()
        from recursion_core.win32.paths import protected_sddl

        self.sddl = protected_sddl(USER)

    def assert_never_write_owner(self) -> None:
        for opened in self.world.opens:
            self.assertEqual(0, opened["access"] & WRITE_OWNER, opened)
        for args in self.world.named("SetSecurityInfo"):
            self.assertEqual(0, args[2] & OWNER_SECURITY_INFORMATION, args)
            self.assertIsNone(args[3], args)


class RepairTests(_Backend):
    def test_a_repair_writes_the_dacl_alone_through_a_second_handle(self) -> None:
        self.api.apply_handle(7, self.sddl)
        self.assertEqual(1, len(self.world.opens))
        again = self.world.opens[0]
        self.assertEqual((7, ""), (again["root"], again["name"]))
        self.assertEqual(self.module.READ_CONTROL | self.module.WRITE_DAC, again["access"])
        self.assertTrue(again["options"] & self.module.FILE_OPEN_REPARSE_POINT)
        writes = self.world.named("SetSecurityInfo")
        self.assertEqual(1, len(writes))
        handle, kind, info, owner, group, dacl, sacl = writes[0]
        self.assertEqual(101, handle)
        self.assertEqual(self.module.DACL_SECURITY_INFORMATION | self.module.PROTECTED_DACL_SECURITY_INFORMATION, info)
        self.assertEqual((None, None, 0xDAC1, None), (owner, group, getattr(dacl, "value", dacl), sacl))
        self.assertIn((101,), self.world.named("CloseHandle"))
        self.assert_never_write_owner()

    def test_a_reparse_point_is_never_repaired(self) -> None:
        from recursion_core.win32.paths import Win32Refused

        self.world.attributes[7] = 0x400
        with self.assertRaises(Win32Refused) as caught:
            self.api.apply_handle(7, self.sddl)
        self.assertEqual("reparse_point", caught.exception.reason)
        self.assertEqual([], self.world.opens)
        self.assertEqual([], self.world.named("SetSecurityInfo"))

    def test_the_owner_is_read_but_never_written(self) -> None:
        seen = self.api.describe(7)
        self.assertEqual((False, False, USER, f"D:P(A;;FA;;;{USER})"),
                         (seen.is_dir, seen.is_reparse, seen.owner, seen.dacl))
        reads = self.world.named("GetSecurityInfo")
        self.assertEqual(self.module.OWNER_SECURITY_INFORMATION | self.module.DACL_SECURITY_INFORMATION, reads[0][2])
        self.assertEqual([], self.world.named("SetSecurityInfo"))


ADMIN = "S-1-5-21-111-222-333-500"
EVERYONE = "S-1-1-0"
# What ConvertStringSidToSidW answers for each alias: a SID pointer, which ConvertSidToStringSidW turns into text.
ALIASES = {"LA": (0x1A00, ADMIN), "WD": (0x1A01, EVERYONE)}


class _AliasWorld(_World):
    """Windows that writes the DACL trustee as an SDDL alias, the way it does for the built-in Administrator."""

    def __init__(self) -> None:
        super().__init__()
        self.dacl_text = "D:P(A;;FA;;;LA)"
        self.owner_text = ADMIN

    def on_ConvertSecurityDescriptorToStringSecurityDescriptorW(self, sd, revision, info, out, length):
        out._obj.value = self._text(self.dacl_text)
        return 1

    def on_ConvertStringSidToSidW(self, text, out):
        if text not in ALIASES:
            return 0
        out._obj.value = ALIASES[text][0]
        return 1

    def on_ConvertSidToStringSidW(self, sid, out):
        value = getattr(sid, "value", sid)
        by_pointer = {pointer: numeric for pointer, numeric in ALIASES.values()}
        out._obj.value = self._text(by_pointer.get(value, self.owner_text))
        return 1


class AliasTrusteeTests(_Backend):
    world_class = _AliasWorld

    def test_an_alias_trustee_is_read_back_as_its_numeric_sid(self) -> None:
        from recursion_core.win32.paths import user_only_dacl

        seen = self.api.describe(7)
        self.assertEqual((ADMIN, f"D:P(A;;FA;;;{ADMIN})"), (seen.owner, seen.dacl))
        self.assertEqual([("LA",)], [args[:1] for args in self.world.named("ConvertStringSidToSidW")])
        self.assertIn((0x1A00,), [(getattr(args[0], "value", args[0]),)
                                  for args in self.world.named("ConvertSidToStringSidW")])
        self.assertIn((0x1A00,), [(getattr(args[0], "value", args[0]),) for args in self.world.named("LocalFree")])
        self.assertTrue(user_only_dacl(seen.dacl, ADMIN))
        self.assertFalse(user_only_dacl(seen.dacl, USER))

    def test_everyone_as_an_alias_is_still_refused(self) -> None:
        from recursion_core.win32.paths import user_only_dacl

        self.world.dacl_text = "D:P(A;;FA;;;WD)"
        seen = self.api.describe(7)
        self.assertEqual(f"D:P(A;;FA;;;{EVERYONE})", seen.dacl)
        for sid in (ADMIN, USER, EVERYONE):
            with self.subTest(sid=sid):
                self.assertFalse(user_only_dacl(seen.dacl, sid))

    def test_a_numeric_trustee_is_not_converted_and_an_unknown_alias_is_kept_and_refused(self) -> None:
        from recursion_core.win32.paths import user_only_dacl

        self.world.dacl_text = f"D:P(A;;FA;;;{ADMIN})"
        self.assertEqual(f"D:P(A;;FA;;;{ADMIN})", self.api.describe(7).dacl)
        self.assertEqual([], self.world.named("ConvertStringSidToSidW"))
        self.world.dacl_text = "D:P(A;;FA;;;QQ)"
        seen = self.api.describe(7)
        self.assertEqual("D:P(A;;FA;;;QQ)", seen.dacl)
        self.assertFalse(user_only_dacl(seen.dacl, ADMIN))

    def test_each_ace_is_expanded_and_a_conditional_ace_is_left_alone(self) -> None:
        expand = self.module._expand_dacl_trustees
        self.assertEqual(f"D:PAI(A;;FA;;;{ADMIN})(A;OICI;FR;;;{EVERYONE})(A;;FA;;;)",
                         expand("D:PAI(A;;FA;;;LA)(A;OICI;FR;;;WD)(A;;FA;;;)"))
        conditional = '(XA;;FX;;;LA;(@User.Title=="PM"))'
        self.assertEqual("D:P" + conditional, expand("D:P" + conditional))


class AnchoredOpenTests(_Backend):
    def test_a_folder_is_opened_by_one_name_relative_to_its_parent_and_not_followed(self) -> None:
        handle = self.api.open_dir(5, "Users")
        self.assertEqual(101, handle)
        opened = self.world.opens[0]
        self.assertEqual((5, "Users", self.module.FILE_OPEN), (opened["root"], opened["name"], opened["disposition"]))
        self.assertEqual(self.module.FILE_DIRECTORY_FILE | self.module.FILE_OPEN_REPARSE_POINT, opened["options"])
        self.assertEqual(self.module.FILE_READ_ATTRIBUTES | self.module.READ_CONTROL, opened["access"])
        self.assertEqual(SHARE_ALL, opened["share"])
        self.assertEqual(0, opened["attributes"] & OBJ_INHERIT)

    def test_a_missing_folder_is_none_and_a_file_is_refused(self) -> None:
        from recursion_core.win32.paths import Win32Refused

        self.world.status = {"gone": STATUS["not_found"], "afile": STATUS["not_a_directory"]}
        self.assertIsNone(self.api.open_dir(5, "gone"))
        with self.assertRaises(Win32Refused) as caught:
            self.api.open_dir(5, "afile")
        self.assertEqual("path_refused", caught.exception.reason)

    def test_a_name_that_is_not_one_name_is_refused_before_any_open(self) -> None:
        from recursion_core.win32.paths import Win32Refused

        for name in ("a\\b", "a/b", "", ".", "..", "a\0b"):
            for call in (lambda: self.api.open_dir(5, name), lambda: self.api.create_dir(5, name, self.sddl),
                         lambda: self.api.open_lock(5, name, self.sddl)):
                with self.subTest(name=name), self.assertRaises(Win32Refused) as caught:
                    call()
                self.assertEqual("path_refused", caught.exception.reason)
        self.assertEqual([], self.world.opens)

    def test_the_state_directory_is_created_by_name_with_its_owner_in_the_descriptor(self) -> None:
        self.assertEqual(101, self.api.create_dir(5, "Recursion", self.sddl))
        made = self.world.opens[0]
        self.assertEqual((5, "Recursion", self.module.FILE_CREATE, 0x5D00),
                         (made["root"], made["name"], made["disposition"], made["sd"]))
        self.assertTrue(made["options"] & self.module.FILE_DIRECTORY_FILE)
        self.assertTrue(made["options"] & self.module.FILE_OPEN_REPARSE_POINT)
        converted = self.world.named("ConvertStringSecurityDescriptorToSecurityDescriptorW")
        self.assertTrue(converted[0][0].startswith(f"O:{USER}G:{USER}D:P"))
        self.world.status = {"Recursion": STATUS["collision"]}
        with self.assertRaises(FileExistsError):
            self.api.create_dir(5, "Recursion", self.sddl)
        self.assert_never_write_owner()

    def test_the_drive_root_is_the_only_path_opened_and_it_is_not_followed(self) -> None:
        self.api.open_root("C:\\")
        opened = self.world.opens[0]
        self.assertEqual("C:\\", opened["name"])
        self.assertIsNone(opened["security"])
        self.assertTrue(opened["flags"] & self.module.FILE_FLAG_OPEN_REPARSE_POINT)
        self.assertTrue(opened["flags"] & self.module.FILE_FLAG_BACKUP_SEMANTICS)
        self.assertEqual(0, opened["access"] & WRITE_OWNER)


class LockTests(_Backend):
    def test_the_lock_file_is_opened_by_name_shared_and_not_inherited(self) -> None:
        self.assertEqual(101, self.api.open_lock(5, "recursion-daemon.lock", self.sddl))
        opened = self.world.opens[0]
        self.assertEqual((5, "recursion-daemon.lock", self.module.FILE_OPEN_IF, 0x5D00),
                         (opened["root"], opened["name"], opened["disposition"], opened["sd"]))
        self.assertEqual(SHARE_ALL, opened["share"])
        self.assertEqual(0, opened["attributes"] & OBJ_INHERIT)
        self.assertEqual(self.module.FILE_NON_DIRECTORY_FILE | self.module.FILE_OPEN_REPARSE_POINT, opened["options"])
        self.assertEqual(self.module.FILE_READ_ATTRIBUTES | self.module.READ_CONTROL, opened["access"])
        self.assert_never_write_owner()

    def test_a_folder_at_the_lock_name_is_refused(self) -> None:
        from recursion_core.win32.paths import Win32Refused

        self.world.status = {"recursion-daemon.lock": STATUS["is_a_directory"]}
        with self.assertRaises(Win32Refused) as caught:
            self.api.open_lock(5, "recursion-daemon.lock", self.sddl)
        self.assertEqual("path_refused", caught.exception.reason)

    def test_the_hold_is_an_exclusive_byte_lock_taken_without_waiting(self) -> None:
        held = self.api.lock(9)
        again = self.world.opens[0]
        self.assertEqual((9, ""), (again["root"], again["name"]))
        self.assertEqual(self.module.GENERIC_READ | self.module.SYNCHRONIZE, again["access"])
        self.assertEqual(self.module.FILE_SHARE_READ | self.module.FILE_SHARE_WRITE, again["share"])
        self.assertEqual(0, again["share"] & self.module.FILE_SHARE_DELETE)
        self.assertEqual(0, again["attributes"] & OBJ_INHERIT)
        self.assertTrue(again["options"] & self.module.FILE_NON_DIRECTORY_FILE)
        locks = self.world.named("LockFileEx")
        self.assertEqual(1, len(locks))
        self.assertEqual((held, 0x3, 0, 1, 0), locks[0][:5])
        self.api.release_handle(held)
        self.assertEqual((held, 0, 1, 0), self.world.named("UnlockFileEx")[0][:4])
        names = [name for name, _args in self.world.calls]
        self.assertLess(names.index("UnlockFileEx"), len(names) - 1 - names[::-1].index("CloseHandle"))
        self.assertIn((held,), self.world.named("CloseHandle"))

    def test_a_held_lock_is_a_sharing_violation_and_the_second_handle_is_closed(self) -> None:
        from recursion_core.win32.paths import SharingViolation

        self.world.lock_error = 33
        with self.assertRaises(SharingViolation):
            self.api.lock(9)
        self.assertEqual([(101,)], self.world.named("CloseHandle"))
        self.assertEqual([], self.world.named("UnlockFileEx"))

    def test_links_and_the_volume_are_read_from_the_handle(self) -> None:
        self.world.links = 2
        self.assertEqual(2, self.api.links(9))
        for device, local in (((0x7, 0x0), True), ((0x7, 0x10), False), ((0x7, 0x1), False), ((0x14, 0x10), False),
                              ((0x14, 0x0), False), ((0x2, 0x0), False)):
            with self.subTest(device=device):
                self.world.device = device
                self.assertIs(local, self.api.local_volume(9))

    def test_only_the_held_lock_omits_file_share_delete(self) -> None:
        root = self.api.open_root("C:\\")
        folder = self.api.open_dir(root, "Recursion")
        created = self.api.create_dir(root, "Made", self.sddl)
        opened = self.api.open_lock(folder, "recursion-daemon.lock", self.sddl)
        self.api.apply_handle(opened, self.sddl)
        held = self.api.lock(opened)
        for handle in (held, opened, created, folder, root):
            self.api.release_handle(handle)
        shares = [entry["share"] for entry in self.world.opens]
        self.assertEqual([SHARE_ALL, SHARE_ALL, SHARE_ALL, SHARE_ALL, SHARE_ALL,
                          self.module.FILE_SHARE_READ | self.module.FILE_SHARE_WRITE], shares)
        self.assertEqual(0, shares[-1] & self.module.FILE_SHARE_DELETE)

    def test_a_whole_acquire_never_asks_for_write_owner(self) -> None:
        root = self.api.open_root("C:\\")
        folder = self.api.open_dir(root, "Recursion")
        opened = self.api.open_lock(folder, "recursion-daemon.lock", self.sddl)
        self.api.apply_handle(opened, self.sddl)
        held = self.api.lock(opened)
        for handle in (held, opened, folder, root):
            self.api.release_handle(handle)
        self.assert_never_write_owner()
        self.assertEqual(1, len(self.world.named("SetSecurityInfo")))


class SourceTests(unittest.TestCase):
    def test_write_owner_is_named_nowhere_and_the_owner_flag_only_where_it_is_read(self) -> None:
        tree = ast.parse(API_FILE.read_text(encoding="utf-8"))
        names = [node for node in ast.walk(tree) if isinstance(node, ast.Name)]
        self.assertEqual([], [node.lineno for node in names if node.id == "WRITE_OWNER"])
        readers = {node.name for node in ast.walk(tree) if isinstance(node, ast.FunctionDef)
                   and any(isinstance(inner, ast.Name) and inner.id == "OWNER_SECURITY_INFORMATION"
                           for inner in ast.walk(node))}
        self.assertEqual({"_read_security"}, readers)
        for node in ast.walk(tree):
            if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                    and node.func.attr == "SetSecurityInfo"):
                owner = node.args[3]
                self.assertTrue(isinstance(owner, ast.Constant) and owner.value is None, ast.dump(owner))

    def test_no_open_passes_obj_inherit(self) -> None:
        tree = ast.parse(API_FILE.read_text(encoding="utf-8"))
        self.assertEqual([], [node.lineno for node in ast.walk(tree) if isinstance(node, ast.Name)
                              and node.id in ("OBJ_INHERIT", "HANDLE_FLAG_INHERIT")])
        inherited = [node.lineno for node in ast.walk(tree) if isinstance(node, ast.Assign)
                     and any(isinstance(target, ast.Attribute) and target.attr == "bInheritHandle"
                             for target in node.targets)
                     and not (isinstance(node.value, ast.Constant) and node.value.value is False)]
        self.assertEqual([], inherited)


if __name__ == "__main__":
    unittest.main()
