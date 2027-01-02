"""Path validation for NtCreateFile with and without a parent handle."""

from recursion_core.win32.paths import Win32Refused
from recursion_core.win32.tests.test_backend_calls import _Backend


class NtOpenPathTests(_Backend):
    def test_full_path_without_parent_reaches_nt_create_file_intact(self):
        api = self.module
        for root in (0, None):
            for path in (r"\??\C:\runs\run1", r"C:\runs\run1"):
                with self.subTest(root=root, path=path):
                    status, handle = api._nt_open(
                        root, path, 0x00100003, api.FILE_OPEN,
                        api.FILE_DIRECTORY_FILE | api.FILE_SYNCHRONOUS_IO_NONALERT,
                    )
                    self.assertEqual(status, 0)
                    self.assertIsNotNone(handle)
                    opened = self.world.opens[-1]
                    self.assertIsNone(opened["root"])
                    self.assertEqual(opened["name"], path)

    def test_parent_handle_refuses_full_paths_and_traversal(self):
        for name in (r"\??\C:\runs\run1", r"C:\runs\run1", r"runs\run1", r"..\run1", "../run1"):
            with self.subTest(name=name), self.assertRaisesRegex(Win32Refused, "^path_refused$"):
                self.module._nt_open(7, name, 0, self.module.FILE_OPEN, self.module.FILE_DIRECTORY_FILE)
        self.assertEqual(self.world.opens, [])

    def test_without_parent_requires_a_nonempty_bounded_string_without_nul(self):
        for root in (0, None):
            for name in ("", None, b"runs", "C:\\runs\0suffix", "C:\\" + "x" * 32764):
                with self.subTest(root=root, kind=type(name)), self.assertRaisesRegex(Win32Refused, "^path_refused$"):
                    self.module._nt_open(root, name, 0, self.module.FILE_OPEN, self.module.FILE_DIRECTORY_FILE)
        self.assertEqual(self.world.opens, [])
