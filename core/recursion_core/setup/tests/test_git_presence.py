import unittest

from recursion_core.setup.observe import _allow_git


class GitPresence(unittest.TestCase):
    def test_remaining_sections(self):
        data = b'[User "a]b"] ; note\nName =\n[core]\nemail = x\n'
        self.assertEqual(_allow_git(data), {"user_email_present": False, "user_name_present": True})
        data += b"[user]\nEMAIL = y\n[other]\nname = z\n"
        self.assertEqual(_allow_git(data), {"user_email_present": True, "user_name_present": True})
        self.assertIsNone(_allow_git(data + b"\xff"))
