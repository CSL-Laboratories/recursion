#!/usr/bin/env python3
"""Markdown, fence, comment, entity, and RFC 5322 address regression tests for licence_checks."""
from __future__ import annotations

import importlib.util
import re
import sys
import tempfile
import unittest
from email.headerregistry import Address
from pathlib import Path
from unittest import mock

TOOLS_DIR = Path(__file__).resolve().parent
RELEASE_DIR = TOOLS_DIR / "release"


def _load_licence_checks():
    spec = importlib.util.spec_from_file_location("licence_checks_md_sut", RELEASE_DIR / "licence_checks.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules["licence_checks_md_sut"] = mod
    spec.loader.exec_module(mod)
    return mod


lc = _load_licence_checks()


class SecurityMarkdownTests(unittest.TestCase):
    """CommonMark section, fence, comment, entity, and address rules for SECURITY.md."""

    EMAIL_PROBLEM = "SECURITY.md holds an e-mail address that is not its contact (CONTACT)"

    def setUp(self) -> None:
        scratch = tempfile.TemporaryDirectory(prefix="licence-md-")
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name) / "tree"
        self.root.mkdir()
        for rel in lc.FILES:
            (self.root / rel).write_bytes((lc.ROOT / rel).read_bytes().replace(b"\r\n", b"\n"))

    def found(self) -> list[str]:
        return lc.problems(self.root)

    def assertNamed(self, pattern: str) -> None:
        found = self.found()
        self.assertTrue(any(re.search(pattern, p) for p in found), f"no problem matches {pattern!r}: {found}")

    def edit(self, rel: str, old: str, new: str) -> None:
        path = self.root / rel
        text = path.read_text(encoding="utf-8")
        self.assertIn(old, text)
        path.write_text(text.replace(old, new, 1), encoding="utf-8", newline="\n")

    def wrap(self, rel: str, before: str, after: str = "") -> None:
        path = self.root / rel
        path.write_text(before + path.read_text(encoding="utf-8") + after, encoding="utf-8", newline="\n")

    @staticmethod
    def other(value: str) -> str:
        return value if value != lc.CONTACT else value[:1] + "x" + value[1:]

    def assert_security_parts_absent(self) -> None:
        found = self.found()
        self.assertIn("SECURITY.md has no '## Supported versions'", found)
        self.assertIn("SECURITY.md has no '## Scope'", found)

    def test_security_without_a_part_or_a_sentence(self) -> None:
        for removed in (
            "## Reporting a vulnerability\n", "## Supported versions\n", "## Scope\n",
            "## What the code defends, and what it does not yet\n",
            f"Report it privately to {lc.CONTACT}.",
            "Please do not report a suspected vulnerability in a public issue",
        ):
            with self.subTest(removed=removed):
                saved = (self.root / "SECURITY.md").read_bytes()
                self.edit("SECURITY.md", removed, "")
                self.assertNamed(r"^SECURITY\.md (has no|does not say) " + re.escape(repr(removed.strip())))
                (self.root / "SECURITY.md").write_bytes(saved)

    def test_a_security_heading_starts_its_line(self) -> None:
        self.edit("SECURITY.md", "## Scope\n", "Out of line: ## Scope\n")
        self.assertNamed(r"^SECURITY\.md has no '## Scope'")

    def test_security_parts_hidden_from_the_reader(self) -> None:
        text = (self.root / "SECURITY.md").read_text(encoding="utf-8")
        for wrapped in ("<!--\n" + text + "-->\n", "```\n" + text + "```\n"):
            with self.subTest(wrapped=wrapped[:4]):
                (self.root / "SECURITY.md").write_text(wrapped, encoding="utf-8", newline="\n")
                for part in (
                    "## Reporting a vulnerability", "## Supported versions", "## Scope",
                    "## What the code defends, and what it does not yet",
                ):
                    self.assertIn(f"SECURITY.md has no {part!r}", self.found())

    def test_security_tilde_fence_is_not_policy_sections(self) -> None:
        self.wrap("SECURITY.md", "~~~\n", "~~~\n")
        self.assert_security_parts_absent()

    def test_security_indented_fence_is_not_policy_sections(self) -> None:
        self.wrap("SECURITY.md", " ```\n", " ```\n")
        self.assert_security_parts_absent()

    def test_security_unclosed_fence_is_not_policy_sections(self) -> None:
        self.wrap("SECURITY.md", "```\n")
        self.assert_security_parts_absent()

    def test_fenced_policy_has_no_required_visible_parts(self) -> None:
        text = (self.root / "SECURITY.md").read_text(encoding="utf-8")
        variants = {
            "tilde": "~~~markdown\n" + text + "~~~\n",
            "indent-1": " ```markdown\n" + text + " ```\n",
            "indent-2": "  ```markdown\n" + text + "  ```\n",
            "indent-3": "   ```markdown\n" + text + "   ```\n",
            "no-closing-fence": "```markdown\n" + text,
            "shorter-inner-fence": "````markdown\n```\n" + text + "````\n",
        }
        for name, wrapped in variants.items():
            with self.subTest(variant=name):
                (self.root / "SECURITY.md").write_text(wrapped, encoding="utf-8", newline="\n")
                self.assertIn("SECURITY.md has no '## Scope'", self.found())

    def test_security_code_block_cannot_publish_another_contact(self) -> None:
        self.wrap("SECURITY.md", "", f"\n```text\nContact: {self.other('contact@example.invalid')}\n```\n")
        self.assertIn(self.EMAIL_PROBLEM, self.found())

    def test_security_comment_cannot_publish_another_address_in_source(self) -> None:
        self.wrap("SECURITY.md", "", f"\n<!-- {self.other('contact@example.invalid')} -->\n")
        self.assertIn(self.EMAIL_PROBLEM, self.found())

    def test_quoted_and_literal_domain_addresses_are_forbidden(self) -> None:
        text = (self.root / "SECURITY.md").read_text(encoding="utf-8")
        for address in map(self.other, ('"example"@example.invalid', "example@[192.0.2.1]")):
            with self.subTest(address=address):
                self.assertTrue(Address(addr_spec=address).domain)
                (self.root / "SECURITY.md").write_text(
                    text + "\nOr report to " + address + ".\n", encoding="utf-8", newline="\n",
                )
                self.assertIn(self.EMAIL_PROBLEM, self.found())

    def test_addresses_inside_comments_or_code_are_forbidden(self) -> None:
        text = (self.root / "SECURITY.md").read_text(encoding="utf-8")
        address = self.other("example@example.invalid")
        for addition in (f"\n<!-- {address} -->\n", f"\n```text\n{address}\n```\n"):
            with self.subTest(addition=addition):
                (self.root / "SECURITY.md").write_text(text + addition, encoding="utf-8", newline="\n")
                self.assertIn(self.EMAIL_PROBLEM, self.found())

    def test_what_is_and_is_not_a_fence_or_a_comment(self) -> None:
        text = (self.root / "SECURITY.md").read_text(encoding="utf-8")
        for name, wrapped, hidden in (
            ("closed fence", "```\nx\n```\n" + text, False),
            ("longer fence with space", "~~~\nx\n~~~~~ \n" + text, False),
            ("four spaces indented code", "    ```\n" + text, False),
            ("backtick in info string", "``` a`b\n" + text, False),
            ("tilde fence not ended by backticks", "~~~\n```\n" + text + "```\n", True),
            ("fence with trailing text", "```\n``` x\n" + text + "```\n", True),
            ("one-line comment", "<!-- x -->\n" + text, False),
            ("fence inside comment", "<!--\n```\n-->\n" + text, False),
            ("unterminated comment", "<!--\n" + text, True),
            ("short comment 2", "<!-->\n" + text, False),
            ("short comment 3", "<!--->\n" + text, False),
            ("reopened comment on end line", "<!-- a --> <!--\n-->\n" + text, True),
            ("heading after comment block end", text.replace("## Scope\n", "Scope:\n<!-- a -->## Scope\n", 1), True),
            ("heading ends paragraph comment", text.replace("## Scope\n", "Note <!--\n## Scope\n-->\n", 1), False),
            ("comment after heading", text.replace("## Scope\n", "## Scope<!-- proposed -->\n", 1), False),
        ):
            with self.subTest(case=name):
                (self.root / "SECURITY.md").write_text(wrapped, encoding="utf-8", newline="\n")
                if hidden:
                    self.assertIn("SECURITY.md has no '## Scope'", self.found())
                else:
                    self.assertEqual(self.found(), [])

    def test_a_sentence_in_a_one_line_comment_is_hidden(self) -> None:
        sentence = f"Report it privately to {lc.CONTACT}."
        self.edit("SECURITY.md", sentence, f"<!-- {sentence} -->")
        self.assertNamed(r"^SECURITY\.md does not say " + re.escape(repr(sentence)))

    def test_text_beside_a_comment_on_its_line_is_read(self) -> None:
        sentence = f"Report it privately to {lc.CONTACT}."
        self.edit("SECURITY.md", sentence, f"<!-- a -->{sentence}<!-- b -->")
        self.assertEqual(self.found(), [])

    def test_a_comment_in_a_paragraph_hides_its_text_and_no_more(self) -> None:
        sentence = f"Report it privately to {lc.CONTACT}."
        for new, hidden in (
            (f"Write to us. <!-- {sentence} -->", True),
            (f"Write to us. <!--\n{sentence}\n-->", True),
            (f"Write to us. <!--\n\n{sentence}\n\n-->", False),
            (f"Report it <!-- privately -->privately to {lc.CONTACT}.", False),
        ):
            with self.subTest(new=new):
                saved = (self.root / "SECURITY.md").read_bytes()
                self.edit("SECURITY.md", sentence, new)
                if hidden:
                    self.assertNamed(r"^SECURITY\.md does not say " + re.escape(repr(sentence)))
                else:
                    self.assertEqual(self.found(), [])
                (self.root / "SECURITY.md").write_bytes(saved)

    def test_an_empty_security_section(self) -> None:
        text = (self.root / "SECURITY.md").read_text(encoding="utf-8")
        for heading in (
            "## Reporting a vulnerability\n", "## Supported versions\n",
            "## Scope\n", "## What the code defends, and what it does not yet\n",
        ):
            with self.subTest(heading=heading):
                emptied = re.sub(rf"({re.escape(heading)}).*?(\n## |\Z)", r"\1\n\2", text, count=1, flags=re.S)
                self.assertNotEqual(emptied, text)
                (self.root / "SECURITY.md").write_text(emptied, encoding="utf-8", newline="\n")
                self.assertNamed(rf"^SECURITY\.md's section {re.escape(repr(heading.strip()))} is empty")

    def test_security_gutted_to_its_two_sentences(self) -> None:
        (self.root / "SECURITY.md").write_text(
            "Please do not report a suspected vulnerability in a public issue.\n\n"
            f"Report it privately to {lc.CONTACT}.\n", encoding="utf-8", newline="\n",
        )
        found = self.found()
        for part in (
            "## Reporting a vulnerability", "## Supported versions", "## Scope",
            "## What the code defends, and what it does not yet",
        ):
            self.assertIn(f"SECURITY.md has no {part!r}", found)

    def test_security_with_an_address(self) -> None:
        for address in map(self.other, ("jane.doe@example.org", "triage@localhost", "JANE.DOE@EXAMPLE.ORG")):
            with self.subTest(address=address):
                saved = (self.root / "SECURITY.md").read_bytes()
                with (self.root / "SECURITY.md").open("a", encoding="utf-8") as handle:
                    handle.write(f"\nOr write to {address}.\n")
                self.assertNamed(r"^SECURITY\.md holds an e-mail address that is not its contact")
                (self.root / "SECURITY.md").write_bytes(saved)

    def test_a_named_contact_may_be_the_one_address(self) -> None:
        current, named = lc.CONTACT, "security-review@example.invalid"
        with mock.patch.object(lc, "CONTACT", named):
            self.edit("SECURITY.md", current, named)
            self.assertEqual(self.found(), [])
            for line, others in (
                (f"Write to **{named}**, `{named}`, <{named}> or [{named}](mailto:{named}).", False),
                (f"Or write to evil.{named}.", True),
                (f"Or write to {named}.evil.example.", True),
                ('Or write to "security-review"@example.invalid.', True),
                ("Or write to jane.doe@example.org.", True),
                (f"<!-- {named} -->", False),
                (f"<!-- **{named}** -->", True),
                (f"```text\n`{named}`\n```", True),
                ("Or not <!-- jane.doe@example.org -->.", True),
                (f"Write to {named}<!-- a -->.evil.example.", True),
                (f"Write to _{named}_ or ~~{named}~~.", False),
                (f"Or write to *{named}`.", True),
                (f"Or write to #{named}#.", True),
                (f"Or write to evil..{named}.", True),
                (f"Or write to {named}..evil.", True),
                (f"Write to {named}, not to team@.", False),
            ):
                with self.subTest(line=line):
                    saved = (self.root / "SECURITY.md").read_bytes()
                    self.wrap("SECURITY.md", "", "\n" + line + "\n")
                    if others:
                        self.assertNamed(r"^SECURITY\.md holds an e-mail address that is not its contact")
                    else:
                        self.assertEqual(self.found(), [])
                    (self.root / "SECURITY.md").write_bytes(saved)

    def test_an_address_a_reader_sees_is_refused(self) -> None:
        text = (self.root / "SECURITY.md").read_text(encoding="utf-8")
        local, domain = self.other("janet.doe@example.org").rsplit("@", 1)
        first, rest = local.split(".", 1)
        for line in (
            f"Or write to {local}<!-- hidden -->@{domain}.",
            f"Or write to {first}<!--x-->.{rest}@{domain}.",
            f"Or write to {local}&#64;{domain}.",
            f"Or write to {local}&#x40;{domain}.",
            f"Or write to {local}&commat;{domain}.",
            f"Or write to {local}\\@{domain}.",
        ):
            with self.subTest(line=line):
                (self.root / "SECURITY.md").write_text(text + "\n" + line + "\n", encoding="utf-8", newline="\n")
                self.assertIn(self.EMAIL_PROBLEM, self.found())

    def test_every_copy_of_a_section_is_held_not_empty(self) -> None:
        text = (self.root / "SECURITY.md").read_text(encoding="utf-8")
        for changed in (
            text + "\n## Scope\n\n## Scope\n\nMore scope.\n",
            text.replace("## Scope\n", "## Scope\n\n## Scope\n", 1),
        ):
            with self.subTest(changed=changed[-40:]):
                (self.root / "SECURITY.md").write_text(changed, encoding="utf-8", newline="\n")
                self.assertNamed(r"^SECURITY\.md's section '## Scope' is empty")

    def test_what_is_and_is_not_an_address(self) -> None:
        text = (self.root / "SECURITY.md").read_text(encoding="utf-8")
        for block, address in (
            ("@team, team@ and team@. are no address", False),
            ('"open\nquote"@example.invalid', False),
            ('"open\\"@example.invalid', False),
            (self.other('"ended\\\\"@example.invalid'), True),
            (self.other('x"q"@example.invalid'), True),
        ):
            with self.subTest(block=block):
                (self.root / "SECURITY.md").write_text(
                    text + "\n```text\n" + block + "\n```\n", encoding="utf-8", newline="\n",
                )
                if address:
                    self.assertIn(self.EMAIL_PROBLEM, self.found())
                else:
                    self.assertEqual(self.found(), [])

    def test_a_contact_inside_a_longer_local_part_is_another_address(self) -> None:
        named = '"q r"@example.invalid'
        text = (self.root / "SECURITY.md").read_text(encoding="utf-8").replace(lc.CONTACT, named)
        with mock.patch.object(lc, "CONTACT", named):
            for line, other in (
                (f"Write to **{named}**.", False),
                (f"Or write to a.{named}.", True),
                (f"Or write to x{named}.", True),
                (f"Or write to a.{named}..evil.", True),
                ('```text\n"a\\"q r"@example.invalid\n```', True),
            ):
                with self.subTest(line=line):
                    (self.root / "SECURITY.md").write_text(text + "\n" + line + "\n", encoding="utf-8", newline="\n")
                    if other:
                        self.assertIn(self.EMAIL_PROBLEM, self.found())
                    else:
                        self.assertEqual(self.found(), [])

    def test_inline_comment_state_cannot_hide_a_fence(self) -> None:
        text = (self.root / "SECURITY.md").read_text(encoding="utf-8")
        for lead in ("Literal marker: `<!--`\n\n~~~\n-->\n", "Paragraph <!--\n~~~\n-->\n"):
            with self.subTest(lead=lead):
                (self.root / "SECURITY.md").write_text(lead + text + "\n~~~\n", encoding="utf-8", newline="\n")
                self.assertIn("SECURITY.md has no '## Scope'", self.found())

    def test_complete_unapproved_local_part_is_not_contact(self) -> None:
        named = "triage@example.invalid"
        text = (self.root / "SECURITY.md").read_text(encoding="utf-8").replace(lc.CONTACT, named)
        with mock.patch.object(lc, "CONTACT", named):
            for mark in "*`":
                other = "head" + mark + named
                self.assertEqual(Address(addr_spec=other).username, "head" + mark + "triage")
                for before, after in (("\n", "\n"), ("\n~~~\n", "\n~~~\n"), ("\n<!-- ", " -->\n")):
                    with self.subTest(address=other, before=before):
                        (self.root / "SECURITY.md").write_text(
                            text + before + other + after, encoding="utf-8", newline="\n",
                        )
                        self.assertIn(self.EMAIL_PROBLEM, self.found())

    def test_special_only_local_part_is_not_missed(self) -> None:
        text = (self.root / "SECURITY.md").read_text(encoding="utf-8")
        for address in map(self.other, ("*@example.invalid", "`@example.invalid")):
            self.assertTrue(Address(addr_spec=address).domain)
            with self.subTest(address=address):
                (self.root / "SECURITY.md").write_text(text + "\n" + address + "\n", encoding="utf-8", newline="\n")
                self.assertIn(self.EMAIL_PROBLEM, self.found())

    def test_complete_configured_contact_is_allowed(self) -> None:
        source = (self.root / "SECURITY.md").read_text(encoding="utf-8")
        for named in ("security*review@example.invalid", "security`review@example.invalid"):
            Address(addr_spec=named)
            text = source.replace(lc.CONTACT, named)
            with self.subTest(contact=named), mock.patch.object(lc, "CONTACT", named):
                (self.root / "SECURITY.md").write_text(text, encoding="utf-8", newline="\n")
                self.assertEqual(self.found(), [])

    def test_atom_character_guard(self) -> None:
        named = "triage@example.invalid"
        text = (self.root / "SECURITY.md").read_text(encoding="utf-8").replace(lc.CONTACT, named)
        with mock.patch.object(lc, "CONTACT", named):
            for mark in "!#$%&'*+-/=?^_`{|}~":
                other = "head" + mark + named
                Address(addr_spec=other)
                with self.subTest(address=other):
                    (self.root / "SECURITY.md").write_text(text + "\n" + other + "\n", encoding="utf-8", newline="\n")
                    self.assertIn(self.EMAIL_PROBLEM, self.found())

    def test_rfc_atom_characters_in_source_are_addresses(self) -> None:
        text = (self.root / "SECURITY.md").read_text(encoding="utf-8")
        for address in map(self.other, ("*@example.invalid", "`@example.invalid")):
            for before, after in (("\n", "\n"), ("\n<!-- ", " -->\n"), ("\n```text\n", "\n```\n")):
                with self.subTest(address=address, before=before):
                    self.assertEqual(Address(addr_spec=address).addr_spec, address)
                    (self.root / "SECURITY.md").write_text(
                        text + before + address + after, encoding="utf-8", newline="\n",
                    )
                    self.assertIn(self.EMAIL_PROBLEM, self.found())

    def test_atom_containing_contact_is_a_different_address(self) -> None:
        named = "security@example.invalid"
        text = (self.root / "SECURITY.md").read_text(encoding="utf-8").replace(lc.CONTACT, named)
        for address in ("evil*" + named, "evil`" + named):
            with self.subTest(address=address), mock.patch.object(lc, "CONTACT", named):
                self.assertEqual(Address(addr_spec=address).username, address.split("@")[0])
                (self.root / "SECURITY.md").write_text(
                    text + "\n```text\n" + address + "\n```\n", encoding="utf-8", newline="\n",
                )
                self.assertIn(self.EMAIL_PROBLEM, self.found())

    def test_backslash_mailbox_is_not_lost_in_inline_code(self) -> None:
        address = self.other('"audit' + "\\\\" + '"@example.invalid')
        self.assertTrue(Address(addr_spec=address).domain)
        text = (self.root / "SECURITY.md").read_text(encoding="utf-8")
        for extra in (address, "`" + address + "`"):
            with self.subTest(extra=extra):
                (self.root / "SECURITY.md").write_text(text + "\n" + extra + "\n", encoding="utf-8", newline="\n")
                self.assertIn(self.EMAIL_PROBLEM, self.found())

    def test_at_inside_contact_is_not_a_second_address(self) -> None:
        current = lc.CONTACT
        text = (self.root / "SECURITY.md").read_text(encoding="utf-8")
        for named in ('"audit@desk"@example.invalid', "audit@[desk@inbox]"):
            self.assertTrue(Address(addr_spec=named).domain)
            with self.subTest(named=named), mock.patch.object(lc, "CONTACT", named):
                (self.root / "SECURITY.md").write_text(text.replace(current, named), encoding="utf-8", newline="\n")
                self.assertEqual(self.found(), [])

    def test_quoted_source_cannot_become_contact(self) -> None:
        current, named = lc.CONTACT, '"audit"@example.invalid'
        other = '"evil \\"audit"@example.invalid'
        self.assertNotEqual(Address(addr_spec=other).username, Address(addr_spec=named).username)
        text = (self.root / "SECURITY.md").read_text(encoding="utf-8").replace(current, named)
        with mock.patch.object(lc, "CONTACT", named):
            (self.root / "SECURITY.md").write_text(text + "\n" + other + "\n", encoding="utf-8", newline="\n")
            self.assertIn(self.EMAIL_PROBLEM, self.found())

    def test_literal_tilde_runs_are_not_contact_markup(self) -> None:
        current, named = lc.CONTACT, "security@example.invalid"
        text = (self.root / "SECURITY.md").read_text(encoding="utf-8").replace(current, named)
        with mock.patch.object(lc, "CONTACT", named):
            for marks in ("~~~", "~~~~"):
                with self.subTest(marks=marks):
                    (self.root / "SECURITY.md").write_text(
                        text + "\nOr write to " + marks + named + marks + ".\n", encoding="utf-8", newline="\n",
                    )
                    self.assertIn(self.EMAIL_PROBLEM, self.found())

    def test_literal_comment_markers_do_not_hide_sentence(self) -> None:
        sentence = f"Report it privately to {lc.CONTACT}."
        text = (self.root / "SECURITY.md").read_text(encoding="utf-8")
        for replacement in (
            "A marker is `<!--`. " + sentence + " Its end is `-->`.",
            "The text \\<!-- " + sentence + " --> is literal.",
        ):
            with self.subTest(replacement=replacement):
                (self.root / "SECURITY.md").write_text(
                    text.replace(sentence, replacement), encoding="utf-8", newline="\n",
                )
                self.assertEqual(self.found(), [])

    def test_unterminated_marker_does_not_hide_same_paragraph_sentence(self) -> None:
        sentence = f"Report it privately to {lc.CONTACT}."
        self.edit("SECURITY.md", sentence, "A marker is `<!--`. " + sentence)
        self.assertEqual(self.found(), [])

    def test_container_comment_cannot_expose_policy(self) -> None:
        text = (self.root / "SECURITY.md").read_text(encoding="utf-8")
        for lead in ("- <!--\n\n", "> <!--\n\n", "1. <!--\n\n"):
            with self.subTest(lead=lead):
                (self.root / "SECURITY.md").write_text(lead + text, encoding="utf-8", newline="\n")
                self.assertIn("SECURITY.md has no '## Scope'", self.found())

    def test_a_comment_a_quote_or_a_list_item_opens_ends_inside_it(self) -> None:
        text = (self.root / "SECURITY.md").read_text(encoding="utf-8")
        for lead, hidden in (
            ("> <!--\n> a note\n> -->\n\n", False),
            ("- <!-- a\n  note -->\n\n", False),
            ("- <!-- a\n\n  note -->\n\n", False),
            ("> <!--\n-->\n", True),
            ("- <!--\n\n-->\n", True),
            ("> - <!--\n> -->\n", True),
        ):
            with self.subTest(lead=lead):
                (self.root / "SECURITY.md").write_text(lead + text, encoding="utf-8", newline="\n")
                if hidden:
                    self.assertIn("SECURITY.md has no '## Scope'", self.found())
                else:
                    self.assertEqual(self.found(), [])

    def test_a_paragraph_ends_at_a_list_item_a_deeper_quote_or_a_rule(self) -> None:
        sentence = f"Report it privately to {lc.CONTACT}."
        for new in (
            f"Write to us <!--\n- {sentence}\n-->",
            f"Write to us <!--\n> {sentence}\n> -->",
            f"Write to us <!--\n***\n{sentence}\n-->",
            f"Write to us <!--\n1. {sentence}\n-->",
            f"1. Write to us <!--\n2. {sentence}\n-->",
            f"> Write to us <!--\n>\n> {sentence}\n> -->",
        ):
            with self.subTest(new=new):
                saved = (self.root / "SECURITY.md").read_bytes()
                self.edit("SECURITY.md", sentence, new)
                self.assertEqual(self.found(), [])
                (self.root / "SECURITY.md").write_bytes(saved)

    def test_a_lazy_line_stays_in_its_block_quote_paragraph(self) -> None:
        sentence = f"Report it privately to {lc.CONTACT}."
        self.edit("SECURITY.md", sentence, f"> Write to us. <!--\n{sentence}\n> -->")
        self.assertNamed(r"^SECURITY\.md does not say " + re.escape(repr(sentence)))

    def test_script_and_style_hide_what_they_hold(self) -> None:
        text = (self.root / "SECURITY.md").read_text(encoding="utf-8")
        for wrapped, hidden in (
            ("<script>\n" + text + "</script>\n", True),
            ('<STYLE type="text/css">\n' + text, True),
            ("<script>var x;</script>\n" + text, False),
            ("<STYLE>p {}</STYLE>\n" + text, False),
            ("<STYLE>p {}</style>\n" + text, False),
            ("<scripts>\n" + text, False),
        ):
            with self.subTest(wrapped=wrapped[:24]):
                (self.root / "SECURITY.md").write_text(wrapped, encoding="utf-8", newline="\n")
                if hidden:
                    self.assertIn("SECURITY.md has no '## Scope'", self.found())
                else:
                    self.assertEqual(self.found(), [])
        sentence = f"Report it privately to {lc.CONTACT}."
        (self.root / "SECURITY.md").write_text(
            text.replace(sentence, "<script>x</script>" + sentence), encoding="utf-8", newline="\n",
        )
        self.assertEqual(self.found(), [])

    def test_only_markdown_wrapping_makes_the_contact(self) -> None:
        named = "security@example.invalid"
        text = (self.root / "SECURITY.md").read_text(encoding="utf-8").replace(lc.CONTACT, named)
        with mock.patch.object(lc, "CONTACT", named):
            for line, other in (
                (f"Write to ***{named}***, _*{named}*_, ~{named}~ or ``{named}``.", False),
                (f"Or write to `*{named}*`.", True),
                (f"Or write to *{named}**.", True),
                (f"Or write to ~~~{named}~~~.", True),
                (f"Or write to `{named}``.", True),
            ):
                with self.subTest(line=line):
                    (self.root / "SECURITY.md").write_text(text + "\n" + line + "\n", encoding="utf-8", newline="\n")
                    if other:
                        self.assertIn(self.EMAIL_PROBLEM, self.found())
                    else:
                        self.assertEqual(self.found(), [])

    def test_code_spans_are_read_as_written(self) -> None:
        named = "security@example.invalid"
        text = (self.root / "SECURITY.md").read_text(encoding="utf-8").replace(lc.CONTACT, named)
        with mock.patch.object(lc, "CONTACT", named):
            for line, other in (
                ("Code: `jane\\@example.org` and `jane&#64;example.org`.", False),
                ("Text: jane\\@example.org and jane&#64;example.org.", True),
            ):
                with self.subTest(line=line):
                    (self.root / "SECURITY.md").write_text(text + "\n" + line + "\n", encoding="utf-8", newline="\n")
                    if other:
                        self.assertIn(self.EMAIL_PROBLEM, self.found())
                    else:
                        self.assertEqual(self.found(), [])

    def test_quoted_contact_with_at_in_local_part(self) -> None:
        named = '"audit@desk"@example.invalid'
        self.assertEqual(Address(addr_spec=named).username, "audit@desk")
        self.edit("SECURITY.md", lc.CONTACT, named)
        with mock.patch.object(lc, "CONTACT", named):
            self.assertEqual(self.found(), [])

    def test_contact_with_literal_ampersand_head(self) -> None:
        named = "security&notices@example.invalid"
        self.assertEqual(Address(addr_spec=named).addr_spec, named)
        self.edit("SECURITY.md", lc.CONTACT, named)
        with mock.patch.object(lc, "CONTACT", named):
            self.assertEqual(self.found(), [])

    def test_a_character_reference_needs_its_semicolon(self) -> None:
        named = "jane&amp@example.org"
        text = (self.root / "SECURITY.md").read_text(encoding="utf-8").replace(lc.CONTACT, named)
        with mock.patch.object(lc, "CONTACT", named):
            for line, other in (
                ("Or write to jane&amp&#64;example.org.", False),
                ("Or write to jane&amp;&#64;example.org.", True),
            ):
                with self.subTest(line=line):
                    (self.root / "SECURITY.md").write_text(text + "\n" + line + "\n", encoding="utf-8", newline="\n")
                    if other:
                        self.assertIn(self.EMAIL_PROBLEM, self.found())
                    else:
                        self.assertEqual(self.found(), [])


if __name__ == "__main__":
    unittest.main()
