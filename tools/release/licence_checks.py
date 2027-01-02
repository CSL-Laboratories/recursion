#!/usr/bin/env python3
"""Checks for the licence files (lane RELEASE). Run this file from the repository root:

    python -X utf8 -B tools/release/licence_checks.py
    python -X utf8 -B tools/release/licence_checks.py --release

`problems(root)` names, one sentence each, every rule the four files at `root` (a path or a string)
break:
- LICENSE is the Apache License 2.0 text unmodified, byte for byte as published at
  https://www.apache.org/licenses/LICENSE-2.0.txt, held as a regular file (never a symlink or
  reparse point). In a git checkout that tracks it, its blob in the index and its blob in HEAD
  (when there is one) are each read in one batched `git cat-file --batch-command` session with
  case-insensitive GIT_* env scrubbing and strict framing checks, and held byte for byte; the file
  on disk may differ from them only in line endings, which a Windows checkout changes. Anywhere else
  the file on disk is held byte for byte. Where git cannot run at all the disk is read alone, as
  outside one; a git that does not answer within GIT_TIMEOUT seconds or exits non-zero is named.
- NOTICE is NOTICE_TEXT, up to line endings: its copyright line is COPYRIGHT, and no other name,
  address or line is added.
- Wherever the four files state a copyright holder, comments and code blocks included, they state
  the one COPYRIGHT names (HOLDER): a line that starts `Copyright <year>`, `Copyright (c)` or
  U+00A9 (with or without a year, or as a character reference such as `&copy;`) is COPYRIGHT word for word, to its end or to the `-->` that ends
  its comment, and `copyright holder is` or `copyright holders are` is followed, its words read over
  line ends, by HOLDER and a full stop (or a single full stop when HOLDER ends with one). COPYRIGHT
  is the one place the line is written: NOTICE_TEXT, SIGN_OFF, these checks and the tests read it
  from there.
- CONTRIBUTING.md has one sign-off section, its heading a line of its own outside HTML comments
  and fenced code blocks, held word for word up to line endings (SIGN_OFF). What the rest of the
  file says is not judged.
- SECURITY.md keeps its four sections, each with a line of its own, omits any draft banner, and says
  that reports go privately to CONTACT and not to a public issue, all outside HTML comments, fenced
  code blocks, indented code blocks, and script/style/template elements; and nowhere in its text,
  comments, code blocks, inline HTML attributes, raw HTML blocks, or mailto: URIs included, does it
  hold an e-mail address but CONTACT. What its sections say is not judged.
Markdown is read block first, as CommonMark reads it; a line ends at LF, CRLF or a lone CR. A line
of three or more backticks or tildes, indented by at most three spaces, opens a fenced code block (a
backtick fence's info string holds no backtick), and a line of the same character, at least as long
and with nothing after it, closes it, or else the end of the file does. A line that starts, after at
most three spaces, with `<!--` opens an HTML comment block, which ends on the first line holding
`-->`; so does one that starts with block-quote or list-item markers and then `<!--`, whose comment
ends on the first line inside that quote or item holding `-->`. A line that starts with `<script`,
`<pre`, `<style`, `<textarea` or `<template` opens raw HTML that ends on the line holding an end tag
of one of the five; so does one that starts with block-quote or list-item markers and then such a
tag, whose raw HTML ends at the end of that quote or item at the latest. A line that starts (at the
left margin or after block-quote/list-item markers) with another tag (one of CommonMark's block
tags, or any tag where no paragraph is open) opens raw HTML that runs to the next blank line or the
end of its container. A browser reads raw HTML's comments, outside its scripts, styles and
templates, as in a comment block; a comment left open hides the rest of the file. A paragraph runs
to a blank line, a block that starts as above, a heading, a rule, a list item or a deeper block quote
(a line without the quote's marker goes on in it). A line indented as code, where no paragraph is
open, is indented code, read as written; after a list item, until a block at the left margin, it
goes on in that item as a paragraph. In a paragraph and in a heading, read left to right, a backslash
escape is its character, a run of backticks (or what an escape leaves of one) opens a code span that
the next run of the same length ends, and a `<!--` outside code spans hides the text up to the next
`-->`, or is text where the paragraph holds none.
A link reference definition at the start of a paragraph renders as nothing, and an attribute value, a
link's destination and a link's title are no text of the page: none of them states a section or a
sentence, though an address in one is still read. A byte order mark at the start of the file is no text.
Then a script, style or template element hides what follows, past the block its start tag is in, up
to its end tag or else to the end of the file, as a browser reads it. A start tag counts in raw HTML,
and in text outside code spans and not escaped, only where an HTML tokenizer would start that
element: not inside a quoted attribute value, and not in a link's destination or title. The element's
source is read in order as one stretch, a code span that fell inside it included, when an address is
looked for there.
An e-mail address is read from each `@` outwards, as RFC 5322 writes one: its local part is the atoms
of RFC 5322's atext and the dots that run up to the `@`, or a quoted string ending there with any
atoms and dots before it; its domain the atoms and dots that run on from the `@`, less a final dot,
or a bracketed literal and any Markdown marks right after it; an `@` inside a quoted local part or a
bracketed domain is that address's own. It is compared whole with CONTACT. The text a reader sees
(comments and indented code taken out) is read as written, and again with Markdown's backslash
escapes and character references (with semicolon in Markdown text, and HTML5 semicolon-optional
numeric character references in raw HTML blocks and inline HTML tag attributes) read outside code
spans and the addresses so found, which stay as written, so that a character so read beside one of
them joins it, and once more with inline tags and link destinations taken out, so that an address they
split is read whole. `mailto:` URIs in HTML attributes, Markdown links, angle brackets, and plain text are
also normalized per WHATWG URL rules (HTML5 entities decoded, ASCII tab/LF/CR stripped, single-pass
percent-decoded, and RFC 5322 comments and `@`-adjacent spaces removed). In visible text CONTACT may
stand wrapped as Markdown wraps text: in a code span (backtick runs of one length, CONTACT exactly
inside), in emphasis (runs of * or _ of one length on each side) or struck through (one or two ~ on
each side), one inside another; three or more ~ are text, and so is a mark escaped or read from a
character reference. In a comment, a fenced code block or indented code nothing is Markdown, so
there it must be CONTACT exactly, a backslash included. The sentence that names CONTACT is held word
for word, so there CONTACT stands bare.
A file larger than SIZE_LIMIT bytes is named, no more than SIZE_LIMIT + 1 bytes of it read (it may
grow after its size is taken), symlinks and reparse points are refused without following links,
FIFOs and non-regular files are refused without blocking, a missing file is named as missing, and
one that cannot be read as such; the work the checks do grows linearly with file size.
`release_problems(root)` adds what must hold before a release: a reporter can write to CONTACT. It
must be one address that email.headerregistry reads back as written, on a domain of two or more
labels that is not a bracketed literal, its last label and its last two not a name kept for examples
and tests (RESERVED_DOMAINS), so a placeholder, a bare word or an example address is named. Run as
`python -X utf8 -B tools/release/licence_checks.py --release`, it prints what it names and exits 1
while it names anything. Whether GitHub's private vulnerability reporting is switched on for the
repository, and whether the mailbox receives mail, no file shows, and this file does not check them.

The split test modules live under `tools/test_licence_checks_*.py` (accounted for by `tools/ci_gate.py`
and discovered by `python -X utf8 -B -m unittest discover -s tools/release -p '*_checks.py'`).
Stdlib only and offline; git is run only when the tree is a git checkout.
"""
from __future__ import annotations

import errno
import hashlib
import os
import re
import stat
import subprocess
import sys
import threading
import unittest
from email.errors import HeaderParseError
from email.headerregistry import Address
from pathlib import Path

if sys.platform == "win32":
    import ctypes
    from ctypes import wintypes
    import msvcrt

if __package__:
    from . import _licence_holders as _holders
    from . import _licence_markdown as _md
else:
    _HERE = str(Path(__file__).resolve().parent)
    if _HERE not in sys.path:
        sys.path.insert(0, _HERE)
    import _licence_holders as _holders
    import _licence_markdown as _md

ROOT = Path(__file__).resolve().parents[2]
FILES = ("LICENSE", "NOTICE", "CONTRIBUTING.md", "SECURITY.md")
SIZE_LIMIT = 1 << 20
GIT_TIMEOUT = 60
_REPARSE_ATTR = 0x400

# https://www.apache.org/licenses/LICENSE-2.0.txt, 11358 bytes.
APACHE_2_0_SHA256 = "cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30"

# The copyright line, written in this one place. NOTICE_TEXT, SIGN_OFF, holder_problems() and the
# tests read it from here.
COPYRIGHT = "Copyright 2026 CSL Laboratories and Contributors"
HOLDER = re.fullmatch(r"Copyright [0-9]{4} (\S.*\S)", COPYRIGHT).group(1)
NOTICE_TEXT = (
    "Recursion\n"
    f"{COPYRIGHT}\n"
    "\n"
    'Licensed under the Apache License, Version 2.0 (the "License"); you may not use\n'
    "the files in this repository except in compliance with the License. A copy of\n"
    "the License is in the file LICENSE.\n"
)

SIGN_OFF_HEADING = "## Sign-off (Developer Certificate of Origin)\n"
SIGN_OFF = (
    "\n"
    "<!-- tools/release/licence_checks.py holds this section word for word (SIGN_OFF): change both together. -->\n"
    "\n"
    "Recursion is licensed under the Apache License 2.0 (`LICENSE`, `NOTICE`); its\n"
    f"copyright holder is {HOLDER}.\n"
    "From the commit that applies the licence on,\n"
    "every commit must carry a sign-off line naming the person who submits it:\n"
    "\n"
    "```text\n"
    "Signed-off-by: Your Name <you@example.com>\n"
    "```\n"
    "\n"
    "`git commit -s` adds it from your Git name and e-mail. By signing off you certify\n"
    "the Developer Certificate of Origin, version 1.1\n"
    "(<https://developercertificate.org/>): that you wrote the change, or otherwise have\n"
    "the right to submit it under the project's licence, and that you understand the\n"
    "change and your sign-off are public and kept for good. Use your real name or the\n"
    "name you are known by, and one identity per person.\n"
    "\n"
    "A sign-off is a person's certification. An automated agent or bot does not add one;\n"
    "a commit an agent prepares is signed off by the person who submits it, and that\n"
    "person makes the certification. A pull request with a commit that lacks a sign-off\n"
    "is not merged. Commits made before the licence was applied carry no sign-off; they\n"
    "are not re-signed.\n"
)

CONTACT = "contact@csl-laboratories.com"
RESERVED_DOMAINS = frozenset({"example", "invalid", "localhost", "test", "example.com", "example.net", "example.org"})
SECURITY_PARTS = (
    "## Reporting a vulnerability\n",
    "## Supported versions\n",
    "## Scope\n",
    "## What the code defends, and what it does not yet\n",
)
PUBLIC_ISSUE = "Please do not report a suspected vulnerability in a public issue"

# Re-export parser/holder symbols for callers and tests.
ATOM = _md.ATOM
RUN = _md.RUN
LITERAL = _md.LITERAL
DECODE = _md.DECODE
DECODE_HTML5 = _md.DECODE_HTML5
MARKUP = _md.MARKUP
FENCE = _md.FENCE
COMMENT_BLOCK = _md.COMMENT_BLOCK
RAW_BLOCK = _md.RAW_BLOCK
RAW_END = _md.RAW_END
SCRIPT = _md.SCRIPT
INDENTED = _md.INDENTED
HTML_BLOCK = _md.HTML_BLOCK
BLOCK_TAGS = _md.BLOCK_TAGS
HEADING = _md.HEADING
QUOTE = _md.QUOTE
ITEM = _md.ITEM
BREAK = _md.BREAK
INLINE = _md.INLINE
SEEN = _md.SEEN
PUNCT = _md.PUNCT
COPYRIGHT_LINE = _holders.COPYRIGHT_LINE
HOLDER_STATEMENT = _holders.HOLDER_STATEMENT
_text = _md._text
_inline = _md._inline
_closes = _md._closes
_containers = _md._containers
_inside = _md._inside
_blocks = _md._blocks
_end_tag = _md._end_tag
_skip_link_ws = _md._skip_link_ws
_link_title_end = _md._link_title_end
_Links = _md._Links
_link_spans = _md._link_spans
_one_tag = _md._one_tag
_attribute_spans = _md._attribute_spans
_merge_spans = _md._merge_spans
_ignore_spans = _md._ignore_spans
_in_spans = _md._in_spans
_html = _md._html
_pieces = _md._pieces
_visible = _md._visible
_visible_from_pieces = _md._visible_from_pieces
_escaped = _md._escaped
_quoted_start = _md._quoted_start
_addresses = _md._addresses
_decoded = _md._decoded
_decoded_html5 = _md._decoded_html5
_mailto_targets = _md._mailto_targets

if sys.platform == "win32":
    class _ByHandleFileInformation(ctypes.Structure):
        _fields_ = (
            ("dwFileAttributes", wintypes.DWORD),
            ("ftCreationTime", wintypes.FILETIME),
            ("ftLastAccessTime", wintypes.FILETIME),
            ("ftLastWriteTime", wintypes.FILETIME),
            ("dwVolumeSerialNumber", wintypes.DWORD),
            ("nFileSizeHigh", wintypes.DWORD),
            ("nFileSizeLow", wintypes.DWORD),
            ("nNumberOfLinks", wintypes.DWORD),
            ("nFileIndexHigh", wintypes.DWORD),
            ("nFileIndexLow", wintypes.DWORD),
        )

    _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _kernel32.CreateFileW.argtypes = (
        wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p,
        wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE,
    )
    _kernel32.CreateFileW.restype = wintypes.HANDLE
    _kernel32.GetFileInformationByHandle.argtypes = (
        wintypes.HANDLE, ctypes.POINTER(_ByHandleFileInformation),
    )
    _kernel32.GetFileInformationByHandle.restype = wintypes.BOOL
    _kernel32.CloseHandle.argtypes = (wintypes.HANDLE,)
    _kernel32.CloseHandle.restype = wintypes.BOOL
    _INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value


def _is_contact(address: str, literal: set[int] | frozenset[int] = frozenset()) -> bool:
    return _md._is_contact(address, CONTACT, literal)


def _nofollow_read_opener(path: str, flags: int) -> int:
    if sys.platform == "win32":
        handle = _kernel32.CreateFileW(
            os.fspath(path),
            0x80000000,  # GENERIC_READ
            0x0001 | 0x0002 | 0x0004,  # FILE_SHARE_READ | WRITE | DELETE
            None,
            3,  # OPEN_EXISTING
            0x0080 | 0x00200000 | 0x02000000,  # NORMAL | OPEN_REPARSE_POINT | BACKUP_SEMANTICS
            None,
        )
        if handle == _INVALID_HANDLE_VALUE:
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            info = _ByHandleFileInformation()
            if not _kernel32.GetFileInformationByHandle(handle, ctypes.byref(info)):
                raise ctypes.WinError(ctypes.get_last_error())
            if info.dwFileAttributes & _REPARSE_ATTR:
                raise OSError(errno.ELOOP, "symbolic link", os.fspath(path))
            if info.dwFileAttributes & 0x10:  # FILE_ATTRIBUTE_DIRECTORY
                raise IsADirectoryError(errno.EISDIR, "is a directory", os.fspath(path))
            return msvcrt.open_osfhandle(handle, os.O_RDONLY)
        except BaseException:
            _kernel32.CloseHandle(handle)
            raise
    return os.open(path, flags | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))


def _read(root: Path, rel: str, found: list[str]) -> bytes | None:
    path = root / rel
    try:
        lst = os.lstat(path)
    except ValueError as exc:  # a NUL or an unencodable character in the path
        found.append(f"{rel} cannot be read ({type(exc).__name__})")
        return None
    except FileNotFoundError:
        found.append(f"{rel} is missing")
        return None
    except OSError as exc:
        found.append(f"{rel} cannot be read ({type(exc).__name__})")
        return None
    if stat.S_ISLNK(lst.st_mode) or bool((getattr(lst, "st_file_attributes", 0) or 0) & _REPARSE_ATTR):
        found.append(f"{rel} is a symbolic link, which no licence file may be")
        return None
    if not stat.S_ISREG(lst.st_mode):
        found.append(f"{rel} is missing")
        return None
    try:
        if lst.st_size > SIZE_LIMIT:
            found.append(f"{rel} is larger than {SIZE_LIMIT} bytes, which no licence file is")
            return None
        with open(path, "rb", opener=_nofollow_read_opener) as handle:
            if hasattr(handle, "fileno"):
                try:
                    fst = os.fstat(handle.fileno())
                except (OSError, TypeError, ValueError):
                    fst = None
                if fst is not None and not stat.S_ISREG(fst.st_mode):
                    if stat.S_ISLNK(fst.st_mode):
                        found.append(f"{rel} is a symbolic link, which no licence file may be")
                    else:
                        found.append(f"{rel} is not a regular file, which no licence file may be")
                    return None
            data = handle.read(SIZE_LIMIT + 1)
    except IsADirectoryError:
        found.append(f"{rel} is missing")
        return None
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            found.append(f"{rel} is a symbolic link, which no licence file may be")
            return None
        found.append(f"{rel} cannot be read ({type(exc).__name__})")
        return None
    if len(data) > SIZE_LIMIT:
        found.append(f"{rel} is larger than {SIZE_LIMIT} bytes, which no licence file is")
        return None
    return data


def _git_clean_env() -> dict[str, str]:
    return {k: v for k, v in os.environ.items() if not k.upper().startswith("GIT_")}


def _committed(root: Path, rel: str, found: list[str]) -> list[tuple[str, bytes]]:
    """Read index and HEAD blobs for `rel` in one batched `git cat-file --batch-command` call."""
    if not (root / ".git").exists():
        return []
    env = _git_clean_env()
    refs = (("in the index", f":{rel}"), ("in HEAD", f"HEAD:{rel}"))
    try:
        proc = subprocess.Popen(
            # refs/replace would show another blob than the one a clone of this commit gets.
            ["git", "--no-replace-objects", "-C", str(root), "cat-file", "--batch-command"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            env=env,
        )
    except OSError:
        return []

    timed_out = False

    def _on_timeout() -> None:
        nonlocal timed_out
        timed_out = True
        try:
            proc.kill()
        except OSError:
            pass

    stdin_err: OSError | None = None

    def _write_stdin(payload: bytes, *, close: bool = False) -> None:
        nonlocal stdin_err
        assert proc.stdin is not None
        try:
            if payload:
                proc.stdin.write(payload)
                proc.stdin.flush()
            if close:
                proc.stdin.close()
        except BrokenPipeError as exc:
            if stdin_err is None:
                stdin_err = exc
        except OSError as exc:
            if exc.errno in (errno.EPIPE, errno.EINVAL):
                if stdin_err is None:
                    stdin_err = exc
            else:
                raise

    timer = threading.Timer(GIT_TIMEOUT, _on_timeout)
    timer.daemon = True
    blobs: list[tuple[str, bytes]] = []
    cur_where = refs[0][0]
    found_before = len(found)
    try:
        timer.start()  # in here, so that git is reaped where no thread can start
        assert proc.stdin is not None and proc.stdout is not None
        _write_stdin("".join(f"info {name}\n" for _, name in refs).encode("utf-8"))
        to_fetch: list[tuple[str, str, int]] = []
        for where, name in refs:
            cur_where = where
            raw_line = proc.stdout.readline()
            if timed_out:
                found.append(f"git did not answer within {GIT_TIMEOUT} s, so {rel} {where} was not read")
                return blobs
            if not raw_line or not raw_line.endswith(b"\n"):
                found.append(f"git failed to read {rel} {where}, so it was not trusted")
                return blobs
            line = raw_line.decode("utf-8", errors="replace").strip()
            if line == f"{name} missing" or line.endswith(" missing"):
                continue
            parts = line.split()
            if len(parts) != 3 or not re.fullmatch(r"[0-9a-fA-F]{40,64}", parts[0]) or not re.fullmatch(r"[0-9]{1,18}", parts[2]):
                found.append(f"git gave no size for {rel} {where}, so it was not read")
                continue
            if parts[1] != "blob":
                found.append(f"git gave no size for {rel} {where}, so it was not read")
                continue
            size = int(parts[2])
            if size > SIZE_LIMIT:
                found.append(f"{rel} {where} is larger than {SIZE_LIMIT} bytes, which no licence file is")
                continue
            to_fetch.append((where, name, size))

        if to_fetch:
            cur_where = to_fetch[0][0]
        _write_stdin(
            "".join(f"contents {name}\n" for _, name, _ in to_fetch).encode("utf-8") if to_fetch else b"",
            close=True,
        )

        fetched: list[tuple[str, bytes]] = []
        for where, _name, expected_size in to_fetch:
            cur_where = where
            hdr_line = proc.stdout.readline()
            if timed_out:
                found.append(f"git did not answer within {GIT_TIMEOUT} s, so {rel} {where} was not read")
                return blobs
            if not hdr_line or not hdr_line.endswith(b"\n"):
                found.append(f"git failed to read {rel} {where}, so it was not trusted")
                return blobs
            hdr_parts = hdr_line.decode("utf-8", errors="replace").strip().split()
            if len(hdr_parts) != 3 or hdr_parts[1] != "blob" or not re.fullmatch(r"[0-9]{1,18}", hdr_parts[2]):
                found.append(f"git failed to read {rel} {where}, so it was not trusted")
                return blobs
            actual_size = int(hdr_parts[2])
            if actual_size > SIZE_LIMIT:
                found.append(f"{rel} {where} is larger than {SIZE_LIMIT} bytes, which no licence file is")
                return blobs
            if actual_size != expected_size:
                found.append(f"git failed to read {rel} {where}, so it was not trusted")
                return blobs
            payload = proc.stdout.read(actual_size)
            _nl = proc.stdout.read(1)
            if timed_out:
                found.append(f"git did not answer within {GIT_TIMEOUT} s, so {rel} {where} was not read")
                return blobs
            if len(payload) != actual_size or _nl != b"\n":
                found.append(f"git failed to read {rel} {where}, so it was not trusted")
                return blobs
            fetched.append((where, payload))

        rc = proc.wait(timeout=GIT_TIMEOUT)
        if timed_out:
            found.append(f"git did not answer within {GIT_TIMEOUT} s, so {rel} {cur_where} was not read")
            return blobs
        if rc != 0:
            if to_fetch or len(found) == found_before:
                found.append(f"git exited {rc} reading {rel} {cur_where}, so it was not trusted")
            return blobs
        if stdin_err is not None:
            if to_fetch or len(found) == found_before:
                found.append(
                    f"git failed to read {rel} {cur_where} ({type(stdin_err).__name__}), so it was not trusted"
                )
            return blobs
        blobs.extend(fetched)
        return blobs
    except OSError as exc:
        if timed_out:
            found.append(f"git did not answer within {GIT_TIMEOUT} s, so {rel} {cur_where} was not read")
        else:
            found.append(
                f"git failed to read {rel} {cur_where} ({type(exc).__name__}), so it was not trusted"
            )
        return blobs
    except subprocess.SubprocessError:
        found.append(f"git did not answer within {GIT_TIMEOUT} s, so {rel} {cur_where} was not read")
        return blobs
    finally:
        timer.cancel()
        for stream in (proc.stdin, proc.stdout, getattr(proc, "stderr", None)):
            try:
                if stream is not None and hasattr(stream, "close") and not getattr(stream, "closed", False):
                    stream.close()
            except OSError:
                pass
        try:
            if proc.poll() is None:
                proc.kill()
            proc.wait(timeout=5)
        except (OSError, subprocess.SubprocessError):
            pass


def _license_problems_from_data(root: Path, data: bytes | None, found: list[str]) -> list[str]:
    if data is None:
        return found
    blobs = _committed(root, "LICENSE", found)
    for where, blob in blobs:
        if hashlib.sha256(blob).hexdigest() != APACHE_2_0_SHA256:
            found.append(f"LICENSE {where} is not the published Apache License 2.0 text, byte for byte")
    if blobs:
        data = data.replace(b"\r\n", b"\n")
    if hashlib.sha256(data).hexdigest() != APACHE_2_0_SHA256:
        found.append("LICENSE is not the published Apache License 2.0 text, byte for byte")
    return found


def license_problems(root: Path) -> list[str]:
    found: list[str] = []
    return _license_problems_from_data(root, _read(root, "LICENSE", found), found)


def notice_problems(root: Path) -> list[str]:
    found: list[str] = []
    data = _read(root, "NOTICE", found)
    return found + _holders.notice_problems_from_data(data, notice_text=NOTICE_TEXT)


def contributing_problems(root: Path) -> list[str]:
    found: list[str] = []
    data = _read(root, "CONTRIBUTING.md", found)
    return found + _holders.contributing_problems_from_data(
        data, sign_off_heading=SIGN_OFF_HEADING, sign_off=SIGN_OFF,
    )


def security_problems(root: Path) -> list[str]:
    found: list[str] = []
    data = _read(root, "SECURITY.md", found)
    return found + _holders.security_problems_from_data(
        data, contact=CONTACT, security_parts=SECURITY_PARTS, public_issue=PUBLIC_ISSUE,
    )


def holder_problems(root: Path) -> list[str]:
    return _holders.holder_problems_from_data(
        FILES, lambda rel: _read(root, rel, []), copyright_line=COPYRIGHT, holder=HOLDER,
    )


def problems(root: Path | str) -> list[str]:
    """Run all five checks, sharing a single disk read per file when unpatched."""
    root = Path(root)
    if (
        license_problems is _DEFAULT_LICENSE_PROBLEMS
        and notice_problems is _DEFAULT_NOTICE_PROBLEMS
        and contributing_problems is _DEFAULT_CONTRIBUTING_PROBLEMS
        and security_problems is _DEFAULT_SECURITY_PROBLEMS
        and holder_problems is _DEFAULT_HOLDER_PROBLEMS
    ):
        cache: dict[str, bytes | None] = {}
        per_file_found: dict[str, list[str]] = {}
        for rel in FILES:
            errs: list[str] = []
            cache[rel] = _read(root, rel, errs)
            per_file_found[rel] = errs
        lic = _license_problems_from_data(root, cache["LICENSE"], list(per_file_found["LICENSE"]))
        notc = list(per_file_found["NOTICE"]) + _holders.notice_problems_from_data(
            cache["NOTICE"], notice_text=NOTICE_TEXT,
        )
        contrib = list(per_file_found["CONTRIBUTING.md"]) + _holders.contributing_problems_from_data(
            cache["CONTRIBUTING.md"], sign_off_heading=SIGN_OFF_HEADING, sign_off=SIGN_OFF,
        )
        sec = list(per_file_found["SECURITY.md"]) + _holders.security_problems_from_data(
            cache["SECURITY.md"], contact=CONTACT, security_parts=SECURITY_PARTS, public_issue=PUBLIC_ISSUE,
        )
        hold = _holders.holder_problems_from_data(
            FILES, lambda rel: cache[rel], copyright_line=COPYRIGHT, holder=HOLDER,
        )
        return lic + notc + contrib + sec + hold
    return (
        license_problems(root)
        + notice_problems(root)
        + contributing_problems(root)
        + security_problems(root)
        + holder_problems(root)
    )


_DEFAULT_LICENSE_PROBLEMS = license_problems
_DEFAULT_NOTICE_PROBLEMS = notice_problems
_DEFAULT_CONTRIBUTING_PROBLEMS = contributing_problems
_DEFAULT_SECURITY_PROBLEMS = security_problems
_DEFAULT_HOLDER_PROBLEMS = holder_problems


def contact_problems() -> list[str]:
    try:
        address = Address(addr_spec=CONTACT)
        domain = address.domain.lower()
        written = address.addr_spec == CONTACT and bool(address.username)
    except (ValueError, TypeError, IndexError, HeaderParseError):
        domain, written = "", False
    labels = domain.split(".")
    if (
        not written
        or domain.startswith("[")
        or len(labels) < 2
        or not all(labels)
        or labels[-1] in RESERVED_DOMAINS
        or ".".join(labels[-2:]) in RESERVED_DOMAINS
    ):
        return [
            "SECURITY.md's contact (CONTACT) is not an address a reporter can write to: it is a placeholder, "
            "not one address, or on a domain kept for examples and tests; a release waits until it is named"
        ]
    return []


def release_problems(root: Path | str) -> list[str]:
    return problems(root) + contact_problems()


def _load_split_suites(loader: unittest.TestLoader) -> unittest.TestSuite:
    import importlib.util

    tools_dir = Path(__file__).resolve().parents[1]
    suite = unittest.TestSuite()
    for path in sorted(tools_dir.glob("test_licence_checks_*.py")):
        mod_name = f"_licence_checks_suite_{path.stem}"
        spec = importlib.util.spec_from_file_location(mod_name, path)
        if spec is None or spec.loader is None:
            continue
        mod = importlib.util.module_from_spec(spec)
        sys.modules[mod_name] = mod
        spec.loader.exec_module(mod)
        suite.addTests(loader.loadTestsFromModule(mod))
    return suite


def load_tests(loader: unittest.TestLoader, _tests: unittest.TestSuite, _pattern: str | None) -> unittest.TestSuite:
    """Allow `unittest discover -s tools/release -p '*_checks.py'` to run all split suites."""
    return _load_split_suites(loader)


if __name__ == "__main__":
    if sys.argv[1:] and sys.argv[1:] != ["--release"]:
        # A misspelt --release must not run the tests instead and exit 0.
        print("usage: licence_checks.py [--release]", file=sys.stderr)
        sys.exit(2)
    if sys.argv[1:] == ["--release"]:
        named = release_problems(ROOT)
        print("\n".join(named) if named else "the release checks name nothing")
        sys.exit(1 if named else 0)
    # The report is UTF-8 whatever the locale: the rerun suites read it so, and test names are not all ASCII.
    sys.stderr.reconfigure(encoding="utf-8", errors="backslashreplace")
    suite = _load_split_suites(unittest.defaultTestLoader)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    sys.exit(0 if result.wasSuccessful() else 1)
