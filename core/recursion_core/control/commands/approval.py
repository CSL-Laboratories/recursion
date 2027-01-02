"""``recursion-control approval list|open|answer``: the approval queue from the command line (lane APPROVALS).

* ``approval list [--session LOG] [--state STATE] [--after ID]``: summaries, as JSON, 100 to a page. This shows
  no prompt. An answer with more after it carries ``next_after``: the ``--after`` of the next page.
* ``approval open APPROVAL_ID``: prints the request's rendered lines, in full and in order, as the core drew
  them (``trusted`` lines as they are, ``untrusted`` ones after a marker), then its revision and digest. The
  opening is recorded when the command asks the core to open the request, before its lines are written: an
  opening is kept even when the lines then cannot be written (a closed pipe), and an answer from the command
  line is then taken for it.
* ``approval answer APPROVAL_ID approve|deny --revision N --digest DIGEST``: answers what ``open`` showed.
  The revision and the digest are the ones ``open`` printed; an answer for any other is refused.

Each call carries a fresh command id. Exit status: 0 ok, 1 an API error or a refusal, as the CLI's own.
"""

from __future__ import annotations

import argparse
import json
import re

__all__ = ["NAMES", "dispatch", "parser"]

NAMES = ("approval",)
_UNTRUSTED = "  | "  # the marker before a line that carries an engine's or a plugin's text
_TRUST_LEVELS = frozenset({"trusted", "untrusted"})
_LINE_BREAKS = re.compile(r"\r\n|[\r\n\x0b\x0c\x1c-\x1e\x85\u2028\u2029]")
_ANSI_ESCAPE = re.compile(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[PX^_][^\x1b]*\x1b\\|[@-Z\\-_])")
# Every character the core never hands a surface raw (``approvals.effects`` ``_NOT_SHOWN_RAW``, which a test holds this
# to): controls, and marks that reorder text or cannot be seen. A line with one was not drawn by the core.
_CONTROL_CHARS = re.compile(
    r"[\x00-\x1f\x7f-\x9f\xad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180b-\u180f\u200b-\u200f\u2028-\u202f"
    r"\u205f-\u206f\u3164\ue000-\uf8ff\ufe00-\ufe0f\ufeff\uffa0\ufff0-\uffff\U0001bca0-\U0001bca3"
    r"\U0001d173-\U0001d17a\U000e0000-\U0010ffff]")
_REVISION = re.compile(r"-?[0-9]+")  # as 'open' printed it, however long: int() also takes 1_0, +7 and other scripts


def _revision(value: str) -> int:
    if _REVISION.fullmatch(value) is None:
        raise argparse.ArgumentTypeError("revision must be a positive integer")
    try:
        revision = int(value)
    except ValueError:  # more digits than Python converts (sys.set_int_max_str_digits), so more than JSON carried here
        raise argparse.ArgumentTypeError("revision must be a positive integer") from None
    if revision < 1:
        raise argparse.ArgumentTypeError("revision must be positive")
    return revision


def parser(family) -> None:
    command = family.add_parser("approval", help="list, show and answer approval requests (beta)")
    actions = command.add_subparsers(dest="approval_action", required=True)
    listing = actions.add_parser("list", help="summaries of approval requests; shows no prompt")
    listing.add_argument("--session", default=None, help="only this log (a session id, or run:<run_id>)")
    listing.add_argument("--state", default=None,
                         choices=("pending", "approved", "denied", "expired", "consumed", "vetoed"))
    listing.add_argument("--after", default=None, help="the next_after a list printed: the page after it")
    opening = actions.add_parser("open", help="show one request's lines (the opening is recorded when it is asked for, before they print)")
    opening.add_argument("approval_id")
    answering = actions.add_parser("answer", help="answer a request that 'open' showed")
    answering.add_argument("approval_id")
    answering.add_argument("answer", choices=("approve", "deny"))
    answering.add_argument("--revision", type=_revision, required=True, help="the revision 'open' printed")
    answering.add_argument("--digest", required=True, help="the digest 'open' printed")


def _command_id() -> str:
    import secrets
    return "cli-" + secrets.token_hex(16)


def _has_unsafe_terminal_chars(text: str) -> bool:
    return _LINE_BREAKS.search(text) is not None or _CONTROL_CHARS.search(text) is not None


def _escape_char(match: re.Match[str]) -> str:
    code = ord(match.group(0))
    return f"\\x{code:02x}" if code <= 0xFF else f"\\u{code:04x}" if code <= 0xFFFF else f"\\U{code:08x}"


def _sanitize_segment(text: str) -> str:
    return _CONTROL_CHARS.sub(_escape_char, _ANSI_ESCAPE.sub("", text))


def _print_lines(out, approval: dict) -> None:
    def write(text: str) -> None:
        try:
            out.write(text)
        except UnicodeEncodeError as exc:
            encoding = getattr(out, "encoding", None) or exc.encoding
            out.write(text.encode(encoding, "backslashreplace").decode(encoding))

    for line in approval["rendered"]:
        lead = "" if line.get("trust") == "trusted" else _UNTRUSTED
        for segment in _LINE_BREAKS.split(line["text"]):
            write(lead + _sanitize_segment(segment) + "\n")
    digest = _sanitize_segment(_LINE_BREAKS.sub(" ", approval["digest"]))
    state = _sanitize_segment(_LINE_BREAKS.sub(" ", approval["state"]))
    write("revision: %d\ndigest: %s\nstate: %s\n" % (approval["revision"], digest, state))


def _valid_approval(approval, action: str) -> bool:
    if not isinstance(approval, dict):
        return False
    state = approval.get("state")
    if type(state) is not str or not state or _has_unsafe_terminal_chars(state):
        return False
    if action != "open":
        return True
    revision = approval.get("revision")
    digest = approval.get("digest")
    lines = approval.get("rendered")
    return (
        type(revision) is int
        and revision >= 1
        and type(digest) is str
        and bool(digest)
        and not _has_unsafe_terminal_chars(digest)
        and isinstance(lines, list)
        and all(
            isinstance(line, dict)
            and type(line.get("trust")) is str
            and line["trust"] in _TRUST_LEVELS
            and type(line.get("text")) is str
            and not _has_unsafe_terminal_chars(line["text"])
            for line in lines
        )
    )


def dispatch(args, client) -> int:
    action = args.approval_action
    if action == "list":
        params = {key: value for key, value in (("session_id", args.session), ("state", args.state),
                                                ("after", getattr(args, "after", None))) if value is not None}
        answer = client.call("approval.list", params)
        if not isinstance(answer, dict):
            args.err.write(json.dumps({"code": "control_api_unavailable", "delivered": False,
                                       "detail": "daemon:invalid_reply"}, sort_keys=True) + "\n")
            return 1
        args.out.write(json.dumps(answer, sort_keys=True) + "\n")
        return 0 if answer.get("code") == "ok" else 1
    if action == "open":
        answer = client.call("approval.open", {"command_id": _command_id(), "approval_id": args.approval_id,
                                               "surface": "cli"})
    else:
        answer = client.call("approval.answer", {"command_id": _command_id(), "approval_id": args.approval_id,
                                                 "surface": "cli", "expected_revision": args.revision,
                                                 "digest": args.digest, "answer": args.answer})
    if not isinstance(answer, dict):
        args.err.write(json.dumps({"code": "control_api_unavailable", "delivered": True,
                                   "detail": "daemon:invalid_approval"}, sort_keys=True) + "\n")
        return 1
    shown = {key: value for key, value in answer.items() if key != "approval"}
    if answer.get("code") != "ok":
        args.err.write(json.dumps(answer if action == "open" else shown, sort_keys=True) + "\n")
        return 1
    approval = answer.get("approval")
    if not _valid_approval(approval, action):
        args.err.write(json.dumps({"code": "control_api_unavailable", "delivered": True,
                                   "detail": "daemon:invalid_approval"}, sort_keys=True) + "\n")
        return 1
    if action == "open":
        _print_lines(args.out, approval)
    else:
        shown["state"] = approval["state"]
        args.out.write(json.dumps(shown, sort_keys=True) + "\n")
    return 0
