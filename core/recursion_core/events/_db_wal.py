"""Load and validate the shared SQLite WAL repair table."""

from __future__ import annotations

import json
import os
import re

# The WAL-reset bug: the ONE rule and the ONE table for every store that keeps a person's data in WAL mode.
#
# SQLite's page (wal.html, section 11): the bug "is likely present in all version of SQLite from 3.7.0 (2010-07-21)
# through 3.51.2 (2026-01-09). It is fixed in version 3.51.3 (2026-03-13) and later. Backports of the fix are
# available for some earlier releases: 3.44.6 and 3.50.7." Each store calls the rule before it makes or opens a
# file: EventStore here, and the ledger, breaker and revocation stores (plugin_security.errors.refuse_sqlite_wal_bug,
# also called by plugin_security.stores before any open or create). A store added later calls it too: the test
# daemon/tests/test_sqlite_wal_bug.py pins every sqlite3.connect of these modules to its guarded entry. FakeStore
# does not: its file is a temporary one for tests, with durability off. No setting accepts this risk in this
# build. The table is SQLite's data, not code: sqlite_wal_repaired.json beside this file, of the shape
# SQLITE_WAL_TABLE_SHAPE, whose every row carries the SQLite page that says it. It is read per line: a repaired
# patch passes only inside its own (major, minor) line. The rule and the refusal's list of what will do read ONE
# read-only mapping, SQLITE_WAL_RESET_REPAIRED, so neither can be changed alone.

SQLITE_WAL_BUG = 'store_sqlite_wal_bug'     # the typed refusal of every store
SQLITE_WAL_TABLE_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'sqlite_wal_repaired.json')
SQLITE_WAL_TABLE_SHAPE = 1                   # the shape of that file this code reads; a new shape is a new number
_SQLITE_WAL_TABLE_KEYS = frozenset({'shape', 'about', 'first', 'first_reason', 'repaired_from',
                                    'repaired_from_reason', 'lines'})
_SQLITE_WAL_ROW_KEYS = frozenset({'line', 'first_repaired_patch', 'reason'})
_SQLITE_WAL_VERSION_TEXT = re.compile(r'([0-9]+)\.([0-9]+)\.([0-9]+)')
_SQLITE_WAL_LINE_TEXT = re.compile(r'([0-9]+)\.([0-9]+)')
_READ_ONLY = type(type.__dict__)  # types.MappingProxyType, with no new import: events/tests/test_db.py pins them


def _dotted(version: tuple[int, ...]) -> str:
    return '.'.join(str(part) for part in version)


def load_sqlite_wal_table(path=SQLITE_WAL_TABLE_FILE) -> dict:
    """The table of SQLite releases that carry the WAL-reset repair, read from ``path`` and checked whole.

    Returns ``first`` and ``repaired_from`` as (major, minor, patch) and ``rows`` as a tuple of
    ((major, minor), first repaired patch, reason) in the file's order, the order in which the refusal names them.
    A file of another shape, a key the shape does not have, a row or an end without its reason, a line given twice,
    a row that starts below ``first`` or at or past ``repaired_from`` (the rule never reads it), or a number that is
    not a whole number raises ValueError with words that name the file, the place and what to write."""
    def refuse(where: str, problem: str) -> ValueError:
        return ValueError(
            f'The SQLite WAL table {path} cannot be read: {where} {problem}. Recursion cannot open its stores until '
            'it can. Put back the file shipped with Recursion; a row is written as {"line": "3.52", '
            '"first_repaired_patch": 0, "reason": "<the SQLite page that says this line is repaired, and what it '
            'says>"}.')

    def reason(where: str, value: object) -> str:
        if type(value) is not str or not value.strip():
            raise refuse(where, 'has no reason: write which SQLite page says it, and what the page says')
        return value

    def version(where: str, value: object) -> tuple[int, int, int]:
        match = _SQLITE_WAL_VERSION_TEXT.fullmatch(value) if type(value) is str else None
        if match is None:
            raise refuse(where, f'is {value!r}, not a version such as "3.53.0"')
        return (int(match[1]), int(match[2]), int(match[3]))

    try:
        with open(path, encoding='utf-8') as handle:
            raw = json.loads(handle.read())
    except (OSError, ValueError) as exc:
        raise refuse('the file', f'is not a JSON file that can be read ({exc})') from exc
    if type(raw) is not dict:
        raise refuse('the file', 'is not a JSON object')
    unknown = sorted(set(raw) - _SQLITE_WAL_TABLE_KEYS)
    if unknown:
        raise refuse('the file', f'holds keys its shape does not have: {unknown}')
    shape = raw.get('shape')
    if type(shape) is not int or shape != SQLITE_WAL_TABLE_SHAPE:
        raise refuse('"shape"', f'is {shape!r}, and this Recursion reads shape {SQLITE_WAL_TABLE_SHAPE}')
    first = version('"first"', raw.get('first'))
    reason('"first"', raw.get('first_reason'))
    repaired_from = version('"repaired_from"', raw.get('repaired_from'))
    reason('"repaired_from"', raw.get('repaired_from_reason'))
    if type(raw.get('lines')) is not list:
        raise refuse('"lines"', 'is not a list of rows')
    rows, seen = [], set()
    for number, row in enumerate(raw['lines'], 1):
        where = f'row {number} of "lines"'
        if type(row) is not dict:
            raise refuse(where, 'is not a JSON object')
        unknown = sorted(set(row) - _SQLITE_WAL_ROW_KEYS)
        if unknown:
            raise refuse(where, f'holds keys its shape does not have: {unknown}')
        match = _SQLITE_WAL_LINE_TEXT.fullmatch(row['line']) if type(row.get('line')) is str else None
        if match is None:
            raise refuse(where, f'names the line {row.get("line")!r}, not a line such as "3.52"')
        line = (int(match[1]), int(match[2]))
        where = f'the row of line {row["line"]}'
        if line in seen:
            raise refuse(where, 'is given twice')
        if not first[:2] <= line <= repaired_from[:2]:
            raise refuse(where, f'lies outside the lines from {raw["first"]} to {raw["repaired_from"]}')
        patch = row.get('first_repaired_patch')
        if type(patch) is not int or patch < 0:
            raise refuse(where, f'gives the first repaired patch {patch!r}, not a whole number of 0 or more')
        start = (*line, patch)
        if start < first:
            raise refuse(where, f'starts at {_dotted(start)}, below "first" {raw["first"]}: no release there has '
                                'WAL, so the rule never reads this row; remove the row')
        if start >= repaired_from:
            raise refuse(where, f'starts at {_dotted(start)}, at or past "repaired_from" {raw["repaired_from"]}: every '
                                'release from there is repaired, so the rule never reads this row; remove the row')
        seen.add(line)
        rows.append((line, patch, reason(where, row.get('reason'))))
    return {'first': first, 'repaired_from': repaired_from, 'rows': tuple(rows)}

SQLITE_WAL_TABLE = load_sqlite_wal_table()  # read once, when the module is loaded
SQLITE_WAL_FIRST = SQLITE_WAL_TABLE['first']                  # WAL, and the bug with it, begins here
SQLITE_WAL_REPAIRED_FROM = SQLITE_WAL_TABLE['repaired_from']  # every release from here carries the repair
# (major, minor) -> the first patch release of that line that carries the repair; a line not in the table has none.
SQLITE_WAL_RESET_REPAIRED = _READ_ONLY({line: patch for line, patch, _reason in SQLITE_WAL_TABLE['rows']})
