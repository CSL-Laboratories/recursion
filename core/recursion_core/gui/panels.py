"""Plain plugin declarations, validated before any read can be sent.

Frozen interface, ``gui.panels/1`` (lane PAGE, slice 1, Nov 14 2026). The plugin host
(``daemon/plugins.py``) imports ``panel_registry``; the page imports ``filter_venue_rows`` and
``PAPER_BOOK``. ``gui/tests/test_panels_interface.py`` pins what follows, and changing any of it
is an interface change for every importer, not an edit:

* the names in ``__all__`` and the two signatures ``panel_registry(panels)`` and
  ``filter_venue_rows(value, venue)``;
* the accepted keys: ``REQUIRED_PANEL_KEYS`` and the optional ``venue``, ``venue_use`` and
  ``withhold_venue_data`` (together ``PANEL_KEYS``);
* the refusals: ``panel_registry`` raises ``ValueError`` whose text is one of ``REFUSALS``,
  checked in that order, so a declaration with several defects is refused with the first (a
  ``panels`` that cannot be iterated, or that raises while it is iterated, gets the first);
* the answer: a read-only mapping from panel id, in declaration order, to a read-only mapping of
  exactly ``title``, ``reads`` (a tuple, duplicates dropped, order kept), ``venue`` and
  ``venue_use``. ``withhold_venue_data`` is accepted and never kept: the page always filters.

Plain data means the built-in types themselves: a declaration is any mapping, its id, title,
venue, venue_use and every read are ``str`` exactly, ``reads`` is a ``list`` or ``tuple``
exactly, and ``withhold_venue_data`` is ``bool`` exactly. A subclass is refused, because the
page later compares, hashes and sends these values, and so is a key that is not ``str`` exactly.
``reads`` is copied once and the copy is what is checked and kept. The page draws a title in its
own headings and links, so a title over ``_MAX_TITLE`` characters, one holding a line break, a
control, a bidi control or any other character ``tui.sanitize`` marks, or one with no character a
person can see (``_shows``), gets the title refusal.
"""
from collections.abc import Mapping
import re
from types import MappingProxyType
from unicodedata import category

from ..tui.sanitize import sanitize
from .client import READS

__all__ = ["PANEL_KEYS", "PAPER_BOOK", "REFUSALS", "REQUIRED_PANEL_KEYS", "filter_venue_rows",
           "panel_registry"]

REQUIRED_PANEL_KEYS = frozenset({"id", "title", "reads"})
PANEL_KEYS = REQUIRED_PANEL_KEYS | frozenset({"venue", "venue_use", "withhold_venue_data"})
# In the order panel_registry checks them.
REFUSALS = (
    "panel needs id, title and reads",
    "panel only declares reads",
    "invalid panel id",
    "duplicate panel id or empty title",
    "panel reads must be O7 reads",
    "venue must be a venue id",
    "venue_use must be venue:use",
    "withhold_venue_data must be a boolean",
)
(_NEEDS_KEYS, _ONLY_READS, _BAD_ID, _DUPLICATE_OR_TITLE, _BAD_READS, _BAD_VENUE, _BAD_VENUE_USE,
 _BAD_WITHHOLD) = REFUSALS
_MAX_TITLE = 256
_VENUE_ID = re.compile(r"[a-z0-9_]{1,48}")
# Letters and symbols by category that are drawn as nothing: the blank braille pattern, the full and half
# blank hieroglyphs and the null notehead. The same four as LEGIBLE in the workspace's model.js.
_BLANK = frozenset("\u2800\U00013441\U00013442\U0001d159")


def _shows(ch):
    """True for a letter, number, punctuation mark or symbol that is drawn.

    A space is not one. Nor is a combining mark: alone it has nothing to sit on, and several (U+17B4,
    U+180B, U+180F) are never drawn at all.
    """
    return ch not in _BLANK and category(ch)[0] in "LNPS"


def _plain_title(title):
    """True for exact text with something to read that the page can draw as it stands."""
    return (type(title) is str and len(title) <= _MAX_TITLE and any(map(_shows, title))
            and "\n" not in title and sanitize(title) == title)


def _panel_value(panel, key, default=None):
    try:
        if key in REQUIRED_PANEL_KEYS:
            return panel[key]
        return panel.get(key, default)
    except Exception as exc:  # noqa: BLE001
        raise ValueError(_NEEDS_KEYS) from exc


def panel_registry(panels):
    registered = {}
    # Each declaration is checked as it is read, so the first defect is refused at once, however long
    # the collection. A value that cannot be iterated, or that raises while it is iterated, is not a
    # collection of declarations: it gets the first text, with what it raised kept as the cause.
    try:
        declarations = iter(panels)
    except Exception as exc:  # noqa: BLE001 - whatever iter() raises, the refusal is the first text
        raise ValueError(_NEEDS_KEYS) from exc
    while True:
        try:
            panel = next(declarations)
        except StopIteration:
            break
        except Exception as exc:  # noqa: BLE001 - whatever the iteration raises, the refusal is the first text
            raise ValueError(_NEEDS_KEYS) from exc
        try:
            names = tuple(panel.keys()) if isinstance(panel, Mapping) else ()
        except Exception as exc:  # noqa: BLE001
            raise ValueError(_NEEDS_KEYS) from exc
        # Only exact text is compared: another key type could claim to equal a known name, or raise.
        keys = {name for name in names if type(name) is str}
        if not REQUIRED_PANEL_KEYS <= keys:
            raise ValueError(_NEEDS_KEYS)
        if keys - PANEL_KEYS or any(type(name) is not str for name in names):
            raise ValueError(_ONLY_READS)
        pid = _panel_value(panel, "id")
        if type(pid) is not str or not re.fullmatch(r"[A-Za-z0-9_.-]{1,96}", pid):
            raise ValueError(_BAD_ID)
        title = _panel_value(panel, "title")
        if pid in registered or not _plain_title(title):
            raise ValueError(_DUPLICATE_OR_TITLE)
        # One copy, taken before any check: what is checked is what is kept.
        reads = _panel_value(panel, "reads")
        reads = tuple(reads) if type(reads) is list or type(reads) is tuple else ()
        if not reads or any(type(r) is not str or r not in READS for r in reads):
            raise ValueError(_BAD_READS)
        venue = _panel_value(panel, "venue")
        if venue is not None and (type(venue) is not str or not _VENUE_ID.fullmatch(venue)):
            raise ValueError(_BAD_VENUE)
        venue_use = _panel_value(panel, "venue_use")
        if venue_use is not None and (type(venue_use) is not str
                                      or not re.fullmatch(r"[a-z0-9_]{1,48}:[a-z0-9_]{1,48}", venue_use)):
            raise ValueError(_BAD_VENUE_USE)
        if type(_panel_value(panel, "withhold_venue_data", True)) is not bool:
            raise ValueError(_BAD_WITHHOLD)
        # Always use the shared venue-data filter, even if the plugin asks otherwise.
        # O7 reads stay unscoped; venue_use is a label; declared venue filters data after the read.
        # paper and stock are one book in that filter (PAPER_BOOK); the panel still declares one id.
        registered[pid] = MappingProxyType({"title": title, "reads": tuple(dict.fromkeys(reads)),
                                            "venue": venue, "venue_use": venue_use})
    return MappingProxyType(registered)


_DROP = object()
_RESPONSE_LEVEL = ("errors", "provenance")
_MAX_DEPTH = 64  # containers below the response; deeper is withheld (the same bound as gui/surface.py)
# One paper book. O7 v0 labels positions ``stock``; the paper gateway labels orders ``paper``.
# A panel declaring either id keeps both row labels and both key prefixes. Any other venue
# matches one id exactly. Display only.
PAPER_BOOK = frozenset({"paper", "stock"})


def _owned_labels(venue):
    """Row labels a declared panel venue keeps. ``paper`` and ``stock`` own each other."""
    if type(venue) is not str or not _VENUE_ID.fullmatch(venue):
        return frozenset()
    return PAPER_BOOK if venue in PAPER_BOOK else frozenset({venue})


def _json_scalar(value):
    """The scalars json.loads gives, exactly (a float may be NaN or infinite). A subclass is not one."""
    kind = type(value)
    return kind is str or kind is int or value is None or kind is float or kind is bool


def _text_keyed(items, withheld):
    """A dict of the entries whose key is text, each key as plain text; ``_DROP`` when one comes twice.

    A key is text by its type, not by the ``__class__`` it shows. Any other entry is withheld.
    """
    out = {}
    for key, item in items:
        if not issubclass(type(key), str):
            withheld[0] = True
            continue
        name = str.__str__(key)
        if name in out:
            withheld[0] = True
            return _DROP
        out[name] = item
    return out


def _read_once(value, owned, withheld):
    """One reading of a container: a dict with each text key as plain text, a list, or ``_DROP``.

    What is checked is what is kept, so a mapping whose ``in``, ``[]`` and ``items`` disagree cannot
    show a row past its label. One that raises at any step of the reading (what it says it is, its
    copy, its items, its keys), or gives one key twice, is withheld whole. So is a value that is not
    a container, and a dict labelled with a venue not in ``owned``: its one copy goes at once.
    """
    try:
        if type(value) is dict:
            out = value.copy()
            for key in out:
                if type(key) is not str:  # never so in decoded JSON
                    out = _text_keyed(out.items(), withheld)
                    break
        elif isinstance(value, Mapping):
            out = _text_keyed(value.items(), withheld)
        elif isinstance(value, (list, tuple)):
            return list(value)
        else:
            out = _DROP
    except Exception:  # noqa: BLE001 - whatever reading it raises, it is withheld
        out = _DROP
    if out is _DROP:
        withheld[0] = True
    elif "venue" in out:
        label = out["venue"]
        if type(label) is not str or label not in owned:
            withheld[0] = True
            return _DROP
    return out


def filter_venue_rows(value, venue):
    """Keep read data for a declared panel venue, without mutating the response.

    ``value`` is one control-API response, a mapping; anything else is withheld whole.
    Returns ``(kept, withheld)``: ``kept`` is a new dict; ``withheld`` is true when the
    filter dropped a dict labelled with another venue, a value outside a dict labelled with
    an owned venue, or a value JSON cannot carry. An unlabelled container that is empty, or
    left empty, is left out too, and on its own does not set ``withheld`` (what was dropped
    from it does). A panel whose venue is ``paper`` or ``stock`` keeps both
    labels, and ``paper_*`` / ``stock_*`` keys, as one book. Any other venue keeps only
    that id. Fails closed: a dict labelled with a venue the panel does not own, and any
    value outside a dict labelled with an owned venue (unlabelled nested dicts, totals,
    scalars), is dropped and ``withheld`` is true. A matching dict is kept, and its nested
    data inherits that venue unless it declares a different one. A paper-book key is kept
    with what is under it, scalar or object, as part of the book; a dict under it labelled
    with another venue still stays out. Unlabelled containers stay only as the path to
    kept data. Exception: top-level ``errors`` and ``provenance`` of the response show
    whatever in them is unlabelled or labelled with an owned venue; a dict in them
    labelled with another venue, at any depth, is withheld. Nested keys with those names
    get no exception. This is a display filter, not order authorization or an API scope.

    Containers (C7 finding 4): any mapping is read as a dict and any list or tuple as a
    list, and they come back as a dict and a list, so a tuple of rows or a mapping proxy is
    filtered like the JSON it stands for. Each is read once; one that cannot be read, or that
    holds itself, is withheld. Any other value that is not exactly a str, an int, a bool, a
    float or None (a subclass of one, a set, a deque, any other object) is withheld wherever
    it is, even inside a kept row, and a label that is not exactly a str is never an owned
    one. A float is kept whatever its value, NaN and the infinities included, as
    ``json.loads`` gives them; this filter is not a strict-JSON sanitiser. An entry whose key
    is not a str (JSON gives only str keys) is withheld, and so is any container nested
    deeper than ``_MAX_DEPTH`` containers below the response, so a deep answer is filtered,
    never a crash.

    ``venue`` is the panel's declared venue id, as ``panel_registry`` checked it; any other
    value owns nothing, so every labelled row is withheld.
    """
    # One flag, set when anything is withheld: what is withheld is let go at once, never collected.
    withheld = [False]
    owned = _owned_labels(venue)
    entries = _read_once(value, owned, withheld)
    if type(entries) is not dict:  # not a mapping, one that cannot be read, or another venue's
        return {}, True
    path = {id(value)}
    passed = {}
    if "venue" not in entries:
        for key in _RESPONSE_LEVEL:
            if key in entries:
                # Shown as if labelled: only a dict in it labelled with a venue not owned is dropped.
                # It is one container below the response, as the rest of the answer counts.
                shown = _venue_only(entries.pop(key), owned, True, withheld, path, 1)
                if shown is not _DROP:
                    passed[key] = shown
    kept = _filtered_entries(entries, owned, False, withheld, path, 0)
    return {**({} if kept is _DROP else kept), **passed}, withheld[0]


def _venue_only(value, owned, scoped, withheld, path, depth):
    """One value below the response. ``scoped``: an owned label (or book key) above it covers it.

    ``path`` holds the ids of the containers being read, so one that holds itself is not read again.
    """
    if _json_scalar(value):
        if scoped:
            return value
        withheld[0] = True
        return _DROP
    if depth > _MAX_DEPTH or id(value) in path:
        withheld[0] = True
        return _DROP
    entries = _read_once(value, owned, withheld)
    if entries is _DROP:
        return _DROP
    path.add(id(value))
    kept = _filtered_entries(entries, owned, scoped, withheld, path, depth)
    path.discard(id(value))
    return kept


def _filtered_entries(entries, owned, scoped, withheld, path, depth):
    if type(entries) is dict:
        scoped = scoped or "venue" in entries  # _read_once kept it, so its label is an owned one
        out = {}
        for key, item in entries.items():
            # What sits under a paper_* / stock_* key is the book's own, like a labelled row.
            book = owned is PAPER_BOOK and key.startswith(("paper_", "stock_"))
            child = _venue_only(item, owned, scoped or book, withheld, path, depth + 1)
            if child is not _DROP:
                out[key] = child
    else:
        out = [item for item in (_venue_only(v, owned, scoped, withheld, path, depth + 1) for v in entries)
               if item is not _DROP]
    return out if out or scoped else _DROP
