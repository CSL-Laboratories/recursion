"""Canonical virtual names: absolute POSIX paths that mean one file on every host.

A virtual name is a ``str`` (exactly, never a subclass) that starts with ``/``, holds printable ASCII
only (0x20 to 0x7e), is at most ``MAX_NAME_CHARS`` characters long, has at most ``MAX_DEPTH`` components
and at most ``MAX_COMPONENT_CHARS`` characters in each. The root is ``/`` alone. ``canonical`` returns the
name unchanged or raises ``NameRefused`` with a stable code:

* ``type``          not exactly a ``str``;
* ``empty``         the empty string;
* ``length``        over ``MAX_NAME_CHARS``;
* ``control``       a NUL, a control character, DEL or any byte outside printable ASCII;
* ``backslash``     a backslash anywhere (Windows separators never pass);
* ``unc``           a UNC prefix, ``//server/...`` or ``\\\\server\\...``;
* ``relative``      not starting with ``/``, which includes a drive letter such as ``C:/x`` or ``C:x``;
* ``empty_component`` ``//`` inside the name or a trailing ``/``;
* ``traversal``     a ``.`` or ``..`` component;
* ``depth``         over ``MAX_DEPTH`` components;
* ``component_length`` a component over ``MAX_COMPONENT_CHARS``;
* ``ads_stream``    NTFS ``name::stream`` syntax;
* ``colon``         any other ``:`` (a single-colon stream ``name:stream`` or a drive letter mid-path);
* ``device``        a Windows reserved device name (``CON``, ``PRN``, ``AUX``, ``NUL``, ``COM1`` to ``COM9``,
                    ``LPT1`` to ``LPT9``, ``CONIN$``, ``CONOUT$``), with or without an extension, any case;
* ``trailing``      a component ending in a dot or a space, which Windows would read off;
* ``case_conflict`` two different spellings of one name under case folding (``case_key``), within one
                    mount or branch.

The rules are the same on every host: a name that would mean another file, or no file, on any of
Linux, macOS or NTFS is refused everywhere, so a branch built on one host publishes the same on another.
"""

from __future__ import annotations

import re

MAX_NAME_CHARS = 4096
MAX_DEPTH = 128
MAX_COMPONENT_CHARS = 255
ROOT = "/"
_FORBIDDEN = re.compile(r'[<>"|?*]')

_DEVICES = frozenset(
    ["CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"]
    + ["COM%d" % n for n in range(1, 10)]
    + ["LPT%d" % n for n in range(1, 10)]
)


class NameRefused(ValueError):
    """A virtual name was refused. ``code`` is one stable word; ``detail`` says which name and why."""

    def __init__(self, code: str, detail: str) -> None:
        super().__init__("%s: %s" % (code, detail))
        self.code = code
        self.detail = detail


def _shown(value) -> str:
    text = value if type(value) is str else repr(type(value).__name__)
    text = text.encode("ascii", "backslashreplace").decode("ascii")
    return repr(text[:80] + ("..." if len(text) > 80 else ""))


def is_device(component: str) -> bool:
    """True when ``component`` is a Windows reserved device name, with or without an extension."""
    stem = component.split(".", 1)[0].rstrip(" ")
    return stem.upper() in _DEVICES


def check_component(component, name="") -> str:
    """Refuse one component that is not portable. Returns it unchanged."""
    if type(component) is not str:
        raise NameRefused("type", "a component must be a str, not %s" % _shown(component))
    source = name or component
    if component == "":
        raise NameRefused("empty_component", "%s has an empty component" % _shown(source))
    if not component.isascii() or not component.isprintable():
        raise NameRefused("control", "%s holds a character outside printable ASCII" % _shown(source))
    if "\\" in component:
        raise NameRefused("backslash", "%s holds a backslash" % _shown(source))
    if "/" in component:
        raise NameRefused("empty_component", "%s: a component holds no slash" % _shown(source))
    if component in (".", ".."):
        raise NameRefused("traversal", "%s has a %r component" % (_shown(source), component))
    if len(component) > MAX_COMPONENT_CHARS:
        raise NameRefused("component_length", "%s has a component over %d characters" %
                          (_shown(source), MAX_COMPONENT_CHARS))
    if "::" in component:
        raise NameRefused("ads_stream", "%s uses NTFS stream syntax" % _shown(source))
    if ":" in component:
        raise NameRefused("colon", "%s holds a colon (a stream or a drive)" % _shown(source))
    if _FORBIDDEN.search(component):
        raise NameRefused("forbidden", "%s holds a Windows-forbidden character" % _shown(source))
    if is_device(component):
        raise NameRefused("device", "%s names a Windows device" % _shown(source))
    if component[-1] in ". " and component not in (".", ".."):
        raise NameRefused("trailing", "%s has a component ending in a dot or a space" % _shown(source))
    return component


def canonical(name) -> str:
    """Return ``name`` when it is a canonical virtual name; raise ``NameRefused`` otherwise."""
    if type(name) is not str:
        raise NameRefused("type", "a virtual name must be a str, not %s" % _shown(name))
    if name == "":
        raise NameRefused("empty", "a virtual name is never empty")
    if len(name) > MAX_NAME_CHARS:
        raise NameRefused("length", "a virtual name is at most %d characters" % MAX_NAME_CHARS)
    if not name.isascii() or not name.isprintable():
        raise NameRefused("control", "%s holds a character outside printable ASCII" % _shown(name))
    if name.startswith("\\\\") or (name.startswith("//") and not name.startswith("///")):
        raise NameRefused("unc", "%s is a UNC path" % _shown(name))
    if "\\" in name:
        raise NameRefused("backslash", "%s holds a backslash" % _shown(name))
    if not name.startswith("/"):
        raise NameRefused("relative", "%s does not start with /" % _shown(name))
    if name == ROOT:
        return name
    parts = name[1:].split("/")
    if len(parts) > MAX_DEPTH:
        raise NameRefused("depth", "%s has over %d components" % (_shown(name), MAX_DEPTH))
    if ":" in name or _FORBIDDEN.search(name) is not None:
        for part in parts:
            if part == "":
                raise NameRefused("empty_component", "%s has an empty component" % _shown(name))
            check_component(part, name)
        return name
    for part in parts:
        if part == "":
            raise NameRefused("empty_component", "%s has an empty component" % _shown(name))
        if part in (".", ".."):
            raise NameRefused("traversal", "%s has a %r component" % (_shown(name), part))
        if len(part) > MAX_COMPONENT_CHARS:
            raise NameRefused("component_length", "%s has a component over %d characters" %
                              (_shown(name), MAX_COMPONENT_CHARS))
        if "." in part or part[-1] == " ":
            if is_device(part):
                raise NameRefused("device", "%s names a Windows device" % _shown(name))
            if part[-1] in ". ":
                raise NameRefused("trailing", "%s has a component ending in a dot or a space" % _shown(name))
        elif 3 <= len(part) <= 7 and part.upper() in _DEVICES:
            raise NameRefused("device", "%s names a Windows device" % _shown(name))
    return name


def components(name) -> tuple:
    """The components of a canonical name; the root has none."""
    name = canonical(name)
    return () if name == ROOT else tuple(name[1:].split("/"))


def join(parent, component) -> str:
    """The canonical name of ``component`` inside ``parent``."""
    parent = canonical(parent)
    check_component(component)
    return canonical(("" if parent == ROOT else parent) + "/" + component)


def parent_of(name) -> str:
    """The canonical parent of a canonical name; the root is its own parent."""
    name = canonical(name)
    if name == ROOT:
        return ROOT
    head = name.rsplit("/", 1)[0]
    return head or ROOT


def ancestors(name) -> tuple:
    """Every proper ancestor directory of ``name`` except the root, shortest first."""
    name = canonical(name)
    if name == ROOT:
        return ()
    out = []
    pos = name.find("/", 1)
    while pos != -1:
        out.append(name[:pos])
        pos = name.find("/", pos + 1)
    return tuple(out)


def case_key(name) -> str:
    """The folded form two spellings share when a case-insensitive host takes them for one file."""
    return canonical(name).lower()


def check_case_unique(names) -> None:
    """Refuse two different spellings of one name (``case_conflict``), directories included."""
    _case_index(names)


def _case_index(names) -> dict:
    seen: dict[str, str] = {}
    for name in names:
        name = canonical(name)
        if name == ROOT:
            seen.setdefault(ROOT, ROOT)
            continue
        folded = name.lower()
        parent_end = name.rfind("/")
        if parent_end > 0 and seen.get(folded[:parent_end]) != name[:parent_end]:
            pos = name.find("/", 1)
            while pos != -1:
                key = folded[:pos]
                spelled = name[:pos]
                other = seen.get(key)
                if other is None:
                    seen[key] = spelled
                elif other != spelled:
                    raise NameRefused("case_conflict", "%s and %s differ only in case" % (_shown(other), _shown(spelled)))
                pos = name.find("/", pos + 1)
        other = seen.get(folded)
        if other is None:
            seen[folded] = name
        elif other != name:
            raise NameRefused("case_conflict", "%s and %s differ only in case" % (_shown(other), _shown(name)))
    return seen
