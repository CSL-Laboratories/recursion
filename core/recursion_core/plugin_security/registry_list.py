"""The list of registries an install reads, kept in storage the caller hands in.

The list has a shape of its own (``shape``). The shipped registries are data the product ships
(``registries.shipped.json`` beside this module, read by ``shipped_registries``), never a value in
code, and they are kept apart from the person's own: the stored text holds the person's registries,
the commits the person pinned for shipped ones, and the shipped list as it was last read. A later
release that changes, renames or removes a shipped registry never touches or reorders the person's
entries; ``load`` says in one line each what changed. A reader that meets a newer shape refuses and
says which shape it reads.

Each registry has a name the person gave it, its kind (``official``, ``published`` or ``local``), its
address, and the full commit it is read at (none for a folder of the kind ``local``). The kind is a
label a person reads and never a gate: nothing here or in the install lets one kind pass a check
another fails. An address is one the install reads (``git_source.registry_address``), or for an entry
with no commit a folder's path; any other transport, an option-like text and a character that cannot be
printed are refused when the list is read, never carried on to a command or a terminal. Which registry a plugin comes from is never guessed: ``choose`` takes the one listed
registry that holds the id and refuses, naming them, when more than one does. The order of the list
never decides.

This module reads and writes no file of its own: ``load`` and ``save`` take a store with ``read()``
(bytes, or None when nothing is stored) and ``write(bytes)``. The product hands it the person's one
settings file once that file is on this base; until then no command writes the list.
"""

from __future__ import annotations

import dataclasses
import json
import re
from pathlib import Path

from recursion_core.shown_address import holds_sign_in, shown_address

from .git_source import SourceRefused, registry_address
from .install import InstallRefused
from .registry_source import printable

__all__ = ["READ_SHAPE", "Registry", "RegistryList", "choose", "load", "save", "shipped_registries"]

# The newest shape of the stored list this reader reads. A newer one is refused, never guessed.
READ_SHAPE = 1
KINDS = ("official", "published", "local")
# The most bytes of a stored list that are read, and the most rows each of its parts may hold. ``save`` holds
# both too, so a list that was saved can be read again.
MAX_LIST_BYTES = 1024 * 1024
MAX_ENTRIES = 1000
_NAME = re.compile(r"[a-z][a-z0-9_.-]{0,63}")
_COMMIT = re.compile(r"[0-9a-f]{40}")
_SHIPPED_FILE = Path(__file__).with_name("registries.shipped.json")
_STORED_KEYS = frozenset({"shape", "registries", "pins", "shipped_seen"})
_ENTRY_KEYS = frozenset({"name", "kind", "address", "commit"})
# git's own ``<transport>::<address>`` form (ext::, fd::), which runs a program to read an address.
_HELPER = re.compile(r"[A-Za-z0-9+.-]*::")


@dataclasses.dataclass(frozen=True)
class Registry:
    name: str
    kind: str
    address: str
    commit: str | None
    shipped: bool = False

    def __repr__(self) -> str:
        shown = shown_address(self.address, schemes=("https",), plain_path=True)
        return (f"Registry(name={self.name!r}, kind={self.kind!r}, address={shown!r}, "
                f"commit={self.commit!r}, shipped={self.shipped!r})")

    def as_given(self) -> str:
        """The registry as shown to a person: ``<shown address>@<commit>``, or the local folder."""
        if self.commit is None:
            return self.address if "://" not in self.address else shown_address(
                self.address, schemes=("https",), plain_path=True)
        shown = shown_address(self.address, schemes=("https",), plain_path=True)
        return f"{shown}@{self.commit}"


@dataclasses.dataclass
class RegistryList:
    own: list
    pins: dict
    shipped: list
    # One line for each change of the shipped registries since the stored list last read them.
    changed: list = dataclasses.field(default_factory=list)

    def registries(self) -> list:
        """The person's registries, then the shipped ones with the person's pins applied."""
        listed = list(self.own)
        for item in self.shipped:
            commit = self.pins.get(item.name, item.commit)
            listed.append(dataclasses.replace(item, commit=commit))
        return listed

    def named(self, name: str) -> Registry | None:
        if type(name) is not str:  # a subclass answers == itself, and would name whichever stands first
            return None
        return next((item for item in self.registries() if item.name == name), None)

    def add(self, registry: Registry) -> None:
        entry = _checked_entry(dataclasses.asdict(registry) | {"shipped": False})
        if self.named(entry.name) is not None:
            raise _refused("registry_name_taken", f"A registry named {entry.name} is listed already. "
                           "Give the new one another name, or remove the listed one first.")
        self.own.append(entry)

    def remove(self, name: str) -> None:
        """Take a registry of the person's off the list. Its installed plugins stay installed."""
        if type(name) is not str or _NAME.fullmatch(name) is None:  # a subclass answers != itself, for every row
            raise _refused("registry_not_listed", "No registry is listed by a name of that form.")
        kept = [item for item in self.own if item.name != name]
        if len(kept) == len(self.own):
            if any(item.name == name for item in self.shipped):
                raise _refused("registry_shipped", f"{name} is a registry this release ships; it cannot be "
                               "removed, only pinned to another commit.")
            raise _refused("registry_not_listed", f"No registry named {name} is listed.")
        self.own = kept

    def pin(self, name: str, commit: str) -> None:
        """Move the pin of one registry to ``commit``: only on the person's yes, asked by the caller."""
        if type(commit) is not str or _COMMIT.fullmatch(commit) is None:
            raise _refused("registry_commit_refused", "A pin is a full commit of 40 lowercase hex.")
        if type(name) is not str or _NAME.fullmatch(name) is None:  # a subclass answers == itself
            raise _refused("registry_not_listed", "No registry is listed by a name of that form.")
        for position, item in enumerate(self.own):
            if item.name == name:
                if item.commit is None:
                    raise _refused("registry_folder_unpinned", f"{name} is a folder; a folder has no commit.")
                self.own[position] = dataclasses.replace(item, commit=commit)
                return
        for item in self.shipped:
            if item.name == name:
                if item.commit is None:
                    raise _refused("registry_folder_unpinned", f"{name} is a folder; a folder has no commit.")
                self.pins[name] = commit
                return
        raise _refused("registry_not_listed", f"No registry named {name} is listed.")


def _refused(code: str, detail: str) -> InstallRefused:
    return InstallRefused(code, detail=detail, show_detail=True)


def _checked_entry(item: object, *, shipped: bool = False) -> Registry:
    if type(item) is not dict or set(item) - {"shipped"} != _ENTRY_KEYS:
        raise _refused("registry_list_damaged", "A registry in the list does not have exactly name, kind, "
                       "address and commit. Correct it in your settings, or remove it and add it again.")
    name = item["name"]
    kind = item["kind"]
    address = item["address"]
    commit = item["commit"]
    if type(name) is not str or _NAME.fullmatch(name) is None:
        raise _refused("registry_list_damaged", "A registry's name is not a short lowercase name.")
    if type(kind) is not str or kind not in KINDS:
        shown = printable(kind[:64]) if type(kind) is str else "(not a text)"
        raise _refused("registry_list_damaged", f"The registry {name} has the kind {shown}; the kinds "
                       "are official, published and local.")
    if type(address) is not str or not address:
        raise _refused("registry_list_damaged", f"The registry {name} has no address.")
    if not address.isprintable():
        raise _refused("registry_list_damaged", f"The address of the registry {name} holds a character that "
                       "cannot be printed.")
    if holds_sign_in(address):
        raise _refused("registry_list_damaged", f"The registry {name} carries a sign-in in its address.")
    if commit is None:
        if kind != "local":
            raise _refused("registry_list_damaged", f"The registry {name} has no full commit; only a "
                           "folder of the kind local has none.")
    elif type(commit) is not str or _COMMIT.fullmatch(commit) is None:
        raise _refused("registry_list_damaged", f"The registry {name} is not at a full commit.")
    if not _address_read(address, folder=commit is None):
        raise _refused("registry_list_damaged", f"The registry {name} has an address this install does not read: "
                       "it takes a folder's path, and at a full commit a local bare repository's path, its "
                       "file:// address or an https:// address.")
    return Registry(name, kind, address, commit, shipped)


def _address_read(address: str, *, folder: bool) -> bool:
    if folder:
        return "://" not in address and not address.startswith("-") and _HELPER.match(address) is None
    try:
        return registry_address(address)[1].isprintable()  # "%00" and "%0a" too, as what they decode to
    except SourceRefused:
        return False


def _entries(value: object, *, shipped: bool = False) -> list:
    """The checked entries of one part of the list: a real list, bounded, each name once."""
    if type(value) is not list or len(value) > MAX_ENTRIES:
        raise _refused("registry_list_damaged", "A part of the registry list is not a list of at most "
                       f"{MAX_ENTRIES} registries.")
    entries = [_checked_entry(item, shipped=shipped) for item in value]
    if len({item.name for item in entries}) != len(entries):
        raise _refused("registry_list_damaged", "Two registries in the list have the same name. Rename one "
                       "in your settings.")
    return entries


def _once(pairs: list) -> dict:
    """An object whose every key stands once: with a key twice, which value counts depends on the reader."""
    value = dict(pairs)
    if len(value) != len(pairs):
        raise ValueError("a key stands twice")
    return value


def _decoded(raw: object) -> object:
    """The JSON value of a list's bytes, or ``registry_list_damaged``."""
    if type(raw) is not bytes or len(raw) > MAX_LIST_BYTES:
        raise _refused("registry_list_damaged", f"The registry list is not a text of at most {MAX_LIST_BYTES} "
                       "bytes. Correct it in your settings, or remove it to start an empty list.")
    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=_once)
    except (ValueError, RecursionError):  # not UTF-8, not JSON, a key twice, or nested past any list's form
        raise _refused("registry_list_damaged", "The registry list is not JSON, or has a key twice. Correct it in "
                       "your settings, or remove it to start an empty list.") from None


def _shape_of(value: object) -> int:
    if type(value) is not dict or type(value.get("shape")) is not int or value["shape"] < 1:
        raise _refused("registry_list_damaged", "The registry list has no shape number. Correct it in your "
                       "settings, or remove it to start an empty list.")
    if value["shape"] > READ_SHAPE:
        shown = value["shape"] if value["shape"] < 10**9 else "1000000000 or later"  # never thousands of digits
        raise _refused("registry_list_shape_newer",
                       f"The registry list was written in shape {shown}; this recursion reads shape "
                       f"{READ_SHAPE} and older. Use a recursion that reads shape {shown}, or the list "
                       "stays as it is and this install names its registry with --registry.")
    return value["shape"]


def shipped_registries(raw: bytes | None = None) -> list:
    """The registries this release ships, from its data file (or ``raw``, the same form)."""
    data = _decoded(raw if raw is not None else _SHIPPED_FILE.read_bytes())
    _shape_of(data)
    if set(data) != {"shape", "registries"}:
        raise _refused("registry_list_damaged", "The shipped registry list is not in its shape.")
    return _entries(data["registries"], shipped=True)


def load(store, *, shipped: list | None = None) -> RegistryList:
    """Read the list from ``store``; ``shipped`` stands in for the release's data file."""
    shipped = shipped_registries() if shipped is None else list(shipped)  # never the caller's own list
    raw = store.read()
    if raw is None:
        return RegistryList([], {}, shipped)
    return _read(raw, shipped)


def _read(raw: object, shipped: list) -> RegistryList:
    value = _decoded(raw)
    _shape_of(value)
    if not set(value) <= _STORED_KEYS:
        raise _refused("registry_list_damaged", "The registry list holds a field this recursion does not read.")
    own = _entries(value.get("registries", []))
    pins = value.get("pins", {})
    if type(pins) is not dict or len(pins) > MAX_ENTRIES or any(
            _NAME.fullmatch(name) is None or type(commit) is not str or _COMMIT.fullmatch(commit) is None
            for name, commit in pins.items()):
        raise _refused("registry_list_damaged", "A pin in the registry list is not a registry's name and a full "
                       "commit.")
    seen = _entries(value.get("shipped_seen", []), shipped=True)
    if {item.name for item in own} & {item.name for item in shipped}:
        raise _refused("registry_list_damaged", "Two registries in the list have the same name. Rename one "
                       "in your settings.")
    result = RegistryList(own, dict(pins), shipped)
    result.changed = _shipped_changes(seen, shipped) if "shipped_seen" in value else []
    # A pin of a shipped registry that is no longer shipped stays stored, and is said.
    for name in sorted(set(pins) - {item.name for item in shipped}):
        result.changed.append(f"Your pin of the registry {name} is kept, but this release no longer ships it.")
    return result


def _shipped_changes(seen: list, shipped: list) -> list:
    before = {item.name: item for item in seen}
    now = {item.name: item for item in shipped}
    lines = []
    for name in sorted(set(before) - set(now)):
        lines.append(f"This release no longer ships the registry {name}; your own registries are unchanged.")
    for name in sorted(set(now) - set(before)):
        lines.append(f"This release ships a new registry {name} at {now[name].as_given()}.")
    for name in sorted(set(now) & set(before)):
        if now[name] != before[name]:
            lines.append(f"This release ships the registry {name} at {now[name].as_given()} "
                         f"(it was {before[name].as_given()}).")
    return lines


def save(store, value: RegistryList) -> None:
    """Write the person's part and the shipped list as read now, in the newest shape. Order is kept.

    The text is read back by ``load``'s own rules first: a list that could not be read again is refused, and
    the stored one stays as it is.
    """
    def entry(item: Registry) -> dict:
        stored = dataclasses.asdict(item)
        stored.pop("shipped", None)
        return stored

    # JSON writes a key that is no text as one (None as "null", which has a registry name's form).
    if any(type(name) is not str for name in value.pins):
        raise _refused("registry_list_damaged", "A pin in the registry list is not under a registry's name.")
    try:
        text = {"shape": READ_SHAPE, "registries": [entry(item) for item in value.own],
                "pins": dict(value.pins), "shipped_seen": [entry(item) for item in value.shipped]}
        raw = (json.dumps(text, indent=2, sort_keys=True) + "\n").encode("ascii")
    except (TypeError, ValueError, RecursionError):
        raise _refused("registry_list_damaged", "The registry list holds a value that is no text.") from None
    _read(raw, value.shipped)
    store.write(raw)


def choose(value: RegistryList, plugin_id: str, holds) -> Registry:
    """The one listed registry that holds ``plugin_id``; ``holds(registry)`` says whether it does.

    None that holds it refuses ``plugin_not_in_any_registry``; more than one refuses
    ``plugin_in_several_registries`` with their names and how to name one. The order never decides.
    """
    listed = value.registries()
    if not listed:
        raise _refused("registry_not_named", "No registry is named, so there is nothing to install from. Name "
                       "one for this install with --registry <address>@<full commit> or --registry <folder>.")
    holding = [item for item in listed if holds(item)]
    if not holding:
        names = ", ".join(item.name for item in listed)
        raise _refused("plugin_not_in_any_registry", f"No listed registry holds {printable(plugin_id)} (read: {names}). "
                       "Check the id, or name the registry that holds it with --registry.")
    if len(holding) > 1:
        names = ", ".join(f"{item.name} ({item.as_given()})" for item in sorted(holding, key=lambda i: i.name))
        raise _refused("plugin_in_several_registries",
                       f"{printable(plugin_id)} stands in more than one listed registry: {names}. Name the one to install "
                       "from with --registry <name>, or with its address and commit.")
    return holding[0]
