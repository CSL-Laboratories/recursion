"""Install a plugin by its id from a registry named by its address and a full commit.

``python -m recursion_core.plugin_security plugin install <plugin_id> --registry <address>@<full commit>`` reads
the registry's tree at that one commit with the git read of ``git_source`` (the git program only, into a scratch folder
that is removed on every path) and hands that tree to ``install_plugin`` as its registry root, so every
check of the registry, the entry, the index, the digests and the signature is the one the install of a
registry folder makes. ``--registry <folder>`` installs from a registry folder already on disk, as
before. An address is a local bare repository or its ``file://`` address, and the commit must be on
the registry's default branch; an ``https://`` address is refused until that proof is built for it.

Nothing is written into the profile before every check has passed, and a refusal writes nothing: the
scratch folder goes, and the profile is as it was. A registry that cannot be read is said to be so, and
no other registry is tried in its place.
"""

from __future__ import annotations

import os
import re

from recursion_core.shown_address import holds_sign_in, shown_address

from .git_source import SourceRefused, registry_address, registry_checkout
from .install import InstallRefused, _refuse_by_arguments, _require_platform, _typed_refusals, install_plugin

__all__ = ["install_from_registry", "list_not_wired", "registry_words", "shown_lines", "split_registry"]

# The most lines of a registry's failed check that one refusal prints. It becomes a row of the person's
# settings file once that file is on this base; until then its shipped first value stands here.
_MAX_FINDINGS_SHOWN = 20
# A registry's name in the list (registry_list.py): a short lowercase word with no slash.
_LIST_NAME = re.compile(r"[a-z][a-z0-9_.-]{0,63}")
# A full commit: what follows the "@" of <address>@<full commit>.
_FULL_COMMIT = re.compile(r"[0-9a-f]{40}")


def list_not_wired(what: str) -> InstallRefused:
    """The refusal of a command that would read or rewrite the registry list, which no file holds yet."""
    return _refused("registry_list_not_wired", given=what)

# What stopped the person and what to do next, for each refusal of this module. ``{given}`` is the
# registry as the person named it, ``{address}`` as it was read, ``{commit}`` the commit, ``{path}`` the file.
_WORDS = {
    "registry_not_named": (
        "No registry is named, so there is nothing to install from. Name one for this install with "
        "--registry <address>@<full commit> or --registry <folder>."),
    "registry_check_failed": (
        "The registry {given} did not pass its check, so nothing was installed. Each file "
        "and the rule it broke is below. Ask the registry's keepers, or name another registry."),
    "registry_list_not_wired": (
        "The list of registries lives in your settings file, and this recursion does not read that file "
        "yet, so the list was neither read nor changed ({given}). Name the registry for each install "
        "with --registry <address>@<full commit> or --registry <folder>."),
    "registry_commit_refused": (
        "The registry {given} is not named at a full commit. Name it as <address>@<the 40-character "
        "commit id>: a branch, a tag or a short id can move, so it is not read."),
    "registry_address_refused": (
        "The registry address {given} is not one this install reads. Use a local bare repository's "
        "folder or its file:// address, followed by @<full commit>."),
    "registry_unreachable": (
        "The registry {given} could not be read at commit {commit}: the address did not answer, the "
        "commit is not there, or the fetch took longer than this install waits. Check the address and "
        "the commit and try again. Nothing was installed and no other registry was tried."),
    "registry_link_refused": (
        "The registry {given} holds a link or a submodule at {path}, so it is not read: a registry "
        "is files only. Nothing was installed. Ask the registry's keepers, or name another registry."),
    "registry_commit_not_published": (
        "The commit {commit} is not on the default branch of the registry {address}, so it is not one "
        "that registry published: a commit served by its id alone can come from someone else's copy. "
        "Nothing was installed. Name a commit on the registry's default branch."),
    "registry_transport_unproven": (
        "This recursion does not read an https:// registry yet: the proof that a commit is one the "
        "registry published is not built for a network address. Nothing was fetched. Make a local "
        "copy with git clone --mirror <address> <folder> and name --registry <folder>@<full commit>."),
    "registry_too_large": (
        "The registry {given} at commit {commit} holds more files or more bytes than this install "
        "reads. Nothing was installed. Name another registry."),
    "registry_install_script": (
        "The registry {given} holds an install script at {path}, so it is not read: nothing in a "
        "registry is run. Nothing was installed. Name another registry."),
    "registry_path_refused": (
        "The registry {given} holds a file whose name this install does not read: {path}. Nothing "
        "was installed. Name another registry."),
    "registry_not_regular": (
        "The registry {given} holds something that is not a plain file at {path}. Nothing was "
        "installed. Name another registry."),
}

# A fetch refusal of git_source, as this module's refusal.
_FROM_SOURCE = {
    "source_commit_refused": "registry_commit_refused",
    "registry_address_refused": "registry_address_refused",
    "source_not_local": "registry_unreachable",
    "source_unavailable": "registry_unreachable",
    "source_commit_mismatch": "registry_unreachable",
    "registry_link_refused": "registry_link_refused",
    "source_symlink_escapes": "registry_link_refused",
    "registry_too_large": "registry_too_large",
    "registry_commit_not_published": "registry_commit_not_published",
    "registry_transport_unproven": "registry_transport_unproven",
    "source_install_script": "registry_install_script",
    "source_path_escapes": "registry_path_refused",
    "source_not_regular": "registry_not_regular",
}


def printable(text: str) -> str:
    """``text`` with every character that is not printable written as an escape, so no line can be forged.

    Each escape has its one width (``\\x`` two digits, ``\\u`` four, ``\\U`` eight), so none runs into the text after it.
    """
    return "".join(char if char.isprintable() else _escape(ord(char)) for char in str(text))


def _escape(code: int) -> str:
    return f"\\x{code:02x}" if code < 0x100 else f"\\u{code:04x}" if code < 0x10000 else f"\\U{code:08x}"


# The marks a sentence of the registry's own reason may already end with; a full stop is added after no other.
_END_MARKS = ("!", "?", "\u2026")


def _reason_sentence(reason: object) -> str:
    """A registry's reason through ``printable``, ending in one mark: its own, or one full stop added."""
    text = printable(reason or "").rstrip(".") or "no reason given"
    return text if text.endswith(_END_MARKS) else text + "."


def shown_lines(result: dict, *, status_only: bool = False) -> list:
    """What a person reads after an install by registry: the label, the requested permissions, the status.

    ``status_only`` keeps only the status line (the install of a registry folder prints no label lines yet).
    """
    lines = [] if status_only else [
        f"Registry label: {printable(result.get('registry_label'))} (a label, not a gate).",
        "Requested permissions (requested by the release, not enforced by this install): "
        + (", ".join(map(printable, result.get("requested_permissions") or ())) or "none") + "."]
    if result.get("status") in ("deprecated", "withdrawn"):
        lines.append(f"This release is {result['status']}: {_reason_sentence(result.get('status_reason'))}")
    return lines


def _hides(text: str) -> bool:
    """Whether an address holds what is never shown: a sign-in, a query, a fragment, or an ``@`` past its host.

    A token stands in a query as well as in a sign-in, and a password with a ``/`` puts its ``@`` past the host.
    A ``file://`` address is a path, so only a sign-in counts there."""
    scheme, _, rest = text.partition("://")
    return holds_sign_in(text) or (scheme.lower() != "file" and any(mark in rest for mark in "@?#"))


def _shown_word(key: str, value: object) -> str:
    text = str(value)
    if key in ("given", "address"):
        head, sep, tail = text.rpartition("@")
        if sep and head and tail and "/" not in tail and ":" not in tail:
            if _hides(head):
                return f"{shown_address(head, schemes=('https',), plain_path=True)}@{printable(tail)}"
            if not holds_sign_in(text):
                return printable(text)
        if _hides(text):
            return shown_address(text, schemes=("https",), plain_path=True)
    return printable(text)


def shown_usage(text: str) -> str:
    """A usage error's words, printable, with no address that may hold a sign-in or a token.

    The parser repeats the word it could not place, and that word can be ``https://user:password@host/``. An
    address that holds nothing but a full commit after its ``@`` stays as it was typed."""
    words = []
    for word in text.split(" "):
        head, _, tail = word.rpartition("@")
        address = head if _FULL_COMMIT.fullmatch(tail.strip("'\"")) else word
        hidden = any(mark in address.partition("://")[2] for mark in "@?#")
        words.append("<an address that is not shown>" if hidden else word)
    return printable(" ".join(words))


def registry_words(code: str, **values: str) -> str:
    """The sentence a person reads for ``code``, with the values filled in."""
    filled = {"given": "", "address": "", "commit": "", "path": ""}
    filled.update({key: _shown_word(key, value) for key, value in values.items() if value is not None})
    return _WORDS[code].format(**filled)


def _refused(code: str, **values: str) -> InstallRefused:
    return InstallRefused(code, detail=registry_words(code, **values), show_detail=True)


def split_registry(value: object) -> tuple[str, str, str | None]:
    """``(kind, address, commit)`` for a registry the person named.

    ``kind`` is ``pinned`` for ``<address>@<full commit>`` and ``folder`` for a folder on disk. An address
    with a scheme or a ``git@`` form and no full commit, and an ``@`` followed by anything but a full
    commit, refuse ``registry_commit_refused``. A folder on disk named by its path (starting ``/``, ``./``
    or ``../``) whose ``@`` is followed by no full commit is that folder. A text with a NUL names nothing on any
    disk and refuses ``registry_address_refused``.
    """
    if type(value) is not str or not value:
        raise _refused("registry_not_named")
    if "\x00" in value:
        raise _refused("registry_address_refused", given=value)
    head, sep, tail = value.rpartition("@")
    networked = "://" in value or value.lower().startswith("git@")
    if sep and head and tail and "/" not in tail and ":" not in tail:
        if (not networked and _FULL_COMMIT.fullmatch(tail) is None and value.startswith(("/", "./", "../"))
                and os.path.isdir(value)):
            # A folder named by its path that holds "@" (./plugins@work) is that folder: what follows its "@"
            # is no full commit, and a name of the list is never written with a path.
            return "folder", value, None
        # The commit is proven to be a full commit by the fetch itself, before git starts.
        return "pinned", head, tail
    if networked:
        raise _refused("registry_commit_refused", given=value)
    if _LIST_NAME.fullmatch(value) is not None:
        # A value of a list name's form is always a name, whatever stands on disk: a folder is written with a
        # path separator. The list lives in the settings file, not read yet.
        raise _refused("registry_list_not_wired", given=value)
    return "folder", value, None


def _checked_install(config, root, plugin_id, given, commit, kind, **options) -> dict:
    """``install_plugin`` on ``root``; a registry that fails its check is refused with each file named."""
    try:
        # install_plugin decides on every call whether the chosen release may be installed; the registry is
        # named in its words as the person named it, and its kind is the way the release was chosen.
        return install_plugin(config, root, plugin_id, registry_name=given, registry_kind=kind, **options)
    except InstallRefused as exc:
        findings = getattr(exc, "findings", None)
        if not findings:
            raise
        lines = [registry_words("registry_check_failed", given=given, commit=commit)]
        for item in findings[:_MAX_FINDINGS_SHOWN]:
            lines.append(f"  {printable(item.path)}: {item.code}" + (f" ({printable(item.detail)})" if item.detail else ""))
        if len(findings) > _MAX_FINDINGS_SHOWN:
            lines.append(f"  and {len(findings) - _MAX_FINDINGS_SHOWN} more.")
        raise InstallRefused(exc.code, exc.codes, detail="\n".join(lines), show_detail=True) from None


@_typed_refusals
def install_from_registry(config: os.PathLike | str, plugin_id: str, *, registry: str | None = None,
                          version: str | None = None, state: os.PathLike | str | None = None,
                          plain_folder: bool = False, **install_options) -> dict:
    """Install ``plugin_id`` from the registry named for this call, after every check, or refuse.

    ``install_options`` are ``install_plugin``'s own keywords and are passed on unchanged. ``plain_folder``
    True reads a registry folder as a folder read as it is, the way the command line reads
    ``--registry <folder>``: a withdrawn release named by its version is installed and said to be withdrawn.
    False (the default) reads it as a registry folder: such a release is refused, as from a registry at a
    commit, unless ``allow_withdrawn`` names it. A registry at a commit is read as a registry either way.
    """
    # The id and the version first, from the arguments alone: no registry is named, fetched or read for them.
    _refuse_by_arguments(plugin_id, version)
    kind, target, commit = split_registry(registry)
    if kind == "folder":
        result = _checked_install(config, target, plugin_id, registry, None, "plain" if plain_folder is True
                                  else "folder", version=version, state=state, **install_options)
        result["registry"] = {"given": registry, "kind": "local", "address": target, "commit": None}
        return result
    # Refused here, as install_plugin refuses, before any git step or scratch folder: on a platform it does
    # not support, a pinned install says platform_unsupported, never a registry error.
    _require_platform()
    try:
        resolved = registry_address(target)[1]
    except SourceRefused:
        raise _refused("registry_address_refused", given=registry) from None
    try:
        with registry_checkout(target, commit) as root:
            result = _checked_install(config, root, plugin_id, registry, commit, "pinned", version=version,
                                      state=state, **install_options)
    except SourceRefused as exc:
        code = _FROM_SOURCE.get(exc.code, "registry_unreachable")
        raise _refused(code, given=registry, address=resolved, commit=commit, path=exc.path) from None
    result["registry"] = {"given": registry, "kind": "pinned", "address": resolved, "commit": commit}
    return result
