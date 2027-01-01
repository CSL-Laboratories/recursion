"""Install, list, remove, enable, disable and roll back a plugin.

A local bare git repository is read only when ``git_repository`` is passed.
The entry's https repository is a name. This module does not fetch it. The
file bytes are checked against the manifest digest before the profile lock
and again before the generation is written. Nothing from the fetched tree is
executed. With no ``git_repository`` and no vendored ``plugin.py``, the install
refuses ``source_unavailable`` and does not fetch.

The live ``plugins/`` tree is the truth. Every command reads the trusted keys,
grants, reserved names and labels from the live ``install.json`` the daemon
reads and carries them unchanged into the next generation: a key or a grant
taken out by hand stays out, and one put in by hand stays in. A plugin folder
taken out by hand stays out. Once a generation is current, every live plugin
folder must be the copy this module wrote there. A folder it did not write, or
a folder whose name is not its manifest's plugin id, or a link under a plugin's
name, refuses ``plugin_directory_untrusted``, names the folder and the id and
says the steps that end the refusal; nothing is written and nothing is renamed.

Every check of the live ``plugins/`` path runs before a generation is written,
so a refused command leaves ``current`` and the generations as they were. The
publish moves ``install.json`` in first, by one rename over the old file, then
moves each old plugin directory out whole and each new one in whole: at every
step the live tree holds the whole old or the whole new ``install.json``. Each
written file and its directory are synced before the rename that publishes
them, and ``current`` is synced after its rename.

The registry is checked before any profile file is created. A signature is
checked on every install. When this interpreter cannot verify one, the install
is refused and nothing is written. A signature that does not verify against
the manifest's own key refuses the registry. A signature that verifies, but
whose key is not on this install's trusted list, still installs and loads as
unsigned, unless the plugin is pinned (below). This command does not add a trusted key.

On an explicit yes, this command writes one grant into the new generation for
the requested permissions except ``order``. The grant is bound to that
release's artifact SHA-256 and to the signer key id, which is null when the
release is unsigned. ``order`` stays its own flow: by hand behind a warning
when unsigned, asked once when signed, and it is not part of this grant.
``--no-grant`` writes no grant. A run with no terminal and no explicit yes
writes no grant.

On a first install this command creates ``<state>/plugin-security/revoked.sqlite3``
through the public ``create_revocation_store``. A first install means that file
is absent, ``plugin-generations`` is absent, and ``plugins/install.json`` is
absent. In every other state an absent store is refused
``revocation_store_missing`` and is not created. No command in this module
creates a store that has gone.

A plugin installed signed is pinned to its key: ``install.json`` holds, under ``pins``, the signing key id
and the version for that plugin id, written by the same commit as the generation. A release of a pinned
plugin that is unsigned, fails its check or is signed by a key not on the trusted list refuses
``update_unsigned_over_signed``, writes nothing, and names the two ways forward. A release signed by
another key that is on the trusted list drops the grant as before and moves the pin only after the user's
typed yes; without it nothing is written. ``unpin`` drops the pin and every grant of one plugin after a
typed yes; the plugin stays installed as a local unsigned plugin. A remove keeps the pin. An
``install.json`` without ``pins`` (written before pins existed) has each installed plugin whose grant names
a signing key pinned to that key when it is read, and nothing else changes. A file that holds no pin is written
without ``pins``, byte for byte as before. Once the file has held ``pins``, every later write keeps it, as an empty
map after the last unpin, so pins are derived from grants only for a file that never held the key.

A release of a pinned plugin, signed by a trusted key, that asks for more than the running release (a
permission, a network destination, a credential reference or an install script that release did not request)
is not installed: its checked files are kept under ``plugin-quarantine/<id>/<version>/`` in the config folder,
owner-only and written and read with the same checks as a generation, outside ``plugins/`` and never a
generation or ``current``. The running release stays live with its grant, and the install answers
``quarantined`` with one line for each thing it asks for more. A release held before for that plugin is moved
into a kept place and named. ``quarantine_list`` shows what is held. ``quarantine_accept`` checks the held
release again and installs it only after the user's typed yes, with a new grant of what it requests except
``order``, which is never granted this way; its held copy is removed once the new generation holds it.
``quarantine_drop`` moves the held files into a kept place and names it. Nothing is accepted by a flag or a
default.

A read or write the system refuses (a full or read-only disk, no permission) raises the typed refusal
``filesystem_refused``, which keeps the system's message; no caller gets a bare ``OSError``.
"""

from __future__ import annotations

import dataclasses
import errno
import functools
import hashlib
import json
import os
import re
import shlex
import stat
from contextvars import ContextVar as _ContextVar
from dataclasses import dataclass, field
from pathlib import Path

from ._signature_policy import decode_signature_bytes
from .errors import Refused
from .git_source import SourceRefused, fetch_plugin_source
from .loader import CoreHealth, PluginLoader
from .manifest import PERMISSIONS_V1, Grant, ReservedEffects, TrustStore, parse_manifest
from .registry import check_registry, platform_gap
from .signing import key_id

try:
    import fcntl
except ImportError:  # Windows: every command refuses platform_unsupported before it opens a file
    fcntl = None

__all__ = ["FilesystemRefused", "InstallRefused", "NothingChanged", "disable_plugin", "enable_plugin",
           "install_plugin", "list_plugins", "quarantine_accept", "quarantine_drop", "quarantine_list",
           "remove_plugin", "rollback_generation", "unpin_plugin"]

_PLUGIN_ID = re.compile(r"[a-z][a-z0-9_.-]{1,63}")
_CURRENT = re.compile(r"[1-9][0-9]*\n")
_GENERATION = re.compile(r"[1-9][0-9]{0,17}")
_SHA256 = re.compile(r"[0-9a-f]{64}")
_KEY_ID = re.compile(r"ed25519:[0-9a-f]{32}")
# Names the generation a command publishes, and the one it replaces, until the live tree holds it whole.
_PUBLISHING = ".publishing"
_RECORD = re.compile(r"([1-9][0-9]*)\n(?:([1-9][0-9]*)\n)?")
# A kept place: ``.kept-<generation>`` or ``.kept-<generation>-<k>``.
_KEPT = re.compile(r"\.kept-[1-9][0-9]*(?:-[1-9][0-9]*)?")
# Names the profile itself uses inside a generation and inside plugins/: never a plugin id.
_PROFILE_NAMES = frozenset({"install.json"})
_LABELS = frozenset({"verified", "non_verified"})
_INSTALL_KEYS = frozenset({"trusted_keys", "grants", "reserved", "authority_anchor", "registry_labels", "pins"})
# A pin: the key a plugin was installed signed by, and that release's version.
_PIN_KEYS = frozenset({"signer_key_id", "version"})
# Names this store writes beside plugin directories that also match a plugin id.
# install.json stays: the daemon reads it by this name. The disabled-id list
# does not: it is ".disabled", which cannot be a plugin id.
_STORE_RESERVED_IDS = frozenset({"install.json"})
_GRANT_KEYS = frozenset({
    "plugin_id", "artifact_sha256", "signer_key_id", "permissions", "unsigned_order_acknowledged",
    "order_after_revoked_key", "order_after_revocation_generation", "developer_key_id",
})
_MAX_MANIFEST = 64 * 1024
_MAX_ARTIFACT = 8 * 1024 * 1024
_MAX_SIGNATURE = 4096
_MAX_INSTALL = 1024 * 1024
# A held release: <config>/plugin-quarantine/<plugin_id>/<version>/ with its checked files and its registry label.
_QUARANTINE = "plugin-quarantine"
_HELD_LABEL = "registry-label"
_HELD_LIMITS = {"manifest.json": _MAX_MANIFEST, "plugin.py": _MAX_ARTIFACT, "manifest.sig": _MAX_SIGNATURE,
                _HELD_LABEL: 64}
_VERSION_DIR = re.compile(r"[0-9A-Za-z][0-9A-Za-z.+_-]{0,63}")
_DEVELOPER_CHECKS = (
    "In-process plugin code can launch engine binaries past the launch check.",
    "In-process plugin code can stall other work.",
    "The loader reads the GIL after every load.",
    "An untrusted plugin config folder refuses every plugin.",
    "A missing revocation store reads as empty: no key counts as revoked.",
    "The registry label is a label, not a gate.",
    "A plugin without a signature loads as unsigned only where unsigned plugins are supported; present signatures must verify under a trusted, non-revoked key, and the cross-OS runtime requires a signature.",
    "Signed order is asked once. This command does not grant it.",
    "Unsigned order is by hand, behind a warning. This command does not grant it.",
    "A yes writes one grant for the requested permissions except order, "
    "bound to the artifact digest and the signer key id.",
)


class InstallRefused(Exception):
    """The command did not finish a new profile. ``code`` is stable."""

    def __init__(self, code: str, codes: list[str] | None = None, detail: str = "", *, show_detail: bool = False) -> None:
        super().__init__(code if not detail else f"{code}: {detail}")
        self.code = code
        self.codes = list(codes) if codes else [code]
        self.detail = detail
        # The command line prints the detail under the code: it tells the user how to end the refusal.
        self.show_detail = show_detail


class NothingChanged(Exception):
    """A command that asks a typed yes did not get one, or had nothing to change. Nothing was written."""

    def __init__(self, detail: str) -> None:
        super().__init__(detail)
        self.detail = detail


class FilesystemRefused(InstallRefused, OSError):
    """``filesystem_refused``: the system refused a read or write (a full or read-only disk, no permission).

    The system's message is in ``detail``, its ``errno``, ``strerror`` and ``filename`` are kept, and the
    system's error is the cause. ``kept`` names what a command kept aside before the failure. It is an
    ``OSError`` too, so a caller that catches one still catches it.
    """

    def __str__(self) -> str:
        return BaseException.__str__(self)


def _system_refused(error: OSError) -> FilesystemRefused:
    refusal = FilesystemRefused("filesystem_refused", detail=f"The system refused a file read or write: {error}",
                                show_detail=True)
    refusal.errno, refusal.strerror, refusal.filename = error.errno, error.strerror, error.filename
    refusal.kept = list(getattr(error, "kept", ()))
    return refusal


@dataclass
class StoredPlugin:
    manifest: bytes
    artifact: bytes
    signature: bytes | None = None


@dataclass
class Snapshot:
    trusted_keys: dict = field(default_factory=dict)
    grants: dict = field(default_factory=dict)
    hosts: tuple = ()
    prefixes: tuple = ()
    anchor: str | None = None
    labels: dict = field(default_factory=dict)
    plugins: dict = field(default_factory=dict)
    # A grant's developer_key_id as it was read, by plugin id; written back unchanged.
    developer_key_ids: dict = field(default_factory=dict)
    # By plugin id: {"signer_key_id", "version"}. None when the file has no ``pins`` (read: derived from grants).
    pins: dict | None = None
    # True when the file read held ``pins``: every later write keeps the key, also as an empty map.
    pins_held: bool = False
    # The generation's disabled-id list. Publish leaves these plugins out of plugins/.
    disabled: frozenset = field(default_factory=frozenset)

    def reserved(self) -> ReservedEffects:
        return ReservedEffects(frozenset(self.hosts), tuple(self.prefixes))


_profile_identities = _ContextVar("profile_identities", default=None)


def _typed_refusals(command):
    """Run ``command``; a read or write the system refuses leaves it as the typed refusal ``filesystem_refused``."""

    @functools.wraps(command)
    def run(*args, **kwargs):
        identities = {}
        token = _profile_identities.set(identities)
        try:
            return command(*args, **kwargs)
        except InstallRefused:
            raise
        except OSError as error:
            raise _system_refused(error) from error
        finally:
            _profile_identities.reset(token)
            identities.clear()  # A callback may have copied the current context.

    return run


def _profile_identity(raw: bytes) -> tuple[str, str]:
    """Reuse only the id and version of identical profile bytes within one command.

    Each file is still opened and checked. Release admission, signatures and
    artifact digests are checked independently of this lookup.
    """
    identities = _profile_identities.get()
    parser = parse_manifest
    if identities is None or type(raw) is not bytes or len(raw) > _MAX_MANIFEST:
        parsed = parser(raw)
        return parsed.plugin_id, parsed.version
    cached = identities.get(raw)
    if cached is not None and cached[0] is parser:
        return cached[1]
    parsed = parser(raw)
    identity = parsed.plugin_id, parsed.version
    if len(identities) < 64:
        identities[raw] = parser, identity
    return identity


# Helpers import this module after defining their functions. Calls through
# this namespace see the same replacements regardless of the import order.
from ._install_admission import (
    _admit, _asks_for_more, _blocked_store_state, _create_first_store, _decode_signature_raw, _fetch_named,
    _first_install, _grant_after, _grant_for_release, _grants_kept, _next_pin, _parsed_manifest,
    _pins_from_grants, _revocation_store, _trusted_ids, _update_refused, _wants_grant,
)
from . import _install_commands as _commands
from ._install_commands import (
    _command, _confirmed, _damaged, _drop_held_copy, _held_folder, _held_manifest, _labels_for,
    _nothing_held, _read_held, _rows, _set_aside, _shown, _with_notes,
)
from ._install_profile import (
    _atomic_replace, _changed_way_out, _disabled_bytes, _disabled_list_path, _dump_install, _empty_install,
    _grant_json, _lexists, _link_refusal, _load_snapshot, _lock, _make_dir, _make_profile_dirs,
    _named_way_out, _owned_dir, _parse_grant, _parse_install, _parse_pins, _read_all, _read_disabled,
    _read_file, _read_plugin, _read_profile, _remove_at, _require_config, _require_directory_way,
    _require_owned_dir, _require_owner_only_config, _sync_dir, _way_out, _write_file, _write_profile,
)
from ._install_publish import (
    _bytes_of, _carry, _check_install_file, _check_live, _check_publish, _clear_marker, _commit,
    _copy_generation_to_live, _damaged_record, _extra_entries, _extras_note, _finish_publish,
    _finished_note, _keep_extras, _kept_lines, _kept_note, _kept_place, _next_number, _put_back,
    _read_current, _read_number, _read_parent, _read_pointer, _read_record, _refuse_kept, _same_tree,
    _settle, _swap_into, _sync_tree, _write_parent, _write_pointer,
)


list_plugins = _typed_refusals(_commands.list_plugins)
remove_plugin = _typed_refusals(_commands.remove_plugin)
enable_plugin = _typed_refusals(_commands.enable_plugin)
disable_plugin = _typed_refusals(_commands.disable_plugin)
rollback_generation = _typed_refusals(_commands.rollback_generation)
_set_disabled = _typed_refusals(_commands._set_disabled)
unpin_plugin = _typed_refusals(_commands.unpin_plugin)
quarantine_list = _typed_refusals(_commands.quarantine_list)
quarantine_accept = _typed_refusals(_commands.quarantine_accept)
quarantine_drop = _typed_refusals(_commands.quarantine_drop)


@_typed_refusals
def install_plugin(config: os.PathLike | str, registry_root: os.PathLike | str, plugin_id: str, *,
                   version: str | None = None, state: os.PathLike | str | None = None, wait: bool = True,
                   git_repository: str | None = None, report_kept=None, confirm=None,
                   write_grant: bool | None = None, confirm_grant=None, allow_withdrawn: str | None = None,
                   registry_name: str | None = None, registry_kind: str | None = None) -> dict:
    """Check ``registry_root``, then write the release as the next generation.

    The release chosen (by ``version``, or the newest active one) passes ``_installable`` on every call,
    and no keyword turns that off. A withdrawn release goes on only as ``_WITHDRAWN_RULE`` says for the way
    it was chosen, or when ``allow_withdrawn`` names that same version (the person's own step for this one
    install); an ``allow_withdrawn`` that names another release than the one chosen is refused
    ``allow_withdrawn_unmatched``. One that names the release chosen when that release is not withdrawn lets
    nothing through: the install goes on as it would without it, and the words that it was not needed go to
    ``report_kept`` when it is given and into the result as ``allow_withdrawn_not_needed``.
    A withdrawn release that goes on is said to be withdrawn before the install goes on: the words go to
    ``report_kept`` when it is given and into the result as ``withdrawn``. ``registry_name`` is the registry
    as the person named it, for those words (without it they name ``registry_root``); ``registry_kind`` is
    ``pinned`` for a registry read at a commit, ``folder`` for a registry folder read by
    ``install_from_registry``, and ``plain`` (or None) for a folder read as it is: a direct call, or the
    command line's ``--registry <folder>``. Any other value is decided as a registry folder.

    ``git_repository`` is a local bare path. The fetch, and every refusal of
    that fetch, finishes before the profile lock. A refusal does not fall
    back to a vendored ``plugin.py``.

    ``report_kept``, when given, is called with each line that names a kept place the moment it is made.
    ``confirm`` is asked one question and returns the user's answer; only ``yes`` moves a pin to another
    trusted key. Without it the pin does not move and nothing is written.

    ``write_grant`` True writes one grant (the user's yes). False writes none
    (``--no-grant``). None asks ``confirm_grant`` when that callable is set, and
    otherwise writes none. ``confirm_grant(requested, checks)`` must return True to
    grant. Any other return writes none. A grant never includes ``order``.
    """
    _require_platform()
    if write_grant is not None and type(write_grant) is not bool:
        raise InstallRefused("grant_flag")
    if confirm_grant is not None and not callable(confirm_grant):
        raise InstallRefused("grant_flag")
    config_path = Path(config)
    report = check_registry(registry_root)
    codes = report.codes()
    if codes:
        refusal = InstallRefused(codes[0], codes)
        # Each finding names its file and rule; a caller that shows them (the install by registry) can.
        refusal.findings = list(report.errors)
        raise refusal
    # A signature anywhere in the registry that could not be verified refuses the
    # whole install. Unknown must not read as valid, and nothing is written.
    if any(item.code == "signature_unchecked" for item in report.notes):
        raise InstallRefused("signature_backend_unavailable")
    if type(plugin_id) is str and plugin_id in _STORE_RESERVED_IDS:
        raise InstallRefused("plugin_id_reserved")
    if not _plugin_id_ok(plugin_id) or plugin_id in _PROFILE_NAMES:
        raise InstallRefused("plugin_not_in_registry")
    if version is not None and type(version) is not str:
        raise InstallRefused("release_not_in_registry")
    road = _Road(version, allow_withdrawn, registry_kind,
                 os.fspath(registry_root) if registry_name is None else registry_name, config_path, state,
                 git_repository)
    chosen, said, not_needed = _installable(_select(report, plugin_id, version), report, road)
    told = said if said is not None else not_needed
    if told is not None and report_kept is not None:
        # Said before anything is fetched or written, in words that cannot be missed.
        report_kept(told)
    artifact = chosen.artifact
    fetched = False
    if git_repository is not None or artifact is None:
        artifact = _fetch_named(git_repository, chosen)
        fetched = True
    if artifact is None:
        raise InstallRefused("source_unavailable")
    manifest = _parsed_manifest(chosen.manifest)
    if hashlib.sha256(artifact).hexdigest() != manifest.artifact_sha256:
        raise InstallRefused("source_digest_mismatch" if fetched else "artifact_digest_mismatch")
    fd = _lock(config_path, wait=wait)
    try:
        result = _install_locked(config_path, chosen, plugin_id, state, artifact, fetched, report_kept, confirm,
                                 write_grant, confirm_grant)
    finally:
        os.close(fd)
    if said is not None:
        if result.get("result") == "quarantined":
            # Held, not installed: the running release stays live, so the words say that, as the held result's
            # next step does, and the person is told at once (the words said before the install could not know).
            said = _withdrawn_words(chosen, report, road, installed=False, held=True)
            if report_kept is not None:
                report_kept(said)
        # A withdrawn release went on: the result says so, installed or held, and how it was let through.
        result.update(status=chosen.status, status_reason=chosen.status_reason, withdrawn=said,
                      withdrawn_by=("allow_withdrawn" if allow_withdrawn is not None else "named_version"))
    if not_needed is not None:
        result["allow_withdrawn_not_needed"] = not_needed
    return result


def _require_platform() -> None:
    # Same shape as daemon/plugins.py _read_owned: a typed refusal before any file is opened or made.
    # Windows has no fcntl, O_NOFOLLOW or O_DIRECTORY; a no-follow read for it is not built, so every
    # command refuses instead of dropping the guard (no default of 0, no open without it).
    # The guard names every POSIX call the commands make: the registry's reads, fcntl, geteuid, fchmod.
    missing = platform_gap()
    if missing is None and fcntl is None:
        missing = "fcntl"
    if missing is None:
        missing = next((name for name in ("geteuid", "fchmod") if not hasattr(os, name)), None)
    if missing is not None:
        raise InstallRefused("platform_unsupported", detail=f"{missing} is missing; no plugin file is opened")


def _refuse_by_arguments(plugin_id: object, version: object) -> None:
    """Refuse a reserved or malformed id, or a version that is not text, from the arguments alone.

    It reads nothing: an install that calls it first refuses such an id before any byte of a registry or
    of a git source is read, so a broken registry cannot hide the reason.
    """
    if type(plugin_id) is str and plugin_id in _STORE_RESERVED_IDS:
        raise InstallRefused("plugin_id_reserved",
                             detail=f"The name {plugin_id} is kept for the install's own files and is never a "
                                    f"plugin id. Pick another plugin id.", show_detail=True)
    if not _plugin_id_ok(plugin_id) or plugin_id in _PROFILE_NAMES:
        raise InstallRefused("plugin_not_in_registry")
    if version is not None and type(version) is not str:
        raise InstallRefused("release_not_in_registry")


def _plugin_id_ok(value: object) -> bool:
    return (type(value) is str and _PLUGIN_ID.fullmatch(value) is not None and value != "host"
            and value not in _STORE_RESERVED_IDS
            and value not in (".", "..") and "/" not in value and "\\" not in value)


def _releases(report, plugin_id: str) -> list:
    # Only releases under registry/ can be chosen. examples/ is checked, never indexed or installed.
    return [item for item in report.checked if item.plugin_id == plugin_id and not item.in_examples]


def _newest_active(matches: list):
    """The release an install by id alone takes: the newest active one, or None."""
    if not isinstance(matches, (list, tuple)):
        matches = list(matches)
    for item in reversed(matches):
        if item.status == "active":
            return item
    return None


def _select(report, plugin_id: str, version: str | None):
    """The release the arguments name. Its result goes straight into ``_installable``, on every road."""
    matches = _releases(report, plugin_id)
    if not matches:
        raise InstallRefused("plugin_not_in_registry")
    if version is None:
        newest = _newest_active(matches)
        if newest is None:
            raise InstallRefused("release_not_active")
        return newest
    for item in matches:
        if item.version == version:
            return item
    raise InstallRefused("release_not_in_registry")


@dataclass(frozen=True)
class _Road:
    """How a release was chosen for one install, and what the words of ``_installable`` name."""

    version: str | None
    allow_withdrawn: object
    registry_kind: str | None
    registry: str
    config: Path
    state: object
    git_repository: object

    def way(self) -> str:
        """The key of ``_WITHDRAWN_RULE`` for this road."""
        if self.version is None:
            return "chosen_for_the_person"
        if self.registry_kind == "pinned":
            return "named_at_a_registry_commit"
        if self.registry_kind in (None, "plain"):
            return "named_in_a_plain_folder"
        # "folder", and any value that is not a known kind, takes the registry folder's way.
        return "named_in_a_registry_folder"


# What a withdrawn release does on each way it can be chosen, when the person gave no --allow-withdrawn:
# "refuse" refuses release_withdrawn with the reason, the newest release that is not withdrawn and the one
# step; "say" installs it and says, before the install goes on, that it is withdrawn, why, and what is newer.
# A change of this policy changes this one rule. A pin and a range are "chosen_for_the_person" when they come.
# Each value is the behaviour of the base of this rule for that way: a registry at a commit and a registry
# folder read by install_from_registry refused a named withdrawn release; a folder read as it is (a direct
# call of install_plugin, or the command line's --registry <folder>) installed it, and now says so.
_WITHDRAWN_RULE = {
    "chosen_for_the_person": "refuse",
    "named_at_a_registry_commit": "refuse",
    "named_in_a_registry_folder": "refuse",
    "named_in_a_plain_folder": "say",
}


def _installable(chosen, report, road: _Road):
    """The one decision whether ``chosen`` may be installed: ``(chosen, words, not_needed)`` or a refusal.

    ``install_plugin`` calls it on what ``_select`` returns, on every road (an id alone, a named version, a
    registry folder, a registry at a commit, ``--git``, a direct call), before any source is fetched and
    before the profile lock, so before a release can be written or held. No keyword skips it. ``words`` is
    None for a release that is not withdrawn, else what the person is told before the install goes on. A
    step that names another release than the one chosen is refused, never silently ignored. A step that
    names the release chosen when that release is not withdrawn lets nothing through that would not go on
    without it: the install goes on as it did before the one decision, and ``not_needed`` (else None) tells
    the person so.
    """
    withdrawn = chosen.status == "withdrawn"
    allow = road.allow_withdrawn
    if allow is not None and allow != chosen.version:
        codes = ["release_withdrawn", "allow_withdrawn_unmatched"] if withdrawn else ["allow_withdrawn_unmatched"]
        raise InstallRefused(codes[0], codes, detail=_unmatched_words(chosen, report, road), show_detail=True)
    if not withdrawn:
        return chosen, None, (None if allow is None else _not_needed_words(chosen))
    if allow is None and _WITHDRAWN_RULE[road.way()] == "refuse":
        raise InstallRefused("release_withdrawn", detail=_withdrawn_words(chosen, report, road, installed=False),
                             show_detail=True)
    return chosen, _withdrawn_words(chosen, report, road, installed=True), None


def _install_command(road: _Road, plugin_id: str, version: str | None, allow: str | None = None,
                     release=None) -> str:
    """The exact command that installs ``version`` of ``plugin_id`` from the road's registry, printable.

    ``--git`` is carried over only for a ``release`` with a source commit and path: a bundled release is
    installed from its checked bytes, and ``--git`` would force a fetch that refuses it ``source_unavailable``.
    """
    from ._entrypoints import _state_dir  # the one rule for the default state folder
    from .registry_source import printable

    words = ["install", plugin_id, "--registry", shlex.quote(road.registry)]
    if road.git_repository is not None and (release is None or (release.source_commit is not None
                                                                and release.source_path is not None)):
        words += ["--git", shlex.quote(os.fspath(road.git_repository))]
    if version is not None:
        words += ["--version", shlex.quote(version)]
    if allow is not None:
        words += ["--allow-withdrawn", shlex.quote(allow)]
    if road.state is not None and Path(road.state).absolute() != _state_dir(None).absolute():
        words += ["--state", _shown(road.state)]
    return printable(_command(road.config, *words))


def _withdrawn_words(chosen, report, road: _Road, *, installed: bool, held: bool = False) -> str:
    """That the release is withdrawn, by whom and why, what is newer, and what the person can do next.

    ``held``: the release went on but asks for more than the running release, so ``_hold`` kept it in
    quarantine; the words say it was not installed and that the running release stays live."""
    from .registry_source import _reason_sentence, printable

    plugin_id, version = printable(chosen.plugin_id), printable(chosen.version)
    reason = _reason_sentence(chosen.status_reason)
    # A command that names --version may take a deprecated release: the replacement is the last not withdrawn.
    newest = next((item for item in reversed(_releases(report, chosen.plugin_id))
                   if item.status != "withdrawn"), None)
    if newest is None:
        instead = f"No release of {plugin_id} in that registry is active, so none can be taken in its place."
    else:
        instead = (f"The newest release of {plugin_id} there that is not withdrawn is {printable(newest.version)}; "
                   f"to install it run: {_install_command(road, chosen.plugin_id, newest.version, release=newest)}")
    head = (f"WITHDRAWN: the release {version} of {plugin_id} was withdrawn by the keepers of the registry "
            f"{printable(road.registry)}, who give this reason: {reason}")
    how = ("you allowed it for this one install with --allow-withdrawn" if road.allow_withdrawn is not None
           else "you named it by its version")
    if held:
        return (f"{head} It went on because {how}, but it was not installed: it asks for more than the running "
                f"release, so it is held in quarantine and the running release stays live. {instead}")
    if installed:
        return f"{head} It is installed because {how}. {instead}"
    # Each printed command ends its line: nothing follows it, so it can be copied as printed.
    return (f"{head} Nothing was installed. {instead}\nTo install {version} anyway, at your own risk and for "
            f"this one install only, run: "
            f"{_install_command(road, chosen.plugin_id, chosen.version, chosen.version, release=chosen)}")


def _unmatched_words(chosen, report, road: _Road) -> str:
    """The words of a step that names another release than the one chosen for this install."""
    from .registry_source import printable

    head = (f"The step --allow-withdrawn {printable(road.allow_withdrawn)} does not match this install: it lets "
            f"through only the one withdrawn release it names, and the release chosen here is "
            f"{printable(chosen.version)} of {printable(chosen.plugin_id)}, which is {printable(chosen.status)}. ")
    if chosen.status == "withdrawn":
        return head + _withdrawn_words(chosen, report, road, installed=False)
    return head + ("Nothing was installed. Run the install again without --allow-withdrawn; to install a "
                   "withdrawn release, name it with --version and with --allow-withdrawn, both with its version.")


def _not_needed_words(chosen) -> str:
    """The words of a step that names the release chosen for this install when it is not withdrawn."""
    from .registry_source import printable

    version = printable(chosen.version)
    return (f"The step --allow-withdrawn {version} is not needed: the release {version} of "
            f"{printable(chosen.plugin_id)} is {printable(chosen.status)}, not withdrawn, so the install goes on "
            f"as it would without the step, which you can leave out.")


def _install_locked(config: Path, chosen, plugin_id: str, state, artifact: bytes, fetched: bool,
                    report_kept=None, confirm=None, write_grant: bool | None = None, confirm_grant=None) -> dict:
    manifest = parse_manifest(chosen.manifest)
    if manifest.plugin_id != plugin_id or not _plugin_id_ok(manifest.plugin_id):
        raise InstallRefused("release_plugin_id_mismatch")
    if chosen.label not in _LABELS:
        raise InstallRefused("release_label")
    if hashlib.sha256(artifact).hexdigest() != manifest.artifact_sha256:
        raise InstallRefused("source_digest_mismatch" if fetched else "artifact_digest_mismatch")
    signature_text = _decode_signature_raw(chosen.signature) if chosen.signature is not None else chosen.signature_text
    _finish_publish(config)
    snapshot = _load_snapshot(config)
    trust_name, reason, grants, findings, signer = _admit(snapshot, manifest, signature_text, artifact,
                                                           chosen.label, config, state, write_grant, confirm_grant)
    if refused := [item for item in findings if item.get("severity") == "refuse"]:
        raise InstallRefused(refused[0]["code"], [item["code"] for item in refused])
    running = snapshot.plugins.get(manifest.plugin_id)
    if manifest.plugin_id in snapshot.pins and trust_name == "signed" and running is not None:
        asks = _asks_for_more(parse_manifest(running.manifest), manifest)
        if asks:
            return _hold(config, chosen, manifest, asks, artifact, state=state)
    pins = dict(snapshot.pins)
    if (pin := _next_pin(snapshot, manifest, trust_name, signer, reason, signature_text, confirm, config, grants)) is not None:
        pins[manifest.plugin_id] = pin
    plugins = dict(snapshot.plugins)
    plugins[manifest.plugin_id] = StoredPlugin(chosen.manifest, artifact, chosen.signature)
    labels = _labels_for(snapshot.labels, plugins)
    labels[hashlib.sha256(chosen.manifest).hexdigest()] = chosen.label
    developer_key_ids = dict(snapshot.developer_key_ids)
    if grants.get(manifest.plugin_id) is not snapshot.grants.get(manifest.plugin_id):
        # The grant this install wrote (or dropped) carries its own developer key binding: the one read with the
        # grant it replaces is not copied onto it, as quarantine accept does.
        developer_key_ids.pop(manifest.plugin_id, None)
    updated = Snapshot(dict(snapshot.trusted_keys), grants, snapshot.hosts, snapshot.prefixes, snapshot.anchor,
                       labels, plugins, developer_key_ids, pins=pins, pins_held=snapshot.pins_held,
                       disabled=snapshot.disabled - {manifest.plugin_id})
    notes = []
    generation = _commit(config, updated, notes, report_kept)
    # What the written install.json gives this plugin, as the loader's admit step computed it from those grants.
    effective = next((item["detail"] for item in findings if item.get("code") == "effective_permissions"), "")
    result = _with_notes({
        "command": "install",
        "plugin_id": manifest.plugin_id,
        "version": manifest.version,
        "status": chosen.status,
        "status_reason": chosen.status_reason,
        "registry_label": chosen.label,
        "trust": trust_name,
        "signature": reason,
        "generation": generation,
        "order": "granted" if "order" in effective.split(",") else "not granted",
        "developer_checks": list(_DEVELOPER_CHECKS),
        "findings": findings,
        "requested_permissions": list(manifest.permissions),
    }, notes)
    if fetched:
        result["fetched"] = True
    return result


def _hold(config: Path, chosen, manifest, asks: list, artifact: bytes, state=None) -> dict:
    """Keep the checked files of a release that asks for more under ``plugin-quarantine/<id>/<version>/``.

    Nothing is installed and no generation is written. A release held before for this plugin is moved into a
    kept place and named; the same release, byte for byte, is left as it is.
    """
    plugin_id, version = manifest.plugin_id, manifest.version
    if _VERSION_DIR.fullmatch(version) is None:
        raise InstallRefused("release_version")
    files = {"manifest.json": chosen.manifest, "plugin.py": artifact,
             _HELD_LABEL: f"{chosen.label}\n".encode("ascii")}
    if chosen.signature is not None:
        files["manifest.sig"] = chosen.signature
    folder = _held_folder(config, plugin_id, create=True)
    held = folder / version
    names = sorted(os.listdir(folder))
    notes = []
    try:
        same = names == [version] and _read_held(held) == files
    except InstallRefused:
        same = False
    if not same:
        if names:
            notes = _set_aside(config, plugin_id, folder, names)
        partial = folder / f".partial-{version}"
        partial.mkdir(mode=0o700)
        os.chmod(partial, 0o700)
        for name in sorted(files):
            _write_file(partial / name, files[name])
        _sync_dir(partial)
        os.rename(partial, held)
        _sync_dir(folder)
    step = (f"The release {version} of the plugin {plugin_id} was not installed: it is held at {held}, and the "
            f"running release stays live with its grant. To install it run: "
            f"{_command(config, 'quarantine', 'accept', plugin_id, state=state)} (it asks a typed yes); to drop it run: "
            f"{_command(config, 'quarantine', 'drop', plugin_id)}; to see what is held run: "
            f"{_command(config, 'quarantine', 'list')}")
    return _with_notes({"command": "install", "result": "quarantined", "plugin_id": plugin_id, "version": version,
                        "trust": "signed", "held_at": str(held), "asks": list(asks), "next": step}, notes)
