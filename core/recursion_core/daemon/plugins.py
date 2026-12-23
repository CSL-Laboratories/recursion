"""Operator plugins for the running daemon, loaded only through ``plugin_security`` (CSL-720, CSL-738).

Spec: PRODUCT.md d84cdd26 (CSLR-D-012), section 4.1 (plugins run in the daemon's process, with
checks the developer sees), 4.2 (approval gate and breaker), 4.3 (signed means signed by a key on
this install's trusted list; by default (``ALLOW_MISSING``) a plugin with no signature loads unsigned, while a
failed present signature or a revoked developer key is refused; ``require_signed=True`` selects
``REQUIRE_SIGNED``; grants are bound to the artifact digest and the signing key) and 3.5 (panels).

The daemon never imports a plugin module by name. ``PluginHost`` reads each installed plugin as
bytes and hands them to ``plugin_security.PluginLoader``, which checks the manifest, the artifact
digest, the signature against this install's trusted keys and the installer's grant before any
plugin code runs. A plugin the loader refuses stays out, its typed refusal and findings are kept,
and the daemon runs without it. Nothing here is a containment boundary: a loaded plugin is
ordinary Python in the daemon's process and uid (``plugin_security/README.md``).

Install layout, all operator-owned and not group- or other-writable, and every folder on the way to it, up to
the root, owned by this user or by root and not group- or other-writable (``plugin_directory_verdict``)::

    $XDG_CONFIG_HOME/recursion/plugins/install.json      trusted keys, grants, reserved effects
    $XDG_CONFIG_HOME/recursion/plugins/<name>/manifest.json   canonical csl-plugin-manifest/vNext bytes
    $XDG_CONFIG_HOME/recursion/plugins/<name>/manifest.sig    hex Ed25519 signature (absent: unsigned, or refused under require_signed)
    $XDG_CONFIG_HOME/recursion/plugins/<name>/plugin.py       the artifact the manifest's digest names
    $XDG_CONFIG_HOME/recursion/plugins/<name>/<listed path>   csl-plugin-manifest/1: every other listed file, nothing else

``install.json``::

    {"trusted_keys": {"<label>": "<64 hex public key>"},
     "grants": [{"plugin_id": "...", "artifact_sha256": "...", "signer_key_id": "ed25519:..." or null,
                 "permissions": ["read", "panel"]}],
     "reserved": {"hosts": [], "credential_prefixes": []},
     "authority_anchor": "<64 hex installer public key>" or null,
     "registry_labels": {"<sha256 of manifest.json bytes>": "verified" or "non_verified"},
     "pins": {"<plugin id>": {"signer_key_id": "ed25519:...", "version": "..."}}}

``pins`` is the installer's: the key each plugin was installed signed by. The daemon takes an
object there and does not read it; nothing here loads or refuses a plugin by its pin.

``registry_labels`` is the label the installer saw for that manifest. The key is the SHA-256 of
the manifest file's bytes. A missing key, or a key that is not the manifest now installed, is
unlisted. The label is not a permission and not a grant: it never changes trust, a permission,
or whether the plugin loads.

What a loaded plugin may give the daemon (plain values; a plugin imports nothing from Recursion):

* ``registry()`` returning ``{"panels": [...], "required": {...}}`` for the GUI, with the ``panel``
  permission. The panels go through the GUI's own validation and its one venue-data filter.
* ``operator(command)`` answering an ``o7.operator.v0`` read command, with the ``read`` permission.
  Each call runs on its own thread with a deadline; past it the read answers 504, the plugin is
  marked degraded, and no new call goes to it until the stuck one returns.
* ``bind_core(call)``, which receives this plugin's ``csl-core/v0`` client (canonical JSON bytes in
  and out) for the approval gate, the authority profile and the breaker.

No silent verification skip: when ``cryptography`` cannot be imported, no signature can be checked,
so every installed plugin is refused ``plugin_verification_unavailable`` and none is loaded, signed
or not.

Not here: any surface that can approve or veto (so no effect is ever authorized), a plugin-owned
run (every run is bound to ``host``), the O7 interventions, and an installer (the authority ledger
is never created by the daemon; without it an order effect refuses ``authority_unconfigured``).
"""
from __future__ import annotations

import collections
import hashlib
import json
import logging
import os
from pathlib import Path
import re
import shlex
import sqlite3
import stat
import sys
import sysconfig
import threading
import time
import weakref

from recursion_core.gui.client import ACTIONS, READS
from recursion_core.gui.panels import panel_registry
from recursion_core.plugin_security import (ApprovalGate, Authority, CoreHealth, CoreService, GilProbe, Grant,
                                            PluginLoader, Refused, ReservedEffects, TrustStore)
from recursion_core.plugin_security._signature_policy import ALLOW_MISSING, REQUIRE_SIGNED, decode_signature_bytes
from recursion_core.plugin_security.limits import ARTIFACT, MAX_ARTIFACT_BYTES, MAX_MANIFEST_BYTES
from recursion_core.plugin_security.manifest import GRANT_KEY_ID_RULES, PERMISSIONS_V1, SHOWN_VALUE_CHARS
from recursion_core.plugin_security.manifest import parse_manifest
from recursion_core.plugin_security.signing import backend_available, unavailable_reason
from recursion_core.plugin_security import stores

from .breaker import STORE_DIR
from .gui import _snapshot
from .launcher import private_dir, require_launcher_platform

log = logging.getLogger(__name__)

PLUGINS_DIR = 'plugins'                 # $XDG_CONFIG_HOME/recursion/plugins
INSTALL_FILE = 'install.json'
MANIFEST, SIGNATURE = 'manifest.json', 'manifest.sig'   # ARTIFACT: plugin_security/limits.py
REVOCATION_FILE = 'revoked.sqlite3'     # <state dir>/plugin-security/
GENERATIONS_DIR = 'plugin-generations'  # <config>/; written only by plugin install (install.py _first_install)
LEDGER_FILE = 'ledger.sqlite3'          # installer-created; never created here
MAX_INSTALL_BYTES = 1024 * 1024        # MAX_MANIFEST_BYTES, MAX_ARTIFACT_BYTES: plugin_security/limits.py
VERIFICATION_UNAVAILABLE = 'plugin_verification_unavailable'
CRYPTOGRAPHY_MISSING = 'cryptography missing; install recipe in plugin_security/README.md'
EFFECT_PERMISSIONS = {'order': 'order'}
AUTHORITY_REQUIRED = frozenset({'order'})
_INSTALL_KEYS = frozenset({'trusted_keys', 'grants', 'reserved', 'authority_anchor', 'registry_labels', 'pins'})
_LABELS = frozenset({'verified', 'non_verified'})
_SHA256 = re.compile(r'[0-9a-f]{64}')
_GRANT_KEYS = frozenset({'plugin_id', 'artifact_sha256', 'signer_key_id', 'permissions', 'unsigned_order_acknowledged',
                         'order_after_revoked_key', 'order_after_revocation_generation', 'developer_key_id'})
_SAFE_ID = re.compile(r'[^A-Za-z0-9_.-]')
# The registry label a plugin row shows. A refused row whose label could not be read says so and why,
# never "unlisted", which would claim the installer's map was looked up for these bytes.
_SHOWN = {'verified': 'verified', 'non_verified': 'non-verified', 'unlisted': 'unlisted'}
NOT_READ_DIRECTORY = 'not read (the plugin directory was refused, so nothing in it was opened)'
NOT_READ_MANIFEST = 'not read (manifest.json was refused)'
NOT_READ_INSTALL = 'not read (install.json or its directory was refused)'
_NOT_READ = frozenset({NOT_READ_DIRECTORY, NOT_READ_MANIFEST, NOT_READ_INSTALL})
# A refused directory is remembered for the run, so what a row says it found is what the first look found.
DIRECTORY_REREAD = ('what was found is what the first look found; a directory repaired after the daemon started '
                    'is read again only after a restart of the daemon')
# install.json is not read while its directory is refused, so nothing it may hold can be checked: no plugin loads.
INSTALL_NOT_READ = ('install.json was not read: the install directory %s %s; so the reserved effects, grants and '
                    'trusted keys written in it could not be checked, and no plugin is loaded while it is so; %s, then '
                    'restart the daemon')
# Said once by the run itself, at the daemon's start and in its status, while install.json is not read for its directory.
INSTALL_UNREAD_RUN = ('install.json was not read, so no plugin was loaded: the install directory %s %s; %s, then '
                      'restart the daemon')
# The modes a repair command can change. Any other finding (a link, another owner, not a directory) gets words only.
_MODE_ONLY = frozenset({'group-writable', 'other-writable'})
_UNREAD = object()
# O7 reads (ADV2-3). Uncalibrated defaults: a plugin call that has not answered by its deadline is
# answered 504 and the plugin is marked degraded; a read that finds another one running waits this
# long for its turn, then answers busy. A timed-out call cannot be stopped in-process, so while it
# has not returned no new call goes into that plugin.
OPERATOR_DEADLINE_S = 10.0
OPERATOR_TURN_WAIT_S = 1.5
OPERATOR_TIMED_OUT = 'unavailable: operator plugin timed out'
# The o7.operator.v0 envelope of a read, as gui/client.py o7_command builds it: each field the command carries must be
# one of these with its own value (a field left out is not added). The host channel checks no type of its own here.
_O7_READ = {'api_version': 'o7.operator.v0', 'candidate_maturity': 'researched', 'arguments': {},
            'confirmation': 'not_required'}
_O7_TEXT = ('surface', 'command', 'request_id')


def _o7_read_refused(command):
    """The name of the first field of an O7 read command that is not its envelope's, or '' when none is."""
    for key, value in command.items():
        if key in _O7_TEXT:
            if type(value) is not str or not value:
                return key
        elif key not in _O7_READ:
            return key if type(key) is str else 'field_name'
        elif type(value) is not type(_O7_READ[key]) or value != _O7_READ[key]:
            return key
    return ''


# ADV2-7 (owner call Nov 11 2:20am PST): a load-time finding, not a refusal. It reads module names. For a
# signed csl-plugin-manifest/1 package every listed file is checked before plugin code runs (the record's
# ``verified``), but Python reads a file again when the plugin imports it, and whatever it imports runs under
# the same grant.
UNVERIFIED_IMPORTS = 'plugin_imported_unverified_modules'
# What the loader checked of a loaded plugin's files, in the record's ``verified`` field.
VERIFIED_PACKAGE = ('every file the signed manifest lists matched its SHA-256 before plugin code ran, read with no '
                    'link followed and each the daemon user\'s alone, and nothing unlisted stood in the folder; a file '
                    'the plugin imports itself is read again by Python after that check')
VERIFIED_ENTRY_SIGNED = ('plugin.py matched the SHA-256 of a manifest signed by a trusted key; that manifest lists no '
                         'other file, so no other file of the folder was checked')
VERIFIED_ENTRY_UNSIGNED = ('plugin.py matched the SHA-256 its manifest names; the manifest is not signed by a trusted '
                           'key, so no other file of the folder was checked')
# The same, in the row a person reads of a loaded plugin (``route_records``): from the record, no second read.
ROW_CHECKED = {
    VERIFIED_PACKAGE: ('files checked: every file its signed manifest lists, before any of its code ran (Python reads '
                       'a file again when the plugin imports it, after that check)'),
    VERIFIED_ENTRY_SIGNED: 'files checked: plugin.py only, as its signed manifest lists no other file',
    VERIFIED_ENTRY_UNSIGNED: 'files checked: plugin.py only, as its manifest is not signed by a trusted key'}
ROW_UNCHECKED_IMPORTS = 'modules it imported that no check covered: %s'
# A listed file of a package whose every listed file was checked, imported by the plugin itself (Python read it
# again after the check): an info finding, apart from UNVERIFIED_IMPORTS, and not named in the row.
LISTED_IMPORTS = 'plugin_imported_listed_files'
# Not reported: the daemon's own package and its signature backend, whose submodules the host's
# own signature check can import for the first time while a plugin loads.
_HOST_PACKAGES = frozenset({'recursion_core', 'cryptography'})


SIGNER_KEY_ID_INVALID_TEXT = (
    'the grant for %s in %s has a signer_key_id that is not a developer key ID. A grant is read only when its keys '
    'are null or a key ID of the form ed25519: and 32 lower-case hex digits, so a hand edit cannot make a plugin run '
    'outside the rules for its grant. Set signer_key_id to null or to the developer key ID, or make the grant again '
    'with the install command; no plugin was loaded and none of its code ran.')


class PluginRefused(Exception):
    """A typed refusal from the daemon's side of plugin loading (files, configuration)."""

    def __init__(self, code, detail='', repair=None):
        super().__init__(f'{code}: {detail}' if detail else code)
        # repair: what to do, where the verdict worked it out (a folder on the way); else _repair says it.
        self.code, self.detail, self.repair = code, detail, repair


def _finding(code, severity, detail=''):
    return {'stage': 'daemon', 'code': code, 'severity': severity, 'detail': detail}


_UNREADABLE = object()


def _norm_path(path):
    return os.path.normcase(os.path.realpath(os.fspath(path)))


def _stdlib_roots():
    roots = set()
    try:
        paths = sysconfig.get_paths()
    except Exception:
        paths = {}
    for key in ('stdlib', 'platstdlib'):
        value = paths.get(key)
        if isinstance(value, str) and value:
            roots.add(_norm_path(value))
    os_origin = getattr(os, '__file__', None)
    if isinstance(os_origin, str) and os_origin:
        roots.add(_norm_path(os.path.dirname(os_origin)))
    return frozenset(roots)


_STDLIB_ROOTS = _stdlib_roots()


def _module_attr(module, attr):
    try:
        mapping = object.__getattribute__(module, '__dict__')
        if not isinstance(mapping, dict):
            return _UNREADABLE
        return mapping.get(attr)
    except Exception:
        return _UNREADABLE


def _under_roots(path, roots):
    try:
        raw = os.fspath(path)
    except Exception:
        return False
    if not isinstance(raw, str) or not raw:
        return False
    try:
        norm = _norm_path(raw)
    except Exception:
        return False
    for root in roots:
        if norm == root:
            return True
        prefix = root if root.endswith(os.sep) else root + os.sep
        if norm.startswith(prefix):
            return True
    return False


def _is_real_stdlib(name, module):
    top = name.partition('.')[0]
    if top not in sys.stdlib_module_names:
        return False
    origin = _module_attr(module, '__file__')
    if origin is _UNREADABLE:
        return False
    if name in sys.builtin_module_names or top in sys.builtin_module_names:
        if origin is not None:
            return _under_roots(origin, _STDLIB_ROOTS)
        return True
    spec = _module_attr(module, '__spec__')
    if spec is _UNREADABLE:
        return False
    if spec is not None:
        try:
            spec_origin = getattr(spec, 'origin', None)
        except Exception:
            return False
        if spec_origin in ('built-in', 'frozen'):
            return True
    if origin is not None:
        return _under_roots(origin, _STDLIB_ROOTS)
    mpath = _module_attr(module, '__path__')
    if mpath is _UNREADABLE or mpath is None:
        return False
    try:
        entries = list(mpath)
    except Exception:
        return False
    return bool(entries) and all(_under_roots(entry, _STDLIB_ROOTS) for entry in entries)


def _fresh_imports(before, own=None):
    """Uncollapsed non-stdlib modules in ``sys.modules`` now that were not in ``before``."""
    return {
        name for name, module in list(sys.modules.items())
        if name not in before and module is not None and module is not own
        and name.partition('.')[0] not in _HOST_PACKAGES
        and not _is_real_stdlib(name, module)
    }


def _collapse_imports(names):
    return sorted(name for name in names
                  if not any(name[:i] in names for i, char in enumerate(name) if char == '.'))


def _safe_module_name(name):
    try:
        name.encode('utf-8')
        return name
    except UnicodeEncodeError:
        return ''.join(ascii(ch)[1:-1] if 0xD800 <= ord(ch) <= 0xDFFF else ch for ch in name)


def _first_imports(before, own=None):
    """Non-stdlib modules in ``sys.modules`` now that were not in ``before``, sorted.

    Left out: genuine standard-library modules (built-in, frozen, or originating under
    ``sysconfig`` stdlib roots), the host's packages (``_HOST_PACKAGES``), the plugin's own
    module object ``own`` under any name, and a submodule whose parent package is itself listed.
    A module already imported before the load is not listed: its code did not first run for
    this plugin.
    """
    return _collapse_imports(_fresh_imports(before, own))


def _listed_paths(source, manifest):
    """The files a manifest lists, as normalized real paths under ``source``: on a checked package, the checked files."""
    folder = os.path.realpath(source)
    return frozenset(_norm_path(os.path.join(folder, *path.split('/'))) for path, _ in parse_manifest(manifest).files)


def _is_listed_module(module, listed_norm, listed_dirs):
    if not listed_norm or module is None:
        return False
    origin = _module_attr(module, '__file__')
    if origin is _UNREADABLE:
        return False
    if origin is not None:
        try:
            raw = os.fspath(origin)
        except Exception:
            return False
        if not isinstance(raw, str) or not raw:
            return False
        try:
            return _norm_path(raw) in listed_norm
        except Exception:
            return False
    if not listed_dirs:
        return False
    mpath = _module_attr(module, '__path__')
    if mpath is _UNREADABLE or mpath is None:
        return False
    try:
        entries = list(mpath)
    except Exception:
        return False
    if not entries:
        return False
    for entry in entries:
        try:
            raw = os.fspath(entry)
        except Exception:
            return False
        if not isinstance(raw, str) or not raw:
            return False
        try:
            if _norm_path(raw) not in listed_dirs:
                return False
        except Exception:
            return False
    return True


# What ``lstat`` found where a plugin file or directory was expected, in the words a refused row shows.
_KINDS = ((stat.S_ISLNK, 'a symbolic link (links are not followed)'), (stat.S_ISFIFO, 'a FIFO (named pipe)'),
          (stat.S_ISSOCK, 'a socket'), (stat.S_ISCHR, 'a character device'), (stat.S_ISBLK, 'a block device'),
          (stat.S_ISDIR, 'a directory'), (stat.S_ISREG, 'a regular file'))
DIRECTORY_REFUSED = 'must be an operator-owned directory, not group/other writable'


def _kind(mode):
    return next((words for test, words in _KINDS if test(mode)), 'not a regular file')


# A folder on the way to a plugin directory that another user could change: the words of its refusal say which
# folder, what it must be and, after '; found: ', what was found there.
WAY_REFUSED = ('lies under a folder another user can change: the folder %s must be a directory owned by you or by '
               'root that group and other cannot write (or, with the sticky bit set, one whose next folder down is '
               'your own)')
# The repair where the folder that failed is not the person's own (another user's or root's): it is never theirs to
# change, so the words say to leave it and to move the directory that lies under it.
MOVE_REPAIR = 'leave %s as it is, since it is not yours (it belongs to %s): move %s to a folder of your own'
INSTALL_MOVED = ('; the daemon looks for the install directory in $XDG_CONFIG_HOME/recursion/plugins, so start it with '
                 'XDG_CONFIG_HOME set to a folder of your own that holds recursion/plugins')
PLUGIN_MOVED = ' and name its new place with --plugin'
# The repair where the directory itself is another user's or root's: never the person's to change, so the words say to
# leave it and to put what it holds in a folder of the person's own (then where the daemon finds it, as above).
OWN_MOVE_REPAIR = ('leave %s as it is, since it is not yours (it belongs to %s): put what it holds in a folder of '
                   'your own')
# A directory of the person's own that they cannot list (no read permission) or enter (no search permission).
DIRECTORY_UNREADABLE = 'must be a directory you can list and enter'
CHANGED_WHILE_READ = 'it changed between the look and the open, so nothing in it was read'
CHANGED_REPAIR = 'make sure nothing moves or replaces it while the daemon starts'
REMOVED_WHILE_READ = 'it was removed while the daemon started, so what it held could not be read'
# A folder on the way whose next entry this user cannot look at (no search permission): the folder is named.
WAY_UNSEARCHABLE = 'lies under a folder you cannot search: the folder %s must let you look inside it'
NOT_SEARCHABLE = 'not searchable by you'
REMOVED_REPAIR = 'find out what removed it and put it back'
# The value of ``limit`` with which the one opener opens a plugin directory itself rather than a file in it.
OPEN_DIRECTORY = object()
# The value of ``judged`` and ``opened`` that means "not judged by the caller: judge the way here".
_LOOK = object()


class PluginDirectory:
    """A plugin directory the one verdict accepted, opened once (``O_DIRECTORY``, ``O_NOFOLLOW``) by the one opener
    and found to be the very directory that was judged (``st_dev``, ``st_ino``). Every entry in it is looked at
    relative to ``fd``, never by a path string."""

    __slots__ = ('path', 'fd', 'identity', '__weakref__')

    def __init__(self, path, fd, identity):
        self.path, self.fd, self.identity = Path(path), fd, identity

    def gone(self):
        """True when the directory was removed after it was opened: no name refers to it any more."""
        try:
            return self.fd is None or os.fstat(self.fd).st_nlink == 0
        except OSError:
            return True

    def close(self):
        fd, self.fd = self.fd, None
        if fd is not None:
            os.close(fd)


def _close_all(opened, *first):
    from contextlib import ExitStack

    with ExitStack() as cleanup:
        for item in reversed([*first, *opened.values()]):
            if item is not None:
                cleanup.callback(item.close)


def _components(text):
    return [part for part in text.split('/') if part not in ('', '.')]


def _own_findings(info):
    """The plugin directory itself: a real directory (not a link) owned by this user that group and other cannot write."""
    if not stat.S_ISDIR(info.st_mode):
        return [_kind(info.st_mode)]
    return [words for wrong, words in ((info.st_uid != os.geteuid(), 'owned by another user'),
                                       (info.st_mode & 0o020, 'group-writable'),
                                       (info.st_mode & 0o002, 'other-writable')) if wrong]


def _folder_findings(info, entry):
    """A folder above a plugin directory, judged with ``entry``, the ``lstat`` of the next entry down on the way
    (None: nothing is there). Owned by this user or by root, and neither group nor other can write it, unless it has
    the sticky bit and the next entry down is this user's own."""
    found = ['owned by another user'] if info.st_uid not in (os.geteuid(), 0) else []
    if info.st_mode & 0o022:
        if not info.st_mode & stat.S_ISVTX:
            found += [words for bit, words in ((0o020, 'group-writable'), (0o002, 'other-writable'))
                      if info.st_mode & bit]
        elif entry is None:
            found.append('writable by others with the sticky bit set, and the next folder down is missing, so '
                         'another user could make it')
        elif entry.st_uid != os.geteuid():
            found.append('writable by others with the sticky bit set, and the next folder down is not your own')
    return found


def _whose(uid):
    return 'root' if uid == 0 else 'another user'


def _moving(repair):
    """True for the words of ``MOVE_REPAIR``: the folder that failed is not the person's own."""
    return repair.startswith('leave ') and 'since it is not yours' in repair


def _way_refusal(path, folder, below, found, owner, next_owner):
    """The refusal of the plugin directory ``path`` for the folder ``folder`` above it, owned by ``owner``; ``below``
    is the next folder down, owned by ``next_owner`` (None: missing).

    The repair never tells the person to change a folder that is not their own. Where that folder is another user's
    or root's, the words name it, say to leave it as it is, and say to move ``path`` to a folder of the person's own.
    The ``chmod`` command is given only for a folder of the person's own whose mode alone is wrong, and making the
    missing next folder of a sticky folder is making a folder of one's own."""
    detail = '%s; found: %s' % (WAY_REFUSED % folder, ', '.join(found))
    if 'owned by another user' in found:
        repair = MOVE_REPAIR % (folder, _whose(owner), path)
    elif any('next folder down is missing' in words for words in found):
        repair = 'make %s, the next folder down, a directory of your own' % below
    elif any('next folder down is not your own' in words for words in found):
        repair = MOVE_REPAIR % (below, _whose(next_owner), path)
    elif owner != os.geteuid():
        repair = MOVE_REPAIR % (folder, _whose(owner), path)  # root's folder with a loose mode
    else:
        repair = _repair(folder, detail, whose='owned by you or by root')
    return PluginRefused('plugin_directory_untrusted', detail, repair=repair)


def _unsearchable(path, folder, owner):
    """The refusal of the plugin directory ``path`` for the folder ``folder`` above it that this user cannot search."""
    detail = '%s; found: %s' % (WAY_UNSEARCHABLE % folder, NOT_SEARCHABLE)
    if owner != os.geteuid():
        repair = MOVE_REPAIR % (folder, _whose(owner), path)
    else:
        text = os.fsdecode(folder)
        repair = 'give yourself search permission on %s' % folder
        if any(ord(char) < 32 or ord(char) == 127 for char in text):
            repair += (' (its path holds a line break or another control character, so no command is printed: add '
                       'the search permission of its owner)')
        else:
            repair += ' (only its mode is wrong: chmod u+x -- %s)' % shlex.quote(text)
    return PluginRefused('plugin_directory_untrusted', detail, repair=repair)


def _unreadable(path, info):
    """The refusal of the directory ``path`` (``info``: its ``lstat``) that this user owns but cannot list or enter, by
    the owner's bits of its mode: what was found and the one command that gives the permission back. None where it
    can be listed and entered, or where it is not this user's (the verdict says so), or for root, whom no mode binds."""
    if os.geteuid() == 0 or info.st_uid != os.geteuid():
        return None
    missing = [(letter, words) for bit, letter, words in ((0o100, 'x', 'cannot be entered by you'),
                                                          (0o400, 'r', 'cannot be listed by you'))
               if not info.st_mode & bit]
    if not missing:
        return None
    text = os.fsdecode(os.fspath(path))
    repair = 'give yourself permission to list and enter %s' % text
    if any(ord(char) < 32 or ord(char) == 127 for char in text):
        repair += (' (its path holds a line break or another control character, so no command is printed: add the '
                   'read and search permission of its owner)')
    else:
        letters = ''.join(sorted(letter for letter, _ in missing))
        repair += ' (only its mode is wrong: chmod u+%s -- %s)' % (letters, shlex.quote(text))
    found = ', '.join(words for _, words in missing)
    return PluginRefused('plugin_directory_untrusted', '%s; found: %s' % (DIRECTORY_UNREADABLE, found), repair=repair)


def plugin_directory_verdict(path, *, absent_ok=False, judged=None, within=None):
    """Whether any file under the plugin directory ``path`` may be read at all.

    ``None`` when it may. Otherwise the ``PluginRefused`` (``plugin_directory_untrusted``) whose words say what was
    found and where. It looks with ``lstat`` only and opens nothing. Every reader of a plugin file goes through it:
    ``_read_owned`` asks it about the file's own directory when it was not handed that directory open, and
    ``PluginHost`` asks it (through ``_directory_refusal``, which remembers each verdict for the rest of the run)
    before the loader, a plugin row or the label lookup reads anything there.

    THE RULE OF THE WAY. The directory itself must be a real directory (not a link), owned by this user, that
    neither group nor other can write. Every folder above it, up to the root, must be a directory owned by this user
    or by root that neither group nor other can write, so that nobody else can rename, remove or replace anything on
    the way to it. The one exception is a folder with the sticky bit set (as ``/tmp``) whose next entry down is owned
    by this user: in such a folder only the entry's owner, the folder's owner or root may rename or remove it. A link
    on the way is followed only after the folder that holds it has passed, and the folders of its target are judged
    by the same rule from there (from the root for an absolute target); the directory itself is never a link, and a
    loop of links is refused. A folder whose next entry this user cannot look at is refused by its own name. This is
    the walk of OpenSSH's ``safe_path()`` (``misc.c``, behind ``StrictModes``),
    carried on to the root and with the sticky exception. Left out: access control lists (only the mode bits are
    read), what root or a user with root's rights can do, and a file system mounted with other owners.

    ABSENCE. With ``absent_ok``, nothing at ``path`` is accepted (``None``) only when the nearest folder that exists
    passes the rule, so nobody else can have removed the directory or anything above it. A sticky folder whose next
    folder down is missing does not pass: another user could make that folder.

    ``judged``, a dict, receives ``identity``: ``(st_dev, st_ino)`` of the directory that was judged, which the one
    opener must find again when it opens it, or None for an accepted absence; and ``way``: the directory's path as
    this walk reached it, every link on the way followed and every '..' taken, which the one opener walks again from
    the root, one folder at a time, by descriptor. ``within``: an opened
    ``PluginDirectory`` that holds ``path``; its way was judged when it was opened, so only the directory's own rule
    is applied, to the entry ``path.name`` looked at relative to its descriptor.
    """
    def accepted(info, where=None):
        if judged is not None:
            judged['identity'] = None if info is None else (info.st_dev, info.st_ino)
            judged['way'] = where
        return None

    def refused(found, info=None):
        # ``info``: the directory itself. Where it is not the person's own, the repair says to leave it as it is.
        repair = None
        if info is not None and info.st_uid != os.geteuid():
            repair = OWN_MOVE_REPAIR % (os.fsdecode(os.fspath(path)), _whose(info.st_uid))
        return PluginRefused('plugin_directory_untrusted', '%s; found: %s' % (DIRECTORY_REFUSED, found), repair=repair)

    try:
        if within is not None:
            try:
                info = os.lstat(Path(path).name, dir_fd=within.fd)
            except FileNotFoundError:
                return refused('nothing at that path')
            found = _own_findings(info)
            return refused(', '.join(found), info) if found else accepted(info)
        text = os.fsdecode(os.fspath(path))
        if not text.startswith('/'):
            text = os.path.join(os.getcwd(), text)
        todo = collections.deque(_components(text))
        way = [('/', os.lstat('/'))]  # the folders judged so far, each reached from the one before it by its name
        links = set()
        while todo:
            name = todo.popleft()
            if name == '..':
                if len(way) > 1:
                    way.pop()
                continue
            folder, info = way[-1]
            below = os.path.join(folder, name)
            try:
                entry = os.lstat(below)
            except (FileNotFoundError, NotADirectoryError):
                entry = None
            except PermissionError:
                return _unsearchable(text, folder, info.st_uid)  # nothing below this folder can be looked at
            found = _folder_findings(info, entry)
            if entry is None or (todo and not stat.S_ISDIR(entry.st_mode) and not stat.S_ISLNK(entry.st_mode)):
                # Nothing is at the path from here down. That is trusted only where this folder passes the rule.
                if found:
                    return _way_refusal(text, folder, below, found, info.st_uid, None)
                return accepted(None) if absent_ok else refused('nothing at that path')
            if found:
                return _way_refusal(text, folder, below, found, info.st_uid, entry.st_uid)
            if not todo:
                found = _own_findings(entry)  # the directory itself
                return refused(', '.join(found), entry) if found else accepted(entry, below)
            if stat.S_ISLNK(entry.st_mode):
                if (entry.st_dev, entry.st_ino) in links:
                    return refused('a loop of symbolic links on the way to it')
                links.add((entry.st_dev, entry.st_ino))
                target = os.readlink(below)
                if target.startswith('/'):
                    del way[1:]
                todo.extendleft(reversed(_components(target)))
                continue
            way.append((below, entry))
        found = _own_findings(way[-1][1])  # the path ended at the root or in '..': the folder reached is the directory
        return refused(', '.join(found), way[-1][1]) if found else accepted(way[-1][1], way[-1][0])
    except OSError as exc:
        return refused(type(exc).__name__)


def _check_owned(name, info, limit):
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o022:
        raise PluginRefused('plugin_file_untrusted',
                            f'{name}: must be an operator-owned regular file, not group/other writable')
    if info.st_size > limit:
        raise PluginRefused('plugin_file_too_large', f'{name}: {info.st_size} bytes, over the {limit}-byte limit; '
                                                     'nothing was read')


def _changed():
    return PluginRefused('plugin_directory_untrusted', '%s; found: %s' % (DIRECTORY_REFUSED, CHANGED_WHILE_READ),
                         repair=CHANGED_REPAIR)


def _read_owned(path, limit, *, missing_ok=False, within=None, judged=_LOOK, way=None):
    """Bytes of an operator-owned regular file nobody else can write, or a typed refusal. It never waits.

    The one function that opens anything at or under a plugin directory. The file's directory must pass
    ``plugin_directory_verdict`` first: when the caller hands it the directory open (``within``, a
    ``PluginDirectory``), that directory passed it when it was opened; otherwise it is asked here, the way to the
    directory judged and the directory opened for this one read. Then the entry is looked at relative to the
    directory's descriptor without following a link (``lstat`` with ``dir_fd``): a FIFO, a socket, a device, a
    directory or a link is refused and never opened, and so is a file another user owns or can write, or one
    larger than ``limit``. The open is made by the entry's name relative to that same descriptor (``dir_fd``),
    never by its whole path: whatever a folder on the way leads to after the look, the file is opened in the judged
    directory, so nothing outside it (a FIFO, a file on a file system whose open never answers) is ever opened. The
    open adds ``O_NONBLOCK``, and the file that was opened must be the entry that was looked at (``st_dev`` and
    ``st_ino``) before a byte is read: an entry replaced in the judged directory between the look and the open is
    refused, never read. A file that is missing is no file only while its directory is still in place.

    With ``limit`` ``OPEN_DIRECTORY`` it opens the plugin directory ``path`` itself, once (``O_DIRECTORY``,
    ``O_NOFOLLOW``), and returns the ``PluginDirectory``: it must be the directory the verdict judged (``judged``,
    its ``st_dev`` and ``st_ino``), else it is refused as changed. ``within`` then holds it, as for a plugin
    directory inside the install directory. ``judged`` None: an absence the verdict accepted; nothing is opened.

    A directory is never opened by its whole path. Its way is walked again by descriptor: from the root, each folder
    is looked at (``lstat``) and opened by its name relative to the folder above it, along ``way``, the path the
    verdict reached it by (its links followed, its '..' taken; the caller's path where none is given), or by its
    one name in ``within``. A folder of the way that is a link now, or anything but a directory, is refused as
    changed and never followed, so whatever a folder on the way leads to after the look is never entered. The
    folders above are opened only to pass through them (``O_PATH`` where the system has it, which needs no read
    permission); only the root itself is opened by a path.
    """
    # Same shape as subscription_routes.policy._check_home: a typed refusal before any
    # file is opened. Windows has no O_NOFOLLOW; a no-follow open for it is not this round,
    # so install refuses instead of dropping the guard (no default of 0, no open without it).
    if os.name == 'nt' or not hasattr(os, 'O_NOFOLLOW'):
        raise PluginRefused('platform_unsupported', 'O_NOFOLLOW is missing; no plugin file is read')
    if not hasattr(os, 'O_NONBLOCK') or not hasattr(os, 'O_DIRECTORY'):
        raise PluginRefused('platform_unsupported', 'O_NONBLOCK or O_DIRECTORY is missing; no plugin file is read')
    path = Path(path)
    opening = limit is OPEN_DIRECTORY
    own = None  # the directory opened here for this one read, closed before this returns
    if within is None or opening:
        folder = path if opening else path.parent
        if judged is _LOOK:
            found = {}
            refusal = plugin_directory_verdict(folder, absent_ok=missing_ok, judged=found, within=within)
            if refusal is not None:
                raise refusal
            judged, way = found['identity'], found.get('way')
        if judged is None:
            return None  # nothing there, and the nearest folder above passes the rule of the way
        if within is not None:
            names, parent = [folder.name], within.fd
        else:
            text = os.fsdecode(way if way is not None else folder)
            names, parent = ['/'] + _components(text if text.startswith('/') else os.path.join(os.getcwd(), text)), None
        passing = os.O_DIRECTORY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC | getattr(os, 'O_PATH', os.O_RDONLY)
        flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
        held, seen = [], None
        try:
            for index, name in enumerate(names):
                seen = os.lstat(name, dir_fd=parent)
                last = index == len(names) - 1
                if not stat.S_ISDIR(seen.st_mode) or (last and (seen.st_dev, seen.st_ino) != judged):
                    seen = None  # a link or anything else where the way had a folder, or another directory
                    break
                refusal = _unreadable(folder, seen) if last else None
                if refusal is not None:
                    raise refusal  # nothing in it can be read: said so, never 'changed'
                held.append(os.open(name, flags if last else passing, dir_fd=parent))
                parent = held[-1]
        except OSError:
            seen = None
        finally:
            fd = held.pop() if seen is not None and len(held) == len(names) else None
            for each in held:
                os.close(each)
        if fd is None:
            raise _changed()
        opened = PluginDirectory(folder, fd, judged)
        try:
            info = os.fstat(fd)
        except OSError:
            info = None
        if info is None or (info.st_dev, info.st_ino) != judged:
            opened.close()
            raise _changed()
        if opening:
            return opened
        own = within = opened
    try:
        name = path.name
        try:
            seen = os.lstat(name, dir_fd=within.fd)
        except FileNotFoundError:
            if within.gone():
                raise PluginRefused('plugin_directory_untrusted', '%s; found: %s' % (DIRECTORY_REFUSED, REMOVED_WHILE_READ),
                                    repair=REMOVED_REPAIR) from None
            if missing_ok:
                return None
            raise PluginRefused('plugin_file_missing', name) from None
        except OSError as exc:
            raise PluginRefused('plugin_file_unreadable', f'{name}: {type(exc).__name__}') from None
        if stat.S_ISLNK(seen.st_mode):
            # The code a no-follow open has always given a link; the words now say what was found.
            raise PluginRefused('plugin_file_unreadable', f'{name}: {_kind(seen.st_mode)}; it was not opened')
        if not stat.S_ISREG(seen.st_mode):
            raise PluginRefused('plugin_file_untrusted',
                                f'{name}: {_kind(seen.st_mode)}, not a regular file; it was not opened')
        _check_owned(name, seen, limit)
        try:
            fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=within.fd)
        except OSError:
            # It was there in the judged directory a moment ago: that entry is no longer what the look found.
            raise PluginRefused('plugin_file_untrusted',
                                f'{name}: changed between the look and the open; nothing was read') from None
        try:
            info = os.fstat(fd)
            if (info.st_dev, info.st_ino) != (seen.st_dev, seen.st_ino):
                raise PluginRefused('plugin_file_untrusted',
                                    f'{name}: changed between the look and the open; nothing was read')
            _check_owned(name, info, limit)
            with os.fdopen(os.dup(fd), 'rb') as handle:
                return handle.read(limit + 1)
        finally:
            os.close(fd)
    finally:
        if own is not None:
            own.close()


def _registry_labels(value):
    """The installer's labels, or a typed refusal. Absent and ``{}`` are no labels."""
    if not isinstance(value, dict):
        raise PluginRefused('plugin_install_config_invalid', 'registry_label')
    labels = {}
    for digest, label in value.items():
        if (not isinstance(digest, str) or _SHA256.fullmatch(digest) is None
                or not isinstance(label, str) or label not in _LABELS):
            raise PluginRefused('plugin_install_config_invalid', 'registry_label')
        labels[digest] = label
    return labels


def _no_install():
    """What an install with no install.json gives: no trusted key, no grant, no reserved effect, no anchor, no label."""
    return {'trusted_keys': {}, 'grants': {}, 'reserved': ReservedEffects(), 'authority_anchor': None,
            'registry_labels': {}}


def _repair(path, detail, whose='of your own (not a link)'):
    """What to do about the refused directory ``path`` whose refusal says ``detail``.

    A shell command is given only where it is exact: when the mode alone is wrong, as
    ``chmod go-w -- <path quoted for a POSIX shell>``, so a space stays inside the one argument and a
    leading dash is not read as an option. A path with a line break or another control character
    would not stay one line, so it gets plain words and no command.
    """
    words = 'make %s a directory %s that group and other cannot write' % (path, whose)
    found = set(detail.rpartition('; found: ')[2].split(', '))
    if not found <= _MODE_ONLY:
        return words
    text = os.fsdecode(path)
    if any(ord(char) < 32 or ord(char) == 127 for char in text):
        return words + (' (its path holds a line break or another control character, so no command is printed: '
                        'take the write permission of group and other off that directory)')
    return words + ' (only its mode is wrong: chmod go-w -- %s)' % shlex.quote(text)


def _repair_for(path, refusal):
    """What to do about a refusal of the install directory ``path``: what its verdict worked out (a folder on the
    way), else ``_repair``'s; where the folder that failed is not the person's own, where the daemon looks for it."""
    repair = refusal.repair or _repair(path, refusal.detail)
    return repair + INSTALL_MOVED if _moving(repair) else repair


def read_install(directory, *, opened=_LOOK):
    """Parse ``install.json``. With no file: no trusted key, no grant and no label.

    ``opened``: the install directory as this start judged and opened it (a ``PluginDirectory``), or None when the
    start found no install directory and the rule of the way trusts that. Without it the way is judged here.

    ``signer_key_id``, ``developer_key_id`` and ``order_after_revoked_key`` are each null or ``ed25519:`` plus 32
    lower-case hex, read by the one table ``GRANT_KEY_ID_RULES``; a grant may name the five version-1 permissions.
    A manual grant is bound to that developer key, as ``plugin_security.manifest`` binds it: an unbound manual
    grant that asks for permissions is refused ``grant_unbound`` before plugin code runs.
    """
    if opened is None:
        return _no_install()
    path = Path(directory) / INSTALL_FILE
    raw = _read_owned(path, MAX_INSTALL_BYTES, missing_ok=True,
                      within=None if opened is _LOOK else opened)
    if raw is None:
        return _no_install()
    try:
        data = json.loads(raw.decode('utf-8'))
    except (ValueError, RecursionError):
        raise PluginRefused('plugin_install_config_invalid', 'not JSON') from None
    if not isinstance(data, dict) or set(data) - _INSTALL_KEYS:
        raise PluginRefused('plugin_install_config_invalid', 'unknown field')
    keys = data.get('trusted_keys', {})
    if not isinstance(keys, dict) or not all(isinstance(k, str) and isinstance(v, str) for k, v in keys.items()):
        raise PluginRefused('plugin_install_config_invalid', 'trusted_keys')
    grants = {}
    listed = data.get('grants', [])
    if not isinstance(listed, list):
        raise PluginRefused('plugin_install_config_invalid', 'grants')
    for item in listed:
        if not isinstance(item, dict) or set(item) - _GRANT_KEYS or not {'plugin_id', 'artifact_sha256',
                                                                           'permissions'} <= set(item):
            raise PluginRefused('plugin_install_config_invalid', 'grant fields')
        perms, signer = item['permissions'], item.get('signer_key_id')
        generation = item.get('order_after_revocation_generation')
        if (not isinstance(item['plugin_id'], str) or not isinstance(item['artifact_sha256'], str)
                or not isinstance(perms, list) or any(p not in PERMISSIONS_V1 for p in perms)
                or type(item.get('unsigned_order_acknowledged', False)) is not bool
                or not (generation is None or type(generation) is int)
                or item['plugin_id'] in grants):
            raise PluginRefused('plugin_install_config_invalid', 'grant value')
        refused = [name for name, rule in GRANT_KEY_ID_RULES.items() if not rule(item.get(name))]
        if 'signer_key_id' in refused:
            raise PluginRefused('plugin_install_config_invalid', SIGNER_KEY_ID_INVALID_TEXT % (
                ascii(item['plugin_id'])[:SHOWN_VALUE_CHARS], path))
        if refused:
            raise PluginRefused('plugin_install_config_invalid', 'grant value')
        grants[item['plugin_id']] = Grant(item['plugin_id'], item['artifact_sha256'], signer, tuple(perms),
                                          item.get('unsigned_order_acknowledged', False),
                                          item.get('order_after_revoked_key'), generation,
                                          developer_key_id=item.get('developer_key_id'))
    reserved = data.get('reserved', {})
    hosts = reserved.get('hosts', []) if isinstance(reserved, dict) else None
    prefixes = reserved.get('credential_prefixes', []) if isinstance(reserved, dict) else None
    if (not isinstance(reserved, dict) or set(reserved) - {'hosts', 'credential_prefixes'}
            or not isinstance(hosts, list) or not isinstance(prefixes, list)
            or not all(isinstance(v, str) and v for v in [*hosts, *prefixes])):
        raise PluginRefused('plugin_install_config_invalid', 'reserved')
    anchor = data.get('authority_anchor')
    if not (anchor is None or isinstance(anchor, str)):
        raise PluginRefused('plugin_install_config_invalid', 'authority_anchor')
    if not isinstance(data.get('pins', {}), dict):
        raise PluginRefused('plugin_install_config_invalid', 'pins')
    return {'trusted_keys': keys, 'grants': grants,
            'reserved': ReservedEffects(frozenset(hosts), tuple(prefixes)), 'authority_anchor': anchor,
            'registry_labels': _registry_labels(data.get('registry_labels', {}))}


class PluginHost:
    """What the running daemon holds of its operator plugins: the inventory, the panels, the O7 reader."""

    def __init__(self, config_dir, state_dir, breaker=None, *, plugin_dirs=(), verification_available=None,
                 gil_probe=None, clock=time.time, operator_deadline_s=OPERATOR_DEADLINE_S,
                 operator_turn_wait_s=OPERATOR_TURN_WAIT_S, require_signed=False):
        if type(require_signed) is not bool:
            raise ValueError('require_signed must be a bool')
        require_launcher_platform()  # Windows: typed PlatformUnsupported; no plugin file is opened
        self._config, self._state = Path(config_dir) / PLUGINS_DIR, Path(state_dir)
        self._gil = gil_probe if gil_probe is not None else GilProbe()
        self._clock = clock
        # One operator() call at a time: the plugin is in-process code of unknown thread safety.
        self._turn = threading.Condition()
        self._busy = False
        self._stuck = None  # plugin id whose call passed its deadline and has not returned
        self._operator_deadline_s, self._operator_turn_wait_s = operator_deadline_s, operator_turn_wait_s
        self.degraded = {}  # plugin id -> operator() calls that passed their deadline
        self.health = CoreHealth()
        self.loader = self.core = self.gate = self.authority = self._trust = None
        self._labels = {}
        # A plugin directory refused once is never read again in this run: str(path) -> (code, detail, repair).
        self._refused_dirs = {}
        # One verdict per directory per start: str(path) -> (st_dev, st_ino) judged, or None for a trusted absence.
        self._judged = {}
        # The way each judged directory was reached by, for the one opener's walk: str(path) -> path text, or None.
        self._ways = {}
        # Each judged directory opened once in this run: str(path) -> PluginDirectory, or None (absent). close() and
        # the host's collection close them.
        self._opened = {}
        weakref.finalize(self, _close_all, self._opened)
        # The install directory as this start opened it (None: absent), and its refusal when it was refused.
        self._install_dir = self._install_dir_refusal = None
        self._dirs_lock = threading.Lock()
        # install.json as read for the rows when the constructor did not read it, keyed by its lstat marker.
        self._install_refusal = None
        # The refusal of the install directory when install.json was not read because of it, else None.
        self._install_unread = None
        self._install_view, self._install_marker = ({}, False), _UNREAD
        # The run's own sentence while install.json is not read because its directory is refused, else None.
        self.install_file = None
        self._install_lock = threading.Lock()
        self.records, self.registries = [], ()
        self.pending_approvals = collections.deque(maxlen=64)  # (approval id, digest) drawn, newest last
        self._operators = {}
        self._panels = []
        self.authority_state = 'not configured'
        resolved = backend_available()  # resolves the backend now, before any plugin load window opens
        available = resolved if verification_available is None else verification_available()
        other = unavailable_reason() if not available and verification_available is None else None
        why = CRYPTOGRAPHY_MISSING if other is None else f'{other}; see crypto.verifier_backend'
        self.verification = 'available' if available else f'unavailable: {why}'
        sources = self._sources(plugin_dirs)
        if not sources:
            return
        if not available:
            # No signature can be checked. Loading anyway, even as "unsigned", would be an
            # unverified load: refuse every plugin and say why.
            log.error('%s: %s; %d plugin(s) refused, none loaded', VERIFICATION_UNAVAILABLE, why, len(sources))
            self._refuse_all(sources, VERIFICATION_UNAVAILABLE, why)
            return
        try:
            if self._install_dir_refusal is not None:
                raise self._install_dir_refusal  # the one verdict of this start; install.json is not looked at again
            install = read_install(self._config, opened=self._install_dir)
        except PluginRefused as exc:
            self._install_refusal = exc.code
            detail = exc.detail
            if exc.code == 'plugin_directory_untrusted':
                # The one opener refused install.json's own directory, so the file was not opened. The reserved
                # effects, grants and trusted keys it may hold cannot be checked, so no plugin is loaded, wherever
                # its own directory lies, and none of its code runs: each row says why and what to do.
                self._install_unread = exc
                detail = self._install_words(exc)
                self._say_install_unread(exc)
            else:
                log.error('no plugin can load: %s: %s', exc.code, detail)
            self._refuse_all(sources, exc.code, detail)
            return
        # The label is not a gate: it is on the host before the trust store can refuse below.
        self._labels = install['registry_labels']
        try:
            self._trust = TrustStore(install['trusted_keys'], revocation_store=self._revocation_store())
        except (PluginRefused, Refused) as exc:
            log.error('no plugin can load: %s', exc)
            self._refuse_all(sources, exc.code, exc.detail)
            return
        except (OSError, sqlite3.Error) as exc:
            log.error('no plugin can load: revocation_store_invalid: %s', type(exc).__name__)
            self._refuse_all(sources, 'revocation_store_invalid', type(exc).__name__)
            return
        self.loader = PluginLoader(self._trust, install['grants'], install['reserved'], self.health, self._gil,
                                   signature_policy=REQUIRE_SIGNED if require_signed else ALLOW_MISSING)
        self._compose_core(install, breaker)
        for source in sources:
            self.records.append(self._load(source))
        self.registries = tuple(self._registries)

    # -- discovery ------------------------------------------------------------------------------
    def _sources(self, plugin_dirs):
        found = []
        refusal = self._directory_refusal(self._config, absent_ok=True)
        names = []
        if refusal is None:
            try:
                self._install_dir = self._open(self._config, absent_ok=True)
                # Listed by its descriptor: the directory judged and opened, wherever its path leads now.
                names = sorted(os.listdir(self._install_dir.fd)) if self._install_dir is not None else []
            except PluginRefused as exc:
                refusal = exc
            except OSError as exc:
                refusal = PluginRefused('plugin_directory_untrusted', '%s; found: %s' % (DIRECTORY_REFUSED,
                                                                                         type(exc).__name__))
        self._install_dir_refusal = refusal
        if refusal is not None:
            if plugin_dirs or os.path.lexists(self._config):
                self._say_install_unread(refusal)
            if os.path.isdir(self._config):  # never raises (pathlib's is_dir does on 3.12)
                self.records.append({'source': str(self._config), 'plugin_id': None, 'state': 'refused',
                                     'code': 'plugin_directory_untrusted',
                                     'detail': 'install directory %s %s; neither its install.json nor any plugin '
                                     'in it was read, and no plugin is loaded while it is so; %s, then restart the '
                                     'daemon' % (self._config, refusal.detail, _repair_for(self._config, refusal)),
                                     'findings': []})
            names = []
        for name in names:
            try:
                kind = os.lstat(name, dir_fd=self._install_dir.fd).st_mode
            except OSError:
                kind = None  # listed, then gone: loading it is a refusal with words
            if kind is None or stat.S_ISDIR(kind) or stat.S_ISLNK(kind):
                found.append(self._config / name)
        return found + [Path(p) for p in plugin_dirs]

    def _say_install_unread(self, refusal):
        """The run says it once, at the start and in its status: install.json was not read, so no plugin was
        loaded, the install directory by its whole path, what was found and the repair."""
        if self.install_file is None:
            self.install_file = INSTALL_UNREAD_RUN % (self._config, refusal.detail, _repair_for(self._config, refusal))
            log.error('%s', self.install_file)

    def _holder(self, path):
        """The opened install directory when ``path`` is an entry of it, else None."""
        if self._install_dir is not None and Path(path).parent == self._config:
            return self._install_dir
        return None

    def _directory_refusal(self, path, absent_ok=False):
        """``plugin_directory_verdict`` for this run: one verdict per directory per start. A directory refused once
        stays refused, and one accepted once stays accepted: no row, status or label lookup of this run judges it
        again, whatever it looks like later. An entry of the opened install directory is judged relative to it."""
        key = str(path)
        with self._dirs_lock:
            known = self._refused_dirs.get(key)
            if known is None and key in self._judged:
                return None
            if known is None:
                judged = {}
                refusal = plugin_directory_verdict(path, absent_ok=absent_ok, judged=judged, within=self._holder(path))
                if refusal is None:
                    self._judged.setdefault(key, judged.get('identity'))
                    self._ways.setdefault(key, judged.get('way'))
                    return None
                known = self._refused_dirs.setdefault(key, (refusal.code, refusal.detail, refusal.repair))
        return PluginRefused(*known)

    def _open(self, path, absent_ok=False):
        """The directory ``path`` as this start judged it, opened once (None: absent, and the rule of the way trusts
        that); raises its refusal. A directory that fails to open as judged is refused for the rest of the run."""
        refusal = self._directory_refusal(path, absent_ok)
        if refusal is not None:
            raise refusal
        key = str(path)
        with self._dirs_lock:
            if key in self._opened:
                return self._opened[key]
            identity, way = self._judged[key], self._ways.get(key)
        try:
            opened = (None if identity is None else
                      _read_owned(path, OPEN_DIRECTORY, judged=identity, within=self._holder(path), way=way))
        except PluginRefused as exc:
            with self._dirs_lock:
                known = self._refused_dirs.setdefault(key, (exc.code, exc.detail, exc.repair))
            raise PluginRefused(*known) from None
        with self._dirs_lock:
            kept = self._opened.setdefault(key, opened)
        if kept is not opened and opened is not None:
            opened.close()
        return kept

    def _refuse_all(self, sources, code, detail):
        for source in sources:
            self.records.append({'source': str(source), 'plugin_id': None, 'state': 'refused', 'code': code,
                                 'detail': detail, 'findings': [_finding(code, 'refuse', detail)]})

    def _revocation_store(self):
        path = private_dir(self._state / STORE_DIR) / REVOCATION_FILE
        try:
            os.lstat(path)
        except FileNotFoundError:
            if self._store_was_made(path):
                # A store existed here (a published generation or a store side file): a new empty file would
                # drop every key it had revoked, and those plugins would load. PermissionError is not this
                # case: it refuses as revocation_store_invalid.
                log.error('revocation store %s is missing and a store existed; recursiond install creates it',
                          path)
                raise Refused('revocation_store_missing') from None
            # No store or generation was ever made in this profile (install.json by hand, or none): made
            # atomically (temporary name, exclusive link, folder fsync), so a kill mid-create leaves no empty store.
            log.warning('revocation store %s was missing and plugin install never published here: created empty',
                        path)
            stores.create_revocation_store(str(path))
        return str(path)

    def _store_was_made(self, path):
        """True when the profile shows a store existed: a published generation or a store side file.
        A look that fails counts as True, so a missing store is refused rather than made empty."""
        for marker in (self._config.parent / GENERATIONS_DIR, Path(str(path) + '-wal'),
                       Path(str(path) + '-shm'), Path(str(path) + '-journal')):
            try:
                os.lstat(marker)
            except FileNotFoundError:
                continue
            except OSError:
                return True
            return True
        return False

    def _compose_core(self, install, breaker):
        # The core draws every approval (4.2). No surface can show or decide one yet, so the
        # authenticator names no principal and nothing can be approved: effects stay refused.
        self.gate = ApprovalGate(lambda approval_id, digest, _raw: self.pending_approvals.append((approval_id, digest)),
                                 lambda _credential: None, lambda: int(self._clock()))
        anchor = install['authority_anchor']
        if anchor is not None:
            try:
                self.authority = Authority(anchor, str(self._state / STORE_DIR / LEDGER_FILE), lambda: int(self._clock()))
                self.authority_state = 'configured'
            except Refused as exc:
                self.authority_state = f'unavailable: {exc.code}'
                log.error('authority profile is unavailable (%s); order effects refuse authority_unconfigured', exc.code)
        if breaker is None:
            return  # no durable breaker store: there is no core boundary to hand a plugin
        self.core = CoreService(loader=self.loader, gate=self.gate, breaker=breaker, health=self.health,
                                authority=self.authority, effect_permissions=EFFECT_PERMISSIONS,
                                authority_required=AUTHORITY_REQUIRED)

    # -- one plugin -----------------------------------------------------------------------------
    def _load(self, source):
        record = {'source': str(source), 'plugin_id': None, 'state': 'refused', 'code': None, 'detail': '',
                  'findings': []}
        # Loads are serial (the constructor's loop; the loader holds its own lock), so the modules
        # that appear between here and the end of this load were first imported for this plugin.
        before = set(sys.modules)
        try:
            refusal = self._directory_refusal(source)
            if refusal is not None:
                raise refusal
            directory = self._open(source)
            manifest = _read_owned(source / MANIFEST, MAX_MANIFEST_BYTES, within=directory)
            artifact = _read_owned(source / ARTIFACT, MAX_ARTIFACT_BYTES, missing_ok=True, within=directory)
            signature = _read_owned(source / SIGNATURE, 4096, missing_ok=True, within=directory)
            try:  # strict: present-but-empty or non-ASCII is signature_invalid, never absence
                signature = decode_signature_bytes(signature)
            except Refused as exc:  # PluginRefused: no stale loader findings from an earlier plugin
                raise PluginRefused(exc.code, exc.detail) from None
            # The label is for these manifest bytes. Any other digest is not this manifest's label.
            label = self._labels.get(hashlib.sha256(manifest).hexdigest())
            # The loader is handed the judged folder itself (its descriptor), never its path.
            loaded = self.loader.load(manifest, signature, artifact, registry_label=label, package_dir=directory.fd)
        except (PluginRefused, Refused) as exc:
            findings = list(self.loader.last_findings) if isinstance(exc, Refused) else []
            record.update(code=exc.code, detail=exc.detail,
                          findings=findings + self._import_findings(before)
                          + [_finding(exc.code, 'refuse', exc.detail)])
            manifest_ok = next((f for f in findings if f.get('code') == 'manifest_ok'), None)
            if manifest_ok is not None:
                record['plugin_id'] = manifest_ok.get('detail')
            repair = getattr(exc, 'repair', None)
            log.error('plugin at %s refused: %s%s; the daemon runs without it', source, exc,
                      '; %s%s, then restart the daemon' % (repair, PLUGIN_MOVED if _moving(repair) else '') if repair
                      else '')
            return record
        record.update(plugin_id=loaded.plugin_id, state='loaded', code=None, trust=loaded.trust,
                      signer_key_id=loaded.signer_key_id, registry_label=loaded.registry_label,
                      permissions=list(loaded.permissions), artifact_sha256=loaded.artifact_sha256,
                      findings=list(loaded.findings), provides=[], containment='in process, same uid: not contained',
                      verified=(VERIFIED_PACKAGE if loaded.package_verified else
                                VERIFIED_ENTRY_SIGNED if loaded.trust == 'signed' else VERIFIED_ENTRY_UNSIGNED))
        self._attach(loaded, record)
        # After registry() and bind_core(), which are plugin code too. The plugin stays loaded.
        record['findings'] += self._import_findings(
            before, loaded.module, _listed_paths(source, manifest) if loaded.package_verified else ())
        log.info('plugin %s loaded through the plugin loader: trust=%s permissions=%s provides=%s',
                 loaded.plugin_id, loaded.trust, ','.join(loaded.permissions) or '-', ','.join(record['provides']) or '-')
        return record

    @staticmethod
    def _import_findings(before, own=None, listed=()):
        fresh = _fresh_imports(before, own)
        listed_norm = frozenset(_norm_path(path) for path in listed)
        listed_dirs = frozenset(_norm_path(os.path.dirname(path)) for path in listed_norm)
        checked_raw = set()
        unchecked_raw = set()
        for name in fresh:
            if _is_listed_module(sys.modules.get(name), listed_norm, listed_dirs):
                checked_raw.add(name)
            else:
                unchecked_raw.add(name)
        checked = [_safe_module_name(name) for name in _collapse_imports(checked_raw)]
        unchecked = [_safe_module_name(name) for name in _collapse_imports(unchecked_raw)]
        return ([_finding(LISTED_IMPORTS, 'info', ','.join(checked))] if checked else []) + (
            [_finding(UNVERIFIED_IMPORTS, 'warn', ','.join(unchecked))] if unchecked else [])

    @property
    def _registries(self):
        return [entry for _, entry in self._panels]

    def _attach(self, loaded, record):
        """Take what the plugin offers, each part only with its permission. Plugin code runs here."""
        module, perms = loaded.module, loaded.permissions
        factory = getattr(module, 'registry', None)
        if callable(factory):
            if 'panel' not in perms:
                record['findings'].append(_finding('panel_permission_required', 'warn', 'registry() not read'))
            else:
                try:
                    snapshot = _snapshot(self._guarded(factory))
                    required = snapshot.get('required', {})
                    if not all(isinstance(cls, str) and all(isinstance(s, str) for s in subjects)
                               for cls, subjects in required.items()):
                        raise ValueError('required must map a class to subject strings')
                    snapshot = {key: snapshot[key] for key in ('panels', 'required') if key in snapshot}
                    # The GUI's own validation, over every panel already accepted plus these.
                    panel_registry([p for _, entry in self._panels for p in entry.get('panels', ())]
                                   + list(snapshot.get('panels', ())))
                except BaseException as exc:  # noqa: BLE001 - a bad registry costs the plugin its panels, not the daemon
                    record['findings'].append(_finding('plugin_registry_invalid', 'refuse',
                                                       f'{type(exc).__name__}: panels not registered'))
                else:
                    self._panels.append((loaded.plugin_id, snapshot))
                    record['provides'].append('panels')
        handler = getattr(module, 'operator', None)
        if callable(handler):
            if 'read' not in perms:
                record['findings'].append(_finding('read_permission_required', 'warn', 'operator() not used'))
            else:
                self._operators[loaded.plugin_id] = handler
                record['provides'].append('operator_reads')
        bind = getattr(module, 'bind_core', None)
        if callable(bind) and self.core is not None:
            try:
                self._guarded(bind, self.core.client_for(loaded.plugin_id))
                record['provides'].append('core_client')
            except BaseException as exc:  # noqa: BLE001 - SystemExit or KeyboardInterrupt included (_guarded)
                record['findings'].append(_finding('plugin_bind_core_failed', 'warn', type(exc).__name__))

    def _guarded(self, call, *args):
        """Run plugin code, then read the GIL: a plugin that turned it on poisons the core (4.1).

        Callers catch ``BaseException`` from plugin code, ``SystemExit`` and ``KeyboardInterrupt``
        included: they cost the plugin, not the daemon (ADV2-4). Nothing the daemon needs for its
        own shutdown is raised there: SIGTERM and SIGINT only set the main loop's stop event
        (``daemon/__main__.py``), as the loader's import step already assumes.
        """
        try:
            return call(*args)
        finally:
            if self._gil.gil_enabled():
                self.health.poison('gil_enabled_after_plugin_call')

    # -- reads ----------------------------------------------------------------------------------
    def status(self, plugin_id):
        """One installed plugin, the same row ``inventory`` carries, or a typed refusal.

        For an id the loader holds active the answer is the loaded row, whatever the directory
        order; a refused row is answered only when no loaded row carries that id.
        The registry label on that row is what the installer recorded for this manifest.
        On a loaded row it is ``unlisted`` when the install recorded none, or one for other bytes.
        """
        if not isinstance(plugin_id, str) or not plugin_id:
            return {'code': 'request_invalid', 'detail': 'plugin_id'}
        rows = [item for item in self.inventory()['plugins'] if item.get('plugin_id') == plugin_id]
        if not rows:
            return {'code': 'plugin_unknown', 'detail': plugin_id}
        # A refused row carries the id its own, unverified manifest claims: it never hides a loaded one.
        row = next((item for item in rows if item['state'] == 'loaded'), rows[0])
        return {'code': 'ok', 'plugin': row}

    def inventory(self):
        """Every installed plugin, loaded or refused, with its findings. Plain JSON values."""
        plugins = []
        for record in self.records:
            item = dict(record)
            if item['state'] == 'loaded' and self.loader is not None:
                item['permissions'] = list(self.loader.permissions(item['plugin_id']))  # after a revoke or a poison
                item.update(self._degraded_fields(item['plugin_id']))
            plugins.append(item)
        answer = {'plugins': plugins, 'verification': self.verification, 'core_poisoned': self.health.poisoned,
                  'authority_profile': self.authority_state, 'approvals_drawn': len(self.pending_approvals),
                  'approval_surface': 'none: no surface can approve or veto yet, so no effect is authorized',
                  'containment': 'none: plugins run in the daemon process and uid'}
        if self.install_file is not None:
            answer['install_file'] = self.install_file  # present only while install.json is not read for its directory
        return answer

    def route_records(self):
        """The plugin rows of the GUI's inventory: what loaded, what was refused and why.

        Each row names the registry label as text: verified, non-verified or unlisted,
        and says it is a label, not a gate. The core writes that text. The label is
        not a permission and does not decide whether the plugin loaded. A refused row
        whose label could not be read says it was not read and why. Nothing here reads
        a file in a directory that was refused, and nothing here can wait on a file.
        """
        rows = []
        for record in self.records:
            name = record['plugin_id'] or Path(record['source']).name
            if record['state'] == 'loaded':
                note = 'loaded %s; permissions: %s; provides: %s; in process, not contained' % (
                    record['trust'], ', '.join(self.loader.permissions(record['plugin_id'])) or 'none',
                    ', '.join(record['provides']) or 'nothing')
                if record.get('verified') in ROW_CHECKED:
                    note += '; ' + ROW_CHECKED[record['verified']]
                unchecked = [name for f in record['findings'] if f['code'] == UNVERIFIED_IMPORTS
                             for name in f['detail'].split(',')]
                if unchecked:
                    note += '; ' + ROW_UNCHECKED_IMPORTS % ', '.join(unchecked)
                degraded = self._degraded_fields(record['plugin_id'])
                if degraded:
                    note += '; degraded: ' + degraded['degraded']
            else:
                note = 'refused: %s%s' % (record['code'], ': ' + record['detail'] if record['detail'] else '')
            stored = record.get('registry_label')
            if stored not in _SHOWN and stored not in _NOT_READ:
                stored = self._refused_row_label(record)
            shown = stored if stored in _NOT_READ else _SHOWN.get(stored, 'unlisted')
            note += self._not_read_words(record, shown)
            note += '; registry label: %s; a label, not a gate' % shown
            rows.append({'id': 'plugin:' + _SAFE_ID.sub('_', name)[:80], 'class': 'plugin', 'sign_in': '',
                         'configured': record['state'] == 'loaded', 'maturity': 'beta', 'beta': True, 'bars': {},
                         'blocker': note})
        return rows

    def _not_read_words(self, record, shown):
        """Why a row's label was not read, where the row does not already say it, and what to do.
        Nothing is opened: the directory refusals are the remembered ones."""
        words, detail = '', record.get('detail', '')
        if shown == NOT_READ_DIRECTORY:
            refusal = self._directory_refusal(Path(record['source']))
            if (refusal is not None and (record.get('code'), detail) != (refusal.code, refusal.detail)
                    and '%s %s' % (record['source'], refusal.detail) not in detail):
                words = '; the plugin directory %s %s' % (record['source'], refusal.detail)
            if refusal is not None and refusal.repair:
                words += '; %s%s, then restart the daemon' % (refusal.repair,
                                                              PLUGIN_MOVED if _moving(refusal.repair) else '')
            words += '; ' + DIRECTORY_REREAD
        if record.get('source') == str(self._config):
            return words  # the install directory's own row already says what was not read and what to do
        refusal = self._install_unread
        if refusal is None and shown in (NOT_READ_DIRECTORY, NOT_READ_INSTALL) and os.path.lexists(self._config):
            refusal = self._directory_refusal(self._config)
        if refusal is not None and refusal.code == 'plugin_directory_untrusted':
            install = self._install_words(refusal)
            if install not in detail:
                words += '; ' + install
        return words

    def _install_words(self, refusal):
        """The words of every plugin row while install.json is not read because its directory is refused."""
        return INSTALL_NOT_READ % (self._config, refusal.detail, _repair_for(self._config, refusal))

    def _refused_row_label(self, record):
        """The label of a row that does not carry the loader's: ``verified``, ``non_verified``, ``None``
        (unlisted) or a not-read phrase. The words come from the installer's map for these manifest
        bytes, never from the plugin, and only after the row's directory passed the one verdict."""
        source = record.get('source')
        if not isinstance(source, str):
            return None
        if self._install_dir_refusal is not None and Path(source).parent == self._config:
            return NOT_READ_INSTALL  # inside the refused install directory: not blamed on its own directory
        if self._directory_refusal(Path(source)) is not None:
            return NOT_READ_DIRECTORY
        labels, refused = self._row_labels()
        if refused:
            return NOT_READ_INSTALL
        if not labels:
            return None
        try:
            manifest = _read_owned(Path(source) / MANIFEST, MAX_MANIFEST_BYTES, within=self._open(Path(source)))
        except PluginRefused:
            return NOT_READ_MANIFEST
        return labels.get(hashlib.sha256(manifest).hexdigest())

    def _row_labels(self):
        """``(labels, refused)`` for the rows. Read only when a row needs a label, and at most once
        per change of install.json (its ``lstat`` marker), never once per request."""
        if self.verification == 'available' or self._install_refusal is not None:
            # The constructor read install.json, or tried and was refused.
            return self._labels, self._install_refusal is not None
        # Verification is unavailable, so the constructor did not read the file: read it for display only, in the
        # install directory as this start judged and opened it.
        try:
            install = self._open(self._config, absent_ok=True)
        except PluginRefused:
            return {}, True
        if install is None:
            return {}, False
        try:
            seen = os.lstat(INSTALL_FILE, dir_fd=install.fd)
            marker = (seen.st_dev, seen.st_ino, seen.st_size, seen.st_mtime_ns, seen.st_ctime_ns, seen.st_mode)
        except OSError:
            marker = None
        with self._install_lock:
            if marker != self._install_marker:
                try:
                    view = (read_install(self._config, opened=install)['registry_labels'], False)
                except PluginRefused:
                    view = ({}, True)
                self._install_view, self._install_marker = view, marker
            return self._install_view

    def _degraded_fields(self, plugin_id):
        with self._turn:
            count, stuck = self.degraded.get(plugin_id, 0), self._stuck == plugin_id
        if not count:
            return {}
        text = f'operator() passed its {self._operator_deadline_s:g} s deadline {count} time(s)'
        return {'degraded': text + ('; a call has still not returned, reads answer 504' if stuck else '')}

    def operator(self, command):
        """One ``o7.operator.v0`` command -> ``(http status, body)``. Reads go to the loaded plugin."""
        name = command.get('command') if isinstance(command, dict) else None
        if name in ACTIONS:
            return 503, {'error': 'unavailable: operator interventions are not wired to the daemon; '
                                  'nothing was sent'}
        if name not in READS:
            return 400, {'error': 'command_not_in_operator_contract'}
        refused = _o7_read_refused(command)
        if refused:  # refused before any plugin is looked up or called
            return 400, {'error': f'operator_command_invalid: {refused}'}
        if self.health.poisoned:
            return 503, {'error': 'unavailable: core_poisoned_restart_required'}
        providers = [pid for pid in self._operators if 'read' in self.loader.permissions(pid)]
        if not providers:
            if not self.records:
                reason = 'no operator plugin is installed'
            elif self.verification != 'available':
                reason = f'{VERIFICATION_UNAVAILABLE}: {CRYPTOGRAPHY_MISSING}'
            else:
                reason = 'no loaded plugin serves the operator contract'
            return 503, {'error': f'unavailable: {reason}'}
        if len(providers) > 1:
            return 503, {'error': 'unavailable: more than one loaded plugin serves the operator contract'}
        plugin_id = providers[0]
        outcome = self._call_operator(plugin_id, self._operators[plugin_id], json.loads(json.dumps(command)))
        if isinstance(outcome, tuple):
            return outcome
        if 'error' in outcome:
            return 502, {'error': f'unavailable: operator plugin failed: {type(outcome["error"]).__name__}'}
        if not isinstance(outcome['body'], dict):
            return 502, {'error': 'unavailable: operator plugin answered a non-object'}
        return 200, outcome['body']

    def _call_operator(self, plugin_id, handler, command):
        """Run one ``operator()`` call on its own thread, bounded by the read deadline (ADV2-3).

        Returns ``{"body": ...}`` or ``{"error": exc}``, or an ``(http status, body)`` refusal. The
        caller never waits more than the turn wait plus the deadline, so an O7 read (and the GUI
        thread serving it) is never held by a plugin that does not answer.
        """
        with self._turn:
            if self._stuck is None and self._busy:
                self._turn.wait_for(lambda: not self._busy or self._stuck is not None, self._operator_turn_wait_s)
            if self._stuck is not None:
                return 504, {'error': f'{OPERATOR_TIMED_OUT}; an earlier call has not returned, so no new call '
                                      'was made (plugin degraded)'}
            if self._busy:
                return 503, {'error': 'unavailable: operator plugin busy with an earlier read; nothing was read'}
            self._busy = True
        outcome, done = {}, threading.Event()

        def run():
            try:
                outcome['body'] = json.loads(json.dumps(self._guarded(handler, command)))
            except BaseException as exc:  # noqa: BLE001 - the plugin's failure is reported, never guessed around
                outcome['error'] = exc
            finally:
                with self._turn:
                    done.set()
                    self._busy = False
                    if self._stuck == plugin_id:
                        self._stuck = None
                        log.warning('operator plugin %s returned after its deadline; reads go to it again '
                                    '(it stays marked degraded)', plugin_id)
                    self._turn.notify_all()

        try:
            threading.Thread(target=run, name='recursion-operator-read', daemon=True).start()
        except BaseException:
            with self._turn:
                self._busy = False
                self._turn.notify_all()
            raise
        if done.wait(self._operator_deadline_s):
            return outcome
        with self._turn:
            if done.is_set():
                return outcome
            self._stuck = plugin_id
            self.degraded[plugin_id] = self.degraded.get(plugin_id, 0) + 1
            self._turn.notify_all()
        log.error('operator plugin %s did not answer within %.1f s: answered %s; marked degraded, and no new '
                  'call goes to it until this one returns', plugin_id, self._operator_deadline_s, OPERATOR_TIMED_OUT)
        return 504, {'error': OPERATOR_TIMED_OUT}

    def close(self):
        _close_all(self._opened, self.authority, self._trust)
