"""Unit plans, state diagnostics and authority key binding for the per-user installer."""

from __future__ import annotations

import contextlib
import sqlite3
import stat
from dataclasses import dataclass
from importlib import import_module

from .errors import InstallRefused
from .layout import Owned


@dataclass(frozen=True)
class Plan:
    action: str
    changed: bool
    unit: str
    commands: tuple[tuple[str, ...], ...]
    stores: tuple[tuple[str, str, bool], ...] = ()  # (kind, path, created now), install and upgrade
    # (path, created now, detail). Detail is ``needs the anchor key, which recursiond install makes`` when the step had no
    # key and the ledger was not there. None on uninstall, which does not touch the ledger.
    ledger: tuple[str, bool, str] | None = None
    # install and upgrade with a chosen place: the daemon's state folder in use, and one plain sentence when
    # the default's plugin-security folder holds a store, which is left where it is and not used. "" otherwise.
    state: str = ""
    left: str = ""
    # make_anchor: (the key's path, made now). None when no key was asked for, or none can be made here.
    anchor: tuple[str, bool] | None = None
    # install and upgrade: one line per store folder whose file-system type was not read, or whose refused
    # kind was accepted (``check_store_ground``). () when every type was read and none is refused.
    filesystem: tuple[str, ...] = ()


def plan_commands(action: str) -> tuple[tuple[str, ...], ...]:
    """The user-manager commands that apply ``action``. Never ``sudo``, never a system unit.

    install: reload, then ``enable`` without ``--now`` (it starts at the next login; ``up`` starts
    it now). upgrade: reload, then ``try-restart`` (restarts it only if it is running). uninstall:
    ``stop``, then reload (``uninstall`` refuses while the unit is still enabled).
    """

    if action == "install":
        return (("systemctl", "--user", "daemon-reload"), ("systemctl", "--user", "enable", api.UNIT_NAME))
    if action == "upgrade":
        return (("systemctl", "--user", "daemon-reload"), ("systemctl", "--user", "try-restart", api.UNIT_NAME))
    if action == "uninstall":
        return (("systemctl", "--user", "stop", api.UNIT_NAME), ("systemctl", "--user", "daemon-reload"))
    raise InstallRefused("action", repr(action))


def _needs_escape(text: str) -> bool:
    """True when ``text`` holds a character that is not a plain printable one (``str.isprintable``): a control
    character of either range, a line or paragraph separator, a format character, a byte that is not text."""

    return not text.isprintable()


def _escaped(text: str) -> str:
    """``text`` in a shell's ``$'...'`` form: every character that is not a plain printable one as an escape
    (``\\n``, ``\\t``; ``\\xHH`` for a control character below 128 and for a byte that is not text; ``\\uHHHH``
    or ``\\UHHHHHHHH`` for any other), so the words stay one line whatever the folder's name holds."""

    out = []
    for c in text:
        code = ord(c)
        if c in "\\'":
            out.append("\\" + c)
        elif c == "\n":
            out.append("\\n")
        elif c == "\t":
            out.append("\\t")
        elif 0xDC80 <= code <= 0xDCFF:
            out.append(f"\\x{code - 0xDC00:02x}")
        elif code < 128 and not c.isprintable():
            out.append(f"\\x{code:02x}")
        elif not c.isprintable():
            out.append(f"\\u{code:04x}" if code <= 0xFFFF else f"\\U{code:08x}")
        else:
            out.append(c)
    return "$'" + "".join(out) + "'"


def _shown(path: str) -> str:
    """A folder as the words name it: as it is, or, when it holds a character that is not a plain printable one
    (a newline, a tab, a line separator, a byte that is not text), in one escaped form (``_escaped``), the same in the sentence and in the command, so the
    words stay one line and name the folder exactly."""

    return api._escaped(path) if api._needs_escape(path) else path


def _quoted(path: str) -> str:
    """The folder as the findmnt command takes it: ``shlex.quote``, or the escaped form ``_shown`` uses."""

    return api._escaped(path) if api._needs_escape(path) else api.shlex.quote(path)


def _link_words(ground: Ground) -> str:
    if not ground.link:
        return ""
    return (f" {api._shown(ground.link)} is a link to {api._shown(ground.target)}, which is not there: what is made through "
            f"it would be made in {api._shown(ground.where)}, so that folder's disk was read.")


@dataclass(frozen=True)
class _Found:
    """What ``find_anchor`` read: the backend's classes, and the key's public half (None: no key yet)."""

    backend: object
    public: str | None


def find_anchor(paths: Owned) -> _Found | None:
    """Read the install's own key, the ledger's binding and ``install.json``'s ``authority_anchor``, and
    refuse unless they agree. Reads only; called before anything is made. None where this interpreter
    cannot import ``cryptography``: then nothing is read here and no key can be made.

    Agreeing: no key, no ledger and no ``authority_anchor`` (a fresh profile: ``make_anchor_key`` makes
    the key), or a key whose public half the ledger is bound to, with ``authority_anchor`` null or that
    same key. Any other state is ``authority_anchor_disagrees``, its detail naming which part: a key
    without a ledger, a ledger without a key, a ledger bound to another key, an ``authority_anchor``
    without a key or naming another key. A new key is never made over a ledger: it would orphan the
    ledger's spend history. A key or an ``authority_anchor`` on CSL's published list is
    ``anchor_is_csl_key``. The key file must be a regular file (a link is refused, ``not_regular``, never
    followed), the person's and open to nobody else (``anchor_key_untrusted``), in a folder open to
    nobody else (``folder_untrusted``), holding an unencrypted Ed25519 PKCS#8 PEM key
    (``anchor_key_invalid``). No detail names the key's bytes."""

    from recursion_core.plugin_security.signing import key_id

    if type(paths) is not Owned:
        raise InstallRefused("paths", "find_anchor takes owned_paths(roots)")
    backend = api._ed25519()
    if backend is None:
        return None
    configured = api._configured_anchor(paths)
    if configured is not None and api._key_id(configured, "install.json's authority_anchor") in api.CSL_KEY_IDS:
        raise InstallRefused("anchor_is_csl_key", f"install.json's authority_anchor ({configured}) is on CSL's "
                             "published list; an install's anchor is its own key")
    ledger_there = api.os.path.lexists(paths.ledger)
    api.check_dirs(paths.home, paths.authority_dir)  # a link, or a folder another user could change, on the way
    if api.os.path.lexists(paths.authority_dir):
        api._check_key_dir(paths.authority_dir)
    if not api.os.path.lexists(paths.anchor_key):
        if ledger_there:
            raise InstallRefused("authority_anchor_disagrees", api._ledger_alone_detail(paths))
        if configured is not None:
            raise InstallRefused("authority_anchor_disagrees", f"install.json's authority_anchor is {configured} "
                                 f"and no key is at {paths.anchor_key}; nothing was written")
        return api._Found(backend, None)
    public = api._read_anchor_key(paths.anchor_key, backend)
    public_id = key_id(public)
    if public_id in api.CSL_KEY_IDS:
        raise InstallRefused("anchor_is_csl_key", f"the key at {paths.anchor_key} is on CSL's published list; "
                             "an install's anchor is its own key")
    if not ledger_there:
        raise InstallRefused("authority_anchor_disagrees", api._key_alone_detail(paths))
    bound = api._ledger_anchor(paths.ledger)
    if bound != public_id:
        raise InstallRefused("authority_anchor_disagrees", f"{paths.ledger} is bound to another key ({bound}) "
                             f"than the one at {paths.anchor_key} ({public_id}); nothing was written")
    if configured is not None and configured != public:
        raise InstallRefused("authority_anchor_disagrees", f"install.json's authority_anchor is {configured}, not "
                             f"the public half of the key at {paths.anchor_key} ({public}); nothing was written")
    return api._Found(backend, public)


def make_anchor_key(paths: Owned, found: _Found) -> str:
    """Make the install's own Ed25519 key pair and write its private half, owner-only, to
    ``paths.anchor_key`` (folder 0700 under the home's checks, file 0600, a fresh temporary name made with
    ``O_EXCL`` and ``O_NOFOLLOW``, then linked into place exclusively: anything there meanwhile is
    ``already_present``). PKCS#8 PEM, unencrypted (the same-uid limit is stated in ``authority.py``, not
    solved). Returns the public half, 64 lowercase hex. Never printed, logged or answered; no copy is made.
    A failure after the key was linked (the temporary name's removal, or the folder's fsync) removes it
    again: the key file is removed only while it holds the bytes this call wrote."""

    return api._make_key(paths, found)[0]


def _make_key(paths: Owned, found: _Found, run: "_Run | None" = None) -> tuple[str, bytes]:
    """``make_anchor_key``, also returning the private key's PEM so a failure later in the same run can
    tell the key it made from any other. Inside a step (``run``), the key's folder is opened before the key is
    written and after (``_Run.key_folder``), and the step's undo removes the key by its path (``_Run._key_by_path``)
    or, where the path leads elsewhere by then, by its bytes through those folders (``_Run._key_in``)."""

    if found.public is not None:
        raise InstallRefused("anchor_key", "the key is there already")
    private_class, serialization = found.backend
    api.ensure_dir(paths.home, paths.authority_dir, mode=api._DIR_MODE)
    api._sync_parents(paths.home, paths.authority_dir)
    api._check_key_dir(paths.authority_dir)
    key = private_class.generate()
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                            serialization.NoEncryption())
    public = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()
    if run is not None:  # the step's undo finds the key by its bytes in the folders opened for it
        run.key_path, run.pem = paths.anchor_key, pem
        run.key_folder(paths.authority_dir)
    try:
        api.write_exclusive(paths.anchor_key, pem, api._KEY_MODE)
    except BaseException:
        api._remove_key_made(paths.anchor_key, pem)  # linked before the failure; a key another linked first stays
        raise
    if run is not None:
        run.key_written = True
        run.key_folder(paths.authority_dir)
    return public, pem


def _sync_parents(root: str, path: str) -> None:
    """After folders were made on the way to ``path``: fsync the parent of each folder from ``path`` up to
    ``root``, so the new folders' own entries are on disk before the key is written into the last one
    (``write_exclusive`` syncs the key's entry in ``path`` itself). Only where the platform has a directory
    sync (``O_DIRECTORY``)."""

    if not hasattr(api.os, "O_DIRECTORY"):
        return
    cur = path
    while cur != root:
        parent = api.os.path.dirname(cur)
        if parent == cur:
            return
        api._fsync_dir(parent)
        cur = parent


def _remove_key_made(path: str, pem: bytes) -> bool:
    """Remove the key file at ``path`` if it holds ``pem``, the private key this run made (no other caller
    can hold those bytes), and only while the path still names the file read: it is held open, and its
    device and inode are compared with the path's (``still_names``) immediately before the unlink, so a
    key moved onto the path after the read is kept. One window is left: a file moved there between that
    comparison and the unlink (``unlink_regular``'s own lookup and its unlink). Called on a failure: a
    second failure here leaves the first to be raised. True when it removed the key."""

    with contextlib.suppress(OSError, InstallRefused):
        with api.held_regular(path) as (data, info):
            if data == pem:
                api.still_names(path, info)  # another file at the path now: unit_changed, and it is kept
                return api.unlink_regular(path)
    return False


def _bound_to(ledger: str, public: str) -> bool:
    """True when a ledger is at ``ledger`` and bound to ``public``. Reads only; any failure is False."""

    from recursion_core.plugin_security.signing import key_id

    try:
        return api.os.path.lexists(ledger) and api._ledger_anchor(ledger) == key_id(public)
    except (InstallRefused, OSError, sqlite3.Error):
        return False


def _key_alone_detail(paths: Owned) -> str:
    return (f"the key at {paths.anchor_key} is there and no ledger is at {paths.ledger}, so the two do not agree; "
            "this run wrote nothing. A key is left without its ledger when an install stops between making "
            "the key and making the ledger, or when the ledger was made in another state folder. If it was, "
            "run the command again with XDG_STATE_HOME naming that folder (unset for the default one). To "
            f"start again with a new key, move {paths.anchor_key} out of {paths.authority_dir} and run the "
            "command again: a new key and a new ledger are made, and permissions the old key signed are not "
            "accepted by them")


def _ledger_alone_detail(paths: Owned) -> str:
    return (f"{paths.ledger} is there and no key is at {paths.anchor_key}. The ledger holds the spend history "
            "of the permissions its key signed, so no new key is made over it; this run wrote nothing. If the "
            f"key was moved, put it back at {paths.anchor_key} (the person's own, mode 0600) and run the "
            "command again. If it is lost, the permissions it signed cannot be used again; the ledger is left "
            f"as it is, and a new key is made only when no ledger is at {paths.ledger}")


def _ledger_gone_detail(paths: Owned) -> str:
    return (f"{paths.ledger} was there with the key at {paths.anchor_key} when this run looked, and is not there "
            "now. A key that had a ledger is never given a new ledger, which would take the place of that "
            "ledger's spend history, so none was made and the key is left as it is. Put the ledger back at "
            f"{paths.ledger} and run the command again")


def _key_id(value: object, where: str) -> str:
    from recursion_core.plugin_security import Refused
    from recursion_core.plugin_security.signing import key_id

    try:
        return key_id(value)
    except Refused:
        raise InstallRefused("authority_anchor_disagrees", f"{where} is not a public key (64 lowercase hex)") from None


def _configured_anchor(paths: Owned) -> str | None:
    """``install.json``'s ``authority_anchor`` through the daemon's own reader (one parser); None when the file
    or the value is absent. Read only: this step never writes ``install.json``."""

    from recursion_core.daemon.plugins import PLUGINS_DIR, PluginRefused, read_install

    try:
        return read_install(api.os.path.join(paths.config, PLUGINS_DIR))["authority_anchor"]
    except PluginRefused as refusal:
        raise InstallRefused(refusal.code, f"install.json: {refusal.detail}") from None


def _check_key_dir(path: str) -> None:
    info = api.os.lstat(path)
    if info.st_mode & 0o077 or (info.st_mode & stat.S_IRWXU) != stat.S_IRWXU:
        raise InstallRefused("folder_untrusted", f"{path} holds the install's authority key and must be open to "
                             "nobody else and usable by its owner: `chmod 700` it")


def _read_anchor_key(path: str, backend) -> str:
    private_class, serialization = backend
    data, info = api.read_regular_and_stat(path)
    if info.st_uid != api.os.geteuid() or info.st_mode & 0o077:
        raise InstallRefused("anchor_key_untrusted", f"{path} must be the person's and open to nobody else: "
                             "`chmod 600` it")
    try:
        key = serialization.load_pem_private_key(data, password=None)
    except Exception:  # a malformed, encrypted or unsupported key; its bytes are never named
        key = None
    if not isinstance(key, private_class):
        raise InstallRefused("anchor_key_invalid", f"{path} does not hold an unencrypted Ed25519 PKCS#8 PEM key")
    return key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()


def _ledger_anchor(path: str) -> str | None:
    from recursion_core.plugin_security import Refused, stores

    try:
        db = stores.open_store(path, stores.LEDGER_MAGIC)
    except Refused as refusal:
        raise InstallRefused(refusal.code, f"{path}: {refusal.detail}") from None
    except (OSError, sqlite3.Error) as exc:
        raise InstallRefused("store_not_created", f"{path}: {type(exc).__name__}: {exc}") from None
    try:
        row = db.execute("SELECT v FROM meta WHERE k='anchor'").fetchone()
    except sqlite3.Error:
        raise InstallRefused("ledger_invalid", f"{path}: not a readable ledger") from None
    finally:
        db.close()
    return None if row is None else row[0]


def _found(paths: Owned, anchor_public_key: str | None, make_anchor: bool) -> _Found | None:
    if not make_anchor:
        return None
    if anchor_public_key is not None:
        raise InstallRefused("anchor_public_key", "pass the anchor key or make_anchor, not both")
    return api.find_anchor(paths)


def _anchor_and_ledger(paths: Owned, anchor_public_key: str | None, found: _Found | None,
                       make_anchor: bool, on_anchor_made=None) -> tuple[tuple[str, bool, str], tuple[str, bool] | None]:
    """The ledger step, after the stores. With ``make_anchor``: a fresh profile gets its key, then the
    ledger bound to it. Inside ``install`` and ``upgrade`` the key's folder is opened for the step
    (``_Run.key_folder``) and a failure of the step removes the key with the ledger made for it (``_Run.undo``);
    ``on_anchor_made`` is then called by the step only when it ended made (``_kept``). Outside a step, a
    failure from the key's link to the ledger's leaves the two agreeing or neither: a ledger already bound to
    the key just made keeps the key with it (and ``on_anchor_made(path)`` is called); with no ledger there,
    the key is removed again (``_remove_key_made``); a ledger there that is not bound to it, or cannot be
    read, keeps the key too. A process ended between the two can still leave the key alone, which the next
    run refuses with the ways on. A key that was found (with its ledger, ``find_anchor``) never gets a new
    ledger: one gone since the look is ``authority_anchor_disagrees``, the key and whatever moved the ledger
    left as they are."""

    if not make_anchor:
        return api.ensure_ledger(paths, anchor_public_key), None
    if found is None:  # no cryptography here: no key, so no ledger
        ledger = api.ensure_ledger(paths, None)
        return (ledger[0], ledger[1], api.NEEDS_BACKEND if ledger[2] == api.NEEDS_ANCHOR else ledger[2]), None
    if found.public is not None:  # found with its ledger: a ledger gone since the look is refused, never made anew
        return api._ensure_ledger(paths, found.public, create=False), (paths.anchor_key, False)
    run = api._RUN.get()
    if run is not None and run.covers(paths):  # the step removes the key with the ledger on a failure
        public, pem = api._make_key(paths, found, run)
        return api.ensure_ledger(paths, public), (paths.anchor_key, True)
    public, pem = api._make_key(paths, found)
    try:
        ledger = api.ensure_ledger(paths, public)
    except BaseException:
        if api._bound_to(paths.ledger, public):  # made and bound before the failure: both stay, agreeing
            if on_anchor_made is not None:
                on_anchor_made(paths.anchor_key)
        elif not api.os.path.lexists(paths.ledger):
            api._remove_key_made(paths.anchor_key, pem)
        raise
    if on_anchor_made is not None:
        on_anchor_made(paths.anchor_key)
    return ledger, (paths.anchor_key, True)


def _comparable_elsewhere(home: str, why: str) -> bool:
    """Whether ``state_elsewhere`` refused a unit naming one explicit, comparable absolute folder."""

    if why.startswith("sets no XDG_STATE_HOME"):
        return True
    if why.startswith("sets XDG_STATE_HOME="):
        raw = why[len("sets XDG_STATE_HOME="):]
        expanded = api._expand_specifiers(raw, home)
        return expanded is not None and api.os.path.isabs(expanded)
    if why.startswith("sets HOME="):
        raw = why[len("sets HOME="):].split(", so the daemon", 1)[0]
        expanded = api._expand_specifiers(raw, home)
        return expanded is not None and api.os.path.isabs(expanded)
    return False


def _has_marker(data: bytes) -> bool:
    marker = api.MARKER.encode()
    return data.startswith(marker) and (len(data) == len(marker) or data[len(marker)] == 10)


def _elsewhere_detail(paths: Owned, data: bytes, why: str) -> str:
    """The text of ``unit_state_elsewhere``: what the unit does, and only ways out that work.

    With a place the person chose, or a unit this installer wrote (which names a chosen place when it is
    refused), the two ways that work: when the unit names one explicit comparable folder, run
    ``recursiond upgrade`` again with ``XDG_STATE_HOME`` naming that folder (unset where the unit names
    the default) to keep the state where it is; for indeterminate directives (``EnvironmentFile``,
    ``PassEnvironment``, unreadable or unexpanded entries), make the effective ``XDG_STATE_HOME`` explicit
    in the unit first. To start in the folder this command would use instead, finish or stop active runs,
    disable and stop an enabled unit before ``recursiond uninstall``, move the state folder the unit names
    (with the ledger in it) to
    the folder this command would use, then run ``recursiond install``: the ledger moves with the stores,
    since a key with no ledger is refused (``find_anchor``). A unit placed by hand, while the default
    applies, is still told to move the state folder and take its line out: that unit has no chosen place
    of this installer's in it."""

    said = (f"{paths.unit} {why}: the daemon it starts may keep its state (the revocation and breaker stores, the "
            f"run registry) there, and the unit `recursiond upgrade` writes puts it in {paths.state}. ")
    ours = api._has_marker(data)
    if not ours and not paths.chosen:
        return said + (f"Stop the daemon, move that state folder to {paths.state}, take the line out of the unit, "
                       "then run `recursiond upgrade` again")
    if api._comparable_elsewhere(paths.home, why):
        keep = "unset" if api.state_elsewhere(data, paths.home) is None else "set to the folder that unit names"
        keep_sentence = f"To keep the state where it is, run `recursiond upgrade` again with XDG_STATE_HOME {keep}. "
    else:
        keep_sentence = (
            "To keep the state where it is, set the effective XDG_STATE_HOME explicitly in the unit first "
            "(removing any EnvironmentFile, PassEnvironment, or indeterminate directive for it), then run "
            "`recursiond upgrade` again with XDG_STATE_HOME set to that folder. "
        )
    now = f"set to {paths.state_home}" if paths.chosen else "unset"
    start = (f"finish or stop active runs, run `systemctl --user disable --now {api.UNIT_NAME}` (if enabled), "
             "stop the daemon, run `recursiond uninstall`"
             if ours else
             f"finish or stop active runs, stop the daemon, remove {paths.unit}, which `recursiond install` did not write")
    return said + (f"{keep_sentence}"
                   f"To start in {paths.state} instead, {start}, move the state folder that unit "
                   f"names (with the ledger in it) to {paths.state}, where nothing may be yet, then "
                   "run `recursiond install` with "
                   f"XDG_STATE_HOME {now}: the ledger moves with the stores, since a key with no ledger is refused")


def _kept(paths: Owned, anchor: tuple[str, bool] | None, on_anchor_made) -> None:
    """At the end of a step that ended made: ``on_anchor_made`` for a key made now, which is kept."""

    if anchor is not None and anchor[1] and on_anchor_made is not None:
        on_anchor_made(paths.anchor_key)


def _any_created(made: tuple[tuple[str, str, bool], ...]) -> bool:
    for _, _, created in made:
        if created:
            return True
    return False


def _plan(action: str, changed: bool, paths: Owned, stores: tuple[tuple[str, str, bool], ...] = (),
          ledger: tuple[str, bool, str] | None = None, anchor: tuple[str, bool] | None = None,
          ground: tuple[str, ...] = ()) -> Plan:
    chosen = paths.chosen and action != "uninstall"
    return api.Plan(action=action, changed=changed or bool(anchor and anchor[1]), unit=paths.unit,
                    commands=api.plan_commands(action), stores=stores, ledger=ledger, state=paths.state if chosen else "",
                    left=api._default_stores_left(paths) if chosen else "", anchor=anchor, filesystem=ground)


def _default_stores_left(paths: Owned) -> str:
    """One plain sentence when the default's plugin-security folder holds a store while the person chose
    another place; "" otherwise. Nothing there is read, moved or removed: only whether a name is present."""

    folder = api.os.path.join(api.default_state_home(paths.home), api.STATE_FOLDER, api.STORE_FOLDER)
    if not api.os.path.lexists(folder):
        return ""
    names = (api.BREAKER_FILE, api.REVOCATION_FILE, api.LEDGER_FILE)
    found = [name for name in names if api.os.path.lexists(api.os.path.join(folder, name))]
    if not found:
        return ""
    return (f"{folder} holds {', '.join(found)} from the default state folder; they are left where they are "
            f"and not used, since XDG_STATE_HOME chose {paths.state_home}")


# The package exports a function named install. Resolve the module after defining
# its re-exports so either module can be imported first.
api = import_module(".install", __package__)
from ._install_exec import Ground, _Run
