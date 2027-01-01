"""Read-only plugin, signing backend and plugin-security store probes.

Look up shared functions and settings on doctor at call time so its probe
overrides also apply to nested checks.
"""

from __future__ import annotations

_STORE_DIR = "plugin-security"
_LEDGER_FILE = "ledger.sqlite3"
_BREAKER_FILE = "breaker.sqlite3"
_TRUST_CODES = frozenset({
    "signature_valid_trusted_key",
    "signature_invalid",
    "signer_not_on_trusted_list",
    "signer_key_revoked",
    "signer_key_id_collision",
})
_FOLDER_STEP = "run `chmod go-w` on the plugin config folder"
_FILE_STEP = "the plugin file must be this user's regular file and not writable by group or world"
_STORE_STEP = "restore the revocation store; a missing store after install refuses every plugin"
_STORE_BUSY_STEP = "retry `recursiond doctor`; the revocation store changed while reading"
_VERIFY_STEP = "install the signature backend named in plugin_security/README.md"


def _store_step(code: str) -> str:
    from . import doctor

    return doctor._STORE_BUSY_STEP if code == "revocation_store_busy" else doctor._STORE_STEP


def _state_store_dir():
    from . import doctor

    raw = doctor.os.environ.get("XDG_STATE_HOME") or ""
    if raw:
        if not doctor.os.path.isabs(raw):
            return None
        base = raw
    else:
        base = str(doctor.Path.home() / ".local" / "state")
    return doctor.os.path.join(base, "recursion", doctor._STORE_DIR)


def _probe_store(filename: str, magic: str):
    from . import doctor

    folder = doctor._state_store_dir()
    if folder is None:
        return doctor._body("unknown", "XDG_STATE_HOME is not an absolute path")
    path = doctor.os.path.join(folder, filename)
    if (doctor._denied(folder) or doctor._denied(path)
            or any(doctor._denied(path + side) for side in ("-wal", "-shm", "-journal"))):
        return doctor._body("unknown", "the store is not read: its path is a sign-in path")
    from recursion_core.plugin_security.errors import Refused
    from recursion_core.plugin_security.stores import check_store
    try:
        check_store(path, magic)
    except Refused as exc:
        step = "the installer creates this store; run `recursiond install`"
        if filename == doctor._LEDGER_FILE and exc.code == "ledger_missing":
            from recursion_core.plugin_security.signing import backend_available, unavailable_reason

            if not backend_available():
                other = unavailable_reason()
                step = (
                    'install cryptography into the Python that runs recursiond '
                    '(`python3 -m pip install "cryptography>=50.0.2"`), '
                    "then run `recursiond install`"
                    if other is None
                    else "check crypto.verifier_backend in settings.toml, then run `recursiond install`"
                )
        return doctor._body("fail", f"{exc.code}: {exc.detail}", step)
    except Exception as exc:
        return doctor._body("unknown", f"{type(exc).__name__}: {exc}")
    return doctor._body("ok", path)


def _probe_ledger():
    from recursion_core.plugin_security.stores import LEDGER_MAGIC
    from . import doctor

    return doctor._probe_store(doctor._LEDGER_FILE, LEDGER_MAGIC)


def _probe_breaker():
    from recursion_core.plugin_security.stores import BREAKER_MAGIC
    from . import doctor

    return doctor._probe_store(doctor._BREAKER_FILE, BREAKER_MAGIC)


def _config_root():
    from . import doctor

    raw = doctor.os.environ.get("XDG_CONFIG_HOME") or ""
    if raw:
        if not doctor.os.path.isabs(raw):
            return None
        return raw
    try:
        base = str(doctor.Path.home() / ".config")
    except (OSError, RuntimeError):
        return None
    if not doctor.os.path.isabs(base):
        return None
    return base


def _child_names(folder):
    """Directory and link names in ``folder``, or None when the folder cannot be listed.

    Symlinks are names only. Their targets are not opened.
    """

    from . import doctor

    names = []
    try:
        with doctor.os.scandir(folder) as scan:
            for entry in scan:
                try:
                    directory = entry.is_dir(follow_symlinks=False)
                    link = entry.is_symlink()
                except OSError:
                    continue
                if directory or link:
                    names.append(entry.name)
    except OSError:
        return None
    names.sort()
    return names


def _folder_status():
    """The plugin config folder: absent, ok, bad (untrusted) or unknown.

    Returns ``(kind, path, detail, step, names)``. ``names`` is the plugin directory
    names when the folder itself could be listed, and None when it could not.
    """

    from . import doctor

    root = doctor._config_root()
    if root is None:
        return "unknown", None, "the plugin config folder could not be named", None, None
    folder = doctor.os.path.join(root, "recursion", "plugins")
    if doctor._denied(folder):
        return "unknown", folder, "the plugin config folder is not read", None, None
    try:
        info = doctor.os.lstat(folder)
    except FileNotFoundError:
        return "absent", folder, "no plugin config folder; no plugin is installed", None, None
    except OSError as exc:
        return "unknown", folder, f"{type(exc).__name__}: {exc}", None, None
    if doctor.stat.S_ISLNK(info.st_mode):
        return ("bad", folder, "plugin_directory_untrusted: the plugin config folder is a symlink",
                doctor._FOLDER_STEP, None)
    if not doctor.stat.S_ISDIR(info.st_mode):
        return ("bad", folder, "plugin_directory_untrusted: the plugin config folder is not a directory",
                doctor._FOLDER_STEP, None)
    names = doctor._child_names(folder)
    if hasattr(doctor.os, "geteuid") and info.st_uid != doctor.os.geteuid():
        return ("bad", folder, "plugin_directory_untrusted: the plugin config folder is owned by another user",
                doctor._FOLDER_STEP, names)
    if info.st_mode & (doctor.stat.S_IWGRP | doctor.stat.S_IWOTH):
        return ("bad", folder,
                "plugin_directory_untrusted: the plugin config folder is writable by group or world",
                doctor._FOLDER_STEP, names)
    if names is None:
        return "unknown", folder, "the plugin config folder could not be listed", None, None
    return "ok", folder, folder, None, names


_REVOCATION_FILE = "revoked.sqlite3"
# The same suffixes ``stores._SIDE_FILES`` checks beside a store. A leftover one is
# evidence the revocation file itself existed. ``breaker.sqlite3`` is not.
_REVOCATION_SIDES = ("-wal", "-shm", "-journal")


def _revocation_side_status(folder):
    """``("present", None)``, ``("absent", None)`` or ``("unknown", detail)`` for the side files.

    ``os.lstat`` and not ``os.path.lexists``: only ``FileNotFoundError`` is absent. Any other
    error leaves the side file unread, which is not the same as no side file.
    """

    from . import doctor

    for suffix in doctor._REVOCATION_SIDES:
        side = doctor.os.path.join(folder, doctor._REVOCATION_FILE + suffix)
        try:
            doctor.os.lstat(side)
        except FileNotFoundError:
            continue
        except OSError as exc:
            return "unknown", f"{type(exc).__name__}: {exc}"
        return "present", None
    return "absent", None


def _store_refusal(path):
    """Any typed refusal from a read-only open of the revocation store, or None.

    Read-only snapshot validation. Propagates ``revocation_store_legacy``,
    ``revocation_store_invalid``, ``revocation_store_missing``, and any other
    ``Refused`` error. This never migrates, never creates, and never writes to
    the live store directory.
    """

    from recursion_core.plugin_security.errors import Refused
    from recursion_core.plugin_security.manifest import TrustStore

    try:
        trust = TrustStore({}, revocation_store=path, read_only=True)
    except Refused as exc:
        return exc
    trust.close()
    return None


def _revocation():
    """``(path or None, kind, detail, step)`` for the revocation store.

    ``kind`` is ``ok``, ``absent``, ``unknown`` or ``fail``. ``path`` is set only for
    ``ok``. ``fail`` means every installed plugin is reported refused: the directory is
    a symlink or not a directory, a side file shows the revocation file is gone,
    ``check_store`` refused it, or a read-only snapshot open refused it (such as
    ``revocation_store_legacy`` or ``revocation_store_invalid``). ``absent`` means the
    store is confirmed not there yet: the directory, or the file in a directory that
    could be searched, is not there and no side file of it is. ``unknown`` means the
    store could not be inspected: a denied or relative ``XDG_STATE_HOME``, a denied store
    file or side file of it (``_REVOCATION_SIDES``, a hard link to a sign-in file among
    them), a directory that cannot be searched, or an unexpected error while checking it.
    An uninspectable store is never taken as an empty one. The doctor does not create a
    store and does not migrate one.
    """

    from . import doctor

    folder = doctor._state_store_dir()
    if folder is None:
        return None, "unknown", "XDG_STATE_HOME is not an absolute path", None
    path = doctor.os.path.join(folder, doctor._REVOCATION_FILE)
    # The side files are checked before any lstat, check_store or snapshot open: a read-only
    # snapshot copies them, so a denied one is never opened through the store.
    sides = tuple(path + suffix for suffix in doctor._REVOCATION_SIDES)
    if doctor._denied(folder) or doctor._denied(path) or any(doctor._denied(side) for side in sides):
        return None, "unknown", "the revocation store is not read", None
    try:
        info = doctor.os.lstat(folder)
    except FileNotFoundError:
        return None, "absent", "revocation store is not there yet", None
    except OSError as exc:
        return None, "unknown", f"{type(exc).__name__}: {exc}", None
    if doctor.stat.S_ISLNK(info.st_mode):
        return (None, "fail",
                "revocation_store_untrusted: plugin-security is a symlink",
                doctor._STORE_STEP)
    if not doctor.stat.S_ISDIR(info.st_mode):
        return (None, "fail",
                "revocation_store_untrusted: plugin-security is not a folder",
                doctor._STORE_STEP)
    try:
        doctor.os.lstat(path)
    except FileNotFoundError:
        side, side_detail = doctor._revocation_side_status(folder)
        if side == "present":
            return (None, "fail",
                    "revocation_store_missing: revoked.sqlite3 is gone and a side file of it remains",
                    doctor._STORE_STEP)
        if side == "unknown":
            return None, "unknown", side_detail, None
        return None, "absent", "revocation store is not there yet", None
    except OSError as exc:
        return None, "unknown", f"{type(exc).__name__}: {exc}", None
    from recursion_core.plugin_security.errors import Refused
    from recursion_core.plugin_security.stores import REVOCATION_MAGIC, check_store

    try:
        check_store(path, REVOCATION_MAGIC)
        refusal = doctor._store_refusal(path)
    except Refused as exc:
        detail = exc.code if not exc.detail else f"{exc.code}: {exc.detail}"
        return None, "fail", detail, doctor._store_step(exc.code)
    except Exception as exc:
        return None, "unknown", f"{type(exc).__name__}: {exc}", None
    if refusal is not None:
        detail = refusal.code if not refusal.detail else f"{refusal.code}: {refusal.detail}"
        return None, "fail", detail, doctor._store_step(refusal.code)
    return path, "ok", path, None


def _refused_rows(names, text, step):
    from . import doctor

    if not names:
        return [doctor._body("fail", text, step, None)]
    return [doctor._body("fail", text, step, name) for name in names]


def _unknown_rows(names, text, step):
    from . import doctor

    if not names:
        return [doctor._body("unknown", text, step, None)]
    return [doctor._body("unknown", text, step, name) for name in names]


_PLUGIN_ENVELOPE_FILES = ("manifest.json", "plugin.py", "manifest.sig")


def _contains_denied_file(source):
    """True when ``source`` or any item inside it is denied (including hard links).

    Does not follow symlinks and opens no files.
    """

    from . import doctor

    if doctor._denied(source):
        return True
    for name in doctor._PLUGIN_ENVELOPE_FILES:
        if doctor._denied(doctor.os.path.join(source, name)):
            return True
    for dirpath, dirnames, filenames in doctor.os.walk(source, followlinks=False):
        for item in dirnames:
            if doctor._denied(doctor.os.path.join(dirpath, item)):
                return True
        for item in filenames:
            if doctor._denied(doctor.os.path.join(dirpath, item)):
                return True
    return False


def _peek_plugin(source, plugins, parse_manifest, refused):
    """Plugin id and version from the manifest bytes, or the directory name. No code runs."""

    from . import doctor

    name = doctor.os.path.basename(source)
    try:
        if doctor._denied(source) or doctor._denied(doctor.os.path.join(source, "manifest.json")):
            return name, "unknown"
        if plugins.plugin_directory_verdict(source) is not None:
            return name, "unknown"
        raw = plugins._read_owned(doctor.Path(source) / "manifest.json", plugins.MAX_MANIFEST_BYTES)
        parsed = parse_manifest(raw)
    except (OSError, refused, plugins.PluginRefused, ValueError, TypeError):
        return name, "unknown"
    return parsed.plugin_id, parsed.version


def _one_plugin(loader, source, plugins, parse_manifest, refused, key_id, labels):
    from . import doctor

    name = doctor.os.path.basename(source)
    directory = None
    try:
        refusal = plugins.plugin_directory_verdict(source)
        if refusal is not None:
            raise refusal
        if doctor._denied(source):
            return doctor._body("unknown", "the plugin directory is not read", None, name)
        if doctor._contains_denied_file(source):
            return doctor._body("unknown", "a plugin file is not read", None, name)
        directory = plugins._read_owned(doctor.Path(source), plugins.OPEN_DIRECTORY)
        if doctor._denied(doctor.os.path.join(source, "manifest.json")):
            return doctor._body("unknown", "a plugin file is not read", None, name)
        manifest = plugins._read_owned(
            doctor.Path(source) / "manifest.json", plugins.MAX_MANIFEST_BYTES, within=directory,
        )
        if doctor._denied(doctor.os.path.join(source, "plugin.py")):
            return doctor._body("unknown", "a plugin file is not read", None, name)
        artifact = plugins._read_owned(
            doctor.Path(source) / "plugin.py", plugins.MAX_ARTIFACT_BYTES, missing_ok=True, within=directory,
        )
        if doctor._denied(doctor.os.path.join(source, "manifest.sig")):
            return doctor._body("unknown", "a plugin file is not read", None, name)
        signature = plugins._read_owned(doctor.Path(source) / "manifest.sig", 4096, missing_ok=True, within=directory)
        signature = None if signature is None else signature.decode("ascii", "replace").strip()
        registry_label = labels.get(doctor.hashlib.sha256(manifest).hexdigest())
        findings = loader.doctor(manifest, signature, artifact, registry_label, package_dir=directory.fd)
    except plugins.PluginRefused as exc:
        step = doctor._FOLDER_STEP if exc.code == "plugin_directory_untrusted" else doctor._FILE_STEP
        detail = exc.code if not exc.detail else f"{exc.code}: {exc.detail}"
        return doctor._body("fail", f"refused: {detail}", step, name)
    finally:
        if directory is not None:
            directory.close()
    version = "unknown"
    plugin_id = name
    developer_key = None
    try:
        parsed = parse_manifest(manifest)
    except refused:
        parsed = None
    else:
        version = parsed.version
        plugin_id = parsed.plugin_id
        developer_key = parsed.developer_key
    trust = "unknown"
    label = "unlisted"
    codes = []
    refused_code = ""
    warned = False
    for finding in findings:
        if type(finding) is not dict:
            continue
        code = finding.get("code")
        if type(code) is str:
            codes.append(code)
        severity = finding.get("severity")
        if severity == "refuse" and type(code) is str:
            refused_code = code
        elif severity == "warn":
            warned = True
        if code == "registry_label":
            shown = finding.get("detail")
            if type(shown) is str and shown:
                label = shown.split(" ", 1)[0]
        if code in doctor._TRUST_CODES:
            shown = finding.get("detail")
            if type(shown) is str and shown:
                trust = shown
    key = "none"
    if trust == "signed" and type(developer_key) is str:
        try:
            key = key_id(developer_key)
        except refused:
            key = "none"
    state = "fail" if refused_code else "warn" if warned else "ok"
    detail = f"version {version}; trust {trust}; key_id {key}; label {label}; checks {','.join(codes)}"
    step = None
    if refused_code:
        detail = f"refused: {refused_code}; {detail}"
        step = "the loader's checks refused this plugin; no plugin code ran"
    return doctor._body(state, doctor._one_line(detail, 500), step, plugin_id)


def _probe_crypto_backend():
    from recursion_core.plugin_security.signing import backend_available, unavailable_reason
    from . import doctor

    if backend_available():
        return doctor._body("ok", "signature backend available (cryptography)")
    other = unavailable_reason()
    if other is None:
        return doctor._body(
            "fail",
            "signature_backend_unavailable: cryptography package is not installed",
            'install cryptography into the Python that runs recursiond: '
            '`python3 -m pip install "cryptography>=50.0.2"`',
        )
    return doctor._body(
        "fail",
        f"signature_backend_unavailable: {other}; see crypto.verifier_backend",
        "check crypto.verifier_backend in settings.toml",
    )


def _probe_plugin_config():
    from . import doctor

    kind, _path, detail, step, _names = doctor._folder_status()
    if kind in ("absent", "ok"):
        return doctor._body("ok", detail)
    if kind == "bad":
        return doctor._body("fail", detail, step)
    return doctor._body("unknown", detail, step)


def _probe_revocation():
    from . import doctor

    _path, kind, detail, step = doctor._revocation()
    # A store confirmed not there yet is reported unknown, as before.
    state = "unknown" if kind == "absent" else kind
    return doctor._body(state, detail, step)


def _probe_plugins():
    """One row per installed plugin. Reads manifests and calls ``PluginLoader.doctor``.

    Plugin code is not run. An untrusted config folder, or a revocation store that does
    not pass, reports every plugin refused and does not read the plugin files. A
    revocation store that cannot be inspected reports every plugin's trust unknown: no
    plugin is classified against an empty revoked set unless the store is confirmed not
    there yet. The revocation store is opened read-only.
    """

    from . import doctor

    kind, folder, detail, step, names = doctor._folder_status()
    if kind in ("absent", "unknown"):
        return []
    if kind == "bad":
        return doctor._refused_rows(names, f"refused: {detail}", step)
    if not names:
        return []
    import recursion_core.daemon.plugins as plugins
    from recursion_core.plugin_security import CoreHealth, PluginLoader, Refused, TrustStore, parse_manifest
    from recursion_core.plugin_security.signing import backend_available, key_id, unavailable_reason

    rev_path, rev_kind, rev_detail, rev_step = doctor._revocation()
    if rev_kind == "fail":
        return doctor._refused_rows(names, f"refused: {rev_detail}", rev_step)
    sources = [doctor.os.path.join(folder, name) for name in names]
    if not backend_available():
        other = unavailable_reason()
        why = plugins.CRYPTOGRAPHY_MISSING if other is None else f"{other}; see crypto.verifier_backend"
        rows = []
        for source in sources:
            plugin_id, version = doctor._peek_plugin(source, plugins, parse_manifest, Refused)
            rows.append(doctor._body(
                "fail",
                "refused: plugin_verification_unavailable: "
                f"{why}; version {version}",
                doctor._VERIFY_STEP if other is None else "check crypto.verifier_backend in settings.toml",
                plugin_id,
            ))
        return rows
    if doctor._denied(doctor.os.path.join(folder, "install.json")):
        return doctor._unknown_rows(names, "the install configuration is not read", None)
    try:
        install = plugins.read_install(folder)
    except plugins.PluginRefused as exc:
        shown = exc.code if not exc.detail else f"{exc.code}: {exc.detail}"
        return doctor._refused_rows(names, f"refused: {shown}", doctor._FILE_STEP)
    if rev_kind not in ("ok", "absent") or (rev_kind == "ok" and rev_path is None):
        return doctor._unknown_rows(names, doctor._one_line(f"trust unknown: {rev_detail}", 500), rev_step)
    try:
        trust = TrustStore(install["trusted_keys"], revocation_store=rev_path, read_only=True)
    except Refused as exc:
        shown = exc.code if not exc.detail else f"{exc.code}: {exc.detail}"
        return doctor._refused_rows(names, f"refused: {shown}", doctor._store_step(exc.code))
    labels = install["registry_labels"]
    loader = PluginLoader(trust, install["grants"], install["reserved"], CoreHealth())
    try:
        rows = []
        for source in sources:
            try:
                rows.append(doctor._one_plugin(loader, source, plugins, parse_manifest, Refused, key_id, labels))
            except Exception as exc:
                name = doctor.os.path.basename(source)
                rows.append(doctor._body("unknown", f"{type(exc).__name__}: {exc}", None, name))
        return rows
    finally:
        trust.close()
