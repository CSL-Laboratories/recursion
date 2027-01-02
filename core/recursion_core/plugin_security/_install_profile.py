"""Profile locking, checked filesystem access, and the on-disk snapshot format."""

from __future__ import annotations

from pathlib import Path

_MAX_LINKS = 40  # Linux's MAXSYMLINKS: the links one path lookup follows before ELOOP


def _lexists(path: Path) -> bool:
    """True if ``path`` is there, including a dangling symlink. ``Path.lexists`` is absent here."""
    return install.os.path.lexists(path)


def _lock(config: Path, wait: bool = True) -> int:
    """Exclusive lock on the profile. The caller closes the returned descriptor."""
    os = install.os
    config = install._require_config(config)  # the folder that was checked, with no link left on the way to it
    path = config / "plugin-install.lock"
    try:
        fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    except OSError as exc:
        if exc.errno == install.errno.ELOOP:
            raise install._link_refusal(path, "plugin_directory_untrusted") from None
        raise install.InstallRefused("plugin_directory_untrusted", detail=(
            f"The lock file {path} cannot be opened for writing ({exc.strerror or type(exc).__name__}). Make it "
            f"writable by its owner with: chmod 600 {install._shown(path)}; or remove it while no plugin "
            f"command runs; then run the command again."), show_detail=True) from None
    try:
        os.fchmod(fd, 0o600)
        flags = install.fcntl.LOCK_EX if wait else install.fcntl.LOCK_EX | install.fcntl.LOCK_NB
        install.fcntl.flock(fd, flags)
    except BlockingIOError:
        os.close(fd)
        raise install.InstallRefused("install_busy") from None
    except OSError as exc:
        os.close(fd)
        if exc.errno in (install.errno.EAGAIN, install.errno.EWOULDBLOCK):
            raise install.InstallRefused("install_busy") from None
        raise
    return fd


def _require_config(config: Path) -> Path:
    """Refuse a config folder that is not ours alone; else the folder checked, each link on the way followed."""
    # lstat first: a link, a non-directory, another owner or group or other write refuses, and nothing
    # is changed. Only a directory this call created gets its mode set.
    if not install._lexists(config):
        install._make_profile_dirs(config)
    install._require_owner_only_config(config)
    install._require_owned_dir(config)
    return install._require_directory_way(config)[0]


def _require_directory_way(path: Path, code: str = "plugin_directory_untrusted", *,
                           absent_ok=False) -> tuple[Path, tuple[str, ...]]:
    """Match daemon.plugins.plugin_directory_verdict without importing the daemon.

    Walk link targets and '..' as the kernel does. A writable sticky ancestor
    is trusted only when its next entry already exists and belongs to us; '..'
    names no such entry, so a writable folder it leaves is refused. A link must
    be root's or ours, and at most _MAX_LINKS are followed.
    Return the resolved existing directory and any safe missing components.
    """
    os = install.os

    def refuse(where, reason):
        raise install.InstallRefused(code, detail=f"{where}: {reason}", show_detail=True)

    def components(text):
        return [part for part in text.split("/") if part not in ("", ".")]

    try:
        text = os.fspath(path)
        if not text.startswith("/"):
            text = os.path.join(os.getcwd(), text)
        todo = components(text)
        way = [("/", os.lstat("/"))]
        links = set()
        while todo:
            name = todo.pop(0)
            folder, info = way[-1]
            if name == "..":
                if info.st_uid not in (0, os.geteuid()):
                    refuse(folder, "owned by another user")
                if info.st_mode & 0o022:
                    refuse(folder, "writable by group or world, and '..' leads out of it")
                if len(way) > 1:
                    way.pop()
                continue
            below = os.path.join(folder, name)
            try:
                entry = os.lstat(below)
            except FileNotFoundError:
                entry = None
            if info.st_uid not in (0, os.geteuid()):
                refuse(folder, "owned by another user")
            if info.st_mode & 0o022 and not (
                    info.st_mode & install.stat.S_ISVTX and entry is not None and entry.st_uid == os.geteuid()):
                refuse(folder, "writable by group or world without a trusted sticky entry")
            if entry is None:
                if absent_ok and ".." not in todo:
                    return install.Path(folder), (name, *todo)
                refuse(below, "no directory at that path")
            if todo and not install.stat.S_ISDIR(entry.st_mode) and not install.stat.S_ISLNK(entry.st_mode):
                if absent_ok:
                    raise NotADirectoryError(install.errno.ENOTDIR, os.strerror(install.errno.ENOTDIR), below)
                refuse(below, "no directory at that path")
            if not todo:
                install._require_owned_dir(install.Path(below), code)
                return install.Path(below), ()
            if install.stat.S_ISLNK(entry.st_mode):
                identity = (entry.st_dev, entry.st_ino)
                if identity in links:
                    refuse(below, "a loop of symbolic links")
                if entry.st_uid not in (0, os.geteuid()):
                    refuse(below, "a link another user owns")
                if len(links) >= _MAX_LINKS:
                    refuse(below, f"more than {_MAX_LINKS} symbolic links on the way")
                links.add(identity)
                target = os.readlink(below)
                if target.startswith("/"):
                    del way[1:]
                todo[:0] = components(target)
            else:
                way.append((below, entry))
        install._require_owned_dir(install.Path(way[-1][0]), code)
        return install.Path(way[-1][0]), ()
    except OSError as exc:
        if exc.errno not in (install.errno.ENOENT, install.errno.ELOOP):
            raise
        refuse(path, type(exc).__name__)


def _make_profile_dirs(path: Path, code: str = "plugin_directory_untrusted") -> None:
    """Create each missing component privately, leaving existing permissions alone."""
    directory, missing = install._require_directory_way(path, code, absent_ok=True)
    for name in missing:
        directory = directory / name
        install._make_dir(directory)
        install._require_directory_way(directory, code)
    install._require_directory_way(path, code)


def _require_owner_only_config(config: Path) -> None:
    """A config folder of this user that group or other users may write refuses with the one command that
    makes it owner-only. Its mode and its contents are left as they are: nothing here narrows it."""
    try:
        info = install.os.lstat(config)
    except OSError:
        return  # _require_owned_dir refuses it
    if install.stat.S_ISDIR(info.st_mode) and info.st_uid == install.os.geteuid() and info.st_mode & 0o022:
        raise install.InstallRefused("plugin_directory_untrusted", detail=(
            f"The folder {config} can be written by other users, and no plugin is installed or read from such a "
            f"folder. Make it owner-only with: chmod 700 {install._shown(config)}; then run the command again."),
            show_detail=True)


def _make_dir(path: Path) -> None:
    """Make ``path`` owner-only. A name that is already there is left as it is for the caller's check."""
    try:
        path.mkdir(mode=0o700)
    except FileExistsError:
        return
    install.os.chmod(path, 0o700)


def _load_snapshot(config: Path, removing: str | None = None) -> Snapshot:
    """The live ``plugins/`` tree: its install.json and its plugin folders.

    Once a generation is current, each live plugin folder must be the copy written into it. ``removing`` is
    the plugin a remove drops: its live entry is not read, the current generation's copy stands for it, and
    the publish keeps the entry aside whole when it is not that copy.
    """
    current = install._read_current(config)
    written = None
    generation = None
    if current is not None:
        path = config / "plugin-generations" / str(current)
        if not install._lexists(path):
            raise install.InstallRefused("generation_missing")
        generation = install._read_profile(path, missing_install_ok=False)
        written = generation.plugins
    live = config / "plugins"
    if not install._lexists(live):
        return install.Snapshot(pins={})
    if live.is_symlink():
        raise install._link_refusal(live, "plugin_directory_untrusted")
    snapshot = install._read_profile(live, missing_install_ok=True, written=written, removing=removing)
    if generation is not None and generation.disabled:
        # A disabled plugin's folder is out of plugins/ by design: the current generation holds it and the list.
        plugins = dict(snapshot.plugins)
        for plugin_id in sorted(generation.disabled):
            plugins.setdefault(plugin_id, generation.plugins[plugin_id])
        snapshot.plugins = plugins
        snapshot.disabled = generation.disabled
    if snapshot.pins is None:
        snapshot.pins = install._pins_from_grants(snapshot)
    return snapshot


def _way_out(path: Path, plugin_id: str | None = None) -> InstallRefused:
    """The refusal of a live plugin folder this module did not write, with the steps that end it."""
    if plugin_id is not None and plugin_id != path.name:
        detail = (f"The folder {path} holds the plugin {plugin_id}. Rename the folder to {plugin_id}, "
                  f"or move it out of the plugins directory; then run the command again.")
    else:
        detail = (f"The folder {path} is not a plugin this command installed. "
                  f"Move it out of the plugins directory; then run the command again.")
    return install.InstallRefused("plugin_directory_untrusted", detail=detail, show_detail=True)


def _link_refusal(path: Path, code: str) -> InstallRefused:
    """The refusal of a link met on a path the installer walks, with the steps that end it. ``code`` is unchanged."""
    refusal = install.InstallRefused(code, detail=(
        f"{path} is a link, and this command does not follow links. Move the "
        f"link out of {path.parent} and put the file or folder it stands for "
        f"in its place; then run the command again."), show_detail=True)
    refusal.link = True
    return refusal


def _named_way_out(path: Path) -> InstallRefused:
    """The refusal of a live folder whose name is not a plugin id: the id its manifest holds, if it holds one."""
    try:
        held = install.parse_manifest(install._read_file(path / "manifest.json", install._MAX_MANIFEST)).plugin_id
    except (install.InstallRefused, install.Refused, ValueError, UnicodeError, RecursionError):
        held = None
    return install._way_out(path, held if install._plugin_id_ok(held) else None)


def _read_profile(directory: Path, *, missing_install_ok: bool, written: dict | None = None,
                  removing: str | None = None) -> Snapshot:
    # missing_install_ok is True for the live plugins/ tree only. ``written`` holds the current
    # generation's plugins, against which each live folder is checked.
    install._require_owned_dir(directory, "generation_unreadable" if not missing_install_ok else "plugin_directory_untrusted")
    install_path = directory / "install.json"
    if not install._lexists(install_path):
        if not missing_install_ok:
            raise install.InstallRefused("generation_unreadable")
        parsed = install._empty_install()
    else:
        if install_path.is_symlink():
            raise install._link_refusal(install_path, "plugin_directory_untrusted")
        try:
            parsed = install._parse_install(install._read_file(install_path, install._MAX_INSTALL))
        except install.InstallRefused:
            raise
        except (OSError, ValueError, UnicodeError):
            raise install.InstallRefused("generation_unreadable" if not missing_install_ok else "install_unreadable") from None
    plugins = {}
    for name in sorted(install.os.listdir(directory)):
        if name == "install.json":
            continue
        path = directory / name
        if written is not None and name == removing and name in written:
            # The plugin a remove drops: its live entry, of any kind, is not opened here.
            plugins[name] = written[name]
            continue
        info = install.os.lstat(path)
        if install.stat.S_ISLNK(info.st_mode):
            if missing_install_ok:
                raise install._way_out(path)
            raise install._link_refusal(path, "plugin_directory_untrusted")
        if not install.stat.S_ISDIR(info.st_mode):
            continue
        if not install._plugin_id_ok(name):
            if missing_install_ok:
                raise install._named_way_out(path)
            raise install.InstallRefused("plugin_directory_untrusted")
        try:
            plugin = install._read_plugin(path, live=missing_install_ok)
        except install.InstallRefused as exc:
            # A folder no install wrote is moved out whole, also when a link inside it refused.
            if written is None or name in written or (exc.show_detail and not getattr(exc, "link", False)):
                raise
            raise install._way_out(path) from None
        if written is not None and plugin != written.get(name):
            raise install._changed_way_out(path, plugin, written.get(name))
        plugins[name] = plugin
    # The disabled-id list lives in a generation only; the live tree never holds it.
    disabled = frozenset() if missing_install_ok else install._read_disabled(directory, plugins, missing_install_ok=False)
    return install.Snapshot(
        parsed["trusted_keys"], parsed["grants"], parsed["hosts"], parsed["prefixes"],
        parsed["anchor"], parsed["labels"], plugins, parsed["developer_key_ids"], pins=parsed["pins"],
        pins_held=parsed["pins"] is not None, disabled=disabled)


def _disabled_list_path(directory: Path) -> Path | None:
    """The disabled-id list, if this generation has one.

    ``.disabled`` is not a plugin id. An older generation may name the same
    list ``disabled``. A directory of that name is a plugin, not the list.
    """
    modern = directory / ".disabled"
    if install._lexists(modern):
        return modern
    legacy = directory / "disabled"
    if not install._lexists(legacy):
        return None
    if install.stat.S_ISDIR(install.os.lstat(legacy).st_mode):
        return None
    return legacy


def _read_disabled(directory: Path, plugins: dict, *, missing_install_ok: bool) -> frozenset:
    """Read the generation's disabled-id list. A missing file means none are disabled."""
    path = install._disabled_list_path(directory)
    if path is None:
        return frozenset()
    raw = install._read_file(path, install._MAX_INSTALL)
    code = "install_unreadable" if missing_install_ok else "generation_unreadable"
    try:
        text = raw.decode("ascii")
    except UnicodeDecodeError:
        raise install.InstallRefused(code) from None
    if not text or not text.endswith("\n") or "\n\n" in text:
        raise install.InstallRefused(code)
    lines = text[:-1].split("\n")
    if lines != sorted(lines) or len(set(lines)) != len(lines):
        raise install.InstallRefused(code)
    for line in lines:
        if not install._plugin_id_ok(line) or line not in plugins:
            raise install.InstallRefused(code)
    return frozenset(lines)


def _changed_way_out(path: Path, plugin: StoredPlugin, mine: StoredPlugin | None) -> InstallRefused:
    """A live plugin folder that is not the copy written there. A manifest.sig added to an unsigned plugin's
    folder is named as what it is; anything else is a folder this command did not install."""
    if (mine is not None and mine.signature is None and plugin.signature is not None
            and (plugin.manifest, plugin.artifact) == (mine.manifest, mine.artifact)):
        return install.InstallRefused("plugin_directory_untrusted", detail=(
            f"The folder {path} holds a manifest.sig the plugin {path.name} was not installed with: it was "
            f"installed unsigned, and this command does not take a signature put in its folder. Move "
            f"{path / 'manifest.sig'} out of the folder; then run the command again."), show_detail=True)
    return install._way_out(path)


def _empty_install() -> dict:
    return {"trusted_keys": {}, "grants": {}, "hosts": (), "prefixes": (), "anchor": None, "labels": {},
            "developer_key_ids": {}, "pins": None}


def _read_plugin(directory: Path, *, live: bool = False) -> StoredPlugin:
    install._require_owned_dir(directory)
    manifest = install._read_file(directory / "manifest.json", install._MAX_MANIFEST)
    artifact = install._read_file(directory / "plugin.py", install._MAX_ARTIFACT)
    signature_path = directory / "manifest.sig"
    signature = None
    if install._lexists(signature_path):
        if signature_path.is_symlink():
            raise install._link_refusal(signature_path, "plugin_directory_untrusted")
        signature = install._read_file(signature_path, install._MAX_SIGNATURE)
    try:
        plugin_id, _ = install._profile_identity(manifest)
    except install.Refused as exc:
        raise install.InstallRefused("generation_unreadable", detail=exc.code) from None
    if plugin_id != directory.name:
        if live:
            raise install._way_out(directory, plugin_id)
        raise install.InstallRefused("generation_unreadable")
    return install.StoredPlugin(manifest, artifact, signature)


def _parse_install(raw: bytes) -> dict:
    """Accept the install file the daemon accepts, and nothing past those fields."""
    try:
        data = install.json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise install.InstallRefused("install_unreadable") from None
    if not isinstance(data, dict) or not install._INSTALL_KEYS.issuperset(data):
        raise install.InstallRefused("install_unreadable")
    keys = data.get("trusted_keys", {})
    if not isinstance(keys, dict) or not all(isinstance(key, str) and isinstance(value, str)
                                             and install._SHA256.fullmatch(value) is not None
                                             for key, value in keys.items()):
        raise install.InstallRefused("install_unreadable")
    listed = data.get("grants", [])
    if not isinstance(listed, list):
        raise install.InstallRefused("install_unreadable")
    grants = {}
    developer_key_ids = {}
    for item in listed:
        grant = install._parse_grant(item)
        if grant.plugin_id in grants:
            raise install.InstallRefused("install_unreadable")
        grants[grant.plugin_id] = grant
        if "developer_key_id" in item:
            developer_key_ids[grant.plugin_id] = item["developer_key_id"]
    reserved = data.get("reserved", {})
    hosts = reserved.get("hosts", []) if isinstance(reserved, dict) else None
    prefixes = reserved.get("credential_prefixes", []) if isinstance(reserved, dict) else None
    if (not isinstance(reserved, dict) or not reserved.keys() <= {"hosts", "credential_prefixes"}
            or not isinstance(hosts, list) or not isinstance(prefixes, list)
            or not all(isinstance(value, str) and value for values in (hosts, prefixes) for value in values)):
        raise install.InstallRefused("install_unreadable")
    anchor = data.get("authority_anchor")
    if not (anchor is None or isinstance(anchor, str)):
        raise install.InstallRefused("install_unreadable")
    labels = data.get("registry_labels", {})
    if not isinstance(labels, dict):
        raise install.InstallRefused("install_unreadable")
    for digest, label in labels.items():
        if (not isinstance(digest, str) or install._SHA256.fullmatch(digest) is None
                or not isinstance(label, str) or label not in install._LABELS):
            raise install.InstallRefused("install_unreadable")
    pins = install._parse_pins(data["pins"]) if "pins" in data else None
    return {"trusted_keys": keys, "grants": grants, "hosts": tuple(hosts), "prefixes": tuple(prefixes),
            "anchor": anchor, "labels": labels, "developer_key_ids": developer_key_ids, "pins": pins}


def _parse_pins(value: object) -> dict:
    """``pins``: by plugin id, the signing key id and the version, and nothing else."""
    if not isinstance(value, dict):
        raise install.InstallRefused("install_unreadable")
    pins = {}
    for plugin_id, pin in value.items():
        if not install._plugin_id_ok(plugin_id) or not isinstance(pin, dict) or pin.keys() != install._PIN_KEYS:
            raise install.InstallRefused("install_unreadable")
        signer, version = pin["signer_key_id"], pin["version"]
        if (not (isinstance(signer, str) and install._KEY_ID.fullmatch(signer) is not None)
                or not (isinstance(version, str) and 0 < len(version) <= 64)):
            raise install.InstallRefused("install_unreadable")
        pins[plugin_id] = {"signer_key_id": signer, "version": version}
    return pins


def _parse_grant(item: object) -> Grant:
    if (not isinstance(item, dict) or not install._GRANT_KEYS.issuperset(item)
            or "plugin_id" not in item or "artifact_sha256" not in item or "permissions" not in item):
        raise install.InstallRefused("install_unreadable")
    perms, signer = item["permissions"], item.get("signer_key_id")
    generation = item.get("order_after_revocation_generation")
    developer = item.get("developer_key_id")
    if (not isinstance(item["plugin_id"], str) or not isinstance(item["artifact_sha256"], str)
            or not isinstance(perms, list) or any(perm not in install.PERMISSIONS_V1 for perm in perms)
            or not (signer is None or (isinstance(signer, str) and install._KEY_ID.fullmatch(signer) is not None))
            or not (developer is None or (isinstance(developer, str) and install._KEY_ID.fullmatch(developer) is not None))
            or type(item.get("unsigned_order_acknowledged", False)) is not bool
            or not (item.get("order_after_revoked_key") is None or isinstance(item.get("order_after_revoked_key"), str))
            or not (generation is None or type(generation) is int)
            or not install._plugin_id_ok(item["plugin_id"])):
        raise install.InstallRefused("install_unreadable")
    return install.Grant(
        item["plugin_id"], item["artifact_sha256"], signer, tuple(perms),
        item.get("unsigned_order_acknowledged", False), item.get("order_after_revoked_key"), generation,
        developer_key_id=developer)


def _write_profile(directory: Path, snapshot: Snapshot) -> None:
    install_raw = install._dump_install(snapshot)
    if len(install_raw) > install._MAX_INSTALL:
        raise install.InstallRefused("plugin_file_too_large")
    disabled_raw = install._disabled_bytes(snapshot.disabled) if snapshot.disabled else None
    if disabled_raw is not None and len(disabled_raw) > install._MAX_INSTALL:
        raise install.InstallRefused("plugin_file_too_large")
    install._write_file(directory / "install.json", install_raw)
    for plugin_id in sorted(snapshot.plugins):
        if not install._plugin_id_ok(plugin_id):
            raise install.InstallRefused("plugin_directory_untrusted")
        plugin_dir = directory / plugin_id
        plugin_dir.mkdir(mode=0o700)
        install.os.chmod(plugin_dir, 0o700)
        plugin = snapshot.plugins[plugin_id]
        install._write_file(plugin_dir / "manifest.json", plugin.manifest)
        install._write_file(plugin_dir / "plugin.py", plugin.artifact)
        if plugin.signature is not None:
            install._write_file(plugin_dir / "manifest.sig", plugin.signature)
        install._sync_dir(plugin_dir)
    if disabled_raw is not None:
        install._write_file(directory / ".disabled", disabled_raw)
    install._sync_dir(directory)


def _disabled_bytes(disabled: frozenset) -> bytes:
    return "".join(f"{plugin_id}\n" for plugin_id in sorted(disabled)).encode("ascii")


def _dump_install(snapshot: Snapshot) -> bytes:
    payload = {
        "authority_anchor": snapshot.anchor,
        "grants": [install._grant_json(snapshot.grants[plugin_id], snapshot.developer_key_ids)
                   for plugin_id in sorted(snapshot.grants)],
        "registry_labels": snapshot.labels,
        "reserved": {"credential_prefixes": list(snapshot.prefixes), "hosts": list(snapshot.hosts)},
        "trusted_keys": snapshot.trusted_keys,
    }
    if snapshot.pins or snapshot.pins_held:
        # Written when a plugin is pinned or the file held the key: a file that never held a pin is the bytes it
        # was before pins existed, and one that did keeps the key, so no pin is derived again after the last unpin.
        payload["pins"] = {plugin_id: dict(snapshot.pins[plugin_id]) for plugin_id in sorted(snapshot.pins)}
    return (install.json.dumps(payload, indent=2, sort_keys=True) + "\n").encode("utf-8")


def _grant_json(grant: Grant, developer_key_ids: dict) -> dict:
    data = {
        "plugin_id": grant.plugin_id,
        "artifact_sha256": grant.artifact_sha256,
        "signer_key_id": grant.signer_key_id,
        "permissions": list(grant.permissions),
        "unsigned_order_acknowledged": bool(grant.unsigned_order_acknowledged),
        "order_after_revoked_key": grant.order_after_revoked_key,
        "order_after_revocation_generation": grant.order_after_revocation_generation,
    }
    if grant.developer_key_id is not None:
        data["developer_key_id"] = grant.developer_key_id
    elif grant.plugin_id in developer_key_ids:
        data["developer_key_id"] = developer_key_ids[grant.plugin_id]
    return data


def _write_file(path: Path, data: bytes) -> None:
    os = install.os
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        if data:
            written = os.write(fd, data)
            if written < len(data):
                view = memoryview(data)
                while written < len(view):
                    written += os.write(fd, view[written:])
        os.fchmod(fd, 0o600)
        os.fsync(fd)
    finally:
        os.close(fd)


def _sync_dir(path: Path) -> None:
    """Sync a directory, so the names written or renamed in it are on disk."""
    os = install.os
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _atomic_replace(directory: Path, name: str, data: bytes) -> None:
    temporary = directory / f".{name}.tmp"
    if install._lexists(temporary):
        install._remove_at(temporary)
    install._write_file(temporary, data)
    install.os.rename(temporary, directory / name)
    install._sync_dir(directory)


def _read_file(path: Path, limit: int) -> bytes:
    os = install.os
    try:
        # O_NONBLOCK: a FIFO opens at once and is refused below, so no command waits on one holding the lock.
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | getattr(os, "O_NONBLOCK", 0))
    except OSError as exc:
        if exc.errno == install.errno.ELOOP:
            raise install._link_refusal(path, "plugin_file_untrusted") from None
        raise install.InstallRefused("plugin_file_untrusted", detail=type(exc).__name__) from None
    try:
        info = os.fstat(fd)
        if not install.stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o022:
            raise install.InstallRefused("plugin_file_untrusted")
        if info.st_size > limit:
            raise install.InstallRefused("plugin_file_too_large")
        data = install._read_all(fd, limit)
    finally:
        os.close(fd)
    return data


def _read_all(fd: int, limit: int) -> bytes:
    # Most staged files fit in one small read. A short read still needs an
    # EOF probe, including at the limit in case the file grew after fstat.
    if limit < 0:
        raise install.InstallRefused("plugin_file_too_large")
    read = install.os.read
    request = min(1 << 16, limit + 1)
    first = read(fd, request)
    size = len(first)
    if not size:
        return first
    if size < request:
        extra = read(fd, 1)
        if not extra:
            return first
        chunks = [first, extra]
        size += len(extra)
    else:
        chunks = [first]
    while size <= limit:
        chunk = read(fd, min(1 << 20, limit + 1 - size))
        if not chunk:
            break
        chunks.append(chunk)
        size += len(chunk)
    if size > limit:
        raise install.InstallRefused("plugin_file_too_large")
    return b"".join(chunks)


def _require_owned_dir(path: Path, code: str = "plugin_directory_untrusted") -> None:
    try:
        info = install.os.lstat(path)
    except OSError:
        raise install.InstallRefused(code) from None
    if install.stat.S_ISLNK(info.st_mode):
        raise install._link_refusal(path, code)
    if not install.stat.S_ISDIR(info.st_mode):
        raise install.InstallRefused(code)
    if info.st_uid != install.os.geteuid() or info.st_mode & 0o022:
        raise install.InstallRefused(code)


def _owned_dir(path: Path) -> bool:
    try:
        install._require_owned_dir(path)
    except install.InstallRefused:
        return False
    return True


def _remove_at(path: Path) -> None:
    """Remove a file, a symlink or a directory. A symlink is unlinked, not followed."""
    info = install.os.lstat(path)
    if install.stat.S_ISLNK(info.st_mode) or not install.stat.S_ISDIR(info.st_mode):
        install.os.unlink(path)
        return
    for name in install.os.listdir(path):
        install._remove_at(path / name)
    install.os.rmdir(path)


from . import install
from .install import Grant, InstallRefused, Snapshot, StoredPlugin
