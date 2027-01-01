"""Manage installed generations and review releases held in quarantine."""

from __future__ import annotations

import os
from pathlib import Path


def list_plugins(config: os.PathLike | str, *, state: os.PathLike | str | None = None, wait: bool = True) -> dict:
    """Publish the current generation if a publish stopped early, then list what it holds."""
    install._require_platform()
    del state  # list does not open the revocation store and does not create one
    config_path = install.Path(config)
    fd = install._lock(config_path, wait=wait)
    try:
        install._finish_publish(config_path)
        result = {"command": "list", "plugins": install._rows(install._load_snapshot(config_path))}
        # Every kept place that holds entries is named, also one whose command stopped before its line.
        return install._with_notes(result, install._kept_lines(config_path))
    finally:
        install.os.close(fd)


def remove_plugin(config: os.PathLike | str, plugin_id: str, *, state: os.PathLike | str | None = None,
                  wait: bool = True, report_kept=None) -> dict:
    """Drop one plugin into a new generation. An unknown id writes nothing."""
    install._require_platform()
    del state
    config_path = install.Path(config)
    if not install._plugin_id_ok(plugin_id):
        raise install.InstallRefused("plugin_not_installed")
    fd = install._lock(config_path, wait=wait)
    try:
        install._finish_publish(config_path)
        snapshot = install._load_snapshot(config_path, removing=plugin_id)
        if plugin_id not in snapshot.plugins:
            raise install.InstallRefused("plugin_not_installed")
        plugins = dict(snapshot.plugins)
        del plugins[plugin_id]
        grants = dict(snapshot.grants)
        grants.pop(plugin_id, None)
        # The pin stays: a removed plugin installed again unsigned is refused the same way.
        kept = install.Snapshot(
            snapshot.trusted_keys, grants, snapshot.hosts, snapshot.prefixes, snapshot.anchor,
            install._labels_for(snapshot.labels, plugins), plugins, snapshot.developer_key_ids,
            pins=snapshot.pins, pins_held=snapshot.pins_held, disabled=snapshot.disabled - {plugin_id})
        notes = []
        generation = install._commit(config_path, kept, notes, report_kept, removing=plugin_id)
        result = {"command": "remove", "plugin_id": plugin_id, "generation": generation, "plugins": install._rows(kept)}
        return install._with_notes(result, notes)
    finally:
        install.os.close(fd)


def enable_plugin(config: os.PathLike | str, plugin_id: str, *, state: os.PathLike | str | None = None,
                  wait: bool = True, report_kept=None) -> dict:
    """Publish one installed plugin again. An unknown id writes nothing."""
    return install._set_disabled(config, plugin_id, disable=False, state=state, wait=wait, report_kept=report_kept)


def disable_plugin(config: os.PathLike | str, plugin_id: str, *, state: os.PathLike | str | None = None,
                   wait: bool = True, report_kept=None) -> dict:
    """Hide one installed plugin from ``plugins/``. The generation keeps its bytes."""
    return install._set_disabled(config, plugin_id, disable=True, state=state, wait=wait, report_kept=report_kept)


def rollback_generation(config: os.PathLike | str, *, state: os.PathLike | str | None = None,
                        wait: bool = True) -> dict:
    """Point ``current`` at the generation that was current when this one was written.

    The first generation, and a profile with no generation, refuse
    ``rollback_unavailable`` and write nothing. A missing parent directory
    refuses ``generation_missing`` before the pointer moves. The publish is the
    one every command makes: the live tree is proven against both generations
    before anything moves, and ``.publishing`` names both before the pointer is
    written, so if publishing raises after the pointer is written, the next list
    publishes that generation. A generation a rollback already left stays on
    disk and is not published again.
    """
    install._require_platform()
    del state
    config_path = install.Path(config)
    fd = install._lock(config_path, wait=wait)
    try:
        install._finish_publish(config_path)
        current = install._read_current(config_path)
        if current is None or current < 2:
            raise install.InstallRefused("rollback_unavailable")
        root = config_path / "plugin-generations"
        replaced = root / str(current)
        parent = install._read_parent(root, current)
        if parent is None or parent >= current:
            raise install.InstallRefused("generation_missing" if parent is None else "generation_unreadable")
        dest = root / str(parent)
        if not install._lexists(dest):
            raise install.InstallRefused("generation_missing")
        install._require_owned_dir(dest, "generation_missing")
        snapshot = install._read_profile(dest, missing_install_ok=False)
        sources = [dest, replaced]
        # Every live entry the swap would move, and the live install.json, are proven before anything moves.
        install._check_live(config_path)
        install._check_install_file(config_path, sources)
        install._check_publish(config_path, sources, set(snapshot.plugins))
        install._atomic_replace(root, install._PUBLISHING, f"{parent}\n{current}\n".encode("ascii"))
        install._write_pointer(root, parent)
        kept = install._copy_generation_to_live(config_path, parent, sources)
        install._clear_marker(root)
        install._refuse_kept(kept)
        return {"command": "rollback", "generation": parent, "plugins": install._rows(snapshot)}
    finally:
        install.os.close(fd)


def _set_disabled(config: os.PathLike | str, plugin_id: str, *, disable: bool,
                  state: os.PathLike | str | None, wait: bool, report_kept=None) -> dict:
    install._require_platform()
    del state
    config_path = install.Path(config)
    if not install._plugin_id_ok(plugin_id):
        raise install.InstallRefused("plugin_not_installed")
    fd = install._lock(config_path, wait=wait)
    try:
        install._finish_publish(config_path)
        snapshot = install._load_snapshot(config_path)
        if plugin_id not in snapshot.plugins:
            raise install.InstallRefused("plugin_not_installed")
        if disable:
            if plugin_id in snapshot.disabled:
                raise install.InstallRefused("plugin_already_disabled")
            disabled = snapshot.disabled | {plugin_id}
            command = "disable"
        else:
            if plugin_id not in snapshot.disabled:
                raise install.InstallRefused("plugin_not_disabled")
            disabled = snapshot.disabled - {plugin_id}
            command = "enable"
        # Everything else the live install.json holds is carried unchanged: keys, grants, pins.
        updated = install.dataclasses.replace(snapshot, disabled=disabled)
        notes = []
        generation = install._commit(config_path, updated, notes, report_kept)
        result = {"command": command, "plugin_id": plugin_id, "generation": generation, "plugins": install._rows(updated)}
        return install._with_notes(result, notes)
    finally:
        install.os.close(fd)


def unpin_plugin(config: os.PathLike | str, plugin_id: str, *, state: os.PathLike | str | None = None,
                 wait: bool = True, report_kept=None, confirm=None) -> dict:
    """Drop the pin and every grant of one plugin, after the user's typed yes, as a new generation.

    Nothing else changes: the plugin stays installed, as a local unsigned plugin. ``confirm`` is asked one
    question; any answer but ``yes``, or no ``confirm``, writes nothing.
    """
    install._require_platform()
    del state
    config_path = install.Path(config)
    if not install._plugin_id_ok(plugin_id):
        raise install.NothingChanged("no plugin of that id is pinned; nothing was written.")
    fd = install._lock(config_path, wait=wait)
    try:
        finished = install._finished_note(config_path, install._finish_publish(config_path))
        snapshot = install._load_snapshot(config_path)
        held = snapshot.pins.get(plugin_id)
        if held is None:
            if finished:
                raise install.NothingChanged(f"the plugin {plugin_id} is not pinned. {finished} Nothing else was written.")
            raise install.NothingChanged(f"the plugin {plugin_id} is not pinned; nothing was written.")
        key = held["signer_key_id"]
        question = " ".join([f"Unpin the plugin {plugin_id} from the key {key}?", *([finished] if finished else []),
                             f"This drops its pin and every grant of it, and it stays installed as a local unsigned "
                             f"plugin.", install._extras_note(config_path, snapshot), "Type yes to unpin it:"])
        if not install._confirmed(confirm, question):
            if finished:
                raise install.NothingChanged(
                    f"the plugin {plugin_id} stays pinned to the key {key}: the answer was not "
                    f"yes. {finished} Nothing else was written.")
            raise install.NothingChanged(
                f"the plugin {plugin_id} stays pinned to the key {key}: the answer was not yes, "
                f"and nothing was written.")
        pins = dict(snapshot.pins)
        del pins[plugin_id]
        grants = dict(snapshot.grants)
        grants.pop(plugin_id, None)
        updated = install.Snapshot(
            snapshot.trusted_keys, grants, snapshot.hosts, snapshot.prefixes, snapshot.anchor,
            snapshot.labels, snapshot.plugins, snapshot.developer_key_ids, pins=pins,
            pins_held=snapshot.pins_held, disabled=snapshot.disabled)
        notes = []
        generation = install._commit(config_path, updated, notes, report_kept)
        result = {"command": "unpin", "plugin_id": plugin_id, "generation": generation, "plugins": install._rows(updated)}
        return install._with_notes(result, notes)
    finally:
        install.os.close(fd)


def _shown(path) -> str:
    """``path`` as an absolute path, quoted for the shell, so a printed command runs as printed."""
    return install.shlex.quote(str(install.Path(path).absolute()))


def _confirmed(confirm, question: str) -> bool:
    """True only when ``confirm`` answers ``question`` with the typed word yes."""
    if confirm is None:
        return False
    answer = confirm(question)
    return type(answer) is str and answer.strip() == "yes"


def _command(config, *words: str, state=None) -> str:
    """The command ``python -m recursion_core.plugin_security plugin <words>`` for the profile ``config``: with
    ``--config`` and its absolute path unless ``config`` is the default profile, and ``--state`` and its absolute
    path when a non-default ``state`` folder is given."""
    from ._entrypoints import COMMAND, _config_dir, _state_dir  # the one rule for default profile folders

    line = " ".join([*COMMAND.split(), "plugin", *words])
    if install.Path(config).absolute() != _config_dir(None).absolute():
        line = f"{line} --config {install._shown(config)}"
    if state is not None and install.Path(state).absolute() != _state_dir(None).absolute():
        line = f"{line} --state {install._shown(state)}"
    return line


def quarantine_list(config: os.PathLike | str, *, state: os.PathLike | str | None = None,
                    wait: bool = True) -> dict:
    """Each held release: its plugin, version, place and what more it asks than the running release. A held
    release that does not read is a row marked ``damaged``, with no asks and the command that drops it."""
    install._require_platform()
    del state
    config_path = install.Path(config)
    fd = install._lock(config_path, wait=wait)
    try:
        install._finish_publish(config_path)
        snapshot = install._load_snapshot(config_path)
        rows = []
        quarantine = config_path / install._QUARANTINE
        if install._lexists(quarantine):
            install._require_owned_dir(quarantine)
            for plugin_id in sorted(install.os.listdir(quarantine)):
                folder = quarantine / plugin_id
                if not install._plugin_id_ok(plugin_id) or not install._owned_dir(folder):
                    continue
                for version in sorted(install.os.listdir(folder)):
                    held = folder / version
                    try:
                        manifest = install._held_manifest(held, plugin_id, install._read_held(held))
                    except install.InstallRefused:
                        if install._VERSION_DIR.fullmatch(version) is not None:
                            rows.append({"plugin_id": plugin_id, "version": version,
                                         "held_at": str(held), "asks": [], "damaged": True,
                                         "next": install._damaged(held, plugin_id)})
                        continue
                    running = snapshot.plugins.get(plugin_id)
                    previous = None if running is None else install.parse_manifest(running.manifest)
                    rows.append({"plugin_id": plugin_id, "version": version, "held_at": str(held),
                                 "asks": install._asks_for_more(previous, manifest)})
        return {"command": "quarantine list", "held": rows}
    finally:
        install.os.close(fd)


def quarantine_accept(config: os.PathLike | str, plugin_id: str, *, state: os.PathLike | str | None = None,
                      wait: bool = True, report_kept=None, confirm=None) -> dict:
    """Check the held release of ``plugin_id`` again and install it after the user's typed yes.

    The new grant holds what the release requests except ``order``. Any answer but ``yes``, or no
    ``confirm``, writes nothing. A release that no longer passes the checks refuses as an install would.
    """
    install._require_platform()
    config_path = install.Path(config)
    if not install._plugin_id_ok(plugin_id):
        raise install.NothingChanged(install._nothing_held(config_path, None))
    fd = install._lock(config_path, wait=wait)
    try:
        install._finish_publish(config_path)
        folder = install._held_folder(config_path, plugin_id, create=False)
        names = sorted(install.os.listdir(folder)) if folder is not None else []
        if not names:
            raise install.NothingChanged(install._nothing_held(config_path, plugin_id))
        if len(names) != 1 or install._VERSION_DIR.fullmatch(names[0]) is None:
            raise install.InstallRefused("plugin_directory_untrusted", detail=(
                f"The folder {folder} holds more than one release, or an entry this command did not write. Run: "
                f"{install._command(config_path, 'quarantine', 'drop', plugin_id)}; then install the release again."),
                show_detail=True)
        held = folder / names[0]
        files = install._read_held(held)
        manifest = install._held_manifest(held, plugin_id, files)
        label = files[install._HELD_LABEL].decode("ascii").strip()
        signature = files.get("manifest.sig")
        signature_text = install._decode_signature_raw(signature)
        snapshot = install._load_snapshot(config_path)
        trust_name, reason, grants, findings, signer = install._admit(
            snapshot, manifest, signature_text, files["plugin.py"], label, config_path, state)
        if refused := [item for item in findings if item.get("severity") == "refuse"]:
            raise install.InstallRefused(refused[0]["code"], [item["code"] for item in refused])
        if plugin_id in snapshot.pins and trust_name != "signed":
            raise install._update_refused(manifest, snapshot.pins[plugin_id]["signer_key_id"], reason, signature_text,
                                          config_path, install._trusted_ids(snapshot))
        granted = tuple(perm for perm in manifest.permissions if perm != "order")
        running = snapshot.plugins.get(plugin_id)
        asks = install._asks_for_more(None if running is None else install.parse_manifest(running.manifest), manifest)
        question = " ".join([f"Install the held release {manifest.version} of the plugin {plugin_id} and grant it: "
                             f"{', '.join(granted) or 'no permission'} (order is never granted this way)?", *asks,
                             "Type yes to install it:"])
        if not install._confirmed(confirm, question):
            raise install.NothingChanged(
                f"the release {manifest.version} of the plugin {plugin_id} stays held at {held}: "
                f"the answer was not yes, and nothing was written.")
        grants = dict(grants)
        grants[plugin_id] = install._grant_for_release(manifest, signer)
        pins = dict(snapshot.pins)
        pin = install._next_pin(snapshot, manifest, trust_name, signer, reason, signature_text, confirm, config_path, grants)
        if pin is not None:
            pins[plugin_id] = pin
        developer_key_ids = {key: value for key, value in snapshot.developer_key_ids.items() if key != plugin_id}
        plugins = dict(snapshot.plugins)
        plugins[plugin_id] = install.StoredPlugin(files["manifest.json"], files["plugin.py"], signature)
        labels = install._labels_for(snapshot.labels, plugins)
        labels[install.hashlib.sha256(files["manifest.json"]).hexdigest()] = label
        updated = install.Snapshot(
            dict(snapshot.trusted_keys), grants, snapshot.hosts, snapshot.prefixes, snapshot.anchor,
            labels, plugins, developer_key_ids, pins=pins, pins_held=snapshot.pins_held,
            disabled=snapshot.disabled - {plugin_id})
        notes = []
        generation = install._commit(config_path, updated, notes, report_kept)
        notes.extend(install._drop_held_copy(held, files))
        return install._with_notes({
            "command": "quarantine accept", "plugin_id": plugin_id, "version": manifest.version,
            "generation": generation, "trust": trust_name, "granted": list(granted),
            "order": "not granted", "plugins": install._rows(updated)}, notes)
    finally:
        install.os.close(fd)


def quarantine_drop(config: os.PathLike | str, plugin_id: str, *, state: os.PathLike | str | None = None,
                    wait: bool = True) -> dict:
    """Move the held release of ``plugin_id`` into a kept place and name it. Nothing is deleted."""
    install._require_platform()
    del state
    config_path = install.Path(config)
    if not install._plugin_id_ok(plugin_id):
        raise install.NothingChanged(install._nothing_held(config_path, None))
    fd = install._lock(config_path, wait=wait)
    try:
        folder = install._held_folder(config_path, plugin_id, create=False)
        names = sorted(install.os.listdir(folder)) if folder is not None else []
        if not names:
            raise install.NothingChanged(install._nothing_held(config_path, plugin_id))
        return install._with_notes({"command": "quarantine drop", "plugin_id": plugin_id},
                                   install._set_aside(config_path, plugin_id, folder, names))
    finally:
        install.os.close(fd)


def _nothing_held(config: Path, plugin_id: str | None) -> str:
    which = "of that id" if plugin_id is None else f"of the plugin {plugin_id}"
    return (f"no release {which} is held in quarantine; nothing was written. To see what is held run: "
            f"{install._command(config, 'quarantine', 'list')}")


def _held_folder(config: Path, plugin_id: str, *, create: bool) -> Path | None:
    """``plugin-quarantine/<plugin_id>``, owner-only; made when ``create``, else None when it is not there."""
    quarantine = config / install._QUARANTINE
    if not install._lexists(quarantine):
        if not create:
            return None
        install._make_dir(quarantine)
        install._sync_dir(config)
    install._require_owned_dir(quarantine)
    folder = quarantine / plugin_id
    if not install._lexists(folder):
        if not create:
            return None
        install._make_dir(folder)
        install._sync_dir(quarantine)
    install._require_owned_dir(folder)
    return folder


def _read_held(held: Path) -> dict:
    """The files of a held release, read with the checks of a generation. Anything else there refuses."""
    install._require_owned_dir(held)
    names = set(install.os.listdir(held))
    if not names <= set(install._HELD_LIMITS) or not {"manifest.json", "plugin.py", install._HELD_LABEL} <= names:
        raise install.InstallRefused("plugin_directory_untrusted", detail=(
            f"The folder {held} is not a release this command held. Run: "
            f"{install._command(held.parents[2], 'quarantine', 'drop', held.parent.name)}; then install the release again."),
            show_detail=True)
    return {name: install._read_file(held / name, install._HELD_LIMITS[name]) for name in sorted(names)}


def _held_manifest(held: Path, plugin_id: str, files: dict):
    """The held release's manifest, when it is the one its place names and its label is one a release has."""
    try:
        manifest = install.parse_manifest(files["manifest.json"])
        label = files[install._HELD_LABEL].decode("ascii").strip()
    except (install.Refused, UnicodeDecodeError):
        raise install.InstallRefused("generation_unreadable", detail=install._damaged(held, plugin_id),
                                     show_detail=True) from None
    if (manifest.plugin_id != plugin_id or manifest.version != held.name or label not in install._LABELS
            or install.hashlib.sha256(files["plugin.py"]).hexdigest() != manifest.artifact_sha256):
        raise install.InstallRefused("generation_unreadable", detail=install._damaged(held, plugin_id), show_detail=True)
    return manifest


def _damaged(held: Path, plugin_id: str) -> str:
    """The way out for a held release whose files do not read as the release its place names."""
    return (f"The release held at {held} does not read as the release {held.name} of the plugin {plugin_id} "
            f"that this command held, so it cannot be accepted. Run: "
            f"{install._command(held.parents[2], 'quarantine', 'drop', plugin_id)}")


def _set_aside(config: Path, plugin_id: str, folder: Path, names: list) -> list:
    """Move each entry of ``folder`` into ``plugin-generations/.kept-<n>/<plugin_id>``. One line for each."""
    root = config / "plugin-generations"
    if not install._lexists(root):
        install._make_dir(root)
        install._sync_dir(config)
    install._require_owned_dir(root)
    place = install._kept_place(root, install._next_number(root, install._read_current(config)))
    place.mkdir(mode=0o700)
    install.os.chmod(place, 0o700)
    kept = place / plugin_id
    kept.mkdir(mode=0o700)
    install.os.chmod(kept, 0o700)
    lines = []
    try:
        for name in names:
            release = (install._VERSION_DIR.fullmatch(name) is not None
                       and install.stat.S_ISDIR(install.os.lstat(folder / name).st_mode))
            install.os.rename(folder / name, kept / name)
            if release:
                lines.append(f"The held release {name} of the plugin {plugin_id} is kept at {kept / name}; nothing "
                             f"was deleted.")
            else:
                lines.append(f"The entry {folder / name} held for the plugin {plugin_id} is kept at {kept / name}; "
                             f"nothing was deleted.")
    except OSError as exc:
        install._carry(exc, lines)
        raise
    install._sync_dir(kept)
    install._sync_dir(folder)
    install._sync_dir(place)
    install._sync_dir(root)
    return lines


def _drop_held_copy(held: Path, files: dict) -> list:
    """After the new generation holds the release: remove its held copy when it is still the one read."""
    try:
        same = install._read_held(held) == files
    except install.InstallRefused:
        same = False
    if not same:
        return [f"The folder {held} changed while this command ran and was left in place."]
    install._remove_at(held)
    install._sync_dir(held.parent)
    return []


def _with_notes(result: dict, notes: list) -> dict:
    """``kept``: one line for each plugin whose extra entries the command kept aside (for ``list``: each kept
    place that holds entries). Absent when none."""
    if notes:
        result["kept"] = list(notes)
    return result


def _labels_for(previous: dict, plugins: dict) -> dict:
    digests = {install.hashlib.sha256(plugin.manifest).hexdigest() for plugin in plugins.values()}
    return {digest: label for digest, label in previous.items() if digest in digests and label in install._LABELS}


def _rows(snapshot: Snapshot) -> list[dict]:
    rows = []
    for plugin in snapshot.plugins.values():
        plugin_id, version = install._profile_identity(plugin.manifest)
        digest = install.hashlib.sha256(plugin.manifest).hexdigest()
        row = {
            "plugin_id": plugin_id,
            "version": version,
            "registry_label": snapshot.labels.get(digest, "unlisted"),
        }
        if plugin_id in snapshot.disabled:
            row["enabled"] = False
        rows.append(row)
    rows.sort(key=lambda row: row["plugin_id"])
    return rows


from . import install
from .install import Snapshot
