"""A generation is one complete copy of the profile the daemon already reads.
Generations live beside ``plugins/``, never inside it: the daemon treats every
directory there as a plugin, including a dot directory.

    <config>/plugin-generations/<n>/install.json
    <config>/plugin-generations/<n>/.disabled
    <config>/plugin-generations/<n>/<plugin_id>/{manifest.json,plugin.py,manifest.sig?}
    <config>/plugin-generations/current
    <config>/plugin-generations/.parent-<n>

``current`` is an ASCII integer and a newline, matching ``^[1-9][0-9]*\\n$``.
It is written only after generation ``n`` is complete. The live ``plugins/``
tree is published after that. ``plugin-generations/.publishing`` names, in the
same form, the generation a command publishes, and on a second line the
generation ``current`` named before it, when there was one. It is written and
synced before that generation is renamed into place, so before any live folder
changes, and removed once the live tree holds it whole. The next list, install,
remove, enable, disable or rollback finishes that publish when ``.publishing`` names ``current``, and
drops ``.publishing`` when it does not. A ``.publishing`` that is not in that
form refuses with the steps that end the refusal.

No publish, and no finish of a stopped one, removes a live entry it has not
proven is its own: every live entry the swap would move (a folder, a file, a
link or anything else under a name the generation writes, and every folder and
link) must be a whole copy, file for file and byte for byte, of the entry of
that name in one of the two generations the record names. One that is not
refuses ``plugin_directory_untrusted`` with the steps that end the refusal, and
nothing is moved or deleted. A plugin folder that holds anything its generation
does not hold is not a whole copy, with one exception when no stopped publish is
being finished: a folder of a plugin the current generation holds, whose own
files are each that generation's copy byte for byte. Its other entries are moved
into ``plugin-generations/.kept-<n>/<plugin_id>``, the command says in one line
which plugin and where, and it goes on. The finishing of a stopped publish
proves the live ``install.json`` too: it is replaced only when it is absent or
byte for byte the copy of one of the two generations the record names; one
changed by hand refuses with the steps that end the refusal. The swap moves each replaced entry into
``plugin-generations/.old``, proves it again there and only then removes it.
An entry that is not proven there (one put in place between the check and the
swap) is kept under ``plugin-generations/.kept-<n>``, and the command says
where and exits non-zero. The swap of one name is two renames: an empty folder,
or an ``install.json``, put at that name by another process between them is
replaced; anything else there fails the rename and is left in place. Mode bits
are not part of the proof. Each line that names a kept place is given to the
caller's ``report_kept`` the moment the entries are moved, before any later step can fail, and a failure
after the move carries every such line; ``list`` names every kept place that holds entries. An extra entry
that cannot be moved aside (a folder without write permission) puts back what was moved, leaves no kept
folder and refuses with the steps that end the refusal. Every refusal caused by a link prints those steps
too; no link is followed. Older
generations stay on disk. ``.parent-<n>`` names the generation that was
current when generation ``n`` was written, and is absent for the first. It
lives beside the generations, never inside one, so a generation is the exact
tree its publish copies into ``plugins/``. Rollback publishes that
generation, never one a rollback already left, by the same record and the same
proof as every publish. A generation that ``current`` does
not name (a stop between its rename and the pointer) is left as it is; the next
command takes the number after every generation on disk.

``.disabled``, when present, is sorted plugin ids, one per line. The name
starts with a dot, so it is not a plugin id: a plugin may be named
``disabled``. A generation that still has the older regular file ``disabled``
is read the same way. A directory of that name is the plugin, not the list.
The list lives in the generation only. Publish omits those plugin directories
from ``plugins/`` and does not copy the file. Grants and labels stay in
``install.json``. ``install.json`` matches the plugin-id grammar and is the
record the daemon reads, so that id is refused before a generation is
published. A disabled plugin stays listed. Enable and disable each write one
generation. A disabled plugin's folder is out of ``plugins/`` by design, so every
command reads it, and the list, from the current generation.
"""

from __future__ import annotations

import re
from pathlib import Path


def _finish_publish(config: Path) -> None:
    """Finish a publish that stopped, or drop the marker of one that never reached the pointer.

    Without ``.publishing`` the live tree is as the last command left it, or as the user edited it,
    and nothing here touches it.
    """
    record = install._read_record(config)
    if record is None:
        return None
    publishing = int(record.group(1))
    root = config / "plugin-generations"
    kept = []
    finished = None
    if publishing == install._read_current(config):
        replaced = int(record.group(2)) if record.group(2) else None
        sources = [root / str(number) for number in (publishing, replaced) if number is not None]
        published = sources[0]
        staged = set(install.os.listdir(published)) if install.os.path.isdir(published) else set()
        install._check_install_file(config, sources)
        install._check_publish(config, sources, staged - install._PROFILE_NAMES)
        kept = install._copy_generation_to_live(config, publishing, sources)
        finished = (publishing, replaced)
    install._clear_marker(root)
    install._refuse_kept(kept)
    return finished


def _finished_note(config: Path, finished) -> str:
    """One sentence for a stopped publish a command finished first: the generation, and the plugins it changed."""
    if finished is None:
        return ""
    publishing, replaced = finished
    root = config / "plugin-generations"
    try:
        new = install._read_profile(root / str(publishing), missing_install_ok=False).plugins
        old = {} if replaced is None else install._read_profile(root / str(replaced), missing_install_ok=False).plugins
        changed = sorted(name for name in set(new) | set(old) if new.get(name) != old.get(name))
    except (install.InstallRefused, OSError):
        changed = []
    which = f", which changes the plugin {', '.join(changed)}," if changed else ""
    return (f"A publish that had stopped part way was finished first: generation {publishing}{which} is now in "
            f"the live folder {config / 'plugins'}.")


def _extras_note(config: Path, snapshot: Snapshot) -> str:
    """For the question before a commit that keeps every plugin as it is: the entries it will move aside, as every
    commit does, and the kept place, or that none will be."""
    current = install._read_current(config)
    root = config / "plugin-generations"
    extras = []
    if current is not None:
        installed = root / str(current)
        try:
            extras = install._check_publish(config, [installed], set(snapshot.plugins), installed)
        except (install.InstallRefused, OSError):
            extras = []  # the commit refuses as before, after the answer
    extras = [(name, more) for name, more in extras if more]
    if not extras:
        return "No plugin folder holds an entry its plugin was not installed with, so nothing is moved aside."
    place = install._kept_place(root, install._next_number(root, current))
    moved = "; ".join(f"{', '.join(more)} from {config / 'plugins' / name}" for name, more in extras)
    return (f"As every change does, it also moves aside the entries plugin folders hold that their plugins were "
            f"not installed with: {moved}; they are kept at {place}.")


def _check_install_file(config: Path, sources: list) -> None:
    """Before a stopped publish is finished: the live install.json is absent or one of ``sources``' copies."""
    path = config / "plugins" / "install.json"
    copies = [source / "install.json" for source in sources]
    if not install._lexists(path) or any(install._same_tree(path, copy) for copy in copies):
        return
    if not install._lexists(sources[0]):
        return  # the generation the record names is missing: the publish refuses generation_missing
    damaged = install._damaged_record(sources)
    if damaged is not None:
        record = config / "plugin-generations" / install._PUBLISHING
        raise install.InstallRefused("plugin_directory_untrusted", detail=(
            f"The file {path} is not the copy of the generation the record {record} names, and that record is "
            f"damaged: {damaged}. This command cannot tell whether anyone edited it. Save it elsewhere and put "
            f"{copies[0]} in its place; then run the command again."), show_detail=True)
    if len(copies) == 1:
        where = f"The copy it recorded is {copies[0]}. Save the changed file elsewhere and put that copy in its place"
    else:
        where = (f"The two copies it recorded are {copies[0]} and {copies[1]}. Save the changed file elsewhere "
                 f"and put either copy in its place")
    raise install.InstallRefused("plugin_directory_untrusted", detail=(
        f"The file {path} was changed after a command stopped part way. {where}; then run the command again."),
        show_detail=True)


def _damaged_record(sources: list) -> str | None:
    """Why the record cannot say which copies the live install.json may be; None when it can."""
    publishing = sources[0]
    if len(sources) == 2:
        if sources[1] == publishing:
            return f"it names {publishing} twice"
        if not install._lexists(sources[1]):
            return f"the generation {sources[1]} it names is not on disk"
        return None
    older = [int(name) for name in install.os.listdir(publishing.parent)
             if install._GENERATION.fullmatch(name) and int(name) < int(publishing.name)]
    if older:
        return f"it names no generation it replaced, though {publishing.parent / str(max(older))} is on disk"
    return None


def _read_record(config: Path):
    """The ``.publishing`` record. One this command cannot read, or a link, refuses with the steps that end it."""
    path = config / "plugin-generations" / install._PUBLISHING
    try:
        return install._read_pointer(config, install._PUBLISHING, install._RECORD)
    except install.InstallRefused as exc:
        link = exc.code == "plugin_directory_untrusted" and install._owned_dir(path.parent) and path.is_symlink()
        if not link and exc.code not in ("generation_unreadable", "plugin_file_untrusted", "plugin_file_too_large"):
            raise
        raise install.InstallRefused(exc.code, detail=(
            f"The file {path} is not a publish record this command wrote. "
            f"Move it out of {path.parent}; then run the command again."), show_detail=True) from None


def _check_publish(config: Path, sources: list, staged: set, installed: Path | None = None,
                   removing: str | None = None) -> list:
    """Before a publish changes the live tree, prove every live entry the swap would move is the installer's.

    The swap moves every live entry under a name the generation writes, of any kind, and every folder and
    link. Each must be a whole copy, file for file and byte for byte, of the entry of that name in one of
    ``sources``: the generation being published and the one it replaces, the two the record names. A
    folder that holds anything more, a file, a link or a FIFO is not: the command refuses with the steps
    that end the refusal and nothing is moved or deleted. Nothing here opens an entry that is not a
    regular file.

    ``installed`` is the current generation when no stopped publish is being finished. A folder of a
    plugin it holds, whose own files are each its copy byte for byte, does not refuse for entries it holds
    besides them: those are returned, as (plugin id, extra names), for the caller to keep aside.

    ``removing`` is the plugin a remove drops (only with ``installed``). Its live entry, of any kind, never
    refuses: when it is not a whole copy and not a proven folder with extras, it is returned as (plugin id,
    None), for the caller to keep aside whole.
    """
    live = config / "plugins"
    extras = []
    if not install._lexists(live):
        return extras
    for name in sorted(install.os.listdir(live)):
        if name == "install.json":
            continue
        path = live / name
        info = install.os.lstat(path)
        dropped = installed is not None and name == removing
        if (name not in staged and not dropped
                and not (install.stat.S_ISLNK(info.st_mode) or install.stat.S_ISDIR(info.st_mode))):
            continue  # the swap leaves it where it is
        if any(install._same_tree(path, source / name) for source in sources):
            continue
        more = install._extra_entries(path, installed / name) if installed is not None else None
        if not more:
            if not dropped:
                raise install._way_out(path)
            more = None  # the whole entry is kept aside
        extras.append((name, more))
    return extras


def _extra_entries(live: Path, written: Path) -> list | None:
    """The names in the live folder ``live`` that ``written`` does not hold, when every entry of ``written``
    is in ``live`` byte for byte; None when one is changed or missing, or either is not a folder."""
    try:
        seen, kept = install.os.lstat(live), install.os.lstat(written)
    except FileNotFoundError:
        return None
    if not (install.stat.S_ISDIR(seen.st_mode) and install.stat.S_ISDIR(kept.st_mode)):
        return None
    own, names = set(install.os.listdir(written)), set(install.os.listdir(live))
    if not own <= names or not all(install._same_tree(live / name, written / name) for name in sorted(own)):
        return None
    return sorted(names - own) or None


def _keep_extras(config: Path, number: int, extras: list, report=None) -> list:
    """Move each extra entry into ``plugin-generations/.kept-<number>/<plugin id>``. One line for each plugin.

    An item whose extra names are None is a whole live entry (the plugin a remove drops): it is moved to
    ``.kept-<number>/<plugin id>`` in one rename, so nothing is half moved, and a link is moved itself,
    never followed.

    Each line goes to ``report`` as soon as every entry is moved, before any sync or later step can fail.
    When an entry cannot be moved, what was moved is put back, no kept folder is left, and the command
    refuses with the steps that end the refusal; an entry that cannot be put back is named by its line.
    """
    if not extras:
        return []
    root = config / "plugin-generations"
    place = install._kept_place(root, number)
    place.mkdir(mode=0o700)
    made, moved, failed = [place], [], None
    try:
        install.os.chmod(place, 0o700)
        for name, more in extras:
            folder = config / "plugins" / name
            kept = place / name
            if more is None:
                try:
                    install.os.rename(folder, kept)
                except OSError as exc:
                    failed = (name, folder, None, exc)
                    raise
                moved.append((name, folder, kept))
                continue
            kept.mkdir(mode=0o700)
            made.append(kept)
            install.os.chmod(kept, 0o700)
            for entry in more:
                try:
                    install.os.rename(folder / entry, kept / entry)
                except OSError as exc:
                    failed = (name, folder, entry, exc)
                    raise
                moved.append((name, folder / entry, kept / entry))
    except Exception as exc:
        left = install._put_back(moved, made)
        if failed is None:
            install._carry(exc, left)
            raise
        name, folder, entry, error = failed
        if entry is None:
            raise install.InstallRefused("plugin_directory_untrusted", detail=" ".join([*left, (
                f"The folder {folder} of the plugin {name} is not the copy this command installed and cannot be "
                f"moved aside ({error.strerror or error}). Move it out of {folder.parent} yourself (a folder must "
                f"allow writing to be moved); then run the command again.")]), show_detail=True) from None
        raise install.InstallRefused("plugin_directory_untrusted", detail=" ".join([*left, (
            f"The folder {folder} holds {folder / entry}, which the plugin {name} was not installed with and "
            f"which cannot be moved aside ({error.strerror or error}). Move it out of {folder} yourself (a "
            f"folder must allow writing to be moved); then run the command again.")]), show_detail=True) from None
    notes = [install._kept_note(config, place, name, more) for name, more in extras]
    if report is not None:
        for line in notes:
            report(line)
    for name, more in extras:
        if more is not None:
            install._sync_dir(place / name)
            install._sync_dir(config / "plugins" / name)
    if any(more is None for _name, more in extras):
        install._sync_dir(config / "plugins")  # the moved entry itself is not opened: it may be a link
    install._sync_dir(place)
    install._sync_dir(root)
    return notes


def _kept_note(config: Path, place: Path, name: str, more) -> str:
    """The line that names where the entries of the plugin ``name`` are kept."""
    live = config / "plugins" / name
    if more is not None:
        return (f"The folder {live} held entries the plugin {name} was not installed with: they are kept at "
                f"{place / name}.")
    mode = install.os.lstat(place / name).st_mode
    kind = "link" if install.stat.S_ISLNK(mode) else "folder" if install.stat.S_ISDIR(mode) else "file"
    return (f"The {kind} {live} of the plugin {name} is not the copy this command installed: it is kept at "
            f"{place / name}.")


def _put_back(moved: list, made: list) -> list:
    """Move each kept entry back, newest first, and remove the kept folders left empty.

    Returns one line for each entry that could not be put back: it stays where it was kept.
    """
    left = []
    for name, live, kept in reversed(moved):
        try:
            if install._lexists(live):
                raise FileExistsError(install.errno.EEXIST, install.os.strerror(install.errno.EEXIST))
            install.os.rename(kept, live)
        except OSError:
            left.append(f"The entry {live} of the plugin {name} could not be put back: it is kept at {kept}.")
    for folder in reversed(made):
        try:
            install.os.rmdir(folder)
        except OSError:
            pass
    return left


def _carry(exc: BaseException, lines: list) -> None:
    """Put the lines of entries already kept on a failure raised after the move, so its refusal names them."""
    if not lines:
        return
    if isinstance(exc, install.InstallRefused):
        exc.detail = " ".join([*lines, *([exc.detail] if exc.show_detail and exc.detail else [])])
        exc.show_detail = True
    else:
        exc.kept = [*getattr(exc, "kept", ()), *lines]


def _kept_lines(config: Path) -> list:
    """One line for each entry of a kept place that is still there: which plugin, and where. Nothing is
    followed: a kept name that is a link or not a folder, and an empty folder in a kept place, are not named."""
    root = config / "plugin-generations"
    if not install._owned_dir(root):
        return []
    lines = []
    for name in sorted(install.os.listdir(root)):
        place = root / name
        if install._KEPT.fullmatch(name) is None or not install.stat.S_ISDIR(install.os.lstat(place).st_mode):
            continue
        try:
            children = sorted(install.os.listdir(place))
        except OSError:
            continue
        for child in children:
            try:
                if install.stat.S_ISDIR(install.os.lstat(place / child).st_mode) and not install.os.listdir(place / child):
                    continue
            except OSError:
                continue
            if install._plugin_id_ok(child):
                lines.append(f"The entries kept aside from the plugin {child} are at {place / child}.")
            else:
                lines.append(f"The entry kept aside from {config / 'plugins' / child} is at {place / child}.")
    return lines


def _kept_place(root: Path, generation: int) -> Path:
    """``root/.kept-<generation>``, or the first free ``-<k>`` after it. No command removes one."""
    place = root / f".kept-{generation}"
    count = 1
    while install._lexists(place):
        count += 1
        place = root / f".kept-{generation}-{count}"
    return place


def _refuse_kept(kept: list, notes: list = ()) -> None:
    """After a publish: say, in one line, where each entry the swap could not prove again is kept."""
    if kept:
        detail = " ".join([*notes, *(f"{live} was put in place while this command ran and was not deleted: it is "
                                     f"kept at {place}. Move it back or delete it yourself." for live, place in kept)])
        raise install.InstallRefused("plugin_directory_untrusted", detail=detail, show_detail=True)


def _same_tree(live: Path, written: Path) -> bool:
    """True when ``live`` holds the same folders and files, with the same bytes, as ``written``. No link.

    Only names, kinds and bytes are compared: mode bits are not part of the proof.
    """
    try:
        seen, kept = install.os.lstat(live), install.os.lstat(written)
    except FileNotFoundError:
        return False
    if install.stat.S_ISDIR(seen.st_mode) and install.stat.S_ISDIR(kept.st_mode):
        names = sorted(install.os.listdir(live))
        if names != sorted(install.os.listdir(written)):
            return False
        for name in names:
            if not install._same_tree(live / name, written / name):
                return False
        return True
    if install.stat.S_ISREG(seen.st_mode) and install.stat.S_ISREG(kept.st_mode) and seen.st_size == kept.st_size:
        mine = install._bytes_of(live, seen.st_size)
        return mine is not None and mine == install._bytes_of(written, kept.st_size)
    return False


def _bytes_of(path: Path, size: int) -> bytes | None:
    """The bytes of a regular file; None when what is opened there is not one. The open never blocks."""
    os = install.os
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | getattr(os, "O_NONBLOCK", 0))
    try:
        if not install.stat.S_ISREG(os.fstat(fd).st_mode):
            return None
        return install._read_all(fd, size)
    finally:
        os.close(fd)


def _clear_marker(root: Path) -> None:
    install.os.unlink(root / install._PUBLISHING)
    install._sync_dir(root)


def _read_current(config: Path) -> int | None:
    return install._read_number(config, "current")


def _read_number(config: Path, name: str) -> int | None:
    match = install._read_pointer(config, name, install._CURRENT)
    return None if match is None else int(match.group(0))


def _read_pointer(config: Path, name: str, form: re.Pattern):
    root = config / "plugin-generations"
    if not install._lexists(root):
        return None
    install._require_owned_dir(root)
    pointer = root / name
    if not install._lexists(pointer):
        return None
    if pointer.is_symlink():
        raise install._link_refusal(pointer, "plugin_directory_untrusted")
    raw = install._read_file(pointer, 64)
    try:
        text = raw.decode("ascii")
    except UnicodeDecodeError:
        raise install.InstallRefused("generation_unreadable") from None
    match = form.fullmatch(text)
    if match is None:
        raise install.InstallRefused("generation_unreadable")
    return match


def _commit(config: Path, snapshot: Snapshot, notes: list | None = None, report=None,
            removing: str | None = None) -> int:
    # The live plugins/ path is checked before any generation is written or the pointer moves.
    install._check_live(config)
    root = config / "plugin-generations"
    if not install._lexists(root):
        install._make_dir(root)
        # The new name in the config directory is on disk before the generations under it are trusted.
        install._sync_dir(config)
    install._require_owned_dir(root)
    current = install._read_current(config)
    number = install._next_number(root, current)
    dest = root / str(number)
    if install._lexists(dest):
        raise install.InstallRefused("generation_exists")
    partial = root / f".partial-{number}"
    if install._lexists(partial):
        install._remove_at(partial)
    partial.mkdir(mode=0o700)
    install.os.chmod(partial, 0o700)
    lines = []
    try:
        install._write_profile(partial, snapshot)
        # Verify the staged generation reads back cleanly before publishing or advancing current.
        install._read_profile(partial, missing_install_ok=False)
        # Every live entry the swap would move is proven the installer's before anything is published.
        sources = [partial] + ([root / str(current)] if current is not None else [])
        installed = root / str(current) if current is not None else None
        extras = install._check_publish(config, sources, set(snapshot.plugins), installed, removing)
        # Extra entries of a proven installed plugin folder are kept aside, never deleted, and named at once.
        lines = install._keep_extras(config, number, extras, report)
        if notes is not None:
            notes.extend(lines)
        # The record names this generation and the one it replaces, synced before any live folder changes.
        record = f"{number}\n" if current is None else f"{number}\n{current}\n"
        install._atomic_replace(root, install._PUBLISHING, record.encode("ascii"))
        # After every check: a refused command leaves the generations folder as it was.
        install._write_parent(root, number, current)
        install.os.rename(partial, dest)
        install._sync_dir(root)
        install._write_pointer(root, number)
        # The pointer names a complete generation before the live tree is touched.
        # If publishing raises, the next command publishes this generation: .publishing names it.
        kept = install._copy_generation_to_live(config, number, [dest] + sources[1:])
        install._clear_marker(root)
    except Exception as exc:
        # A failure after the move names what was kept: the caller's report already did, or the refusal does.
        if report is None:
            install._carry(exc, lines)
        if install._lexists(partial) and not install._lexists(dest):
            install._remove_at(partial)
        if not install._lexists(dest) and install._lexists(root / f".parent-{number}"):
            install._remove_at(root / f".parent-{number}")
        raise
    install._refuse_kept(kept, lines if report is None else ())
    return number


def _next_number(root: Path, current: int | None) -> int:
    """The number after ``current`` and after every generation on disk.

    A generation that ``current`` does not name is left from a stop between its rename and the
    pointer write. It is no obstacle: it stays on disk and the next number is taken.
    """
    latest = current or 0
    for name in install.os.listdir(root):
        if install._GENERATION.fullmatch(name):
            latest = max(latest, int(name))
    return latest + 1


def _write_pointer(root: Path, number: int) -> None:
    install._atomic_replace(root, "current", f"{number}\n".encode("ascii"))


def _write_parent(root: Path, number: int, parent: int | None) -> None:
    """Record, beside the generations, the generation that was current when generation ``number`` was written.

    The record is ``.parent-<number>``. It is written and synced after every check of the command and before
    generation ``number`` is renamed into place; a record left by an earlier try at the same number is
    replaced, or removed for the first.
    """
    name = f".parent-{number}"
    if parent is None:
        if install._lexists(root / name):
            install._remove_at(root / name)
            install._sync_dir(root)
        return
    install._atomic_replace(root, name, f"{parent}\n".encode("ascii"))


def _read_parent(root: Path, number: int) -> int | None:
    path = root / f".parent-{number}"
    if not install._lexists(path):
        return None
    raw = install._read_file(path, 64)
    try:
        text = raw.decode("ascii")
    except UnicodeDecodeError:
        raise install.InstallRefused("generation_unreadable") from None
    if install._CURRENT.fullmatch(text) is None:
        raise install.InstallRefused("generation_unreadable")
    return int(text)


def _copy_generation_to_live(config: Path, generation: int, sources: list) -> list:
    """Replace the live ``plugins/`` tree with generation ``generation``.

    The stage directory is ``plugin-generations/.stage``, not a child of
    ``plugins/``. A dot directory under ``plugins/`` would be loaded. Each
    replaced entry is removed only once it is proven again against ``sources``;
    the rest is kept. Returns (live path, kept path) for each entry kept.
    """
    config = install.Path(config)
    root = config / "plugin-generations"
    source = root / str(generation)
    if not install._lexists(source):
        raise install.InstallRefused("generation_missing")
    install._require_owned_dir(source, "generation_missing")
    install._check_live(config)
    stage = root / ".stage"
    old = root / ".old"
    kept = []
    for leftover in (stage, root / ".proven"):
        if install._lexists(leftover):
            install._remove_at(leftover)
    if install._lexists(old):
        kept += install._settle(config, old, sources, generation)
    stage.mkdir(mode=0o700)
    install.os.chmod(stage, 0o700)
    try:
        snapshot = install._read_profile(source, missing_install_ok=False)
        if snapshot.disabled:
            visible = {plugin_id: plugin for plugin_id, plugin in snapshot.plugins.items()
                       if plugin_id not in snapshot.disabled}
            snapshot = install.dataclasses.replace(snapshot, plugins=visible, disabled=frozenset())
        install._write_profile(stage, snapshot)
        plugins = config / "plugins"
        if not install._lexists(plugins):
            plugins.mkdir(mode=0o700)
            install.os.chmod(plugins, 0o700)
            install._sync_dir(config)
        old.mkdir(mode=0o700)
        install.os.chmod(old, 0o700)
        install._swap_into(plugins, stage, old)
        kept += install._settle(config, old, sources, generation)
    except Exception:
        # A failure part way: what the swap moved out is still proven before it is removed, and a
        # kept entry is named. A stop of the process leaves .old for the next command to settle.
        if install._lexists(old):
            install._refuse_kept(kept + install._settle(config, old, sources, generation))
        raise
    finally:
        if install._lexists(stage):
            install._remove_at(stage)
    return kept


def _settle(config: Path, old: Path, sources: list, generation: int) -> list:
    """Remove each entry the swap moved into ``old`` once it is proven again; keep the rest.

    What is not a whole copy of its entry in ``sources`` was put in place after the check: ``old`` is
    renamed, with it, to ``plugin-generations/.kept-<generation>`` (or the first free ``-<k>`` after it),
    which no command removes. Returns (live path, kept path) for each entry kept.
    """
    names = sorted(install.os.listdir(old))
    kept = set()
    for name in names:
        path = old / name
        if not any(install._same_tree(path, source / name) for source in sources):
            kept.add(name)
    # A proven entry is renamed whole into .proven before it is removed: a stop part way through a removal
    # leaves only proven bytes there, which the next command removes without a second proof.
    proven = old.parent / ".proven"
    if install._lexists(proven):
        install._remove_at(proven)
    if len(kept) < len(names):
        proven.mkdir(mode=0o700)
        install.os.chmod(proven, 0o700)
        for name in names:
            if name not in kept:
                path = old / name
                install._sync_tree(path)
                install.os.rename(path, proven / name)
        install._sync_dir(proven)
        install._remove_at(proven)
    if not kept:
        install.os.rmdir(old)
        return []
    place = install._kept_place(old.parent, generation)
    install._sync_tree(old)
    install.os.rename(old, place)
    install._sync_dir(old.parent)
    return [(config / "plugins" / name, place / name) for name in sorted(kept)]


def _sync_tree(path: Path) -> None:
    """Sync every folder and regular file at and under ``path``, so a rename of it moves what is on disk.

    Nothing else is opened: a link, a FIFO or a device is left as it is.
    """
    os = install.os
    info = os.lstat(path)
    if install.stat.S_ISDIR(info.st_mode):
        for name in sorted(os.listdir(path)):
            install._sync_tree(path / name)
        install._sync_dir(path)
    elif install.stat.S_ISREG(info.st_mode):
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | getattr(os, "O_NONBLOCK", 0))
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


def _check_live(config: Path) -> None:
    """The checks of the live ``plugins/`` path. They run before anything is written."""
    plugins = config / "plugins"
    if install._lexists(plugins):
        if plugins.is_symlink():
            raise install._link_refusal(plugins, "plugin_directory_untrusted")
        install._require_owned_dir(plugins)


def _swap_into(plugins: Path, stage: Path, old: Path) -> None:
    """Publish ``stage`` into ``plugins/``. Nothing is deleted from the live tree piece by piece.

    install.json goes in first, by one rename over the old file, and is never removed first. Then each
    old entry is moved out whole into ``old`` and each new plugin directory moved in whole.
    """
    staged = set(install.os.listdir(stage))
    staged.discard("install.json")
    live_install = plugins / "install.json"
    if install._lexists(live_install) and install.stat.S_ISDIR(install.os.lstat(live_install).st_mode):
        install.os.rename(live_install, old / "install.json")
    install.os.rename(stage / "install.json", live_install)
    install._sync_dir(plugins)
    for name in sorted(install.os.listdir(plugins)):
        if name == "install.json":
            continue
        path = plugins / name
        info = install.os.lstat(path)
        if name in staged or install.stat.S_ISLNK(info.st_mode) or install.stat.S_ISDIR(info.st_mode):
            install.os.rename(path, old / name)
    for name in sorted(staged):
        install.os.rename(stage / name, plugins / name)
    install._sync_dir(plugins)


from . import install
from .install import Snapshot
