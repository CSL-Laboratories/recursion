"""Recording fake of the Windows backend ``_api.Api``.

The same methods, in memory. Nothing here loads a Windows DLL.

* Objects form a tree: each drive root holds named children. A handle is bound
  to the object it opened, not to its path, as on Windows: when a folder is
  moved or swapped for a link after it was opened, a name opened relative to
  that handle is still looked up in the folder that was opened.
* ``open_root`` opens a drive root by path. ``open_dir``, ``create_dir`` and
  ``open_lock`` open one name relative to a held folder handle and never follow
  a reparse point at that name (its handle describes it as a reparse point).
* ``apply_handle`` writes the DACL only. The owner stays as it was, as on
  Windows, where a repair does not ask for ``WRITE_OWNER``. ``hold_dacl``
  records a security write and leaves the stored DACL as it was, so a caller
  that must read the DACL back can be refused.
* ``lock`` takes the byte lock of a file on a new handle, refused with
  ``SharingViolation`` while another handle holds it. Releasing that handle, or
  ``kill`` of the fake that holds it (a process ending without a release),
  drops the lock; the file stays.
* Several fakes may share one tree (``tree=other.tree``): each is one process.

``calls`` records each call with the path the caller named (the folder's path
when it was opened, joined with the name). ``objects`` maps the current path of
every object to it; ``plant`` and ``move`` change the tree; ``on_open``, when
set, is called with that path after each open or create returns a handle.
"""
from __future__ import annotations

import threading

from recursion_core.win32.paths import (
    Probe,
    SharingViolation,
    Win32Refused,
    _join,
    normalize_windows_path,
    protected_sddl,
    split_root,
)

_TREE_LOCK = threading.RLock()


def _upcase(name: str) -> str:
    """The key of a name: one character upcased to one, where the pair maps back, close to the table of Windows.

    ``str.casefold`` would make one name of ``ss`` and U+00DF, or of ``k`` and U+212A, which are two on NTFS.
    """

    return "".join(up if len(up := ch.upper()) == 1 and up.lower() == ch else ch for ch in name)


def _check_sddl(sddl: str) -> None:
    if type(sddl) is not str or "\0" in sddl:
        raise Win32Refused("dacl_refused")


class _Object:
    def __init__(self, is_dir: bool, is_reparse: bool, owner: str | None, dacl: str | None,
                 links: int = 1, local: bool = True) -> None:
        self.is_dir = is_dir
        self.is_reparse = is_reparse
        self.owner = owner
        self.dacl = dacl
        self.links = links
        self.local = local
        self.locked_by: tuple[int, int] | None = None
        self.children: dict[str, _Object] = {}

    @property
    def exclusive(self) -> bool:
        """True while a byte lock is held on this file."""

        return self.locked_by is not None

    def child(self, name: str) -> _Object | None:
        """The child of that name, compared without case as Windows names are."""

        wanted = _upcase(name)
        return next((obj for key, obj in self.children.items() if _upcase(key) == wanted), None)


class RecordingFake:
    def __init__(self, user_sid: str, local_appdata: str, *, tree: dict | None = None) -> None:
        self.user_sid = user_sid
        self._local_appdata = local_appdata
        self.tree: dict[str, _Object] = {} if tree is None else tree
        self.calls: list[tuple] = []
        self.hold_dacl = False
        self.on_open = None
        self._handles: dict[int, tuple[_Object, str]] = {}
        self._next = 1
        root, names = split_root(normalize_windows_path(local_appdata))
        with _TREE_LOCK:
            node = self.tree.setdefault(root, self._folder())
            for name in names:  # the folders above the state directory, the user's own unless planted otherwise
                found = node.child(name)
                if found is None:
                    found = node.children[name] = self._folder()
                node = found

    @property
    def objects(self) -> dict[str, _Object]:
        """Every object by its current path."""

        with _TREE_LOCK:
            out: dict[str, _Object] = {}
            stack = list(self.tree.items())
            while stack:
                path, obj = stack.pop()
                out[path] = obj
                stack.extend((_join(path, name), child) for name, child in obj.children.items())
            return out

    def plant(
        self,
        path: str,
        *,
        owner: str | None,
        dacl: str | None,
        is_dir: bool,
        is_reparse: bool = False,
        links: int = 1,
        local: bool = True,
    ) -> None:
        """Put a new object at ``path`` in place of what stood there (folders above are made as needed)."""

        with _TREE_LOCK:
            self._attach(path, _Object(is_dir, is_reparse, owner, dacl, links, local))

    def move(self, path: str, to: str) -> None:
        """Rename the object at ``path`` to ``to``; handles already open on it stay bound to it.

        A refused move leaves both objects where they were: the names and the locks are checked first.
        """

        with _TREE_LOCK:
            parent, name = self._parent(path, create=False)
            obj = parent.child(name)
            if obj is None:
                raise FileNotFoundError(path)
            if obj.exclusive:
                raise SharingViolation(path)
            source = _upcase(normalize_windows_path(path))
            dest = _upcase(normalize_windows_path(to))
            if dest.startswith(source + "\\") or source.startswith(dest + "\\"):
                raise Win32Refused("path_refused")
            folder, target = self._parent(to)
            replaced = folder.child(target)
            if replaced is not None and replaced.exclusive:
                raise SharingViolation(path)
            if replaced is not None and replaced is not obj and (replaced.children or replaced.is_dir != obj.is_dir):
                raise Win32Refused("path_refused")
            del parent.children[next(key for key, child in parent.children.items() if child is obj)]
            self._attach(to, obj)

    def open_handles(self) -> list[str]:
        """The paths named by the handles still open, in the order they were opened."""

        with _TREE_LOCK:
            return [self._handles[handle][1] for handle in sorted(self._handles)]

    def kill(self) -> None:
        """This process ends: every handle it holds closes and its byte locks drop, with no release call."""

        with _TREE_LOCK:
            for handle in list(self._handles):
                self._close(handle)

    def current_user_sid(self) -> str:
        with _TREE_LOCK:
            self.calls.append(("current_user_sid",))
            return self.user_sid

    def local_appdata(self) -> str:
        with _TREE_LOCK:
            self.calls.append(("local_appdata",))
            return self._local_appdata

    def open_root(self, path: str) -> int:
        with _TREE_LOCK:
            if type(path) is not str or "\0" in path:
                raise Win32Refused("path_refused")
            self.calls.append(("open_root", path))
            obj = self.tree.get(path)
            if obj is None:
                raise FileNotFoundError(path)
        return self._opened(obj, path)

    def open_dir(self, parent: int, name: str) -> int | None:
        with _TREE_LOCK:
            folder, path = self._named(parent, name)
            self.calls.append(("open_dir", path))
            obj = folder.child(name)
            if obj is None:
                return None
            if not obj.is_reparse and not obj.is_dir:
                raise Win32Refused("path_refused")
        return self._opened(obj, path)

    def create_dir(self, parent: int, name: str, sddl: str) -> int:
        _check_sddl(sddl)
        with _TREE_LOCK:
            folder, path = self._named(parent, name)
            self.calls.append(("create_dir", path, sddl))
            if folder.child(name) is not None:
                raise FileExistsError(path)
            obj = folder.children[name] = _Object(True, False, self.user_sid, sddl)
        return self._opened(obj, path)

    def open_lock(self, parent: int, name: str, sddl: str) -> int:
        _check_sddl(sddl)
        with _TREE_LOCK:
            folder, path = self._named(parent, name)
            self.calls.append(("open_lock", path, sddl))
            obj = folder.child(name)
            if obj is None:
                obj = folder.children[name] = _Object(False, False, self.user_sid, sddl)
            elif obj.is_dir and not obj.is_reparse:
                raise Win32Refused("path_refused")
        return self._opened(obj, path)

    def _lookup(self, handle: int) -> tuple[_Object, str]:
        if type(handle) is not int:
            raise KeyError(handle)
        return self._handles[handle]

    def describe(self, handle: int) -> Probe:
        with _TREE_LOCK:
            obj, path = self._lookup(handle)
            self.calls.append(("describe", path))
            if obj.is_reparse:
                return Probe(obj.is_dir, True, None, None)
            return Probe(obj.is_dir, False, obj.owner, obj.dacl)

    def apply_handle(self, handle: int, sddl: str) -> None:
        _check_sddl(sddl)
        with _TREE_LOCK:
            obj, path = self._lookup(handle)
            self.calls.append(("apply_handle", path, sddl))
            if obj.is_reparse:
                raise Win32Refused("reparse_point")
            if self.hold_dacl:
                return
            obj.dacl = sddl

    def links(self, handle: int) -> int:
        with _TREE_LOCK:
            obj, path = self._lookup(handle)
            self.calls.append(("links", path))
            return obj.links

    def local_volume(self, handle: int) -> bool:
        with _TREE_LOCK:
            obj, path = self._lookup(handle)
            self.calls.append(("local_volume", path))
            return obj.local

    def lock(self, handle: int) -> int:
        with _TREE_LOCK:
            obj, path = self._lookup(handle)
            self.calls.append(("lock", path))
            if obj.is_dir:
                raise Win32Refused("path_refused")
            if obj.locked_by is not None:
                raise SharingViolation(path)
            held = self._new_handle(obj, path)
            obj.locked_by = (id(self), held)
            return held

    def release_handle(self, handle: int) -> None:
        with _TREE_LOCK:
            self.calls.append(("release_handle", self._lookup(handle)[1]))
            self._close(handle)

    def _folder(self) -> _Object:
        return _Object(True, False, self.user_sid, protected_sddl(self.user_sid))

    def _parent(self, path: str, *, create: bool = True) -> tuple[_Object, str]:
        root, names = split_root(normalize_windows_path(path))
        if not names:
            raise ValueError(path)
        node = self.tree.get(root)
        if node is None:
            if not create:
                raise FileNotFoundError(path)
            node = self.tree[root] = self._folder()
        for name in names[:-1]:
            found = node.child(name)
            if found is None:
                if not create:
                    raise FileNotFoundError(path)
                found = node.children[name] = self._folder()
            if not found.is_dir:
                raise Win32Refused("path_refused")
            node = found
        return node, names[-1]

    def _attach(self, path: str, obj: _Object) -> None:
        root, names = split_root(normalize_windows_path(path))
        if not names:
            self.tree[root] = obj
            return
        parent, name = self._parent(path)
        for key in [key for key in parent.children if _upcase(key) == _upcase(name)]:
            del parent.children[key]
        parent.children[name] = obj

    def _named(self, parent: int, name: str) -> tuple[_Object, str]:
        if type(name) is not str or name in ("", ".", "..") or any(ch in name for ch in "\\/:\0"):
            raise Win32Refused("path_refused")
        try:
            if len(name.encode("utf-16-le")) + 2 > 0xFFFF:
                raise Win32Refused("path_refused")
        except UnicodeEncodeError:
            raise Win32Refused("path_refused") from None
        folder, path = self._lookup(parent)
        if not folder.is_dir:
            raise Win32Refused("path_refused")
        return folder, _join(path, name)

    def _opened(self, obj: _Object, path: str) -> int:
        with _TREE_LOCK:
            handle = self._new_handle(obj, path)
            hook = self.on_open
        if hook is not None:
            try:
                hook(path)
            except BaseException:
                with _TREE_LOCK:
                    if handle in self._handles:
                        self._close(handle)
                raise
        return handle

    def _close(self, handle: int) -> None:
        obj, _path = self._handles.pop(handle)
        if obj.locked_by == (id(self), handle):
            obj.locked_by = None

    def _new_handle(self, obj: _Object, path: str) -> int:
        handle = self._next
        self._next += 1
        self._handles[handle] = (obj, path)
        return handle
