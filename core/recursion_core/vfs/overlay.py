"""Per-branch overlays on one immutable base: a persistent AVL tree per head, O(1) forks, CAS commits.

A ``Mount`` holds one ``BaseSnapshot`` (never changed) and its branches. A ``Branch`` holds one mutable
cell whose ``head`` is an immutable ``Head``: the root of a persistent AVL tree of overlay entries (name
to ``BlobRef``, or to ``WHITEOUT``), a case index of the spellings the overlay added and a ``generation``.
Every node is a tuple and is never changed after it is made, so a head, once read, is a snapshot.

* Lookup reads the overlay first. A ``WHITEOUT`` ends the lookup there: the name is absent, whatever the
  base holds, and nothing on the host is read. A miss in the overlay reads the base map; a miss there is
  a miss. No verb here or in ``ops`` reads the host filesystem.
* ``Mount.fork(parent)`` reads the parent's head once and gives a new ``Branch`` its own new cell on the
  same base and the same AVL root: O(1), and the child never shares the parent's mutable cell.
* ``Branch.commit(changes, expected_generation)`` is one compare-and-swap under the branch's own lock:
  the whole batch lands as one new head with ``generation + 1``, or nothing lands. A stale
  ``expected_generation`` refuses the whole batch (``StaleGeneration``).
* Branch ids come from one mount-level allocation lock.

Readers take no lock: a reader reads ``branch.head`` once (one attribute read, atomic on the GIL build
and on the free-threaded build alike) and works on that immutable head.

Names keep the rules of ``names``: within a branch two spellings that differ only in case are refused
(``case_conflict``), and a file never stands where a directory does (``not_a_directory``,
``is_a_directory``). Directories are implied by the files beneath them.
"""

from __future__ import annotations

import bisect
import itertools
import threading
from dataclasses import dataclass

from recursion_core.vfs import names
from recursion_core.vfs.capture import BaseSnapshot, BlobRef, BlobTable, tree_digest

MAX_BATCH = 32768


class VfsError(Exception):
    """A verb or a commit was refused. ``code`` is one stable word."""

    def __init__(self, code: str, detail: str) -> None:
        super().__init__("%s: %s" % (code, detail))
        self.code = code
        self.detail = detail


class StaleGeneration(VfsError):
    """The branch head is not at the generation the batch was built for; nothing was written."""

    def __init__(self, expected, actual) -> None:
        shown = (f"<int:{expected.bit_length()}-bits>"
                 if type(expected) is int and expected.bit_length() > 256 else repr(expected))
        super().__init__("stale_generation", "expected generation %s, the head is at %d" % (shown, actual))
        self.expected = expected
        self.actual = actual


class _Whiteout:
    __slots__ = ()

    def __repr__(self) -> str:
        return "WHITEOUT"


WHITEOUT = _Whiteout()
_MISSING = object()


# -- persistent AVL tree: a node is (key, value, left, right, height) and is never changed -------------------

def _height(node) -> int:
    return node[4] if node is not None else 0


def _node(key, value, left, right):
    return (key, value, left, right, max(_height(left), _height(right)) + 1)


def _rotate_right(node):
    left = node[2]
    return _node(left[0], left[1], left[2], _node(node[0], node[1], left[3], node[3]))


def _rotate_left(node):
    right = node[3]
    return _node(right[0], right[1], _node(node[0], node[1], node[2], right[2]), right[3])


def _balance(key, value, left, right):
    hl, hr = _height(left), _height(right)
    if hl > hr + 1:
        if _height(left[2]) < _height(left[3]):
            left = _rotate_left(left)
        return _rotate_right(_node(key, value, left, right))
    if hr > hl + 1:
        if _height(right[3]) < _height(right[2]):
            right = _rotate_right(right)
        return _rotate_left(_node(key, value, left, right))
    return _node(key, value, left, right)


def avl_insert(node, key, value):
    """A new tree with ``key`` set to ``value``; ``node`` is unchanged."""
    if node is None:
        return (key, value, None, None, 1)
    if key < node[0]:
        return _balance(node[0], node[1], avl_insert(node[2], key, value), node[3])
    if key > node[0]:
        return _balance(node[0], node[1], node[2], avl_insert(node[3], key, value))
    return (key, value, node[2], node[3], node[4])


def avl_get(node, key, default=None):
    while node is not None:
        if key < node[0]:
            node = node[2]
        elif key > node[0]:
            node = node[3]
        else:
            return node[1]
    return default


def avl_items(node, low=None, high=None):
    """``(key, value)`` in key order for ``low <= key < high`` (either bound may be None)."""
    stack = []
    while stack or node is not None:
        if node is not None:
            if low is not None and node[0] < low:
                node = node[3]
                continue
            stack.append(node)
            node = node[2]
            continue
        node = stack.pop()
        if high is not None and node[0] >= high:
            return
        yield node[0], node[1]
        node = node[3]


def avl_height(node) -> int:
    return _height(node)


# -- heads and views -------------------------------------------------------------------------------------------

@dataclass(frozen=True, slots=True)
class Head:
    """One immutable branch head."""

    root: object
    case_root: object
    generation: int


_EMPTY_HEAD = Head(None, None, 0)


def _under(prefix: str):
    """The key range of the names strictly beneath directory ``prefix``."""
    if prefix == names.ROOT:
        return "/", None
    return prefix + "/", prefix + "0"


class View:
    """An immutable read view: one base and one head. Every read goes to these two and nowhere else."""

    __slots__ = ("base", "head")

    def __init__(self, base: BaseSnapshot, head: Head) -> None:
        self.base = base
        self.head = head

    @property
    def generation(self) -> int:
        return self.head.generation

    def lookup(self, name):
        """The ``BlobRef`` visible at ``name``, or None. A whiteout ends the lookup."""
        hit = avl_get(self.head.root, name, _MISSING)
        if hit is WHITEOUT:
            return None
        if hit is not _MISSING:
            return hit
        return self.base.files.get(name)

    def iter_files(self, prefix=names.ROOT):
        """``(name, BlobRef)`` for every visible file beneath directory ``prefix``, in name order."""
        low, high = _under(prefix)
        base_names = self.base.names
        start = bisect.bisect_left(base_names, low)
        end = len(base_names) if high is None else bisect.bisect_left(base_names, high)
        overlay = avl_items(self.head.root, low, high)
        pending = next(overlay, None)
        i = start
        while i < end or pending is not None:
            if pending is None or (i < end and base_names[i] < pending[0]):
                name = base_names[i]
                i += 1
                yield name, self.base.files[name]
                continue
            key, value = pending
            pending = next(overlay, None)
            if i < end and base_names[i] == key:
                i += 1
            if value is not WHITEOUT:
                yield key, value

    def has_files_under(self, prefix) -> bool:
        for _ in self.iter_files(prefix):
            return True
        return False

    def kind(self, name):
        """``"file"``, ``"dir"`` or None for a canonical name."""
        if name == names.ROOT:
            return "dir"
        if self.lookup(name) is not None:
            return "file"
        return "dir" if self.has_files_under(name) else None

    def items(self):
        return self.iter_files(names.ROOT)

    def tree_digest(self) -> str:
        if self.head.root is None:
            return self.base.tree_digest
        return tree_digest(self.items(), already_sorted=True)


# -- branches and the mount ------------------------------------------------------------------------------------

class _HeadCell:
    """The one mutable thing a branch owns. It is never shared between branches."""

    __slots__ = ("head",)

    def __init__(self, head: Head) -> None:
        self.head = head


def _changes(changes) -> tuple:
    source = changes.items() if isinstance(changes, dict) else changes
    items = tuple(itertools.islice(source, MAX_BATCH + 1))
    if len(items) > MAX_BATCH:
        raise VfsError("batch_too_large", "a batch holds at most %d changes" % MAX_BATCH)
    seen = set()
    out = []
    for item in items:
        if type(item) is not tuple or len(item) != 2:
            raise VfsError("bad_change", "a change is a (name, bytes or None) pair")
        name, data = item
        name = names.canonical(name)
        if name == names.ROOT:
            raise VfsError("is_a_directory", "the root is a directory")
        if name in seen:
            raise VfsError("duplicate_change", "%s is named twice in one batch" % name)
        seen.add(name)
        if data is not None and type(data) not in (bytes, bytearray, memoryview):
            raise VfsError("bad_change", "%s: content is bytes or None" % name)
        out.append((name, data if data is None else bytes(data)))
    # Removals first, so a batch that renames by case alone removes the old spelling before it adds the new.
    out.sort(key=lambda pair: (pair[1] is not None, pair[0]))
    return tuple(out)


class Branch:
    """One line of work on a mount. ``head`` is the current immutable ``Head``."""

    def __init__(self, mount: "Mount", branch_id: int, cell: _HeadCell, parent=None) -> None:
        self.mount = mount
        self.id = branch_id
        self.parent = parent
        self._cell = cell
        self._lock = threading.Lock()

    @property
    def head(self) -> Head:
        return self._cell.head

    @property
    def generation(self) -> int:
        return self._cell.head.generation

    def view(self) -> View:
        return View(self.mount.base, self._cell.head)

    def fork(self) -> "Branch":
        return self.mount.fork(self)

    def commit(self, changes, expected_generation) -> int:
        """Land the whole batch as one new head, or nothing. Returns the new generation.

        ``changes`` maps names to new bytes, or to None to remove the name (a whiteout).
        """
        if type(expected_generation) is not int or expected_generation < 0:
            raise VfsError("bad_generation", "expected_generation is a non-negative int")
        items = _changes(changes)
        base = self.mount.base
        with self._lock:
            head = self._cell.head
            if head.generation != expected_generation:
                raise StaleGeneration(expected_generation, head.generation)
            root, case_root = head.root, head.case_root
            kind_cache: dict[str, object] = {}
            for name, data in items:
                view = View(base, Head(root, case_root, head.generation))
                if data is None:
                    if view.lookup(name) is None:
                        raise VfsError("not_found", "%s is not a file in this branch" % name)
                    root = avl_insert(root, name, WHITEOUT)
                    continue
                _check_place(view, name, kind_cache)
                # Placement checks only need presence. Keep bytes private until the whole batch passes.
                root = avl_insert(root, name, data)
                for spelled in names.ancestors(name) + (name,):
                    kind_cache.pop(spelled, None)
                    key = spelled.lower()
                    if avl_get(case_root, key) != spelled:
                        case_root = avl_insert(case_root, key, spelled)
            for name, data in items:
                if data is not None:
                    root = avl_insert(root, name, self.mount.intern(data))
            new = Head(root, case_root, head.generation + 1)
            self._cell.head = new
        return new.generation

    def __repr__(self) -> str:
        return "Branch(id=%d, generation=%d)" % (self.id, self.generation)


def _check_place(view: View, name: str, kind_cache: dict | None = None) -> None:
    """Refuse a write at ``name`` that would clash with a visible file, directory or spelling."""
    for spelled in names.ancestors(name):
        if view.lookup(spelled) is not None:
            raise VfsError("not_a_directory", "%s is a file, so %s cannot be made" % (spelled, name))
    if view.has_files_under(name):
        raise VfsError("is_a_directory", "%s is a directory" % name)
    for spelled in names.ancestors(name) + (name,):
        key = spelled.lower()
        for other in (view.base.case_index.get(key), avl_get(view.head.case_root, key)):
            if other is not None and other != spelled:
                if kind_cache is not None and other in kind_cache:
                    visible = kind_cache[other]
                else:
                    visible = view.kind(other)
                    if kind_cache is not None:
                        kind_cache[other] = visible
                if visible is not None:
                    raise names.NameRefused("case_conflict", "%r and %r differ only in case" % (other, spelled))


class Mount:
    """One base and the branches made on it. ``main`` is branch 0."""

    def __init__(self, base: BaseSnapshot) -> None:
        if type(base) is not BaseSnapshot:
            raise TypeError("a Mount takes a BaseSnapshot")
        self.base = base
        self._blobs = BlobTable(base.files.values())
        self._id_lock = threading.RLock()
        self._next_id = 1
        self.main = Branch(self, 0, _HeadCell(_EMPTY_HEAD))
        self._branches = {0: self.main}
        # publish: the token table under its own lock, and one host write at a time per mount.
        self.publish_lock = threading.Lock()
        self.tokens = {}
        self.write_lock = threading.Lock()

    def intern(self, data) -> BlobRef:
        return self._blobs.intern(data)

    def _new_id(self) -> int:
        with self._id_lock:
            branch_id = self._next_id
            self._next_id += 1
            return branch_id

    def fork(self, parent: Branch) -> Branch:
        """A new branch on ``parent``'s current head: O(1), its own cell, the same base and AVL root."""
        if type(parent) is not Branch or parent.mount is not self:
            raise VfsError("bad_branch", "fork takes a branch of this mount")
        return self.fork_head(parent, parent.head)

    def fork_head(self, parent: Branch, head: Head) -> Branch:
        """Fork the exact immutable snapshot already validated by the caller."""
        if type(parent) is not Branch or parent.mount is not self or type(head) is not Head:
            raise VfsError("bad_branch", "fork_head takes a branch and snapshot")
        child = Branch(self, self._new_id(), _HeadCell(Head(head.root, head.case_root, 0)), parent=parent.id)
        with self._id_lock:
            self._branches[child.id] = child
        return child

    def _fork_with_changes(self, parent: Branch, head: Head, changes) -> Branch:
        """Keep branch lookups out until the initial commit lands or the fork is discarded."""
        with self._id_lock:
            child = self.fork_head(parent, head)
            try:
                child.commit(changes, 0)
            except BaseException:
                del self._branches[child.id]
                raise
            return child

    def branch(self, branch_id: int) -> Branch:
        if type(branch_id) is not int or branch_id < 0:
            raise VfsError("bad_branch", "invalid branch id")
        with self._id_lock:
            found = self._branches.get(branch_id)
        if found is None:
            shown = f"<int:{branch_id.bit_length()}-bits>" if branch_id.bit_length() > 256 else repr(branch_id)
            raise VfsError("bad_branch", "no branch %s on this mount" % shown)
        return found
