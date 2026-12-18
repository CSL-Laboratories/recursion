"""Lazy virtual filesystem: a read-only capture of a checkout, per-branch overlays and bounded verbs.

The modules, each importable alone and each on the standard library only:

* ``names``    canonical absolute POSIX virtual names and the refusals that keep them portable;
* ``capture``  one read of a checkout root into an immutable base map of interned blobs;
* ``overlay``  a persistent AVL overlay per branch head, O(1) forks and compare-and-swap commits;
* ``ops``      the bounded verbs ``ls``, ``cat``, ``stat``, ``glob``, ``search`` and ``apply_patch``;
* ``classify`` the escalation truth table: ``REFUSE``, ``REMOTE_HAND``, ``OS_SANDBOX``, ``IN_PROCESS``;
* ``publish``  write-back to the host checkout through an explicit, one-use host approval;
* ``escalate`` the closed ``lazy_vfs.v1`` handoff record and the contract-only WASM adapter.

The ``IN_PROCESS`` fast path is a trusted, bounded fast path for reading, patching, searching, stat and
glob over the virtual tree. It is not a security boundary for untrusted code: a cell or plugin with native
code, or any executable this table does not know, always escalates.

Importing this package imports none of its modules.
"""

__all__ = ("capture", "classify", "escalate", "names", "ops", "overlay", "publish")
