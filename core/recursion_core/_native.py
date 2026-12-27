"""The one probe for the optional native extension ``csl_recursion_native``.

Every caller that could use native code asks ``probe()`` and gets the module or ``None``; with ``None`` it
runs the pure-Python reference path, which is always there and always the one that defines the answer.

``probe()`` decides in this order:

1. ``RECURSION_NATIVE=0`` in the environment: ``None`` at once. Nothing is imported or looked up.
2. The module cannot be imported (it is not installed, or its import fails with ``ImportError``): ``None``.
3. The module's ``BUILD_TAG`` is not this interpreter's tag (``build_tag()``: ``cp`` and the version, with
   ``t`` when ``sysconfig.get_config_var("Py_GIL_DISABLED")`` says the build is free-threaded): ``None``.
   A wheel built for the GIL interpreter is refused on a free-threaded one, and the other way round.
4. Otherwise: the module.

Nothing here opens a file, a socket or a process of its own; the import is the standard import system's.
"""

from __future__ import annotations

import importlib
import os
import sys
import sysconfig

MODULE = "csl_recursion_native"
SWITCH = "RECURSION_NATIVE"


def free_threaded_build() -> bool:
    """Whether this interpreter was built free-threaded (``Py_GIL_DISABLED``)."""
    return bool(sysconfig.get_config_var("Py_GIL_DISABLED"))


def build_tag() -> str:
    """The tag a native module built for this interpreter carries, such as ``cp312`` or ``cp314t``."""
    major, minor = sys.version_info[:2]
    return f"cp{major}{minor}" + ("t" if free_threaded_build() else "")


def probe():
    """The native module when it is enabled, importable and built for this interpreter; else ``None``."""
    if os.environ.get(SWITCH, "").strip() == "0":
        return None
    try:
        module = importlib.import_module(MODULE)
    except ImportError:
        return None
    tag = getattr(module, "BUILD_TAG", None)
    if type(tag) is not str or tag != build_tag():
        return None
    return module
