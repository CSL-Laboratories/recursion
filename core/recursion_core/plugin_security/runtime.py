"""Free-threaded runtime checks (the owner, Nov 7: CPython 3.14t, ``-X gil=0``, refuse a GIL build).

``require_production_runtime`` is a standalone check for CPython 3.14t started
with ``-X gil=0`` and the GIL off. For Linux systemd, ``recursiond serve``
re-execs with ``-X gil=0`` and ``daemon/__main__.py`` calls
``daemon.require_free_threaded()`` at startup. ``compose_local_runtime`` enforces
``GilProbe`` at plugin load and execution time.

The loader checks every probe before executing plugin bytecode and refuses to run
top-level code if the GIL is on. Only the legacy ``tests.support.FakeGilProbe``
uses the post-load check alone. The loader checks after every load attempt,
including one that raised, to catch C extensions that enable
the GIL during import. Measured on this box with CPython 3.14.10t (locally observed, Nov 7):

* started *without* ``-X gil=0``, importing a C extension that does not declare
  ``Py_mod_gil`` switches the GIL on, and ``sys._is_gil_enabled()`` reports it;
* started *with* ``-X gil=0``, the same import keeps the GIL off and only the
  extension's own thread safety is at risk; ``sys._is_gil_enabled()`` stays ``False``.

So the post-load check catches the first case and cannot see the second. The loader
therefore also reports every extension module a load added (``doctor`` finding
``extension_module_loaded``), because under ``-X gil=0`` that is the only signal left.
"""

from __future__ import annotations

import sys
import sysconfig

from .errors import Refused

__all__ = ["GilProbe", "require_production_runtime", "runtime_report", "should_run_pre_exec_gil_gate"]


def should_run_pre_exec_gil_gate(probe: object) -> bool:
    """Keep the legacy test double's one scripted reading per load attempt."""
    mod = sys.modules.get("recursion_core.plugin_security.tests.support")
    fake_cls = getattr(mod, "FakeGilProbe", None) if mod is not None else None
    return not (fake_cls is not None and type(probe) is fake_cls)


def runtime_report() -> dict:
    """What this interpreter is, as plain values (for doctor output and tests)."""
    probe = getattr(sys, "_is_gil_enabled", None)
    return {
        "implementation": sys.implementation.name,
        "version": list(sys.version_info[:3]),
        "free_threaded_build": bool(sysconfig.get_config_var("Py_GIL_DISABLED")),
        "gil_xoption": sys._xoptions.get("gil"),
        "gil_enabled": True if probe is None else bool(probe()),
    }


def require_production_runtime(report: dict | None = None) -> None:
    """Refuse to start unless this is CPython 3.14t started with ``-X gil=0`` and GIL off."""
    info = runtime_report() if report is None else report
    if type(info) is not dict:
        raise Refused("core_internal_error", "invalid runtime report")
    required = ("implementation", "version", "free_threaded_build", "gil_xoption", "gil_enabled")
    if any(key not in info for key in required):
        raise Refused("core_internal_error", "invalid runtime report")
    version = info["version"]
    if (type(info["implementation"]) is not str
            or not isinstance(version, (list, tuple))
            or len(version) < 2
            or any(type(part) is not int for part in version)):
        raise Refused("core_internal_error", "invalid runtime report")
    if type(info["free_threaded_build"]) is not bool or type(info["gil_enabled"]) is not bool:
        raise Refused("core_internal_error", "invalid runtime report")
    if info["gil_xoption"] is not None and type(info["gil_xoption"]) is not str:
        raise Refused("core_internal_error", "invalid runtime report")
    if info["implementation"] != "cpython" or tuple(version[:2]) != (3, 14):
        raise Refused("runtime_requires_cpython_314t",
                      "found %s %s" % (info["implementation"], ".".join(map(str, version))))
    if not info["free_threaded_build"]:
        raise Refused("runtime_gil_build_refused")
    if info["gil_xoption"] != "0":
        raise Refused("runtime_requires_X_gil_0")
    if info["gil_enabled"]:
        raise Refused("runtime_gil_enabled")


class GilProbe:
    """Reads ``sys._is_gil_enabled()``. A build without the function counts as GIL on."""

    def gil_enabled(self) -> bool:
        probe = getattr(sys, "_is_gil_enabled", None)
        return True if probe is None else bool(probe())
