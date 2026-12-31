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
    """Refuse to start unless this is CPython 3.14t started with ``-X gil=0`` and GIL off.

    A report is read as strictly as it is written: a field that is missing or of another type says nothing, so it
    is refused as the field it stands for (a ``gil_enabled`` of ``None`` is not a GIL that is off)."""
    info = runtime_report() if report is None else report
    if type(info) is not dict:
        raise Refused("runtime_requires_cpython_314t", "the runtime report is not a dict")
    name, version, option = info.get("implementation"), info.get("version"), info.get("gil_xoption")
    if (type(name) is not str or (type(version) is not list and type(version) is not tuple)
            or not all(type(part) is int for part in version)):
        raise Refused("runtime_requires_cpython_314t", "the runtime report names no version")
    if name != "cpython" or tuple(version[:2]) != (3, 14):
        raise Refused("runtime_requires_cpython_314t", "found %s %s" % (name, ".".join(map(str, version))))
    if info.get("free_threaded_build") is not True:
        raise Refused("runtime_gil_build_refused")
    if type(option) is not str or option != "0":
        raise Refused("runtime_requires_X_gil_0")
    if info.get("gil_enabled") is not False:
        raise Refused("runtime_gil_enabled")


class GilProbe:
    """Reads ``sys._is_gil_enabled()``. A build without the function counts as GIL on."""

    def gil_enabled(self) -> bool:
        probe = getattr(sys, "_is_gil_enabled", None)
        return True if probe is None else bool(probe())
