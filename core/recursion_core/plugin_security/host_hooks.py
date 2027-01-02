"""Registers the out-of-process plugin broker with a composition, and the two checks made before an install.

``register(hooks)`` adds one service, ``plugin_broker``. Registering and starting it opens nothing and imports
nothing heavy: the broker is made the first time something asks for it, and until then ``stop`` has nothing to end.
No start registrant is added, so the run start path stays as it is.

``evaluate_upgrade_diff`` and ``resolve_registry_plugin`` are the questions an install asks: does this release want
more than the installed one, and which one listed registry holds this plugin.

Imports stay inside the functions so that a daemon start pays for none of this.
"""

from __future__ import annotations

import threading
import weakref

__all__ = ["PluginBrokerService", "broker_of", "evaluate_upgrade_diff", "register", "resolve_registry_plugin"]

SERVICE_NAME = "plugin_broker"
_OPTIONS = frozenset({"policy", "core", "gate", "wait", "reserved", "transport_factory"})

# The service each composition registered. Weak: a composition that is gone frees its service.
_SERVICES: weakref.WeakKeyDictionary = weakref.WeakKeyDictionary()


class PluginBrokerService:
    """Holds one composition's broker between ``start`` and ``stop``."""

    name = SERVICE_NAME

    def __init__(self) -> None:
        self.ready = False
        self._lock = threading.Lock()
        self._options: dict = {}
        self._broker = None

    def configure(self, **options) -> None:
        """Name what the broker is made with (``policy``, ``core``, ``gate``, ``wait``, ``reserved``).

        Before its first use only. Unset, the broker grants nothing and refuses each sensitive use.
        """
        unknown = set(options) - _OPTIONS
        if unknown:
            raise TypeError(f"unknown broker options: {', '.join(sorted(unknown))}")
        with self._lock:
            if self._broker is not None:
                raise RuntimeError("the plugin broker is already in use; configure it before its first use")
            self._options.update(options)

    @property
    def broker(self):
        """The broker, made on first use. ``Refused`` (``unavailable``) while the service is not started."""
        with self._lock:
            if not self.ready:
                from .errors import Refused
                raise Refused("unavailable", "plugin_broker_stopped")
            if self._broker is None:
                from recursion_core.plugin_host.broker_session import OutOfProcessPluginBroker
                self._broker = OutOfProcessPluginBroker(**self._options)
            return self._broker

    def start(self, context) -> None:
        with self._lock:
            self.ready = True

    def stop(self, context) -> None:
        """End every plugin host and cut every socket handed to one. Returns once none is left.

        A stop that raised keeps the broker, so the next one goes on with what is left.
        """
        with self._lock:
            self.ready = False
            broker = self._broker
        if broker is None:
            return
        broker.stop()
        with self._lock:
            if self._broker is broker:
                self._broker = None


def broker_of(hooks) -> PluginBrokerService:
    """The service registered into this composition. ``KeyError`` when it has none."""
    service = _SERVICES.get(hooks)
    if service is not None:
        return service
    for service in getattr(hooks, "_services", ()):  # a daemon start registers a stand-in, made real on first use
        if getattr(service, "name", None) == SERVICE_NAME and hasattr(service, "_materialize"):
            return service._materialize()
    raise KeyError(hooks)


def evaluate_upgrade_diff(installed_caps: object, candidate_caps: object):
    """The ``CapabilityDiff`` of an upgrade: it goes on by itself only when ``auto_upgrade``."""
    from . import capability_diff
    return capability_diff.diff_upgrade(installed_caps, candidate_caps)


def resolve_registry_plugin(store, plugin_id: str, probe):
    """The one listed registry that holds ``plugin_id``; none or several is a refusal, never a guess.

    ``probe(registry)`` says whether it holds the plugin, and only ``True`` itself counts as yes.
    """
    from . import registry_list
    return registry_list.choose(registry_list.load(store), plugin_id, lambda registry: probe(registry) is True)


def register(hooks) -> None:
    service = PluginBrokerService()
    hooks.service(service)
    _SERVICES[hooks] = service
