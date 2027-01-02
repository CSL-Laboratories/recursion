"""The daemon's composition defers the plugin broker: a cold start imports no plugin package."""

from __future__ import annotations

import gc
import importlib.machinery
import importlib.util
import subprocess
import sys
import sysconfig
import tempfile
import textwrap
import threading
import unittest
import weakref
from pathlib import Path
from unittest import mock

from recursion_core.control import hooks as control_hooks
from recursion_core.daemon import _crossos_plugins as plugins

CORE = Path(__file__).resolve().parents[3]
HOST_HOOKS = "recursion_core.plugin_security.host_hooks"
LOAD = dict(control_hooks._LOADERS)[HOST_HOOKS]
ABSENT = "recursion_core.plugin_security.no_such_hooks"
BUILTIN, FROZEN, PATHS = (importlib.machinery.BuiltinImporter, importlib.machinery.FrozenImporter,
                          importlib.machinery.PathFinder)


class RegistryFinder:
    """Stands in for ``WindowsRegistryFinder`` where the interpreter has none. It finds nothing."""

    @classmethod
    def find_spec(cls, fullname, path=None, target=None):
        return None


def _isolated(code):
    """Run ``code`` in a fresh interpreter that sees only the standard library and this tree."""
    cmd = [sys.executable, "-I", "-S", "-B"]
    if sysconfig.get_config_var("Py_GIL_DISABLED"):
        cmd.extend(("-X", "gil=0"))
    body = "import sys\nsys.path.insert(0, sys.argv[1])\n" + textwrap.dedent(code)
    # A script, not -c: Python 3.14 preloads linecache for -c.
    with tempfile.TemporaryDirectory(prefix="cold-broker-") as tmp:
        script = Path(tmp) / "probe.py"
        script.write_text(body, encoding="ascii", newline="\n")
        child = subprocess.run([*cmd, str(script), str(CORE)], capture_output=True, text=True, timeout=60, check=False)
    if child.returncode:
        raise AssertionError(f"child exited {child.returncode}\n{child.stdout}{child.stderr}")


class LazyCase(unittest.TestCase):
    """``host_hooks`` is not imported yet, as at a cold start; this process's own copy is put back after."""

    def setUp(self):
        before = importlib.import_module(HOST_HOOKS)
        package = sys.modules["recursion_core.plugin_security"]
        self.addCleanup(setattr, package, "host_hooks", before)
        self.addCleanup(sys.modules.__setitem__, HOST_HOOKS, before)
        del sys.modules[HOST_HOOKS], package.host_hooks
        # The test runner may add finders of its own; a daemon start has the interpreter's three.
        patch = mock.patch.object(sys, "meta_path", [BUILTIN, FROZEN, PATHS])
        patch.start()
        self.addCleanup(patch.stop)

    def compose(self):
        hooks = plugins.compose_crossos_hooks()
        [service] = [s for s in hooks._services if s.name == "plugin_broker"]
        return hooks, service

    def start(self, hooks):
        """Start only the broker's service: the others need a live daemon."""
        hooks._services[:] = [s for s in hooks._services if s.name == "plugin_broker"]
        hooks.start_services(None)


class ColdBootTests(unittest.TestCase):
    CYCLE = """
        {before}
        from recursion_core.daemon._crossos_plugins import _LazyPluginBrokerService, compose_crossos_hooks
        hooks = compose_crossos_hooks()
        assert [type(s) for s in hooks._services if s.name == "plugin_broker"] == [_LazyPluginBrokerService]
        hooks._services[:] = [s for s in hooks._services if s.name == "plugin_broker"]
        seen = [hooks.service_ready("plugin_broker")]
        hooks.start_services(None)
        seen.append(hooks.service_ready("plugin_broker"))
        hooks.stop_services(None)
        seen.append(hooks.service_ready("plugin_broker"))
        assert seen == [False, True, False], seen
        loaded = sorted(m for m in sys.modules
                        if m.startswith(("recursion_core.plugin_security", "recursion_core.plugin_host", "cryptography")))
        assert not loaded, loaded
    """

    def test_compose_start_stop_imports_no_plugin_package(self):
        _isolated(self.CYCLE.format(before="pass"))

    def test_the_same_with_the_windows_registry_finder_installed(self):
        _isolated(self.CYCLE.format(before="""
        import importlib.machinery as machinery
        finder = getattr(machinery, "WindowsRegistryFinder", None)
        if finder is None or sys.platform != "win32":
            class finder:
                find_spec = classmethod(lambda cls, fullname, path=None, target=None: None)
            machinery.WindowsRegistryFinder = finder
        sys.meta_path[:] = [machinery.BuiltinImporter, machinery.FrozenImporter, finder, machinery.PathFinder]
        """))


class OnDiskTests(LazyCase):
    def check(self, name=HOST_HOOKS, load=LOAD):
        return plugins._registrant_on_disk(name, load)

    def verdicts(self, meta_path):
        with mock.patch.object(sys, "meta_path", meta_path):
            return self.check(), self.check(ABSENT)

    def test_both_standard_finder_lists_are_answered(self):
        for registry in {getattr(importlib.machinery, "WindowsRegistryFinder", RegistryFinder), RegistryFinder}:
            with mock.patch.object(importlib.machinery, "WindowsRegistryFinder", registry, create=True):
                for finders in ([BUILTIN, FROZEN, PATHS], [BUILTIN, FROZEN, registry, PATHS]):
                    with self.subTest(finders=finders):
                        self.assertEqual(self.verdicts(finders), (True, False))

    def test_any_other_finder_list_is_undecided(self):
        class Custom(PATHS):
            pass

        class CustomRegistry(RegistryFinder):
            pass

        reg = RegistryFinder
        lists = (
            [], [PATHS], [BUILTIN, FROZEN], [BUILTIN, PATHS],                                    # one is gone
            [Custom, BUILTIN, FROZEN, PATHS], [BUILTIN, FROZEN, PATHS, Custom],                  # one is added
            [BUILTIN, FROZEN, Custom, PATHS], [BUILTIN, FROZEN, reg, PATHS, Custom],
            [BUILTIN, FROZEN, reg, reg, PATHS], [BUILTIN, FROZEN, reg, Custom, PATHS],
            [BUILTIN, FROZEN, Custom], [BUILTIN, FROZEN, reg, Custom],                           # one is replaced
            [BUILTIN, FROZEN, CustomRegistry, PATHS], [BUILTIN, FROZEN, reg(), PATHS],
            [FROZEN, BUILTIN, PATHS], [PATHS, BUILTIN, FROZEN],                                  # the order differs
            [BUILTIN, FROZEN, PATHS, reg], [BUILTIN, reg, FROZEN, PATHS], [reg, BUILTIN, FROZEN, PATHS],
        )
        with mock.patch.object(importlib.machinery, "WindowsRegistryFinder", reg, create=True):
            for finders in lists:
                with self.subTest(finders=finders):
                    self.assertEqual(self.verdicts(finders), (None, None))

    def test_without_a_registry_finder_only_the_three_are_standard(self):
        with mock.patch.object(importlib.machinery, "WindowsRegistryFinder", None, create=True):
            self.assertEqual(self.verdicts([BUILTIN, FROZEN, PATHS]), (True, False))
            self.assertEqual(self.verdicts([BUILTIN, FROZEN, RegistryFinder, PATHS]), (None, None))
            self.assertEqual(self.verdicts([BUILTIN, FROZEN, None, PATHS]), (None, None))

    def test_an_import_or_a_patch_makes_it_undecided(self):
        self.assertIs(self.check(), True)
        self.assertIsNone(self.check(load=lambda: None))
        with mock.patch.object(importlib.util, "find_spec", lambda name, package=None: None):
            self.assertIsNone(self.check())
        with mock.patch.object(sys.modules["recursion_core"], "__path__", [str(CORE / "elsewhere")]):
            self.assertIsNone(self.check())
        with mock.patch.dict(sys.modules, {HOST_HOOKS: mock.Mock()}):
            self.assertIsNone(self.check())

    def test_missing_registrant_is_the_false_answer_only(self):
        self.assertIs(plugins._missing_registrant(ABSENT, LOAD), True)
        self.assertIs(plugins._missing_registrant(HOST_HOOKS, LOAD), False)
        with mock.patch.object(sys, "meta_path", []):
            self.assertIs(plugins._missing_registrant(ABSENT, LOAD), False)


class BypassTests(LazyCase):
    def test_an_imported_registrant_registers_itself(self):
        from recursion_core.plugin_security import host_hooks
        hooks, service = self.compose()
        self.assertIs(type(service), host_hooks.PluginBrokerService)
        self.assertIs(host_hooks.broker_of(hooks), service)

    def test_a_patched_find_spec_is_asked(self):
        real, asked = importlib.util.find_spec, []

        def find_spec(name, package=None):
            asked.append(name)
            return None if name == HOST_HOOKS else real(name, package)

        with mock.patch.object(importlib.util, "find_spec", find_spec):
            hooks = plugins.compose_crossos_hooks()
        self.assertIn(HOST_HOOKS, asked)
        self.assertNotIn("plugin_broker", [s.name for s in hooks._services])

    def test_a_patched_loader_is_called(self):
        module = mock.Mock()
        load = mock.Mock(return_value=module)
        with mock.patch.object(control_hooks, "_LOADERS", ((HOST_HOOKS, load),)):
            hooks = plugins.compose_crossos_hooks()
        load.assert_called_once_with()
        module.register.assert_called_once_with(hooks)


class MaterializeTests(LazyCase):
    def test_broker_of_gives_the_started_service_and_stop_ends_it(self):
        hooks, lazy = self.compose()
        self.assertIs(type(lazy), plugins._LazyPluginBrokerService)
        self.start(hooks)
        self.assertNotIn(HOST_HOOKS, sys.modules)
        from recursion_core.plugin_security import host_hooks
        self.assertNotIn(hooks, host_hooks._SERVICES)
        real = host_hooks.broker_of(hooks)
        self.assertIs(type(real), host_hooks.PluginBrokerService)
        self.assertIs(real.ready, True)
        self.assertIs(host_hooks._SERVICES[hooks], real)
        self.assertIs(host_hooks.broker_of(hooks), real)
        self.assertIs(lazy._materialize(), real)
        broker = real.broker
        self.assertIs(lazy.broker, broker)
        with mock.patch.object(broker, "stop", wraps=broker.stop) as stop:
            hooks.stop_services(None)
        stop.assert_called_once_with()
        self.assertIsNone(real._broker)
        self.assertEqual((real.ready, lazy.ready, hooks.service_ready("plugin_broker")), (False, False, False))

    def test_ready_follows_a_direct_start_and_stop(self):
        hooks, lazy = self.compose()
        from recursion_core.plugin_security import host_hooks
        real = host_hooks.broker_of(hooks)
        self.assertEqual((real.ready, lazy.ready), (False, False))
        self.start(hooks)
        self.assertEqual((real.ready, hooks.service_ready("plugin_broker")), (True, True))
        real.stop(None)
        self.assertIs(hooks.service_ready("plugin_broker"), False)
        real.start(None)
        self.assertIs(hooks.service_ready("plugin_broker"), True)
        hooks.stop_services(None)
        self.assertIs(real.ready, False)

    def test_configure_and_broker_behave_as_on_the_real_service(self):
        hooks, lazy = self.compose()
        from recursion_core.plugin_security import host_hooks
        from recursion_core.plugin_security.errors import Refused
        self.assertRaises(TypeError, lazy.configure, unknown=1)
        lazy.configure(wait=3)
        self.assertEqual(host_hooks.broker_of(hooks)._options, {"wait": 3})
        with self.assertRaises(Refused) as caught:
            lazy.broker
        self.assertEqual((caught.exception.code, caught.exception.detail), ("unavailable", "plugin_broker_stopped"))

    def test_stop_before_first_use_leaves_a_stopped_service(self):
        hooks, lazy = self.compose()
        self.start(hooks)
        hooks.stop_services(None)
        self.assertNotIn(HOST_HOOKS, sys.modules)
        self.assertIs(lazy._materialize().ready, False)

    def test_the_real_stop_runs_outside_the_lock(self):
        _, lazy = self.compose()
        real, held = lazy._materialize(), []
        with mock.patch.object(real, "stop", lambda context: held.append(lazy._lock.locked())):
            lazy.stop(None)
        self.assertEqual(held, [False])

    def test_a_composition_without_the_service_is_a_key_error(self):
        from recursion_core.plugin_security import host_hooks
        with self.assertRaises(KeyError):
            host_hooks.broker_of(control_hooks.bare())


class LifetimeTests(LazyCase):
    def collected(self, *, used):
        hooks, lazy = self.compose()
        if used:
            lazy._materialize()
        gone = weakref.ref(hooks)
        del hooks
        gc.collect()
        self.assertIsNone(gone(), "the service kept its composition alive")
        return lazy

    def test_dropping_the_composition_frees_it(self):
        lazy = self.collected(used=False)
        self.assertIsNone(lazy._hooks_ref())
        self.assertIs(lazy._materialize().ready, False)     # still usable, and registered nowhere

    def test_dropping_it_after_first_use_frees_it_and_its_entry(self):
        from recursion_core.plugin_security import host_hooks
        sys.modules.pop(HOST_HOOKS)
        before = len(host_hooks._SERVICES)
        self.collected(used=True)
        self.assertEqual(len(host_hooks._SERVICES), before)


class ConcurrencyTests(LazyCase):
    def test_eight_first_users_get_one_service(self):
        from recursion_core.plugin_security import host_hooks
        made, real_init = [], host_hooks.PluginBrokerService.__init__

        def counted(service):
            made.append(service)
            real_init(service)

        for _ in range(25):
            sys.modules.pop(HOST_HOOKS, None)
            hooks, lazy = self.compose()
            self.assertIs(type(lazy), plugins._LazyPluginBrokerService)
            sys.modules[HOST_HOOKS] = host_hooks
            self.start(hooks)
            made.clear()
            barrier, found = threading.Barrier(8, timeout=30), []

            def ask():
                barrier.wait()
                found.append(host_hooks.broker_of(hooks))

            with mock.patch.object(host_hooks.PluginBrokerService, "__init__", counted):
                threads = [threading.Thread(target=ask) for _ in range(8)]
                for thread in threads:
                    thread.start()
                for thread in threads:
                    thread.join(30)
            self.assertEqual((len(found), len(made)), (8, 1))
            self.assertTrue(all(service is made[0] and service.ready for service in found))
            self.assertIs(host_hooks._SERVICES[hooks], made[0])
            hooks.stop_services(None)
            self.assertIs(made[0].ready, False)
        if sysconfig.get_config_var("Py_GIL_DISABLED") and sys.flags.gil == 0:
            self.assertFalse(sys._is_gil_enabled())


if __name__ == "__main__":
    unittest.main()
