import threading
import unittest
from unittest.mock import Mock, patch

from recursion_core.daemon import host_units as h


class OverlappingStops(unittest.TestCase):
    def test_both_stops_observe_the_same_late_host(self):
        from concurrent.futures import ThreadPoolExecutor

        manager = Mock()
        with patch.object(h, "require_launcher_platform"):
            units = h.PluginHostUnits(manager, ".", None, stop_confirm_s=10)
        waiting, proofs = set(), set()
        ready = threading.Event()
        watch = units._watch

        def observe(mine):
            tokens = watch(mine)
            waiting.add(threading.get_ident())
            if len(waiting) == 2:
                ready.set()
            return tokens

        def launch(*args, **kwargs):
            stops.extend(pool.submit(units.stop, "p") for _ in range(2))
            self.assertTrue(ready.wait(5))
            return Mock()

        def confirm(hosts, deadline=None):
            if hosts:
                proofs.add(threading.get_ident())

        stops = []
        units._watch, units._confirm_all = observe, confirm
        manager.start_piped.side_effect = launch
        manager.unit_identity.return_value = ("", 0)
        manager.unit_states.return_value = {}
        with (patch.object(h.hc, "DaemonEnd"),
              patch.object(h, "_unit_path_ok", return_value=True),
              patch.object(h, "private_dir"),
              patch.object(h.os, "rmdir"),
              patch.object(h, "socket") as sockets,
              patch.object(h.HostUnit, "receive", return_value=None),
              patch.object(h.HostUnit, "start_refusal", return_value=None),
              ThreadPoolExecutor(2) as pool):
            sockets.socketpair.return_value = Mock(), Mock()
            with self.assertRaises(h.HostUnavailable):
                units._start("p", ({}, {}))
            self.assertEqual([f.result(5) for f in stops], [[], []])
        self.assertEqual(len(waiting), 2)
        self.assertTrue(waiting <= proofs)
