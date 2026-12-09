"""CSL-941: the plugin's turn while the end of a host it ended is proven.

* CSL-941: a call that ends its host gives the kill under the plugin's turn and proves the end once that turn is let
  go: the plugin's next call is answered while the proof still reads the system, and the call that ended the host
  still returns only after its proof.

Every host here is a thread of the test on a copy of the host's end of the channel; no unit, no process and no
plugin code is started. Everything lives in one temporary folder of the test's own.
"""
from __future__ import annotations

import logging
import threading
import unittest

from recursion_core.daemon import host_units
from recursion_core.daemon.tests import test_host_start as hs
from recursion_core.daemon.tests import test_host_unit_calls as tc

JOIN_S = hs.JOIN_S
PROOF_S = 4.0  # the Stop bound of the turn test: its held proof reads that long at most (a test figure)


class HeldProof(tc.Hosts):
    """tc.Hosts whose read of the FIRST host's unit after its kill waits until the test lets it go (at most the read's
    own bound): a proof still reading the system. Each kill notes whether the plugin's turn was held."""

    def __init__(self, test, modes):
        super().__init__(test, modes)
        self.reading, self.go, self.units, self.kill_under_turn = threading.Event(), threading.Event(), None, []
        test.addCleanup(self.go.set)

    def kill_cgroup(self, group, unit):
        if self.units is not None:
            self.kill_under_turn.append(self.units._turns['stand.in'].locked())
        return super().kill_cgroup(group, unit)

    def unit_states(self, units, timeout_s):
        if self.started and self.started[0] in units:
            self.reading.set()
            self.go.wait(min(timeout_s, hs.CHILD_LIMIT_S))
        return super().unit_states(units, timeout_s)


@unittest.skipUnless(hs.LINUX, 'plugin host units are Linux only')
class TheProofOfAnEndedHostHoldsNoTurn(tc._Units):
    def test_the_next_call_is_answered_while_the_ended_hosts_proof_still_reads(self):
        hosts = HeldProof(self, ['hang', 'answers'])
        units = self.units(hosts, call_deadline_s=0.3, start_deadline_s=5, stop_confirm_s=PROOF_S)
        hosts.units = units
        units.start('stand.in', *hs.package(hs.POLITE))
        with self.assertLogs(host_units.log, logging.ERROR):
            ending, first = hs.in_thread(lambda: units.call('stand.in', 'operator', {'command': 'x'}))
            self.assertTrue(hosts.reading.wait(JOIN_S), 'the ended host was never proven')
            answering, second = hs.in_thread(lambda: units.call('stand.in', 'operator', {'command': 'next'}))
            answering.join(PROOF_S / 2)
            alive, still_proving = answering.is_alive(), ending.is_alive()
            hosts.go.set()
            for thread in (ending, answering):
                thread.join(JOIN_S)
        self.assertFalse(alive, "the plugin's next call waited behind the proof of the host the first call ended")
        self.assertEqual((second['value']['type'], second['value']['value']), ('result', 2))
        self.assertTrue(still_proving, 'the call that ended its host went on before its proof')
        self.assertEqual(first['error'].reason, 'timed_out')
        self.assertEqual(hosts.kill_under_turn[:1], [True])  # the kill itself is still given under the turn


if __name__ == '__main__':
    unittest.main()
