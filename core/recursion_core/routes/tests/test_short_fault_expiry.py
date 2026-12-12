import unittest

from recursion_core.routes import contract
from recursion_core.routes.breaker import ConnectionBreaker


class ExpiryTest(unittest.TestCase):
    def test_one_time_tenants_expire(self):
        now = 0
        breaker = ConnectionBreaker(lambda: now, short_fault_s=10)
        for tenant in ("a", "b"):
            breaker.record("c", "m", tenant, {"code": contract.SHORT_FAULT})
            now += 6
        breaker.record("c", "m", "d", {"code": contract.SHORT_FAULT})
        self.assertNotIn(("c", "m", "a"), breaker._short)
        self.assertFalse(breaker.admit("c", "m", "b")["admitted"])
