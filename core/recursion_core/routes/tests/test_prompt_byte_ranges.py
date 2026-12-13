import unittest

from recursion_core.routes.prefix_sim import CHUNK, PrefixCacheSimulator, common_prefix
from recursion_core.routes.serving_profile import PROFILES, Profile, Prompt, breakpoints


class PromptByteTests(unittest.TestCase):
    def test_shared_bytes(self):
        for n in (0, 1, 15, 16, 17, 255, 2048, CHUNK - 1, CHUNK, CHUNK + 1, 2 * CHUNK):
            head = b"\xc3\xa9" * (n // 2) + b"x" * (n % 2)
            left = head + b"\x00" + b"a" * CHUNK
            self.assertEqual(common_prefix(left, head + b"\xff" + b"a" * CHUNK), n)
            self.assertEqual(common_prefix(head, left), n)
            self.assertEqual(common_prefix(left, head), n)
            self.assertEqual(common_prefix(head, head), n)

    def test_tier_boundaries(self):
        p = Prompt((b"a", b"", b"\xc3\xa9", b"tail"), (0, 0, 0))
        self.assertEqual(p.data, b"a\xc3\xa9tail")
        single = Profile("single_mark", "byok_api", 1, 512, 600, True)
        for profile, marks in ((PROFILES["anthropic_messages_v1"], (1, 3)), (single, (3,)),
                               (PROFILES["vllm_apc_v1"], ())):
            self.assertEqual(breakpoints(profile, p), marks)
        sim = PrefixCacheSimulator(PROFILES["vllm_apc_v1"])
        sim.observe(p)
        sim.observe(p._replace(tiers=(*p.tiers[:3], b"turn")))
        self.assertEqual(sim.meters()["shared_bytes"], 4)
        self.assertEqual(sim.meters()["stable_hits"], 1)
        self.assertEqual(sim.report()["unexpected_prefix_breaks"], 0)
