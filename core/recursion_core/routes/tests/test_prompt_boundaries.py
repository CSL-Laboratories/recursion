import unittest
from types import MappingProxyType

from recursion_core.routes import serving_profile as serving


class PromptBoundaries(unittest.TestCase):
    def test_mapping_records_match_dicts(self):
        def compile_with(tool, message):
            return serving.compile_prompt(
                system="s", tools=[tool({"name": "read"})], facts={}, rules=[],
                history=[message({"role": "user", "text": "hi"})], tail={})

        expected = compile_with(dict, dict)
        self.assertEqual(compile_with(MappingProxyType, dict), expected)
        self.assertEqual(compile_with(dict, MappingProxyType), expected)

    def test_marks_with_empty_history(self):
        prompt = serving.compile_prompt(system="s", tools=[], facts={}, rules=[], history=[], tail={})
        profile = serving.PROFILES["gemini_context_cache_v1"]
        ends = (len(prompt.tiers[0]), len(prompt.stable))
        self.assertEqual(serving.breakpoints(profile, prompt), ends)
        self.assertEqual(serving.breakpoints(profile._replace(max_breakpoints=1), prompt), ends[1:])
        self.assertEqual(serving.breakpoints(profile._replace(max_breakpoints=0), prompt), ())


if __name__ == "__main__":
    unittest.main()
