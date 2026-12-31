import unittest

from tracer.dag_schema import digest
from tracer.field_replay import _CASES, scenario, scorecard


class FieldReplayTests(unittest.TestCase):
    def test_five_pinned_reproducible_conserved_scenarios(self):
        s = scorecard()
        self.assertEqual(len(s["cases"]), 5)
        hashes = [scenario(key)["tape_sha256"] for key in _CASES]
        self.assertEqual(len(set(hashes)), 5)
        self.assertEqual(
            s["content_sha256"],
            digest({k: v for k, v in s.items() if k != "content_sha256"}),
        )
        for c in s["cases"]:
            self.assertTrue(c["fifo_conserved"])
            self.assertTrue(c["haircut_conserved"])
            self.assertTrue(c["reproducible"])


if __name__ == "__main__":
    unittest.main()
