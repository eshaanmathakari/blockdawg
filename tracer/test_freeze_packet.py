import copy

import unittest

from tracer.demo_dags import build_demo
from tracer.freeze_packet import build_packet, export_packet
from tracer.verify_freeze_packet import verify


class FreezePacketTests(unittest.TestCase):
    def test_packet_exports_are_deterministic_and_safe(self):
        for preset in ("bridge", "divergence", "loop"):
            with self.subTest(preset=preset):
                dag = build_demo(preset)
                packet = build_packet(dag)
                self.assertEqual(build_packet(dag), packet)
                self.assertEqual(packet["provenance_class"], "synthetic_fixture")
                self.assertIs(packet["incident_summary"]["fifo_balanced"], True)
                self.assertIs(packet["incident_summary"]["haircut_balanced"], True)
                for fmt in ("json", "md", "csv", "html"):
                    exported = export_packet(packet, fmt)
                    self.assertIsInstance(exported, str)
                    self.assertTrue(exported)
                    self.assertNotIn("<script", exported.lower())
                verify(packet, dag)

    def test_tamper_is_detected(self):
        dag = build_demo("divergence")
        packet = build_packet(dag)
        damaged = copy.deepcopy(packet)
        damaged["incident_summary"]["seed_count"] += 1
        with self.assertRaisesRegex(ValueError, "packet SHA-256"):
            verify(damaged, dag)

    def test_fixture_scenarios_have_expansion_tape_and_sources_are_honest(self):
        for preset in ("bridge", "divergence", "loop"):
            dag = build_demo(preset)
            self.assertTrue(dag["tape"]["transfers"])
            self.assertTrue(dag["tape_sha256"])
        labels = build_demo("bridge")["tape"]["labels"]
        for label in labels.values():
            if label["label_tier"] != "synthetic":
                self.assertTrue(label["label_source"].startswith("https://"))


if __name__ == "__main__":
    unittest.main()
