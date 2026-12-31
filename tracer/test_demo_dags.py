import unittest

from tracer.demo_dags import build_demo, presets
from tracer.dag_schema import digest


class DemoDagTests(unittest.TestCase):
    def test_presets_are_fixed_and_synthetic(self):
        self.assertEqual(
            {p["preset_id"] for p in presets()}, {"bridge", "divergence", "loop"}
        )
        for preset in ("bridge", "divergence", "loop"):
            dag = build_demo(preset)
            self.assertEqual(dag["provenance_class"], "synthetic_fixture")
            self.assertTrue(dag["tape"]["transfers"])
            self.assertEqual(dag["tape_sha256"], digest(dag["tape"]))
            self.assertTrue(any(n["expandable"] for n in dag["nodes"]))

    def test_bridge_scenario_has_correlated_cross_chain_hop_and_open_thor_gap(self):
        dag = build_demo("bridge")
        across = [e for e in dag["edges"] if e.get("bridge_protocol") == "across-v3"]
        self.assertTrue(
            any(e["chain_id"] == 1 and e["leg_type"] == "bridge_out" for e in across)
        )
        self.assertTrue(
            any(e["chain_id"] == 42161 and e["leg_type"] == "bridge_in" for e in across)
        )
        self.assertTrue(any("THORChain" in n.get("label", "") for n in dag["nodes"]))

    def test_divergence_and_loop_scenarios_include_distinct_structures(self):
        divergence = build_demo("divergence")
        loop = build_demo("loop")
        self.assertTrue(
            any(p["pattern_type"] == "fan_out" for p in divergence["patterns"])
        )
        self.assertTrue(
            any(p["pattern_type"] == "round_trip_loop" for p in loop["patterns"])
        )


if __name__ == "__main__":
    unittest.main()
