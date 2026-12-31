import unittest
from tracer.laundering_patterns import detect_patterns


class PatternTests(unittest.TestCase):
    def test_structural_tags(self):
        nodes = {
            f"n{i}": {"entity_class": "unlabelled", "is_loopback": False}
            for i in range(5)
        }
        nodes["n4"]["entity_class"] = "cex_deposit"
        edges = []
        for i in range(4):
            edges.append(
                {
                    "edge_id": f"e{i}",
                    "source_node_id": f"n{i}",
                    "target_node_id": f"n{i + 1}",
                    "leg_type": "native",
                    "pattern_tags": [],
                }
            )
        tags = {p["pattern_type"] for p in detect_patterns(nodes, edges)}
        self.assertIn("peel_chain", tags)
        self.assertIn("cex_cashout", tags)

    def test_fan_in_out_and_bridge(self):
        nodes = {
            f"n{i}": {"entity_class": "unlabelled", "is_loopback": False}
            for i in range(4)
        }
        edges = [
            {
                "edge_id": "a",
                "source_node_id": "n0",
                "target_node_id": "n1",
                "leg_type": "bridge_out",
            },
            {
                "edge_id": "b",
                "source_node_id": "n0",
                "target_node_id": "n2",
                "leg_type": "native",
            },
            {
                "edge_id": "c",
                "source_node_id": "n1",
                "target_node_id": "n3",
                "leg_type": "native",
            },
            {
                "edge_id": "d",
                "source_node_id": "n2",
                "target_node_id": "n3",
                "leg_type": "native",
            },
        ]
        tags = {p["pattern_type"] for p in detect_patterns(nodes, edges)}
        self.assertTrue({"fan_out", "fan_in", "cross_chain_bridge"} <= tags)


if __name__ == "__main__":
    unittest.main()
