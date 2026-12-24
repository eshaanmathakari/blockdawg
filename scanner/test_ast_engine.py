import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

from scanner.ast_engine import annotations, function_at
from scanner.schema import sha256_hex

SOURCE = """// π
contract Sample {
  function sender() external view returns (address) {
    require(tx.origin == msg.sender); return msg.sender;
  }
}
"""


class ChecklistTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        root = Path(folder.name)
        self.source = root / "Sample.sol"
        self.source.write_bytes(SOURCE.encode())
        self.info = root / "info.json"
        self.plan = root / "plan.md"
        self.request = {"language": "Solidity", "sources": {"Sample.sol": {"content": SOURCE}},
                        "settings": {"outputSelection": {"*": {"": ["ast"]}}}}
        start = SOURCE.encode().index(b"function")
        size = SOURCE.encode().index(b"}") + 1 - start
        fn = {"nodeType": "FunctionDefinition", "name": "sender", "src": f"{start}:{size}:0"}
        contract = {"nodeType": "ContractDefinition", "name": "Sample", "nodes": [fn]}
        self.output = {"sources": {"Sample.sol": {"id": 0, "ast": {"nodes": [contract]}}}}

    def run_cli(self, *args):
        return subprocess.run([sys.executable, "-B", "-S", "-m", "scanner.cli",
                               self.source, *args], capture_output=True, text=True, check=True)

    def check_plan(self):
        self.info.write_text(json.dumps({"input": self.request, "output": self.output}))
        report = self.plan.with_suffix(".json")
        baseline = self.run_cli().stdout
        self.run_cli("--ast-input", self.info, "--forge-checklist", self.plan, "--out", report)
        self.assertEqual(report.read_text(), baseline)
        self.assertIn("Sample.sender", self.plan.read_text())
        self.assertNotIn("require(tx.origin", self.plan.read_text())

    def test_offline(self):
        self.check_plan()
        self.assertFalse(annotations(self.info, {"Sample.sol": sha256_hex("stale")}))
        self.assertIsNone(function_at([(1, 3, "A.a"), (3, 4, "A.b")], 3))

    def test_fallback(self):
        for content in ("{", '{"output":{"errors":[{"severity":"error"}]}}'):
            self.info.write_text(content)
            result = self.run_cli("--ast-input", self.info, "--forge-checklist", self.plan)
            self.assertIn("0 files", result.stderr)
            self.assertIn("SOL-002", self.plan.read_text())
            self.assertNotIn("Sample.sender", self.plan.read_text())

    @unittest.skipUnless(shutil.which("solc"), "local solc unavailable")
    def test_solc(self):
        compiled = subprocess.run(["solc", "--standard-json"], input=json.dumps(self.request),
                                  text=True, capture_output=True, timeout=20, check=True)
        self.output = json.loads(compiled.stdout)
        self.check_plan()
