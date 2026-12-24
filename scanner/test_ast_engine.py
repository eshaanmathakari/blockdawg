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


BASE = """abstract contract BaseUpgradeable {
    bool private used;
    address immutable admin = msg.sender;
    constructor() { used = true; }
    modifier once() { require(!used); used = true; _; }
    function check() internal view { require(msg.sender == admin); }
    modifier permitted() { check(); _; }
}
"""
CHILD = """import "./Base.sol";
contract Sample is BaseUpgradeable {
    uint value;
    function initialize() external once { value = 1; }
    function update() external permitted { value = 2; }
}
"""


def hierarchy():
    """Minimal compact AST projection for the two invented sources."""
    def node(tag, **fields):
        return dict(nodeType=tag, **fields)

    def ref(i):
        return node("Identifier", referencedDeclaration=i)

    def statement(expr):
        return node("ExpressionStatement", expression=expr)

    def block(*items):
        return node("Block", statements=list(items))

    def require(expr):
        builtin = node("Identifier", name="require",
                       typeDescriptions={"typeIdentifier": "t_function_require_pure"})
        return statement(node("FunctionCall", expression=builtin, arguments=[expr]))

    def span(src, token, index):
        start = src.index(token)
        return f"{start}:{src.index('}', start) - start + 1}:{index}"

    def method(i, name, modifier):
        return node("FunctionDefinition", id=i, name=name, visibility="external", src=span(CHILD, "function " + name, 1),
                    modifiers=[{"modifierName": node("IdentifierPath", referencedDeclaration=modifier)}])

    write = statement(node("Assignment", operator="=", leftHandSide=ref(1),
                           rightHandSide=node("Literal", kind="bool", value="true")))
    once = require(node("UnaryOperation", operator="!", subExpression=ref(1)))
    sender = node("MemberAccess", memberName="sender", expression=node(
        "Identifier", name="msg", typeDescriptions={"typeIdentifier": "t_magic_message"}))
    auth = require(node("BinaryOperation", operator="==", leftExpression=sender, rightExpression=ref(2)))
    call = statement(node("FunctionCall", expression=ref(5), arguments=[]))
    placeholder = node("PlaceholderStatement")
    base = node("ContractDefinition", name="BaseUpgradeable", id=10, linearizedBaseContracts=[10], nodes=[
        node("VariableDeclaration", id=1, stateVariable=True, typeDescriptions={"typeString": "bool"}),
        node("VariableDeclaration", id=2, stateVariable=True, mutability="immutable",
             typeDescriptions={"typeString": "address"}),
        node("FunctionDefinition", id=3, kind="constructor", name="", src=span(BASE, "constructor", 0),
             modifiers=[], body=block(write)),
        node("ModifierDefinition", id=4, body=block(once, write, placeholder)),
        node("FunctionDefinition", id=5, name="check", visibility="internal", modifiers=[],
             src=span(BASE, "function check", 0), body=block(auth)),
        node("ModifierDefinition", id=6, body=block(call, placeholder))])
    child = node("ContractDefinition", name="Sample", id=20, linearizedBaseContracts=[20, 10],
                 src=f"{CHILD.index('contract')}:{len(CHILD)-CHILD.index('contract')}:1",
                 nodes=[method(11, "initialize", 4), method(12, "update", 6)])
    return {"sources": {"Base.sol": {"id": 0, "ast": {"nodes": [base]}},
                        "Child.sol": {"id": 1, "ast": {"nodes": [child]}}}}


class HierarchyTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.src = self.root / "src"
        self.src.mkdir()
        self.info = self.root / "build.json"
        self.sources = {"Child.sol": CHILD, "Base.sol": BASE}
        for name, content in self.sources.items():
            (self.src / name).write_bytes(content.encode())
        self.request = {"language": "Solidity",
                        "sources": {k: {"content": v} for k, v in self.sources.items()},
                        "settings": {"outputSelection": {"*": {"": ["ast"]}}}}
        self.output = hierarchy()

    def guards(self):
        self.info.write_text(json.dumps({"input": self.request, "output": self.output}))
        return annotations(self.info, {k: sha256_hex(v) for k, v in self.sources.items()}).guards

    def check_hierarchy(self):
        self.assertEqual(set(self.guards()), {("Child.sol", 2, "SOL-009"), ("Child.sol", 4, "SOL-008"),
                                              ("Child.sol", 5, "SOL-001")})
        plan = self.root / "review.md"
        subprocess.run([sys.executable, "-B", "-S", "-m", "scanner.cli", self.src,
                        "--forge-checklist", plan, "--ast-input", self.info], check=True, capture_output=True)
        self.assertIn("one-time flag", plan.read_text())
        self.assertIn("base constructor", plan.read_text())
        self.assertIn("immutable address", plan.read_text())

    def test_hierarchy(self):
        self.check_hierarchy()

    def test_unresolved(self):
        child = self.output["sources"]["Child.sol"]["ast"]["nodes"][0]
        child["linearizedBaseContracts"] = [20]
        self.assertEqual(self.guards(), {})
        child["linearizedBaseContracts"] = [20, 10]
        self.request["sources"]["Base.sol"]["content"] += " "
        self.assertEqual(self.guards(), {})

    def test_unbound_and_virtual(self):
        base = self.output["sources"]["Base.sol"]["ast"]["nodes"][0]["nodes"]
        base[4]["virtual"] = True
        base[3]["body"]["statements"][1]["expression"]["leftHandSide"]["referencedDeclaration"] = 99
        self.assertEqual(self.guards(), {})

    @unittest.skipUnless(shutil.which("solc"), "local solc unavailable")
    def test_solc_hierarchy(self):
        compiled = subprocess.run(["solc", "--standard-json"], input=json.dumps(self.request),
                                  text=True, capture_output=True, timeout=20, check=True)
        self.output = json.loads(compiled.stdout)
        self.check_hierarchy()


class PragmaTests(unittest.TestCase):
    def flagged(self, source):
        from scanner.detectors import scan_source
        return any(f.rule_id == "SOL-007" for f in scan_source(source, "Example.sol")[1])

    def test_reusable_units(self):
        prefix = "pragma solidity ^0.8.0; /* contract Fake {} */ "
        units = 'abstract /* gap */ contract A {} interface I {} library L { string constant S = "contract X"; }'
        self.assertFalse(self.flagged(prefix + units))
        self.assertTrue(self.flagged(prefix + units + " contract $Real is A {}"))
        self.assertTrue(self.flagged(prefix))

    def test_exact(self):
        self.assertFalse(self.flagged("pragma solidity = 0.8.24; contract C {}"))
        self.assertTrue(self.flagged("pragma solidity >=0.8.24; contract C {}"))


class HelperTests(unittest.TestCase):
    @unittest.skipUnless(shutil.which("solc"), "local solc unavailable")
    def test_inherited_helper_is_a_lead_only(self):
        source = """abstract contract Parent {
    uint internal count;
    function record() internal { count++; }
}
contract Child is Parent {
    address signer;
    function save(bytes32 digest, uint8 v, bytes32 r, bytes32 s) external {
        record();
        signer = ecrecover(digest, v, r, s);
    }
}
"""
        request = {"language": "Solidity", "sources": {"Child.sol": {"content": source}},
                   "settings": {"outputSelection": {"*": {"": ["ast"]}}}}
        compiled = subprocess.run(["solc", "--standard-json"], input=json.dumps(request),
                                  text=True, capture_output=True, timeout=20, check=True)
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            src, build, plan = root / "Child.sol", root / "info.json", root / "plan.md"
            src.write_text(source)
            build.write_text(json.dumps({"input": request, "output": json.loads(compiled.stdout)}))
            cmd = [sys.executable, "-B", "-S", "-m", "scanner.cli", src, "--out", root / "out.json"]
            subprocess.run(cmd, capture_output=True, check=True)
            baseline = (root / "out.json").read_bytes()
            subprocess.run(cmd + ["--forge-checklist", plan, "--ast-input", build],
                           capture_output=True, check=True)
            self.assertEqual(baseline, (root / "out.json").read_bytes())
            for rule in ("SOL-001", "SOL-012"):
                self.assertRegex(plan.read_text(), rule + r".*`record`")
            self.assertNotIn("Confirm existing safeguards", plan.read_text())
