"""Offline source-review regressions using invented, non-executed syntax fragments."""

from contextlib import redirect_stderr, redirect_stdout
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from scanner import advisory, cli, scan_source, verify_report_pin, verify_watchlist_pin
from scanner.benchmark import builtin_corpus
from scanner.hardening import RULES


def prompts(source):
    return [f for f in scan_source(source, "Example.sol")[1] if f.rule_id in RULES]


def rules(source):
    return {f.rule_id for f in prompts(source)}


class HardeningTests(unittest.TestCase):
    def test_every_added_rule_has_both_sides_and_metadata(self):
        corpus = {c.case_id: c for c in builtin_corpus()}
        for code, rule in RULES.items():
            with self.subTest(rule=code):
                unsafe = corpus[f"review_{code}_review"]
                fixed = corpus[f"review_{code}_safe"]
                [finding] = prompts(unsafe.source)
                self.assertEqual(finding.rule_id, code)
                self.assertRegex(finding.standard, r"^(CWE|SWC)-\d+$")
                self.assertTrue(rule.fix and rule.regression)
                self.assertGreaterEqual(finding.end_line, finding.line)
                self.assertEqual(prompts(fixed.source), [])

    def test_existing_rule_controls_stay_paired(self):
        # Reuse existing clean examples rather than adding identical negatives.
        clean = {c.case_id: c for c in builtin_corpus() if not c.expected_rules}
        controls = {
            "clean_sol_vault_nonreentrant": {"SOL-001", "SOL-002", "SOL-003", "SOL-004", "SOL-007"},
            "clean_sol_immutable_delegatecall": {"SOL-005"},
            "clean_sol_comments_and_strings": {"SOL-006"},
            "clean_py_env_verified_tls": {"SCR-001", "SCR-002", "SCR-003"},
        }
        positives = {r for c in builtin_corpus() for r in c.expected_rules}
        self.assertEqual(positives, set(RULES).union(*controls.values()))
        for name in controls:
            case = clean[name]
            self.assertFalse(scan_source(case.source, case.file_path)[1])

    def test_no_guards_from_comments_literals_or_another_contract(self):
        source = """contract A is Initializable {
            constructor() { _disableInitializers(); }
        }
        contract B is Initializable {
            function initialize()
                public onlyOwner { /* initializer */ }
            function _authorizeUpgrade(address) internal {
                string memory note = "_checkOwner();";
            }
        }"""
        found = {f.rule_id: f for f in prompts(source)}
        self.assertEqual(set(found), {"SOL-008", "SOL-009", "SOL-010"})
        self.assertEqual(found["SOL-009"].line, 4)
        self.assertEqual((found["SOL-008"].line, found["SOL-008"].end_line), (5, 6))

    def test_versioned_guards_and_internal_upgrade_checks(self):
        self.assertFalse(rules("""abstract contract Base is UUPSUpgradeable {
            function initializeV3() external reinitializer(3) {}
            function _authorizeUpgrade(address next) internal override { _checkRole(ADMIN); }
            function initialize() internal onlyInitializing {}
        }"""))

    def test_signature_review_context(self):
        for body in ("_hashTypedDataV4(h);", "_useNonce(owner);", "nonces[owner]; DOMAIN_SEPARATOR();"):
            self.assertEqual(rules("function accept() external {" + body + " ECDSA.recover(h,sig); }"),
                             {"SOL-012"})
        self.assertEqual(rules("function check() internal pure { ecrecover(h,v,r,s); }"), {"SOL-011"})
        self.assertFalse(rules("function check() public view { ECDSA.recover(h,sig); }"))

    def test_price_vs_nonvaluation_and_unrelated_balances(self):
        self.assertTrue(rules("function price() external view { return a.balanceOf(p)/b.balanceOf(p); }"))
        self.assertFalse(rules("function reserves() internal view { pool.getReserves(); }"))
        self.assertFalse(rules("function quote() public view { return token.balanceOf(user)/UNIT; }"))

    def test_answer_and_timestamp_must_both_match(self):
        call = "function read() external view { (,int rate,,uint t,)=feed.latestRoundData();"
        for guard in ("require(rate > 0);", "require(block.timestamp - t <= MAX_AGE);",
                      "require(rate > 0 || block.timestamp - t <= limit);",
                      "require(other > 0); require(block.timestamp - t < age);",
                      "return rate; require(rate>0 && block.timestamp-t<limit);"):
            self.assertEqual(rules(call + guard + "}"), {"SOL-014"})
        self.assertFalse(rules(call + "if(rate <= 0 || block.timestamp - t > age) revert Invalid(); }"))

    def test_transfer_source_and_guard_order(self):
        start = "function collect(address payer, address other) external {"
        call = " token.transferFrom(payer, address(this), amount);"
        for body in ("require(msg.sender == other);" + call, call + "require(msg.sender == payer);",
                     "require(payer != msg.sender);" + call):
            self.assertEqual(rules(start + body + "}"), {"SOL-016"})
        self.assertFalse(rules(start + "if (payer != _msgSender()) revert Denied();" + call + "}"))
        self.assertFalse(rules(start + "token.safeTransferFrom(msg.sender, other, amount);}"))

    def test_only_direct_user_supplied_call_data_and_target(self):
        start = "function request(address a, bytes calldata b) public {"
        self.assertFalse(rules(start + "a.call(fixedInput);}"))
        self.assertFalse(rules(start + "fixedTarget.call(b);}"))
        self.assertEqual(rules(start + "a.call(b); _checkOwner();}"), {"SOL-017"})

    def test_virtual_terms_must_cover_both_sides(self):
        start = "function previewDeposit(uint a) public view returns(uint) {"
        self.assertEqual(rules(start + "return a * totalSupply() / (totalAssets() + 1);}"), {"SOL-015"})
        self.assertFalse(rules(start + "return super.previewDeposit(a);}"))


class ExportTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.file = self.root / "Review Example.sol"
        self.file.write_text(
            "pragma solidity ^0.8.24; // local_note_do_not_export\n"
            "contract Policy {\n"
            "function _authorizeUpgrade(address next)\n"
            "internal override { /* local_note_do_not_export */ }\n"
            "}\n", encoding="utf-8")
        self.json = self.root / "report.json"
        self.md = self.root / "review.md"
        self.sarif = self.root / "results.sarif"
        self.watch = self.root / "watch.json"
        self.args = ["--advisory", self.md, "--sarif", self.sarif, "--out", self.json,
                     "--watchlist", self.watch]

    def run_cli(self, *args, target=None):
        stdout, stderr = io.StringIO(), io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            status = cli.main(list(map(str, (target or self.file, *args))))
        self.stdout = stdout.getvalue()
        self.stderr = stderr.getvalue()
        return status

    def test_cli_deterministic_private_sarif_and_markdown(self):
        with patch("socket.socket", side_effect=AssertionError("No network")):
            self.assertEqual(self.run_cli(*self.args), 0)
        self.assertFalse(self.stdout)
        self.assertIn("Sharing SARIF", self.stderr)
        paths = (self.json, self.watch, self.md, self.sarif)
        outputs = [p.read_bytes() for p in paths]
        self.assertEqual(self.run_cli(*self.args), 0)
        self.assertEqual(outputs, [p.read_bytes() for p in paths])
        for data in outputs:
            self.assertNotIn(b"local_note_do_not_export", data)
            self.assertNotIn(str(self.root).encode(), data)
        self.assertTrue(verify_report_pin(json.loads(outputs[0])))
        self.assertTrue(verify_watchlist_pin(json.loads(outputs[1])))
        doc = json.loads(outputs[3])
        self.assertEqual(doc["version"], "2.1.0")
        [run] = doc["runs"]
        self.assertEqual([r["id"] for r in run["tool"]["driver"]["rules"]], ["SOL-007", "SOL-010"])
        high, low = run["results"]
        self.assertEqual([high["level"], low["level"]], ["error", "note"])
        physical = high["locations"][0]["physicalLocation"]
        self.assertEqual(physical["artifactLocation"]["uri"], "Review%20Example.sol")
        self.assertEqual(physical["region"], {"startLine": 3, "endLine": 4})
        md = outputs[2].decode()
        for token in (advisory.PRIVATE, advisory.CANDIDATE, "SECURITY.md", "authorization",
                      high["partialFingerprints"]["evidenceSha256/v1"], "lines 3–4", "- [ ]"):
            self.assertIn(token, md)

    def test_sensitive_legacy_source_does_not_reach_exports(self):
        path = self.root / "Example.py"
        marker = "invented-review-marker-123" * 2
        path.write_text(f'private_key = "{marker}"\n', encoding="utf-8")
        self.assertEqual(self.run_cli(*self.args, target=path), 0)
        self.assertIn("SCR-001", self.md.read_text())
        for path in (self.json, self.md, self.watch, self.sarif):
            self.assertNotIn("invented-review-marker", path.read_text())

    def test_filtered_and_no_matching_results(self):
        self.assertEqual(self.run_cli(*self.args, "--min-severity", "critical"), 0)
        self.assertEqual(json.loads(self.sarif.read_text())["runs"][0]["results"], [])
        self.assertIn("No matching prompts", self.md.read_text())
        self.assertNotIn(advisory.CANDIDATE, self.md.read_text())

    def test_legacy_critical_and_medium_routing(self):
        self.file.write_text("function withdraw() public { counter++; destination.call(data); }")
        self.assertEqual(self.run_cli(*self.args), 0)
        results = json.loads(self.sarif.read_text())["runs"][0]["results"]
        routes = {r["properties"]["severity"]: r["properties"]["disclosure"] for r in results}
        self.assertEqual(routes, {"critical": advisory.PRIVATE, "medium": advisory.CANDIDATE})

    def test_unsafe_locations_and_aliases(self):
        for name in ("/outside.sol", "../nested.sol", "https://example.org", "a\\b.sol",
                     "a%2fb.sol", "a\nb.sol", "#heading.sol", "a[link].sol", "a\0.sol"):
            with self.assertRaises(ValueError):
                advisory.location(name)
        self.assertEqual(self.run_cli("--out", self.json, "--sarif", self.json), 1)
        self.assertFalse(self.json.exists())
        before = self.file.read_bytes()
        self.assertEqual(self.run_cli("--out", self.file), 1)
        self.assertEqual(before, self.file.read_bytes())

    def test_symlinks_cannot_redirect_read_or_write(self):
        link = self.root / "alias.sol"
        link.symlink_to(self.file)
        self.assertEqual(self.run_cli(target=link), 1)
        self.assertEqual(self.run_cli(target=self.root), 1)
        self.assertEqual(self.run_cli("--advisory", link), 1)

    def test_malformed_input_and_map_do_not_write(self):
        bad = self.root / "bad.json"
        bad.write_text('{"a":"not-an-address"}')
        self.assertEqual(self.run_cli(*self.args, "--address-map", bad), 1)
        self.assertFalse(self.json.exists())
        self.file.write_bytes(b"\xff")
        self.assertEqual(self.run_cli(*self.args), 1)
        self.assertFalse(self.json.exists())
        self.assertEqual(self.run_cli(target=bad), 1)

    def test_size_limits_do_not_emit_partial_results(self):
        with patch.object(cli, "MAX_EXPORT", 20):
            self.assertEqual(self.run_cli(*self.args), 1)
        self.assertFalse(self.json.exists())
        self.file.write_bytes(b" " * (512 * 1024 + 1))
        self.assertEqual(self.run_cli(*self.args), 1)
        self.assertFalse(self.md.exists())

    def test_stdout_contains_no_source_or_local_directory(self):
        self.assertEqual(self.run_cli(), 0)
        self.assertTrue(verify_report_pin(json.loads(self.stdout)))
        self.assertNotIn("local_note_do_not_export", self.stdout)
        self.assertNotIn(str(self.root), self.stdout)
