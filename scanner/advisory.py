"""Private local review drafts and SARIF. Never render source snippets or inferred targets."""

from __future__ import annotations

from dataclasses import replace
import json
import re
from urllib.parse import quote

from .hardening import RULES
from .schema import Finding, ScanReport, compute_evidence_sha256

PRIVATE = "PRIVATE DISCLOSURE REQUIRED"
CANDIDATE = "SAFE PUBLIC PR CANDIDATE"
CAUTION = (
    "Reassess impact with the maintainer. Only consider a public fix after review and explicit "
    "authorization. Use a private channel whenever impact is uncertain or funds may be live. "
    "Never open a public finding or PR for a live-TVL issue."
)
# Legacy findings can interpolate arbitrary source text into the title.
_LEGACY = {
    "SOL-001": ("State change without a recognized access check", "CWE-862"),
    "SOL-002": ("Origin-based authorization", "SWC-115"),
    "SOL-003": ("Unchecked call result", "SWC-104"),
    "SOL-004": ("State changes after an external interaction", "SWC-107"),
    "SOL-005": ("Delegate target policy unclear", "SWC-112"),
    "SOL-006": ("Destruction operation without a recognized guard", "SWC-106"),
    "SOL-007": ("Compiler range permits build variation", "SWC-103"),
    "SOL-018": ("Flash-loan callback lacks caller or initiator authorization", "CWE-862"),
    "SOL-019": ("Governance voting uses live balance instead of snapshot", "CWE-362"),
    "SOL-020": ("Strict balance equality invariant fragility", "SWC-132"),
    "SOL-021": ("Proxy implementation upgrade lacks verified authorization", "CWE-862"),
    "SCR-001": ("Possible embedded secret", "CWE-798"),
    "SCR-002": ("TLS verification disabled", "CWE-295"),
    "SCR-003": ("Unbounded approval", "CWE-250"),
}


def location(name: str) -> str:
    """A POSIX source location, never a URI, traversal or active Markdown."""
    if (len(name) > 512 or any(part in ("", ".", "..") or part != part.strip()
                              or not re.fullmatch(r"[a-zA-Z0-9@_. +()\-]+", part)
                              for part in name.split("/"))
            or re.search(r"[a-fA-F0-9]{64}", name)):
        raise ValueError("Unsafe relative location")
    return name


def export_finding(item: Finding, source_hash: str) -> Finding:
    """Keep source references in CLI JSON but never include source lines or dynamic titles."""
    location(item.file)
    if item.rule_id in RULES:
        return item
    title, standard = _LEGACY[item.rule_id]
    marker = "[source omitted]"
    return replace(item, title=title, standard=standard, snippet=marker, end_line=item.line,
                   evidence_sha256=compute_evidence_sha256(
                       item.rule_id, item.file, item.line, marker, source_hash))


def route(finding: Finding) -> str:
    return PRIVATE if finding.severity in ("critical", "high") else CANDIDATE


def _title(item: Finding) -> str:
    rule = RULES.get(item.rule_id)
    return rule.title if rule else _LEGACY[item.rule_id][0]


def markdown(report: ScanReport) -> str:
    restricted = any(route(item) == PRIVATE for item in report.findings)
    lines = [
        "# Private local review draft", "",
        "**" + (PRIVATE if restricted else "Review required before sharing") + "**", "",
        "Static review prompts only. Confirm context, modifiers, dependencies and impact locally.",
        "Follow SECURITY.md or the project's designated private channel such as GitHub Private "
        "Security Advisories, an in-scope Immunefi program or SEAL 911. Nothing was sent.",
        "", CAUTION, "",
        f"Report SHA-256 `{report.report_sha256}`", "",
        f"Severity filter `{report.min_severity}` · {len(report.findings)} findings shown.", "",
    ]
    if not report.findings:
        lines.append("No matching prompts. This does not establish safety.")
    for item in report.findings:
        rule = RULES.get(item.rule_id)
        test = rule.regression if rule else "Test the intended behavior and failure cases with local fixtures."
        vec_suffix = f" · vector `{item.attack_vector}`" if item.attack_vector else ""
        lines.extend([
            f"## {item.rule_id} · {_title(item)}", "",
            f"**{route(item)}** · {item.severity} severity · {item.confidence} confidence · {item.standard}{vec_suffix}",
            "", f"Source `{location(item.file)}` lines {item.line}–{item.end_line or item.line}",
            "", f"Evidence SHA-256 `{item.evidence_sha256}`", "",
            f"**Suggested remediation**  {item.remediation}", "",
        ])
        if item.defensible_actions:
            lines.append("**Operational defenses**")
            for action in item.defensible_actions:
                lines.append(f"- {action}")
            lines.append("")
        lines.extend([
            "- [ ] Verify the suspected cause in the indicated lines and inherited code.",
            "- [ ] " + test,
            "- [ ] Re-run the local checks and reassess disclosure scope before sharing any detail.", "",
        ])
    return "\n".join(lines) + "\n"


def sarif(report: ScanReport) -> str:
    """A single deterministic SARIF 2.1.0 run with file-relative URI references."""
    descriptors = {}
    results = []
    for item in report.findings:
        descriptors[item.rule_id] = {
            "id": item.rule_id,
            "shortDescription": {"text": _title(item)},
            "properties": {"tags": ["security", item.category, item.standard]},
        }
        props: dict = {
            "confidence": item.confidence,
            "severity": item.severity,
            "disclosure": route(item),
        }
        if item.attack_vector:
            props["attackVector"] = item.attack_vector
        if item.defensible_actions:
            props["defensibleActions"] = list(item.defensible_actions)
        results.append({
            "ruleId": item.rule_id,
            "level": {"medium": "warning", "low": "note"}.get(item.severity, "error"),
            "message": {"text": _title(item) + ". " + item.remediation},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": quote(location(item.file), safe="/")},
                "region": {"startLine": item.line, "endLine": item.end_line or item.line},
            }}],
            "partialFingerprints": {"evidenceSha256/v1": item.evidence_sha256},
            "properties": props,
        })
    data = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "BlockDawg", "rules": [descriptors[k] for k in sorted(descriptors)]}},
            "results": results,
            "properties": {"reportSha256": report.report_sha256, "warning": CAUTION},
        }],
    }
    return json.dumps(data, indent=2, sort_keys=True) + "\n"


def forge_checklist(report: ScanReport, spans: dict) -> str:
    """Local test ideas only. Never interpolate source snippets or dynamic titles."""
    from .ast_engine import function_at

    lines = ["# Private Foundry checklist", "",
             "Confirm each review item manually before writing local tests. "
             "Function names are advisory. No tests were executed.", ""]
    confirmations = []
    for item in report.findings:
        if not item.rule_id.startswith("SOL-"):
            continue
        label = function_at(spans.get(item.file, ()), item.line)
        where = f"{location(item.file)}:{item.line}"
        if label:
            where += f" ({label})"
        rule = RULES.get(item.rule_id)
        if rule:
            idea = rule.regression
        elif item.rule_id in {"SOL-001", "SOL-002", "SOL-005", "SOL-006"}:
            idea = "Assert that unauthorized callers cannot change protected state."
        elif item.rule_id == "SOL-007":
            idea = "Verify the pinned compiler version in the local Foundry profile."
        else:
            idea = "Assert accounting remains consistent when a dependency returns failure."
        if label and item.rule_id in {"SOL-001", "SOL-012"}:
            start = next(first for first, last, _ in spans[item.file] if first <= item.line <= last)
            helpers = getattr(spans, "helpers", {}).get((item.file, start))
            if helpers:
                idea += " Trace direct helper calls including " + ", ".join(f"`{h}`" for h in helpers)
                idea += ". Confirm execution order and coverage on each path."
        evidence = getattr(spans, "guards", {}).get((item.file, item.line, item.rule_id))
        if evidence and (label or item.rule_id == "SOL-009"):
            confirmations.append(f"- [ ] {item.rule_id} `{where}` — {evidence} {idea}")
            continue
        lines.append(f"- [ ] {item.rule_id} `{where}` — {idea}")
    if confirmations:
        lines.extend(["", "## Confirm existing safeguards", "",
                      "Check that these guards cover every intended path.", "", *confirmations])
    if len(lines) == 4:
        lines.append("No Solidity review items at this severity.")
    return "\n".join(lines) + "\n"
