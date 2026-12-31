"""Canonical renderers for evidence-only audit reports."""

import html
import json

from tracer.dag_schema import canonical

from .live_schema import verify


def export_report(report, format):
    verify(report)
    if format == "json":
        return canonical(report)
    if format == "sarif":
        envelope = {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {"driver": {"name": "Evidence Review", "rules": []}},
                    "results": [],
                    "properties": {
                        "report_id": report["report_id"],
                        "report_sha256": report["content_sha256"],
                        "provenance_class": report["provenance_class"],
                        "coverage_gaps": report["coverage_gaps"],
                    },
                }
            ],
        }
        return canonical(envelope)
    if format == "md":
        target = report["target"]
        body = [
            "# Evidence review: " + report["report_id"],
            "",
            "- **Mode:** " + report["mode"],
            "- **Provenance:** " + report["provenance_class"],
            "- **Target:** chain "
            + str(target["chain_id"])
            + " / `"
            + target["address"]
            + "`",
            "- **Findings:** 0",
            "",
            "## Coverage gaps",
            "",
        ]
        body.extend("- " + gap for gap in report["coverage_gaps"])
        body += [
            "",
            "## Pinned evidence",
            "",
            "- DAG SHA-256: `" + report["evidence"]["dag_sha256"] + "`",
        ]
        body.extend(
            "- Transaction: `" + tx + "`"
            for tx in report["evidence"]["transaction_refs"]
        )
        return ("\n".join(body) + "\n").encode("utf-8")
    if format == "html":
        data = json.dumps(report, sort_keys=True, indent=2, ensure_ascii=False)
        return (
            '<!doctype html><meta charset="utf-8"><title>Evidence review</title><h1>Evidence review</h1><pre>'
            + html.escape(data)
            + "</pre>\n"
        ).encode("utf-8")
    raise ValueError("unsupported export format")
