"""Strict command line verifier for canonical pinned audit reports."""

import argparse
import json
import sys

from tracer.dag_schema import canonical

from .demo_scans import build_report
from .live_schema import verify


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument("--report", required=True)
    args = parser.parse_args(argv)
    try:
        with open(args.report, "rb") as source:
            raw = source.read()
        report = json.loads(raw.decode("utf-8"))
        verify(report)
        if raw != canonical(build_report(report["target"]["preset_id"])):
            raise ValueError("report differs from canonical replay")
    except (OSError, UnicodeError, json.JSONDecodeError, ValueError) as exc:
        print("invalid audit report: " + str(exc), file=sys.stderr)
        return 1
    print("valid audit report " + report["report_id"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
