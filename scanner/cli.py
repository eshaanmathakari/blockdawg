"""Run a bounded defensive review of authorized local sources, with no network or uploads."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import sys
import tempfile

from . import advisory
from .detectors import SUPPORTED_EXTENSIONS, scan_path
from .schema import SEVERITIES, build_scan_report, build_watchlist

MAX_EXPORT = 8 * 1024 * 1024


def _not_link(path: Path) -> None:
    if any(p.is_symlink() for p in (path, *path.parents)):
        raise ValueError("Symlinks are not supported")


def _load_address_map(path: Path | None) -> dict[str, str]:
    if path is None:
        return {}
    _not_link(path)
    if not path.is_file() or path.stat().st_size > 1024 * 1024:
        raise ValueError("Invalid address map file")
    raw = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict) or any(
        not isinstance(v, str) or not re.fullmatch(r"0x[0-9a-fA-F]{40}", v) for v in raw.values()
    ):
        raise ValueError("Expected an object of relative file paths and EVM addresses")
    return {advisory.location(k): v for k, v in raw.items()}


def _write_outputs(outputs: list[tuple[Path, str]], inputs: set[Path]) -> None:
    """Preflight every path before writing. Replace only individual regular outputs."""
    used = set(inputs)
    for path, text in outputs:
        _not_link(path)
        dest = path.resolve()
        if (dest in used or path.suffix.lower() in SUPPORTED_EXTENSIONS
                or (path.exists() and not path.is_file())
                or any(p.exists() and not p.is_dir() for p in path.parents)
                or any(dest in p.parents or p in dest.parents for p in used)):
            raise ValueError("Invalid or overlapping output paths")
        if len(text.encode("utf-8")) > MAX_EXPORT:
            raise ValueError("Export exceeds the 8 MiB limit")
        used.add(dest)
    for path, text in outputs:
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as temp:
            try:
                temp.write(text.encode("utf-8"))
                temp.close()
                os.replace(temp.name, path)
            finally:
                Path(temp.name).unlink(missing_ok=True)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="scanner.cli", description=__doc__)
    parser.add_argument("path", help="Authorized local file or directory")
    parser.add_argument("--chain-id", type=int, default=1, help="Report metadata only (default 1)")
    parser.add_argument("--out", type=Path, help="Pinned scan-report/1 JSON")
    parser.add_argument("--watchlist", type=Path, help="Local watchlist-target/1 JSON")
    parser.add_argument("--address-map", type=Path, help="Local relative paths to supplied EVM addresses")
    parser.add_argument("--min-severity", choices=SEVERITIES, default="low")
    parser.add_argument("--advisory", type=Path, help="Private Markdown draft for manual review")
    parser.add_argument("--sarif", type=Path, help="Private SARIF 2.1.0 file. Sharing may expose findings.")
    parser.add_argument("--forge-checklist", type=Path, help="Private Foundry test ideas (Markdown)")
    parser.add_argument("--ast-input", type=Path, help="Local solc build info for checklist labels")
    args = parser.parse_args(argv)

    if args.ast_input and not args.forge_checklist:
        parser.error("--ast-input requires --forge-checklist")
    target = Path(args.path)
    try:
        _not_link(target)
        files, findings = scan_path(target)
        if not files:
            raise ValueError("No supported local source files")
        hashes = {advisory.location(f["path"]): f["sha256"] for f in files}
        for entry in files:
            if len(entry["label"]) > 64 or re.search(r"[0-9a-fA-F]{32}", entry["label"]):
                entry["label"] = ""
        report = build_scan_report(
            target="." if target.is_dir() else target.name,
            files_scanned=files,
            findings=[advisory.export_finding(f, hashes[f.file]) for f in findings],
            chain_id=args.chain_id,
            min_severity=args.min_severity,
        )
        rendered = report.to_json()
        if len(rendered.encode("utf-8")) > MAX_EXPORT:
            raise ValueError("Report exceeds the 8 MiB limit")
        outputs = []
        pins = [f"report_sha256={report.report_sha256}"]
        if args.out:
            outputs.append((args.out, rendered))
        if args.watchlist:
            watchlist = build_watchlist(report, address_map=_load_address_map(args.address_map),
                                        min_severity=args.min_severity)
            outputs.append((args.watchlist, watchlist.to_json()))
            pins.append(f"watchlist_sha256={watchlist.watchlist_sha256}")
        if args.advisory:
            outputs.append((args.advisory, advisory.markdown(report)))
        if args.sarif:
            outputs.append((args.sarif, advisory.sarif(report)))
        if args.sarif or args.advisory or args.forge_checklist:
            print("Private local drafts. Sharing SARIF or Markdown may expose sensitive findings. "
                  "Review disclosure policy first. Nothing is uploaded.", file=sys.stderr)
        inputs = {(target / name).resolve() for name in hashes} if target.is_dir() else {target.resolve()}
        if args.address_map:
            inputs.add(args.address_map.resolve())
        if args.forge_checklist:
            spans = {}
            if args.ast_input:
                from .ast_engine import annotations
                _not_link(args.ast_input)
                inputs.add(args.ast_input.resolve())
                spans = annotations(args.ast_input, hashes)
            print(f"Regex findings. AST function spans available in {len(spans)} files.",
                  file=sys.stderr)
            outputs.append((args.forge_checklist, advisory.forge_checklist(report, spans)))
        _write_outputs(outputs, inputs)
        if args.out or args.sarif or args.advisory or args.forge_checklist:
            print(" ".join(pins), file=sys.stderr)
        else:
            sys.stdout.write(rendered)
        return 0
    except (OSError, UnicodeError, json.JSONDecodeError, RecursionError):
        print("error: check file permissions, UTF-8 and JSON structure", file=sys.stderr)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
