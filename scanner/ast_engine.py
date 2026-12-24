"""Optional solc build-info annotations for private test plans only."""

from bisect import bisect_left
import json
import re

from .schema import sha256_hex


def _identifier(value):
    if not re.fullmatch(r"[A-Za-z_$][A-Za-z0-9_$]{0,63}", value) or re.search(
            r"[a-fA-F0-9]{32}", value):
        raise ValueError
    return value


def annotations(path, hashes):
    """Index unambiguous function spans by file. Treat build info as untrusted."""
    if not path.is_file() or path.stat().st_size > 8 * 1024 * 1024:
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        output = data["output"]
        if any(e["severity"] == "error" for e in output.get("errors", [])):
            return {}
        result = {}
        for name, unit in output["sources"].items():
            if name not in hashes or "ast" not in unit:
                continue
            source = data["input"]["sources"][name]["content"].encode("utf-8")
            if sha256_hex(source) != hashes[name]:
                continue
            breaks = [i for i, b in enumerate(source) if b == 10]
            spans = []
            for contract in unit["ast"]["nodes"]:
                if contract["nodeType"] != "ContractDefinition":
                    continue
                for fn in contract["nodes"]:
                    if fn["nodeType"] != "FunctionDefinition":
                        continue
                    start, size, index = map(int, fn["src"].split(":"))
                    if index != unit["id"] or start < 0 or size <= 0 or start + size > len(source):
                        continue
                    label = _identifier(contract["name"]) + "." + _identifier(fn["name"] or fn["kind"])
                    spans.append((bisect_left(breaks, start) + 1,
                                  bisect_left(breaks, start + size - 1) + 1, label))
            if spans:
                result[name] = spans
        return result
    except (AttributeError, KeyError, TypeError, ValueError, RecursionError):
        return {}


def function_at(spans, line):
    matches = [label for first, last, label in spans if first <= line <= last]
    return matches[0] if len(matches) == 1 else None
