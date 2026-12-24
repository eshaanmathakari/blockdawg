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
        result = Annotations()
        contracts, functions = [], []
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
                contracts.append(contract)
                for fn in contract["nodes"]:
                    if fn["nodeType"] != "FunctionDefinition":
                        continue
                    start, size, index = map(int, fn["src"].split(":"))
                    if index != unit["id"] or start < 0 or size <= 0 or start + size > len(source):
                        continue
                    label = _identifier(contract["name"]) + "." + _identifier(fn["name"] or fn["kind"])
                    spans.append((bisect_left(breaks, start) + 1,
                                  bisect_left(breaks, start + size - 1) + 1, label))
                    if "src" in contract:
                        header, length, file_id = map(int, contract["src"].split(":"))
                        if (file_id == index and 0 <= header <= start
                                and start + size <= header + length <= len(source)):
                            functions.append((name, spans[-1][0], bisect_left(breaks, header) + 1,
                                              contract, fn))
            if spans:
                result[name] = spans
        try:
            result.guards = _evidence(contracts, functions, result.helpers)
        except (KeyError, TypeError, AttributeError, ValueError, IndexError):
            pass  # Incomplete compiler metadata can still give valid source labels.
        return result
    except (AttributeError, KeyError, TypeError, ValueError, RecursionError):
        return {}


def function_at(spans, line):
    matches = [label for first, last, label in spans if first <= line <= last]
    return matches[0] if len(matches) == 1 else None


class Annotations(dict):
    """File spans plus optional checklist evidence, separate from the report."""

    def __init__(self):
        super().__init__()
        self.guards = {}
        self.helpers = {}


def _statements(node):
    if node.get("virtual") or node.get("modifiers"):
        return []
    body = node.get("body") or {}
    return body.get("statements", []) if body.get("nodeType") == "Block" else []


def _expr(statement):
    return statement["expression"] if statement.get("nodeType") == "ExpressionStatement" else {}


def _bound(expr, declarations):
    ref = expr.get("referencedDeclaration")
    return declarations.get(ref, {}) if type(ref) is int else {}


def _helper(call, declarations):
    if call.get("nodeType") != "FunctionCall" or call.get("arguments") != []:
        return []
    expr = call["expression"]
    fn = _bound(expr, declarations)
    if (expr["nodeType"] == "Identifier" and fn.get("nodeType") == "FunctionDefinition"
            and fn["visibility"] in ("internal", "private")):
        return _statements(fn)
    return []


def _condition(call):
    if call.get("nodeType") == "FunctionCall":
        fn = call["expression"]
        if (fn.get("nodeType") == "Identifier" and fn.get("name") == "require"
                and fn.get("typeDescriptions", {}).get("typeIdentifier", "").startswith("t_function_require_")
                and len(call["arguments"]) == 1):
            return call["arguments"][0]
    return {}


def _sets_true(expr, flag):
    if expr.get("nodeType") != "Assignment" or expr["operator"] != "=":
        return False
    lhs, rhs = expr["leftHandSide"], expr["rightHandSide"]
    return (lhs["nodeType"] == "Identifier" and lhs["referencedDeclaration"] == flag
            and rhs["nodeType"] == "Literal" and rhs["kind"] == "bool" and rhs["value"] == "true")


def _guard(statements, declarations):
    """Recognize only a straight-line prefix, optionally in one bound helper."""
    if not statements:
        return None, None
    first = _expr(statements[0])
    helper = _helper(first, declarations)
    if helper:
        statements = helper
        first = _expr(helper[0])
    check = _condition(first)
    if check.get("nodeType") == "BinaryOperation" and check["operator"] == "==":
        lhs, rhs = check["leftExpression"], check["rightExpression"]
        account = _bound(rhs, declarations)
        if (lhs["nodeType"] == "MemberAccess" and lhs["memberName"] == "sender"
                and lhs["expression"].get("name") == "msg"
                and lhs["expression"]["typeDescriptions"]["typeIdentifier"] == "t_magic_message"
                and rhs["nodeType"] == "Identifier" and account.get("stateVariable")
                and account.get("mutability") == "immutable"
                and account["typeDescriptions"]["typeString"] == "address"):
            return "SOL-001", None
    if check.get("nodeType") == "UnaryOperation" and check["operator"] == "!":
        ref = check["subExpression"]
        flag = _bound(ref, declarations)
        if (ref["nodeType"] == "Identifier" and flag.get("stateVariable")
                and flag["typeDescriptions"]["typeString"] == "bool" and len(statements) == 2
                and _sets_true(_expr(statements[1]), flag["id"])):
            return "SOL-008", flag["id"]
    return None, None


def _locked(bases, declarations, flag):
    for base in bases:
        for node in base["nodes"]:
            if node.get("kind") != "constructor":
                continue
            statements = _statements(node)
            if len(statements) == 1:
                expr = _expr(statements[0])
                helper = _helper(expr, declarations)
                if _sets_true(_expr(helper[0]) if len(helper) == 1 else expr, flag):
                    return True
    return False


def _direct_helpers(fn, declarations):
    """Return review leads only. A referenced function may run conditionally."""
    pending = [fn.get("body")]
    names = set()
    while pending:
        node = pending.pop()
        if isinstance(node, list):
            pending.extend(node)
        elif isinstance(node, dict):
            pending.extend(node.values())
            if node.get("nodeType") != "FunctionCall":
                continue
            expr = node["expression"]
            target = _bound(expr, declarations)
            if (expr.get("nodeType") == "Identifier"
                    and target.get("nodeType") == "FunctionDefinition"
                    and target.get("visibility") in ("internal", "private")
                    and target.get("id") != fn["id"] and _statements(target)):
                names.add(_identifier(target["name"]))
    return tuple(sorted(names)[:4])


def _evidence(contracts, functions, helpers):
    """Only use declarations in a complete, hash-matched compiler lineage."""
    by_id = {c["id"]: c for c in contracts}
    if len(by_id) != len(contracts):
        return {}
    evidence = {}
    budget = 250_000  # Bound repeated walks of wide shared hierarchies.
    for name, line, header, contract, fn in functions:
        if fn.get("visibility") not in ("external", "public") or fn.get("virtual"):
            continue
        ids = contract["linearizedBaseContracts"]
        if not ids or ids[0] != contract["id"] or len(ids) != len(set(ids)):
            continue
        bases = [by_id[i] for i in ids]
        budget -= sum(len(base["nodes"]) + len(base["linearizedBaseContracts"]) for base in bases)
        if budget < 0:
            return {}
        lineage = set(ids)
        if any(not set(base["linearizedBaseContracts"]) <= lineage for base in bases):
            continue
        nodes = [n for base in bases for n in base["nodes"]]
        declarations = {n["id"]: n for n in nodes}
        if len(declarations) != len(nodes):
            continue
        calls = _direct_helpers(fn, declarations)
        if calls:
            helpers[name, line] = calls
        mods = fn["modifiers"]
        if len(mods) == 1:
            mod = _bound(mods[0]["modifierName"], declarations)
            if mod.get("nodeType") != "ModifierDefinition":
                continue
            body = _statements(mod)
            if not body or body[-1]["nodeType"] != "PlaceholderStatement":
                continue
            body = body[:-1]
        else:
            body = _statements(fn)
        rule, flag = _guard(body, declarations)
        if rule == "SOL-001":
            evidence[name, line, rule] = "Compiler shows a caller check against an immutable address."
        elif rule == "SOL-008" and re.fullmatch(r"(?:re)?initialize(?:V[0-9]+)?", fn["name"]):
            evidence[name, line, rule] = "Compiler shows a one-time flag check and write."
            if _locked(bases[1:], declarations, flag):
                evidence[name, header, "SOL-009"] = "A base constructor sets the same initialization flag."
    return evidence
